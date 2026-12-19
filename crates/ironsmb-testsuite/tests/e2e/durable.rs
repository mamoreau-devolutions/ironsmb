//! Durable handles: opens that outlive a lost connection and are reclaimed on a new one ([MS-SMB2] 3.2.4.4,
//! 3.3.5.9.6, 3.3.5.9.7, 3.3.5.9.10, 3.3.5.9.12).

use std::time::{Duration, Instant};

use ironsmb_server::{Dialect, User};
use ironsmb_tokio::pdu::NtStatus;
use ironsmb_tokio::pdu::fscc::OplockLevel;
use ironsmb_tokio::pdu::oplock::LeaseState;
use ironsmb_tokio::{Caching, Client, ClientConfig, DurableHandle, EncryptionMode, File, OpenOptions, Tree};

use crate::common::{Fixture, SHARE, Severable, credentials, credentials_for};

const BOB: &str = "bob";
const BOB_PASSWORD: &str = "Builder-2026";

fn rw() -> OpenOptions {
    OpenOptions::new().read(true).write(true)
}

async fn tree_of(client: &Client, user: Option<(&str, &str)>) -> Tree {
    let credentials = user.map_or_else(credentials, |(user, password)| credentials_for(user, password));
    let session = client.authenticate(&credentials).await.expect("authenticate");
    session.tree_connect(SHARE).await.expect("tree connect")
}

async fn severable_tree(fixture: &Fixture, config: ClientConfig) -> (Tree, Severable) {
    let (client, relay) = fixture.severable_client(config).await;
    (tree_of(&client, None).await, relay)
}

/// Reconnects once the server noticed the lost connection: until then the handle is not found.
async fn reconnect(tree: &Tree, handle: &DurableHandle) -> ironsmb_tokio::Result<File> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match tree.reconnect(handle).await {
            Err(error) if error.status() == Some(NtStatus::OBJECT_NAME_NOT_FOUND) && Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            result => return result,
        }
    }
}

#[tokio::test]
async fn durable_handle_survives_a_lost_connection() {
    let cases = [
        (Dialect::SMB_2_0_2, false, EncryptionMode::Disabled),
        (Dialect::SMB_2_1, true, EncryptionMode::Disabled),
        (Dialect::SMB_2_1, false, EncryptionMode::Disabled),
        (Dialect::SMB_3_0, true, EncryptionMode::Disabled),
        (Dialect::SMB_3_1_1, true, EncryptionMode::Required),
        (Dialect::SMB_3_1_1, false, EncryptionMode::Disabled),
    ];
    for (dialect, lease, encryption) in cases {
        let fixture = Fixture::start().await;
        let config = ClientConfig {
            encryption,
            ..ClientConfig::default().with_dialect_range(dialect, dialect)
        };
        let (tree, relay) = severable_tree(&fixture, config.clone()).await;
        let options = if lease {
            rw().create(true).lease(LeaseState::RWH)
        } else {
            rw().create(true).oplock(OplockLevel::BATCH)
        };
        let file = tree.open("durable.txt", &options.durable(true)).await.expect("open");
        let handle = file.durable_handle().expect("durable");
        assert_eq!(handle.is_v2(), dialect.is_smb3(), "{dialect:?}");
        file.write_all_at(0, b"before ").await.expect("write");

        relay.sever();
        assert!(file.write_all_at(7, b"lost").await.is_err(), "the connection is gone");

        // A new connection of the same client (same ClientGuid) reclaims the open, its caching and its data.
        let client = fixture.client(config).await;
        let tree = tree_of(&client, None).await;
        let file = reconnect(&tree, &handle).await.expect("reconnect");
        if lease {
            assert_eq!(file.caching().lease_state(), LeaseState::RWH, "{dialect:?}");
        } else {
            assert_eq!(file.caching(), Caching::Oplock(OplockLevel::BATCH), "{dialect:?}");
        }
        file.write_all_at(7, b"after").await.expect("write after reconnection");
        assert_eq!(file.read_to_end().await.expect("read"), b"before after");
        // Durable again: the reclaimed handle can be reclaimed in turn.
        assert!(file.durable_handle().is_some());
        file.close().await.expect("close");
        assert_eq!(
            std::fs::read(fixture.path("durable.txt")).expect("on disk"),
            b"before after"
        );
    }
}

#[tokio::test]
async fn durable_handles_need_a_batch_oplock_or_handle_caching() {
    let fixture = Fixture::start().await;
    for dialect in [Dialect::SMB_2_1, Dialect::SMB_3_1_1] {
        let tree = fixture
            .tree(ClientConfig::default().with_dialect_range(dialect, dialect))
            .await;
        tree.write_file("plain.txt", b"x").await.expect("write");
        for options in [
            rw(),
            rw().oplock(OplockLevel::II),
            rw().oplock(OplockLevel::EXCLUSIVE),
            rw().lease(LeaseState::RW),
        ] {
            let file = tree.open("plain.txt", &options.durable(true)).await.expect("open");
            assert!(file.durable_handle().is_none(), "{dialect:?}: {:?}", file.caching());
            file.close().await.expect("close");
        }
        let file = tree
            .open("plain.txt", &rw().lease(LeaseState::RH).durable(true))
            .await
            .expect("open");
        assert!(
            file.durable_handle().is_some(),
            "{dialect:?}: read and handle caching suffice"
        );
        file.close().await.expect("close");
    }

    let fixture = Fixture::with_config(|config| ironsmb_server::ServerConfig {
        durable_handles: false,
        ..config
    })
    .await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let file = tree
        .open("off.txt", &rw().create(true).lease(LeaseState::RWH).durable(true))
        .await
        .expect("open");
    assert!(file.durable_handle().is_none(), "disabled on the server");
}

#[tokio::test]
async fn only_the_same_user_reclaims_a_durable_handle() {
    let fixture = Fixture::with_config(|config| config.with_user(User::new(BOB, BOB_PASSWORD))).await;
    let config = ClientConfig::default();
    let (tree, relay) = severable_tree(&fixture, config.clone()).await;
    let file = tree
        .open("mine.txt", &rw().create(true).lease(LeaseState::RWH).durable(true))
        .await
        .expect("open");
    let handle = file.durable_handle().expect("durable");
    relay.sever();

    let client = fixture.client(config.clone()).await;
    let bob = tree_of(&client, Some((BOB, BOB_PASSWORD))).await;
    let error = reconnect(&bob, &handle).await.expect_err("another user");
    assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED));

    // Another client (another ClientGuid) does not get the lease back either.
    let stranger = fixture.tree(ClientConfig::default()).await;
    let error = stranger.reconnect(&handle).await.expect_err("another client");
    assert_eq!(error.status(), Some(NtStatus::OBJECT_NAME_NOT_FOUND));

    // The failures left the open waiting for its owner.
    let client = fixture.client(config).await;
    let tree = tree_of(&client, None).await;
    let file = tree.reconnect(&handle).await.expect("the owner reconnects");
    file.close().await.expect("close");
    let error = tree.reconnect(&handle).await.expect_err("closed for good");
    assert_eq!(error.status(), Some(NtStatus::OBJECT_NAME_NOT_FOUND));
}

#[tokio::test]
async fn unclaimed_durable_handles_expire() {
    let fixture = Fixture::with_config(|config| ironsmb_server::ServerConfig {
        durable_handle_timeout: Duration::from_millis(300),
        ..config
    })
    .await;
    for dialect in [Dialect::SMB_2_1, Dialect::SMB_3_1_1] {
        let config = ClientConfig::default().with_dialect_range(dialect, dialect);
        let (tree, relay) = severable_tree(&fixture, config.clone()).await;
        let file = tree
            .open("expiring.txt", &rw().create(true).lease(LeaseState::RWH).durable(true))
            .await
            .expect("open");
        let handle = file.durable_handle().expect("durable");
        assert_eq!(handle.timeout().is_some(), dialect.is_smb3(), "only version 2 says");
        relay.sever();
        tokio::time::sleep(Duration::from_millis(1500)).await;

        let client = fixture.client(config).await;
        let tree = tree_of(&client, None).await;
        let error = tree.reconnect(&handle).await.expect_err("expired");
        assert_eq!(error.status(), Some(NtStatus::OBJECT_NAME_NOT_FOUND), "{dialect:?}");
        // Expired means closed: a new open gets the whole lease.
        let file = tree
            .open("expiring.txt", &rw().lease(LeaseState::RWH))
            .await
            .expect("open");
        assert_eq!(file.caching().lease_state(), LeaseState::RWH, "{dialect:?}");
        file.close().await.expect("close");
    }
}

#[tokio::test]
async fn opens_by_others_break_disconnected_durable_handles() {
    for dialect in [Dialect::SMB_2_0_2, Dialect::SMB_3_1_1] {
        let fixture = Fixture::start().await;
        let config = ClientConfig::default().with_dialect_range(dialect, dialect);
        let other = fixture.tree(ClientConfig::default()).await;

        // A batch oplock breaks to level II: not enough to stay durable, the open closes.
        let (tree, relay) = severable_tree(&fixture, config.clone()).await;
        let file = tree
            .open("batch.txt", &rw().create(true).oplock(OplockLevel::BATCH).durable(true))
            .await
            .expect("open");
        let handle = file.durable_handle().expect("durable");
        relay.sever();
        let started = Instant::now();
        let second = other.open("batch.txt", &rw()).await.expect("open by another client");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "no wait for a lost connection"
        );
        let client = fixture.client(config.clone()).await;
        let tree = tree_of(&client, None).await;
        let error = tree.reconnect(&handle).await.expect_err("broken");
        assert_eq!(error.status(), Some(NtStatus::OBJECT_NAME_NOT_FOUND), "{dialect:?}");
        second.close().await.expect("close");

        if !dialect.is_smb3() {
            continue;
        }
        // A lease keeps read and handle caching: the handle stays durable, without write caching.
        let (tree, relay) = severable_tree(&fixture, config.clone()).await;
        let file = tree
            .open("leased.txt", &rw().create(true).lease(LeaseState::RWH).durable(true))
            .await
            .expect("open");
        let handle = file.durable_handle().expect("durable");
        relay.sever();
        let second = other.open("leased.txt", &rw()).await.expect("open by another client");
        let (tree, relay) = severable_tree(&fixture, config.clone()).await;
        let file = reconnect(&tree, &handle).await.expect("reconnect");
        assert_eq!(file.caching().lease_state(), LeaseState::RH);
        let handle = file.durable_handle().expect("still durable");
        relay.sever();

        // Writing breaks the rest of the lease: the open closes, now or once the server sees the connection gone.
        second.write_all_at(0, b"changed").await.expect("write");
        let client = fixture.client(config).await;
        let tree = tree_of(&client, None).await;
        let error = tree.reconnect(&handle).await.expect_err("broken");
        assert_eq!(error.status(), Some(NtStatus::OBJECT_NAME_NOT_FOUND));
        second.close().await.expect("close");
    }
}
