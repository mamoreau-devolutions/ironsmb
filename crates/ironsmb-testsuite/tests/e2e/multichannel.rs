//! Multichannel: more connections bound to one session ([MS-SMB2] 3.2.4.1.7, 3.2.5.3.3, 3.3.5.5).

use std::time::{Duration, Instant};

use ironsmb_server::{Dialect, ServerConfig};
use ironsmb_tokio::pdu::NtStatus;
use ironsmb_tokio::pdu::oplock::LeaseState;
use ironsmb_tokio::{Caching, ClientConfig, EncryptionMode, Error, OpenOptions, Session};

use crate::common::{Fixture, SHARE, credentials, pattern};

async fn session(fixture: &Fixture, config: ClientConfig) -> Session {
    fixture
        .client(config)
        .await
        .authenticate(&credentials())
        .await
        .expect("authenticate")
}

/// Waits until the client noticed the channels it lost.
async fn wait_for_channels(session: &Session, count: usize) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while session.channel_count() != count {
        assert!(
            Instant::now() < deadline,
            "{} channels, not {count}",
            session.channel_count()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn channels_carry_the_requests_of_a_session() {
    let cases = [
        (Dialect::SMB_3_0, EncryptionMode::Disabled),
        (Dialect::SMB_3_0_2, EncryptionMode::Disabled),
        (Dialect::SMB_3_1_1, EncryptionMode::Disabled),
        (Dialect::SMB_3_1_1, EncryptionMode::Required),
    ];
    for (dialect, encryption) in cases {
        let fixture = Fixture::start().await;
        let config = ClientConfig {
            encryption,
            ..ClientConfig::default().with_dialect_range(dialect, dialect)
        };
        let (primary, relay) = fixture.severable_client(config).await;
        let session = primary.authenticate(&credentials()).await.expect("authenticate");
        assert!(primary.connection_info().supports_multichannel(), "{dialect:?}");

        let interfaces = session.network_interfaces().await.expect("interfaces");
        assert_eq!(interfaces.len(), 1);
        assert_eq!(interfaces[0].address, fixture.addr(), "{dialect:?}");
        session.add_channel(interfaces[0].address).await.expect("add a channel");
        assert_eq!(session.channel_count(), 2);

        // Requests take turns on the channels, each signed with its own key (or encrypted).
        let tree = session.tree_connect(SHARE).await.expect("tree connect");
        for i in 0..8u8 {
            let data = pattern(10_000 + usize::from(i), i);
            tree.write_file(&format!("file{i}.bin"), &data).await.expect("write");
            assert_eq!(tree.read_file(&format!("file{i}.bin")).await.expect("read"), data);
        }

        // The first connection goes: the session goes on over the other one.
        relay.sever();
        wait_for_channels(&session, 1).await;
        assert_eq!(tree.list_directory("").await.expect("list").len(), 8, "{dialect:?}");
        tree.write_file("after.txt", b"still here").await.expect("write");
        assert_eq!(
            std::fs::read(fixture.path("after.txt")).expect("on disk"),
            b"still here"
        );
    }
}

#[tokio::test]
async fn parallel_requests_spread_over_channels() {
    let fixture = Fixture::start().await;
    let session = session(&fixture, ClientConfig::default()).await;
    for _ in 0..3 {
        session.add_channel(fixture.addr()).await.expect("add a channel");
    }
    assert_eq!(session.channel_count(), 4);
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    let tasks: Vec<_> = (0..32u8)
        .map(|i| {
            let tree = tree.clone();
            tokio::spawn(async move {
                let data = pattern(200_000, i);
                let name = format!("parallel{i}.bin");
                tree.write_file(&name, &data).await.expect("write");
                assert_eq!(tree.read_file(&name).await.expect("read"), data);
            })
        })
        .collect();
    for task in tasks {
        task.await.expect("task");
    }
}

#[tokio::test]
async fn opens_survive_the_loss_of_their_channel() {
    let fixture = Fixture::start().await;
    let config = ClientConfig::default();
    let (primary, relay) = fixture.severable_client(config.clone()).await;
    let session = primary.authenticate(&credentials()).await.expect("authenticate");
    session.add_channel(fixture.addr()).await.expect("add a channel");
    let tree = session.tree_connect(SHARE).await.expect("tree connect");

    // Opens, a lease and a lock taken through both channels.
    let rw = OpenOptions::new().read(true).write(true).create(true);
    let mut files = Vec::new();
    for i in 0..4 {
        let file = tree
            .open(&format!("held{i}.txt"), &rw.clone().lease(LeaseState::RWH))
            .await
            .expect("open");
        file.write_all_at(0, b"0123456789").await.expect("write");
        file.lock(0, 4, true).await.expect("lock");
        files.push(file);
    }
    let mut breaks = primary.breaks();

    relay.sever();
    wait_for_channels(&session, 1).await;

    let other = fixture.tree(ClientConfig::default()).await;
    for (i, file) in files.iter().enumerate() {
        let name = format!("held{i}.txt");
        // The locks are still held, and the handles still work.
        let probe = other.open(&name, &OpenOptions::new().read(true).write(true)).await;
        let started = Instant::now();
        let probe = probe.expect("open by another client");
        assert!(started.elapsed() < Duration::from_secs(5), "the break was acknowledged");
        assert!(
            !probe.try_lock(0, 4, true).await.expect("try lock"),
            "{name}: lock kept"
        );
        file.write_all_at(4, b"XY").await.expect("write through the handle");
        assert_eq!(file.read_at(0, 10).await.expect("read"), b"0123XY6789");
        // The lease broke over the remaining channel, which acknowledged it.
        assert_eq!(file.caching().lease_state(), LeaseState::RH, "{name}");
        probe.close().await.expect("close");
    }
    let broke = tokio::time::timeout(Duration::from_secs(1), breaks.recv()).await;
    assert!(broke.is_ok(), "break events reach the session's subscribers");
    for file in files {
        file.close().await.expect("close");
    }
}

#[tokio::test]
async fn binding_rules() {
    // Without multichannel on the server, or before SMB 3.0, there is nothing to bind.
    let fixture = Fixture::with_config(|config| ServerConfig {
        multichannel: false,
        ..config
    })
    .await;
    let session = session(&fixture, ClientConfig::default()).await;
    let error = session.add_channel(fixture.addr()).await.expect_err("disabled");
    assert!(matches!(error, Error::InvalidInput(_)), "{error}");
    assert_eq!(
        session.network_interfaces().await.expect_err("disabled").status(),
        Some(NtStatus::INVALID_DEVICE_REQUEST)
    );

    let fixture = Fixture::start().await;
    let smb21 = ClientConfig::default().with_dialect_range(Dialect::SMB_2_1, Dialect::SMB_2_1);
    let session = self::session(&fixture, smb21).await;
    assert!(matches!(
        session.add_channel(fixture.addr()).await,
        Err(Error::InvalidInput(_))
    ));

    // A channel negotiates with the session's configuration: another ClientGuid does not do.
    let config = ClientConfig::default();
    let session = self::session(&fixture, config.clone()).await;
    let stranger = fixture.client(ClientConfig::default()).await;
    assert!(matches!(session.bind(&stranger).await, Err(Error::InvalidInput(_))));

    // A connection binds once.
    let channel = fixture.client(config).await;
    session.bind(&channel).await.expect("bind");
    let error = session.bind(&channel).await.expect_err("bound already");
    assert_eq!(error.status(), Some(NtStatus::REQUEST_NOT_ACCEPTED));
    assert_eq!(session.channel_count(), 2);

    // Logging off on one channel ends the session on all of them.
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    session.logoff().await.expect("logoff");
    let error = tree.list_directory("").await.expect_err("logged off");
    assert_eq!(error.status(), Some(NtStatus::USER_SESSION_DELETED));
}

#[tokio::test]
async fn breaks_reach_the_session_on_any_channel() {
    let fixture = Fixture::start().await;
    let session = session(&fixture, ClientConfig::default()).await;
    let channel = session.add_channel(fixture.addr()).await.expect("add a channel");
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    let other = fixture.tree(ClientConfig::default()).await;
    let mut breaks = channel.breaks();
    // CREATEs alternate between the channels: break each open, wherever it was made.
    for i in 0..4 {
        let name = format!("cached{i}.txt");
        let file = tree
            .open(
                &name,
                &OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .lease(LeaseState::RWH),
            )
            .await
            .expect("open");
        assert_eq!(file.caching().lease_state(), LeaseState::RWH);
        let started = Instant::now();
        let second = other.open(&name, &OpenOptions::new().read(true)).await.expect("open");
        assert!(started.elapsed() < Duration::from_secs(5), "acknowledged");
        assert!(matches!(file.caching(), Caching::Lease { state, .. } if state == LeaseState::RH));
        tokio::time::timeout(Duration::from_secs(1), breaks.recv())
            .await
            .expect("break event")
            .expect("break");
        second.close().await.expect("close");
        file.close().await.expect("close");
    }
}
