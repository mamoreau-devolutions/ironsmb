//! Oplocks and leases: grants, breaks and their acknowledgments ([MS-SMB2] 3.2.5.19, 3.3.4.6, 3.3.4.7,
//! 3.3.5.22).

use std::time::{Duration, Instant};

use ironsmb_server::Dialect;
use ironsmb_tokio::pdu::fscc::OplockLevel;
use ironsmb_tokio::pdu::oplock::LeaseState;
use ironsmb_tokio::{Break, Caching, Client, ClientConfig, EncryptionMode, File, OpenOptions, Tree};
use tokio::sync::broadcast;

use crate::common::{Fixture, SHARE, credentials};

async fn connect(fixture: &Fixture, config: ClientConfig) -> (Client, Tree) {
    let client = fixture.client(config).await;
    let session = client.authenticate(&credentials()).await.expect("authenticate");
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    (client, tree)
}

fn rw() -> OpenOptions {
    OpenOptions::new().read(true).write(true)
}

async fn next_break(breaks: &mut broadcast::Receiver<Break>) -> Break {
    tokio::time::timeout(Duration::from_secs(5), breaks.recv())
        .await
        .expect("break in time")
        .expect("break")
}

fn lease_state(file: &File) -> LeaseState {
    match file.caching() {
        Caching::Lease { state, .. } => state,
        other => panic!("not a lease: {other:?}"),
    }
}

#[tokio::test]
async fn lease_breaks_between_connections() {
    let dialects = [
        Dialect::SMB_2_1,
        Dialect::SMB_3_0,
        Dialect::SMB_3_0_2,
        Dialect::SMB_3_1_1,
    ];
    for dialect in dialects {
        for encryption in [EncryptionMode::Disabled, EncryptionMode::Required] {
            if encryption == EncryptionMode::Required && !dialect.is_smb3() {
                continue;
            }
            let fixture = Fixture::start().await;
            let config = ClientConfig {
                encryption,
                ..ClientConfig::default().with_dialect_range(dialect, dialect)
            };
            let (holder_client, holder) = connect(&fixture, config.clone()).await;
            let (_, other) = connect(&fixture, config).await;
            holder.write_file("leased.txt", b"cached").await.expect("write");
            let mut breaks = holder_client.breaks();

            let cached = holder
                .open("leased.txt", &rw().lease(LeaseState::RWH))
                .await
                .expect("open with a lease");
            assert_eq!(lease_state(&cached), LeaseState::RWH, "{dialect:?}");

            // Another client's open waits until the lease loses write caching; the client acknowledges it.
            let started = Instant::now();
            let reader = other.open("leased.txt", &rw()).await.expect("second open");
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "acknowledged, not timed out"
            );
            let Break::Lease { current, new, .. } = next_break(&mut breaks).await else {
                panic!("lease break expected");
            };
            assert_eq!((current, new), (LeaseState::RWH, LeaseState::RH), "{dialect:?}");
            assert_eq!(lease_state(&cached), LeaseState::RH);

            // A write through the other open breaks read caching.
            reader.write_at(0, b"changed").await.expect("write");
            let Break::Lease { new, .. } = next_break(&mut breaks).await else {
                panic!("lease break expected");
            };
            assert_eq!(new, LeaseState::empty());
            assert_eq!(lease_state(&cached), LeaseState::empty());

            reader.close().await.expect("close");
            cached.close().await.expect("close");
        }
    }
}

#[tokio::test]
async fn opens_with_one_lease_key_share_it() {
    let fixture = Fixture::start().await;
    let (client, tree) = connect(&fixture, ClientConfig::default()).await;
    tree.write_file("shared.txt", b"x").await.expect("write");
    let mut breaks = client.breaks();
    let options = rw().lease(LeaseState::RWH);
    let first = tree.open("shared.txt", &options).await.expect("open");
    let second = tree.open("shared.txt", &options).await.expect("open again");
    assert_eq!(lease_state(&first), LeaseState::RWH);
    assert_eq!(lease_state(&second), LeaseState::RWH);
    second.write_at(0, b"y").await.expect("write");
    assert!(breaks.try_recv().is_err(), "no break within one lease");

    // A different key on the same client is another owner: its lease starts without write caching.
    let third = tree
        .open("shared.txt", &rw().lease(LeaseState::RWH))
        .await
        .expect("open with another key");
    assert_eq!(lease_state(&third), LeaseState::RH);
    assert!(matches!(
        next_break(&mut breaks).await,
        Break::Lease {
            new: LeaseState::RH,
            ..
        }
    ));
    assert_eq!(
        lease_state(&first),
        LeaseState::RH,
        "both opens of the lease follow the break"
    );
    assert_eq!(lease_state(&second), LeaseState::RH);
}

#[tokio::test]
async fn batch_oplock_breaks_to_level_ii_then_none() {
    for dialect in [Dialect::SMB_2_0_2, Dialect::SMB_3_1_1] {
        let fixture = Fixture::start().await;
        let config = ClientConfig::default().with_dialect_range(dialect, dialect);
        let (holder_client, holder) = connect(&fixture, config.clone()).await;
        let (_, other) = connect(&fixture, config).await;
        holder.write_file("oplocked.txt", b"x").await.expect("write");
        let mut breaks = holder_client.breaks();

        let cached = holder
            .open("oplocked.txt", &rw().oplock(OplockLevel::BATCH))
            .await
            .expect("open with an oplock");
        assert_eq!(cached.caching(), Caching::Oplock(OplockLevel::BATCH), "{dialect:?}");

        let second = other
            .open("oplocked.txt", &rw().oplock(OplockLevel::BATCH))
            .await
            .expect("second open");
        assert_eq!(
            second.caching(),
            Caching::Oplock(OplockLevel::II),
            "shared files get level II"
        );
        assert!(matches!(
            next_break(&mut breaks).await,
            Break::Oplock {
                new_level: OplockLevel::II,
                ..
            }
        ));
        assert_eq!(cached.caching(), Caching::Oplock(OplockLevel::II));

        // A write breaks level II to none, without acknowledgment.
        second.write_at(0, b"y").await.expect("write");
        assert!(matches!(
            next_break(&mut breaks).await,
            Break::Oplock {
                new_level: OplockLevel::NONE,
                ..
            }
        ));
        assert_eq!(cached.caching(), Caching::None);
    }
}

#[tokio::test]
async fn closing_the_holder_releases_a_waiting_open() {
    let fixture = Fixture::start().await;
    let (_, holder) = connect(&fixture, ClientConfig::default()).await;
    let (_, other) = connect(&fixture, ClientConfig::default()).await;
    holder.write_file("closed.txt", b"x").await.expect("write");
    let cached = holder
        .open("closed.txt", &rw().oplock(OplockLevel::EXCLUSIVE))
        .await
        .expect("open");
    let opening = tokio::spawn(async move { other.open("closed.txt", &rw()).await.map(|_| ()) });
    cached.close().await.expect("close");
    tokio::time::timeout(Duration::from_secs(5), opening)
        .await
        .expect("in time")
        .expect("task")
        .expect("open");
}

#[tokio::test]
async fn leases_fall_back_to_oplocks_on_2_0_2_and_without_server_support() {
    let fixture = Fixture::start().await;
    let config = ClientConfig::default().with_dialect_range(Dialect::SMB_2_0_2, Dialect::SMB_2_0_2);
    let (_, tree) = connect(&fixture, config).await;
    tree.write_file("old.txt", b"x").await.expect("write");
    let options = rw().oplock(OplockLevel::EXCLUSIVE).lease(LeaseState::RWH);
    let file = tree.open("old.txt", &options).await.expect("open");
    assert_eq!(file.caching(), Caching::Oplock(OplockLevel::EXCLUSIVE));

    let no_leases = Fixture::with_config(|mut config| {
        config.leasing = false;
        config
    })
    .await;
    let (_, tree) = connect(&no_leases, ClientConfig::default()).await;
    tree.write_file("plain.txt", b"x").await.expect("write");
    let file = tree
        .open("plain.txt", &rw().lease(LeaseState::RWH))
        .await
        .expect("open");
    assert_eq!(file.caching(), Caching::None);
}
