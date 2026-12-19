//! Byte-range locks and CANCEL ([MS-SMB2] 3.3.5.14, 3.3.5.16).

use std::time::Duration;

use ironsmb_tokio::pdu::NtStatus;
use ironsmb_tokio::{ClientConfig, Error, File, OpenOptions, Tree};

use crate::common::Fixture;

async fn open_rw(tree: &Tree, path: &str) -> File {
    tree.open(path, &OpenOptions::new().read(true).write(true).create(true))
        .await
        .expect("open")
}

fn status_of(error: &Error) -> Option<NtStatus> {
    match error {
        Error::Status { status, .. } => Some(*status),
        _ => None,
    }
}

#[tokio::test]
async fn conflicting_locks_between_connections() {
    let fixture = Fixture::start().await;
    let first = fixture.tree(ClientConfig::default()).await;
    let second = fixture.tree(ClientConfig::default()).await;
    first.write_file("locked.bin", &[7u8; 1000]).await.expect("write");
    let a = open_rw(&first, "locked.bin").await;
    let b = open_rw(&second, "locked.bin").await;

    a.lock(0, 100, true).await.expect("exclusive lock");
    assert!(
        !b.try_lock(50, 10, false).await.expect("try lock"),
        "overlaps the exclusive lock"
    );
    assert!(b.try_lock(100, 100, false).await.expect("try lock"), "next to it");
    assert!(
        a.try_lock(150, 10, false).await.expect("try lock"),
        "shared over shared"
    );
    assert!(
        !a.try_lock(150, 1, true).await.expect("try lock"),
        "exclusive over shared"
    );

    // Reads and writes respect the locks.
    let error = b
        .read_at(10, 10)
        .await
        .expect_err("read in a range locked by another open");
    assert_eq!(status_of(&error), Some(NtStatus::FILE_LOCK_CONFLICT));
    assert_eq!(b.read_at(500, 10).await.expect("read elsewhere").len(), 10);
    assert_eq!(a.read_at(10, 10).await.expect("owner reads").len(), 10);
    a.write_at(10, b"mine").await.expect("owner writes");
    let error = a.write_at(150, b"x").await.expect_err("write in a shared range");
    assert_eq!(status_of(&error), Some(NtStatus::FILE_LOCK_CONFLICT));

    let error = b.unlock(0, 100).await.expect_err("not b's lock");
    assert_eq!(status_of(&error), Some(NtStatus::RANGE_NOT_LOCKED));
    a.unlock(0, 100).await.expect("unlock");
    assert!(b.try_lock(0, 100, false).await.expect("try lock"));

    // Closing a handle releases its locks.
    b.close().await.expect("close");
    assert!(
        a.try_lock(0, 200, true).await.is_ok_and(|granted| !granted),
        "a's own shared lock remains"
    );
    a.unlock(150, 10).await.expect("unlock shared");
    assert!(a.try_lock(0, 200, true).await.expect("try lock"));
    a.close().await.expect("close");
}

#[tokio::test]
async fn several_ranges_are_taken_together() {
    use ironsmb_tokio::pdu::{LockElement, LockFlags};

    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let a = open_rw(&tree, "multi.bin").await;
    let b = open_rw(&tree, "multi.bin").await;
    a.lock(20, 10, true).await.expect("lock");

    let element = |offset| LockElement {
        offset,
        length: 5,
        flags: LockFlags::EXCLUSIVE_LOCK | LockFlags::FAIL_IMMEDIATELY,
    };
    let error = b
        .lock_ranges(&[element(0), element(22)])
        .await
        .expect_err("the second range conflicts");
    assert_eq!(status_of(&error), Some(NtStatus::LOCK_NOT_GRANTED));
    assert!(
        b.try_lock(0, 5, true).await.expect("try lock"),
        "the first range was rolled back"
    );

    // Several locks must all fail immediately.
    let blocking = LockElement {
        offset: 100,
        length: 1,
        flags: LockFlags::SHARED_LOCK,
    };
    let error = b.lock_ranges(&[blocking, blocking]).await.expect_err("invalid");
    assert_eq!(status_of(&error), Some(NtStatus::INVALID_PARAMETER));
}

#[tokio::test]
async fn blocked_lock_is_granted_on_release() {
    let fixture = Fixture::start().await;
    let first = fixture.tree(ClientConfig::default()).await;
    let second = fixture.tree(ClientConfig::default()).await;
    let a = open_rw(&first, "wait.bin").await;
    let b = open_rw(&second, "wait.bin").await;
    a.lock(0, 10, true).await.expect("lock");

    let waiter = tokio::spawn(async move { b.lock(5, 10, true).await.map(|()| b) });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!waiter.is_finished(), "the lock must wait");

    // Other requests on the waiting connection keep flowing.
    second.metadata("wait.bin").await.expect("metadata while a lock waits");

    a.unlock(0, 10).await.expect("unlock");
    let b = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .expect("granted after the release")
        .expect("join")
        .expect("lock");
    assert!(!a.try_lock(0, 10, false).await.expect("try lock"), "b holds it now");
    b.unlock(5, 10).await.expect("unlock");
}

#[tokio::test]
async fn blocked_lock_is_granted_when_the_owner_disconnects() {
    let fixture = Fixture::start().await;
    let first = fixture.tree(ClientConfig::default()).await;
    let second = fixture.tree(ClientConfig::default()).await;
    let a = open_rw(&first, "gone.bin").await;
    let b = open_rw(&second, "gone.bin").await;
    a.lock(0, 10, false).await.expect("shared lock");

    let waiter = tokio::spawn(async move { b.lock(0, 1, true).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!waiter.is_finished());
    drop(a);
    first.disconnect().await.expect("tree disconnect");
    tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .expect("granted after the tree disconnect")
        .expect("join")
        .expect("lock");
}

#[tokio::test]
async fn dropping_a_blocked_lock_cancels_it() {
    for config in [
        ClientConfig::default(),
        ClientConfig {
            encryption: ironsmb_tokio::EncryptionMode::Required,
            ..ClientConfig::default()
        },
    ] {
        let fixture = Fixture::start().await;
        let first = fixture.tree(config.clone()).await;
        let second = fixture.tree(config.clone()).await;
        let a = open_rw(&first, "cancel.bin").await;
        let b = open_rw(&second, "cancel.bin").await;
        a.lock(0, 10, true).await.expect("lock");

        // The timeout drops the request future, which sends CANCEL.
        let result = tokio::time::timeout(Duration::from_millis(200), b.lock(0, 10, true)).await;
        assert!(result.is_err(), "still waiting when the timeout fires");
        // Let the CANCEL reach the server, then check that the cancelled lock was not granted later.
        tokio::time::sleep(Duration::from_millis(100)).await;
        a.unlock(0, 10).await.expect("unlock");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            a.try_lock(0, 10, true).await.expect("try lock"),
            "the cancelled lock was not granted"
        );
        assert!(!b.try_lock(0, 10, false).await.expect("try lock"));
        second
            .metadata("cancel.bin")
            .await
            .expect("the connection is still usable");
    }
}

#[tokio::test]
async fn request_timeout_cancels_a_blocked_lock() {
    let fixture = Fixture::start().await;
    let first = fixture.tree(ClientConfig::default()).await;
    let second = fixture.tree(ClientConfig::default()).await;
    let a = open_rw(&first, "timeout.bin").await;
    let b = open_rw(&second, "timeout.bin").await;
    a.lock(0, 10, true).await.expect("lock");

    second
        .session()
        .client()
        .set_request_timeout(Some(Duration::from_millis(200)));
    let error = b.lock(0, 10, true).await.expect_err("times out");
    assert!(matches!(error, Error::Timeout), "{error}");
    second.session().client().set_request_timeout(None);
    tokio::time::sleep(Duration::from_millis(100)).await;
    a.unlock(0, 10).await.expect("unlock");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        a.try_lock(0, 10, true).await.expect("try lock"),
        "the timed-out lock was cancelled"
    );
}
