//! Session expiry and reauthentication ([MS-SMB2] 3.2.4.2.3.1, 3.3.5.5.2).

use std::time::Duration;

use ironsmb_server::{Dialect, User};
use ironsmb_tokio::{ClientConfig, EncryptionMode, OpenOptions};

use crate::common::{Fixture, PASSWORD, USER, credentials_for, pattern};

const LIFETIME: Duration = Duration::from_millis(300);

async fn expiring() -> Fixture {
    Fixture::with_config(|mut config| {
        config.session_lifetime = Some(LIFETIME);
        config
    })
    .await
}

async fn wait_for_expiry() {
    tokio::time::sleep(LIFETIME + Duration::from_millis(150)).await;
}

#[tokio::test]
async fn expired_session_reauthenticates_on_every_dialect() {
    let fixture = expiring().await;
    for dialect in Dialect::ALL {
        let tree = fixture
            .tree(ClientConfig::default().with_dialect_range(dialect, dialect))
            .await;
        let name = format!("file-{:04x}.bin", dialect.0);
        let data = pattern(100_000, 3);
        tree.write_file(&name, &data).await.expect("write");
        assert_eq!(tree.session().reauthentications(), 0);

        wait_for_expiry().await;
        assert_eq!(
            tree.read_file(&name).await.expect("read after expiry"),
            data,
            "{dialect:?}"
        );
        assert_eq!(tree.session().reauthentications(), 1, "{dialect:?}");

        // The keys did not change: signed and encrypted traffic keeps working.
        tree.write_file(&name, b"again")
            .await
            .expect("write after reauthentication");
        assert_eq!(tree.read_file(&name).await.expect("read"), b"again");
    }
}

#[tokio::test]
async fn reauthentication_keeps_encryption_and_signing() {
    let fixture = Fixture::with_config(|mut config| {
        config.session_lifetime = Some(LIFETIME);
        config.require_signing = true;
        config
    })
    .await;
    for dialect in [Dialect::SMB_3_0, Dialect::SMB_3_0_2, Dialect::SMB_3_1_1] {
        let config = ClientConfig {
            encryption: EncryptionMode::Required,
            ..ClientConfig::default().with_dialect_range(dialect, dialect)
        };
        let tree = fixture.tree(config).await;
        assert!(tree.session().is_encrypted());
        tree.write_file("secret.txt", b"classified").await.expect("write");
        tree.session()
            .reauthenticate()
            .await
            .expect("explicit reauthentication");
        assert_eq!(tree.session().reauthentications(), 1);
        wait_for_expiry().await;
        assert_eq!(tree.read_file("secret.txt").await.expect("read"), b"classified");
        assert_eq!(tree.session().reauthentications(), 2);
    }
}

#[tokio::test]
async fn concurrent_requests_reauthenticate_once() {
    let fixture = expiring().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.write_file("shared.bin", &pattern(10_000, 1)).await.expect("write");
    wait_for_expiry().await;

    let tasks: Vec<_> = (0..16)
        .map(|_| {
            let tree = tree.clone();
            tokio::spawn(async move { tree.read_file("shared.bin").await })
        })
        .collect();
    for task in tasks {
        assert_eq!(task.await.expect("join").expect("read").len(), 10_000);
    }
    assert_eq!(tree.session().reauthentications(), 1);
}

#[tokio::test]
async fn expired_session_still_closes_handles() {
    let fixture = expiring().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.write_file("open.txt", b"x").await.expect("write");
    let file = tree
        .open("open.txt", &OpenOptions::new().read(true))
        .await
        .expect("open");
    wait_for_expiry().await;
    // CLOSE is allowed on an expired session, so no reauthentication happens.
    file.close().await.expect("close");
    assert_eq!(tree.session().reauthentications(), 0);
}

#[tokio::test]
async fn reauthentication_with_new_credentials() {
    let fixture = Fixture::with_config(|config| config.with_user(User::new("bob", "Builder-2026"))).await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let session = tree.session().clone();

    // A wrong password fails the reauthentication, and the server tears the session down.
    let error = session
        .reauthenticate_with(&credentials_for(USER, "not-the-password"))
        .await
        .expect_err("wrong password");
    assert!(error.to_string().contains("LOGON_FAILURE"), "{error}");
    let error = tree.read_file("anything").await.expect_err("session is gone");
    assert!(error.to_string().contains("USER_SESSION_DELETED"), "{error}");

    // Another user cannot take over a session.
    let tree = fixture.tree(ClientConfig::default()).await;
    let error = tree
        .session()
        .reauthenticate_with(&credentials_for("bob", "Builder-2026"))
        .await
        .expect_err("another user");
    assert!(error.to_string().contains("ACCESS_DENIED"), "{error}");

    // The same user with (possibly new) credentials succeeds.
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.session()
        .reauthenticate_with(&credentials_for(USER, PASSWORD))
        .await
        .expect("same user");
    tree.write_file("ok.txt", b"ok").await.expect("write");
}
