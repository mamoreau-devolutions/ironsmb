//! The client against the in-process test server.

use ironsmb_server::{Cipher, Dialect, Share, SigningAlgorithm, User};
use ironsmb_tokio::pdu::fscc::{FileAllInformation, FileInformationClass, InfoType};
use ironsmb_tokio::pdu::{NtStatus, ReadCursor};
use ironsmb_tokio::{Client, ClientConfig, EncryptionMode, OpenOptions, Tree};

use crate::common::{Fixture, PASSWORD, SHARE, USER, credentials, credentials_for, pattern};

fn config_for(dialect: Dialect) -> ClientConfig {
    ClientConfig::default().with_dialect_range(dialect, dialect)
}

/// Writes, reads back, lists, stats and deletes a file and a directory.
async fn exercise(fixture: &Fixture, tree: &Tree) {
    let data = pattern(300_000, 7);
    tree.create_directory("dir").await.expect("mkdir");
    tree.write_file("dir/file.bin", &data).await.expect("write");
    assert_eq!(std::fs::read(fixture.path("dir/file.bin")).expect("local read"), data);
    assert_eq!(tree.read_file("dir\\file.bin").await.expect("read"), data);

    let metadata = tree.metadata("dir/file.bin").await.expect("metadata");
    assert_eq!(metadata.len(), data.len() as u64);
    assert!(!metadata.is_dir());
    assert!(tree.metadata("dir").await.expect("dir metadata").is_dir());

    let names: Vec<String> = tree
        .list_directory("dir")
        .await
        .expect("list")
        .into_iter()
        .map(|e| e.file_name)
        .collect();
    assert_eq!(names, ["file.bin"]);

    tree.remove_file("dir/file.bin").await.expect("rm");
    tree.remove_directory("dir").await.expect("rmdir");
    assert!(!fixture.path("dir").exists());
}

async fn dialect_round_trip(dialect: Dialect) {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(config_for(dialect)).await;
    assert_eq!(tree.session().client().dialect(), dialect);
    exercise(&fixture, &tree).await;
    tree.disconnect().await.expect("tree disconnect");
    fixture.shutdown().await;
}

#[tokio::test]
async fn smb_2_0_2() {
    dialect_round_trip(Dialect::SMB_2_0_2).await;
}

#[tokio::test]
async fn smb_2_1() {
    dialect_round_trip(Dialect::SMB_2_1).await;
}

#[tokio::test]
async fn smb_3_0() {
    dialect_round_trip(Dialect::SMB_3_0).await;
}

#[tokio::test]
async fn smb_3_0_2() {
    dialect_round_trip(Dialect::SMB_3_0_2).await;
}

#[tokio::test]
async fn smb_3_1_1() {
    dialect_round_trip(Dialect::SMB_3_1_1).await;
}

#[tokio::test]
async fn highest_common_dialect_is_selected() {
    let fixture = Fixture::with_config(|c| c.with_dialect_range(Dialect::SMB_2_1, Dialect::SMB_3_0_2)).await;
    let client = fixture.client(ClientConfig::default()).await;
    assert_eq!(client.dialect(), Dialect::SMB_3_0_2);
}

#[tokio::test]
async fn no_common_dialect() {
    let fixture = Fixture::with_config(|c| c.with_dialect_range(Dialect::SMB_3_0, Dialect::SMB_3_1_1)).await;
    let error = Client::connect(
        fixture.addr(),
        "localhost",
        ClientConfig::default().with_dialect_range(Dialect::SMB_2_0_2, Dialect::SMB_2_1),
    )
    .await
    .expect_err("negotiation must fail");
    assert_eq!(error.status(), Some(NtStatus::NOT_SUPPORTED), "{error}");
}

#[tokio::test]
async fn signing_algorithms() {
    for algorithm in [
        SigningAlgorithm::AesGmac,
        SigningAlgorithm::AesCmac,
        SigningAlgorithm::HmacSha256,
    ] {
        let fixture = Fixture::with_config(|mut c| {
            c.signing_algorithms = vec![algorithm];
            c.require_signing = true;
            c
        })
        .await;
        let config = ClientConfig {
            encryption: EncryptionMode::Disabled,
            ..config_for(Dialect::SMB_3_1_1)
        };
        let tree = fixture.tree(config).await;
        assert_eq!(tree.session().client().connection_info().signing_algorithm, algorithm);
        assert!(tree.session().info().signing_required);
        exercise(&fixture, &tree).await;
    }
}

#[tokio::test]
async fn signing_required_by_server_on_every_dialect() {
    for dialect in Dialect::ALL {
        let fixture = Fixture::with_config(|mut c| {
            c.require_signing = true;
            c
        })
        .await;
        let config = ClientConfig {
            encryption: EncryptionMode::Disabled,
            ..config_for(dialect)
        };
        let tree = fixture.tree(config).await;
        assert!(tree.session().info().signing_required, "{dialect}");
        exercise(&fixture, &tree).await;
    }
}

#[tokio::test]
async fn ciphers_3_1_1() {
    for cipher in [
        Cipher::Aes128Gcm,
        Cipher::Aes128Ccm,
        Cipher::Aes256Gcm,
        Cipher::Aes256Ccm,
    ] {
        let fixture = Fixture::with_config(|mut c| {
            c.ciphers = vec![cipher];
            c
        })
        .await;
        let config = ClientConfig {
            encryption: EncryptionMode::Required,
            ..config_for(Dialect::SMB_3_1_1)
        };
        let tree = fixture.tree(config).await;
        assert_eq!(tree.session().client().connection_info().cipher, Some(cipher));
        assert!(tree.session().is_encrypted(), "{cipher:?}");
        exercise(&fixture, &tree).await;
    }
}

#[tokio::test]
async fn encryption_3_0_and_3_0_2() {
    for dialect in [Dialect::SMB_3_0, Dialect::SMB_3_0_2] {
        let fixture = Fixture::start().await;
        let config = ClientConfig {
            encryption: EncryptionMode::Required,
            ..config_for(dialect)
        };
        let tree = fixture.tree(config).await;
        assert_eq!(
            tree.session().client().connection_info().cipher,
            Some(Cipher::Aes128Ccm)
        );
        assert!(tree.is_encrypted());
        exercise(&fixture, &tree).await;
    }
}

#[tokio::test]
async fn server_encrypts_sessions() {
    let fixture = Fixture::with_config(|mut c| {
        c.encrypt_sessions = true;
        c
    })
    .await;
    let tree = fixture.tree(ClientConfig::default()).await;
    assert!(tree.session().is_encrypted());
    exercise(&fixture, &tree).await;
}

#[tokio::test]
async fn server_encryption_rejects_smb2() {
    let fixture = Fixture::with_config(|mut c| {
        c.encrypt_sessions = true;
        c
    })
    .await;
    let client = fixture.client(config_for(Dialect::SMB_2_1)).await;
    let error = client.authenticate(&credentials()).await.expect_err("must fail");
    assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED), "{error}");
}

#[tokio::test]
async fn encrypted_share() {
    let fixture = Fixture::with_config(|mut c| {
        let path = c.shares[0].path.clone();
        c.shares.push(Share::new("secret", path).encrypted());
        c
    })
    .await;
    let session = fixture.session(ClientConfig::default()).await;
    assert!(!session.is_encrypted());
    let plain = session.tree_connect(SHARE).await.expect("plain share");
    assert!(!plain.is_encrypted());
    let secret = session.tree_connect("secret").await.expect("encrypted share");
    assert!(secret.is_encrypted());
    exercise(&fixture, &secret).await;
    exercise(&fixture, &plain).await;
}

#[tokio::test]
async fn encrypted_share_needs_smb3() {
    let fixture = Fixture::with_config(|mut c| {
        c.shares[0].encrypt = true;
        c
    })
    .await;
    let session = fixture.session(config_for(Dialect::SMB_2_1)).await;
    let error = session.tree_connect(SHARE).await.expect_err("must fail");
    assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED), "{error}");
}

#[tokio::test]
async fn large_file_multi_credit() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let data = pattern(24 * 1024 * 1024 + 12_345, 3);
    tree.write_file("big.bin", &data).await.expect("write");
    assert_eq!(
        std::fs::metadata(fixture.path("big.bin")).expect("stat").len(),
        data.len() as u64
    );
    let read = tree.read_file("big.bin").await.expect("read");
    assert!(read == data, "content mismatch");
}

#[tokio::test]
async fn large_file_without_large_mtu() {
    let fixture = Fixture::with_config(|mut c| {
        c.large_mtu = false;
        c
    })
    .await;
    let tree = fixture.tree(ClientConfig::default()).await;
    assert!(!tree.session().client().connection_info().supports_large_mtu());
    let data = pattern(1024 * 1024 + 17, 5);
    tree.write_file("medium.bin", &data).await.expect("write");
    assert!(tree.read_file("medium.bin").await.expect("read") == data);
}

#[tokio::test]
async fn large_directory_listing() {
    let fixture = Fixture::start().await;
    let count = 1500;
    std::fs::create_dir(fixture.path("many")).expect("mkdir");
    for i in 0..count {
        std::fs::write(fixture.path(&format!("many/file-with-a-longish-name-{i:05}.txt")), b"x").expect("write");
    }
    let tree = fixture.tree(ClientConfig::default()).await;
    let entries = tree.list_directory("many").await.expect("list");
    assert_eq!(entries.len(), count);
    assert!(entries.iter().all(|e| e.end_of_file == 1 && !e.is_directory()));

    let dir = tree
        .open("many", &OpenOptions::new().read(true).directory(true))
        .await
        .expect("open dir");
    let denied = tree
        .open("many", &OpenOptions::new().directory(true))
        .await
        .expect("open dir");
    let error = denied.list("*").await.expect_err("listing needs read access");
    assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED));
    let matching = dir.list("*-0001?.txt").await.expect("pattern");
    assert_eq!(matching.len(), 10);
    dir.close().await.expect("close");
}

#[tokio::test]
async fn file_operations() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;

    // Random access writes and reads.
    let file = tree
        .open("rw.bin", &OpenOptions::new().read(true).write(true).create(true))
        .await
        .expect("create");
    file.write_all_at(0, b"hello world").await.expect("write");
    file.write_all_at(6, b"there").await.expect("overwrite");
    assert_eq!(file.read_at(0, 100).await.expect("read"), b"hello there");
    assert_eq!(file.read_at(6, 3).await.expect("read middle"), b"the");
    assert!(file.read_at(1000, 10).await.expect("read past the end").is_empty());
    file.set_len(5).await.expect("truncate");
    assert_eq!(file.metadata().await.expect("metadata").len(), 5);
    file.flush().await.expect("flush");
    file.close().await.expect("close");
    assert_eq!(std::fs::read(fixture.path("rw.bin")).expect("local"), b"hello");

    // Rename, with and without replacement.
    tree.write_file("other.bin", b"other").await.expect("write");
    let collision = tree.rename("rw.bin", "other.bin", false).await.expect_err("collision");
    assert_eq!(collision.status(), Some(NtStatus::OBJECT_NAME_COLLISION));
    tree.rename("rw.bin", "other.bin", true).await.expect("replace");
    assert_eq!(tree.read_file("other.bin").await.expect("read"), b"hello");
    assert!(!tree.exists("rw.bin").await.expect("exists"));

    tree.create_directory_all("a/b/c").await.expect("mkdir -p");
    tree.rename("other.bin", "a/b/c/moved.bin", false).await.expect("move");
    assert_eq!(std::fs::read(fixture.path("a/b/c/moved.bin")).expect("local"), b"hello");
    tree.rename("a/b", "a/renamed", false).await.expect("rename dir");
    assert!(fixture.path("a/renamed/c/moved.bin").exists());

    // Deletion rules.
    let not_empty = tree.remove_directory("a").await.expect_err("not empty");
    assert_eq!(not_empty.status(), Some(NtStatus::DIRECTORY_NOT_EMPTY));
    let missing = tree.read_file("nope.txt").await.expect_err("missing");
    assert!(missing.is_not_found(), "{missing}");
    let missing_dir = tree.read_file("nope/file.txt").await.expect_err("missing parent");
    assert_eq!(missing_dir.status(), Some(NtStatus::OBJECT_PATH_NOT_FOUND));
    let exists = tree.create_directory("a").await.expect_err("exists");
    assert_eq!(exists.status(), Some(NtStatus::OBJECT_NAME_COLLISION));
    let is_dir = tree.read_file("a").await.expect_err("directory");
    assert_eq!(is_dir.status(), Some(NtStatus::FILE_IS_A_DIRECTORY));

    let file = tree
        .open("a/renamed/c/moved.bin", &OpenOptions::new().delete(true))
        .await
        .expect("open");
    file.set_delete_on_close(true).await.expect("mark for deletion");
    file.close().await.expect("close");
    assert!(!fixture.path("a/renamed/c/moved.bin").exists());

    let volume = tree.volume_size().await.expect("volume");
    assert!(volume.total_bytes() > volume.available_bytes());
}

#[tokio::test]
async fn query_info_classes() {
    let fixture = Fixture::start().await;
    std::fs::write(fixture.path("info.txt"), b"12345").expect("write");
    let tree = fixture.tree(ClientConfig::default()).await;
    let file = tree.open("info.txt", &OpenOptions::new()).await.expect("open");
    let all = file
        .query_info(InfoType::FILE, FileInformationClass::ALL.0, 4096)
        .await
        .expect("all information");
    let mut cursor = ReadCursor::new(&all);
    let info = FileAllInformation::decode(&mut cursor).expect("decode");
    assert_eq!(info.standard.end_of_file, 5);
    assert_eq!(info.name, "\\info.txt");
    let truncated = file.query_info(InfoType::FILE, FileInformationClass::ALL.0, 104).await;
    assert!(truncated.is_ok(), "variable-size classes are truncated: {truncated:?}");
    let too_small = file
        .query_info(InfoType::FILE, FileInformationClass::BASIC.0, 8)
        .await
        .expect_err("fixed-size class with a small buffer");
    assert_eq!(too_small.status(), Some(NtStatus::INFO_LENGTH_MISMATCH));
}

#[tokio::test]
async fn concurrent_requests() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..16u8 {
        let tree = tree.clone();
        tasks.spawn(async move {
            let name = format!("concurrent-{i}.bin");
            let data = pattern(200_000 + usize::from(i) * 1000, i);
            tree.write_file(&name, &data).await.expect("write");
            assert!(tree.read_file(&name).await.expect("read") == data);
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.expect("task");
    }
    assert_eq!(std::fs::read_dir(fixture.root()).expect("list").count(), 16);
}

#[tokio::test]
async fn wrong_password() {
    let fixture = Fixture::start().await;
    let client = fixture.client(ClientConfig::default()).await;
    let error = client
        .authenticate(&credentials_for(USER, "not the password"))
        .await
        .expect_err("must fail");
    assert_eq!(error.status(), Some(NtStatus::LOGON_FAILURE), "{error}");

    // The connection stays usable for another attempt.
    client.authenticate(&credentials()).await.expect("second attempt");
}

#[tokio::test]
async fn unknown_user() {
    let fixture = Fixture::start().await;
    let client = fixture.client(ClientConfig::default()).await;
    let error = client
        .authenticate(&credentials_for("mallory", PASSWORD))
        .await
        .expect_err("must fail");
    assert_eq!(error.status(), Some(NtStatus::LOGON_FAILURE), "{error}");
}

#[tokio::test]
async fn domain_qualified_user() {
    let fixture = Fixture::with_config(|mut c| {
        c.users = vec![User::new(USER, PASSWORD).with_domain("WORKGROUP")];
        c
    })
    .await;
    let client = fixture.client(ClientConfig::default()).await;
    client
        .authenticate(&credentials_for(&format!("WORKGROUP\\{USER}"), PASSWORD))
        .await
        .expect("DOMAIN\\user");
    client.authenticate(&credentials()).await.expect("user");
    let error = client
        .authenticate(&credentials_for(&format!("OTHER\\{USER}"), PASSWORD))
        .await
        .expect_err("another domain");
    assert_eq!(error.status(), Some(NtStatus::LOGON_FAILURE), "{error}");
}

#[tokio::test]
async fn passwords_are_per_user() {
    let fixture = Fixture::with_config(|c| c.with_user(User::new("bob", "builder-pass"))).await;
    let client = fixture.client(ClientConfig::default()).await;
    let error = client
        .authenticate(&credentials_for("bob", PASSWORD))
        .await
        .expect_err("alice's password must not log bob in");
    assert_eq!(error.status(), Some(NtStatus::LOGON_FAILURE), "{error}");
    client
        .authenticate(&credentials_for("bob", "builder-pass"))
        .await
        .expect("bob");
}

#[tokio::test]
async fn unknown_share() {
    let fixture = Fixture::start().await;
    let session = fixture.session(ClientConfig::default()).await;
    let error = session.tree_connect("nope").await.expect_err("must fail");
    assert_eq!(error.status(), Some(NtStatus::BAD_NETWORK_NAME), "{error}");
    session.tree_connect("IPC$").await.expect("IPC$");
}

#[tokio::test]
async fn read_only_share() {
    let fixture = Fixture::with_config(|mut c| {
        c.shares[0].read_only = true;
        c
    })
    .await;
    std::fs::write(fixture.path("ro.txt"), b"read only").expect("write");
    let tree = fixture.tree(ClientConfig::default()).await;
    assert_eq!(tree.read_file("ro.txt").await.expect("read"), b"read only");
    let error = tree.write_file("new.txt", b"x").await.expect_err("must fail");
    assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED), "{error}");
    let error = tree.remove_file("ro.txt").await.expect_err("must fail");
    assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED), "{error}");
}

#[tokio::test]
async fn path_traversal_is_rejected() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    assert!(tree.read_file("../outside").await.is_err());
    assert!(tree.read_file("a/../../outside").await.is_err());
}

#[tokio::test]
async fn logoff_and_reconnect() {
    let fixture = Fixture::start().await;
    let session = fixture.session(ClientConfig::default()).await;
    let client = session.client().clone();
    let tree = session.tree_connect(SHARE).await.expect("tree");
    tree.write_file("x.txt", b"x").await.expect("write");
    tree.disconnect().await.expect("disconnect");
    session.logoff().await.expect("logoff");
    client.echo().await.expect("echo after logoff");
    let session = client.authenticate(&credentials()).await.expect("new session");
    let tree = session.tree_connect(SHARE).await.expect("tree");
    assert_eq!(tree.read_file("x.txt").await.expect("read"), b"x");
}

#[tokio::test]
async fn two_sessions_on_one_connection() {
    let fixture = Fixture::start().await;
    let client = fixture.client(ClientConfig::default()).await;
    let first = client.authenticate(&credentials()).await.expect("first");
    let second = client.authenticate(&credentials()).await.expect("second");
    assert_ne!(first.session_id(), second.session_id());
    let a = first.tree_connect(SHARE).await.expect("tree a");
    let b = second.tree_connect(SHARE).await.expect("tree b");
    a.write_file("shared.txt", b"from a").await.expect("write");
    assert_eq!(b.read_file("shared.txt").await.expect("read"), b"from a");
}

#[tokio::test]
async fn negotiate_package_uses_ntlm() {
    let fixture = Fixture::start().await;
    let client = fixture.client(ClientConfig::default()).await;
    let mut credentials = credentials();
    credentials.package = ironsmb_tokio::connector::SspiPackage::Negotiate;
    let session = client.authenticate(&credentials).await.expect("SPNEGO");
    session.tree_connect(SHARE).await.expect("tree");
}
