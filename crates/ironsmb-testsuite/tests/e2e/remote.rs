//! The client against a real SMB server (Windows, Samba...), when configured through the environment:
//!
//! - `IRONSMB_TEST_SERVER`: `host` or `host:port`.
//! - `IRONSMB_TEST_SHARE`: a writable share; the tests work in a fresh directory and remove it.
//! - `IRONSMB_TEST_USER` and `IRONSMB_TEST_PASSWORD`: NTLM credentials (`user` or `DOMAIN\user`).
//!
//! Without `IRONSMB_TEST_SERVER`, the tests pass without doing anything.

use std::time::{SystemTime, UNIX_EPOCH};

use ironsmb_server::Dialect;
use ironsmb_tokio::pdu::NtStatus;
use ironsmb_tokio::{Client, ClientConfig, EncryptionMode, Tree};

use crate::common::{credentials_for, init_tracing, pattern};

struct Target {
    address: String,
    host: String,
    share: String,
    user: String,
    password: String,
}

fn target() -> Option<Target> {
    let server = std::env::var("IRONSMB_TEST_SERVER").ok().filter(|s| !s.is_empty())?;
    let share = std::env::var("IRONSMB_TEST_SHARE").expect("IRONSMB_TEST_SHARE");
    let user = std::env::var("IRONSMB_TEST_USER").expect("IRONSMB_TEST_USER");
    let password = std::env::var("IRONSMB_TEST_PASSWORD").expect("IRONSMB_TEST_PASSWORD");
    let (host, address) = match server.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() && !host.contains(':') => (host.to_owned(), server.clone()),
        _ => (server.clone(), format!("{server}:445")),
    };
    init_tracing();
    Some(Target {
        address,
        host,
        share,
        user,
        password,
    })
}

/// Connects with `config`; `None` when the server does not accept the dialects offered.
async fn connect(target: &Target, config: ClientConfig) -> Option<Tree> {
    let client = match Client::connect(target.address.as_str(), &target.host, config).await {
        Ok(client) => client,
        Err(error) if error.status() == Some(NtStatus::NOT_SUPPORTED) => return None,
        Err(error) => panic!("connect: {error}"),
    };
    let session = client
        .authenticate(&credentials_for(&target.user, &target.password))
        .await
        .expect("authenticate");
    Some(session.tree_connect(&target.share).await.expect("tree connect"))
}

fn unique_dir(tag: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("ironsmb-test-{tag}-{nanos}")
}

async fn exercise(tree: &Tree, tag: &str) {
    let dir = unique_dir(tag);
    tree.create_directory(&dir).await.expect("mkdir");
    let file = format!("{dir}/file.bin");
    let data = pattern(3 * 1024 * 1024 + 7, 9);
    tree.write_file(&file, &data).await.expect("write");
    assert!(tree.read_file(&file).await.expect("read") == data);
    assert_eq!(tree.metadata(&file).await.expect("stat").len(), data.len() as u64);
    let renamed = format!("{dir}/renamed.bin");
    tree.rename(&file, &renamed, false).await.expect("rename");
    let names: Vec<String> = tree
        .list_directory(&dir)
        .await
        .expect("list")
        .into_iter()
        .map(|e| e.file_name)
        .collect();
    assert_eq!(names, ["renamed.bin"]);
    tree.remove_file(&renamed).await.expect("rm");
    tree.remove_directory(&dir).await.expect("rmdir");
}

#[tokio::test]
async fn remote_every_dialect() {
    let Some(target) = target() else { return };
    let mut tested = 0;
    for dialect in Dialect::ALL {
        let config = ClientConfig::default().with_dialect_range(dialect, dialect);
        let Some(tree) = connect(&target, config).await else {
            continue;
        };
        assert_eq!(tree.session().client().dialect(), dialect);
        exercise(&tree, &format!("{:04x}", dialect.0)).await;
        tested += 1;
    }
    assert!(tested > 0, "the server accepted no dialect");
}

#[tokio::test]
async fn remote_encryption() {
    let Some(target) = target() else { return };
    for dialect in [Dialect::SMB_3_0, Dialect::SMB_3_0_2, Dialect::SMB_3_1_1] {
        let config = ClientConfig {
            encryption: EncryptionMode::Required,
            ..ClientConfig::default().with_dialect_range(dialect, dialect)
        };
        let Some(tree) = connect(&target, config).await else {
            continue;
        };
        assert!(tree.is_encrypted());
        exercise(&tree, &format!("enc-{:04x}", dialect.0)).await;
    }
}
