//! Share enumeration through srvsvc NetrShareEnum over the `\PIPE\srvsvc` named pipe ([MS-SRVS]).

use ironsmb_server::{Dialect, Share};
use ironsmb_tokio::pdu::NtStatus;
use ironsmb_tokio::pdu::rpc::{STYPE_DISKTREE, STYPE_IPC, STYPE_SPECIAL};
use ironsmb_tokio::{ClientConfig, EncryptionMode, OpenOptions};

use crate::common::{Fixture, SHARE};

#[tokio::test]
async fn lists_shares_on_every_dialect() {
    let other = tempfile::tempdir().expect("temporary directory");
    let other_path = other.path().to_path_buf();
    let fixture = Fixture::with_config(move |config| {
        config.with_share(Share::new("public", other_path).with_remark("For everyone"))
    })
    .await;
    for dialect in Dialect::ALL {
        let session = fixture
            .session(ClientConfig::default().with_dialect_range(dialect, dialect))
            .await;
        let mut shares = session.list_shares().await.expect("list shares");
        shares.sort_by(|a, b| a.name.cmp(&b.name));
        let summary: Vec<(&str, u32, &str)> = shares
            .iter()
            .map(|s| (s.name.as_str(), s.share_type, s.remark.as_str()))
            .collect();
        assert_eq!(
            summary,
            [
                ("IPC$", STYPE_IPC | STYPE_SPECIAL, "Remote IPC"),
                (SHARE, STYPE_DISKTREE, ""),
                ("public", STYPE_DISKTREE, "For everyone"),
            ],
            "{dialect:?}"
        );
    }
}

#[tokio::test]
async fn lists_many_shares_over_several_fragments() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().to_path_buf();
    let fixture = Fixture::with_config(move |mut config| {
        for i in 0..300 {
            config = config.with_share(
                Share::new(format!("share-{i:03}"), &path).with_remark(format!("remark number {i} {}", "x".repeat(40))),
            );
        }
        config
    })
    .await;
    let config = ClientConfig {
        encryption: EncryptionMode::Required,
        ..ClientConfig::default()
    };
    let shares = fixture.session(config).await.list_shares().await.expect("list shares");
    // 300 shares, `data` and `IPC$`: about 40 KiB of NDR, so about ten RPC fragments.
    assert_eq!(shares.len(), 302);
    assert!(
        shares
            .iter()
            .any(|s| s.name == "share-299" && s.remark.starts_with("remark number 299 "))
    );
}

#[tokio::test]
async fn unknown_pipe() {
    let fixture = Fixture::start().await;
    let session = fixture.session(ClientConfig::default()).await;
    let ipc = session.tree_connect("IPC$").await.expect("IPC$");
    let error = ipc
        .open("lsarpc", &OpenOptions::new().read(true).write(true))
        .await
        .expect_err("not served");
    assert_eq!(error.status(), Some(NtStatus::OBJECT_NAME_NOT_FOUND));
}
