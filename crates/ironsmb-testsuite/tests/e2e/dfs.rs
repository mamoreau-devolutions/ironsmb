//! DFS namespaces: referrals, `STATUS_PATH_NOT_COVERED` and resolution across servers ([MS-DFSC]).

use ironsmb_server::Share;
use ironsmb_tokio::pdu::NtStatus;
use ironsmb_tokio::pdu::dfs::ReferralHeaderFlags;
use ironsmb_tokio::{ClientConfig, DfsResolver};
use tempfile::TempDir;

use crate::common::{Fixture, SHARE, credentials};

/// A server with the `data` share and a DFS root `dfs` whose `docs` link points to `\\localhost\data\docs`,
/// and whose `away\deep` link points to `\\elsewhere\data` (resolved to `elsewhere` when given).
async fn namespace(elsewhere: Option<std::net::SocketAddr>) -> (Fixture, TempDir) {
    let root = tempfile::tempdir().expect("temporary directory");
    let root_path = root.path().to_path_buf();
    let fixture = Fixture::with_config(move |config| {
        let mut dfs = Share::new("dfs", root_path).with_dfs_link("docs", ["\\\\localhost\\data\\docs"]);
        if elsewhere.is_some() {
            dfs = dfs.with_dfs_link("away/deep", ["\\\\elsewhere\\data"]);
        }
        config.with_share(dfs)
    })
    .await;
    std::fs::create_dir(fixture.path("docs")).expect("mkdir");
    (fixture, root)
}

#[tokio::test]
async fn referrals() {
    let (fixture, _root) = namespace(None).await;
    let session = fixture.session(ClientConfig::default()).await;

    let link = session
        .dfs_referral("\\\\localhost\\dfs\\docs\\report.txt")
        .await
        .expect("link referral");
    assert_eq!(usize::from(link.path_consumed), "\\localhost\\dfs\\docs".len() * 2);
    assert!(link.header_flags.contains(ReferralHeaderFlags::STORAGE_SERVERS));
    assert_eq!(link.referrals.len(), 1);
    assert!(!link.referrals[0].is_root());
    assert_eq!(link.referrals[0].network_address, "\\localhost\\data\\docs");
    assert_eq!(
        link.remaining_path("\\localhost\\dfs\\docs\\report.txt"),
        "\\report.txt"
    );

    let root = session
        .dfs_referral("\\localhost\\dfs\\other.txt")
        .await
        .expect("root referral");
    assert!(root.referrals[0].is_root());
    assert_eq!(root.referrals[0].network_address, "\\localhost\\dfs");

    let error = session
        .dfs_referral("\\localhost\\data\\file")
        .await
        .expect_err("not a DFS share");
    assert_eq!(error.status(), Some(NtStatus::NOT_FOUND));
}

#[tokio::test]
async fn dfs_share_paths() {
    let (fixture, root) = namespace(None).await;
    let tree = fixture.tree_named(ClientConfig::default(), "dfs").await;
    assert!(tree.is_dfs());

    // Paths outside links live in the root share (sent as `localhost\dfs\...` with the DFS flag).
    tree.write_file("plain.txt", b"in the root").await.expect("write");
    assert_eq!(
        std::fs::read(root.path().join("plain.txt")).expect("local read"),
        b"in the root"
    );
    assert_eq!(tree.read_file("plain.txt").await.expect("read"), b"in the root");
    let names: Vec<String> = tree
        .list_directory("")
        .await
        .expect("list")
        .into_iter()
        .map(|e| e.file_name)
        .collect();
    assert!(names.contains(&"plain.txt".to_owned()), "{names:?}");

    let error = tree.read_file("docs/report.txt").await.expect_err("under a link");
    assert_eq!(error.status(), Some(NtStatus::PATH_NOT_COVERED));
    let error = tree.metadata("DOCS").await.expect_err("the link itself");
    assert_eq!(error.status(), Some(NtStatus::PATH_NOT_COVERED));
}

#[tokio::test]
async fn resolver_follows_links() {
    let (fixture, _root) = namespace(None).await;
    let addr = fixture.addr();
    let resolver =
        DfsResolver::new(credentials(), ClientConfig::default()).with_address_resolver(move |_| addr.to_string());

    let resolved = resolver
        .resolve(&format!("\\\\localhost:{}\\dfs\\docs\\sub\\report.txt", addr.port()))
        .await
        .expect("resolve a link");
    assert_eq!(resolved.unc, "\\\\localhost\\data\\docs\\sub\\report.txt");
    assert_eq!(resolved.path, "docs\\sub\\report.txt");
    assert!(!resolved.tree.is_dfs());
    resolved
        .tree
        .create_directory("docs/sub")
        .await
        .expect("mkdir through the target");
    resolved
        .tree
        .write_file(&resolved.path, b"report")
        .await
        .expect("write");
    assert_eq!(
        std::fs::read(fixture.path("docs/sub/report.txt")).expect("local read"),
        b"report"
    );

    // A path outside links resolves to the root itself.
    let root = resolver
        .resolve("\\\\localhost\\dfs\\plain.txt")
        .await
        .expect("resolve the root");
    assert!(root.tree.is_dfs());
    assert_eq!(root.path, "plain.txt");

    // Shares that are not DFS resolve to themselves.
    let plain = resolver
        .resolve(&format!("smb://localhost/{SHARE}/x/y"))
        .await
        .expect("resolve a plain share");
    assert_eq!(plain.unc, "\\\\localhost\\data\\x\\y");
}

#[tokio::test]
async fn resolver_follows_links_to_other_servers() {
    let other = Fixture::start().await;
    let other_addr = other.addr();
    let (fixture, _root) = namespace(Some(other_addr)).await;
    let addr = fixture.addr();
    let resolver = DfsResolver::new(credentials(), ClientConfig::default()).with_address_resolver(move |host| {
        if host.eq_ignore_ascii_case("elsewhere") {
            other_addr.to_string()
        } else {
            addr.to_string()
        }
    });

    let resolved = resolver
        .resolve("\\\\localhost\\dfs\\away\\deep\\file.bin")
        .await
        .expect("resolve");
    assert_eq!(resolved.unc, "\\\\elsewhere\\data\\file.bin");
    resolved.tree.write_file(&resolved.path, b"far").await.expect("write");
    assert_eq!(std::fs::read(other.path("file.bin")).expect("local read"), b"far");
    // `away` alone is not covered by the link.
    let shallow = resolver
        .resolve("\\\\localhost\\dfs\\away\\file.bin")
        .await
        .expect("resolve");
    assert!(shallow.tree.is_dfs());
}
