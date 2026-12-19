//! Change notifications ([MS-SMB2] 3.3.5.19, [MS-FSCC] 2.7.1).

use std::time::Duration;

use ironsmb_tokio::pdu::CompletionFilter;
use ironsmb_tokio::pdu::fscc::{FileAction, FileNotifyInformation};
use ironsmb_tokio::{ClientConfig, EncryptionMode, Watcher};

use crate::common::Fixture;

const NAMES: CompletionFilter = CompletionFilter::FILE_NAME.union(CompletionFilter::DIR_NAME);

fn change(action: FileAction, name: &str) -> FileNotifyInformation {
    FileNotifyInformation {
        action,
        file_name: name.to_owned(),
    }
}

/// Collects changes until `count` arrived.
async fn collect(watcher: &Watcher, count: usize) -> Vec<FileNotifyInformation> {
    let mut all = Vec::new();
    while all.len() < count {
        let changes = tokio::time::timeout(Duration::from_secs(5), watcher.next())
            .await
            .expect("changes in time")
            .expect("change notify");
        assert!(!changes.overflow, "unexpected overflow");
        all.extend(changes.changes);
    }
    all
}

#[tokio::test]
async fn reports_file_changes_made_by_other_connections() {
    let fixture = Fixture::start().await;
    let watching = fixture.tree(ClientConfig::default()).await;
    let other = fixture.tree(ClientConfig::default()).await;
    watching.create_directory("watched").await.expect("mkdir");
    let watcher = watching
        .watch("watched", NAMES | CompletionFilter::SIZE, false)
        .await
        .expect("watch");

    // The first request has nothing to report: it gets an interim response and completes later.
    let pending = tokio::spawn({
        let other = other.clone();
        async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            other.write_file(r"watched\a.txt", b"hello").await.expect("write");
        }
    });
    let changes = collect(&watcher, 2).await;
    pending.await.expect("writer");
    assert_eq!(
        changes,
        [
            change(FileAction::ADDED, "a.txt"),
            change(FileAction::MODIFIED, "a.txt")
        ]
    );

    // Changes are buffered between requests.
    other
        .rename(r"watched\a.txt", r"watched\b.txt", false)
        .await
        .expect("rename");
    other.create_directory(r"watched\sub").await.expect("mkdir");
    other.remove_file(r"watched\b.txt").await.expect("delete");
    assert_eq!(
        collect(&watcher, 4).await,
        [
            change(FileAction::RENAMED_OLD_NAME, "a.txt"),
            change(FileAction::RENAMED_NEW_NAME, "b.txt"),
            change(FileAction::ADDED, "sub"),
            change(FileAction::REMOVED, "b.txt"),
        ]
    );
    watcher.close().await.expect("close");
}

#[tokio::test]
async fn watch_tree_reports_subdirectories() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.create_directory_all(r"top\deep").await.expect("mkdir");
    let shallow = tree.watch("top", NAMES, false).await.expect("watch");
    let deep = tree.watch("top", NAMES, true).await.expect("watch");
    // Start both watches before the changes.
    for watcher in [&shallow, &deep] {
        assert!(
            tokio::time::timeout(Duration::from_millis(50), watcher.next())
                .await
                .is_err(),
            "nothing yet"
        );
    }
    tree.write_file(r"top\deep\inner.txt", b"x").await.expect("write");
    tree.write_file(r"top\outer.txt", b"x").await.expect("write");
    assert_eq!(collect(&shallow, 1).await, [change(FileAction::ADDED, "outer.txt")]);
    assert_eq!(
        collect(&deep, 2).await,
        [
            change(FileAction::ADDED, r"deep\inner.txt"),
            change(FileAction::ADDED, "outer.txt")
        ]
    );
}

#[tokio::test]
async fn filter_selects_changes() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.write_file("sized.txt", b"").await.expect("create");
    let watcher = tree.watch("", CompletionFilter::SIZE, false).await.expect("watch");
    assert!(
        tokio::time::timeout(Duration::from_millis(50), watcher.next())
            .await
            .is_err()
    );
    tree.write_file("other.txt", b"").await.expect("create, not reported");
    tree.remove_file("other.txt").await.expect("delete, not reported");
    let file = tree
        .open("sized.txt", &ironsmb_tokio::OpenOptions::new().write(true))
        .await
        .expect("open");
    file.write_at(0, b"grow").await.expect("write");
    file.close().await.expect("close");
    assert_eq!(collect(&watcher, 1).await, [change(FileAction::MODIFIED, "sized.txt")]);
}

#[tokio::test]
async fn cancelled_request_keeps_the_watch() {
    for encryption in [EncryptionMode::Disabled, EncryptionMode::Required] {
        let fixture = Fixture::start().await;
        let tree = fixture
            .tree(ClientConfig {
                encryption,
                ..ClientConfig::default()
            })
            .await;
        let watcher = tree.watch("", NAMES, false).await.expect("watch");
        // Dropping the future sends CANCEL; the server answers the request with STATUS_CANCELLED.
        for _ in 0..3 {
            assert!(
                tokio::time::timeout(Duration::from_millis(50), watcher.next())
                    .await
                    .is_err()
            );
        }
        tree.write_file("after.txt", b"x").await.expect("write");
        assert_eq!(collect(&watcher, 1).await, [change(FileAction::ADDED, "after.txt")]);
        // The connection still works, and its credits were given back.
        for i in 0..64 {
            tree.write_file(&format!("more-{i}.txt"), b"x").await.expect("write");
        }
    }
}

#[tokio::test]
async fn too_many_changes_overflow() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let watcher = tree.watch("", NAMES, false).await.expect("watch");
    assert!(
        tokio::time::timeout(Duration::from_millis(50), watcher.next())
            .await
            .is_err()
    );
    for i in 0..600 {
        tree.write_file(&format!("f{i:03}"), b"").await.expect("create");
    }
    let changes = watcher.next().await.expect("change notify");
    assert!(changes.overflow);
    assert!(changes.changes.is_empty());
}
