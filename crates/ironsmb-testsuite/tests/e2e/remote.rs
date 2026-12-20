//! The client against a real SMB server (Windows, Samba...), when configured through the environment:
//!
//! - `IRONSMB_TEST_SERVER`: `host` or `host:port`.
//! - `IRONSMB_TEST_SHARE`: a writable share; the tests work in a fresh directory and remove it.
//! - `IRONSMB_TEST_USER` and `IRONSMB_TEST_PASSWORD`: NTLM credentials (`user` or `DOMAIN\user`).
//! - `IRONSMB_TEST_ALL_DIALECTS`: set to `1` to fail when the server rejects one of the dialects.
//! - `IRONSMB_TEST_DFS_PATH`: `namespace\link`, a DFS link to the root of `IRONSMB_TEST_SHARE` on the same
//!   server; the DFS test runs only when it is set.
//!
//! Without `IRONSMB_TEST_SERVER`, the tests pass without doing anything.
//!
//! The Kerberos test runs against an Active Directory domain controller when `IRONSMB_TEST_KERBEROS_SERVER`
//! is set, with `IRONSMB_TEST_KERBEROS_USER` (`user@REALM`), `IRONSMB_TEST_KERBEROS_PASSWORD`,
//! `IRONSMB_TEST_KERBEROS_SPN`, `IRONSMB_TEST_KERBEROS_SHARE` and `IRONSMB_TEST_KDC_URLS`: the KDC URLs to try,
//! comma-separated (`tcp://dc:88`, or a KDC proxy such as `https://proxy/KdcProxy`, whose certificate must
//! be trusted: `SSL_CERT_FILE` names a PEM file of trusted roots).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ironsmb_server::Dialect;
use ironsmb_tokio::connector::{SspiBackend, SspiPackage};
use ironsmb_tokio::pdu::NtStatus;
use ironsmb_tokio::{Client, ClientConfig, Credentials, DfsResolver, EncryptionMode, OpenOptions, Tree};

use crate::common::{credentials_for, init_tracing, pattern, severable_client};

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

fn all_dialects_required() -> bool {
    std::env::var("IRONSMB_TEST_ALL_DIALECTS").is_ok_and(|v| v == "1")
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
            assert!(!all_dialects_required(), "the server rejected {dialect:?}");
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

#[tokio::test]
async fn remote_reauthentication() {
    let Some(target) = target() else { return };
    for dialect in Dialect::ALL {
        let config = ClientConfig::default().with_dialect_range(dialect, dialect);
        let Some(tree) = connect(&target, config).await else {
            continue;
        };
        tree.session().reauthenticate().await.expect("reauthenticate");
        assert_eq!(tree.session().reauthentications(), 1);
        exercise(&tree, &format!("reauth-{:04x}", dialect.0)).await;
    }
}

#[tokio::test]
async fn remote_locks_and_cancel() {
    let Some(target) = target() else { return };
    let Some(first) = connect(&target, ClientConfig::default()).await else {
        return;
    };
    let second = connect(&target, ClientConfig::default())
        .await
        .expect("second connection");
    let dir = unique_dir("locks");
    first.create_directory(&dir).await.expect("mkdir");
    let path = format!("{dir}/locked.bin");
    first.write_file(&path, &[1u8; 4096]).await.expect("write");
    let options = OpenOptions::new().read(true).write(true);
    let a = first.open(&path, &options).await.expect("open a");
    let b = second.open(&path, &options).await.expect("open b");

    a.lock(0, 100, true).await.expect("lock");
    assert!(!b.try_lock(10, 10, true).await.expect("try lock"));
    assert!(b.try_lock(200, 10, true).await.expect("try lock elsewhere"));

    // A blocked lock is granted when the range is released...
    let waiter = {
        let second = second.clone();
        let path = path.clone();
        tokio::spawn(async move {
            let c = second.open(&path, &OpenOptions::new().read(true).write(true)).await?;
            c.lock(50, 10, true).await?;
            c.unlock(50, 10).await?;
            c.close().await
        })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!waiter.is_finished(), "the lock must wait");
    a.unlock(0, 100).await.expect("unlock");
    tokio::time::timeout(Duration::from_secs(10), waiter)
        .await
        .expect("granted")
        .expect("join")
        .expect("lock after release");

    // ...and a dropped one is cancelled.
    a.lock(0, 100, true).await.expect("lock again");
    let result = tokio::time::timeout(Duration::from_millis(300), b.lock(0, 100, true)).await;
    assert!(result.is_err(), "still waiting");
    tokio::time::sleep(Duration::from_millis(200)).await;
    a.unlock(0, 100).await.expect("unlock");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        a.try_lock(0, 100, true).await.expect("try lock"),
        "the cancelled lock was not granted"
    );
    a.unlock(0, 100).await.expect("unlock");

    b.close().await.expect("close b");
    a.close().await.expect("close a");
    first.remove_file(&path).await.expect("rm");
    first.remove_directory(&dir).await.expect("rmdir");
}

#[tokio::test]
async fn remote_dfs() {
    let Some(target) = target() else { return };
    let Some(dfs_path) = std::env::var("IRONSMB_TEST_DFS_PATH").ok().filter(|s| !s.is_empty()) else {
        return;
    };
    let address = target.address.clone();
    let resolver = DfsResolver::new(credentials_for(&target.user, &target.password), ClientConfig::default())
        .with_address_resolver(move |_| address.clone());

    let namespace = dfs_path.split(['\\', '/']).next().unwrap_or_default();
    let root = resolver
        .resolve(&format!("\\\\{}\\{namespace}", target.host))
        .await
        .expect("resolve the namespace root");
    assert!(root.tree.is_dfs(), "{namespace} is not a DFS share");

    let name = format!("{}.txt", unique_dir("dfs"));
    let resolved = resolver
        .resolve(&format!("\\\\{}\\{dfs_path}\\{name}", target.host))
        .await
        .expect("resolve the link");
    assert!(
        resolved
            .unc
            .to_ascii_lowercase()
            .contains(&target.share.to_ascii_lowercase()),
        "{} is not on {}",
        resolved.unc,
        target.share
    );
    assert_eq!(resolved.path, name);
    resolved
        .tree
        .write_file(&resolved.path, b"via dfs")
        .await
        .expect("write through the link");

    let tree = connect(&target, ClientConfig::default()).await.expect("connect");
    assert_eq!(tree.read_file(&name).await.expect("read through the share"), b"via dfs");
    tree.remove_file(&name).await.expect("rm");
}

#[tokio::test]
async fn remote_list_shares() {
    let Some(target) = target() else { return };
    let tree = connect(&target, ClientConfig::default()).await.expect("connect");
    let shares = tree.session().list_shares().await.expect("list shares");
    let names: Vec<String> = shares.iter().map(|s| s.name.to_ascii_lowercase()).collect();
    assert!(names.contains(&target.share.to_ascii_lowercase()), "{names:?}");
    assert!(names.contains(&"ipc$".to_owned()), "{names:?}");
}

#[tokio::test]
async fn remote_change_notify() {
    use ironsmb_tokio::pdu::CompletionFilter;
    use ironsmb_tokio::pdu::fscc::FileAction;

    let Some(target) = target() else { return };
    let Some(tree) = connect(&target, ClientConfig::default()).await else {
        return;
    };
    let Some(other) = connect(&target, ClientConfig::default()).await else {
        return;
    };
    let dir = unique_dir("notify");
    tree.create_directory(&dir).await.expect("mkdir");
    let watcher = tree
        .watch(&dir, CompletionFilter::FILE_NAME | CompletionFilter::DIR_NAME, false)
        .await
        .expect("watch");
    // Start the watch, then let a cancelled request show that it survives a CANCEL.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), watcher.next())
            .await
            .is_err()
    );
    other
        .write_file(&format!(r"{dir}\created.txt"), b"x")
        .await
        .expect("write");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let changes = tokio::time::timeout_at(deadline, watcher.next())
            .await
            .expect("notification in time")
            .expect("change notify");
        if changes.overflow
            || changes
                .changes
                .iter()
                .any(|c| c.action == FileAction::ADDED && c.file_name.eq_ignore_ascii_case("created.txt"))
        {
            break;
        }
    }
    watcher.close().await.expect("close");
    tree.remove_file(&format!(r"{dir}\created.txt")).await.expect("delete");
    tree.remove_directory(&dir).await.expect("rmdir");
}

#[tokio::test]
async fn remote_leases_and_oplocks() {
    use ironsmb_tokio::pdu::fscc::OplockLevel;
    use ironsmb_tokio::pdu::oplock::LeaseState;
    use ironsmb_tokio::{Break, Caching};

    let Some(target) = target() else { return };
    let Some(holder) = connect(&target, ClientConfig::default()).await else {
        return;
    };
    let other = connect(&target, ClientConfig::default())
        .await
        .expect("second connection");
    let dir = unique_dir("leases");
    holder.create_directory(&dir).await.expect("mkdir");
    let path = format!(r"{dir}\cached.txt");
    holder.write_file(&path, b"cached").await.expect("write");
    let options = OpenOptions::new().read(true).write(true);

    for (name, open) in [
        ("lease", options.clone().lease(LeaseState::RWH)),
        ("oplock", options.clone().oplock(OplockLevel::BATCH)),
    ] {
        let mut breaks = holder.session().client().breaks();
        let cached = holder.open(&path, &open).await.expect("open");
        let granted = cached.caching();
        assert_ne!(granted, Caching::None, "{name}: nothing granted");
        // Another connection's open breaks write caching; the open completes once the client acknowledges.
        let started = std::time::Instant::now();
        let second = other.open(&path, &options).await.expect("second open");
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{name}: break not acknowledged"
        );
        if granted.lease_state().contains(LeaseState::WRITE) {
            let notice = tokio::time::timeout(Duration::from_secs(5), breaks.recv())
                .await
                .expect("break in time")
                .expect("break");
            match notice {
                Break::Lease { new, .. } => assert!(!new.contains(LeaseState::WRITE), "{name}: {new:?}"),
                Break::Oplock { new_level, .. } => {
                    assert!(matches!(new_level, OplockLevel::II | OplockLevel::NONE), "{name}");
                }
            }
            assert!(!cached.caching().lease_state().contains(LeaseState::WRITE), "{name}");
        }
        second.close().await.expect("close");
        cached.close().await.expect("close");
    }
    holder.remove_file(&path).await.expect("delete");
    holder.remove_directory(&dir).await.expect("rmdir");
}

#[tokio::test]
async fn remote_durable_handles() {
    use ironsmb_tokio::pdu::fscc::OplockLevel;
    use ironsmb_tokio::pdu::oplock::LeaseState;

    let Some(target) = target() else { return };
    let Some(setup) = connect(&target, ClientConfig::default()).await else {
        return;
    };
    let dir = unique_dir("durable");
    setup.create_directory(&dir).await.expect("mkdir");
    let options = OpenOptions::new().read(true).write(true).create(true).durable(true);
    let credentials = credentials_for(&target.user, &target.password);

    for (name, dialect, open) in [
        ("lease_v2", Dialect::SMB_3_1_1, options.clone().lease(LeaseState::RWH)),
        (
            "batch_v2",
            Dialect::SMB_3_1_1,
            options.clone().oplock(OplockLevel::BATCH),
        ),
        ("lease_v1", Dialect::SMB_2_1, options.clone().lease(LeaseState::RWH)),
    ] {
        let config = ClientConfig::default().with_dialect_range(dialect, dialect);
        if connect(&target, config.clone()).await.is_none() {
            continue;
        }
        let path = format!(r"{dir}\{name}.txt");
        let (client, relay) = severable_client(target.address.as_str(), &target.host, config.clone()).await;
        let session = client.authenticate(&credentials).await.expect("authenticate");
        let tree = session.tree_connect(&target.share).await.expect("tree connect");
        let file = tree.open(&path, &open).await.expect("open");
        let handle = file.durable_handle().unwrap_or_else(|| panic!("{name}: not durable"));
        assert_eq!(handle.is_v2(), dialect.is_smb3(), "{name}");
        file.write_all_at(0, b"before ").await.expect("write");
        relay.sever();

        // The server keeps the open for this client's next connection.
        let tree = connect(&target, config).await.expect("reconnect");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let file = loop {
            match tree.reconnect(&handle).await {
                Ok(file) => break file,
                Err(_) if std::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(error) => panic!("{name}: reconnect: {error}"),
            }
        };
        file.write_all_at(7, b"after").await.expect("write after reconnection");
        assert_eq!(file.read_to_end().await.expect("read"), b"before after", "{name}");
        file.close().await.expect("close");
        setup.remove_file(&path).await.expect("remove");
    }
    setup.remove_directory(&dir).await.expect("rmdir");
}

#[tokio::test]
async fn remote_multichannel() {
    let Some(target) = target() else { return };
    let config = ClientConfig::default().with_dialect_range(Dialect::SMB_3_0, Dialect::SMB_3_1_1);
    let client = match Client::connect(target.address.as_str(), &target.host, config).await {
        Ok(client) => client,
        Err(error) if error.status() == Some(NtStatus::NOT_SUPPORTED) => return,
        Err(error) => panic!("connect: {error}"),
    };
    if !client.connection_info().supports_multichannel() {
        assert!(!all_dialects_required(), "the server does not offer multichannel");
        return;
    }
    let session = client
        .authenticate(&credentials_for(&target.user, &target.password))
        .await
        .expect("authenticate");
    let interfaces = session.network_interfaces().await.expect("network interfaces");
    assert!(!interfaces.is_empty(), "no network interface");

    // The interfaces may not be reachable from here (a container's): bind through the address used so far.
    let address = tokio::net::lookup_host(target.address.as_str())
        .await
        .expect("resolve")
        .next()
        .expect("an address");
    session.add_channel(address).await.expect("add a channel");
    session.add_channel(address).await.expect("add a channel");
    assert_eq!(session.channel_count(), 3);

    let tree = session.tree_connect(&target.share).await.expect("tree connect");
    let dir = unique_dir("multichannel");
    tree.create_directory(&dir).await.expect("mkdir");
    for i in 0..6u8 {
        let path = format!(r"{dir}\file{i}.bin");
        let data = pattern(150_000 + usize::from(i), i);
        tree.write_file(&path, &data).await.expect("write");
        assert!(tree.read_file(&path).await.expect("read") == data, "{path}");
        tree.remove_file(&path).await.expect("remove");
    }
    tree.remove_directory(&dir).await.expect("rmdir");
    session.logoff().await.expect("logoff");
}

/// Kerberos only (no NTLM fallback), with the KDC reached directly and through a KDC proxy.
#[tokio::test]
async fn remote_kerberos() {
    let Some(server) = std::env::var("IRONSMB_TEST_KERBEROS_SERVER")
        .ok()
        .filter(|s| !s.is_empty())
    else {
        return;
    };
    init_tracing();
    let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let (user, password) = (var("IRONSMB_TEST_KERBEROS_USER"), var("IRONSMB_TEST_KERBEROS_PASSWORD"));
    let (spn, share) = (var("IRONSMB_TEST_KERBEROS_SPN"), var("IRONSMB_TEST_KERBEROS_SHARE"));
    let host = server
        .rsplit_once(':')
        .map_or(server.as_str(), |(host, _)| host)
        .to_owned();

    for kdc_url in var("IRONSMB_TEST_KDC_URLS").split(',') {
        let mut credentials = Credentials::new(&user, &password).with_package(SspiPackage::Kerberos);
        credentials.backend = SspiBackend::Portable;
        credentials.kdc_url = Some(kdc_url.to_owned());
        credentials.spn = Some(spn.clone());
        // Signing, then encryption, with keys derived from the Kerberos session key.
        for encryption in [EncryptionMode::Disabled, EncryptionMode::Required] {
            let config = ClientConfig {
                encryption,
                ..ClientConfig::default()
            };
            let client = Client::connect(server.as_str(), &host, config).await.expect("connect");
            let session = client
                .authenticate(&credentials)
                .await
                .unwrap_or_else(|error| panic!("Kerberos through {kdc_url}: {error}"));
            let tree = session.tree_connect(&share).await.expect("tree connect");
            let path = unique_dir("kerberos");
            let data = pattern(100_000, 3);
            tree.write_file(&path, &data).await.expect("write");
            assert!(tree.read_file(&path).await.expect("read") == data, "{kdc_url}");
            tree.remove_file(&path).await.expect("remove");
            session.logoff().await.expect("logoff");
        }
    }
}
