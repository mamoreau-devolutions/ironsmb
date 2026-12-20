//! `ironsmb`: a small SMB2/SMB3 command-line client.

#![expect(clippy::print_stdout, clippy::print_stderr, reason = "command-line tool")]

use std::process::ExitCode;

use ironsmb::connector::{SspiBackend, SspiPackage};
use ironsmb::pdu::fscc::FileAction;
use ironsmb::pdu::{CompletionFilter, Dialect};
use ironsmb::tokio::{Client, ClientConfig, Credentials, DfsResolver, EncryptionMode, Tree, UncPath};
use tokio::io::AsyncWriteExt as _;

const USAGE: &str = "\
Usage: ironsmb <command> <\\\\server\\share[\\path]> [local-path] [options]

Commands:
  info                 negotiate, authenticate and connect; print what was negotiated
  shares               list the shares of the server (\\\\server is enough)
  resolve              follow the DFS links of a path and print where it lives
  ls                   list a directory
  stat                 show the metadata of a file or directory
  cat                  print a file to stdout
  get <local>          download a file
  put <local>          upload a file
  mkdir                create a directory (and its parents)
  rm                   delete a file
  rmdir                delete an empty directory
  mv <new-path>        rename within the share (new path relative to the share)
  watch                print changes in a directory and its subdirectories until interrupted

Options:
  -u, --user <user>         user name (DOMAIN\\user or user@REALM); empty = current user (Windows)
  -p, --password <pass>     password (default: $IRONSMB_PASSWORD)
      --package <name>      negotiate (default), ntlm or kerberos
      --sspi <library>      auto (default), sspi-rs or system
      --kdc <url>           KDC URL, such as tcp://dc.example.com:88 or a KDC proxy
                            https://gateway.example.com/KdcProxy
      --min <dialect>       lowest dialect to offer (2.0.2)
      --max <dialect>       highest dialect to offer (3.1.1)
      --encrypt <mode>      auto (default), required or disabled
      --sign                require signing
  -v, --verbose             log protocol details (RUST_LOG also works)
";

struct Args {
    command: String,
    target: String,
    extra: Option<String>,
    credentials: Credentials,
    config: ClientConfig,
    verbose: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut positional = Vec::new();
    let mut credentials = Credentials::default();
    let mut config = ClientConfig::default();
    let mut min = Dialect::SMB_2_0_2;
    let mut max = Dialect::SMB_3_1_1;
    let mut password = None;
    let mut verbose = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().ok_or_else(|| format!("{name} needs a value"));
        match arg.as_str() {
            "-u" | "--user" => credentials.username = value(&arg)?,
            "-p" | "--password" => password = Some(value(&arg)?),
            "--package" => credentials.package = value(&arg)?.parse::<SspiPackage>().map_err(|e| e.to_string())?,
            "--sspi" => credentials.backend = value(&arg)?.parse::<SspiBackend>().map_err(|e| e.to_string())?,
            "--kdc" => credentials.kdc_url = Some(value(&arg)?),
            "--min" => min = value(&arg)?.parse()?,
            "--max" => max = value(&arg)?.parse()?,
            "--encrypt" => config.encryption = value(&arg)?.parse::<EncryptionMode>().map_err(|e| e.to_string())?,
            "--sign" => config.require_signing = true,
            "-v" | "--verbose" => verbose = true,
            "-h" | "--help" => return Err(String::new()),
            other if other.starts_with('-') => return Err(format!("unknown option `{other}`")),
            _ => positional.push(arg),
        }
    }
    credentials.password = password
        .or_else(|| std::env::var("IRONSMB_PASSWORD").ok())
        .unwrap_or_default();
    config = config.with_dialect_range(min, max);
    let mut positional = positional.into_iter();
    let command = positional.next().ok_or("missing command")?;
    let target = positional.next().ok_or("missing \\\\server\\share path")?;
    Ok(Args {
        command,
        target,
        extra: positional.next(),
        credentials,
        config,
        verbose,
    })
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(args) => args,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("error: {e}\n");
            }
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let filter = if args.verbose { "ironsmb=debug" } else { "warn" };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(filter)),
        )
        .with_writer(std::io::stderr)
        .init();

    match run(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let path: UncPath = args.target.parse()?;
    if args.command == "resolve" {
        let port = path.port;
        let resolver = DfsResolver::new(args.credentials, args.config).with_address_resolver(move |host| match port {
            Some(port) => format!("{host}:{port}"),
            None => format!("{host}:445"),
        });
        let resolved = resolver.resolve(&args.target).await?;
        println!("{}", resolved.unc);
        return Ok(());
    }
    let client = Client::connect(path.address(), &path.server, args.config).await?;
    let session = client.authenticate(&args.credentials).await?;
    if args.command == "shares" {
        let mut shares = session.list_shares().await?;
        shares.sort_by_key(|s| s.name.to_lowercase());
        for share in shares {
            let kind = match share.share_type & 0x0FFF_FFFF {
                0 => "disk",
                1 => "printer",
                2 => "device",
                3 => "ipc",
                _ => "other",
            };
            println!("{:<24} {kind:<8} {}", share.name, share.remark);
        }
        return Ok(());
    }
    let tree = session.tree_connect(&path.share).await?;
    let extra = || args.extra.clone().ok_or("this command needs a second path");

    match args.command.as_str() {
        "info" => print_info(&client, &tree),
        "watch" => {
            let watcher = tree.watch(&path.path, CompletionFilter::all(), true).await?;
            eprintln!("watching {}, press Ctrl+C to stop", args.target);
            loop {
                let changes = tokio::select! {
                    changes = watcher.next() => changes?,
                    _ = tokio::signal::ctrl_c() => break,
                };
                if changes.overflow {
                    println!("(too many changes: list the directory again)");
                }
                for change in changes.changes {
                    let action = match change.action {
                        FileAction::ADDED => "added",
                        FileAction::REMOVED => "removed",
                        FileAction::MODIFIED => "modified",
                        FileAction::RENAMED_OLD_NAME => "renamed from",
                        FileAction::RENAMED_NEW_NAME => "renamed to",
                        _ => "changed",
                    };
                    println!("{action:<13} {}", change.file_name);
                }
            }
            watcher.close().await?;
        }
        "ls" | "dir" => {
            let mut entries = tree.list_directory(&path.path).await?;
            entries.sort_by_key(|e| e.file_name.to_lowercase());
            for e in entries {
                let kind = if e.is_directory() { "d" } else { "-" };
                println!("{kind} {:>14} {}", e.end_of_file, e.file_name);
            }
        }
        "stat" => {
            let m = tree.metadata(&path.path).await?;
            println!("type:        {}", if m.is_dir() { "directory" } else { "file" });
            println!("size:        {}", m.len());
            println!("allocated:   {}", m.allocation_size);
            println!("attributes:  {:?}", m.attributes);
            println!("created:     {:?}", m.created());
            println!("modified:    {:?}", m.modified());
            println!("accessed:    {:?}", m.accessed());
        }
        "cat" => {
            let data = tree.read_file(&path.path).await?;
            tokio::io::stdout().write_all(&data).await?;
        }
        "get" => {
            let data = tree.read_file(&path.path).await?;
            tokio::fs::write(extra()?, &data).await?;
            println!("{} bytes", data.len());
        }
        "put" => {
            let data = tokio::fs::read(extra()?).await?;
            tree.write_file(&path.path, &data).await?;
            println!("{} bytes", data.len());
        }
        "mkdir" => tree.create_directory_all(&path.path).await?,
        "rm" | "del" => tree.remove_file(&path.path).await?,
        "rmdir" => tree.remove_directory(&path.path).await?,
        "mv" | "rename" => tree.rename(&path.path, &extra()?, false).await?,
        other => return Err(format!("unknown command `{other}`").into()),
    }
    Ok(())
}

fn print_info(client: &Client, tree: &Tree) {
    let info = client.connection_info();
    let session = tree.session().info();
    println!("dialect:       {}", info.dialect);
    println!("signing:       {:?}", info.signing_algorithm);
    println!("cipher:        {:?}", info.cipher);
    println!("server caps:   {:?}", info.server_capabilities);
    println!("max read:      {}", info.max_read_size);
    println!("max write:     {}", info.max_write_size);
    println!("session flags: {:?}", session.flags);
    println!("encrypted:     {}", tree.is_encrypted());
    println!("share type:    {:?}", tree.share_type());
    println!("share flags:   {:?}", tree.share_flags());
}
