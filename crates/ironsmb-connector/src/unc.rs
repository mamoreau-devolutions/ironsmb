//! UNC paths and `smb://` URLs.

use core::fmt;
use core::str::FromStr;

use crate::{ConnectorError, ConnectorResult};

/// A path on an SMB share: `\\server\share\dir\file`, `//server/share/dir/file` or
/// `smb://server[:port]/share/dir/file`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UncPath {
    pub server: String,
    pub port: Option<u16>,
    pub share: String,
    /// Path inside the share, with backslashes and without a leading separator; empty for the share root.
    pub path: String,
}

impl UncPath {
    /// `\\server\share`, as sent in TREE_CONNECT.
    pub fn share_path(&self) -> String {
        format!("\\\\{}\\{}", self.server, self.share)
    }

    /// `host:port` to connect to (port 445 by default).
    pub fn address(&self) -> String {
        let port = self.port.unwrap_or(445);
        if self.server.contains(':') && !self.server.starts_with('[') {
            format!("[{}]:{port}", self.server)
        } else {
            format!("{}:{port}", self.server)
        }
    }
}

/// Converts a path inside a share to SMB form: backslashes, no leading or trailing separator, no empty or `.`
/// components. `..` components are rejected.
pub fn normalize_share_path(path: &str) -> ConnectorResult<String> {
    let mut parts = Vec::new();
    for part in path.split(['\\', '/']) {
        match part {
            "" | "." => {}
            ".." => return Err(ConnectorError::config("`..` is not allowed in SMB paths")),
            other => parts.push(other),
        }
    }
    Ok(parts.join("\\"))
}

impl FromStr for UncPath {
    type Err = ConnectorError;

    fn from_str(s: &str) -> ConnectorResult<Self> {
        let rest = if let Some(rest) = s.strip_prefix("smb://") {
            rest
        } else if let Some(rest) = s.strip_prefix("\\\\").or_else(|| s.strip_prefix("//")) {
            rest
        } else {
            return Err(ConnectorError::config(format!(
                "`{s}` is not a UNC path (\\\\server\\share) or smb:// URL"
            )));
        };
        let mut parts = rest.splitn(3, ['\\', '/']);
        let authority = parts.next().unwrap_or_default();
        let share = parts.next().unwrap_or_default();
        let path = parts.next().unwrap_or_default();
        // Drop user info of URLs (`smb://user@host/share`).
        let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        let (server, port) = split_host_port(host_port)?;
        if server.is_empty() {
            return Err(ConnectorError::config(format!("`{s}` has no server")));
        }
        Ok(Self {
            server,
            port,
            share: share.to_owned(),
            path: normalize_share_path(path)?,
        })
    }
}

fn split_host_port(s: &str) -> ConnectorResult<(String, Option<u16>)> {
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| ConnectorError::config("unterminated IPv6 address"))?;
        let port = match after.strip_prefix(':') {
            Some(p) => Some(parse_port(p)?),
            None => None,
        };
        return Ok((host.to_owned(), port));
    }
    match s.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => Ok((host.to_owned(), Some(parse_port(port)?))),
        _ => Ok((s.to_owned(), None)),
    }
}

fn parse_port(s: &str) -> ConnectorResult<u16> {
    s.parse()
        .map_err(|_| ConnectorError::config(format!("invalid port `{s}`")))
}

impl fmt::Display for UncPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "\\\\{}\\{}", self.server, self.share)?;
        if !self.path.is_empty() {
            write!(f, "\\{}", self.path)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_forms() {
        let p: UncPath = "\\\\fs1\\data\\a\\b.txt".parse().unwrap();
        assert_eq!(
            (p.server.as_str(), p.share.as_str(), p.path.as_str()),
            ("fs1", "data", "a\\b.txt")
        );
        assert_eq!(p.share_path(), "\\\\fs1\\data");
        assert_eq!(p.address(), "fs1:445");

        let p: UncPath = "smb://bob@fs1:4455/data/a/./b.txt/".parse().unwrap();
        assert_eq!(p.port, Some(4455));
        assert_eq!(p.path, "a\\b.txt");

        let p: UncPath = "//[::1]:445/share".parse().unwrap();
        assert_eq!(p.server, "::1");
        assert_eq!(p.address(), "[::1]:445");
        assert_eq!(p.path, "");

        assert!("C:\\x".parse::<UncPath>().is_err());
        assert!("\\\\s\\share\\..\\x".parse::<UncPath>().is_err());
    }
}
