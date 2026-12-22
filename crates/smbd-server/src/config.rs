use std::net::Ipv4Addr;
use std::path::PathBuf;

use md4::{Digest, Md4};
use serde::Deserialize;
use smbd_core::path::{parse_utf8_rel_path, CanonicalRelPath};
use smbd_core::policy::{GuestPolicy, Ipv4Cidr, SharePolicy};

#[derive(Debug, Deserialize)]
pub struct RawConfig {
    pub server: ServerConfig,
    #[serde(default)]
    pub users: Vec<UserConfig>,
    pub shares: Vec<ShareConfig>,
}

#[derive(Debug, Deserialize)]
pub struct ServerConfig {
    pub name: String,
    #[serde(default = "default_workgroup")]
    pub workgroup: String,
    pub listen: Vec<String>,
    #[serde(default)]
    pub hosts_allow: Vec<String>,
    #[serde(default)]
    pub require_encryption: bool,
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
}

fn default_workgroup() -> String {
    "WORKGROUP".to_string()
}

fn default_max_connections() -> usize {
    64
}

#[derive(Debug, Deserialize)]
pub struct UserConfig {
    pub username: String,
    pub nt_hash: String,
}

#[derive(Debug, Deserialize)]
pub struct ShareConfig {
    pub name: String,
    #[serde(default)]
    pub comment: String,
    pub path: PathBuf,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default = "default_guest_mode")]
    pub guest_mode: String,
    #[serde(default)]
    pub guest_read_all: bool,
    #[serde(default)]
    pub guest_read_prefixes: Vec<String>,
    #[serde(default)]
    pub guest_write_prefixes: Vec<String>,
}

fn default_guest_mode() -> String {
    "disabled".to_string()
}

#[derive(Clone, Debug)]
pub struct UserAccount {
    pub user_id: u64,
    pub username: String,
    pub nt_hash: [u8; 16],
}

#[derive(Clone, Debug)]
pub struct ShareRuntime {
    pub share_id: u32,
    pub name: String,
    #[allow(dead_code)]
    pub comment: String,
    pub root_path: PathBuf,
    pub policy: SharePolicy,
}

#[derive(Clone, Debug)]
pub struct RuntimeConfig {
    pub server_name: String,
    pub workgroup: String,
    pub listen: Vec<String>,
    pub hosts_allow: Vec<Ipv4Cidr>,
    pub require_encryption: bool,
    pub max_connections: usize,
    pub users: Vec<UserAccount>,
    pub shares: Vec<ShareRuntime>,
}

/// Computes the 16-byte NT password hash: `MD4(UTF-16LE(password))`.
pub fn compute_nt_hash(password: &str) -> [u8; 16] {
    let mut utf16 = Vec::with_capacity(password.len() * 2);
    for unit in password.encode_utf16() {
        utf16.extend_from_slice(&unit.to_le_bytes());
    }
    let mut hasher = Md4::new();
    hasher.update(&utf16);
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

pub fn parse_ipv4_cidr(s: &str) -> Result<Ipv4Cidr, String> {
    let (ip_str, prefix_len) = match s.split_once('/') {
        Some((ip, p)) => {
            let plen: u8 = p
                .parse()
                .map_err(|_| format!("invalid CIDR prefix length in '{s}'"))?;
            if plen > 32 {
                return Err(format!("CIDR prefix length > 32 in '{s}'"));
            }
            (ip, plen)
        }
        None => (s, 32u8),
    };
    let addr: Ipv4Addr = ip_str
        .parse()
        .map_err(|_| format!("invalid IPv4 address in '{s}'"))?;
    Ok(Ipv4Cidr {
        network: u32::from(addr),
        prefix_len,
    })
}

fn parse_prefixes(raw: &[String]) -> Result<Vec<CanonicalRelPath>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for p in raw {
        let parsed = parse_utf8_rel_path(p.as_bytes())
            .map_err(|e| format!("invalid share prefix '{p}': {e:?}"))?;
        out.push(parsed);
    }
    Ok(out)
}

impl RuntimeConfig {
    pub fn from_toml_str(content: &str) -> Result<Self, String> {
        let raw: RawConfig =
            toml::from_str(content).map_err(|e| format!("TOML parse error: {e}"))?;

        let mut hosts_allow = Vec::with_capacity(raw.server.hosts_allow.len());
        for entry in &raw.server.hosts_allow {
            hosts_allow.push(parse_ipv4_cidr(entry)?);
        }

        let mut users = Vec::with_capacity(raw.users.len());
        for (idx, u) in raw.users.iter().enumerate() {
            let bytes = hex::decode(u.nt_hash.trim())
                .map_err(|e| format!("invalid hex nt_hash for user '{}': {e}", u.username))?;
            if bytes.len() != 16 {
                return Err(format!(
                    "nt_hash for user '{}' must be 32 hex characters (16 bytes)",
                    u.username
                ));
            }
            let mut nt_hash = [0u8; 16];
            nt_hash.copy_from_slice(&bytes);
            users.push(UserAccount {
                user_id: (idx as u64) + 1,
                username: u.username.clone(),
                nt_hash,
            });
        }

        let mut shares = Vec::with_capacity(raw.shares.len());
        for (idx, s) in raw.shares.iter().enumerate() {
            let guest_policy = match s.guest_mode.as_str() {
                "disabled" => GuestPolicy::Disabled,
                "read_only" => GuestPolicy::ReadOnly,
                "scoped" => {
                    let read_prefixes = parse_prefixes(&s.guest_read_prefixes)?;
                    let write_prefixes = parse_prefixes(&s.guest_write_prefixes)?;
                    GuestPolicy::Scoped {
                        read_all: s.guest_read_all,
                        read_prefixes,
                        write_prefixes,
                    }
                }
                other => {
                    return Err(format!(
                        "invalid guest_mode '{other}' for share '{}' (expected disabled|read_only|scoped)",
                        s.name
                    ))
                }
            };
            shares.push(ShareRuntime {
                share_id: (idx as u32) + 1,
                name: s.name.clone(),
                comment: s.comment.clone(),
                root_path: s.path.clone(),
                policy: SharePolicy {
                    read_only: s.read_only,
                    guest_policy,
                },
            });
        }

        Ok(RuntimeConfig {
            server_name: raw.server.name,
            workgroup: raw.server.workgroup,
            listen: raw.server.listen,
            hosts_allow,
            require_encryption: raw.server.require_encryption,
            max_connections: raw.server.max_connections.max(1),
            users,
            shares,
        })
    }

    pub fn any_guest_enabled(&self) -> bool {
        self.shares
            .iter()
            .any(|s| !matches!(s.policy.guest_policy, GuestPolicy::Disabled))
    }

    pub fn find_share(&self, name: &str) -> Option<&ShareRuntime> {
        self.shares
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(name))
    }

    pub fn find_share_by_id(&self, share_id: u32) -> Option<&ShareRuntime> {
        self.shares.iter().find(|s| s.share_id == share_id)
    }
}
