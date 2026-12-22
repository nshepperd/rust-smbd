use vstd::prelude::*;

use crate::path::{is_within_subtree, CanonicalRelPath};
#[cfg(verus_only)]
use crate::path::{is_confined_path, is_within_subtree_spec, path_seq};

verus! {

/// Identity of an active SMB session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Principal {
    Authenticated { user_id: u64 },
    Guest,
}

/// Scoped guest access policy for a share.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuestPolicy {
    /// Guest sessions are completely denied.
    Disabled,
    /// Guest sessions may read any path in the share, but may never mutate anything.
    ReadOnly,
    /// Guest sessions may read only within `read_prefixes` (or the whole share if `read_all` is true)
    /// and may mutate ONLY within `write_prefixes`.
    Scoped {
        read_all: bool,
        read_prefixes: Vec<CanonicalRelPath>,
        write_prefixes: Vec<CanonicalRelPath>,
    },
}

/// Per-share access policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharePolicy {
    pub read_only: bool,
    pub guest_policy: GuestPolicy,
}

/// High-level filesystem operation intent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccessIntent {
    Read,
    Write,
    Create,
    Delete,
    SetInfo,
    Rename { dst: CanonicalRelPath },
}

/// Authorization errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthzError {
    AccessDenied,
    InvalidPath,
}

/// Specification: does an `AccessIntent` mutate filesystem state?
pub open spec fn intent_is_mutating_spec(intent: &AccessIntent) -> bool {
    match intent {
        AccessIntent::Read => false,
        AccessIntent::Write
        | AccessIntent::Create
        | AccessIntent::Delete
        | AccessIntent::SetInfo
        | AccessIntent::Rename { .. } => true,
    }
}

/// Executable check matching `intent_is_mutating_spec`.
pub fn intent_is_mutating(intent: &AccessIntent) -> (res: bool)
    ensures
        res == intent_is_mutating_spec(intent),
{
    match intent {
        AccessIntent::Read => false,
        AccessIntent::Write
        | AccessIntent::Create
        | AccessIntent::Delete
        | AccessIntent::SetInfo
        | AccessIntent::Rename { .. } => true,
    }
}

/// Specification: `path` lies within at least one prefix in `prefixes`.
pub open spec fn path_in_any_prefix_spec(
    path: &CanonicalRelPath,
    prefixes: Seq<CanonicalRelPath>,
) -> bool {
    exists|i: int|
        0 <= i < prefixes.len()
            && is_within_subtree_spec(path_seq(path), path_seq(&#[trigger] prefixes[i]))
}

/// Executable check matching `path_in_any_prefix_spec`.
pub fn path_in_any_prefix(path: &CanonicalRelPath, prefixes: &[CanonicalRelPath]) -> (res: bool)
    ensures
        res <==> path_in_any_prefix_spec(path, prefixes@),
{
    let mut i: usize = 0;
    while i < prefixes.len()
        invariant
            0 <= i <= prefixes.len(),
            forall|k: int|
                0 <= k < i ==> !is_within_subtree_spec(
                    path_seq(path),
                    path_seq(&#[trigger] prefixes@[k]),
                ),
        decreases prefixes.len() - i,
    {
        if is_within_subtree(path, &prefixes[i]) {
            assert(0 <= (i as int) < prefixes@.len());
            assert(is_within_subtree_spec(path_seq(path), path_seq(&prefixes@[i as int])));
            return true;
        }
        i += 1;
    }
    false
}

/// Specification: is `principal` authorized to perform `intent` on `path` under `policy`?
pub open spec fn path_op_authorized_spec(
    principal: Principal,
    policy: &SharePolicy,
    path: &CanonicalRelPath,
    intent: &AccessIntent,
) -> bool {
    if intent_is_mutating_spec(intent) && policy.read_only {
        false
    } else {
        match principal {
            Principal::Authenticated { .. } => true,
            Principal::Guest => match &policy.guest_policy {
                GuestPolicy::Disabled => false,
                GuestPolicy::ReadOnly => !intent_is_mutating_spec(intent),
                GuestPolicy::Scoped { read_all, read_prefixes, write_prefixes } => {
                    match intent {
                        AccessIntent::Read => {
                            *read_all
                                || path_in_any_prefix_spec(path, read_prefixes@)
                                || path_in_any_prefix_spec(path, write_prefixes@)
                        }
                        AccessIntent::Write
                        | AccessIntent::Create
                        | AccessIntent::Delete
                        | AccessIntent::SetInfo => {
                            path_in_any_prefix_spec(path, write_prefixes@)
                        }
                        AccessIntent::Rename { dst } => {
                            path_in_any_prefix_spec(path, write_prefixes@)
                                && path_in_any_prefix_spec(dst, write_prefixes@)
                        }
                    }
                }
            },
        }
    }
}

/// Formally verified authorization gate for every share path operation.
///
/// Proved security properties:
/// 1. Read-only share enforcement: no mutating intent succeeds when `policy.read_only == true`.
/// 2. Guest disabled denial: no guest operation succeeds under `GuestPolicy::Disabled`.
/// 3. Guest write confinement: a mutating guest operation succeeds ONLY under `GuestPolicy::Scoped`
///    and ONLY when the target path (and destination path for `Rename`) is component-exact within
///    one of `write_prefixes`.
pub fn authorize_path_op(
    principal: Principal,
    policy: &SharePolicy,
    path: &CanonicalRelPath,
    intent: &AccessIntent,
) -> (res: Result<(), AuthzError>)
    requires
        is_confined_path(path),
        match intent {
            AccessIntent::Rename { dst } => is_confined_path(dst),
            _ => true,
        },
    ensures
        res.is_ok() <==> path_op_authorized_spec(principal, policy, path, intent),
        // Explicit security theorems in the postcondition:
        (intent_is_mutating_spec(intent) && policy.read_only) ==> res.is_err(),
        (principal == Principal::Guest && policy.guest_policy == GuestPolicy::Disabled)
            ==> res.is_err(),
        (principal == Principal::Guest && intent_is_mutating_spec(intent) && res.is_ok()) ==> (
            match &policy.guest_policy {
                GuestPolicy::Scoped { write_prefixes, .. } => {
                    path_in_any_prefix_spec(path, write_prefixes@) && match intent {
                        AccessIntent::Rename { dst } => path_in_any_prefix_spec(
                            dst,
                            write_prefixes@,
                        ),
                        _ => true,
                    }
                }
                _ => false,
            }
        ),
{
    let mutating = intent_is_mutating(intent);
    if mutating && policy.read_only {
        return Err(AuthzError::AccessDenied);
    }
    match principal {
        Principal::Authenticated { .. } => Ok(()),
        Principal::Guest => match &policy.guest_policy {
            GuestPolicy::Disabled => Err(AuthzError::AccessDenied),
            GuestPolicy::ReadOnly => {
                if mutating {
                    Err(AuthzError::AccessDenied)
                } else {
                    Ok(())
                }
            }
            GuestPolicy::Scoped { read_all, read_prefixes, write_prefixes } => match intent {
                AccessIntent::Read => {
                    if *read_all
                        || path_in_any_prefix(path, read_prefixes.as_slice())
                        || path_in_any_prefix(path, write_prefixes.as_slice())
                    {
                        Ok(())
                    } else {
                        Err(AuthzError::AccessDenied)
                    }
                }
                AccessIntent::Write
                | AccessIntent::Create
                | AccessIntent::Delete
                | AccessIntent::SetInfo => {
                    if path_in_any_prefix(path, write_prefixes.as_slice()) {
                        Ok(())
                    } else {
                        Err(AuthzError::AccessDenied)
                    }
                }
                AccessIntent::Rename { dst } => {
                    if path_in_any_prefix(path, write_prefixes.as_slice())
                        && path_in_any_prefix(dst, write_prefixes.as_slice())
                    {
                        Ok(())
                    } else {
                        Err(AuthzError::AccessDenied)
                    }
                }
            },
        },
    }
}

/// IPv4 CIDR allowlist entry (e.g. `192.168.1.0/24`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Cidr {
    pub network: u32,
    pub prefix_len: u8,
}

/// Specification: IPv4 address `ip` matches CIDR `(network, prefix_len)`.
pub open spec fn cidr_matches_spec(ip: u32, rule: Ipv4Cidr) -> bool {
    if rule.prefix_len == 0 {
        true
    } else if rule.prefix_len > 32 {
        false
    } else {
        let shift: u32 = (32u8 - rule.prefix_len) as u32;
        (ip >> shift) == (rule.network >> shift)
    }
}

/// Executable IPv4 CIDR match.
pub fn cidr_matches(ip: u32, rule: Ipv4Cidr) -> (res: bool)
    ensures
        res == cidr_matches_spec(ip, rule),
{
    if rule.prefix_len == 0 {
        true
    } else if rule.prefix_len > 32 {
        false
    } else {
        let shift: u32 = (32u8 - rule.prefix_len) as u32;
        (ip >> shift) == (rule.network >> shift)
    }
}

/// Verified `hosts_allow` IPv4 allowlist check.
/// Returns `true` iff at least one CIDR rule matches `ip`.
pub fn is_ipv4_allowed(ip: u32, rules: &[Ipv4Cidr]) -> (res: bool)
    ensures
        res <==> exists|i: int| 0 <= i < rules@.len() && cidr_matches_spec(ip, #[trigger] rules@[i]),
{
    let mut i: usize = 0;
    while i < rules.len()
        invariant
            0 <= i <= rules.len(),
            forall|k: int| 0 <= k < i ==> !cidr_matches_spec(ip, #[trigger] rules@[k]),
        decreases rules.len() - i,
    {
        if cidr_matches(ip, rules[i]) {
            assert(0 <= (i as int) < rules@.len());
            assert(cidr_matches_spec(ip, rules@[i as int]));
            return true;
        }
        i += 1;
    }
    false
}

} // verus!
