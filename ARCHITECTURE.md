# rust-smbd Architecture and Verified Security Properties

`rust-smbd` is a minimal SMB 3.1.1 file server that replaces Samba for the `/data` share on `dantalion`. The project separates all security-critical protocol, path, authorization, and state-machine logic into a Verus-verified library crate (`smbd-core`), while keeping network I/O, cryptography, and Linux filesystem calls in a thin unverified shell (`rust-smbd` in `crates/smbd-server`).

## Crate Layout

- `crates/smbd-core` — Verus-verified core (`cargo verus verify`, zero `assume` or `admit`):
  - `src/wire.rs`: SMB 3.1.1 NetBIOS framing, SMB2 64-byte header, SMB2 Transform Header (`0xFD 'S' 'M' 'B'`), Negotiate/Session/Tree/Create/Close/Read/Write/Flush/QueryDir/QueryInfo/SetInfo parsers and serializers, and strict SMB 3.1.1 dialect selection.
  - `src/path.rs`: UTF-16LE SMB path decoder, canonicalization into validated component vectors (`CanonicalRelPath`), share-root confinement proofs, and component-exact subtree containment (`is_within_subtree`).
  - `src/policy.rs`: IPv4 CIDR `hosts_allow` filtering, share read-only enforcement, and scoped guest access control (`Disabled`, `ReadOnly`, `Scoped { read_prefixes, write_prefixes }`).
  - `src/state.rs`: Per-connection SMB 3.1.1 state machine (dialect negotiation, session table, tree table, file handle table, cross-session/cross-tree handle isolation, mandatory signing/encryption enforcement for authenticated sessions, handle access-mask enforcement, and credit / MessageId replay protection).
- `crates/smbd-server` — Thin audited unverified shell (Trusted Computing Base):
  - `src/config.rs`: TOML configuration loader and NT password hash helper.
  - `src/crypto.rs`: SHA-512 pre-authentication integrity hash, NTLMv2 + SPNEGO authentication, SP800-108 KDF, AES-128-CMAC signing, AES-128-GCM and AES-128-CCM encryption/decryption, and constant-time MAC verification (`subtle`).
  - `src/fs_bridge.rs`: Share-root `OwnedFd` and Linux `openat2(..., RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` filesystem operations.
  - `src/server.rs`: Bounded TCP listener, IPv4 allowlist check, per-connection dispatch loop calling `smbd-core` for every parse, authorization, and state transition.
  - `src/main.rs`: CLI entry point (`serve` and `hash-password`).
- `deploy/`:
  - `deploy/dantalion.toml`: Configuration for `dantalion`'s `/data` share.
  - `deploy/rust-smbd.service`: Hardened `systemd` service unit.

## Formally Verified Security Properties (`smbd-core`)

1. **Dialect Downgrade Prevention (`wire.rs`, `state.rs`)**: `select_dialect` returns `Some(0x0311)` if and only if the client offers SMB 3.1.1 (`0x0311`). The connection state machine invariant guarantees that every post-negotiate state has `dialect == 0x0311`.
2. **Memory Safety and Panic Freedom (`wire.rs`, `path.rs`, `policy.rs`, `state.rs`)**: Every parser, serializer, path validator, policy evaluator, and state transition is proved free of out-of-bounds access, integer overflow/underflow, and panics for arbitrary untrusted input.
3. **Share-Root Path Confinement (`path.rs`)**: Every `CanonicalRelPath` satisfies `is_confined_path`: every component is non-empty, is neither `.` nor `..`, and contains no `/`, `\`, NUL (`0x00`), or `:` (blocking drive letters and NTFS Alternate Data Streams). Combined with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` in `fs_bridge.rs`, no client can escape `/data`.
4. **Scoped Guest Access Confinement (`policy.rs`)**:
   - When `GuestPolicy::Disabled` is active, every guest operation returns `Err(AccessDenied)`.
   - When `GuestPolicy::ReadOnly` is active, every mutating guest operation (`Write`, `Create`, `Delete`, `SetInfo`, `Rename`) returns `Err(AccessDenied)`.
   - When `GuestPolicy::Scoped` is active, a mutating guest operation succeeds only if the canonical target path (and for `Rename`, both source and destination paths) lies within a configured `write_prefixes` subtree by exact component-prefix match.
   - When a share has `read_only = true`, every mutating operation for any principal returns `Err(AccessDenied)`.
5. **Session, Tree, and Handle Isolation (`state.rs`)**:
   - No post-negotiate command runs before negotiation completes.
   - Every tree connection belongs to an active session; every file handle belongs to an active tree and its owning session.
   - Handle lookup requires exact `(session_id, tree_id, file_id)` ownership; logging off a session or disconnecting a tree immediately invalidates all dependent trees and handles.
6. **Mandatory Transport Protection for Authenticated Sessions (`state.rs`)**: Any active authenticated session rejects post-authentication requests that are neither encrypted nor signed (and requires encryption when `encryption_required` is set).
7. **Handle Access-Mask Enforcement (`state.rs`)**: Read, write, and delete operations on a handle succeed only when the handle's `granted_access` bitmask permits the operation.
8. **MessageId Replay and Credit Accounting (`state.rs`)**: Duplicate `MessageId` values are rejected, and granted credits stay bounded by `MAX_CREDITS`.

## Trusted Computing Base (TCB)

The formal proofs assume correctness of:
- The Verus verifier, Z3 SMT solver, and Rust compiler (`1.100.1`).
- Audited RustCrypto crates (`aes`, `aes-gcm`, `ccm`, `cmac`, `sha2`, `hmac`, `md-5`, `md4`, `subtle`, `rand`).
- Linux kernel TCP stack and `openat2` VFS path confinement (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`).
- The thin dispatch glue in `crates/smbd-server` that connects network buffers to `smbd-core` and executes approved filesystem operations.
