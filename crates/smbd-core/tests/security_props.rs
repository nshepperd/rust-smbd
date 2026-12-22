use smbd_core::path::{is_within_subtree, parse_smb_utf16_path, parse_utf8_rel_path};
use smbd_core::policy::{
    authorize_path_op, is_ipv4_allowed, AccessIntent, GuestPolicy, Ipv4Cidr, Principal,
    SharePolicy,
};
use smbd_core::state::{ConnState, StateError, FILE_CREATE, FILE_OPEN};
use smbd_core::wire::select_dialect_311;
use smbd_core::{FILE_READ_DATA, FILE_WRITE_DATA, SMB2_DIALECT_311};

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

#[test]
fn path_traversal_and_ads_rejected() {
    assert!(parse_smb_utf16_path(&utf16le("..\\etc\\passwd")).is_err());
    assert!(parse_smb_utf16_path(&utf16le("foo\\..\\bar")).is_err());
    assert!(parse_smb_utf16_path(&utf16le(".")).is_err());
    assert!(parse_smb_utf16_path(&utf16le("C:\\Windows\\system32")).is_err());
    assert!(parse_smb_utf16_path(&utf16le("file.txt:secret_stream")).is_err());
    assert!(parse_smb_utf16_path(&[0x61, 0x00, 0x00, 0x00]).is_err()); // embedded NUL
    assert!(parse_smb_utf16_path(&[0x61]).is_err()); // odd UTF-16 byte length

    let ok = parse_smb_utf16_path(&utf16le("incoming\\sub\\file.txt")).unwrap();
    assert_eq!(ok.to_linux_rel_bytes(), b"incoming/sub/file.txt");
    let root = parse_smb_utf16_path(&utf16le("")).unwrap();
    assert_eq!(root.to_linux_rel_bytes(), b".");
}

#[test]
fn subtree_prefix_is_component_exact() {
    let prefix = parse_utf8_rel_path(b"incoming").unwrap();
    let inside = parse_utf8_rel_path(b"incoming/a.txt").unwrap();
    let sibling_trap = parse_utf8_rel_path(b"incoming_evil/a.txt").unwrap();

    assert!(is_within_subtree(&inside, &prefix));
    assert!(!is_within_subtree(&sibling_trap, &prefix));
}

#[test]
fn scoped_guest_policy_confinement() {
    let policy = SharePolicy {
        read_only: false,
        guest_policy: GuestPolicy::Scoped {
            read_all: true,
            read_prefixes: vec![],
            write_prefixes: vec![parse_utf8_rel_path(b"incoming").unwrap()],
        },
    };
    let root_file = parse_utf8_rel_path(b"secret.txt").unwrap();
    let allowed_file = parse_utf8_rel_path(b"incoming/upload.txt").unwrap();
    let allowed_dst = parse_utf8_rel_path(b"incoming/renamed.txt").unwrap();
    let sibling_trap = parse_utf8_rel_path(b"incoming_evil/upload.txt").unwrap();

    // Guest can read anywhere, write ONLY inside `incoming`.
    assert!(authorize_path_op(Principal::Guest, &policy, &root_file, &AccessIntent::Read).is_ok());
    assert!(authorize_path_op(Principal::Guest, &policy, &root_file, &AccessIntent::Write).is_err());
    assert!(authorize_path_op(Principal::Guest, &policy, &root_file, &AccessIntent::Delete).is_err());
    assert!(authorize_path_op(Principal::Guest, &policy, &allowed_file, &AccessIntent::Write).is_ok());
    assert!(authorize_path_op(Principal::Guest, &policy, &sibling_trap, &AccessIntent::Write).is_err());

    // Rename requires BOTH src and dst inside `write_prefixes`.
    assert!(authorize_path_op(
        Principal::Guest,
        &policy,
        &allowed_file,
        &AccessIntent::Rename { dst: allowed_dst },
    )
    .is_ok());
    assert!(authorize_path_op(
        Principal::Guest,
        &policy,
        &allowed_file,
        &AccessIntent::Rename { dst: root_file },
    )
    .is_err());
}

#[test]
fn dialect_and_state_machine_invariants() {
    assert_eq!(select_dialect_311(&[0x0202, 0x0210, 0x0300, 0x0302]), None);
    assert_eq!(
        select_dialect_311(&[0x0202, 0x0300, 0x0311]),
        Some(SMB2_DIALECT_311)
    );

    let mut conn = ConnState::new();
    // Rejects legacy-only negotiate.
    assert_eq!(
        conn.negotiate(&[0x0300, 0x0302], true),
        Err(StateError::UnsupportedDialect)
    );
    // Accepts 0x0311.
    assert_eq!(conn.negotiate(&[0x0311], true), Ok(SMB2_DIALECT_311));

    // Activate authenticated session requiring encryption.
    conn.activate_session(10, Principal::Authenticated { user_id: 1 }, true, true)
        .unwrap();
    // Unsigned/unencrypted request rejected.
    assert_eq!(
        conn.check_transport_security(10, false, false),
        Err(StateError::TransportSecurityRequired)
    );
    // Signed-only rejected when encryption_required = true.
    assert_eq!(
        conn.check_transport_security(10, false, true),
        Err(StateError::TransportSecurityRequired)
    );
    // Encrypted accepted.
    assert!(conn.check_transport_security(10, true, false).is_ok());

    // Tree connect & handle isolation across sessions.
    conn.tree_connect(10, 1, 1, true, false).unwrap();
    conn.activate_session(20, Principal::Guest, false, false)
        .unwrap();
    let policy = SharePolicy {
        read_only: false,
        guest_policy: GuestPolicy::ReadOnly,
    };
    let p = parse_utf8_rel_path(b"hello.txt").unwrap();
    let (granted, _) = conn
        .open_handle(10, 1, 1, &policy, p, FILE_READ_DATA | FILE_WRITE_DATA, FILE_CREATE, false, 1, 1, true, false)
        .unwrap();
    assert_ne!(granted & FILE_WRITE_DATA, 0);

    // Session 20 (Guest) cannot access Session 10's handle!
    assert_eq!(
        conn.authorize_handle_read(20, 1, 1, 1, false, false),
        Err(StateError::HandleNotFound)
    );

    // Replay protection.
    assert!(conn.consume_message_id(0, 1, 10).is_ok());
    assert_eq!(
        conn.consume_message_id(0, 1, 1),
        Err(StateError::ReplayedMessageId)
    );
    assert!(conn.consume_message_id(1, 1, 1).is_ok());

    // Guest read-only open succeeds for FILE_OPEN, fails for FILE_CREATE.
    conn.tree_connect(20, 2, 1, false, false).unwrap();
    let p2 = parse_utf8_rel_path(b"hello.txt").unwrap();
    assert_eq!(
        conn.open_handle(20, 2, 1, &policy, p2.clone(), FILE_READ_DATA, FILE_CREATE, false, 2, 2, false, false),
        Err(StateError::AccessDenied)
    );
    let (g_granted, _) = conn
        .open_handle(20, 2, 1, &policy, p2, FILE_READ_DATA, FILE_OPEN, false, 2, 2, false, false)
        .unwrap();
    assert_eq!(g_granted & FILE_WRITE_DATA, 0);
    assert_eq!(
        conn.authorize_handle_write(20, 2, 2, 2, false, false),
        Err(StateError::AccessDenied)
    );
}

#[test]
fn ipv4_allowlist_matching() {
    let rules = vec![
        Ipv4Cidr {
            network: 0xC0A8_0100, // 192.168.1.0/24
            prefix_len: 24,
        },
        Ipv4Cidr {
            network: 0x7F00_0000, // 127.0.0.0/8
            prefix_len: 8,
        },
    ];
    assert!(is_ipv4_allowed(0xC0A8_012A, &rules)); // 192.168.1.42
    assert!(is_ipv4_allowed(0x7F00_0001, &rules)); // 127.0.0.1
    assert!(!is_ipv4_allowed(0xC0A8_0201, &rules)); // 192.168.2.1
    assert!(!is_ipv4_allowed(0x0A00_0001, &rules)); // 10.0.0.1
}
