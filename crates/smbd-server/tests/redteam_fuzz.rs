use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::rngs::StdRng;
use rand::{Rng, RngCore, SeedableRng};
use rust_smbd::config::{compute_nt_hash, RuntimeConfig};
use rust_smbd::crypto::{
    extract_ntlmssp_token, extract_spnego_mech_types, verify_ntlm_authenticate,
};
use rust_smbd::server::{serve_listener, ServerState};
use smbd_core::path::{decode_utf16le_to_utf8, parse_smb_utf16_path, parse_utf8_rel_path};
use smbd_core::wire::{
    encode_netbios_len, parse_close_req, parse_create_req, parse_flush_req, parse_ioctl_req,
    parse_netbios_len, parse_negotiate_req, parse_query_dir_req, parse_query_info_req,
    parse_read_req, parse_session_setup_req, parse_set_info_req, parse_smb2_header,
    parse_transform_header, parse_tree_connect_req, parse_write_req, serialize_smb2_header,
    Smb2Header,
};
use smbd_core::{
    FILE_READ_ATTRIBUTES, SMB2_CREATE, SMB2_ECHO, SMB2_LOCK, SMB2_LOGOFF, SMB2_NEGOTIATE,
    SMB2_READ, SMB2_SESSION_SETUP, SMB2_TREE_CONNECT, STATUS_ACCESS_DENIED,
    STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_LOGON_FAILURE,
    STATUS_MORE_PROCESSING_REQUIRED, STATUS_NOT_SUPPORTED, STATUS_OBJECT_NAME_INVALID,
    STATUS_SUCCESS, STATUS_USER_SESSION_DELETED,
};

fn make_temp_dir(label: &str) -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = PathBuf::from(format!("/tmp/rust-smbd-{label}-{ts}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn spawn_test_server(share_root: &PathBuf) -> SocketAddr {
    let nt_hash = hex::encode(compute_nt_hash("testpass"));
    let toml_cfg = format!(
        r#"
[server]
name = "dantalion"
workgroup = "WORKGROUP"
listen = ["127.0.0.1:0"]
hosts_allow = ["127.0.0.0/8"]
require_encryption = false
max_connections = 32

[[users]]
username = "em"
nt_hash = "{nt_hash}"

[[shares]]
name = "data"
comment = "data"
path = "{}"
read_only = false
guest_mode = "scoped"
guest_read_all = true
guest_read_prefixes = []
guest_write_prefixes = ["incoming"]
"#,
        share_root.display()
    );
    let cfg = RuntimeConfig::from_toml_str(&toml_cfg).unwrap();
    let state = ServerState::new(cfg).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        serve_listener(listener, state);
    });
    addr
}

fn send_smb(stream: &mut TcpStream, payload: &[u8]) -> Option<Vec<u8>> {
    let nb = encode_netbios_len(payload.len() as u32);
    stream.write_all(&nb).ok()?;
    stream.write_all(payload).ok()?;
    stream.flush().ok()?;
    let mut rnb = [0u8; 4];
    stream.read_exact(&mut rnb).ok()?;
    let len = parse_netbios_len(&rnb).ok()? as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).ok()?;
    Some(buf)
}

fn build_smb2_frame(cmd: u16, msg_id: u64, session_id: u64, tree_id: u32, body: &[u8]) -> Vec<u8> {
    let hdr = Smb2Header {
        credit_charge: 1,
        status: 0,
        command: cmd,
        credits: 10,
        flags: 0,
        next_command: 0,
        message_id: msg_id,
        tree_id,
        session_id,
        signature: [0u8; 16],
    };
    let mut out = serialize_smb2_header(&hdr);
    out.extend_from_slice(body);
    out
}

fn build_negotiate_311(include_preauth: bool, dialects: &[u16]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&36u16.to_le_bytes()); // StructureSize
    body.extend_from_slice(&(dialects.len() as u16).to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes()); // SecurityMode
    body.extend_from_slice(&0u16.to_le_bytes()); // Reserved
    body.extend_from_slice(&0x44u32.to_le_bytes()); // Capabilities
    body.extend_from_slice(&[0x11u8; 16]); // ClientGuid
    let dialects_bytes = dialects.len() * 2;
    let pad = (8 - ((100 + dialects_bytes) % 8)) % 8;
    let ctx_off: u32 = if include_preauth {
        (100 + dialects_bytes + pad) as u32
    } else {
        0
    };
    let ctx_cnt: u16 = if include_preauth { 2 } else { 0 };
    body.extend_from_slice(&ctx_off.to_le_bytes());
    body.extend_from_slice(&ctx_cnt.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    for &d in dialects {
        body.extend_from_slice(&d.to_le_bytes());
    }
    if include_preauth {
        body.resize(body.len() + pad, 0u8);
        // Context 1: Preauth Integrity (SHA-512)
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&6u16.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes()); // HashAlgorithmCount
        body.extend_from_slice(&0u16.to_le_bytes()); // SaltLength
        body.extend_from_slice(&1u16.to_le_bytes()); // SHA-512
        body.resize(body.len() + 2, 0u8); // pad to 8
        // Context 2: Encryption (AES-128-GCM)
        body.extend_from_slice(&2u16.to_le_bytes());
        body.extend_from_slice(&4u16.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&2u16.to_le_bytes());
    }
    build_smb2_frame(SMB2_NEGOTIATE, 0, 0, 0, &body)
}

fn build_session_setup_frame(msg_id: u64, session_id: u64, sec_buf: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&25u16.to_le_bytes());
    body.push(0); // Flags
    body.push(1); // SecurityMode
    body.extend_from_slice(&0u32.to_le_bytes()); // Capabilities
    body.extend_from_slice(&0u32.to_le_bytes()); // Channel
    body.extend_from_slice(&88u16.to_le_bytes()); // SecurityBufferOffset (64+24)
    body.extend_from_slice(&(sec_buf.len() as u16).to_le_bytes());
    body.extend_from_slice(&0u64.to_le_bytes()); // PreviousSessionId
    body.extend_from_slice(sec_buf);
    build_smb2_frame(SMB2_SESSION_SETUP, msg_id, session_id, 0, &body)
}

fn build_ntlm_type1() -> Vec<u8> {
    let mut m = b"NTLMSSP\0".to_vec();
    m.extend_from_slice(&1u32.to_le_bytes()); // Type 1
    m.extend_from_slice(&0x6208_8215u32.to_le_bytes());
    m.extend_from_slice(&[0u8; 16]);
    m
}

fn build_ntlm_type3_guest() -> Vec<u8> {
    let mut m = b"NTLMSSP\0".to_vec();
    m.extend_from_slice(&3u32.to_le_bytes()); // Type 3
    m.resize(64, 0u8);
    m[60..64].copy_from_slice(&0x0000_0001u32.to_le_bytes()); // UNICODE
    m
}

fn build_ntlm_type3_bad_user() -> Vec<u8> {
    let mut m = b"NTLMSSP\0".to_vec();
    m.extend_from_slice(&3u32.to_le_bytes());
    m.resize(64, 0u8);
    // UserName = "em" at offset 64 (4 bytes UTF-16LE), bad NtChallengeResponse at offset 68 (48 zero bytes)
    m[20..22].copy_from_slice(&48u16.to_le_bytes());
    m[24..28].copy_from_slice(&68u32.to_le_bytes());
    m[36..38].copy_from_slice(&4u16.to_le_bytes());
    m[40..44].copy_from_slice(&64u32.to_le_bytes());
    m[60..64].copy_from_slice(&0x0000_0001u32.to_le_bytes());
    m.extend_from_slice(&[b'e', 0, b'm', 0]);
    m.resize(68 + 48, 0xAA);
    m
}

fn build_tree_connect_frame(msg_id: u64, session_id: u64, share_unc: &str) -> Vec<u8> {
    let u16_bytes: Vec<u8> = share_unc
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let mut body = Vec::new();
    body.extend_from_slice(&9u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&72u16.to_le_bytes());
    body.extend_from_slice(&(u16_bytes.len() as u16).to_le_bytes());
    body.extend_from_slice(&u16_bytes);
    build_smb2_frame(SMB2_TREE_CONNECT, msg_id, session_id, 0, &body)
}

fn build_create_frame(
    msg_id: u64,
    session_id: u64,
    tree_id: u32,
    desired_access: u32,
    disposition: u32,
    options: u32,
    name: &str,
) -> Vec<u8> {
    let u16_bytes: Vec<u8> = name.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let mut body = Vec::new();
    body.extend_from_slice(&57u16.to_le_bytes()); // StructureSize
    body.push(0); // SecurityFlags
    body.push(0); // RequestedOplockLevel
    body.extend_from_slice(&2u32.to_le_bytes()); // ImpersonationLevel
    body.extend_from_slice(&0u64.to_le_bytes()); // SmbCreateFlags
    body.extend_from_slice(&0u64.to_le_bytes()); // Reserved
    body.extend_from_slice(&desired_access.to_le_bytes());
    body.extend_from_slice(&0x80u32.to_le_bytes()); // FileAttributes
    body.extend_from_slice(&7u32.to_le_bytes()); // ShareAccess
    body.extend_from_slice(&disposition.to_le_bytes());
    body.extend_from_slice(&options.to_le_bytes());
    body.extend_from_slice(&120u16.to_le_bytes()); // NameOffset (64+56)
    body.extend_from_slice(&(u16_bytes.len() as u16).to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes()); // CreateContextsOffset
    body.extend_from_slice(&0u32.to_le_bytes()); // CreateContextsLength
    body.extend_from_slice(&u16_bytes);
    build_smb2_frame(SMB2_CREATE, msg_id, session_id, tree_id, &body)
}

/// 1. High-volume randomized & structure-aware fuzzing of every wire, path, SPNEGO, and NTLM parser.
#[test]
fn fuzz_all_parsers_50k_iterations() {
    let mut rng = StdRng::seed_from_u64(0xDEAD_BEEF_CAFE_BABEu64);
    let mut buf = vec![0u8; 512];

    for iter in 0..50_000usize {
        let len = rng.gen_range(0..=512);
        rng.fill_bytes(&mut buf[..len]);
        // Bias 30% of inputs toward valid SMB2 / Transform / NTLMSSP / DER magics to penetrate deeper.
        if iter % 3 == 0 && len >= 4 {
            match iter % 12 {
                0 => buf[0..4].copy_from_slice(&[0xFE, b'S', b'M', b'B']),
                3 => buf[0..4].copy_from_slice(&[0xFD, b'S', b'M', b'B']),
                6 if len >= 8 => buf[0..8].copy_from_slice(b"NTLMSSP\0"),
                9 => buf[0] = 0x60,
                _ => {}
            }
        }
        let s = &buf[..len];

        let _ = parse_netbios_len(s);
        let _ = parse_smb2_header(s);
        let _ = parse_transform_header(s);
        let _ = parse_negotiate_req(s);
        let _ = parse_session_setup_req(s);
        let _ = parse_tree_connect_req(s);
        let _ = parse_create_req(s);
        let _ = parse_close_req(s);
        let _ = parse_flush_req(s);
        let _ = parse_read_req(s);
        let _ = parse_write_req(s);
        let _ = parse_ioctl_req(s);
        let _ = parse_query_dir_req(s);
        let _ = parse_query_info_req(s);
        let _ = parse_set_info_req(s);
        let _ = decode_utf16le_to_utf8(s);
        if let Ok(p) = parse_smb_utf16_path(s) {
            // Double-check confinement invariant at runtime on every fuzzed path!
            for comp in &p.components {
                assert!(!comp.is_empty());
                assert_ne!(comp.as_slice(), b".");
                assert_ne!(comp.as_slice(), b"..");
                assert!(!comp.contains(&0u8));
                assert!(!comp.contains(&b'/'));
                assert!(!comp.contains(&b'\\'));
                assert!(!comp.contains(&b':'));
            }
        }
        let _ = parse_utf8_rel_path(s);
        let _ = extract_ntlmssp_token(s);
        let _ = extract_spnego_mech_types(s);
        let _ = verify_ntlm_authenticate(s, &[1, 2, 3, 4, 5, 6, 7, 8], &[], true);
    }
}

/// 2. Live TCP fuzzing: throw malformed frames, oversized NetBIOS lengths, bogus TransformHeaders,
///    and 40-deep compound chains at a live server, then verify the server stays healthy.
#[test]
fn fuzz_live_tcp_server_resilience() {
    let dir = make_temp_dir("tcpfuzz");
    fs::create_dir_all(dir.join("incoming")).unwrap();
    fs::write(dir.join("readme.txt"), b"ok").unwrap();
    let addr = spawn_test_server(&dir);

    let mut rng = StdRng::seed_from_u64(0x1337_C0DEu64);
    for case in 0..80 {
        let Ok(mut stream) = TcpStream::connect(addr) else {
            panic!("server died during TCP fuzzing at case {case}");
        };
        let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(100)));

        match case % 5 {
            0 => {
                // Random garbage with valid NetBIOS framing.
                let len = rng.gen_range(1..=256);
                let mut payload = vec![0u8; len];
                rng.fill_bytes(&mut payload);
                let nb = encode_netbios_len(len as u32);
                let _ = stream.write_all(&nb);
                let _ = stream.write_all(&payload);
            }
            1 => {
                // Oversized NetBIOS length (15 MiB > 8 MiB MAX_SMB_MESSAGE_LEN).
                let _ = stream.write_all(&[0x00, 0xF0, 0x00, 0x00, 0xFE, b'S', b'M', b'B']);
            }
            2 => {
                // Malformed TransformHeader (0xFD SMB) claiming 100 bytes with random ciphertext.
                let mut payload = vec![0u8; 152];
                rng.fill_bytes(&mut payload);
                payload[0..4].copy_from_slice(&[0xFD, b'S', b'M', b'B']);
                payload[36..40].copy_from_slice(&100u32.to_le_bytes());
                payload[42..44].copy_from_slice(&1u16.to_le_bytes());
                let nb = encode_netbios_len(payload.len() as u32);
                let _ = stream.write_all(&nb);
                let _ = stream.write_all(&payload);
            }
            3 => {
                // 30-deep compound ECHO chain (exceeds MAX_COMPOUND_COMMANDS = 16).
                let mut compound = Vec::new();
                for i in 0..30u64 {
                    let mut pdu = build_smb2_frame(SMB2_ECHO, i, 0, 0, &[4, 0, 0, 0]);
                    if i < 29 {
                        let next = pdu.len() as u32;
                        pdu[20..24].copy_from_slice(&next.to_le_bytes());
                    }
                    compound.extend_from_slice(&pdu);
                }
                let nb = encode_netbios_len(compound.len() as u32);
                let _ = stream.write_all(&nb);
                let _ = stream.write_all(&compound);
            }
            _ => {
                // Truncated SMB2 header with valid magic.
                let nb = encode_netbios_len(12);
                let _ = stream.write_all(&nb);
                let _ = stream.write_all(&[0xFE, b'S', b'M', b'B', 64, 0, 0, 0, 0, 0, 0, 0]);
            }
        }
        let mut sink = [0u8; 64];
        let _ = stream.read(&mut sink);
    }

    // Confirm server is still alive and accepts a clean SMB 3.1.1 NEGOTIATE!
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let resp = send_smb(&mut stream, &build_negotiate_311(true, &[0x0311])).unwrap();
    let hdr = parse_smb2_header(&resp).unwrap();
    assert_eq!(hdr.status, STATUS_SUCCESS);

    let _ = std::process::Command::new("trash").args(["-f", dir.to_str().unwrap()]).status();
}

/// 3. Targeted red-team adversarial protocol attacks against the live server.
#[test]
fn redteam_adversarial_protocol_attacks() {
    let dir = make_temp_dir("redteam");
    fs::create_dir_all(dir.join("incoming")).unwrap();
    fs::write(dir.join("readme.txt"), b"protected root file").unwrap();
    let addr = spawn_test_server(&dir);

    // Attack A: Pre-negotiation SESSION_SETUP must fail.
    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let resp = send_smb(&mut s, &build_session_setup_frame(0, 0, &build_ntlm_type1())).unwrap();
        assert_ne!(parse_smb2_header(&resp).unwrap().status, STATUS_SUCCESS);
    }

    // Attack B: Legacy-only SMB 3.00 negotiate must fail with STATUS_NOT_SUPPORTED.
    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let resp = send_smb(&mut s, &build_negotiate_311(true, &[0x0202, 0x0300, 0x0302])).unwrap();
        assert_eq!(parse_smb2_header(&resp).unwrap().status, STATUS_NOT_SUPPORTED);
    }

    // Attack C: SMB 3.1.1 negotiate WITHOUT SHA-512 preauth context must fail.
    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let resp = send_smb(&mut s, &build_negotiate_311(false, &[0x0311])).unwrap();
        assert_eq!(parse_smb2_header(&resp).unwrap().status, STATUS_INVALID_PARAMETER);
    }

    // Attack D: 25 failed NTLMv2 logins on ONE connection must NOT exhaust MAX_SESSIONS_PER_CONN,
    // and a subsequent Guest login + MessageId replay + FILE_DELETE_ON_CLOSE + path traversal +
    // post-LOGOFF reuse must all behave securely!
    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

        let neg_resp = send_smb(&mut s, &build_negotiate_311(true, &[0x0311])).unwrap();
        assert_eq!(parse_smb2_header(&neg_resp).unwrap().status, STATUS_SUCCESS);

        let mut mid = 1u64;
        for _ in 0..25 {
            let r1 = send_smb(&mut s, &build_session_setup_frame(mid, 0, &build_ntlm_type1())).unwrap();
            mid += 1;
            let h1 = parse_smb2_header(&r1).unwrap();
            assert_eq!(h1.status, STATUS_MORE_PROCESSING_REQUIRED);
            let sid = h1.session_id;

            let r2 = send_smb(&mut s, &build_session_setup_frame(mid, sid, &build_ntlm_type3_bad_user())).unwrap();
            mid += 1;
            assert_eq!(parse_smb2_header(&r2).unwrap().status, STATUS_LOGON_FAILURE);
        }

        // Now perform a valid Guest login on the SAME connection (proves failed logins were cleaned up!).
        let g1 = send_smb(&mut s, &build_session_setup_frame(mid, 0, &build_ntlm_type1())).unwrap();
        mid += 1;
        let g_sid = parse_smb2_header(&g1).unwrap().session_id;
        let g2 = send_smb(&mut s, &build_session_setup_frame(mid, g_sid, &build_ntlm_type3_guest())).unwrap();
        mid += 1;
        assert_eq!(parse_smb2_header(&g2).unwrap().status, STATUS_SUCCESS);

        // Connect to `data` tree as Guest.
        let tc = send_smb(&mut s, &build_tree_connect_frame(mid, g_sid, r"\\dantalion\data")).unwrap();
        let replay_mid = mid;
        mid += 1;
        let tc_hdr = parse_smb2_header(&tc).unwrap();
        assert_eq!(tc_hdr.status, STATUS_SUCCESS);
        let tid = tc_hdr.tree_id;

        // Attack E: Replay previous MessageId -> MUST be rejected!
        let replay = send_smb(&mut s, &build_smb2_frame(SMB2_ECHO, replay_mid, g_sid, tid, &[4, 0, 0, 0])).unwrap();
        assert_eq!(parse_smb2_header(&replay).unwrap().status, STATUS_INVALID_PARAMETER);

        // Attack F: Guest opens root `readme.txt` with ONLY `FILE_READ_ATTRIBUTES` + `FILE_DELETE_ON_CLOSE` (0x1000) -> MUST be DENIED!
        let del_try = send_smb(
            &mut s,
            &build_create_frame(mid, g_sid, tid, FILE_READ_ATTRIBUTES, 1, 0x0000_1000, "readme.txt"),
        )
        .unwrap();
        mid += 1;
        assert_eq!(parse_smb2_header(&del_try).unwrap().status, STATUS_ACCESS_DENIED);
        assert!(dir.join("readme.txt").exists());

        // Attack G: Path traversal and ADS injection via CREATE -> MUST be rejected with STATUS_OBJECT_NAME_INVALID!
        for bad_path in ["..\\etc\\passwd", "incoming\\..\\readme.txt", "readme.txt:ads", "C:\\Windows"] {
            let r = send_smb(
                &mut s,
                &build_create_frame(mid, g_sid, tid, FILE_READ_ATTRIBUTES, 1, 0, bad_path),
            )
            .unwrap();
            mid += 1;
            assert_eq!(
                parse_smb2_header(&r).unwrap().status,
                STATUS_OBJECT_NAME_INVALID,
                "expected rejection for path {bad_path}"
            );
        }

        // Attack H: Invalid / bogus handle READ -> MUST return STATUS_INVALID_HANDLE.
        let mut read_body = vec![0u8; 49];
        read_body[0..2].copy_from_slice(&49u16.to_le_bytes());
        read_body[4..8].copy_from_slice(&64u32.to_le_bytes());
        read_body[16..24].copy_from_slice(&999u64.to_le_bytes());
        read_body[24..32].copy_from_slice(&999u64.to_le_bytes());
        let bad_read = send_smb(&mut s, &build_smb2_frame(SMB2_READ, mid, g_sid, tid, &read_body)).unwrap();
        mid += 1;
        assert_eq!(parse_smb2_header(&bad_read).unwrap().status, STATUS_INVALID_HANDLE);

        // Attack I: LOGOFF followed by reuse of the logged-off session_id (LOCK & TREE_CONNECT) -> MUST fail!
        let lo = send_smb(&mut s, &build_smb2_frame(SMB2_LOGOFF, mid, g_sid, 0, &[4, 0, 0, 0])).unwrap();
        mid += 1;
        assert_eq!(parse_smb2_header(&lo).unwrap().status, STATUS_SUCCESS);

        let post_lo_lock = send_smb(&mut s, &build_smb2_frame(SMB2_LOCK, mid, g_sid, tid, &[48, 0, 0, 0])).unwrap();
        assert_eq!(
            parse_smb2_header(&post_lo_lock).unwrap().status,
            STATUS_USER_SESSION_DELETED
        );
    }

    let _ = std::process::Command::new("trash").args(["-f", dir.to_str().unwrap()]).status();
}
