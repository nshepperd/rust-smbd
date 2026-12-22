use std::collections::HashMap;
use std::io::{self, IoSlice, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use log::{debug, info, warn};
use rand::RngCore;
use smbd_core::path::{parse_smb_utf16_path, CanonicalRelPath};
use smbd_core::policy::{
    authorize_path_op, is_ipv4_allowed, AccessIntent, GuestPolicy, Principal,
};
use smbd_core::state::{ConnState, StateError, FILE_OPEN};
use smbd_core::wire::{
    encode_netbios_len, parse_close_req, parse_create_req, parse_flush_req, parse_ioctl_req,
    parse_netbios_len, parse_negotiate_req, parse_query_dir_req, parse_query_info_req,
    parse_read_req, parse_session_setup_req, parse_set_info_req, parse_smb2_header,
    parse_transform_header, parse_tree_connect_req, parse_write_req_meta, serialize_empty_4byte_body,
    serialize_error_body, serialize_set_info_body, serialize_smb2_header, Smb2Header,
};
use smbd_core::{
    DELETE_ACCESS, MAX_SMB_MESSAGE_LEN, READ_ONLY_ACCESS_MASK, READ_WRITE_ACCESS_MASK, SMB2_CANCEL,
    SMB2_CHANGE_NOTIFY, SMB2_CLOSE, SMB2_CREATE, SMB2_DIALECT_311, SMB2_ECHO,
    SMB2_FLAGS_RELATED_OPERATIONS, SMB2_FLAGS_SERVER_TO_REDIR, SMB2_FLAGS_SIGNED, SMB2_FLUSH,
    SMB2_IOCTL, SMB2_LOCK, SMB2_LOGOFF, SMB2_NEGOTIATE, SMB2_QUERY_DIRECTORY, SMB2_QUERY_INFO,
    SMB2_READ, SMB2_SESSION_SETUP, SMB2_SET_INFO, SMB2_TRANSFORM_MAGIC, SMB2_TREE_CONNECT,
    SMB2_TREE_DISCONNECT, SMB2_WRITE, STATUS_ACCESS_DENIED, STATUS_BAD_NETWORK_NAME,
    STATUS_BUFFER_TOO_SMALL, STATUS_DIRECTORY_NOT_EMPTY, STATUS_END_OF_FILE,
    STATUS_FILE_IS_A_DIRECTORY, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_HANDLE,
    STATUS_INVALID_PARAMETER, STATUS_LOGON_FAILURE, STATUS_MORE_PROCESSING_REQUIRED,
    STATUS_NETWORK_NAME_DELETED, STATUS_NOT_A_DIRECTORY, STATUS_NOT_SUPPORTED,
    STATUS_NO_MORE_FILES, STATUS_NO_SUCH_FILE, STATUS_OBJECT_NAME_COLLISION,
    STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
    STATUS_SUCCESS, STATUS_USER_SESSION_DELETED, WRITE_ACCESS_BITS,
};

use crate::config::{RuntimeConfig, ShareRuntime};
use crate::crypto::{
    build_ntlm_challenge, build_spnego_neg_hints, compute_ntlm_mech_list_mic, decrypt_smb3_message,
    derive_smb311_keys, encrypt_smb3_message, extract_ntlmssp_token, extract_spnego_mech_types,
    sign_smb2_message, verify_ntlm_authenticate, verify_smb2_signature,
    wrap_spnego_accept_completed, wrap_spnego_challenge, NtlmAuthOutcome, PreauthHash,
    SessionKeys, CIPHER_AES_128_CCM, CIPHER_AES_128_GCM,
};
use crate::fs_bridge::{
    fstat_meta, fsync_fd, ftruncate_fd, futimens_fd, list_directory, now_filetime, pread_into,
    pwrite_at, DirEntryMeta, FileMetadata, ShareFs, FILE_DELETE_ON_CLOSE,
};

pub struct ServerState {
    pub config: RuntimeConfig,
    pub shares: HashMap<u32, Arc<ShareFs>>,
    pub server_guid: [u8; 16],
    pub active_conns: AtomicUsize,
}

impl ServerState {
    pub fn new(config: RuntimeConfig) -> io::Result<Arc<Self>> {
        let mut shares = HashMap::new();
        for s in &config.shares {
            let fs = ShareFs::open_root(&s.root_path)?;
            shares.insert(s.share_id, Arc::new(fs));
        }
        let mut server_guid = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut server_guid);
        Ok(Arc::new(ServerState {
            config,
            shares,
            server_guid,
            active_conns: AtomicUsize::new(0),
        }))
    }
}

/// Runs the SMB 3.1.1 server on all configured listen addresses.
pub fn run_server(state: Arc<ServerState>) -> io::Result<()> {
    let mut handles = Vec::new();
    for addr_str in &state.config.listen {
        let listener = TcpListener::bind(addr_str)?;
        info!("listening on {addr_str} (SMB 3.1.1 only)");
        let st = Arc::clone(&state);
        let addr_owned = addr_str.clone();
        handles.push(std::thread::spawn(move || {
            accept_loop(listener, st, &addr_owned);
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    Ok(())
}

/// Runs a single listener on an already-bound `TcpListener` (used by integration tests).
#[allow(dead_code)]
pub fn serve_listener(listener: TcpListener, state: Arc<ServerState>) {
    accept_loop(listener, state, "listener");
}

fn accept_loop(listener: TcpListener, state: Arc<ServerState>, label: &str) {
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let peer = match stream.peer_addr() {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                if !check_peer_allowed(&state.config, peer) {
                    warn!("rejected connection from disallowed peer {peer}");
                    continue;
                }
                let prev = state.active_conns.fetch_add(1, Ordering::SeqCst);
                if prev >= state.config.max_connections {
                    state.active_conns.fetch_sub(1, Ordering::SeqCst);
                    warn!("rejected connection from {peer}: max_connections reached");
                    continue;
                }
                let st = Arc::clone(&state);
                std::thread::spawn(move || {
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(300)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
                    let mut conn = Connection::new(stream, peer, Arc::clone(&st));
                    if let Err(e) = conn.run() {
                        debug!("connection {peer} closed: {e}");
                    }
                    st.active_conns.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(e) => {
                warn!("accept error on {label}: {e}");
            }
        }
    }
}

fn check_peer_allowed(cfg: &RuntimeConfig, peer: SocketAddr) -> bool {
    if cfg.hosts_allow.is_empty() {
        return true;
    }
    match peer.ip() {
        IpAddr::V4(v4) => is_ipv4_allowed(u32::from(v4), &cfg.hosts_allow),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_ipv4_allowed(u32::from(v4), &cfg.hosts_allow),
            None => v6.is_loopback() && is_ipv4_allowed(0x7F00_0001, &cfg.hosts_allow),
        },
    }
}

struct SessionCrypto {
    preauth: PreauthHash,
    challenge: [u8; 8],
    use_spnego: bool,
    mech_types_der: Option<Vec<u8>>,
    keys: Option<SessionKeys>,
    is_guest: bool,
    encrypt_data: bool,
}

struct OpenFdState {
    fd: OwnedFd,
    delete_on_close: bool,
    dir_entries: Option<Vec<DirEntryMeta>>,
    dir_cursor: usize,
}

const IPC_SHARE_ID: u32 = 0xFFFF_FFFF;
const MAX_COMPOUND_COMMANDS: usize = 16;

struct Connection {
    stream: TcpStream,
    peer: SocketAddr,
    server: Arc<ServerState>,
    state: ConnState,
    conn_preauth: PreauthHash,
    cipher_id: u16,
    sessions_crypto: HashMap<u64, SessionCrypto>,
    open_fds: HashMap<(u64, u64), OpenFdState>,
    next_session_id: u64,
    next_tree_id: u32,
    next_file_id: u64,
}

impl Connection {
    fn new(stream: TcpStream, peer: SocketAddr, server: Arc<ServerState>) -> Self {
        Connection {
            stream,
            peer,
            server,
            state: ConnState::new(),
            conn_preauth: PreauthHash::new(),
            cipher_id: CIPHER_AES_128_GCM,
            sessions_crypto: HashMap::new(),
            open_fds: HashMap::new(),
            next_session_id: 0x1000,
            next_tree_id: 1,
            next_file_id: 1,
        }
    }

    fn run(&mut self) -> io::Result<()> {
        loop {
            let mut nb_hdr = [0u8; 4];
            match self.stream.read_exact(&mut nb_hdr) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(e),
            }
            let msg_len = match parse_netbios_len(&nb_hdr) {
                Ok(l) => l as usize,
                Err(e) => {
                    warn!("{}: invalid NetBIOS frame: {e:?}", self.peer);
                    return Ok(());
                }
            };
            if msg_len == 0 {
                continue;
            }
            let mut raw = vec![0u8; msg_len];
            self.stream.read_exact(&mut raw)?;

            // Check for SMB 3.1.1 Transform Header (encrypted message).
            let (payload, was_encrypted, enc_session_id) =
                if raw.len() >= 4 && raw[0..4] == SMB2_TRANSFORM_MAGIC {
                    let th = match parse_transform_header(&raw) {
                        Ok(t) => t,
                        Err(e) => {
                            warn!("{}: invalid TransformHeader: {e:?}", self.peer);
                            return Ok(());
                        }
                    };
                    let dec_key = match self
                        .sessions_crypto
                        .get(&th.session_id)
                        .and_then(|s| s.keys.as_ref())
                    {
                        Some(k) => k.decryption_key,
                        None => {
                            warn!("{}: encrypted packet for unknown session {}", self.peer, th.session_id);
                            return Ok(());
                        }
                    };
                    match decrypt_smb3_message(&dec_key, self.cipher_id, &raw, &th) {
                        Ok(pt) => (pt, true, Some(th.session_id)),
                        Err(()) => {
                            warn!("{}: AES decryption / auth tag failed", self.peer);
                            return Ok(());
                        }
                    }
                } else {
                    (raw, false, None)
                };

            // Process single or compound SMB2 requests.
            let (resp_buf, logged_off) =
                self.handle_compound(&payload, was_encrypted, enc_session_id)?;
            if resp_buf.is_empty() {
                for sid in logged_off {
                    self.sessions_crypto.remove(&sid);
                }
                continue;
            }

            // Encrypt response if request was encrypted.
            let final_frame = if let Some(sid) = enc_session_id {
                if let Some(keys) = self.sessions_crypto.get(&sid).and_then(|s| s.keys.as_ref()) {
                    encrypt_smb3_message(&keys.encryption_key, self.cipher_id, sid, &resp_buf)
                        .map_err(|_| io::Error::new(io::ErrorKind::Other, "encrypt failed"))?
                } else {
                    resp_buf
                }
            } else {
                resp_buf
            };

            // Purge crypto keys of any sessions logged off in this frame.
            for sid in logged_off {
                self.sessions_crypto.remove(&sid);
            }

            if final_frame.len() > MAX_SMB_MESSAGE_LEN as usize {
                warn!("{}: response exceeded MAX_SMB_MESSAGE_LEN, closing connection", self.peer);
                return Ok(());
            }

            let nb_out = encode_netbios_len(final_frame.len() as u32);
            write_all_vectored(&mut self.stream, &nb_out, &final_frame)?;
        }
    }

    fn handle_compound(
        &mut self,
        buf: &[u8],
        was_encrypted: bool,
        enc_session_id: Option<u64>,
    ) -> io::Result<(Vec<u8>, Vec<u64>)> {
        let mut offset = 0usize;
        let mut responses: Vec<(Vec<u8>, Option<u64>, bool)> = Vec::new();
        let mut logged_off: Vec<u64> = Vec::new();
        let mut related_file_id: Option<(u64, u64)> = None;
        let mut related_session_id: u64 = 0;
        let mut related_tree_id: u32 = 0;
        let mut cmd_count = 0usize;

        while offset < buf.len() {
            cmd_count += 1;
            if cmd_count > MAX_COMPOUND_COMMANDS {
                warn!("{}: compound chain exceeded {MAX_COMPOUND_COMMANDS} commands", self.peer);
                return Ok((Vec::new(), logged_off));
            }
            let slice = &buf[offset..];
            let hdr = match parse_smb2_header(slice) {
                Ok(h) => h,
                Err(e) => {
                    warn!("{}: invalid SMB2 header at offset {offset}: {e:?}", self.peer);
                    return Ok((Vec::new(), logged_off));
                }
            };
            let next_cmd = hdr.next_command as usize;
            let cmd_end = if next_cmd == 0 {
                slice.len()
            } else {
                if next_cmd < 64 || next_cmd > slice.len() {
                    warn!("{}: invalid NextCommand {next_cmd}", self.peer);
                    return Ok((Vec::new(), logged_off));
                }
                next_cmd
            };
            let cmd_bytes = &slice[..cmd_end];

            let mut eff_hdr = hdr.clone();
            if (eff_hdr.flags & SMB2_FLAGS_RELATED_OPERATIONS) != 0 {
                if eff_hdr.session_id == 0 {
                    eff_hdr.session_id = related_session_id;
                }
                if eff_hdr.tree_id == 0 {
                    eff_hdr.tree_id = related_tree_id;
                }
            } else {
                related_file_id = None;
            }
            if eff_hdr.session_id != 0 {
                related_session_id = eff_hdr.session_id;
            }
            if eff_hdr.tree_id != 0 {
                related_tree_id = eff_hdr.tree_id;
            }

            // If encrypted, ensure inner SessionId matches TransformHeader SessionId.
            if let Some(esid) = enc_session_id {
                if eff_hdr.session_id != esid {
                    warn!("{}: inner SessionId mismatch with TransformHeader", self.peer);
                    return Ok((Vec::new(), logged_off));
                }
            }

            // Verify signature if signed and not encrypted.
            let was_signed = if was_encrypted {
                true
            } else if (eff_hdr.flags & SMB2_FLAGS_SIGNED) != 0 && eff_hdr.session_id != 0 {
                match self
                    .sessions_crypto
                    .get(&eff_hdr.session_id)
                    .and_then(|s| s.keys.as_ref())
                {
                    Some(keys) => verify_smb2_signature(&keys.signing_key, cmd_bytes),
                    None => false,
                }
            } else {
                false
            };

            let (resp_bytes, sign_sid, should_sign, did_logoff) = self.dispatch_command(
                &eff_hdr,
                cmd_bytes,
                was_encrypted,
                was_signed,
                &mut related_file_id,
            );
            if did_logoff {
                logged_off.push(eff_hdr.session_id);
            }

            if !resp_bytes.is_empty() {
                responses.push((resp_bytes, sign_sid, should_sign && !was_encrypted));
            }

            if next_cmd == 0 {
                break;
            }
            offset += next_cmd;
        }

        // Fast path for single (non-compound) response: avoid copying the entire buffer.
        if responses.len() == 1 {
            let (mut pdu, sign_sid, should_sign) = responses.pop().unwrap();
            if should_sign {
                if let Some(sid) = sign_sid {
                    if let Some(keys) = self.sessions_crypto.get(&sid).and_then(|s| s.keys.as_ref()) {
                        sign_smb2_message(&keys.signing_key, &mut pdu);
                    }
                }
            }
            if pdu.len() > MAX_SMB_MESSAGE_LEN as usize {
                warn!("{}: response exceeded MAX_SMB_MESSAGE_LEN", self.peer);
                return Ok((Vec::new(), logged_off));
            }
            return Ok((pdu, logged_off));
        }

        // Assemble compound response with 8-byte alignment and per-PDU signatures.
        let mut combined = Vec::new();
        let count = responses.len();
        for (idx, (mut pdu, sign_sid, should_sign)) in responses.into_iter().enumerate() {
            let is_last = idx + 1 == count;
            if !is_last {
                let pad = (8 - (pdu.len() % 8)) % 8;
                pdu.resize(pdu.len() + pad, 0u8);
                let next_off = pdu.len() as u32;
                pdu[20..24].copy_from_slice(&next_off.to_le_bytes());
            }
            if should_sign {
                if let Some(sid) = sign_sid {
                    if let Some(keys) = self.sessions_crypto.get(&sid).and_then(|s| s.keys.as_ref()) {
                        sign_smb2_message(&keys.signing_key, &mut pdu);
                    }
                }
            }
            if combined.len().saturating_add(pdu.len()) > MAX_SMB_MESSAGE_LEN as usize {
                warn!("{}: compound response exceeded MAX_SMB_MESSAGE_LEN", self.peer);
                return Ok((Vec::new(), logged_off));
            }
            combined.extend_from_slice(&pdu);
        }
        Ok((combined, logged_off))
    }

    fn dispatch_command(
        &mut self,
        hdr: &Smb2Header,
        cmd_bytes: &[u8],
        was_encrypted: bool,
        was_signed: bool,
        related_file_id: &mut Option<(u64, u64)>,
    ) -> (Vec<u8>, Option<u64>, bool, bool) {
        // CANCEL has no response.
        if hdr.command == SMB2_CANCEL {
            return (Vec::new(), None, false, false);
        }

        // Anti-replay and credit accounting (verified in smbd-core).
        let granted_credits = match self
            .state
            .consume_message_id(hdr.message_id, hdr.credit_charge, hdr.credits)
        {
            Ok(c) => c,
            Err(e) => {
                return (
                    build_error_pdu(hdr, state_err_to_status(e), 0, 1),
                    None,
                    false,
                    false,
                );
            }
        };

        match hdr.command {
            SMB2_NEGOTIATE => (
                self.handle_negotiate(hdr, cmd_bytes, granted_credits),
                None,
                false,
                false,
            ),
            SMB2_SESSION_SETUP => {
                let (p, s, b) = self.handle_session_setup(hdr, cmd_bytes, granted_credits);
                (p, s, b, false)
            }
            SMB2_ECHO => {
                let pdu = build_pdu(
                    hdr,
                    STATUS_SUCCESS,
                    granted_credits,
                    hdr.session_id,
                    hdr.tree_id,
                    &serialize_empty_4byte_body(),
                );
                let sign = self.should_sign_session(hdr.session_id);
                (pdu, Some(hdr.session_id), sign, false)
            }
            SMB2_LOGOFF => {
                let (status, did_logoff) = match self
                    .state
                    .logoff_session(hdr.session_id, was_encrypted, was_signed)
                {
                    Ok(()) => {
                        self.cleanup_orphaned_fds();
                        (STATUS_SUCCESS, true)
                    }
                    Err(e) => (state_err_to_status(e), false),
                };
                let sign = self.should_sign_session(hdr.session_id);
                let pdu = if status == STATUS_SUCCESS {
                    build_pdu(
                        hdr,
                        STATUS_SUCCESS,
                        granted_credits,
                        hdr.session_id,
                        0,
                        &serialize_empty_4byte_body(),
                    )
                } else {
                    build_error_pdu(hdr, status, hdr.session_id, granted_credits)
                };
                (pdu, Some(hdr.session_id), sign, did_logoff)
            }
            SMB2_TREE_CONNECT => {
                let sign = self.should_sign_session(hdr.session_id);
                let pdu = self.handle_tree_connect(
                    hdr,
                    cmd_bytes,
                    was_encrypted,
                    was_signed,
                    granted_credits,
                );
                (pdu, Some(hdr.session_id), sign, false)
            }
            SMB2_TREE_DISCONNECT => {
                let sign = self.should_sign_session(hdr.session_id);
                let pdu = match self.state.tree_disconnect(
                    hdr.session_id,
                    hdr.tree_id,
                    was_encrypted,
                    was_signed,
                ) {
                    Ok(()) => {
                        self.cleanup_orphaned_fds();
                        build_pdu(
                            hdr,
                            STATUS_SUCCESS,
                            granted_credits,
                            hdr.session_id,
                            hdr.tree_id,
                            &serialize_empty_4byte_body(),
                        )
                    }
                    Err(e) => build_error_pdu(
                        hdr,
                        state_err_to_status(e),
                        hdr.session_id,
                        granted_credits,
                    ),
                };
                (pdu, Some(hdr.session_id), sign, false)
            }
            SMB2_CREATE => {
                let sign = self.should_sign_session(hdr.session_id);
                let pdu = self.handle_create(
                    hdr,
                    cmd_bytes,
                    was_encrypted,
                    was_signed,
                    granted_credits,
                    related_file_id,
                );
                (pdu, Some(hdr.session_id), sign, false)
            }
            SMB2_CLOSE => {
                let sign = self.should_sign_session(hdr.session_id);
                let pdu = self.handle_close(
                    hdr,
                    cmd_bytes,
                    was_encrypted,
                    was_signed,
                    granted_credits,
                    *related_file_id,
                );
                (pdu, Some(hdr.session_id), sign, false)
            }
            SMB2_FLUSH => {
                let sign = self.should_sign_session(hdr.session_id);
                let pdu = self.handle_flush(
                    hdr,
                    cmd_bytes,
                    was_encrypted,
                    was_signed,
                    granted_credits,
                    *related_file_id,
                );
                (pdu, Some(hdr.session_id), sign, false)
            }
            SMB2_READ => {
                let sign = self.should_sign_session(hdr.session_id);
                let pdu = self.handle_read(
                    hdr,
                    cmd_bytes,
                    was_encrypted,
                    was_signed,
                    granted_credits,
                    *related_file_id,
                );
                (pdu, Some(hdr.session_id), sign, false)
            }
            SMB2_WRITE => {
                let sign = self.should_sign_session(hdr.session_id);
                let pdu = self.handle_write(
                    hdr,
                    cmd_bytes,
                    was_encrypted,
                    was_signed,
                    granted_credits,
                    *related_file_id,
                );
                (pdu, Some(hdr.session_id), sign, false)
            }
            SMB2_QUERY_DIRECTORY => {
                let sign = self.should_sign_session(hdr.session_id);
                let pdu = self.handle_query_dir(
                    hdr,
                    cmd_bytes,
                    was_encrypted,
                    was_signed,
                    granted_credits,
                    *related_file_id,
                );
                (pdu, Some(hdr.session_id), sign, false)
            }
            SMB2_QUERY_INFO => {
                let sign = self.should_sign_session(hdr.session_id);
                let pdu = self.handle_query_info(
                    hdr,
                    cmd_bytes,
                    was_encrypted,
                    was_signed,
                    granted_credits,
                    *related_file_id,
                );
                (pdu, Some(hdr.session_id), sign, false)
            }
            SMB2_SET_INFO => {
                let sign = self.should_sign_session(hdr.session_id);
                let pdu = self.handle_set_info(
                    hdr,
                    cmd_bytes,
                    was_encrypted,
                    was_signed,
                    granted_credits,
                    *related_file_id,
                );
                (pdu, Some(hdr.session_id), sign, false)
            }
            SMB2_LOCK => {
                let sign = self.should_sign_session(hdr.session_id);
                let pdu = match self.state.check_transport_security(
                    hdr.session_id,
                    was_encrypted,
                    was_signed,
                ) {
                    Ok(_) => build_pdu(
                        hdr,
                        STATUS_SUCCESS,
                        granted_credits,
                        hdr.session_id,
                        hdr.tree_id,
                        &serialize_empty_4byte_body(),
                    ),
                    Err(e) => build_error_pdu(
                        hdr,
                        state_err_to_status(e),
                        hdr.session_id,
                        granted_credits,
                    ),
                };
                (pdu, Some(hdr.session_id), sign, false)
            }
            SMB2_IOCTL => {
                let sign = self.should_sign_session(hdr.session_id);
                let _ = parse_ioctl_req(cmd_bytes);
                let status = match self.state.check_transport_security(
                    hdr.session_id,
                    was_encrypted,
                    was_signed,
                ) {
                    Ok(_) => STATUS_NOT_SUPPORTED,
                    Err(e) => state_err_to_status(e),
                };
                let pdu = build_error_pdu(hdr, status, hdr.session_id, granted_credits);
                (pdu, Some(hdr.session_id), sign, false)
            }
            SMB2_CHANGE_NOTIFY => {
                let sign = self.should_sign_session(hdr.session_id);
                let status = match self.state.check_transport_security(
                    hdr.session_id,
                    was_encrypted,
                    was_signed,
                ) {
                    Ok(_) => STATUS_NOT_SUPPORTED,
                    Err(e) => state_err_to_status(e),
                };
                let pdu = build_error_pdu(hdr, status, hdr.session_id, granted_credits);
                (pdu, Some(hdr.session_id), sign, false)
            }
            _ => {
                let sign = self.should_sign_session(hdr.session_id);
                let pdu =
                    build_error_pdu(hdr, STATUS_NOT_SUPPORTED, hdr.session_id, granted_credits);
                (pdu, Some(hdr.session_id), sign, false)
            }
        }
    }

    fn should_sign_session(&self, session_id: u64) -> bool {
        self.sessions_crypto
            .get(&session_id)
            .map(|s| !s.is_guest && s.keys.is_some())
            .unwrap_or(false)
    }

    fn resolve_fid(
        fid_p: u64,
        fid_v: u64,
        related: Option<(u64, u64)>,
    ) -> (u64, u64) {
        if fid_p == u64::MAX && fid_v == u64::MAX {
            related.unwrap_or((fid_p, fid_v))
        } else {
            (fid_p, fid_v)
        }
    }

    fn cleanup_orphaned_fds(&mut self) {
        let valid: Vec<(u64, u64)> = self
            .state
            .handles
            .iter()
            .map(|h| (h.file_id_persistent, h.file_id_volatile))
            .collect();
        self.open_fds.retain(|k, _| valid.contains(k));
    }

    fn handle_negotiate(&mut self, hdr: &Smb2Header, cmd_bytes: &[u8], credits: u16) -> Vec<u8> {
        let req = match parse_negotiate_req(cmd_bytes) {
            Ok(r) => r,
            Err(_) => return build_error_pdu(hdr, STATUS_INVALID_PARAMETER, 0, credits),
        };
        if !req.supports_sha512_preauth {
            return build_error_pdu(hdr, STATUS_INVALID_PARAMETER, 0, credits);
        }
        let dialect = match self
            .state
            .negotiate(&req.dialects, self.server.config.require_encryption)
        {
            Ok(d) => d,
            Err(e) => return build_error_pdu(hdr, state_err_to_status(e), 0, credits),
        };
        debug_assert_eq!(dialect, SMB2_DIALECT_311);

        // Select encryption cipher: prefer AES-128-GCM, fall back to AES-128-CCM.
        self.cipher_id = if req.ciphers.contains(&CIPHER_AES_128_GCM) {
            CIPHER_AES_128_GCM
        } else if req.ciphers.contains(&CIPHER_AES_128_CCM) {
            CIPHER_AES_128_CCM
        } else {
            CIPHER_AES_128_GCM
        };

        // Update connection PreauthIntegrityHash with NEGOTIATE request.
        self.conn_preauth.update(cmd_bytes);

        let sec_buf = build_spnego_neg_hints();
        let sec_off: u16 = 64 + 64; // header + 64-byte fixed NegotiateResponse
        let sec_len: u16 = sec_buf.len() as u16;
        let after_sec = (sec_off as usize) + sec_buf.len();
        let pad_to_8 = (8 - (after_sec % 8)) % 8;
        let neg_ctx_off: u32 = (after_sec + pad_to_8) as u32;

        // Build 2 negotiate contexts: Preauth Integrity (SHA-512) + Encryption (selected cipher).
        let mut salt = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut salt);
        let mut ctx1_data = Vec::with_capacity(38);
        ctx1_data.extend_from_slice(&1u16.to_le_bytes()); // HashAlgorithmCount = 1
        ctx1_data.extend_from_slice(&32u16.to_le_bytes()); // SaltLength = 32
        ctx1_data.extend_from_slice(&0x0001u16.to_le_bytes()); // SHA-512
        ctx1_data.extend_from_slice(&salt);

        let mut ctx2_data = Vec::with_capacity(4);
        ctx2_data.extend_from_slice(&1u16.to_le_bytes()); // CipherCount = 1
        ctx2_data.extend_from_slice(&self.cipher_id.to_le_bytes());

        // Fixed NegotiateResponse body (64 bytes, StructureSize = 65).
        let mut body = Vec::new();
        body.extend_from_slice(&65u16.to_le_bytes()); // StructureSize
        // SecurityMode: always advertise SIGNING_ENABLED (0x01) | SIGNING_REQUIRED (0x02).
        // Per MS-SMB2 3.2.4.1.1, authenticated sessions must sign every request while
        // guest/anonymous sessions remain exempt from signing.
        let sec_mode: u16 = 0x0003;
        body.extend_from_slice(&sec_mode.to_le_bytes());
        body.extend_from_slice(&SMB2_DIALECT_311.to_le_bytes());
        body.extend_from_slice(&2u16.to_le_bytes()); // NegotiateContextCount = 2
        body.extend_from_slice(&self.server.server_guid);
        // Capabilities: LARGE_MTU (0x04) | ENCRYPTION (0x40)
        body.extend_from_slice(&0x0000_0044u32.to_le_bytes());
        // Advertise 4 MiB MaxTransact/MaxRead/MaxWrite (leaves headroom under 8 MiB MAX_SMB_MESSAGE_LEN).
        body.extend_from_slice(&(4u32 * 1024 * 1024).to_le_bytes()); // MaxTransactSize (4 MiB)
        body.extend_from_slice(&(4u32 * 1024 * 1024).to_le_bytes()); // MaxReadSize (4 MiB)
        body.extend_from_slice(&(4u32 * 1024 * 1024).to_le_bytes()); // MaxWriteSize (4 MiB)
        let now = now_filetime();
        body.extend_from_slice(&now.to_le_bytes()); // SystemTime
        body.extend_from_slice(&now.to_le_bytes()); // ServerStartTime
        body.extend_from_slice(&sec_off.to_le_bytes());
        body.extend_from_slice(&sec_len.to_le_bytes());
        body.extend_from_slice(&neg_ctx_off.to_le_bytes());
        body.extend_from_slice(&sec_buf);
        body.resize(body.len() + pad_to_8, 0u8);

        // Context 1: SMB2_PREAUTH_INTEGRITY_CAPABILITIES (0x0001)
        body.extend_from_slice(&0x0001u16.to_le_bytes());
        body.extend_from_slice(&(ctx1_data.len() as u16).to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&ctx1_data);
        let ctx1_pad = (8 - ((8 + ctx1_data.len()) % 8)) % 8;
        body.resize(body.len() + ctx1_pad, 0u8);

        // Context 2: SMB2_ENCRYPTION_CAPABILITIES (0x0002)
        body.extend_from_slice(&0x0002u16.to_le_bytes());
        body.extend_from_slice(&(ctx2_data.len() as u16).to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&ctx2_data);

        let resp = build_pdu(hdr, STATUS_SUCCESS, credits, 0, 0, &body);
        self.conn_preauth.update(&resp);
        resp
    }

    fn handle_session_setup(
        &mut self,
        hdr: &Smb2Header,
        cmd_bytes: &[u8],
        credits: u16,
    ) -> (Vec<u8>, Option<u64>, bool) {
        let req = match parse_session_setup_req(cmd_bytes) {
            Ok(r) => r,
            Err(_) => {
                return (
                    build_error_pdu(hdr, STATUS_INVALID_PARAMETER, hdr.session_id, credits),
                    None,
                    false,
                )
            }
        };
        let ntlm = match extract_ntlmssp_token(&req.security_buffer) {
            Some(t) if t.len() >= 12 => t,
            _ => {
                return (
                    build_error_pdu(hdr, STATUS_LOGON_FAILURE, hdr.session_id, credits),
                    None,
                    false,
                )
            }
        };
        let msg_type = u32::from_le_bytes([ntlm[8], ntlm[9], ntlm[10], ntlm[11]]);

        match msg_type {
            1 => {
                // NTLMSSP_NEGOTIATE -> mint session_id and send CHALLENGE.
                let sid = self.next_session_id;
                self.next_session_id += 1;
                if let Err(e) = self.state.start_session(sid) {
                    return (
                        build_error_pdu(hdr, state_err_to_status(e), 0, credits),
                        None,
                        false,
                    );
                }

                let mut preauth = self.conn_preauth.clone();
                preauth.update(cmd_bytes);

                let mut challenge = [0u8; 8];
                rand::thread_rng().fill_bytes(&mut challenge);
                let ntlm_chal = build_ntlm_challenge(
                    &self.server.config.server_name,
                    &self.server.config.workgroup,
                    challenge,
                    now_filetime(),
                );
                let use_spnego = !req.security_buffer.starts_with(b"NTLMSSP\0");
                let sec_out = if use_spnego {
                    wrap_spnego_challenge(&ntlm_chal)
                } else {
                    ntlm_chal
                };

                let mut body = Vec::with_capacity(8 + sec_out.len());
                body.extend_from_slice(&9u16.to_le_bytes()); // StructureSize
                body.extend_from_slice(&0u16.to_le_bytes()); // SessionFlags
                body.extend_from_slice(&72u16.to_le_bytes()); // SecurityBufferOffset (64 + 8)
                body.extend_from_slice(&(sec_out.len() as u16).to_le_bytes());
                body.extend_from_slice(&sec_out);

                let resp = build_pdu(hdr, STATUS_MORE_PROCESSING_REQUIRED, credits, sid, 0, &body);
                preauth.update(&resp);

                let mech_types_der = if use_spnego {
                    extract_spnego_mech_types(&req.security_buffer)
                } else {
                    None
                };

                self.sessions_crypto.insert(
                    sid,
                    SessionCrypto {
                        preauth,
                        challenge,
                        use_spnego,
                        mech_types_der,
                        keys: None,
                        is_guest: false,
                        encrypt_data: self.server.config.require_encryption,
                    },
                );
                (resp, None, false)
            }
            3 => {
                // NTLMSSP_AUTHENTICATE -> verify NTLMv2 or Guest.
                let sid = hdr.session_id;
                let (challenge, mut preauth, use_spnego, mech_types_der) =
                    match self.sessions_crypto.get(&sid) {
                        Some(sc) => (
                            sc.challenge,
                            sc.preauth.clone(),
                            sc.use_spnego,
                            sc.mech_types_der.clone(),
                        ),
                        None => {
                            return (
                                build_error_pdu(hdr, STATUS_USER_SESSION_DELETED, sid, credits),
                                None,
                                false,
                            )
                        }
                    };
                preauth.update(cmd_bytes);

                let guest_allowed = self.server.config.any_guest_enabled();
                let outcome = match verify_ntlm_authenticate(
                    ntlm,
                    &challenge,
                    &self.server.config.users,
                    guest_allowed,
                ) {
                    Ok(o) => o,
                    Err(()) => {
                        warn!("{}: NTLMv2 authentication failed for session {sid}", self.peer);
                        self.state.abort_in_progress_session(sid);
                        self.sessions_crypto.remove(&sid);
                        return (
                            build_error_pdu(hdr, STATUS_LOGON_FAILURE, sid, credits),
                            None,
                            false,
                        );
                    }
                };

                let mut body = Vec::new();
                body.extend_from_slice(&9u16.to_le_bytes());

                match outcome {
                    NtlmAuthOutcome::Authenticated {
                        user_id,
                        username,
                        session_key,
                        key_exch,
                    } => {
                        let keys = derive_smb311_keys(&session_key, &preauth.value);
                        let sec_ok = if use_spnego {
                            let mic_opt = mech_types_der
                                .as_deref()
                                .map(|mt| compute_ntlm_mech_list_mic(&session_key, mt, key_exch));
                            wrap_spnego_accept_completed(mic_opt.as_ref().map(|m| m.as_slice()))
                        } else {
                            Vec::new()
                        };
                        let enc = self.server.config.require_encryption;
                        if let Err(e) = self.state.activate_session(
                            sid,
                            Principal::Authenticated { user_id },
                            true,
                            enc,
                        ) {
                            return (
                                build_error_pdu(hdr, state_err_to_status(e), sid, credits),
                                None,
                                false,
                            );
                        }
                        if let Some(sc) = self.sessions_crypto.get_mut(&sid) {
                            sc.preauth = preauth;
                            sc.keys = Some(keys);
                            sc.is_guest = false;
                            sc.encrypt_data = enc;
                        }
                        info!("{}: authenticated user '{username}' (session {sid}, encrypt={enc})", self.peer);
                        let session_flags: u16 = if enc { 0x0004 } else { 0x0000 };
                        body.extend_from_slice(&session_flags.to_le_bytes());
                        body.extend_from_slice(&72u16.to_le_bytes());
                        body.extend_from_slice(&(sec_ok.len() as u16).to_le_bytes());
                        body.extend_from_slice(&sec_ok);
                        let resp = build_pdu(hdr, STATUS_SUCCESS, credits, sid, 0, &body);
                        // Authenticated SESSION_SETUP final response MUST be signed.
                        (resp, Some(sid), true)
                    }
                    NtlmAuthOutcome::Guest => {
                        let sec_ok = if use_spnego {
                            wrap_spnego_accept_completed(None)
                        } else {
                            Vec::new()
                        };
                        if let Err(e) =
                            self.state
                                .activate_session(sid, Principal::Guest, false, false)
                        {
                            return (
                                build_error_pdu(hdr, state_err_to_status(e), sid, credits),
                                None,
                                false,
                            );
                        }
                        if let Some(sc) = self.sessions_crypto.get_mut(&sid) {
                            sc.preauth = preauth;
                            sc.keys = None;
                            sc.is_guest = true;
                            sc.encrypt_data = false;
                        }
                        info!("{}: guest session activated (session {sid})", self.peer);
                        body.extend_from_slice(&0x0001u16.to_le_bytes()); // SMB2_SESSION_FLAG_IS_GUEST
                        body.extend_from_slice(&72u16.to_le_bytes());
                        body.extend_from_slice(&(sec_ok.len() as u16).to_le_bytes());
                        body.extend_from_slice(&sec_ok);
                        let resp = build_pdu(hdr, STATUS_SUCCESS, credits, sid, 0, &body);
                        (resp, None, false)
                    }
                }
            }
            _ => (
                build_error_pdu(hdr, STATUS_LOGON_FAILURE, hdr.session_id, credits),
                None,
                false,
            ),
        }
    }

    fn handle_tree_connect(
        &mut self,
        hdr: &Smb2Header,
        cmd_bytes: &[u8],
        was_encrypted: bool,
        was_signed: bool,
        credits: u16,
    ) -> Vec<u8> {
        let req = match parse_tree_connect_req(cmd_bytes) {
            Ok(r) => r,
            Err(_) => return build_error_pdu(hdr, STATUS_INVALID_PARAMETER, hdr.session_id, credits),
        };
        let unc = decode_utf16le_lossy(&req.path_utf16le);
        // Extract share name from `\\server\share`.
        let share_name = unc.trim_start_matches('\\').split('\\').nth(1).unwrap_or("");
        if share_name.eq_ignore_ascii_case("IPC$") {
            let tid = self.next_tree_id;
            self.next_tree_id += 1;
            if let Err(e) = self.state.tree_connect(
                hdr.session_id,
                tid,
                IPC_SHARE_ID,
                was_encrypted,
                was_signed,
            ) {
                return build_error_pdu(hdr, state_err_to_status(e), hdr.session_id, credits);
            }
            let mut body = Vec::with_capacity(16);
            body.extend_from_slice(&16u16.to_le_bytes());
            body.push(0x02); // SMB2_SHARE_TYPE_PIPE
            body.push(0);
            body.extend_from_slice(&0x0000_0030u32.to_le_bytes()); // ShareFlags
            body.extend_from_slice(&0u32.to_le_bytes()); // Capabilities
            body.extend_from_slice(&READ_ONLY_ACCESS_MASK.to_le_bytes());
            return build_pdu(hdr, STATUS_SUCCESS, credits, hdr.session_id, tid, &body);
        }

        let share = match self.server.config.find_share(share_name) {
            Some(s) => s.clone(),
            None => return build_error_pdu(hdr, STATUS_BAD_NETWORK_NAME, hdr.session_id, credits),
        };

        // Check session principal & transport security via verified state machine.
        let sess = match self
            .state
            .check_transport_security(hdr.session_id, was_encrypted, was_signed)
        {
            Ok(s) => s,
            Err(e) => return build_error_pdu(hdr, state_err_to_status(e), hdr.session_id, credits),
        };
        if sess.principal == Principal::Guest
            && matches!(share.policy.guest_policy, GuestPolicy::Disabled)
        {
            return build_error_pdu(hdr, STATUS_ACCESS_DENIED, hdr.session_id, credits);
        }

        let tid = self.next_tree_id;
        self.next_tree_id += 1;
        if let Err(e) = self.state.tree_connect(
            hdr.session_id,
            tid,
            share.share_id,
            was_encrypted,
            was_signed,
        ) {
            return build_error_pdu(hdr, state_err_to_status(e), hdr.session_id, credits);
        }

        let max_access = if share.policy.read_only
            || (sess.principal == Principal::Guest
                && matches!(share.policy.guest_policy, GuestPolicy::ReadOnly))
        {
            READ_ONLY_ACCESS_MASK
        } else {
            READ_WRITE_ACCESS_MASK
        };

        let share_flags: u32 = if self.server.config.require_encryption
            && sess.principal != Principal::Guest
        {
            0x0000_0800 // SMB2_SHAREFLAG_ENCRYPT_DATA
        } else {
            0x0000_0000
        };

        let mut body = Vec::with_capacity(16);
        body.extend_from_slice(&16u16.to_le_bytes()); // StructureSize
        body.push(0x01); // SMB2_SHARE_TYPE_DISK
        body.push(0); // Reserved
        body.extend_from_slice(&share_flags.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes()); // Capabilities
        body.extend_from_slice(&max_access.to_le_bytes());
        build_pdu(hdr, STATUS_SUCCESS, credits, hdr.session_id, tid, &body)
    }

    fn find_tree_share(&self, session_id: u64, tree_id: u32) -> Option<(&ShareRuntime, Arc<ShareFs>)> {
        let tree = self
            .state
            .trees
            .iter()
            .find(|t| t.session_id == session_id && t.tree_id == tree_id)?;
        let share = self.server.config.find_share_by_id(tree.share_id)?;
        let fs = self.server.shares.get(&tree.share_id)?;
        Some((share, Arc::clone(fs)))
    }

    fn handle_create(
        &mut self,
        hdr: &Smb2Header,
        cmd_bytes: &[u8],
        was_encrypted: bool,
        was_signed: bool,
        credits: u16,
        related_file_id: &mut Option<(u64, u64)>,
    ) -> Vec<u8> {
        // Clear any prior compound file_id so a failed CREATE can never leak a stale handle.
        *related_file_id = None;
        let req = match parse_create_req(cmd_bytes) {
            Ok(r) => r,
            Err(_) => return build_error_pdu(hdr, STATUS_INVALID_PARAMETER, hdr.session_id, credits),
        };

        // Parse & formally confine path via Verus-verified `parse_smb_utf16_path`.
        let rel_path = match parse_smb_utf16_path(&req.name_utf16le) {
            Ok(p) => p,
            Err(_) => {
                return build_error_pdu(hdr, STATUS_OBJECT_NAME_INVALID, hdr.session_id, credits)
            }
        };

        let (share, fs) = match self.find_tree_share(hdr.session_id, hdr.tree_id) {
            Some(pair) => (pair.0.clone(), pair.1),
            None => {
                return build_error_pdu(
                    hdr,
                    STATUS_NETWORK_NAME_DELETED,
                    hdr.session_id,
                    credits,
                )
            }
        };

        let fid_p = self.next_file_id;
        let fid_v = self.next_file_id;
        self.next_file_id += 1;

        let wants_delete = (req.create_options & FILE_DELETE_ON_CLOSE) != 0
            || (req.desired_access & DELETE_ACCESS) != 0;
        let wants_write = (req.desired_access & WRITE_ACCESS_BITS) != 0
            || req.create_disposition != FILE_OPEN
            || wants_delete;

        let effective_access = if (req.create_options & FILE_DELETE_ON_CLOSE) != 0 {
            req.desired_access | DELETE_ACCESS
        } else {
            req.desired_access
        };

        // First authorize through Verus-verified state machine + policy engine!
        let (granted_access, _principal) = match self.state.open_handle(
            hdr.session_id,
            hdr.tree_id,
            share.share_id,
            &share.policy,
            rel_path.clone(),
            effective_access,
            req.create_disposition,
            false,
            fid_p,
            fid_v,
            was_encrypted,
            was_signed,
        ) {
            Ok(res) => res,
            Err(e) => return build_error_pdu(hdr, state_err_to_status(e), hdr.session_id, credits),
        };

        // Execute confined Linux `openat2` filesystem operation.
        let (fd, meta, create_action) = match fs.open_or_create(
            &rel_path,
            req.create_disposition,
            req.create_options,
            wants_write && (granted_access & WRITE_ACCESS_BITS) != 0,
        ) {
            Ok(r) => r,
            Err(e) => {
                // Roll back handle entry in verified state machine on OS failure.
                let _ = self.state.close_handle(
                    hdr.session_id,
                    hdr.tree_id,
                    fid_p,
                    fid_v,
                    was_encrypted,
                    was_signed,
                );
                return build_error_pdu(hdr, io_err_to_status(&e), hdr.session_id, credits);
            }
        };

        // Update is_dir on handle entry.
        if let Some(h) = self
            .state
            .handles
            .iter_mut()
            .find(|h| h.file_id_persistent == fid_p && h.file_id_volatile == fid_v)
        {
            h.is_dir = meta.is_dir;
        }

        self.open_fds.insert(
            (fid_p, fid_v),
            OpenFdState {
                fd,
                delete_on_close: ((req.create_options & FILE_DELETE_ON_CLOSE) != 0)
                    && ((granted_access & DELETE_ACCESS) != 0),
                dir_entries: None,
                dir_cursor: 0,
            },
        );
        *related_file_id = Some((fid_p, fid_v));

        // Build 89-byte CREATE response body (MS-SMB2 2.2.14).
        let mut body = Vec::with_capacity(89);
        body.extend_from_slice(&89u16.to_le_bytes()); // StructureSize
        body.push(0u8); // OplockLevel = NONE
        body.push(0u8); // Flags
        body.extend_from_slice(&create_action.to_le_bytes());
        body.extend_from_slice(&meta.creation_time.to_le_bytes());
        body.extend_from_slice(&meta.last_access_time.to_le_bytes());
        body.extend_from_slice(&meta.last_write_time.to_le_bytes());
        body.extend_from_slice(&meta.change_time.to_le_bytes());
        body.extend_from_slice(&meta.allocation_size.to_le_bytes());
        body.extend_from_slice(&meta.end_of_file.to_le_bytes());
        body.extend_from_slice(&meta.file_attributes.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes()); // Reserved2
        body.extend_from_slice(&fid_p.to_le_bytes());
        body.extend_from_slice(&fid_v.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes()); // CreateContextsOffset
        body.extend_from_slice(&0u32.to_le_bytes()); // CreateContextsLength
        build_pdu(hdr, STATUS_SUCCESS, credits, hdr.session_id, hdr.tree_id, &body)
    }

    fn handle_close(
        &mut self,
        hdr: &Smb2Header,
        cmd_bytes: &[u8],
        was_encrypted: bool,
        was_signed: bool,
        credits: u16,
        related: Option<(u64, u64)>,
    ) -> Vec<u8> {
        let req = match parse_close_req(cmd_bytes) {
            Ok(r) => r,
            Err(_) => return build_error_pdu(hdr, STATUS_INVALID_PARAMETER, hdr.session_id, credits),
        };
        let (fid_p, fid_v) = Self::resolve_fid(req.file_id_persistent, req.file_id_volatile, related);
        let entry = match self.state.close_handle(
            hdr.session_id,
            hdr.tree_id,
            fid_p,
            fid_v,
            was_encrypted,
            was_signed,
        ) {
            Ok(e) => e,
            Err(e) => return build_error_pdu(hdr, state_err_to_status(e), hdr.session_id, credits),
        };

        let mut meta_opt = None;
        if let Some(fd_state) = self.open_fds.remove(&(fid_p, fid_v)) {
            if (req.flags & 0x0001) != 0 {
                meta_opt = fstat_meta(fd_state.fd.as_raw_fd()).ok();
            }
            drop(fd_state.fd);
            if fd_state.delete_on_close {
                if let Some(fs) = self.server.shares.get(&entry.share_id) {
                    let _ = fs.unlink_path(&entry.path, entry.is_dir);
                }
            }
        }

        let mut body = Vec::with_capacity(60);
        body.extend_from_slice(&60u16.to_le_bytes()); // StructureSize
        let flags: u16 = if meta_opt.is_some() { 0x0001 } else { 0 };
        body.extend_from_slice(&flags.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes()); // Reserved
        if let Some(m) = meta_opt {
            body.extend_from_slice(&m.creation_time.to_le_bytes());
            body.extend_from_slice(&m.last_access_time.to_le_bytes());
            body.extend_from_slice(&m.last_write_time.to_le_bytes());
            body.extend_from_slice(&m.change_time.to_le_bytes());
            body.extend_from_slice(&m.allocation_size.to_le_bytes());
            body.extend_from_slice(&m.end_of_file.to_le_bytes());
            body.extend_from_slice(&m.file_attributes.to_le_bytes());
        } else {
            body.resize(60, 0u8);
        }
        build_pdu(hdr, STATUS_SUCCESS, credits, hdr.session_id, hdr.tree_id, &body)
    }

    fn handle_flush(
        &mut self,
        hdr: &Smb2Header,
        cmd_bytes: &[u8],
        was_encrypted: bool,
        was_signed: bool,
        credits: u16,
        related: Option<(u64, u64)>,
    ) -> Vec<u8> {
        let req = match parse_flush_req(cmd_bytes) {
            Ok(r) => r,
            Err(_) => return build_error_pdu(hdr, STATUS_INVALID_PARAMETER, hdr.session_id, credits),
        };
        let (fid_p, fid_v) = Self::resolve_fid(req.file_id_persistent, req.file_id_volatile, related);
        if let Err(e) = self.state.lookup_handle(
            hdr.session_id,
            hdr.tree_id,
            fid_p,
            fid_v,
            was_encrypted,
            was_signed,
        ) {
            return build_error_pdu(hdr, state_err_to_status(e), hdr.session_id, credits);
        }
        if let Some(fd_state) = self.open_fds.get(&(fid_p, fid_v)) {
            if let Err(e) = fsync_fd(fd_state.fd.as_raw_fd()) {
                return build_error_pdu(hdr, io_err_to_status(&e), hdr.session_id, credits);
            }
        }
        build_pdu(
            hdr,
            STATUS_SUCCESS,
            credits,
            hdr.session_id,
            hdr.tree_id,
            &serialize_empty_4byte_body(),
        )
    }

    fn handle_read(
        &mut self,
        hdr: &Smb2Header,
        cmd_bytes: &[u8],
        was_encrypted: bool,
        was_signed: bool,
        credits: u16,
        related: Option<(u64, u64)>,
    ) -> Vec<u8> {
        let req = match parse_read_req(cmd_bytes) {
            Ok(r) => r,
            Err(_) => return build_error_pdu(hdr, STATUS_INVALID_PARAMETER, hdr.session_id, credits),
        };
        let (fid_p, fid_v) = Self::resolve_fid(req.file_id_persistent, req.file_id_volatile, related);
        if let Err(e) = self.state.authorize_handle_read(
            hdr.session_id,
            hdr.tree_id,
            fid_p,
            fid_v,
            was_encrypted,
            was_signed,
        ) {
            return build_error_pdu(hdr, state_err_to_status(e), hdr.session_id, credits);
        }
        let fd_state = match self.open_fds.get(&(fid_p, fid_v)) {
            Some(f) => f,
            None => return build_error_pdu(hdr, STATUS_INVALID_HANDLE, hdr.session_id, credits),
        };
        let read_len = (req.length as usize).min(4 * 1024 * 1024);
        // Zero-copy READ response: allocate one buffer [64-byte SMB2 header | 16-byte READ body | data]
        // and pread directly into the payload slice without intermediate copies.
        let resp_hdr = Smb2Header {
            credit_charge: hdr.credit_charge,
            status: STATUS_SUCCESS,
            command: hdr.command,
            credits,
            flags: SMB2_FLAGS_SERVER_TO_REDIR,
            next_command: 0,
            message_id: hdr.message_id,
            tree_id: hdr.tree_id,
            session_id: hdr.session_id,
            signature: [0u8; 16],
        };
        let mut pdu = Vec::with_capacity(80 + read_len);
        pdu.extend_from_slice(&serialize_smb2_header(&resp_hdr));
        pdu.extend_from_slice(&17u16.to_le_bytes()); // StructureSize
        pdu.push(80u8); // DataOffset
        pdu.push(0u8); // Reserved
        pdu.extend_from_slice(&0u32.to_le_bytes()); // DataLength placeholder
        pdu.extend_from_slice(&0u32.to_le_bytes()); // DataRemaining
        pdu.extend_from_slice(&0u32.to_le_bytes()); // Reserved2
        pdu.resize(80 + read_len, 0u8);

        let n = match pread_into(fd_state.fd.as_raw_fd(), req.offset, &mut pdu[80..]) {
            Ok(n) => n,
            Err(e) => return build_error_pdu(hdr, io_err_to_status(&e), hdr.session_id, credits),
        };
        if n == 0 && req.length > 0 {
            return build_error_pdu(hdr, STATUS_END_OF_FILE, hdr.session_id, credits);
        }
        pdu.truncate(80 + n);
        pdu[68..72].copy_from_slice(&(n as u32).to_le_bytes());
        pdu
    }

    fn handle_write(
        &mut self,
        hdr: &Smb2Header,
        cmd_bytes: &[u8],
        was_encrypted: bool,
        was_signed: bool,
        credits: u16,
        related: Option<(u64, u64)>,
    ) -> Vec<u8> {
        let req = match parse_write_req_meta(cmd_bytes) {
            Ok(r) => r,
            Err(_) => return build_error_pdu(hdr, STATUS_INVALID_PARAMETER, hdr.session_id, credits),
        };
        let (fid_p, fid_v) = Self::resolve_fid(req.file_id_persistent, req.file_id_volatile, related);
        if let Err(e) = self.state.authorize_handle_write(
            hdr.session_id,
            hdr.tree_id,
            fid_p,
            fid_v,
            was_encrypted,
            was_signed,
        ) {
            return build_error_pdu(hdr, state_err_to_status(e), hdr.session_id, credits);
        }
        let fd_state = match self.open_fds.get(&(fid_p, fid_v)) {
            Some(f) => f,
            None => return build_error_pdu(hdr, STATUS_INVALID_HANDLE, hdr.session_id, credits),
        };
        let data = &cmd_bytes[req.data_offset..req.data_offset + req.data_len];
        let written = match pwrite_at(fd_state.fd.as_raw_fd(), req.offset, data) {
            Ok(n) => n,
            Err(e) => return build_error_pdu(hdr, io_err_to_status(&e), hdr.session_id, credits),
        };
        let mut body = Vec::with_capacity(16);
        body.extend_from_slice(&17u16.to_le_bytes()); // StructureSize
        body.extend_from_slice(&0u16.to_le_bytes()); // Reserved
        body.extend_from_slice(&(written as u32).to_le_bytes()); // Count
        body.extend_from_slice(&0u32.to_le_bytes()); // Remaining
        body.extend_from_slice(&0u16.to_le_bytes()); // WriteChannelInfoOffset
        body.extend_from_slice(&0u16.to_le_bytes()); // WriteChannelInfoLength
        build_pdu(hdr, STATUS_SUCCESS, credits, hdr.session_id, hdr.tree_id, &body)
    }

    fn handle_query_dir(
        &mut self,
        hdr: &Smb2Header,
        cmd_bytes: &[u8],
        was_encrypted: bool,
        was_signed: bool,
        credits: u16,
        related: Option<(u64, u64)>,
    ) -> Vec<u8> {
        let req = match parse_query_dir_req(cmd_bytes) {
            Ok(r) => r,
            Err(_) => return build_error_pdu(hdr, STATUS_INVALID_PARAMETER, hdr.session_id, credits),
        };
        let (fid_p, fid_v) = Self::resolve_fid(req.file_id_persistent, req.file_id_volatile, related);
        if let Err(e) = self.state.authorize_handle_read(
            hdr.session_id,
            hdr.tree_id,
            fid_p,
            fid_v,
            was_encrypted,
            was_signed,
        ) {
            return build_error_pdu(hdr, state_err_to_status(e), hdr.session_id, credits);
        }
        let fd_state = match self.open_fds.get_mut(&(fid_p, fid_v)) {
            Some(f) => f,
            None => return build_error_pdu(hdr, STATUS_INVALID_HANDLE, hdr.session_id, credits),
        };

        let restart = (req.flags & 0x01) != 0; // SMB2_RESTART_SCANS
        let single_entry = (req.flags & 0x02) != 0; // SMB2_RETURN_SINGLE_ENTRY
        let reopen = (req.flags & 0x10) != 0; // SMB2_REOPEN

        if fd_state.dir_entries.is_none() || restart || reopen {
            match list_directory(fd_state.fd.as_raw_fd()) {
                Ok(list) => {
                    fd_state.dir_entries = Some(list);
                    fd_state.dir_cursor = 0;
                }
                Err(e) => return build_error_pdu(hdr, io_err_to_status(&e), hdr.session_id, credits),
            }
        }

        let pattern = decode_utf16le_lossy(&req.pattern_utf16le);
        let max_out = (req.output_buffer_length as usize).min(1024 * 1024);
        let entries = fd_state.dir_entries.as_ref().unwrap();
        let mut out_buf = Vec::new();
        let mut last_entry_start: Option<usize> = None;

        while fd_state.dir_cursor < entries.len() {
            let ent = &entries[fd_state.dir_cursor];
            if !wildcard_match(&pattern, &ent.name) {
                fd_state.dir_cursor += 1;
                continue;
            }
            let encoded = match encode_dir_entry(req.file_info_class, ent) {
                Some(b) => b,
                None => {
                    return build_error_pdu(hdr, STATUS_NOT_SUPPORTED, hdr.session_id, credits)
                }
            };
            let padded_len = (encoded.len() + 7) & !7;
            if !out_buf.is_empty() && out_buf.len() + encoded.len() > max_out {
                break;
            }
            if out_buf.is_empty() && encoded.len() > max_out {
                return build_error_pdu(hdr, STATUS_BUFFER_TOO_SMALL, hdr.session_id, credits);
            }
            if let Some(prev_start) = last_entry_start {
                let delta = (out_buf.len() - prev_start) as u32;
                out_buf[prev_start..prev_start + 4].copy_from_slice(&delta.to_le_bytes());
            }
            last_entry_start = Some(out_buf.len());
            out_buf.extend_from_slice(&encoded);
            if out_buf.len() < last_entry_start.unwrap() + padded_len {
                out_buf.resize(last_entry_start.unwrap() + padded_len, 0u8);
            }
            fd_state.dir_cursor += 1;
            if single_entry {
                break;
            }
        }

        if out_buf.is_empty() {
            let status = if fd_state.dir_cursor == 0 {
                STATUS_NO_SUCH_FILE
            } else {
                STATUS_NO_MORE_FILES
            };
            return build_error_pdu(hdr, status, hdr.session_id, credits);
        }

        let mut body = Vec::with_capacity(8 + out_buf.len());
        body.extend_from_slice(&9u16.to_le_bytes()); // StructureSize
        body.extend_from_slice(&72u16.to_le_bytes()); // OutputBufferOffset (64 + 8)
        body.extend_from_slice(&(out_buf.len() as u32).to_le_bytes());
        body.extend_from_slice(&out_buf);
        build_pdu(hdr, STATUS_SUCCESS, credits, hdr.session_id, hdr.tree_id, &body)
    }

    fn handle_query_info(
        &mut self,
        hdr: &Smb2Header,
        cmd_bytes: &[u8],
        was_encrypted: bool,
        was_signed: bool,
        credits: u16,
        related: Option<(u64, u64)>,
    ) -> Vec<u8> {
        let req = match parse_query_info_req(cmd_bytes) {
            Ok(r) => r,
            Err(_) => return build_error_pdu(hdr, STATUS_INVALID_PARAMETER, hdr.session_id, credits),
        };
        let (fid_p, fid_v) = Self::resolve_fid(req.file_id_persistent, req.file_id_volatile, related);
        let h_idx = match self.state.lookup_handle(
            hdr.session_id,
            hdr.tree_id,
            fid_p,
            fid_v,
            was_encrypted,
            was_signed,
        ) {
            Ok(i) => i,
            Err(e) => return build_error_pdu(hdr, state_err_to_status(e), hdr.session_id, credits),
        };
        let handle_entry = self.state.handles[h_idx].clone();
        let fd_state = match self.open_fds.get(&(fid_p, fid_v)) {
            Some(f) => f,
            None => return build_error_pdu(hdr, STATUS_INVALID_HANDLE, hdr.session_id, credits),
        };
        let meta = match fstat_meta(fd_state.fd.as_raw_fd()) {
            Ok(m) => m,
            Err(e) => return build_error_pdu(hdr, io_err_to_status(&e), hdr.session_id, credits),
        };

        let payload = match req.info_type {
            1 => {
                // SMB2_0_INFO_FILE
                match encode_file_info(req.file_info_class, &meta, &handle_entry.path, handle_entry.granted_access) {
                    Some(b) => b,
                    None => {
                        return build_error_pdu(hdr, STATUS_NOT_SUPPORTED, hdr.session_id, credits)
                    }
                }
            }
            2 => {
                // SMB2_0_INFO_FILESYSTEM
                let fs = match self.server.shares.get(&handle_entry.share_id) {
                    Some(f) => f,
                    None => {
                        return build_error_pdu(hdr, STATUS_INVALID_HANDLE, hdr.session_id, credits)
                    }
                };
                let stats = match fs.statvfs() {
                    Ok(s) => s,
                    Err(e) => {
                        return build_error_pdu(hdr, io_err_to_status(&e), hdr.session_id, credits)
                    }
                };
                match encode_fs_info(req.file_info_class, &stats) {
                    Some(b) => b,
                    None => {
                        return build_error_pdu(hdr, STATUS_NOT_SUPPORTED, hdr.session_id, credits)
                    }
                }
            }
            3 => {
                // SMB2_0_INFO_SECURITY: minimal valid self-relative Security Descriptor
                let mut sd = vec![0u8; 20];
                sd[0] = 1; // Revision = 1
                sd[2] = 0x04; // SE_DACL_PRESENT
                sd[3] = 0x80; // SE_SELF_RELATIVE
                sd
            }
            _ => return build_error_pdu(hdr, STATUS_NOT_SUPPORTED, hdr.session_id, credits),
        };

        if payload.len() > req.output_buffer_length as usize {
            return build_error_pdu(hdr, STATUS_BUFFER_TOO_SMALL, hdr.session_id, credits);
        }

        let mut body = Vec::with_capacity(8 + payload.len());
        body.extend_from_slice(&9u16.to_le_bytes()); // StructureSize
        body.extend_from_slice(&72u16.to_le_bytes()); // OutputBufferOffset
        body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        body.extend_from_slice(&payload);
        build_pdu(hdr, STATUS_SUCCESS, credits, hdr.session_id, hdr.tree_id, &body)
    }

    fn handle_set_info(
        &mut self,
        hdr: &Smb2Header,
        cmd_bytes: &[u8],
        was_encrypted: bool,
        was_signed: bool,
        credits: u16,
        related: Option<(u64, u64)>,
    ) -> Vec<u8> {
        let req = match parse_set_info_req(cmd_bytes) {
            Ok(r) => r,
            Err(_) => return build_error_pdu(hdr, STATUS_INVALID_PARAMETER, hdr.session_id, credits),
        };
        if req.info_type != 1 {
            return build_error_pdu(hdr, STATUS_NOT_SUPPORTED, hdr.session_id, credits);
        }
        let (fid_p, fid_v) = Self::resolve_fid(req.file_id_persistent, req.file_id_volatile, related);
        let sess = match self
            .state
            .check_transport_security(hdr.session_id, was_encrypted, was_signed)
        {
            Ok(s) => s,
            Err(e) => return build_error_pdu(hdr, state_err_to_status(e), hdr.session_id, credits),
        };
        let (share, fs) = match self.find_tree_share(hdr.session_id, hdr.tree_id) {
            Some(pair) => (pair.0.clone(), pair.1),
            None => {
                return build_error_pdu(
                    hdr,
                    STATUS_NETWORK_NAME_DELETED,
                    hdr.session_id,
                    credits,
                )
            }
        };

        match req.file_info_class {
            4 => {
                // FileBasicInformation (timestamps)
                let h_idx = match self.state.authorize_handle_write(
                    hdr.session_id,
                    hdr.tree_id,
                    fid_p,
                    fid_v,
                    was_encrypted,
                    was_signed,
                ) {
                    Ok(i) => i,
                    Err(e) => {
                        return build_error_pdu(hdr, state_err_to_status(e), hdr.session_id, credits)
                    }
                };
                let path = self.state.handles[h_idx].path.clone();
                if authorize_path_op(sess.principal, &share.policy, &path, &AccessIntent::SetInfo)
                    .is_err()
                {
                    return build_error_pdu(hdr, STATUS_ACCESS_DENIED, hdr.session_id, credits);
                }
                if req.buffer.len() < 32 {
                    return build_error_pdu(hdr, STATUS_INVALID_PARAMETER, hdr.session_id, credits);
                }
                let atime = u64::from_le_bytes(req.buffer[8..16].try_into().unwrap());
                let mtime = u64::from_le_bytes(req.buffer[16..24].try_into().unwrap());
                if let Some(fd_state) = self.open_fds.get(&(fid_p, fid_v)) {
                    let _ = futimens_fd(fd_state.fd.as_raw_fd(), atime, mtime);
                }
            }
            10 => {
                // FileRenameInformation (MS-FSCC 2.4.34.2)
                let h_idx = match self.state.authorize_handle_delete(
                    hdr.session_id,
                    hdr.tree_id,
                    fid_p,
                    fid_v,
                    was_encrypted,
                    was_signed,
                ) {
                    Ok(i) => i,
                    Err(e) => {
                        return build_error_pdu(hdr, state_err_to_status(e), hdr.session_id, credits)
                    }
                };
                if req.buffer.len() < 20 {
                    return build_error_pdu(hdr, STATUS_INVALID_PARAMETER, hdr.session_id, credits);
                }
                let replace_if_exists = req.buffer[0] != 0;
                let name_len = u32::from_le_bytes(req.buffer[16..20].try_into().unwrap()) as usize;
                if name_len.checked_add(20).map_or(true, |end| end > req.buffer.len()) {
                    return build_error_pdu(hdr, STATUS_INVALID_PARAMETER, hdr.session_id, credits);
                }
                let dst_path = match parse_smb_utf16_path(&req.buffer[20..20 + name_len]) {
                    Ok(p) => p,
                    Err(_) => {
                        return build_error_pdu(
                            hdr,
                            STATUS_OBJECT_NAME_INVALID,
                            hdr.session_id,
                            credits,
                        )
                    }
                };
                let src_path = self.state.handles[h_idx].path.clone();
                // Verus-verified dual-path rename authorization!
                if authorize_path_op(
                    sess.principal,
                    &share.policy,
                    &src_path,
                    &AccessIntent::Rename {
                        dst: dst_path.clone(),
                    },
                )
                .is_err()
                {
                    return build_error_pdu(hdr, STATUS_ACCESS_DENIED, hdr.session_id, credits);
                }
                if let Err(e) = fs.rename_path(&src_path, &dst_path, replace_if_exists) {
                    return build_error_pdu(hdr, io_err_to_status(&e), hdr.session_id, credits);
                }
                self.state.handles[h_idx].path = dst_path;
            }
            13 => {
                // FileDispositionInformation (delete on close)
                let h_idx = match self.state.authorize_handle_delete(
                    hdr.session_id,
                    hdr.tree_id,
                    fid_p,
                    fid_v,
                    was_encrypted,
                    was_signed,
                ) {
                    Ok(i) => i,
                    Err(e) => {
                        return build_error_pdu(hdr, state_err_to_status(e), hdr.session_id, credits)
                    }
                };
                let path = self.state.handles[h_idx].path.clone();
                if authorize_path_op(sess.principal, &share.policy, &path, &AccessIntent::Delete)
                    .is_err()
                {
                    return build_error_pdu(hdr, STATUS_ACCESS_DENIED, hdr.session_id, credits);
                }
                if req.buffer.is_empty() {
                    return build_error_pdu(hdr, STATUS_INVALID_PARAMETER, hdr.session_id, credits);
                }
                if let Some(fd_state) = self.open_fds.get_mut(&(fid_p, fid_v)) {
                    fd_state.delete_on_close = req.buffer[0] != 0;
                }
            }
            19 | 20 => {
                // FileAllocationInformation (19) / FileEndOfFileInformation (20)
                let h_idx = match self.state.authorize_handle_write(
                    hdr.session_id,
                    hdr.tree_id,
                    fid_p,
                    fid_v,
                    was_encrypted,
                    was_signed,
                ) {
                    Ok(i) => i,
                    Err(e) => {
                        return build_error_pdu(hdr, state_err_to_status(e), hdr.session_id, credits)
                    }
                };
                let path = self.state.handles[h_idx].path.clone();
                if authorize_path_op(sess.principal, &share.policy, &path, &AccessIntent::SetInfo)
                    .is_err()
                {
                    return build_error_pdu(hdr, STATUS_ACCESS_DENIED, hdr.session_id, credits);
                }
                if req.buffer.len() < 8 {
                    return build_error_pdu(hdr, STATUS_INVALID_PARAMETER, hdr.session_id, credits);
                }
                let new_len = u64::from_le_bytes(req.buffer[0..8].try_into().unwrap());
                if req.file_info_class == 20 {
                    if let Some(fd_state) = self.open_fds.get(&(fid_p, fid_v)) {
                        if let Err(e) = ftruncate_fd(fd_state.fd.as_raw_fd(), new_len) {
                            return build_error_pdu(
                                hdr,
                                io_err_to_status(&e),
                                hdr.session_id,
                                credits,
                            );
                        }
                    }
                }
            }
            _ => return build_error_pdu(hdr, STATUS_NOT_SUPPORTED, hdr.session_id, credits),
        }

        build_pdu(
            hdr,
            STATUS_SUCCESS,
            credits,
            hdr.session_id,
            hdr.tree_id,
            &serialize_set_info_body(),
        )
    }
}

fn write_all_vectored(stream: &mut TcpStream, hdr: &[u8; 4], payload: &[u8]) -> io::Result<()> {
    let mut h_off = 0usize;
    let mut p_off = 0usize;
    while h_off < hdr.len() || p_off < payload.len() {
        let mut slices = [IoSlice::new(&[]), IoSlice::new(&[])];
        let mut count = 0;
        if h_off < hdr.len() {
            slices[count] = IoSlice::new(&hdr[h_off..]);
            count += 1;
        }
        if p_off < payload.len() {
            slices[count] = IoSlice::new(&payload[p_off..]);
            count += 1;
        }
        let n = stream.write_vectored(&slices[..count])?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "write_vectored returned 0"));
        }
        let h_rem = hdr.len() - h_off;
        if n <= h_rem {
            h_off += n;
        } else {
            h_off = hdr.len();
            p_off += n - h_rem;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Response builders & FSCC info encoders
// ---------------------------------------------------------------------------

fn build_pdu(
    req_hdr: &Smb2Header,
    status: u32,
    credits: u16,
    session_id: u64,
    tree_id: u32,
    body: &[u8],
) -> Vec<u8> {
    let resp_hdr = Smb2Header {
        credit_charge: req_hdr.credit_charge,
        status,
        command: req_hdr.command,
        credits,
        flags: SMB2_FLAGS_SERVER_TO_REDIR,
        next_command: 0,
        message_id: req_hdr.message_id,
        tree_id,
        session_id,
        signature: [0u8; 16],
    };
    let mut out = serialize_smb2_header(&resp_hdr);
    out.extend_from_slice(body);
    out
}

fn build_error_pdu(req_hdr: &Smb2Header, status: u32, session_id: u64, credits: u16) -> Vec<u8> {
    build_pdu(
        req_hdr,
        status,
        credits,
        session_id,
        req_hdr.tree_id,
        &serialize_error_body(),
    )
}

fn state_err_to_status(e: StateError) -> u32 {
    match e {
        StateError::NotNegotiated
        | StateError::AlreadyNegotiated
        | StateError::InvalidParameter
        | StateError::ReplayedMessageId
        | StateError::InsufficientCredits => STATUS_INVALID_PARAMETER,
        StateError::UnsupportedDialect => STATUS_NOT_SUPPORTED,
        StateError::SessionNotFound | StateError::SessionNotActive => STATUS_USER_SESSION_DELETED,
        StateError::TransportSecurityRequired | StateError::AccessDenied => STATUS_ACCESS_DENIED,
        StateError::TreeNotFound => STATUS_NETWORK_NAME_DELETED,
        StateError::HandleNotFound => STATUS_INVALID_HANDLE,
        StateError::ResourceLimitReached => STATUS_INSUFFICIENT_RESOURCES,
    }
}

fn io_err_to_status(e: &io::Error) -> u32 {
    match e.raw_os_error() {
        Some(libc::ENOENT) => STATUS_OBJECT_NAME_NOT_FOUND,
        Some(libc::EEXIST) => STATUS_OBJECT_NAME_COLLISION,
        Some(libc::EACCES) | Some(libc::EPERM) | Some(libc::EXDEV) | Some(libc::ELOOP) => {
            STATUS_ACCESS_DENIED
        }
        Some(libc::EISDIR) => STATUS_FILE_IS_A_DIRECTORY,
        Some(libc::ENOTDIR) => STATUS_NOT_A_DIRECTORY,
        Some(libc::ENOTEMPTY) => STATUS_DIRECTORY_NOT_EMPTY,
        Some(libc::EINVAL) => STATUS_INVALID_PARAMETER,
        _ => STATUS_OBJECT_PATH_NOT_FOUND,
    }
}

fn encode_utf16le(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

fn decode_utf16le_lossy(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    if pattern.is_empty() || pattern == "*" || pattern == "*.*" {
        return true;
    }
    if pattern.len() > 255 {
        return false;
    }
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn encode_dir_entry(class: u8, ent: &DirEntryMeta) -> Option<Vec<u8>> {
    let name_u16 = encode_utf16le(&ent.name);
    let m = &ent.meta;
    let mut out = Vec::new();
    match class {
        1 => {
            // FileDirectoryInformation
            out.extend_from_slice(&0u32.to_le_bytes()); // NextEntryOffset
            out.extend_from_slice(&0u32.to_le_bytes()); // FileIndex
            out.extend_from_slice(&m.creation_time.to_le_bytes());
            out.extend_from_slice(&m.last_access_time.to_le_bytes());
            out.extend_from_slice(&m.last_write_time.to_le_bytes());
            out.extend_from_slice(&m.change_time.to_le_bytes());
            out.extend_from_slice(&m.end_of_file.to_le_bytes());
            out.extend_from_slice(&m.allocation_size.to_le_bytes());
            out.extend_from_slice(&m.file_attributes.to_le_bytes());
            out.extend_from_slice(&(name_u16.len() as u32).to_le_bytes());
            out.extend_from_slice(&name_u16);
        }
        2 => {
            // FileFullDirectoryInformation
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&m.creation_time.to_le_bytes());
            out.extend_from_slice(&m.last_access_time.to_le_bytes());
            out.extend_from_slice(&m.last_write_time.to_le_bytes());
            out.extend_from_slice(&m.change_time.to_le_bytes());
            out.extend_from_slice(&m.end_of_file.to_le_bytes());
            out.extend_from_slice(&m.allocation_size.to_le_bytes());
            out.extend_from_slice(&m.file_attributes.to_le_bytes());
            out.extend_from_slice(&(name_u16.len() as u32).to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes()); // EaSize
            out.extend_from_slice(&name_u16);
        }
        3 => {
            // FileBothDirectoryInformation
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&m.creation_time.to_le_bytes());
            out.extend_from_slice(&m.last_access_time.to_le_bytes());
            out.extend_from_slice(&m.last_write_time.to_le_bytes());
            out.extend_from_slice(&m.change_time.to_le_bytes());
            out.extend_from_slice(&m.end_of_file.to_le_bytes());
            out.extend_from_slice(&m.allocation_size.to_le_bytes());
            out.extend_from_slice(&m.file_attributes.to_le_bytes());
            out.extend_from_slice(&(name_u16.len() as u32).to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes()); // EaSize
            out.push(0); // ShortNameLength
            out.push(0); // Reserved
            out.extend_from_slice(&[0u8; 24]); // ShortName
            out.extend_from_slice(&name_u16);
        }
        12 => {
            // FileNamesInformation
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(name_u16.len() as u32).to_le_bytes());
            out.extend_from_slice(&name_u16);
        }
        37 => {
            // FileIdBothDirectoryInformation
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&m.creation_time.to_le_bytes());
            out.extend_from_slice(&m.last_access_time.to_le_bytes());
            out.extend_from_slice(&m.last_write_time.to_le_bytes());
            out.extend_from_slice(&m.change_time.to_le_bytes());
            out.extend_from_slice(&m.end_of_file.to_le_bytes());
            out.extend_from_slice(&m.allocation_size.to_le_bytes());
            out.extend_from_slice(&m.file_attributes.to_le_bytes());
            out.extend_from_slice(&(name_u16.len() as u32).to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes()); // EaSize
            out.push(0); // ShortNameLength
            out.push(0); // Reserved1
            out.extend_from_slice(&[0u8; 24]); // ShortName
            out.extend_from_slice(&0u16.to_le_bytes()); // Reserved2
            out.extend_from_slice(&m.inode.to_le_bytes()); // FileId
            out.extend_from_slice(&name_u16);
        }
        38 => {
            // FileIdFullDirectoryInformation
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&m.creation_time.to_le_bytes());
            out.extend_from_slice(&m.last_access_time.to_le_bytes());
            out.extend_from_slice(&m.last_write_time.to_le_bytes());
            out.extend_from_slice(&m.change_time.to_le_bytes());
            out.extend_from_slice(&m.end_of_file.to_le_bytes());
            out.extend_from_slice(&m.allocation_size.to_le_bytes());
            out.extend_from_slice(&m.file_attributes.to_le_bytes());
            out.extend_from_slice(&(name_u16.len() as u32).to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes()); // EaSize
            out.extend_from_slice(&0u32.to_le_bytes()); // Reserved
            out.extend_from_slice(&m.inode.to_le_bytes()); // FileId
            out.extend_from_slice(&name_u16);
        }
        _ => return None,
    }
    Some(out)
}

fn encode_file_info(
    class: u8,
    m: &FileMetadata,
    path: &CanonicalRelPath,
    granted_access: u32,
) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    match class {
        4 => {
            // FileBasicInformation (40 bytes)
            out.extend_from_slice(&m.creation_time.to_le_bytes());
            out.extend_from_slice(&m.last_access_time.to_le_bytes());
            out.extend_from_slice(&m.last_write_time.to_le_bytes());
            out.extend_from_slice(&m.change_time.to_le_bytes());
            out.extend_from_slice(&m.file_attributes.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
        }
        5 => {
            // FileStandardInformation (24 bytes)
            out.extend_from_slice(&m.allocation_size.to_le_bytes());
            out.extend_from_slice(&m.end_of_file.to_le_bytes());
            out.extend_from_slice(&m.nlink.to_le_bytes());
            out.push(0); // DeletePending
            out.push(if m.is_dir { 1 } else { 0 });
            out.extend_from_slice(&0u16.to_le_bytes());
        }
        6 => {
            // FileInternalInformation (8 bytes)
            out.extend_from_slice(&m.inode.to_le_bytes());
        }
        7 => {
            // FileEaInformation (4 bytes)
            out.extend_from_slice(&0u32.to_le_bytes());
        }
        8 => {
            // FileAccessInformation (4 bytes)
            out.extend_from_slice(&granted_access.to_le_bytes());
        }
        14 => {
            // FilePositionInformation (8 bytes)
            out.extend_from_slice(&0u64.to_le_bytes());
        }
        16 => {
            // FileModeInformation (4 bytes)
            out.extend_from_slice(&0u32.to_le_bytes());
        }
        17 => {
            // FileAlignmentInformation (4 bytes)
            out.extend_from_slice(&0u32.to_le_bytes());
        }
        18 => {
            // FileAllInformation
            out.extend_from_slice(&encode_file_info(4, m, path, granted_access)?);
            out.extend_from_slice(&encode_file_info(5, m, path, granted_access)?);
            out.extend_from_slice(&encode_file_info(6, m, path, granted_access)?);
            out.extend_from_slice(&encode_file_info(7, m, path, granted_access)?);
            out.extend_from_slice(&encode_file_info(8, m, path, granted_access)?);
            out.extend_from_slice(&encode_file_info(14, m, path, granted_access)?);
            out.extend_from_slice(&encode_file_info(16, m, path, granted_access)?);
            out.extend_from_slice(&encode_file_info(17, m, path, granted_access)?);
            let name_str = format!(
                "\\{}",
                path.components
                    .iter()
                    .map(|c| String::from_utf8_lossy(c))
                    .collect::<Vec<_>>()
                    .join("\\")
            );
            let name_u16 = encode_utf16le(&name_str);
            out.extend_from_slice(&(name_u16.len() as u32).to_le_bytes());
            out.extend_from_slice(&name_u16);
        }
        22 => {
            // FileStreamInformation (default ::$DATA stream for files)
            if !m.is_dir {
                let sname = encode_utf16le("::$DATA");
                out.extend_from_slice(&0u32.to_le_bytes()); // NextEntryOffset
                out.extend_from_slice(&(sname.len() as u32).to_le_bytes());
                out.extend_from_slice(&m.end_of_file.to_le_bytes());
                out.extend_from_slice(&m.allocation_size.to_le_bytes());
                out.extend_from_slice(&sname);
            }
        }
        34 => {
            // FileNetworkOpenInformation (56 bytes)
            out.extend_from_slice(&m.creation_time.to_le_bytes());
            out.extend_from_slice(&m.last_access_time.to_le_bytes());
            out.extend_from_slice(&m.last_write_time.to_le_bytes());
            out.extend_from_slice(&m.change_time.to_le_bytes());
            out.extend_from_slice(&m.allocation_size.to_le_bytes());
            out.extend_from_slice(&m.end_of_file.to_le_bytes());
            out.extend_from_slice(&m.file_attributes.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
        }
        35 => {
            // FileAttributeTagInformation (8 bytes)
            out.extend_from_slice(&m.file_attributes.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
        }
        48 => {
            // FileNormalizedNameInformation
            let name_str = path
                .components
                .iter()
                .map(|c| String::from_utf8_lossy(c))
                .collect::<Vec<_>>()
                .join("\\");
            let name_u16 = encode_utf16le(&name_str);
            out.extend_from_slice(&(name_u16.len() as u32).to_le_bytes());
            out.extend_from_slice(&name_u16);
        }
        _ => return None,
    }
    Some(out)
}

fn encode_fs_info(class: u8, stats: &crate::fs_bridge::FsStats) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    match class {
        1 => {
            // FileFsVolumeInformation
            let label = encode_utf16le("data");
            out.extend_from_slice(&now_filetime().to_le_bytes());
            out.extend_from_slice(&0x5255_5354u32.to_le_bytes()); // VolumeSerialNumber
            out.extend_from_slice(&(label.len() as u32).to_le_bytes());
            out.push(0); // SupportsObjects
            out.push(0); // Reserved
            out.extend_from_slice(&label);
        }
        3 => {
            // FileFsSizeInformation (24 bytes)
            out.extend_from_slice(&stats.total_blocks.to_le_bytes());
            out.extend_from_slice(&stats.avail_blocks.to_le_bytes());
            out.extend_from_slice(&1u32.to_le_bytes()); // SectorsPerAllocationUnit
            out.extend_from_slice(&stats.block_size.to_le_bytes());
        }
        4 => {
            // FileFsDeviceInformation (8 bytes)
            out.extend_from_slice(&0x0000_0007u32.to_le_bytes()); // FILE_DEVICE_DISK
            out.extend_from_slice(&0x0000_0020u32.to_le_bytes()); // FILE_DEVICE_IS_MOUNTED
        }
        5 => {
            // FileFsAttributeInformation
            let fsname = encode_utf16le("NTFS");
            // FILE_CASE_SENSITIVE_SEARCH | FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK
            out.extend_from_slice(&0x0000_0007u32.to_le_bytes());
            out.extend_from_slice(&255u32.to_le_bytes()); // MaximumComponentNameLength
            out.extend_from_slice(&(fsname.len() as u32).to_le_bytes());
            out.extend_from_slice(&fsname);
        }
        7 => {
            // FileFsFullSizeInformation (32 bytes)
            out.extend_from_slice(&stats.total_blocks.to_le_bytes());
            out.extend_from_slice(&stats.avail_blocks.to_le_bytes());
            out.extend_from_slice(&stats.free_blocks.to_le_bytes());
            out.extend_from_slice(&1u32.to_le_bytes());
            out.extend_from_slice(&stats.block_size.to_le_bytes());
        }
        11 => {
            // FileFsSectorSizeInformation (28 bytes)
            out.extend_from_slice(&stats.block_size.to_le_bytes());
            out.extend_from_slice(&stats.block_size.to_le_bytes());
            out.extend_from_slice(&stats.block_size.to_le_bytes());
            out.extend_from_slice(&stats.block_size.to_le_bytes());
            out.extend_from_slice(&0x0000_0003u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
        }
        _ => return None,
    }
    Some(out)
}
