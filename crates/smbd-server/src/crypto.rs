use aes::Aes128;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Nonce as GcmNonce};
use ccm::consts::{U11, U16};
use ccm::Ccm;
use cmac::{Cmac, Mac as CmacMac};
use hmac::{Hmac, Mac};
use md5::Md5;
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};
use smbd_core::wire::{serialize_transform_header, TransformHeader};
use smbd_core::SMB2_FLAGS_SIGNED;
use subtle::ConstantTimeEq;

use crate::config::UserAccount;

type HmacMd5 = Hmac<Md5>;
type HmacSha256 = Hmac<Sha256>;
type Aes128Cmac = Cmac<Aes128>;
type Aes128Ccm = Ccm<Aes128, U16, U11>;

pub const CIPHER_AES_128_CCM: u16 = 0x0001;
pub const CIPHER_AES_128_GCM: u16 = 0x0002;

/// SMB 3.1.1 SHA-512 Pre-Authentication Integrity Hash (MS-SMB2 3.3.5.2.4).
#[derive(Clone, Debug)]
pub struct PreauthHash {
    pub value: [u8; 64],
}

impl PreauthHash {
    pub fn new() -> Self {
        PreauthHash { value: [0u8; 64] }
    }

    pub fn update(&mut self, message: &[u8]) {
        let mut hasher = Sha512::new();
        hasher.update(self.value);
        hasher.update(message);
        let digest = hasher.finalize();
        self.value.copy_from_slice(&digest);
    }
}

/// Session cryptographic keys derived via NIST SP 800-108 KDF (MS-SMB2 3.1.4.2).
#[derive(Clone, Debug)]
pub struct SessionKeys {
    pub signing_key: [u8; 16],
    pub encryption_key: [u8; 16], // Server -> Client (SMBS2CCipherKey)
    pub decryption_key: [u8; 16], // Client -> Server (SMBC2SCipherKey)
}

/// NIST SP 800-108 Counter Mode KDF with HMAC-SHA256 (MS-SMB2 3.1.4.2).
pub fn sp800_108_kdf_128(ki: &[u8], label_with_nul: &[u8], context: &[u8]) -> [u8; 16] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(ki).expect("HMAC accepts any key size");
    mac.update(&1u32.to_be_bytes()); // i = 1
    mac.update(label_with_nul); // includes terminating 0x00
    mac.update(&[0x00]); // separator 0x00
    mac.update(context);
    mac.update(&128u32.to_be_bytes()); // L = 128 bits
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&result[..16]);
    out
}

pub fn derive_smb311_keys(session_key: &[u8; 16], preauth_hash: &[u8; 64]) -> SessionKeys {
    let signing_key = sp800_108_kdf_128(session_key, b"SMBSigningKey\0", preauth_hash);
    let encryption_key = sp800_108_kdf_128(session_key, b"SMBS2CCipherKey\0", preauth_hash);
    let decryption_key = sp800_108_kdf_128(session_key, b"SMBC2SCipherKey\0", preauth_hash);
    SessionKeys {
        signing_key,
        encryption_key,
        decryption_key,
    }
}

/// Computes AES-128-CMAC over `data`.
pub fn compute_aes_cmac(key: &[u8; 16], data: &[u8]) -> [u8; 16] {
    let mut mac = <Aes128Cmac as CmacMac>::new_from_slice(key).expect("AES-128 key is 16 bytes");
    mac.update(data);
    let res = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&res);
    out
}

/// Signs an SMB2 message in-place using AES-128-CMAC (MS-SMB2 3.1.4.1).
pub fn sign_smb2_message(signing_key: &[u8; 16], msg: &mut [u8]) {
    if msg.len() < 64 {
        return;
    }
    let flags = u32::from_le_bytes([msg[16], msg[17], msg[18], msg[19]]) | SMB2_FLAGS_SIGNED;
    msg[16..20].copy_from_slice(&flags.to_le_bytes());
    msg[48..64].fill(0);
    let sig = compute_aes_cmac(signing_key, msg);
    msg[48..64].copy_from_slice(&sig);
}

/// Verifies an SMB2 message signature in constant time without copying the message buffer.
pub fn verify_smb2_signature(signing_key: &[u8; 16], msg: &[u8]) -> bool {
    if msg.len() < 64 {
        return false;
    }
    let received_sig = &msg[48..64];
    let mut mac =
        <Aes128Cmac as CmacMac>::new_from_slice(signing_key).expect("AES-128 key is 16 bytes");
    mac.update(&msg[..48]);
    mac.update(&[0u8; 16]);
    mac.update(&msg[64..]);
    let expected_sig = mac.finalize().into_bytes();
    bool::from(expected_sig[..].ct_eq(received_sig))
}

/// Decrypts an SMB 3.1.1 Transform Header message (AES-128-GCM or AES-128-CCM).
pub fn decrypt_smb3_message(
    decryption_key: &[u8; 16],
    cipher_id: u16,
    full_msg: &[u8],
    th: &TransformHeader,
) -> Result<Vec<u8>, ()> {
    let orig_len = th.original_message_size as usize;
    if full_msg.len() < 52 + orig_len {
        return Err(());
    }
    let aad = &full_msg[20..52];
    let ciphertext = &full_msg[52..52 + orig_len];
    let mut ct_with_tag = Vec::with_capacity(orig_len + 16);
    ct_with_tag.extend_from_slice(ciphertext);
    ct_with_tag.extend_from_slice(&th.signature);

    match cipher_id {
        CIPHER_AES_128_GCM => {
            let cipher = Aes128Gcm::new_from_slice(decryption_key).map_err(|_| ())?;
            let nonce = GcmNonce::from_slice(&th.nonce[..12]);
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &ct_with_tag,
                        aad,
                    },
                )
                .map_err(|_| ())
        }
        CIPHER_AES_128_CCM => {
            let cipher = Aes128Ccm::new_from_slice(decryption_key).map_err(|_| ())?;
            let nonce = ccm::aead::Nonce::<Aes128Ccm>::from_slice(&th.nonce[..11]);
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &ct_with_tag,
                        aad,
                    },
                )
                .map_err(|_| ())
        }
        _ => Err(()),
    }
}

/// Encrypts an SMB2 response message with an SMB 3.1.1 Transform Header.
pub fn encrypt_smb3_message(
    encryption_key: &[u8; 16],
    cipher_id: u16,
    session_id: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, ()> {
    let mut nonce_16 = [0u8; 16];
    let mut rng = rand::thread_rng();
    match cipher_id {
        CIPHER_AES_128_GCM => rng.fill_bytes(&mut nonce_16[..12]),
        CIPHER_AES_128_CCM => rng.fill_bytes(&mut nonce_16[..11]),
        _ => return Err(()),
    }

    let mut th = TransformHeader {
        signature: [0u8; 16],
        nonce: nonce_16,
        original_message_size: plaintext.len() as u32,
        flags: 0x0001,
        session_id,
    };
    let hdr_bytes = serialize_transform_header(&th);
    let aad = &hdr_bytes[20..52];

    let ct_with_tag = match cipher_id {
        CIPHER_AES_128_GCM => {
            let cipher = Aes128Gcm::new_from_slice(encryption_key).map_err(|_| ())?;
            let nonce = GcmNonce::from_slice(&nonce_16[..12]);
            cipher
                .encrypt(nonce, Payload { msg: plaintext, aad })
                .map_err(|_| ())?
        }
        CIPHER_AES_128_CCM => {
            let cipher = Aes128Ccm::new_from_slice(encryption_key).map_err(|_| ())?;
            let nonce = ccm::aead::Nonce::<Aes128Ccm>::from_slice(&nonce_16[..11]);
            cipher
                .encrypt(nonce, Payload { msg: plaintext, aad })
                .map_err(|_| ())?
        }
        _ => return Err(()),
    };

    if ct_with_tag.len() != plaintext.len() + 16 {
        return Err(());
    }
    let (ciphertext, tag) = ct_with_tag.split_at(plaintext.len());
    th.signature.copy_from_slice(tag);

    let mut out = serialize_transform_header(&th);
    out.extend_from_slice(ciphertext);
    Ok(out)
}

// ---------------------------------------------------------------------------
// SPNEGO + NTLMv2 (MS-NLMP)
// ---------------------------------------------------------------------------

const NTLMSSP_SIG: &[u8; 8] = b"NTLMSSP\0";

/// Minimal DER length encoder for SPNEGO wrappers.
fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else {
        vec![0x82, ((len >> 8) & 0xFF) as u8, (len & 0xFF) as u8]
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

/// SPNEGO NegTokenInit advertising NTLMSSP (`1.3.6.1.4.1.311.2.2.10`) for NEGOTIATE response.
pub fn build_spnego_neg_hints() -> Vec<u8> {
    // OID 1.3.6.1.5.5.2 (SPNEGO)
    let spnego_oid = der_tlv(0x06, &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x02]);
    // OID 1.3.6.1.4.1.311.2.2.10 (NTLMSSP)
    let ntlm_oid = der_tlv(
        0x06,
        &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A],
    );
    let mech_types = der_tlv(0xA0, &der_tlv(0x30, &ntlm_oid));
    let neg_token_init = der_tlv(0xA0, &der_tlv(0x30, &mech_types));
    let mut app_body = spnego_oid;
    app_body.extend_from_slice(&neg_token_init);
    der_tlv(0x60, &app_body)
}

/// Wraps an NTLMSSP Challenge message in a SPNEGO `NegTokenResp` (accept-incomplete).
pub fn wrap_spnego_challenge(ntlm_challenge: &[u8]) -> Vec<u8> {
    let neg_state = der_tlv(0xA0, &der_tlv(0x0A, &[0x01])); // accept-incomplete
    let ntlm_oid = der_tlv(
        0x06,
        &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A],
    );
    let supported_mech = der_tlv(0xA1, &ntlm_oid);
    let response_token = der_tlv(0xA2, &der_tlv(0x04, ntlm_challenge));
    let mut seq_body = neg_state;
    seq_body.extend_from_slice(&supported_mech);
    seq_body.extend_from_slice(&response_token);
    der_tlv(0xA1, &der_tlv(0x30, &seq_body))
}

/// SPNEGO `NegTokenResp` (accept-completed) with optional `mechListMIC` for final SESSION_SETUP response.
pub fn wrap_spnego_accept_completed(mech_list_mic: Option<&[u8]>) -> Vec<u8> {
    let mut seq_body = der_tlv(0xA0, &der_tlv(0x0A, &[0x00])); // accept-completed
    if let Some(mic) = mech_list_mic {
        seq_body.extend_from_slice(&der_tlv(0xA3, &der_tlv(0x04, mic)));
    }
    der_tlv(0xA1, &der_tlv(0x30, &seq_body))
}

/// Parses a DER TLV at `buf[off..]` returning `(tag, value_start, value_end)`.
fn parse_der_tlv(buf: &[u8], off: usize) -> Option<(u8, usize, usize)> {
    if off + 2 > buf.len() {
        return None;
    }
    let tag = buf[off];
    let len_byte = buf[off + 1];
    let (val_start, len) = if (len_byte & 0x80) == 0 {
        (off + 2, len_byte as usize)
    } else {
        let count = (len_byte & 0x7F) as usize;
        if count == 0 || count > 4 || off + 2 + count > buf.len() {
            return None;
        }
        let mut l = 0usize;
        for i in 0..count {
            l = (l << 8) | (buf[off + 2 + i] as usize);
        }
        (off + 2 + count, l)
    };
    let val_end = val_start.checked_add(len)?;
    if val_end > buf.len() {
        return None;
    }
    Some((tag, val_start, val_end))
}

/// Extracts the DER-encoded `MechTypeList` (`SEQUENCE OF OID`) from a SPNEGO `NegTokenInit`.
pub fn extract_spnego_mech_types(buf: &[u8]) -> Option<Vec<u8>> {
    // 0x60 Application [0] -> OID (0x06) + 0xA0 NegTokenInit -> 0x30 SEQ -> 0xA0 mechTypes -> 0x30 SEQ
    let (tag, s0, e0) = parse_der_tlv(buf, 0)?;
    if tag != 0x60 {
        return None;
    }
    let (oid_tag, _, oid_end) = parse_der_tlv(&buf[s0..e0], 0)?;
    if oid_tag != 0x06 {
        return None;
    }
    let (a0_tag, s1, e1) = parse_der_tlv(&buf[s0..e0], oid_end)?;
    if a0_tag != 0xA0 {
        return None;
    }
    let inner1 = &buf[s0 + s1..s0 + e1];
    let (seq_tag, s2, e2) = parse_der_tlv(inner1, 0)?;
    if seq_tag != 0x30 {
        return None;
    }
    let inner2 = &inner1[s2..e2];
    let (mt_tag, s3, e3) = parse_der_tlv(inner2, 0)?;
    if mt_tag != 0xA0 {
        return None;
    }
    Some(inner2[s3..e3].to_vec())
}

/// Computes the 16-byte NTLM2 server-to-client `mechListMIC` signature (MS-NLMP 3.4.4.2).
pub fn compute_ntlm_mech_list_mic(
    exported_session_key: &[u8; 16],
    mech_types_der: &[u8],
    key_exch: bool,
) -> [u8; 16] {
    use md5::Digest as Md5Digest;
    let mut h_sign = Md5::new();
    h_sign.update(exported_session_key);
    h_sign.update(b"session key to server-to-client signing key magic constant\0");
    let sign_key = h_sign.finalize();

    let mut h_seal = Md5::new();
    h_seal.update(exported_session_key);
    h_seal.update(b"session key to server-to-client sealing key magic constant\0");
    let seal_key = h_seal.finalize();

    let seq_num: u32 = 0;
    let mut mac = <HmacMd5 as Mac>::new_from_slice(&sign_key).expect("HMAC-MD5 key");
    mac.update(&seq_num.to_le_bytes());
    mac.update(mech_types_der);
    let full_hmac = mac.finalize().into_bytes();
    let checksum_8 = if key_exch {
        rc4_crypt(&seal_key, &full_hmac[..8])
    } else {
        full_hmac[..8].to_vec()
    };

    let mut sig = [0u8; 16];
    sig[0..4].copy_from_slice(&1u32.to_le_bytes()); // Version = 1
    sig[4..12].copy_from_slice(&checksum_8);
    sig[12..16].copy_from_slice(&seq_num.to_le_bytes());
    sig
}

/// Extracts an NTLMSSP token from either raw NTLMSSP or a SPNEGO-wrapped security buffer.
pub fn extract_ntlmssp_token(buf: &[u8]) -> Option<&[u8]> {
    if buf.starts_with(NTLMSSP_SIG) {
        return Some(buf);
    }
    // Locate NTLMSSP\0 inside SPNEGO OCTET STRING wrapper.
    buf.windows(8)
        .position(|w| w == NTLMSSP_SIG)
        .map(|pos| &buf[pos..])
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

/// Builds an NTLMSSP Type 2 (CHALLENGE) message.
pub fn build_ntlm_challenge(
    server_name: &str,
    workgroup: &str,
    server_challenge: [u8; 8],
    filetime_100ns: u64,
) -> Vec<u8> {
    let target_name = encode_utf16le(workgroup);
    let nb_computer = encode_utf16le(server_name);
    let nb_domain = encode_utf16le(workgroup);

    let mut av_pairs = Vec::new();
    let push_av = |buf: &mut Vec<u8>, id: u16, val: &[u8]| {
        buf.extend_from_slice(&id.to_le_bytes());
        buf.extend_from_slice(&(val.len() as u16).to_le_bytes());
        buf.extend_from_slice(val);
    };
    push_av(&mut av_pairs, 2, &nb_domain); // MsvAvNbDomainName
    push_av(&mut av_pairs, 1, &nb_computer); // MsvAvNbComputerName
    push_av(&mut av_pairs, 4, &nb_domain); // MsvAvDnsDomainName
    push_av(&mut av_pairs, 3, &nb_computer); // MsvAvDnsComputerName
    push_av(&mut av_pairs, 7, &filetime_100ns.to_le_bytes()); // MsvAvTimestamp
    push_av(&mut av_pairs, 0, &[]); // MsvAvEOL

    let target_name_off: u32 = 56;
    let target_info_off: u32 = target_name_off + target_name.len() as u32;

    // Flags: UNICODE | REQUEST_TARGET | SIGN | SEAL | NTLM | TARGET_TYPE_SERVER | EXTENDED_SESSIONSECURITY | TARGET_INFO | 128 | KEY_EXCH | 56
    let flags: u32 = 0x0000_0001
        | 0x0000_0004
        | 0x0000_0010
        | 0x0000_0020
        | 0x0000_0200
        | 0x0002_0000
        | 0x0008_0000
        | 0x0080_0000
        | 0x2000_0000
        | 0x4000_0000
        | 0x8000_0000;

    let mut msg = Vec::with_capacity(56 + target_name.len() + av_pairs.len());
    msg.extend_from_slice(NTLMSSP_SIG);
    msg.extend_from_slice(&2u32.to_le_bytes()); // MessageType = 2 (CHALLENGE)
    // TargetNameFields (len, maxlen, offset)
    msg.extend_from_slice(&(target_name.len() as u16).to_le_bytes());
    msg.extend_from_slice(&(target_name.len() as u16).to_le_bytes());
    msg.extend_from_slice(&target_name_off.to_le_bytes());
    // NegotiateFlags
    msg.extend_from_slice(&flags.to_le_bytes());
    // ServerChallenge (8 bytes)
    msg.extend_from_slice(&server_challenge);
    // Reserved (8 bytes)
    msg.extend_from_slice(&[0u8; 8]);
    // TargetInfoFields (len, maxlen, offset)
    msg.extend_from_slice(&(av_pairs.len() as u16).to_le_bytes());
    msg.extend_from_slice(&(av_pairs.len() as u16).to_le_bytes());
    msg.extend_from_slice(&target_info_off.to_le_bytes());
    // Version (8 bytes)
    msg.extend_from_slice(&[10, 0, 0, 0, 0, 0, 0, 15]);
    // Payload
    msg.extend_from_slice(&target_name);
    msg.extend_from_slice(&av_pairs);
    msg
}

/// RC4 stream cipher used solely by NTLMv2 `NEGOTIATE_KEY_EXCH` to unwrap `ExportedSessionKey`.
fn rc4_crypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return data.to_vec();
    }
    let mut s = [0u8; 256];
    for (i, slot) in s.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let mut j: u8 = 0;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let mut out = Vec::with_capacity(data.len());
    let mut i: u8 = 0;
    let mut j: u8 = 0;
    for &b in data {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[i as usize]);
        s.swap(i as usize, j as usize);
        let k = s[s[i as usize].wrapping_add(s[j as usize]) as usize];
        out.push(b ^ k);
    }
    out
}

#[derive(Clone, Debug)]
pub enum NtlmAuthOutcome {
    Authenticated {
        user_id: u64,
        username: String,
        session_key: [u8; 16],
        key_exch: bool,
    },
    Guest,
}

fn read_sec_buf(msg: &[u8], field_off: usize) -> Option<&[u8]> {
    if field_off + 8 > msg.len() {
        return None;
    }
    let len = u16::from_le_bytes([msg[field_off], msg[field_off + 1]]) as usize;
    let off = u32::from_le_bytes([
        msg[field_off + 4],
        msg[field_off + 5],
        msg[field_off + 6],
        msg[field_off + 7],
    ]) as usize;
    if off.checked_add(len)? > msg.len() {
        return None;
    }
    Some(&msg[off..off + len])
}

/// Verifies an NTLMSSP Type 3 (AUTHENTICATE) message using NTLMv2.
pub fn verify_ntlm_authenticate(
    msg: &[u8],
    server_challenge: &[u8; 8],
    users: &[UserAccount],
    guest_allowed: bool,
) -> Result<NtlmAuthOutcome, ()> {
    if msg.len() < 64 || !msg.starts_with(NTLMSSP_SIG) {
        return Err(());
    }
    let msg_type = u32::from_le_bytes([msg[8], msg[9], msg[10], msg[11]]);
    if msg_type != 3 {
        return Err(());
    }

    let nt_resp = read_sec_buf(msg, 20).ok_or(())?;
    let domain_bytes = read_sec_buf(msg, 28).ok_or(())?;
    let user_bytes = read_sec_buf(msg, 36).ok_or(())?;
    let enc_session_key = read_sec_buf(msg, 52).ok_or(())?;
    let flags = u32::from_le_bytes([msg[60], msg[61], msg[62], msg[63]]);

    let is_unicode = (flags & 0x0000_0001) != 0;
    let username = if is_unicode {
        decode_utf16le_lossy(user_bytes)
    } else {
        String::from_utf8_lossy(user_bytes).to_string()
    };
    let domain = if is_unicode {
        decode_utf16le_lossy(domain_bytes)
    } else {
        String::from_utf8_lossy(domain_bytes).to_string()
    };

    // Anonymous / guest login (empty username or "guest" with empty NT response).
    if (username.is_empty() || username.eq_ignore_ascii_case("guest")) && nt_resp.is_empty() {
        if guest_allowed {
            return Ok(NtlmAuthOutcome::Guest);
        } else {
            return Err(());
        }
    }

    // Look up configured user.
    let user = match users.iter().find(|u| u.username.eq_ignore_ascii_case(&username)) {
        Some(u) => u,
        None => {
            if guest_allowed && (username.is_empty() || username.eq_ignore_ascii_case("guest")) {
                return Ok(NtlmAuthOutcome::Guest);
            }
            return Err(());
        }
    };

    // NTLMv2 response must be at least 16-byte NTProofStr + 28-byte NTLMv2_CLIENT_CHALLENGE.
    if nt_resp.len() < 44 {
        return Err(());
    }
    let nt_proof_str = &nt_resp[..16];
    let client_blob = &nt_resp[16..];

    let try_domain = |dom: &str| -> Option<[u8; 16]> {
        let user_dom = format!("{}{}", username.to_uppercase(), dom);
        let user_dom_utf16 = encode_utf16le(&user_dom);
        let mut h1 = <HmacMd5 as Mac>::new_from_slice(&user.nt_hash).ok()?;
        h1.update(&user_dom_utf16);
        let response_key_nt = h1.finalize().into_bytes();

        let mut h2 = <HmacMd5 as Mac>::new_from_slice(&response_key_nt).ok()?;
        h2.update(server_challenge);
        h2.update(client_blob);
        let expected_proof = h2.finalize().into_bytes();

        if bool::from(expected_proof[..].ct_eq(nt_proof_str)) {
            let mut h3 = <HmacMd5 as Mac>::new_from_slice(&response_key_nt).ok()?;
            h3.update(nt_proof_str);
            let base_key = h3.finalize().into_bytes();
            let mut key = [0u8; 16];
            key.copy_from_slice(&base_key);
            Some(key)
        } else {
            None
        }
    };

    let session_base_key = try_domain(&domain).or_else(|| try_domain("")).ok_or(())?;

    // Unwrap ExportedSessionKey if NEGOTIATE_KEY_EXCH (0x4000_0000) is set.
    let session_key = if (flags & 0x4000_0000) != 0 && enc_session_key.len() == 16 {
        let unwrapped = rc4_crypt(&session_base_key, enc_session_key);
        let mut key = [0u8; 16];
        key.copy_from_slice(&unwrapped);
        key
    } else {
        session_base_key
    };

    Ok(NtlmAuthOutcome::Authenticated {
        user_id: user.user_id,
        username: user.username.clone(),
        session_key,
        key_exch: (flags & 0x4000_0000) != 0,
    })
}
