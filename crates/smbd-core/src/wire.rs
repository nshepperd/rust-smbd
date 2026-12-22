use vstd::prelude::*;

use crate::{MAX_SMB_MESSAGE_LEN, SMB2_DIALECT_311};

verus! {

/// Wire parsing / framing errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    Truncated,
    InvalidMagic,
    InvalidStructureSize,
    MessageTooLarge,
    InvalidOffsetOrLength,
    UnsupportedDialect,
    InvalidFlags,
}

/// Verified little-endian u16 reader.
pub fn read_u16_le(buf: &[u8], off: usize) -> (res: u16)
    requires
        off + 2 <= buf@.len(),
{
    (buf[off] as u16) | ((buf[off + 1] as u16) << 8)
}

/// Verified little-endian u32 reader.
pub fn read_u32_le(buf: &[u8], off: usize) -> (res: u32)
    requires
        off + 4 <= buf@.len(),
{
    (buf[off] as u32)
        | ((buf[off + 1] as u32) << 8)
        | ((buf[off + 2] as u32) << 16)
        | ((buf[off + 3] as u32) << 24)
}

/// Verified little-endian u64 reader.
pub fn read_u64_le(buf: &[u8], off: usize) -> (res: u64)
    requires
        off + 8 <= buf@.len(),
{
    let _len: usize = buf.len();
    let lo = read_u32_le(buf, off) as u64;
    let hi = read_u32_le(buf, off + 4) as u64;
    lo | (hi << 32)
}

/// Appends a little-endian u16 to `out`.
pub fn push_u16_le(out: &mut Vec<u8>, v: u16)
    ensures
        final(out)@.len() == old(out)@.len() + 2,
        forall|k: int| 0 <= k < old(out)@.len() ==> final(out)@[k] == old(out)@[k],
{
    out.push((v & 0xFF) as u8);
    out.push(((v >> 8) & 0xFF) as u8);
}

/// Appends a little-endian u32 to `out`.
pub fn push_u32_le(out: &mut Vec<u8>, v: u32)
    ensures
        final(out)@.len() == old(out)@.len() + 4,
        forall|k: int| 0 <= k < old(out)@.len() ==> final(out)@[k] == old(out)@[k],
{
    out.push((v & 0xFF) as u8);
    out.push(((v >> 8) & 0xFF) as u8);
    out.push(((v >> 16) & 0xFF) as u8);
    out.push(((v >> 24) & 0xFF) as u8);
}

/// Appends a little-endian u64 to `out`.
pub fn push_u64_le(out: &mut Vec<u8>, v: u64)
    ensures
        final(out)@.len() == old(out)@.len() + 8,
        forall|k: int| 0 <= k < old(out)@.len() ==> final(out)@[k] == old(out)@[k],
{
    push_u32_le(out, (v & 0xFFFF_FFFF) as u32);
    push_u32_le(out, ((v >> 32) & 0xFFFF_FFFF) as u32);
}

/// Appends `bytes` to `out`.
pub fn push_bytes(out: &mut Vec<u8>, bytes: &[u8])
    ensures
        final(out)@.len() == old(out)@.len() + bytes@.len(),
        forall|k: int| 0 <= k < old(out)@.len() ==> final(out)@[k] == old(out)@[k],
{
    let mut i: usize = 0;
    while i < bytes.len()
        invariant
            0 <= i <= bytes.len(),
            out@.len() == old(out)@.len() + i,
            forall|k: int| 0 <= k < old(out)@.len() ==> out@[k] == old(out)@[k],
        decreases bytes.len() - i,
    {
        out.push(bytes[i]);
        i += 1;
    }
}

/// Appends `n` zero bytes to `out`.
pub fn push_zeros(out: &mut Vec<u8>, n: usize)
    ensures
        final(out)@.len() == old(out)@.len() + n,
{
    let mut i: usize = 0;
    while i < n
        invariant
            0 <= i <= n,
            out@.len() == old(out)@.len() + i,
        decreases n - i,
    {
        out.push(0u8);
        i += 1;
    }
}

/// Overflow-free extraction of `buf[offset..offset + len]` into a fresh `Vec<u8>`.
pub fn extract_slice(buf: &[u8], offset: usize, len: usize) -> (res: Result<Vec<u8>, WireError>)
    ensures
        match res {
            Ok(v) => offset + len <= buf@.len() && v@.len() == len,
            Err(_) => offset > buf@.len() || len > buf@.len() - offset,
        },
{
    if offset > buf.len() || len > buf.len() - offset {
        return Err(WireError::InvalidOffsetOrLength);
    }
    let mut out: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < len
        invariant
            0 <= i <= len,
            offset + len <= buf@.len(),
            buf@.len() <= usize::MAX,
            out@.len() == i,
        decreases len - i,
    {
        out.push(buf[offset + i]);
        i += 1;
    }
    Ok(out)
}

/// Copies exactly 16 bytes from `buf[off..off+16]`.
pub fn read_bytes16(buf: &[u8], off: usize) -> (res: [u8; 16])
    requires
        off + 16 <= buf@.len(),
{
    [
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
        buf[off + 8],
        buf[off + 9],
        buf[off + 10],
        buf[off + 11],
        buf[off + 12],
        buf[off + 13],
        buf[off + 14],
        buf[off + 15],
    ]
}

/// Parses a 4-byte NetBIOS Session Service header and enforces `MAX_SMB_MESSAGE_LEN`.
pub fn parse_netbios_len(hdr: &[u8]) -> (res: Result<u32, WireError>)
    ensures
        match res {
            Ok(len) => len <= MAX_SMB_MESSAGE_LEN,
            Err(_) => true,
        },
{
    if hdr.len() != 4 {
        return Err(WireError::Truncated);
    }
    if hdr[0] != 0x00 {
        return Err(WireError::InvalidMagic);
    }
    let len: u32 = ((hdr[1] as u32) << 16) | ((hdr[2] as u32) << 8) | (hdr[3] as u32);
    if len > MAX_SMB_MESSAGE_LEN {
        return Err(WireError::MessageTooLarge);
    }
    Ok(len)
}

/// Encodes a message length into a 4-byte NetBIOS Session Service header.
pub fn encode_netbios_len(len: u32) -> (res: [u8; 4])
    requires
        len <= MAX_SMB_MESSAGE_LEN,
    ensures
        res[0] == 0u8,
{
    [
        0u8,
        ((len >> 16) & 0xFF) as u8,
        ((len >> 8) & 0xFF) as u8,
        (len & 0xFF) as u8,
    ]
}

/// SMB2 64-byte packet header (MS-SMB2 2.2.1.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Smb2Header {
    pub credit_charge: u16,
    pub status: u32,
    pub command: u16,
    pub credits: u16,
    pub flags: u32,
    pub next_command: u32,
    pub message_id: u64,
    pub tree_id: u32,
    pub session_id: u64,
    pub signature: [u8; 16],
}

/// Parses a 64-byte SMB2 header from `buf`.
pub fn parse_smb2_header(buf: &[u8]) -> (res: Result<Smb2Header, WireError>)
    ensures
        res.is_ok() ==> buf@.len() >= 64
            && buf@[0] == 0xFEu8
            && buf@[1] == b'S'
            && buf@[2] == b'M'
            && buf@[3] == b'B',
{
    if buf.len() < 64 {
        return Err(WireError::Truncated);
    }
    if buf[0] != 0xFEu8 || buf[1] != b'S' || buf[2] != b'M' || buf[3] != b'B' {
        return Err(WireError::InvalidMagic);
    }
    let struct_size = read_u16_le(buf, 4);
    if struct_size != 64 {
        return Err(WireError::InvalidStructureSize);
    }
    let credit_charge = read_u16_le(buf, 6);
    let status = read_u32_le(buf, 8);
    let command = read_u16_le(buf, 12);
    let credits = read_u16_le(buf, 14);
    let flags = read_u32_le(buf, 16);
    let next_command = read_u32_le(buf, 20);
    let message_id = read_u64_le(buf, 24);
    // bytes 32..36 reserved (0)
    let tree_id = read_u32_le(buf, 36);
    let session_id = read_u64_le(buf, 40);
    let signature = read_bytes16(buf, 48);

    Ok(Smb2Header {
        credit_charge,
        status,
        command,
        credits,
        flags,
        next_command,
        message_id,
        tree_id,
        session_id,
        signature,
    })
}

/// Serializes an `Smb2Header` into exactly 64 bytes with valid SMB2 magic.
pub fn serialize_smb2_header(hdr: &Smb2Header) -> (res: Vec<u8>)
    ensures
        res@.len() == 64,
        res@[0] == 0xFEu8 && res@[1] == b'S' && res@[2] == b'M' && res@[3] == b'B',
{
    let mut out: Vec<u8> = Vec::new();
    out.push(0xFEu8);
    out.push(b'S');
    out.push(b'M');
    out.push(b'B');
    push_u16_le(&mut out, 64u16);
    push_u16_le(&mut out, hdr.credit_charge);
    push_u32_le(&mut out, hdr.status);
    push_u16_le(&mut out, hdr.command);
    push_u16_le(&mut out, hdr.credits);
    push_u32_le(&mut out, hdr.flags);
    push_u32_le(&mut out, hdr.next_command);
    push_u64_le(&mut out, hdr.message_id);
    push_u32_le(&mut out, 0u32); // Reserved
    push_u32_le(&mut out, hdr.tree_id);
    push_u64_le(&mut out, hdr.session_id);
    push_bytes(&mut out, &hdr.signature);
    out
}

/// SMB2 Transform Header (52 bytes, MS-SMB2 2.2.41) for SMB 3.1.1 encryption.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransformHeader {
    pub signature: [u8; 16],
    pub nonce: [u8; 16],
    pub original_message_size: u32,
    pub flags: u16,
    pub session_id: u64,
}

/// Parses a 52-byte SMB2 Transform Header and verifies ciphertext length bounds.
pub fn parse_transform_header(buf: &[u8]) -> (res: Result<TransformHeader, WireError>)
    ensures
        match res {
            Ok(th) => buf@.len() >= 52
                && th.flags == 0x0001u16
                && th.original_message_size <= MAX_SMB_MESSAGE_LEN
                && 52 + (th.original_message_size as usize) <= buf@.len(),
            Err(_) => true,
        },
{
    if buf.len() < 52 {
        return Err(WireError::Truncated);
    }
    if buf[0] != 0xFDu8 || buf[1] != b'S' || buf[2] != b'M' || buf[3] != b'B' {
        return Err(WireError::InvalidMagic);
    }
    let signature = read_bytes16(buf, 4);
    let nonce = read_bytes16(buf, 20);
    let original_message_size = read_u32_le(buf, 36);
    // bytes 40..42 reserved
    let flags = read_u16_le(buf, 42);
    let session_id = read_u64_le(buf, 44);

    if flags != 0x0001u16 {
        return Err(WireError::InvalidFlags);
    }
    if original_message_size > MAX_SMB_MESSAGE_LEN {
        return Err(WireError::MessageTooLarge);
    }
    if (original_message_size as usize) > buf.len() - 52 {
        return Err(WireError::Truncated);
    }

    Ok(TransformHeader {
        signature,
        nonce,
        original_message_size,
        flags,
        session_id,
    })
}

/// Serializes a 52-byte SMB2 Transform Header.
pub fn serialize_transform_header(th: &TransformHeader) -> (res: Vec<u8>)
    ensures
        res@.len() == 52,
        res@[0] == 0xFDu8 && res@[1] == b'S' && res@[2] == b'M' && res@[3] == b'B',
{
    let mut out: Vec<u8> = Vec::new();
    out.push(0xFDu8);
    out.push(b'S');
    out.push(b'M');
    out.push(b'B');
    push_bytes(&mut out, &th.signature);
    push_bytes(&mut out, &th.nonce);
    push_u32_le(&mut out, th.original_message_size);
    push_u16_le(&mut out, 0u16); // Reserved
    push_u16_le(&mut out, th.flags);
    push_u64_le(&mut out, th.session_id);
    out
}

/// Formally verified dialect selector: accepts ONLY SMB 3.1.1 (`0x0311`).
/// Proves no legacy dialect can ever be negotiated.
pub fn select_dialect_311(dialects: &[u16]) -> (res: Option<u16>)
    ensures
        match res {
            Some(d) => d == SMB2_DIALECT_311
                && exists|i: int| 0 <= i < dialects@.len() && dialects@[i] == SMB2_DIALECT_311,
            None => forall|i: int| 0 <= i < dialects@.len() ==> dialects@[i] != SMB2_DIALECT_311,
        },
{
    let mut i: usize = 0;
    while i < dialects.len()
        invariant
            0 <= i <= dialects.len(),
            forall|k: int| 0 <= k < i ==> dialects@[k] != SMB2_DIALECT_311,
        decreases dialects.len() - i,
    {
        if dialects[i] == SMB2_DIALECT_311 {
            return Some(SMB2_DIALECT_311);
        }
        i += 1;
    }
    None
}

/// Parsed SMB2 NEGOTIATE request (MS-SMB2 2.2.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NegotiateReq {
    pub security_mode: u16,
    pub capabilities: u32,
    pub client_guid: [u8; 16],
    pub dialects: Vec<u16>,
    pub ciphers: Vec<u16>,
    pub supports_sha512_preauth: bool,
}

/// Parses an SMB2 NEGOTIATE request from a full SMB2 packet `buf` (including 64-byte header).
pub fn parse_negotiate_req(buf: &[u8]) -> (res: Result<NegotiateReq, WireError>) {
    // Header (64) + fixed Negotiate body (36) = 100 bytes minimum.
    if buf.len() < 100 {
        return Err(WireError::Truncated);
    }
    let struct_size = read_u16_le(buf, 64);
    if struct_size != 36 {
        return Err(WireError::InvalidStructureSize);
    }
    let dialect_count = read_u16_le(buf, 66) as usize;
    let security_mode = read_u16_le(buf, 68);
    let capabilities = read_u32_le(buf, 72);
    let client_guid = read_bytes16(buf, 76);
    let neg_ctx_offset = read_u32_le(buf, 92) as usize;
    let neg_ctx_count = read_u16_le(buf, 96) as usize;

    if dialect_count == 0 || dialect_count > 64 {
        return Err(WireError::InvalidOffsetOrLength);
    }
    let dialects_bytes = dialect_count * 2;
    if dialects_bytes > buf.len() - 100 {
        return Err(WireError::Truncated);
    }
    let mut dialects: Vec<u16> = Vec::new();
    let mut i: usize = 0;
    while i < dialect_count
        invariant
            0 <= i <= dialect_count,
            dialect_count <= 64,
            100 + dialect_count * 2 <= buf@.len(),
            buf@.len() <= usize::MAX,
        decreases dialect_count - i,
    {
        dialects.push(read_u16_le(buf, 100 + i * 2));
        i += 1;
    }

    let mut ciphers: Vec<u16> = Vec::new();
    let mut supports_sha512_preauth = false;

    // Parse Negotiate Contexts if present (SMB 3.1.1).
    if neg_ctx_count > 0 && neg_ctx_count <= 32 && neg_ctx_offset >= 100 && neg_ctx_offset <= buf.len() {
        let mut cursor = neg_ctx_offset;
        let mut c: usize = 0;
        while c < neg_ctx_count
            invariant
                0 <= c <= neg_ctx_count,
                cursor <= buf@.len(),
            decreases neg_ctx_count - c,
        {
            if buf.len() - cursor < 8 {
                break;
            }
            let ctx_type = read_u16_le(buf, cursor);
            let data_len = read_u16_le(buf, cursor + 2) as usize;
            let data_start = cursor + 8;
            if data_len > buf.len() - data_start {
                return Err(WireError::Truncated);
            }
            if ctx_type == 0x0001 {
                // SMB2_PREAUTH_INTEGRITY_CAPABILITIES
                if data_len >= 4 {
                    let hash_count = read_u16_le(buf, data_start) as usize;
                    let max_hashes = (data_len - 4) / 2;
                    let limit = if hash_count < max_hashes { hash_count } else { max_hashes };
                    let mut h: usize = 0;
                    while h < limit
                        invariant
                            0 <= h <= limit,
                            limit <= (data_len - 4) / 2,
                            data_len <= 65535,
                            data_start + data_len <= buf@.len(),
                            buf@.len() <= usize::MAX,
                        decreases limit - h,
                    {
                        if read_u16_le(buf, data_start + 4 + h * 2) == 0x0001 {
                            supports_sha512_preauth = true;
                        }
                        h += 1;
                    }
                }
            } else if ctx_type == 0x0002 {
                // SMB2_ENCRYPTION_CAPABILITIES
                if data_len >= 2 {
                    let cipher_count = read_u16_le(buf, data_start) as usize;
                    let max_ciphers = (data_len - 2) / 2;
                    let limit = if cipher_count < max_ciphers { cipher_count } else { max_ciphers };
                    let mut k: usize = 0;
                    while k < limit
                        invariant
                            0 <= k <= limit,
                            limit <= (data_len - 2) / 2,
                            data_len <= 65535,
                            data_start + data_len <= buf@.len(),
                            buf@.len() <= usize::MAX,
                        decreases limit - k,
                    {
                        ciphers.push(read_u16_le(buf, data_start + 2 + k * 2));
                        k += 1;
                    }
                }
            }
            let end = data_start + data_len;
            // Advance to 8-byte alignment for next context.
            let rem = end % 8;
            let pad = if rem == 0 { 0 } else { 8 - rem };
            if c + 1 < neg_ctx_count {
                if pad > buf.len() - end {
                    break;
                }
                cursor = end + pad;
            } else {
                cursor = end;
            }
            c += 1;
        }
    }

    Ok(NegotiateReq {
        security_mode,
        capabilities,
        client_guid,
        dialects,
        ciphers,
        supports_sha512_preauth,
    })
}

/// Parsed SMB2 SESSION_SETUP request (MS-SMB2 2.2.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionSetupReq {
    pub flags: u8,
    pub security_mode: u8,
    pub capabilities: u32,
    pub previous_session_id: u64,
    pub security_buffer: Vec<u8>,
}

pub fn parse_session_setup_req(buf: &[u8]) -> (res: Result<SessionSetupReq, WireError>) {
    if buf.len() < 88 {
        return Err(WireError::Truncated);
    }
    if read_u16_le(buf, 64) != 25 {
        return Err(WireError::InvalidStructureSize);
    }
    let flags = buf[66];
    let security_mode = buf[67];
    let capabilities = read_u32_le(buf, 68);
    let sec_off = read_u16_le(buf, 76) as usize;
    let sec_len = read_u16_le(buf, 78) as usize;
    let previous_session_id = read_u64_le(buf, 80);
    let security_buffer = if sec_len == 0 {
        Vec::new()
    } else {
        extract_slice(buf, sec_off, sec_len)?
    };
    Ok(SessionSetupReq {
        flags,
        security_mode,
        capabilities,
        previous_session_id,
        security_buffer,
    })
}

/// Parsed SMB2 TREE_CONNECT request (MS-SMB2 2.2.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeConnectReq {
    pub flags: u16,
    pub path_utf16le: Vec<u8>,
}

pub fn parse_tree_connect_req(buf: &[u8]) -> (res: Result<TreeConnectReq, WireError>) {
    if buf.len() < 72 {
        return Err(WireError::Truncated);
    }
    if read_u16_le(buf, 64) != 9 {
        return Err(WireError::InvalidStructureSize);
    }
    let flags = read_u16_le(buf, 66);
    let path_off = read_u16_le(buf, 68) as usize;
    let path_len = read_u16_le(buf, 70) as usize;
    let path_utf16le = extract_slice(buf, path_off, path_len)?;
    Ok(TreeConnectReq { flags, path_utf16le })
}

/// Parsed SMB2 CREATE request (MS-SMB2 2.2.13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateReq {
    pub desired_access: u32,
    pub file_attributes: u32,
    pub share_access: u32,
    pub create_disposition: u32,
    pub create_options: u32,
    pub name_utf16le: Vec<u8>,
}

pub fn parse_create_req(buf: &[u8]) -> (res: Result<CreateReq, WireError>) {
    if buf.len() < 120 {
        return Err(WireError::Truncated);
    }
    if read_u16_le(buf, 64) != 57 {
        return Err(WireError::InvalidStructureSize);
    }
    let desired_access = read_u32_le(buf, 88);
    let file_attributes = read_u32_le(buf, 92);
    let share_access = read_u32_le(buf, 96);
    let create_disposition = read_u32_le(buf, 100);
    let create_options = read_u32_le(buf, 104);
    let name_off = read_u16_le(buf, 108) as usize;
    let name_len = read_u16_le(buf, 110) as usize;
    let name_utf16le = if name_len == 0 {
        Vec::new()
    } else {
        extract_slice(buf, name_off, name_len)?
    };
    Ok(CreateReq {
        desired_access,
        file_attributes,
        share_access,
        create_disposition,
        create_options,
        name_utf16le,
    })
}

/// Parsed SMB2 CLOSE request (MS-SMB2 2.2.15).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloseReq {
    pub flags: u16,
    pub file_id_persistent: u64,
    pub file_id_volatile: u64,
}

pub fn parse_close_req(buf: &[u8]) -> (res: Result<CloseReq, WireError>) {
    if buf.len() < 88 {
        return Err(WireError::Truncated);
    }
    if read_u16_le(buf, 64) != 24 {
        return Err(WireError::InvalidStructureSize);
    }
    Ok(CloseReq {
        flags: read_u16_le(buf, 66),
        file_id_persistent: read_u64_le(buf, 72),
        file_id_volatile: read_u64_le(buf, 80),
    })
}

/// Parsed SMB2 FLUSH request (MS-SMB2 2.2.17).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlushReq {
    pub file_id_persistent: u64,
    pub file_id_volatile: u64,
}

pub fn parse_flush_req(buf: &[u8]) -> (res: Result<FlushReq, WireError>) {
    if buf.len() < 88 {
        return Err(WireError::Truncated);
    }
    if read_u16_le(buf, 64) != 24 {
        return Err(WireError::InvalidStructureSize);
    }
    Ok(FlushReq {
        file_id_persistent: read_u64_le(buf, 72),
        file_id_volatile: read_u64_le(buf, 80),
    })
}

/// Parsed SMB2 READ request (MS-SMB2 2.2.19).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadReq {
    pub length: u32,
    pub offset: u64,
    pub file_id_persistent: u64,
    pub file_id_volatile: u64,
    pub minimum_count: u32,
}

pub fn parse_read_req(buf: &[u8]) -> (res: Result<ReadReq, WireError>)
    ensures
        match res {
            Ok(r) => r.length <= MAX_SMB_MESSAGE_LEN,
            Err(_) => true,
        },
{
    if buf.len() < 112 {
        return Err(WireError::Truncated);
    }
    if read_u16_le(buf, 64) != 49 {
        return Err(WireError::InvalidStructureSize);
    }
    let length = read_u32_le(buf, 68);
    if length > MAX_SMB_MESSAGE_LEN {
        return Err(WireError::MessageTooLarge);
    }
    Ok(ReadReq {
        length,
        offset: read_u64_le(buf, 72),
        file_id_persistent: read_u64_le(buf, 80),
        file_id_volatile: read_u64_le(buf, 88),
        minimum_count: read_u32_le(buf, 96),
    })
}

/// Zero-copy parsed SMB2 WRITE request metadata (MS-SMB2 2.2.21).
/// Proves `data_offset + data_len <= buf@.len()` so callers can slice `&buf[data_offset..data_offset+data_len]`
/// directly into `pwrite` without copying megabytes of payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriteReqMeta {
    pub offset: u64,
    pub file_id_persistent: u64,
    pub file_id_volatile: u64,
    pub flags: u32,
    pub data_offset: usize,
    pub data_len: usize,
}

pub fn parse_write_req_meta(buf: &[u8]) -> (res: Result<WriteReqMeta, WireError>)
    ensures
        match res {
            Ok(w) => w.data_offset + w.data_len <= buf@.len()
                && w.data_len <= (MAX_SMB_MESSAGE_LEN as usize),
            Err(_) => true,
        },
{
    if buf.len() < 112 {
        return Err(WireError::Truncated);
    }
    if read_u16_le(buf, 64) != 49 {
        return Err(WireError::InvalidStructureSize);
    }
    let data_offset = read_u16_le(buf, 66) as usize;
    let data_len = read_u32_le(buf, 68) as usize;
    if data_len > (MAX_SMB_MESSAGE_LEN as usize) {
        return Err(WireError::MessageTooLarge);
    }
    if data_len > 0 && (data_offset > buf.len() || data_len > buf.len() - data_offset) {
        return Err(WireError::InvalidOffsetOrLength);
    }
    let safe_off = if data_len == 0 { 0 } else { data_offset };
    Ok(WriteReqMeta {
        offset: read_u64_le(buf, 72),
        file_id_persistent: read_u64_le(buf, 80),
        file_id_volatile: read_u64_le(buf, 88),
        flags: read_u32_le(buf, 108),
        data_offset: safe_off,
        data_len,
    })
}

/// Parsed SMB2 WRITE request (MS-SMB2 2.2.21).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteReq {
    pub offset: u64,
    pub file_id_persistent: u64,
    pub file_id_volatile: u64,
    pub flags: u32,
    pub data: Vec<u8>,
}

pub fn parse_write_req(buf: &[u8]) -> (res: Result<WriteReq, WireError>) {
    if buf.len() < 112 {
        return Err(WireError::Truncated);
    }
    if read_u16_le(buf, 64) != 49 {
        return Err(WireError::InvalidStructureSize);
    }
    let data_off = read_u16_le(buf, 66) as usize;
    let length = read_u32_le(buf, 68) as usize;
    if length > (MAX_SMB_MESSAGE_LEN as usize) {
        return Err(WireError::MessageTooLarge);
    }
    let offset = read_u64_le(buf, 72);
    let file_id_persistent = read_u64_le(buf, 80);
    let file_id_volatile = read_u64_le(buf, 88);
    let flags = read_u32_le(buf, 108);
    let data = if length == 0 {
        Vec::new()
    } else {
        extract_slice(buf, data_off, length)?
    };
    Ok(WriteReq {
        offset,
        file_id_persistent,
        file_id_volatile,
        flags,
        data,
    })
}

/// Parsed SMB2 IOCTL request (MS-SMB2 2.2.31).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IoctlReq {
    pub ctl_code: u32,
    pub file_id_persistent: u64,
    pub file_id_volatile: u64,
    pub input: Vec<u8>,
    pub max_output_response: u32,
}

pub fn parse_ioctl_req(buf: &[u8]) -> (res: Result<IoctlReq, WireError>) {
    if buf.len() < 120 {
        return Err(WireError::Truncated);
    }
    if read_u16_le(buf, 64) != 57 {
        return Err(WireError::InvalidStructureSize);
    }
    let ctl_code = read_u32_le(buf, 68);
    let file_id_persistent = read_u64_le(buf, 72);
    let file_id_volatile = read_u64_le(buf, 80);
    let in_off = read_u32_le(buf, 88) as usize;
    let in_len = read_u32_le(buf, 92) as usize;
    let max_output_response = read_u32_le(buf, 108);
    let input = if in_len == 0 {
        Vec::new()
    } else {
        extract_slice(buf, in_off, in_len)?
    };
    Ok(IoctlReq {
        ctl_code,
        file_id_persistent,
        file_id_volatile,
        input,
        max_output_response,
    })
}

/// Parsed SMB2 QUERY_DIRECTORY request (MS-SMB2 2.2.33).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryDirReq {
    pub file_info_class: u8,
    pub flags: u8,
    pub file_index: u32,
    pub file_id_persistent: u64,
    pub file_id_volatile: u64,
    pub pattern_utf16le: Vec<u8>,
    pub output_buffer_length: u32,
}

pub fn parse_query_dir_req(buf: &[u8]) -> (res: Result<QueryDirReq, WireError>)
    ensures
        match res {
            Ok(q) => q.output_buffer_length <= MAX_SMB_MESSAGE_LEN,
            Err(_) => true,
        },
{
    if buf.len() < 96 {
        return Err(WireError::Truncated);
    }
    if read_u16_le(buf, 64) != 33 {
        return Err(WireError::InvalidStructureSize);
    }
    let file_info_class = buf[66];
    let flags = buf[67];
    let file_index = read_u32_le(buf, 68);
    let file_id_persistent = read_u64_le(buf, 72);
    let file_id_volatile = read_u64_le(buf, 80);
    let name_off = read_u16_le(buf, 88) as usize;
    let name_len = read_u16_le(buf, 90) as usize;
    let raw_out_len = read_u32_le(buf, 92);
    let output_buffer_length = if raw_out_len > MAX_SMB_MESSAGE_LEN {
        MAX_SMB_MESSAGE_LEN
    } else {
        raw_out_len
    };
    let pattern_utf16le = if name_len == 0 {
        Vec::new()
    } else {
        extract_slice(buf, name_off, name_len)?
    };
    Ok(QueryDirReq {
        file_info_class,
        flags,
        file_index,
        file_id_persistent,
        file_id_volatile,
        pattern_utf16le,
        output_buffer_length,
    })
}

/// Parsed SMB2 QUERY_INFO request (MS-SMB2 2.2.37).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryInfoReq {
    pub info_type: u8,
    pub file_info_class: u8,
    pub output_buffer_length: u32,
    pub additional_information: u32,
    pub flags: u32,
    pub file_id_persistent: u64,
    pub file_id_volatile: u64,
}

pub fn parse_query_info_req(buf: &[u8]) -> (res: Result<QueryInfoReq, WireError>)
    ensures
        match res {
            Ok(q) => q.output_buffer_length <= MAX_SMB_MESSAGE_LEN,
            Err(_) => true,
        },
{
    if buf.len() < 104 {
        return Err(WireError::Truncated);
    }
    if read_u16_le(buf, 64) != 41 {
        return Err(WireError::InvalidStructureSize);
    }
    let info_type = buf[66];
    let file_info_class = buf[67];
    let raw_out_len = read_u32_le(buf, 68);
    let output_buffer_length = if raw_out_len > MAX_SMB_MESSAGE_LEN {
        MAX_SMB_MESSAGE_LEN
    } else {
        raw_out_len
    };
    let additional_information = read_u32_le(buf, 80);
    let flags = read_u32_le(buf, 84);
    let file_id_persistent = read_u64_le(buf, 88);
    let file_id_volatile = read_u64_le(buf, 96);
    Ok(QueryInfoReq {
        info_type,
        file_info_class,
        output_buffer_length,
        additional_information,
        flags,
        file_id_persistent,
        file_id_volatile,
    })
}

/// Parsed SMB2 SET_INFO request (MS-SMB2 2.2.39).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetInfoReq {
    pub info_type: u8,
    pub file_info_class: u8,
    pub additional_information: u32,
    pub file_id_persistent: u64,
    pub file_id_volatile: u64,
    pub buffer: Vec<u8>,
}

pub fn parse_set_info_req(buf: &[u8]) -> (res: Result<SetInfoReq, WireError>) {
    if buf.len() < 96 {
        return Err(WireError::Truncated);
    }
    if read_u16_le(buf, 64) != 33 {
        return Err(WireError::InvalidStructureSize);
    }
    let info_type = buf[66];
    let file_info_class = buf[67];
    let buf_len = read_u32_le(buf, 68) as usize;
    let buf_off = read_u16_le(buf, 72) as usize;
    let additional_information = read_u32_le(buf, 76);
    let file_id_persistent = read_u64_le(buf, 80);
    let file_id_volatile = read_u64_le(buf, 88);
    let buffer = if buf_len == 0 {
        Vec::new()
    } else {
        extract_slice(buf, buf_off, buf_len)?
    };
    Ok(SetInfoReq {
        info_type,
        file_info_class,
        additional_information,
        file_id_persistent,
        file_id_volatile,
        buffer,
    })
}

/// Serializes an SMB2 ERROR response body (9 bytes, MS-SMB2 2.2.2).
pub fn serialize_error_body() -> (res: Vec<u8>)
    ensures
        res@.len() == 9,
{
    let mut out: Vec<u8> = Vec::new();
    push_u16_le(&mut out, 9u16); // StructureSize
    out.push(0u8); // ErrorContextCount
    out.push(0u8); // Reserved
    push_u32_le(&mut out, 0u32); // ByteCount
    out.push(0u8); // ErrorData (1 zero byte)
    out
}

/// Serializes a 4-byte fixed response body (used by LOGOFF, TREE_DISCONNECT, FLUSH, ECHO, LOCK).
pub fn serialize_empty_4byte_body() -> (res: Vec<u8>)
    ensures
        res@.len() == 4,
{
    let mut out: Vec<u8> = Vec::new();
    push_u16_le(&mut out, 4u16);
    push_u16_le(&mut out, 0u16);
    out
}

/// Serializes a 2-byte SET_INFO response body.
pub fn serialize_set_info_body() -> (res: Vec<u8>)
    ensures
        res@.len() == 2,
{
    let mut out: Vec<u8> = Vec::new();
    push_u16_le(&mut out, 2u16);
    out
}

} // verus!
