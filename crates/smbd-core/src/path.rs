use vstd::prelude::*;

verus! {

/// Maximum number of path components in a single SMB relative path.
pub const MAX_PATH_COMPONENTS: usize = 64;

/// Maximum byte length of a single UTF-8 path component (matches Linux NAME_MAX).
pub const MAX_COMPONENT_LEN: usize = 255;

/// Maximum UTF-16LE byte length accepted from untrusted SMB requests.
pub const MAX_RAW_UTF16_BYTES: usize = 8192;

/// A validated, share-relative path represented as a sequence of UTF-8 components.
/// An empty `components` vector represents the share root itself (`.`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalRelPath {
    pub components: Vec<Vec<u8>>,
}

/// Specification: a single byte is forbidden inside any validated path component.
/// Forbids NUL (0x00), '/' (0x2F), '\\' (0x5C), and ':' (0x3A, blocking drive letters and NTFS ADS).
pub open spec fn is_forbidden_byte(b: u8) -> bool {
    b == 0u8 || b == b'/' || b == b'\\' || b == b':'
}

/// Specification: a single path component is safe and confined.
pub open spec fn is_safe_component(comp: Seq<u8>) -> bool {
    &&& comp.len() > 0
    &&& comp.len() <= MAX_COMPONENT_LEN
    &&& !(comp.len() == 1 && comp[0] == b'.')
    &&& !(comp.len() == 2 && comp[0] == b'.' && comp[1] == b'.')
    &&& forall|i: int| 0 <= i < comp.len() ==> !is_forbidden_byte(#[trigger] comp[i])
}

/// Specification: a `CanonicalRelPath` is confined to the share root.
pub open spec fn is_confined_path(p: &CanonicalRelPath) -> bool {
    &&& p.components@.len() <= MAX_PATH_COMPONENTS
    &&& forall|i: int|
        0 <= i < p.components@.len() ==> is_safe_component(#[trigger] p.components@[i]@)
}

/// Specification: component-wise exact prefix check.
/// `child` is within `prefix` iff `prefix` is a component-by-component prefix of `child`.
/// Because comparison is per-component, `"pub_evil"` is NOT within `"pub"`.
pub open spec fn is_within_subtree_spec(child: Seq<Seq<u8>>, prefix: Seq<Seq<u8>>) -> bool {
    &&& prefix.len() <= child.len()
    &&& forall|i: int| 0 <= i < prefix.len() ==> child[i] =~= prefix[i]
}

/// Specification helper mapping `Vec<Vec<u8>>` to `Seq<Seq<u8>>`.
pub open spec fn path_seq(p: &CanonicalRelPath) -> Seq<Seq<u8>> {
    Seq::new(p.components@.len(), |i: int| p.components@[i]@)
}

/// Proof lemma: subtree containment is reflexive.
pub proof fn lemma_subtree_reflexive(p: Seq<Seq<u8>>)
    ensures
        is_within_subtree_spec(p, p),
{
}

/// Proof lemma: subtree containment is transitive.
pub proof fn lemma_subtree_transitive(a: Seq<Seq<u8>>, b: Seq<Seq<u8>>, c: Seq<Seq<u8>>)
    requires
        is_within_subtree_spec(a, b),
        is_within_subtree_spec(b, c),
    ensures
        is_within_subtree_spec(a, c),
{
    assert forall|i: int| 0 <= i < c.len() implies a[i] =~= c[i] by {
        assert(a[i] =~= b[i]);
        assert(b[i] =~= c[i]);
    }
}

/// Errors returned when validating an untrusted SMB path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathError {
    TooLong,
    OddUtf16Length,
    InvalidUtf16,
    ForbiddenChar,
    TraversalAttempt,
    TooManyComponents,
    ComponentTooLong,
}

impl CanonicalRelPath {
    /// Creates a `CanonicalRelPath` representing the share root.
    pub fn root() -> (res: Self)
        ensures
            is_confined_path(&res),
            res.components@.len() == 0,
    {
        CanonicalRelPath { components: Vec::new() }
    }

    /// Joins the components with `'/'` for passing to Linux `openat2(root_fd, ...)`.
    /// Returns `b"."` for the share root.
    pub fn to_linux_rel_bytes(&self) -> (res: Vec<u8>)
        requires
            is_confined_path(self),
        ensures
            res@.len() > 0,
            res@[0] != b'/',
            forall|k: int| 0 <= k < res@.len() ==> res@[k] != 0u8,
    {
        if self.components.len() == 0 {
            let mut out = Vec::new();
            out.push(b'.');
            return out;
        }
        let mut out: Vec<u8> = Vec::new();
        let mut idx: usize = 0;
        while idx < self.components.len()
            invariant
                0 <= idx <= self.components.len(),
                is_confined_path(self),
                idx == 0 ==> out@.len() == 0,
                idx > 0 ==> out@.len() > 0 && out@[0] != b'/',
                forall|k: int| 0 <= k < out@.len() ==> out@[k] != 0u8,
            decreases self.components.len() - idx,
        {
            if idx > 0 {
                out.push(b'/');
            }
            let comp = &self.components[idx];
            assert(is_safe_component(comp@));
            let mut j: usize = 0;
            while j < comp.len()
                invariant
                    0 <= j <= comp.len(),
                    0 <= idx < self.components.len(),
                    comp@ == self.components@[idx as int]@,
                    is_safe_component(comp@),
                    (idx == 0 && j == 0) ==> out@.len() == 0,
                    (idx > 0 || j > 0) ==> out@.len() > 0 && out@[0] != b'/',
                    forall|k: int| 0 <= k < out@.len() ==> out@[k] != 0u8,
                decreases comp.len() - j,
            {
                let b = comp[j];
                assert(!is_forbidden_byte(b));
                out.push(b);
                j += 1;
            }
            idx += 1;
        }
        out
    }
}

/// Checks if two byte slices are equal.
pub fn bytes_eq(a: &[u8], b: &[u8]) -> (res: bool)
    ensures
        res <==> (a@ =~= b@),
{
    if a.len() != b.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < a.len()
        invariant
            0 <= i <= a.len(),
            a@.len() == b@.len(),
            forall|k: int| 0 <= k < i ==> a@[k] == b@[k],
        decreases a.len() - i,
    {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Executable, verified component-exact subtree containment check.
pub fn is_within_subtree(child: &CanonicalRelPath, prefix: &CanonicalRelPath) -> (res: bool)
    ensures
        res <==> is_within_subtree_spec(path_seq(child), path_seq(prefix)),
{
    if prefix.components.len() > child.components.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < prefix.components.len()
        invariant
            0 <= i <= prefix.components.len(),
            prefix.components.len() <= child.components.len(),
            forall|k: int|
                0 <= k < i ==> child.components@[k]@ =~= prefix.components@[k]@,
        decreases prefix.components.len() - i,
    {
        if !bytes_eq(child.components[i].as_slice(), prefix.components[i].as_slice()) {
            assert(!(path_seq(child)[i as int] =~= path_seq(prefix)[i as int]));
            return false;
        }
        i += 1;
    }
    true
}

/// Validates a single UTF-8 component slice and returns a cloned `Vec<u8>` if safe.
pub fn validate_component(comp: &[u8]) -> (res: Result<Vec<u8>, PathError>)
    ensures
        match res {
            Ok(v) => is_safe_component(v@) && v@ =~= comp@,
            Err(_) => true,
        },
{
    if comp.len() == 0 {
        return Err(PathError::ForbiddenChar);
    }
    if comp.len() > MAX_COMPONENT_LEN {
        return Err(PathError::ComponentTooLong);
    }
    if comp.len() == 1 && comp[0] == b'.' {
        return Err(PathError::TraversalAttempt);
    }
    if comp.len() == 2 && comp[0] == b'.' && comp[1] == b'.' {
        return Err(PathError::TraversalAttempt);
    }
    let mut out: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < comp.len()
        invariant
            0 <= i <= comp.len(),
            comp.len() <= MAX_COMPONENT_LEN,
            out@.len() == i,
            forall|k: int| 0 <= k < i ==> out@[k] == comp@[k] && !is_forbidden_byte(out@[k]),
        decreases comp.len() - i,
    {
        let b = comp[i];
        if b == 0u8 || b == b'/' || b == b'\\' || b == b':' {
            return Err(PathError::ForbiddenChar);
        }
        out.push(b);
        i += 1;
    }
    assert(out@ =~= comp@);
    Ok(out)
}

/// Parses a UTF-8 relative path (separated by `'/'` or `'\\'`) into a verified `CanonicalRelPath`.
/// Used for both configuration prefixes and normalized SMB paths.
/// Rejects `..`, `.`, drive letters (`:`), NUL bytes, and excessive depth/length.
pub fn parse_utf8_rel_path(raw: &[u8]) -> (res: Result<CanonicalRelPath, PathError>)
    ensures
        match res {
            Ok(p) => is_confined_path(&p),
            Err(_) => true,
        },
{
    if raw.len() > MAX_RAW_UTF16_BYTES {
        return Err(PathError::TooLong);
    }
    let mut components: Vec<Vec<u8>> = Vec::new();
    let mut current: Vec<u8> = Vec::new();
    let mut i: usize = 0;

    while i < raw.len()
        invariant
            0 <= i <= raw.len(),
            components@.len() <= MAX_PATH_COMPONENTS,
            forall|k: int|
                0 <= k < components@.len() ==> is_safe_component(#[trigger] components@[k]@),
            current@.len() <= MAX_COMPONENT_LEN,
            forall|k: int| 0 <= k < current@.len() ==> !is_forbidden_byte(#[trigger] current@[k]),
        decreases raw.len() - i,
    {
        let b = raw[i];
        if b == 0u8 || b == b':' {
            return Err(PathError::ForbiddenChar);
        }
        if b == b'\\' || b == b'/' {
            if current.len() > 0 {
                if components.len() >= MAX_PATH_COMPONENTS {
                    return Err(PathError::TooManyComponents);
                }
                let validated = validate_component(current.as_slice())?;
                components.push(validated);
                current = Vec::new();
            }
        } else {
            if current.len() >= MAX_COMPONENT_LEN {
                return Err(PathError::ComponentTooLong);
            }
            current.push(b);
        }
        i += 1;
    }

    if current.len() > 0 {
        if components.len() >= MAX_PATH_COMPONENTS {
            return Err(PathError::TooManyComponents);
        }
        let validated = validate_component(current.as_slice())?;
        components.push(validated);
    }

    Ok(CanonicalRelPath { components })
}

/// Decodes a UTF-16LE byte slice (from an SMB2 wire packet) into UTF-8 bytes,
/// rejecting odd byte lengths, NUL characters, and lone/invalid UTF-16 surrogates.
pub fn decode_utf16le_to_utf8(raw: &[u8]) -> (res: Result<Vec<u8>, PathError>)
    ensures
        match res {
            Ok(out) => forall|k: int| 0 <= k < out@.len() ==> out@[k] != 0u8,
            Err(_) => true,
        },
{
    if raw.len() > MAX_RAW_UTF16_BYTES {
        return Err(PathError::TooLong);
    }
    if raw.len() % 2 != 0 {
        return Err(PathError::OddUtf16Length);
    }
    let mut out: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < raw.len()
        invariant
            0 <= i <= raw.len(),
            raw.len() % 2 == 0,
            i % 2 == 0,
            forall|k: int| 0 <= k < out@.len() ==> out@[k] != 0u8,
        decreases raw.len() - i,
    {
        let lo = raw[i] as u16;
        let hi = raw[i + 1] as u16;
        let unit: u16 = lo | (hi << 8);
        i += 2;

        if unit == 0 {
            return Err(PathError::ForbiddenChar);
        }
        let cp: u32 = if unit >= 0xD800 && unit <= 0xDBFF {
            // High surrogate: must be followed by a low surrogate.
            if i >= raw.len() {
                return Err(PathError::InvalidUtf16);
            }
            let lo2 = raw[i] as u16;
            let hi2 = raw[i + 1] as u16;
            let unit2: u16 = lo2 | (hi2 << 8);
            i += 2;
            if unit2 < 0xDC00 || unit2 > 0xDFFF {
                return Err(PathError::InvalidUtf16);
            }
            let hi_part: u32 = (unit - 0xD800u16) as u32;
            let lo_part: u32 = (unit2 - 0xDC00u16) as u32;
            assert((hi_part << 10) <= 0xFFC00u32) by (bit_vector)
                requires
                    hi_part <= 0x3FFu32,
            ;
            0x10000u32 + (hi_part << 10) + lo_part
        } else if unit >= 0xDC00 && unit <= 0xDFFF {
            // Unexpected lone low surrogate.
            return Err(PathError::InvalidUtf16);
        } else {
            unit as u32
        };

        // Encode `cp` (1 <= cp <= 0x10FFFF) as UTF-8. Every emitted byte is non-zero.
        if cp < 0x80 {
            out.push(cp as u8);
        } else if cp < 0x800 {
            let b0_u32 = 0xC0u32 | (cp >> 6);
            let b1_u32 = 0x80u32 | (cp & 0x3F);
            assert(0xC0u32 <= b0_u32 && b0_u32 <= 0xDFu32 && 0x80u32 <= b1_u32 && b1_u32 <= 0xBFu32) by (bit_vector)
                requires
                    0x80u32 <= cp && cp < 0x800u32,
                    b0_u32 == (0xC0u32 | (cp >> 6)),
                    b1_u32 == (0x80u32 | (cp & 0x3F)),
            ;
            out.push(b0_u32 as u8);
            out.push(b1_u32 as u8);
        } else if cp < 0x10000 {
            let b0_u32 = 0xE0u32 | (cp >> 12);
            let b1_u32 = 0x80u32 | ((cp >> 6) & 0x3F);
            let b2_u32 = 0x80u32 | (cp & 0x3F);
            assert(0xE0u32 <= b0_u32 && b0_u32 <= 0xEFu32
                && 0x80u32 <= b1_u32 && b1_u32 <= 0xBFu32
                && 0x80u32 <= b2_u32 && b2_u32 <= 0xBFu32) by (bit_vector)
                requires
                    0x800u32 <= cp && cp < 0x10000u32,
                    b0_u32 == (0xE0u32 | (cp >> 12)),
                    b1_u32 == (0x80u32 | ((cp >> 6) & 0x3F)),
                    b2_u32 == (0x80u32 | (cp & 0x3F)),
            ;
            out.push(b0_u32 as u8);
            out.push(b1_u32 as u8);
            out.push(b2_u32 as u8);
        } else {
            let b0_u32 = 0xF0u32 | (cp >> 18);
            let b1_u32 = 0x80u32 | ((cp >> 12) & 0x3F);
            let b2_u32 = 0x80u32 | ((cp >> 6) & 0x3F);
            let b3_u32 = 0x80u32 | (cp & 0x3F);
            assert(0xF0u32 <= b0_u32 && b0_u32 <= 0xF4u32
                && 0x80u32 <= b1_u32 && b1_u32 <= 0xBFu32
                && 0x80u32 <= b2_u32 && b2_u32 <= 0xBFu32
                && 0x80u32 <= b3_u32 && b3_u32 <= 0xBFu32) by (bit_vector)
                requires
                    0x10000u32 <= cp && cp <= 0x10FFFFu32,
                    b0_u32 == (0xF0u32 | (cp >> 18)),
                    b1_u32 == (0x80u32 | ((cp >> 12) & 0x3F)),
                    b2_u32 == (0x80u32 | ((cp >> 6) & 0x3F)),
                    b3_u32 == (0x80u32 | (cp & 0x3F)),
            ;
            out.push(b0_u32 as u8);
            out.push(b1_u32 as u8);
            out.push(b2_u32 as u8);
            out.push(b3_u32 as u8);
        }
    }
    Ok(out)
}

/// Decodes and validates a UTF-16LE SMB path into a formally confined `CanonicalRelPath`.
pub fn parse_smb_utf16_path(raw_utf16le: &[u8]) -> (res: Result<CanonicalRelPath, PathError>)
    ensures
        match res {
            Ok(p) => is_confined_path(&p),
            Err(_) => true,
        },
{
    let utf8 = decode_utf16le_to_utf8(raw_utf16le)?;
    parse_utf8_rel_path(utf8.as_slice())
}

} // verus!
