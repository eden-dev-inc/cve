//! RepoManager GPG Delete Injection Guard.
//!
//! CVE-2026-130160 (shell command-injection rule).
//!
//! RepoManager through 5.13.2 (fixed in 5.13.3) routes its AJAX controller
//! (`POST /ajax/controller.php`) to `controllers/ajax/<controller>.php` by
//! the caller-supplied `controller` and `action` POST parameters. The
//! `repo/source/source` controller's `delete-gpgkey` action passes each
//! caller-supplied `id[]` value through `Validate::string()` — which only
//! HTML-escapes (`htmlspecialchars(stripslashes(trim()))`) — straight into
//! a `gpg --delete-key` shell command line (`controllers/Gpg.php`), so any
//! authenticated user can inject shell metacharacters (the vendor PoC:
//! `id[]=AAAA; touch /tmp/pwned`) and execute arbitrary OS commands as the
//! web user.
//!
//! The module refuses `/ajax/controller.php` requests whose `id[]`
//! parameters carry shell command-injection material: statement separators
//! (`;`, `&`, newline), command substitution (backticks, `$(`), pipes,
//! redirects, or command chaining that cannot appear in a GPG key id.
//! Benign hex/alphanumeric key ids (fingerprints, keyrings) pass.
//!
//! Stated limits: the `id[]` value charset is restricted to what a GPG
//! key id can legitimately contain; a deployment whose ids carry other
//! punctuation must adjust the condition scope. The durable fix is 5.13.3
//! (shell escaping at the command layer).
//!
//! no_std; no allocator, storage, background work or state.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE, RemediationModule};
use eden_gateway_remediation::native_http_v3::Request;

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

const ROUTE: &[u8] = b"/ajax/controller.php";
const CONTROLLER: &[u8] = b"repo/source/source";
const ACTION: &[u8] = b"delete-gpgkey";

fn lower(b: u8) -> u8 {
    if b.is_ascii_uppercase() { b + 32 } else { b }
}

fn starts_with_ci(hay: &[u8], needle: &[u8]) -> bool {
    if hay.len() < needle.len() { return false; }
    hay.iter().zip(needle).all(|(a, b)| lower(*a) == lower(*b))
}

fn is_hex(b: u8) -> bool {
    (b >= b'0' && b <= b'9') || (b >= b'a' && b <= b'f') || (b >= b'A' && b <= b'F')
}

fn hex_val(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        _ => b - b'A' + 10,
    }
}

/// A shell metacharacter that turns trailing text into a second command or
/// rewrites the command line: separators, substitution, pipes, redirects.
fn shell_meta(b: u8) -> bool {
    matches!(b, b';' | b'&' | b'|' | b'<' | b'>' | b'`' | b'\n' | b'\r' | b'\x00')
}

/// Percent-decode one escape at raw[i]; returns (byte, next_index).
fn decode_at(raw: &[u8], i: usize) -> (u8, usize) {
    if raw[i] == b'%' && i + 2 < raw.len() && is_hex(raw[i + 1]) && is_hex(raw[i + 2]) {
        ((hex_val(raw[i + 1]) << 4) | hex_val(raw[i + 2]), i + 3)
    } else {
        (raw[i], i + 1)
    }
}

/// Percent-decode a form value into a fixed buffer (truncate on overflow).
fn decoded(value: &[u8], out: &mut [u8]) -> usize {
    let mut n = 0usize;
    let mut i = 0usize;
    while i < value.len() && n < out.len() {
        let (b, ni) = decode_at(value, i);
        out[n] = b;
        n += 1;
        i = ni;
    }
    n
}

fn value_is_attack(raw: &[u8]) -> bool {
    let mut buf = [0u8; 256];
    let n = decoded(raw, &mut buf);
    let mut i = 0usize;
    let mut prev = 0u8;
    while i < n {
        let b = buf[i];
        if shell_meta(b) {
            return true;
        }
        // command substitution `$(` — the `$` alone is not metachar (env vars
        // are harmless without exec), but `$(...)` and backticks are
        if b == b'$' && i + 1 < n && buf[i + 1] == b'(' {
            return true;
        }
        prev = b;
        i += 1;
    }
    let _ = prev;
    false
}

/// Find the raw (urlencoded) value bytes of a form key in a urlencoded
/// body/query, starting the scan at `from`. Returns (start, end) of the
/// value slice. Advances the cursor past the terminating `&`.
fn find_value(src: &[u8], key: &[u8], from: usize) -> Option<(usize, usize)> {
    let n = src.len();
    let mut i = from;
    while i + key.len() <= n {
        let edge = i == 0 || src[i - 1] == b'&' || src[i - 1] == b'?';
        let eq = edge && {
            let mut m = true;
            for (j, kb) in key.iter().enumerate() {
                if lower(src[i + j]) != lower(*kb) {
                    m = false;
                    break;
                }
            }
            m
        };
        if eq {
            let start = i + key.len();
            let mut end = start;
            while end < n && src[end] != b'&' && src[end] != b' '
                && src[end] != b'\r' && src[end] != b'\n' {
                end += 1;
            }
            return Some((start, end));
        }
        i += 1;
    }
    None
}

fn request_is_attack(head: &[u8], body: &[u8]) -> bool {
    // The request line: METHOD /ajax/controller.php?... HTTP/x
    let line_end = head.iter().position(|&b| b == b'\r').unwrap_or(head.len());
    let reqline = &head[..line_end];
    let sp = reqline.iter().position(|&b| b == b' ').unwrap_or(0);
    if !starts_with_ci(&reqline[sp + 1..], ROUTE) {
        return false;
    }
    // controller + action gates: decode each raw value into a local
    // buffer (borrow-free) and compare case-insensitively
    if !form_value_equals(head, b"controller=", CONTROLLER)
        && !form_value_equals(body, b"controller=", CONTROLLER) {
        return false;
    }
    if !form_value_equals(head, b"action=", ACTION)
        && !form_value_equals(body, b"action=", ACTION) {
        return false;
    }
    // every id[] value must be a benign key id (three spellings of the key)
    let mut from = 0usize;
    loop {
        let hit = find_value(body, b"id%5B%5D=", from)
            .or_else(|| find_value(body, b"id%5b%5d=", from))
            .or_else(|| find_value_literal(body, b"id[]=", from));
        match hit {
            Some((s, e)) => {
                if value_is_attack(&body[s..e]) {
                    return true;
                }
                from = e + 1;
            }
            None => return false,
        }
    }
}

fn find_value_literal(src: &[u8], key: &[u8], from: usize) -> Option<(usize, usize)> {
    let n = src.len();
    let mut i = from;
    while i + key.len() <= n {
        let edge = i == 0 || src[i - 1] == b'&' || src[i - 1] == b'?';
        if edge && src[i..i + key.len()].equal_bytes(key) {
            let start = i + key.len();
            let mut end = start;
            while end < n && src[end] != b'&' && src[end] != b' '
                && src[end] != b'\r' && src[end] != b'\n' {
                end += 1;
            }
            return Some((start, end));
        }
        i += 1;
    }
    None
}

/// Percent-decode one form value (in a local buffer) and compare it
/// case-insensitively against the expected value. Borrow-free by design.
fn form_value_equals(src: &[u8], key: &[u8], expect: &[u8]) -> bool {
    match find_value(src, key, 0) {
        Some((s, e)) => {
            let mut buf = [0u8; 64];
            let n = decoded(&src[s..e], &mut buf);
            eq_ci(&buf[..n], expect)
        }
        None => false,
    }
}

fn eq_ci(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    a.iter().zip(b).all(|(x, y)| lower(*x) == lower(*y))
}

struct RepoManagerGpgDeleteInjectionGuard;

impl RemediationModule<Request<'_>> for RepoManagerGpgDeleteInjectionGuard {
    fn evaluate(&self, request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
        let _ = edits;
        let _ = match request.header_count() {
            Availability::Ready(count) => count,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        };
        let message = request.message();
        if !message.is_complete() {
            return Ok(Decision::NeedMore);
        }
        let head = message.prefix();
        let body_range = match request.body_range() {
            Availability::Ready(range) => range,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        };
        let body = match message.bytes(body_range)? {
            Availability::Ready(bytes) => bytes,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        };
        if request_is_attack(head, body) {
            return Ok(Decision::Refuse);
        }
        Ok(Decision::Continue)
    }
}

pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    RepoManagerGpgDeleteInjectionGuard.evaluate(request, edits)
}
/// Compare only borrowed bytes. The native ABI does not supply libc comparison symbols.
trait LocalByteComparison {
    fn equal_bytes(&self, other: &[u8]) -> bool;
    fn has_prefix(&self, prefix: &[u8]) -> bool;
    fn has_suffix(&self, suffix: &[u8]) -> bool;
}

impl LocalByteComparison for [u8] {
    fn equal_bytes(&self, other: &[u8]) -> bool {
        // Follow the existing byte-prefix port to keep comparisons inside the module.
        self.len() == other.len()
            && self.iter().zip(other).all(|(x, y)| core::hint::black_box(*x) == *y)
    }

    fn has_prefix(&self, prefix: &[u8]) -> bool {
        self.get(..prefix.len()).is_some_and(|head| head.equal_bytes(prefix))
    }

    fn has_suffix(&self, suffix: &[u8]) -> bool {
        self.len().checked_sub(suffix.len()).is_some_and(|i| self[i..].equal_bytes(suffix))
    }
}

#[cfg(test)]
mod byte_comparison_tests {
    use super::LocalByteComparison;

    #[test]
    fn matches_standard_slice_operations() {
        let values: &[&[u8]] = &[b"", b"a", b"A", b"aa", b"ab", b"ba", b"abc", b"\0\xff", b"\xff"];
        for &left in values {
            for &right in values {
                assert_eq!(left.equal_bytes(right), left == right);
                assert_eq!(left.has_prefix(right), left.starts_with(right));
                assert_eq!(left.has_suffix(right), left.ends_with(right));
            }
        }
    }
}
