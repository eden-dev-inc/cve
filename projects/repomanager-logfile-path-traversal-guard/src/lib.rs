//! RepoManager Logfile Path Traversal Guard.
//!
//! CVE-2026-130159 (path traversal rule).
//!
//! RepoManager through 5.13.2 (fixed in 5.13.3) routes its AJAX controller
//! (`POST /ajax/controller.php`) by the caller-supplied `controller` and
//! `action` POST parameters. The `status/service` controller's
//! `get-unit-log` action passes the caller-supplied `logfile` POST
//! parameter through `Validate::string()` — which only HTML-escapes
//! (`htmlspecialchars(stripslashes(trim()))`) — straight into a filesystem
//! path concatenation (`SERVICE_LOGS_DIR . '/' . $logDir . '/' . $logfile`,
//! `controllers/ajax/status/service.php`) with no `basename()`/`realpath()`
//! containment check, so any authenticated user can read arbitrary files
//! readable by the web user (the vendor PoC:
//! `&logfile=../../../../../../etc/passwd` — configuration, source, and
//! the GPG signing-key passphrase alike).
//!
//! The module refuses `/ajax/controller.php` requests whose `logfile`
//! parameter carries path-escape material after percent-decoding: a `../`
//! or `..\` relative traversal, a leading `/` absolute path, or a NUL byte.
//! Benign log file names (letters, digits, `.`, `-`, `_`, spaces) pass.
//!
//! Stated limits: `logfile` values containing other benign punctuation
//! still pass the byte-level scan only if they do not traverse; a
//! deployment whose log names carry shell metacharacters into a subsequent
//! read command must also deploy the 5.13.3 command-layer escaping. The
//! durable fix is 5.13.3 (`basename()` at the path construction).
//!
//! no_std; no allocator, storage, background work or state.
//!
//! no_std; no allocator, storage, background work or state.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE, RemediationModule};
use eden_gateway_remediation::native_http_v3::Request;

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

const ROUTE: &[u8] = b"/ajax/controller.php";
const CONTROLLER: &[u8] = b"status/service";
const ACTION: &[u8] = b"get-unit-log";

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

/// Path-escape material in a log file name: NUL (breaks C paths outright),
/// traversal and absolute-path leading characters. The scan is
/// percent-decoded first so `%2e%2e%2f` and `%2f` spellings are covered.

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
    let v = &buf[..n];
    if n == 0 {
        return false;
    }
    if v[0] == b'/' || v[0] == 0x00 {
        return true; // absolute path or NUL
    }
    // any ../ or ..\ traversal sequence (interior matches included)
    let mut i = 0usize;
    while i + 2 < n {
        if v[i] == b'.' && v[i + 1] == b'.' && (v[i + 2] == b'/' || v[i + 2] == b'\\') {
            return true;
        }
        i += 1;
    }
    // trailing ".." also escapes a directory
    if n >= 2 && v[n - 1] == b'.' && v[n - 2] == b'.' && (n == 2 || v[n - 3] == b'/' || v[n - 3] == b'\\') {
        return true;
    }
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
    // the logfile parameter must not carry traversal material
    preferred_field(body, head, |view| find_value(view, b"logfile=", 0)).is_some_and(value_is_attack)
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

struct RepoManagerLogfilePathTraversalGuard;

impl RemediationModule<Request<'_>> for RepoManagerLogfilePathTraversalGuard {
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
    RepoManagerLogfilePathTraversalGuard.evaluate(request, edits)
}
/// Resolve the first matching field against the original view that supplied its range.
fn preferred_field<'a>(
    primary: &'a [u8],
    fallback: &'a [u8],
    locate: impl Fn(&[u8]) -> Option<(usize, usize)>,
) -> Option<&'a [u8]> {
    let (view, (start, end)) = match locate(primary) {
        Some(range) => (primary, range),
        None => (fallback, locate(fallback)?),
    };
    view.get(start..end)
}

#[cfg(test)]
mod tests {
    use super::preferred_field;

    #[test]
    fn each_selected_range_stays_with_its_view() {
        let frame = b"prefix: neutral";
        let body = b"body";
        let locate = |view: &[u8]| view.starts_with(b"prefix: ").then_some((8, 15));
        assert_eq!(preferred_field(body, frame, locate), Some(&b"neutral"[..]));
        assert_eq!(preferred_field(b"prefix: sample!", frame, locate), Some(&b"sample!"[..]));
        assert_eq!(preferred_field(body, b"other", locate), None);
    }

    #[test]
    fn invalid_locations_do_not_produce_a_slice() {
        assert_eq!(preferred_field(b"left", b"right", |_| Some((2, 1))), None);
        assert_eq!(preferred_field(b"left", b"right", |_| Some((1, 9))), None);
    }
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
