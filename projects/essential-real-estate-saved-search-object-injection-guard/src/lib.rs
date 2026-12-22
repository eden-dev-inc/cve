//! Essential Real Estate Saved Search Object Injection Guard.
//!
//! CVE-2026-5765 (object_marker rule, lab fixture delivery shape).
//!
//! The Essential Real Estate WordPress plugin stores the caller-supplied
//! `ere_query` form value (base64-encoded serialized PHP) and its cron later
//! calls `unserialize(base64_decode(...))` on it without validation, so a
//! subscriber can store a serialized PHP OBJECT and reach a POP chain. The
//! benign form value is always a serialized ARRAY (the search query), so the
//! module refuses the request only when the decoded `ere_query` carries a
//! serialized object marker (`O:<digits>:"` or `C:<digits>:"`).
//! no_std; no allocator, storage, background work or state.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE, RemediationModule};
use eden_gateway_remediation::native_http_v3::Request;

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

const ROUTE: &[u8] = b"/wp-admin/admin-ajax.php";
const PARAM: &[u8] = b"ere_query=";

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
fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Streaming marker state machine over decoded bytes: detects `O:<digits>:"`
/// and `C:<digits>:"` (serialized PHP object / custom-serializable markers).
struct MarkerState { state: u8 }

impl MarkerState {
    const NONE: u8 = 0;
    const SAW_OC: u8 = 1;
    const SAW_COLON: u8 = 2;
    const DIGITS: u8 = 3;
    const SAW_COLON2: u8 = 4;
    fn new() -> Self { MarkerState { state: MarkerState::NONE } }
    fn feed(&mut self, b: u8) -> bool {
        match self.state {
            MarkerState::NONE => {
                self.state = if b == b'O' || b == b'C' { MarkerState::SAW_OC } else { MarkerState::NONE };
            }
            MarkerState::SAW_OC => {
                self.state = if b == b':' { MarkerState::SAW_COLON } else if b == b'O' || b == b'C' { MarkerState::SAW_OC } else { MarkerState::NONE };
            }
            MarkerState::SAW_COLON => {
                self.state = if b.is_ascii_digit() { MarkerState::DIGITS } else if b == b'O' || b == b'C' { MarkerState::SAW_OC } else { MarkerState::NONE };
            }
            MarkerState::DIGITS => {
                if b == b':' { self.state = MarkerState::SAW_COLON2; }
                else if b.is_ascii_digit() { /* stay */ }
                else if b == b'O' || b == b'C' { self.state = MarkerState::SAW_OC; }
                else { self.state = MarkerState::NONE; }
            }
            MarkerState::SAW_COLON2 => {
                if b == b'"' { return true; }
                self.state = if b == b'O' || b == b'C' { MarkerState::SAW_OC } else { MarkerState::NONE };
            }
            _ => { self.state = MarkerState::NONE; }
        }
        false
    }
}

/// Stream the `ere_query` value region through percent-decode -> base64-decode
/// -> marker state machine. Returns true when the decoded payload carries a
/// serialized PHP object marker. Aborts (false) on an invalid base64 byte.
fn region_carries_object(region: &[u8]) -> bool {
    let mut marker = MarkerState::new();
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut pct: u8 = 0;      // percent-decode state: 0 none, 1 saw '%', 2 saw first hex
    let mut hex1: u8 = 0;
    let mut i = 0usize;
    let n = region.len();
    while i < n {
        let mut byte = region[i];
        i += 1;
        // percent-decode streaming: %XX -> byte
        if pct == 1 {
            if !is_hex(byte) { return false; }  // malformed escape: bail as undecodable
            hex1 = byte;
            pct = 2;
            continue;
        }
        if pct == 2 {
            if !is_hex(byte) { return false; }
            byte = (hex_val(hex1) << 4) | hex_val(byte);
            pct = 0;
        } else if byte == b'%' {
            pct = 1;
            continue;
        }
        // base64 streaming: valid chars accumulate 6 bits; padding/ws skipped;
        // any other byte means the value is not base64 -> treat as benign.
        if byte == b'=' || byte == b'\r' || byte == b'\n' || byte == b' ' || byte == b'\t' {
            continue;
        }
        let v = match b64_val(byte) {
            Some(v) => v as u32,
            None => return false,
        };
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            let decoded = ((acc >> bits) & 0xFF) as u8;
            if marker.feed(decoded) {
                return true;
            }
        }
    }
    false
}

/// Find the `ere_query` value regions in a urlencoded source slice and test
/// each for a serialized object marker.
fn query_carries_object(src: &[u8]) -> bool {
    let hay = src;
    let mut i = 0usize;
    while i + PARAM.len() <= hay.len() {
        // word boundary: preceded by start, '&', or '?'
        if hay[i..i + PARAM.len()].equal_bytes(PARAM) {
            let start = i + PARAM.len();
            let mut end = start;
            while end < hay.len() && hay[end] != b'&' && hay[end] != b' '
                && hay[end] != b'\r' && hay[end] != b'\n' && hay[end] != b'"' {
                end += 1;
            }
            if region_carries_object(&hay[start..end]) {
                return true;
            }
        }
        i += 1;
    }
    false
}

struct EssentialRealEstateSavedSearchObjectInjectionGuard;

impl RemediationModule<Request<'_>> for EssentialRealEstateSavedSearchObjectInjectionGuard {
    fn evaluate(&self, request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
        let _ = edits;
        let _ = match request.header_count() {
            Availability::Ready(count) => count,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        };
        let message = request.message();
        if !message.is_complete() { return Ok(Decision::NeedMore); }
        let head = message.prefix();
        let line_end = head.iter().position(|&b| b == b'\r').unwrap_or(head.len());
        let request_line = &head[..line_end];
        let path_at = request_line.iter().position(|&b| b == b' ').unwrap_or(request_line.len());
        let target = &request_line[path_at + 1..];
        if !target.has_prefix(ROUTE) { return Ok(Decision::Continue); }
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
        // The saved-search value can ride the POST body (the modal form) or
        // the request-line query string ($_REQUEST covers both).
        if query_carries_object(body) { return Ok(Decision::Refuse); }
        if query_carries_object(target) { return Ok(Decision::Refuse); }
        Ok(Decision::Continue)
    }
}

pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    EssentialRealEstateSavedSearchObjectInjectionGuard.evaluate(request, edits)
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
