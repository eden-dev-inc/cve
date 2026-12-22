//! ASUS Router Cross-Site Command Injection Guard.
//!
//! CVE-2026-88711 (cross_site_gate rule, lab fixture delivery shape).
//!
//! The advisory's documented vector: a remote attacker runs OS commands as
//! root on the router by inducing a logged-in administrator to visit a
//! malicious website — i.e. a cross-site state-changing POST to the router's
//! HTTP interface. The injection endpoint and parameter are not published,
//! so the module gates the documented exploitation precondition instead:
//! it refuses POST requests whose `Origin` header host does not match the
//! request's `Host` header host. Same-origin admin UI posts and scripted
//! requests without an `Origin` header pass unchanged.
//! no_std; no allocator, storage, background work or state.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE, RemediationModule};
use eden_gateway_remediation::native_http_v3::Request;

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

/// Case-insensitive header lookup in the head block: returns the value slice
/// for `\r\n<name>: <value>\r\n` (or the first line if it were a header).
fn header_value<'a>(head: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let n = head.len();
    let mut i = 0usize;
    while i < n {
        // find start of a line
        let line_start = i;
        let mut j = i;
        while j < n && head[j] != b'\n' { j += 1; }
        let line_end = if j > line_start && head[j - 1] == b'\r' { j - 1 } else { j };
        let line = &head[line_start..line_end];
        // name match up to ':'
        if line.len() > name.len() + 1 {
            let mut same = true;
            for k in 0..name.len() {
                if line[k].to_ascii_lowercase() != name[k] { same = false; break; }
            }
            if same && line[name.len()] == b':' {
                let mut v = name.len() + 1;
                while v < line.len() && (line[v] == b' ' || line[v] == b'\t') { v += 1; }
                let mut end = v;
                while end < line.len() && line[end] != b'\r' && line[end] != b'\n' { end += 1; }
                return Some(&line[v..end]);
            }
        }
        if j >= n { break; }
        i = j + 1;
    }
    None
}

fn eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    for k in 0..a.len() {
        if a[k].to_ascii_lowercase() != b[k].to_ascii_lowercase() { return false; }
    }
    true
}

/// Host part of an `Origin: <scheme>://<host>[:port]` value.
fn origin_host(v: &[u8]) -> &[u8] {
    let mut i = 0usize;
    while i + 3 <= v.len() {
        if v[i] == b':' && v[i + 1] == b'/' && v[i + 2] == b'/' {
            let start = i + 3;
            let mut end = start;
            while end < v.len() && v[end] != b'/' && v[end] != b':' && v[end] != b'\r' && v[end] != b'\n' {
                end += 1;
            }
            return &v[start..end];
        }
        i += 1;
    }
    // no scheme (Origin: null and malformed values): the whole value
    v
}

/// Host part of a `Host: <host>[:port]` value.
fn host_host(v: &[u8]) -> &[u8] {
    let mut end = 0usize;
    while end < v.len() && v[end] != b':' && v[end] != b'\r' && v[end] != b'\n' { end += 1; }
    &v[..end]
}

struct AsusRouterCrossSiteCommandInjectionGuard;

impl RemediationModule<Request<'_>> for AsusRouterCrossSiteCommandInjectionGuard {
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
        // state-changing requests only
        if !request_line.has_prefix(b"POST ") { return Ok(Decision::Continue); }
        // the documented precondition: a cross-site induced POST
        let origin = match header_value(head, b"origin") {
            Some(v) if !v.is_empty() => v,
            _ => return Ok(Decision::Continue),  // scripted/same-origin tools
        };
        let host = match header_value(head, b"host") {
            Some(v) if !v.is_empty() => v,
            _ => return Ok(Decision::Refuse),  // cross-site POST without a Host
        };
        if eq_ignore_case(origin_host(origin), host_host(host)) {
            return Ok(Decision::Continue);  // same-origin admin UI post
        }
        Ok(Decision::Refuse)
    }
}

pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    AsusRouterCrossSiteCommandInjectionGuard.evaluate(request, edits)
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
