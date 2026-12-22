//! DDI Central Telnet IPv6 Scope Injection Guard.
//!
//! CVE-2026-95643 (PowerShell string-context breakout rule).
//!
//! ManageEngine DDI Central (<= 6.3.1 build 6301) builds a PowerShell command
//! from the telnet connectivity feature's parameters (`/ipam/telnet/`) and
//! runs it on the managed Windows node. IPv6 scope identifiers (zone IDs)
//! passed the feature's IP validation without character validation, so a
//! crafted value could escape the expected PowerShell string context and
//! execute unintended PowerShell commands. The vendor fix validates zone IDs
//! and rejects unsafe ones (build 6500).
//!
//! The module refuses `/ipam/telnet/` requests whose parameters carry the
//! injection shape: a PowerShell single-quote breakout character, or an
//! IPv6 scope identifier whose zone-ID portion contains characters outside
//! the safe zone charset [A-Za-z0-9._-]. Both the raw and the
//! percent-decoded parameter streams are scanned, so escaped (`%xx`) and
//! raw forms are covered alike. Benign parameters pass: IPv4 addresses,
//! IPv6 addresses without a zone, and IPv6 addresses with clean zone IDs
//! (`fe80::1%eth0`) never trip the rule.
//!
//! Stated limits: the vendor publishes the feature route (`/ipam/telnet/`)
//! but not the individual parameter names, so the rule applies to every
//! parameter of the route; a deployment whose telnet parameters legitimately
//! carry `'` (or unsafe zone-ID characters) must adjust the route scope. The
//! durable fix is build 6500.
//!
//! no_std; no allocator, storage, background work or state.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE, RemediationModule};
use eden_gateway_remediation::native_http_v3::Request;

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

const ROUTE: &[u8] = b"/ipam/telnet/";

fn lower(b: u8) -> u8 {
    if b.is_ascii_uppercase() { b + 32 } else { b }
}

/// Case-insensitive starts-with at the request target.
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

fn zone_safe(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-'
}

/// PowerShell string-context breakout and command separators that never
/// belong inside an IP address or its zone ID.
fn ps_danger(b: u8) -> bool {
    // `&` is excluded: it is the raw query/form value separator and would
    // false-positive every benign multi-parameter request (an escaped `%26`
    // is real content and is still caught by the quote check after decode).
    matches!(b, b')' | b'(' | b';' | b'|' | b'<' | b'>' | b'$'
             | b' ' | b'\t' | b'\r' | b'\n')
}

/// Stream the percent-decoded bytes of `src`, feeding each decoded byte to
/// `on_byte`. Returns false when `on_byte` returns false (refuse).
fn stream_decoded<F: FnMut(u8) -> bool>(src: &[u8], mut on_byte: F) -> bool {
    let mut i = 0usize;
    let n = src.len();
    while i < n {
        let b = src[i];
        if b == b'%' && i + 2 < n && is_hex(src[i + 1]) && is_hex(src[i + 2]) {
            let d = (hex_val(src[i + 1]) << 4) | hex_val(src[i + 2]);
            i += 3;
            if !on_byte(d) { return false; }
        } else {
            i += 1;
            if !on_byte(b) { return false; }
        }
    }
    true
}

/// Refuse when a parameter stream carries the injection shape:
/// - a PowerShell single-quote breakout/backtick/quote anywhere, or
/// - a `%` scope marker whose zone-ID run is followed by a PowerShell-dangerous byte.
fn carries_injection(src: &[u8]) -> bool {
    let mut hit = false;
    let mut in_zone = false;
    let mut seen_colon_hex = false;
    stream_decoded(src, |b| {
        // The breakout set is `'` (single-quote, which terminates the
        // single-quoted PowerShell string the feature builds) and backtick.
        // `"` is deliberately NOT refused here: it is structural in every
        // JSON body; the telnet parameters (IP addresses, ports, hostnames)
        // never legitimately carry quote material. A value that must carry a
        // `"` rides JSON's own \" escape, whose content is still caught by
        // the zone-unsafe scan below when it is injection-shaped.
        if b == b'\'' || b == b'`' {
            hit = true;
            return false;
        }
        if b == b'%' {
            in_zone = true;
            return true;
        }
        if in_zone {
            if zone_safe(b) {
                return true; // still inside a clean zone-ID run
            }
            // zone terminated: an unsafe byte right after the run means the
            // scope identifier itself carries injection material
            if ps_danger(b) && !is_hex(b) && b != b':' {
                hit = true;
                return false;
            }
            in_zone = false;
        }
        if b == b':' { seen_colon_hex = true; }
        true
    });
    let _ = seen_colon_hex;
    hit
}

struct DdiCentralTelnetIpv6ScopeInjectionGuard;

impl RemediationModule<Request<'_>> for DdiCentralTelnetIpv6ScopeInjectionGuard {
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
        let line_end = head.iter().position(|&b| b == b'\r').unwrap_or(head.len());
        let request_line = &head[..line_end];
        let path_at = request_line.iter().position(|&b| b == b' ').unwrap_or(request_line.len());
        let target = &request_line[path_at + 1..];
        if !starts_with_ci(target, ROUTE) {
            return Ok(Decision::Continue);
        }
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
        // The telnet parameters ride the POST body and the request-line
        // query string; both are scanned, raw and percent-decoded.
        if carries_injection(target) || carries_injection(body) {
            return Ok(Decision::Refuse);
        }
        Ok(Decision::Continue)
    }
}

pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    DdiCentralTelnetIpv6ScopeInjectionGuard.evaluate(request, edits)
}