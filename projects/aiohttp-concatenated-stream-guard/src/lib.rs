//! aiohttp Concatenated Stream Guard.
//!
//! CVE-2026-128131 (decomp_size rule, lab fixture delivery shape).
//!
//! refuse oversized compressed request bodies (concatenated-stream CPU shape).
//! no_std; no allocator, storage, background work or state.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE, RemediationModule};
use eden_gateway_remediation::native_http_v3::Request;

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

fn eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b.iter()).all(|(x, y)| x.to_ascii_lowercase() == y.to_ascii_lowercase())
}
fn find_ignore_case(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if haystack.len() < needle.len() || needle.is_empty() { return None; }
    let mut i = 0usize;
    while i + needle.len() <= haystack.len() {
        let mut j = 0usize;
        let mut same = true;
        while j < needle.len() {
            if haystack[i + j].to_ascii_lowercase() != needle[j].to_ascii_lowercase() {
                same = false;
                break;
            }
            j += 1;
        }
        if same { return Some(i); }
        i += 1;
    }
    None
}
fn header_value<'a>(hdrs: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let mut i = 0usize;
    while i < hdrs.len() {
        let start = i;
        while i < hdrs.len() && hdrs[i] != b':' && hdrs[i] != b'\r' { i += 1; }
        let found = &hdrs[start..i.min(hdrs.len())];
        if eq_ignore_case(found, name) {
            if i < hdrs.len() && hdrs[i] == b':' { i += 1; }
            while i < hdrs.len() && (hdrs[i] == b' ' || hdrs[i] == b'\t') { i += 1; }
            let vstart = i;
            while i < hdrs.len() && hdrs[i] != b'\r' { i += 1; }
            return Some(&hdrs[vstart..i.min(hdrs.len())]);
        }
        while i + 1 < hdrs.len() && !(hdrs[i] == b'\r' && hdrs[i + 1] == b'\n') { i += 1; }
        i += 2;
    }
    None
}

struct AiohttpConcatenatedStreamGuard;

impl RemediationModule<Request<'_>> for AiohttpConcatenatedStreamGuard {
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
        let method_end = request_line.iter().position(|&b| b == b' ').unwrap_or(request_line.len());
        let _method = &request_line[..method_end];
        let target = &request_line[(method_end + 1).min(request_line.len())..];
        let hdrs = &head[(line_end + 2).min(head.len())..];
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
        let _ = body;
        if let Some(ce) = header_value(hdrs, b"content-encoding") {
            static ALGOS: [&[u8]; 3] = [b"gzip", b"deflate", b"br"];
            let mut end = ce.len();
            while end > 0 && (ce[end - 1] == b' ' || ce[end - 1] == b'\t' || ce[end - 1] == 0x0d) { end -= 1; }
            let trimmed = &ce[..end];
            for algo in ALGOS.iter() {
                let matched = trimmed.len() >= algo.len()
                    && trimmed[..algo.len()].iter().zip(algo.iter())
                        .all(|(a, b)| a.to_ascii_lowercase() == b.to_ascii_lowercase());
                if matched && body.len() > 4096 { return Ok(Decision::Refuse); }
            }
        }
        Ok(Decision::Continue)
    }
}

pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    AiohttpConcatenatedStreamGuard.evaluate(request, edits)
}
