//! Apache mod_vhost_alias Host Header Guard.
//!
//! refuse overlong Host values (CVE-2026-109163 shape)
//!
//! CVE-2026-109163: mod_vhost_alias writes one byte past a stack buffer
//! when parsing an overlong crafted Host (follow-up to CVE-2026-63292).
//! This module refuses requests whose Host value exceeds 64 bytes;
//! ordinary hostnames pass unchanged.
//! no_std; no allocator, storage, background work or state.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE, RemediationModule};
use eden_gateway_remediation::native_http_v3::Request;

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

/// The header this module inspects (case-insensitive match on the name).
const HEADER: &[u8] = b"host:";

/// The maximum legal Host value length; longer values overwrite the
/// vhost-alias parsing stack by one byte in the affected version.
const MAX_HOST: usize = 64;

fn find_ignore_case(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if haystack.len() < needle.len() || needle.is_empty() {
        return None;
    }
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
        if same {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn is_space(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

struct ApacheModVhostAliasHostHeaderGuard;

impl RemediationModule<Request<'_>> for ApacheModVhostAliasHostHeaderGuard {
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
        let Some(at) = find_ignore_case(head, HEADER) else {
            return Ok(Decision::Continue);
        };
        let mut v = at + HEADER.len();
        while v < head.len() && is_space(head[v]) {
            v += 1;
        }
        let mut end = v;
        while end + 1 < head.len() && !(head[end] == b'\r' && head[end + 1] == b'\n') {
            end += 1;
        }
        let value = &head[v..end];
        let value = value.strip_prefix(b" ").unwrap_or(value);
        if value.len() > MAX_HOST {
            return Ok(Decision::Refuse);
        }
        Ok(Decision::Continue)
    }
}

pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    ApacheModVhostAliasHostHeaderGuard.evaluate(request, edits)
}