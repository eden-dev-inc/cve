//! DDI Agent Blocked Domain Command Injection Guard.
//!
//! CVE-2026-95645 (blocked-domain policy data rule).
//!
//! ManageEngine DDI Central's Windows DDI Agent `clear_blocked_domains`
//! functionality (<= 6.3.1 build 6301) processed blocked-domain policy
//! values received through the JSON payload without adequate validation, so
//! specially crafted input could be interpreted as part of a system command
//! on the Windows host (remote code execution; fixed in build 6500, which
//! validates domain data before processing and restricts who can initiate
//! the operation).
//!
//! The module refuses policy requests on the agent's route family whose JSON
//! string values carry command-injection material: every string value in the
//! payload must be domain-shaped (letters, digits, `.`, `-`, `*`, `_` — the
//! characters a domain or wildcard entry legitimately carries). A domain
//! value containing quotes, parentheses, semicolons, pipes, ampersands,
//! dollar signs or spaces cannot be a domain and is refused before release.
//!
//! Stated limits: the vendor publishes the functionality (`clear_blocked_
//! domains` policy data in a JSON payload) but not the agent's exact route,
//! so the module is scoped to the policy route family in the deployment
//! configuration; the rule enforces the domain shape of the payload's
//! string values — a deployment whose policy payload legitimately carries
//! free-text string fields must narrow the conditions accordingly. The
//! durable fix is build 6500.
//!
//! no_std; no allocator, storage, background work or state.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE, RemediationModule};
use eden_gateway_remediation::native_http_v3::Request;

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

const ROUTE: &[u8] = b"/agent/";

fn lowerize(b: u8) -> u8 {
    if b.is_ascii_uppercase() { b + 32 } else { b }
}

fn starts_with_ci(hay: &[u8], needle: &[u8]) -> bool {
    if hay.len() < needle.len() { return false; }
    hay.iter().zip(needle).all(|(a, b)| lowerize(*a) == lowerize(*b))
}

/// Characters a domain or wildcard policy value may legitimately carry.
fn domain_safe(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'*' || b == b'_'
}

/// Scan a JSON payload for string values that are not domain-shaped.
/// Walks quoted strings (handling `\\` and `\"` escapes) and refuses when any
/// string value carries a character outside the domain-safe set.
fn json_strings_all_domain_shaped(src: &[u8]) -> bool {
    let mut i = 0usize;
    let n = src.len();
    while i < n {
        let b = src[i];
        if b == b'"' {
            // string value: walk to the unescaped closing quote
            let mut j = i + 1;
            let mut bad = false;
            let mut closed = false;
            while j < n {
                let c = src[j];
                if c == b'\\' {
                    // escaped byte: only a JSON structural escape is legal
                    // inside a domain value (\uXXXX etc. never appear in one)
                    if j + 1 < n && matches!(src[j + 1], b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' | b'u') {
                        bad = true; // escapes do not belong in a domain value
                        j += 2;
                        continue;
                    }
                    bad = true;
                    j += 2;
                    continue;
                }
                if c == b'"' {
                    closed = true;
                    break;
                }
                if !domain_safe(c) {
                    bad = true;
                }
                j += 1;
            }
            if bad || !closed {
                return false; // unsafe string value (or unterminated)
            }
            i = j + 1;
            continue;
        }
        i += 1;
    }
    true
}

struct DdiAgentBlockedDomainCommandInjectionGuard;

impl RemediationModule<Request<'_>> for DdiAgentBlockedDomainCommandInjectionGuard {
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
        // The blocked-domain policy data rides the JSON body. String values
        // must be domain-shaped; anything else cannot be a domain and is
        // refused before release (it can only be command material).
        if !json_strings_all_domain_shaped(body) {
            return Ok(Decision::Refuse);
        }
        Ok(Decision::Continue)
    }
}

pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    DdiAgentBlockedDomainCommandInjectionGuard.evaluate(request, edits)
}