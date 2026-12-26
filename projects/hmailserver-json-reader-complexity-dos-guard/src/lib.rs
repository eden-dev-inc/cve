//! Message metadata on /api/v1/messages (CVE-2026-126623).
//! Count JSON object and array nesting outside strings. Refuse depth above 64. Shallow objects can still be costly. No mail delivery coverage.

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

const ROUTE: &[u8] = b"/api/v1/messages";
const MAX_DEPTH: u8 = 64;

/// Count structural delimiters in JSON, leaving syntax validation to the application.
fn too_deep(body: &[u8]) -> bool {
    let mut depth = 0u8;
    let mut quoted = false;
    let mut escaped = false;
    for &byte in body {
        if escaped {
            escaped = false;
        } else if quoted && byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            quoted = !quoted;
        } else if !quoted {
            match byte {
                b'{' | b'[' => {
                    if depth == MAX_DEPTH {
                        return true;
                    }
                    depth += 1;
                }
                b'}' | b']' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
    }
    false
}

/// Match the configured route, its query and descendants at a path boundary.
fn in_scope(target: &[u8]) -> bool {
    // Keep comparison inside the module. The native host supplies no libc.
    matches!(target.get(ROUTE.len()), None | Some(b'/' | b'?'))
        && target.len() >= ROUTE.len()
        && target.iter().zip(ROUTE).all(|(&x, &y)| core::hint::black_box(x) == y)
}

/// Inspect an original HTTP/1 request without editing it.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    match request.target()? {
        Availability::Ready(target) if !in_scope(target) => return Ok(Decision::Continue),
        Availability::Ready(_) => {}
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    }
    let message = request.message();
    if !message.is_complete() {
        return Ok(Decision::NeedMore);
    }
    let range = match request.body_range() {
        Availability::Ready(range) => range,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    let body = match message.bytes(range)? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    if too_deep(body) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
