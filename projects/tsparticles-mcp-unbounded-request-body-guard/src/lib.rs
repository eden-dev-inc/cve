//! MCP calls on /mcp (CVE-2026-63655).
//! Refuse bodies over 32 KiB on the HTTP MCP route. Use only where larger calls can be rejected. No stdio coverage.

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

const ROUTE: &[u8] = b"/mcp";
/// Operator policy for small requests, measured in original body bytes.
const MAX_BODY_BYTES: usize = 32 * 1024;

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
    if body.len() > MAX_BODY_BYTES {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
