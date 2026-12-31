//! Pause Grav Flex account collection reads (CVE-2026-130742).

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// No per-request memory survives an evaluation.
pub const STATE_BYTES: u32 = 0;
/// Incomplete heads wait for the SDK's parsed fields.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the standard HTTP/1 head is needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Compare one literal route with an optional trailing slash and any query.
fn selected(target: &[u8], route: &[u8]) -> bool {
    if target.len() < route.len() {
        return false;
    }
    let mut i = 0;
    while i < route.len() {
        if target[i] != route[i] {
            return false;
        }
        i += 1;
    }
    if i < target.len() && target[i] == b'/' {
        i += 1;
    }
    i == target.len() || target[i] == b'?'
}

/// Restrict the operation only on its designated listener.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    match request.method()? {
        Availability::Ready(m) if m == b"GET" || m == b"HEAD" => {}
        Availability::Ready(_) => return Ok(Decision::Continue),
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    }
    let target = match request.target()? {
        Availability::Ready(t) => t,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if selected(target, b"/api/v1/flex-objects/user-accounts") {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
