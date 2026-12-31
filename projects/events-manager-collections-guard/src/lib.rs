//! Suspend two Events Manager REST collections (CVE-2026-96610).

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
        if !target[i].eq_ignore_ascii_case(&route[i]) {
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
    let target = match request.target()? {
        Availability::Ready(t) => t,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if selected(target, b"/wp-json/events-manager/v1/events") || selected(target, b"/wp-json/events-manager/v1/bookings") {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
