//! Pause StudERP teacher profile updates (CVE-2026-155820).

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// No per-request memory survives an evaluation.
pub const STATE_BYTES: u32 = 0;
/// Incomplete heads wait for the SDK's parsed fields.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the standard HTTP/1 head is needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Match a complete route segment in the original HTTP/1 request target.
fn selected(target: &[u8]) -> bool {
    let route = b"/guru/profile/update";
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
    i == target.len() || target[i] == b'?' || target[i] == b'/'
}

/// Pause only this route and its path-info variants, independent of the method.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    match request.target()? {
        Availability::Ready(target) if selected(target) => Ok(Decision::Refuse),
        Availability::Ready(_) => Ok(Decision::Continue),
        Availability::NeedMore => Ok(Decision::NeedMore),
        Availability::Unavailable => Ok(Decision::Refuse),
    }
}
