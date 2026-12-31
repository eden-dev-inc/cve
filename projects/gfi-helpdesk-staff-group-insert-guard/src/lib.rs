//! Pause GFI HelpDesk staff group creation (CVE-2026-127223).

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// No per-request memory survives an evaluation.
pub const STATE_BYTES: u32 = 0;
/// Incomplete heads wait for the SDK's parsed fields.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the standard HTTP/1 head is needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Match a script and its first query route at a complete field boundary.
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
    i == target.len() || target[i] == b'&'
}

/// Keep unrelated administrative actions available.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(t) => t,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if selected(target, b"/admin/index.php?/Base/StaffGroup/InsertSubmit") {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
