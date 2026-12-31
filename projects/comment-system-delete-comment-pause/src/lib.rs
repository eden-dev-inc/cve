// SPDX-License-Identifier: MIT

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// The guard retains no request data.
pub const STATE_BYTES: u32 = 0;
/// This control never changes bytes.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// The ordinary HTTP/1 request head is sufficient.
pub const REQUIRED_INPUTS: u64 = 0;

/// Compare the full handler name and require a path boundary.
fn selects_handler(target: &[u8]) -> bool {
    let handler = b"/endpoint/delete-comment.php";
    if target.len() < handler.len() {
        return false;
    }
    let mut at = 0;
    while at < handler.len() {
        if target[at] != handler[at] {
            return false;
        }
        at += 1;
    }
    at == target.len() || target[at] == b'/' || target[at] == b'?'
}

/// Temporarily pause this handler on a dedicated Comment System listener.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    match request.target()? {
        Availability::Ready(target) if selects_handler(target) => Ok(Decision::Refuse),
        Availability::Ready(_) => Ok(Decision::Continue),
        Availability::NeedMore => Ok(Decision::NeedMore),
        Availability::Unavailable => Ok(Decision::Refuse),
    }
}
