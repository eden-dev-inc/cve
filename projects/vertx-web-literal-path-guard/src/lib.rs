//! Keep Vert.x Web request paths literal (CVE-2026-150091).

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// No per-request memory survives an evaluation.
pub const STATE_BYTES: u32 = 0;
/// Incomplete heads wait for the SDK's parsed fields.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the standard HTTP/1 head is needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Scan the original path. Query values have no role in resource selection.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(t) => t,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if target.is_empty() || target[0] != b'/' {
        return Ok(Decision::Refuse);
    }
    let mut i = 1;
    while i < target.len() && target[i] != b'?' {
        if target[i] == b'%' {
            return Ok(Decision::Refuse);
        }
        i += 1;
    }
    Ok(Decision::Continue)
}
