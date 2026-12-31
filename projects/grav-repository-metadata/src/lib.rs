//! Reserve Grav repository metadata paths (CVE-2026-109326).

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// No per-request memory survives an evaluation.
pub const STATE_BYTES: u32 = 0;
/// Incomplete heads wait for the SDK's parsed fields.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the standard HTTP/1 head is needed.
pub const REQUIRED_INPUTS: u64 = 0;


/// Reserve whole metadata segments regardless of nesting depth.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(t) => t,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let mut start = 0;
    let mut pos = 0;
    while pos <= target.len() {
        if pos == target.len() || target[pos] == b'/' || target[pos] == b'?' {
            if pos - start == 4 && target[start..pos].eq_ignore_ascii_case(b".git") {
                return Ok(Decision::Refuse);
            }
            if pos == target.len() || target[pos] == b'?' {
                break;
            }
            start = pos + 1;
        }
        pos += 1;
    }
    Ok(Decision::Continue)
}
