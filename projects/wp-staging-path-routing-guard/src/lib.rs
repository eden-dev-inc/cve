//! Keep WP STAGING REST dispatch on canonical paths (CVE-2026-109586).

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// No per-request memory survives an evaluation.
pub const STATE_BYTES: u32 = 0;
/// Incomplete heads wait for the SDK's parsed fields.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the standard HTTP/1 head is needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Match canonical query field names while ignoring values and other fields.
fn selects_route(target: &[u8]) -> bool {
    let mut pos = 0;
    while pos < target.len() && target[pos] != b'?' {
        pos += 1;
    }
    while pos < target.len() {
        pos += 1;
        let start = pos;
        while pos < target.len() && target[pos] != b'=' && target[pos] != b'&' {
            pos += 1;
        }
        if target[start..pos].eq_ignore_ascii_case(b"rest_route") {
            return true;
        }
        while pos < target.len() && target[pos] != b'&' {
            pos += 1;
        }
    }
    false
}

/// Reserve REST dispatch to the ordinary path router.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(t) => t,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if selects_route(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
