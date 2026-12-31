//! Pause Instatic fragment generation at the edge (CVE-2026-71977).

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// No per-request memory survives an evaluation.
pub const STATE_BYTES: u32 = 0;
/// Incomplete heads wait for the SDK's parsed fields.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the standard HTTP/1 head is needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Select a route with one nonempty identifier and an optional trailing slash.
fn selected(target: &[u8]) -> bool {
    let prefix = b"/_instatic/hole/";
    let mut end = 0;
    while end < target.len() && target[end] != b'?' {
        end += 1;
    }
    if end > 0 && target[end - 1] == b'/' {
        end -= 1;
    }
    if end <= prefix.len() {
        return false;
    }
    let mut i = 0;
    while i < prefix.len() {
        if target[i] != prefix[i] {
            return false;
        }
        i += 1;
    }
    while i < end {
        if target[i] == b'/' {
            return false;
        }
        i += 1;
    }
    true
}

/// Leave all neighboring resources available.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(t) => t,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if selected(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
