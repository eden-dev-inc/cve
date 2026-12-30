//! Pause phpMyFAQ version 4 API content submissions (CVE-2026-35672).

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// The decision depends only on this request.
pub const STATE_BYTES: u32 = 0;
/// Wait for a complete head before allowing or declining a request.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// The policy requires only the decoded HTTP/1 head.
pub const REQUIRED_INPUTS: u64 = 0;

/// Match the named path with a possible trailing slash before the query.
fn listed(target: &[u8], path: &[u8]) -> bool {
    if target.len() < path.len() {
        return false;
    }
    let mut i = 0;
    while i < path.len() {
        if target[i] != path[i] {
            return false;
        }
        i += 1;
    }
    if i < target.len() && target[i] == b'/' {
        i += 1;
    }
    i == target.len() || target[i] == b'?'
}

/// Suspend only the documented operation on its dedicated ingress.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let method = match request.method()? {
        Availability::Ready(value) => value,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if !matches!(method, b"POST") {
        return Ok(Decision::Continue);
    }
    let target = match request.target()? {
        Availability::Ready(value) => value,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if listed(target, b"/api/v4.0/faq/create") {
        return Ok(Decision::Refuse);
    }
    if listed(target, b"/api/v4.0/category") {
        return Ok(Decision::Refuse);
    }
    if listed(target, b"/api/v4.0/question") {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
