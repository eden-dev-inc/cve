// SPDX-License-Identifier: MIT
//! Pause Mattermost member email verification submissions (CVE-2025-11794).

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// The decision depends only on this request.
pub const STATE_BYTES: u32 = 0;
/// Wait for a complete head before allowing or declining a request.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// The policy requires only the decoded HTTP/1 head.
pub const REQUIRED_INPUTS: u64 = 0;

/// A star consumes precisely one nonempty path segment.
fn listed(target: &[u8], path: &[u8]) -> bool {
    let mut i = 0;
    let mut j = 0;
    while j < path.len() {
        if i >= target.len() {
            return false;
        }
        if path[j] == b'*' {
            let start = i;
            while i < target.len() && target[i] != b'/' && target[i] != b'?' {
                i += 1;
            }
            if start == i {
                return false;
            }
        } else {
            if path[j] != target[i] {
                return false;
            }
            i += 1;
        }
        j += 1;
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
    if listed(target, b"/api/v4/users/*/email/verify/member") {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
