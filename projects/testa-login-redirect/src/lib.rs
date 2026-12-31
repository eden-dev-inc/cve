// SPDX-License-Identifier: MIT
//! Pause Testa login redirects (CVE-2022-50896).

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

/// Match a complete literal key on the canonical query boundary.
fn selected(target: &[u8], pair: &[u8]) -> bool {
    let mut i = 0;
    while i < target.len() && target[i] != b'?' {
        i += 1;
    }
    while i < target.len() {
        i += 1;
        let start = i;
        while i < target.len() && target[i] != b'&' && target[i] != b'=' {
            i += 1;
        }
        let end = i;
        while i < target.len() && target[i] != b'&' {
            i += 1;
        }
        if end - start == pair.len() {
            let mut j = 0;
            while j < pair.len() && target[start + j] == pair[j] {
                j += 1;
            }
            if j == pair.len() {
                return true;
            }
        }
    }
    false
}

/// Restrict only the selected action on the dedicated script.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(value) => value,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if listed(target, b"/login.php") && selected(target, b"redirect") {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
