// SPDX-License-Identifier: MIT
//! Pause administrative settings saves (CVE-2023-1432).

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

/// Match one complete, canonical name and value pair in the query.
fn selected(target: &[u8], pair: &[u8]) -> bool {
    let mut i = 0;
    while i < target.len() && target[i] != b'?' {
        i += 1;
    }
    while i < target.len() {
        i += 1;
        let start = i;
        while i < target.len() && target[i] != b'&' {
            i += 1;
        }
        if i - start == pair.len() {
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

/// Suspend only the named action on this dedicated ingress.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let method = match request.method()? {
        Availability::Ready(value) => value,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if method != b"POST" {
        return Ok(Decision::Continue);
    }
    let target = match request.target()? {
        Availability::Ready(value) => value,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if listed(target, b"/fos/admin/ajax.php") && selected(target, b"action=save_settings") {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
