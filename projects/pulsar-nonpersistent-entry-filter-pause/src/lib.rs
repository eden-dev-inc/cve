// SPDX-License-Identifier: MIT
use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// Each decision depends only on this request.
pub const STATE_BYTES: u32 = 0;
/// Wait for the head, then decide without rewriting the request.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// No body decoder is needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Match literal path bytes and one nonempty segment per wildcard.
fn selected(target: &[u8]) -> bool {
    let pattern = b"/admin/v2/non-persistent/*/*/*/entryFilters";
    let mut step = 0;
    let mut pos = 0;
    while step < pattern.len() {
        if pos == target.len() {
            return false;
        }
        if pattern[step] == b'*' {
            let start = pos;
            while pos < target.len() && target[pos] != b'/' && target[pos] != b'?' {
                pos += 1;
            }
            if start == pos {
                return false;
            }
        } else if target[pos] == pattern[step] {
            pos += 1;
        } else {
            return false;
        }
        step += 1;
    }
    if pos < target.len() && target[pos] == b'/' {
        pos += 1;
    }
    pos == target.len() || target[pos] == b'?'
}

/// Suspend Apache Pulsar nonpersistent topic entry filter operations for this listener.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    match request.target()? {
        Availability::Ready(target) if selected(target) => Ok(Decision::Refuse),
        Availability::Ready(_) => Ok(Decision::Continue),
        Availability::NeedMore => Ok(Decision::NeedMore),
        Availability::Unavailable => Ok(Decision::Refuse),
    }
}
