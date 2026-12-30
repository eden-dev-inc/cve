// SPDX-License-Identifier: MIT
//! Pause schoolcms article saves (CVE-2025-4795).

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// No per-request memory survives an evaluation.
pub const STATE_BYTES: u32 = 0;
/// Incomplete heads wait for the SDK's parsed fields.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the standard HTTP/1 head is needed.
pub const REQUIRED_INPUTS: u64 = 0;


/// Compare a complete query field without allocating a decoded copy.
fn has_field(target: &[u8], mut pos: usize, field: &[u8]) -> bool {
    while pos < target.len() {
        let start = pos;
        while pos < target.len() && target[pos] != b'&' {
            pos += 1;
        }
        if pos - start == field.len() {
            let mut i = 0;
            while i < field.len() && target[start + i] == field[i] {
                i += 1;
            }
            if i == field.len() {
                return true;
            }
        }
        if pos == target.len() {
            break;
        }
        pos += 1;
    }
    false
}

/// Reserve only requests for the selected operation on this dispatcher.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(t) => t,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let prefix = b"/index.php?";
    if target.len() <= prefix.len() {
        return Ok(Decision::Continue);
    }
    let mut i = 0;
    while i < prefix.len() {
        if target[i] != prefix[i] {
            return Ok(Decision::Continue);
        }
        i += 1;
    }
    if has_field(target, i, b"m=Admin")
        && has_field(target, i, b"c=article")
        && has_field(target, i, b"a=SaveInfo") {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
