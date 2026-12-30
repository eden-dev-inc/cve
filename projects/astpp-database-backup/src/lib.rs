// SPDX-License-Identifier: MIT
//! Pause direct ASTPP database backup access (CVE-2020-37104).

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// No per-request memory survives an evaluation.
pub const STATE_BYTES: u32 = 0;
/// Incomplete heads wait for the SDK's parsed fields.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the standard HTTP/1 head is needed.
pub const REQUIRED_INPUTS: u64 = 0;


/// Compare the literal path, including descendants and optional queries.
fn selected(target: &[u8], route: &[u8]) -> bool {
    if target.len() < route.len() {
        return false;
    }
    let mut pos = 0;
    while pos < route.len() {
        if target[pos] != route[pos] {
            return false;
        }
        pos += 1;
    }
    pos == target.len() || target[pos] == b'?' || target[pos] == b'/'
}

/// Pause only the named operation on its dedicated listener.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(t) => t,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if selected(target, b"/database_backup") {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
