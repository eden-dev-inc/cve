// SPDX-License-Identifier: MIT

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// Each request is independent.
pub const STATE_BYTES: u32 = 0;
/// Wait for the request head, then forward or refuse without edits.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the HTTP/1 target is needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Pause Netentsec NS-ASG Application Security Gateway protocol archive downloads.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_netentsec_protocol_archive(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_netentsec_protocol_archive(target: &[u8]) -> bool {
    // Match /protocol/nsasg6.0.tgz.
    let mut index = 0;
    if target.len() - index < 22
        || target[index] != b'/'
        || target[index + 1] != b'p'
        || target[index + 2] != b'r'
        || target[index + 3] != b'o'
        || target[index + 4] != b't'
        || target[index + 5] != b'o'
        || target[index + 6] != b'c'
        || target[index + 7] != b'o'
        || target[index + 8] != b'l'
        || target[index + 9] != b'/'
        || target[index + 10] != b'n'
        || target[index + 11] != b's'
        || target[index + 12] != b'a'
        || target[index + 13] != b's'
        || target[index + 14] != b'g'
        || target[index + 15] != b'6'
        || target[index + 16] != b'.'
        || target[index + 17] != b'0'
        || target[index + 18] != b'.'
        || target[index + 19] != b't'
        || target[index + 20] != b'g'
        || target[index + 21] != b'z'
    {
        return false;
    }
    index += 22;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
