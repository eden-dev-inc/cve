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

/// Pause Apache SeaTunnel REST API v1 job submissions.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_seatunnel_hazelcast_job_submit(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_seatunnel_hazelcast_job_submit(target: &[u8]) -> bool {
    // Match /hazelcast/rest/maps/submit-job.
    let mut index = 0;
    if target.len() - index < 31
        || target[index] != b'/'
        || target[index + 1] != b'h'
        || target[index + 2] != b'a'
        || target[index + 3] != b'z'
        || target[index + 4] != b'e'
        || target[index + 5] != b'l'
        || target[index + 6] != b'c'
        || target[index + 7] != b'a'
        || target[index + 8] != b's'
        || target[index + 9] != b't'
        || target[index + 10] != b'/'
        || target[index + 11] != b'r'
        || target[index + 12] != b'e'
        || target[index + 13] != b's'
        || target[index + 14] != b't'
        || target[index + 15] != b'/'
        || target[index + 16] != b'm'
        || target[index + 17] != b'a'
        || target[index + 18] != b'p'
        || target[index + 19] != b's'
        || target[index + 20] != b'/'
        || target[index + 21] != b's'
        || target[index + 22] != b'u'
        || target[index + 23] != b'b'
        || target[index + 24] != b'm'
        || target[index + 25] != b'i'
        || target[index + 26] != b't'
        || target[index + 27] != b'-'
        || target[index + 28] != b'j'
        || target[index + 29] != b'o'
        || target[index + 30] != b'b'
    {
        return false;
    }
    index += 31;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
