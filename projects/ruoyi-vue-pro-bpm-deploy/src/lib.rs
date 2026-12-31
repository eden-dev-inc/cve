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

/// Pause zhijiantianya ruoyi-vue-pro workflow model deployment.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_ruoyi_vue_pro_bpm_deploy(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_ruoyi_vue_pro_bpm_deploy(target: &[u8]) -> bool {
    // Match /admin-api/bpm/model/deploy.
    let mut index = 0;
    if target.len() - index < 27
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'd'
        || target[index + 3] != b'm'
        || target[index + 4] != b'i'
        || target[index + 5] != b'n'
        || target[index + 6] != b'-'
        || target[index + 7] != b'a'
        || target[index + 8] != b'p'
        || target[index + 9] != b'i'
        || target[index + 10] != b'/'
        || target[index + 11] != b'b'
        || target[index + 12] != b'p'
        || target[index + 13] != b'm'
        || target[index + 14] != b'/'
        || target[index + 15] != b'm'
        || target[index + 16] != b'o'
        || target[index + 17] != b'd'
        || target[index + 18] != b'e'
        || target[index + 19] != b'l'
        || target[index + 20] != b'/'
        || target[index + 21] != b'd'
        || target[index + 22] != b'e'
        || target[index + 23] != b'p'
        || target[index + 24] != b'l'
        || target[index + 25] != b'o'
        || target[index + 26] != b'y'
    {
        return false;
    }
    index += 27;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
