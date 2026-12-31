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

/// Pause Ecessa Edge EV150 account management requests.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_ecessa_ev150_user_management(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_ecessa_ev150_user_management(target: &[u8]) -> bool {
    // Match /cgi-bin/pl_web.cgi/util_configlogin_act.
    let mut index = 0;
    if target.len() - index < 40
        || target[index] != b'/'
        || target[index + 1] != b'c'
        || target[index + 2] != b'g'
        || target[index + 3] != b'i'
        || target[index + 4] != b'-'
        || target[index + 5] != b'b'
        || target[index + 6] != b'i'
        || target[index + 7] != b'n'
        || target[index + 8] != b'/'
        || target[index + 9] != b'p'
        || target[index + 10] != b'l'
        || target[index + 11] != b'_'
        || target[index + 12] != b'w'
        || target[index + 13] != b'e'
        || target[index + 14] != b'b'
        || target[index + 15] != b'.'
        || target[index + 16] != b'c'
        || target[index + 17] != b'g'
        || target[index + 18] != b'i'
        || target[index + 19] != b'/'
        || target[index + 20] != b'u'
        || target[index + 21] != b't'
        || target[index + 22] != b'i'
        || target[index + 23] != b'l'
        || target[index + 24] != b'_'
        || target[index + 25] != b'c'
        || target[index + 26] != b'o'
        || target[index + 27] != b'n'
        || target[index + 28] != b'f'
        || target[index + 29] != b'i'
        || target[index + 30] != b'g'
        || target[index + 31] != b'l'
        || target[index + 32] != b'o'
        || target[index + 33] != b'g'
        || target[index + 34] != b'i'
        || target[index + 35] != b'n'
        || target[index + 36] != b'_'
        || target[index + 37] != b'a'
        || target[index + 38] != b'c'
        || target[index + 39] != b't'
    {
        return false;
    }
    index += 40;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
