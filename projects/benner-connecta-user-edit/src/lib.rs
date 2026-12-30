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

/// Pause Benner Connecta signed-in user edits.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_benner_connecta_user_edit(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_benner_connecta_user_edit(target: &[u8]) -> bool {
    // Match /Usuarios/Usuario/EditarLogado.
    let mut index = 0;
    if target.len() - index < 30
        || target[index] != b'/'
        || target[index + 1] != b'U'
        || target[index + 2] != b's'
        || target[index + 3] != b'u'
        || target[index + 4] != b'a'
        || target[index + 5] != b'r'
        || target[index + 6] != b'i'
        || target[index + 7] != b'o'
        || target[index + 8] != b's'
        || target[index + 9] != b'/'
        || target[index + 10] != b'U'
        || target[index + 11] != b's'
        || target[index + 12] != b'u'
        || target[index + 13] != b'a'
        || target[index + 14] != b'r'
        || target[index + 15] != b'i'
        || target[index + 16] != b'o'
        || target[index + 17] != b'/'
        || target[index + 18] != b'E'
        || target[index + 19] != b'd'
        || target[index + 20] != b'i'
        || target[index + 21] != b't'
        || target[index + 22] != b'a'
        || target[index + 23] != b'r'
        || target[index + 24] != b'L'
        || target[index + 25] != b'o'
        || target[index + 26] != b'g'
        || target[index + 27] != b'a'
        || target[index + 28] != b'd'
        || target[index + 29] != b'o'
    {
        return false;
    }
    index += 30;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
