// SPDX-License-Identifier: MIT

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// Each request is independent.
pub const STATE_BYTES: u32 = 0;
/// Wait for the request head, then forward or refuse without edits.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the HTTP/1 method and target are needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Pause AVideo wallet configuration changes.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let method = match request.method()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let post = method.len() == 4
        && method[0] == b'P'
        && method[1] == b'O'
        && method[2] == b'S'
        && method[3] == b'T';
    if post && matches_saveconfiguration_php_0(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_saveconfiguration_php_0(target: &[u8]) -> bool {
    // Match /plugin/YPTWallet/view/saveConfiguration.php.
    let mut index = 0;
    if target.len() - index < 44
        || target[index] != b'/'
        || target[index + 1] != b'p'
        || target[index + 2] != b'l'
        || target[index + 3] != b'u'
        || target[index + 4] != b'g'
        || target[index + 5] != b'i'
        || target[index + 6] != b'n'
        || target[index + 7] != b'/'
        || target[index + 8] != b'Y'
        || target[index + 9] != b'P'
        || target[index + 10] != b'T'
        || target[index + 11] != b'W'
        || target[index + 12] != b'a'
        || target[index + 13] != b'l'
        || target[index + 14] != b'l'
        || target[index + 15] != b'e'
        || target[index + 16] != b't'
        || target[index + 17] != b'/'
        || target[index + 18] != b'v'
        || target[index + 19] != b'i'
        || target[index + 20] != b'e'
        || target[index + 21] != b'w'
        || target[index + 22] != b'/'
        || target[index + 23] != b's'
        || target[index + 24] != b'a'
        || target[index + 25] != b'v'
        || target[index + 26] != b'e'
        || target[index + 27] != b'C'
        || target[index + 28] != b'o'
        || target[index + 29] != b'n'
        || target[index + 30] != b'f'
        || target[index + 31] != b'i'
        || target[index + 32] != b'g'
        || target[index + 33] != b'u'
        || target[index + 34] != b'r'
        || target[index + 35] != b'a'
        || target[index + 36] != b't'
        || target[index + 37] != b'i'
        || target[index + 38] != b'o'
        || target[index + 39] != b'n'
        || target[index + 40] != b'.'
        || target[index + 41] != b'p'
        || target[index + 42] != b'h'
        || target[index + 43] != b'p'
    {
        return false;
    }
    index += 44;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
