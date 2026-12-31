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

/// Pause Smackcoders Export All Posts, Products, Orders, Refunds and Users direct export downloads.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_smack_uci_export_files(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_smack_uci_export_files(target: &[u8]) -> bool {
    // Match /wp-content/uploads/smack_uci_uploads/exports.
    let mut index = 0;
    if target.len() - index < 45
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'c'
        || target[index + 5] != b'o'
        || target[index + 6] != b'n'
        || target[index + 7] != b't'
        || target[index + 8] != b'e'
        || target[index + 9] != b'n'
        || target[index + 10] != b't'
        || target[index + 11] != b'/'
        || target[index + 12] != b'u'
        || target[index + 13] != b'p'
        || target[index + 14] != b'l'
        || target[index + 15] != b'o'
        || target[index + 16] != b'a'
        || target[index + 17] != b'd'
        || target[index + 18] != b's'
        || target[index + 19] != b'/'
        || target[index + 20] != b's'
        || target[index + 21] != b'm'
        || target[index + 22] != b'a'
        || target[index + 23] != b'c'
        || target[index + 24] != b'k'
        || target[index + 25] != b'_'
        || target[index + 26] != b'u'
        || target[index + 27] != b'c'
        || target[index + 28] != b'i'
        || target[index + 29] != b'_'
        || target[index + 30] != b'u'
        || target[index + 31] != b'p'
        || target[index + 32] != b'l'
        || target[index + 33] != b'o'
        || target[index + 34] != b'a'
        || target[index + 35] != b'd'
        || target[index + 36] != b's'
        || target[index + 37] != b'/'
        || target[index + 38] != b'e'
        || target[index + 39] != b'x'
        || target[index + 40] != b'p'
        || target[index + 41] != b'o'
        || target[index + 42] != b'r'
        || target[index + 43] != b't'
        || target[index + 44] != b's'
    {
        return false;
    }
    index += 45;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/'
}
