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

/// Pause Knowage Server dossier template imports.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_knowage_dossier_template_import(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_knowage_dossier_template_import(target: &[u8]) -> bool {
    // Match /knowage/restful-services/dossier/importTemplateFile.
    let mut index = 0;
    if target.len() - index < 52
        || target[index] != b'/'
        || target[index + 1] != b'k'
        || target[index + 2] != b'n'
        || target[index + 3] != b'o'
        || target[index + 4] != b'w'
        || target[index + 5] != b'a'
        || target[index + 6] != b'g'
        || target[index + 7] != b'e'
        || target[index + 8] != b'/'
        || target[index + 9] != b'r'
        || target[index + 10] != b'e'
        || target[index + 11] != b's'
        || target[index + 12] != b't'
        || target[index + 13] != b'f'
        || target[index + 14] != b'u'
        || target[index + 15] != b'l'
        || target[index + 16] != b'-'
        || target[index + 17] != b's'
        || target[index + 18] != b'e'
        || target[index + 19] != b'r'
        || target[index + 20] != b'v'
        || target[index + 21] != b'i'
        || target[index + 22] != b'c'
        || target[index + 23] != b'e'
        || target[index + 24] != b's'
        || target[index + 25] != b'/'
        || target[index + 26] != b'd'
        || target[index + 27] != b'o'
        || target[index + 28] != b's'
        || target[index + 29] != b's'
        || target[index + 30] != b'i'
        || target[index + 31] != b'e'
        || target[index + 32] != b'r'
        || target[index + 33] != b'/'
        || target[index + 34] != b'i'
        || target[index + 35] != b'm'
        || target[index + 36] != b'p'
        || target[index + 37] != b'o'
        || target[index + 38] != b'r'
        || target[index + 39] != b't'
        || target[index + 40] != b'T'
        || target[index + 41] != b'e'
        || target[index + 42] != b'm'
        || target[index + 43] != b'p'
        || target[index + 44] != b'l'
        || target[index + 45] != b'a'
        || target[index + 46] != b't'
        || target[index + 47] != b'e'
        || target[index + 48] != b'F'
        || target[index + 49] != b'i'
        || target[index + 50] != b'l'
        || target[index + 51] != b'e'
    {
        return false;
    }
    index += 52;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
