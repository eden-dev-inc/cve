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

/// Pause XWiki Platform App Within Minutes class edit sheet views.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_xwiki_appwithinminutes_class_edit(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_xwiki_appwithinminutes_class_edit(target: &[u8]) -> bool {
    // Match /xwiki/bin/view/AppWithinMinutes/ClassEditSheet.
    let mut index = 0;
    if target.len() - index < 47
        || target[index] != b'/'
        || target[index + 1] != b'x'
        || target[index + 2] != b'w'
        || target[index + 3] != b'i'
        || target[index + 4] != b'k'
        || target[index + 5] != b'i'
        || target[index + 6] != b'/'
        || target[index + 7] != b'b'
        || target[index + 8] != b'i'
        || target[index + 9] != b'n'
        || target[index + 10] != b'/'
        || target[index + 11] != b'v'
        || target[index + 12] != b'i'
        || target[index + 13] != b'e'
        || target[index + 14] != b'w'
        || target[index + 15] != b'/'
        || target[index + 16] != b'A'
        || target[index + 17] != b'p'
        || target[index + 18] != b'p'
        || target[index + 19] != b'W'
        || target[index + 20] != b'i'
        || target[index + 21] != b't'
        || target[index + 22] != b'h'
        || target[index + 23] != b'i'
        || target[index + 24] != b'n'
        || target[index + 25] != b'M'
        || target[index + 26] != b'i'
        || target[index + 27] != b'n'
        || target[index + 28] != b'u'
        || target[index + 29] != b't'
        || target[index + 30] != b'e'
        || target[index + 31] != b's'
        || target[index + 32] != b'/'
        || target[index + 33] != b'C'
        || target[index + 34] != b'l'
        || target[index + 35] != b'a'
        || target[index + 36] != b's'
        || target[index + 37] != b's'
        || target[index + 38] != b'E'
        || target[index + 39] != b'd'
        || target[index + 40] != b'i'
        || target[index + 41] != b't'
        || target[index + 42] != b'S'
        || target[index + 43] != b'h'
        || target[index + 44] != b'e'
        || target[index + 45] != b'e'
        || target[index + 46] != b't'
    {
        return false;
    }
    index += 47;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
