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

/// Pause anji-plus AJ-Report page listing.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_aj_report_page_list(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_aj_report_page_list(target: &[u8]) -> bool {
    // Match /pageList.
    let mut index = 0;
    if target.len() - index < 9
        || target[index] != b'/'
        || target[index + 1] != b'p'
        || target[index + 2] != b'a'
        || target[index + 3] != b'g'
        || target[index + 4] != b'e'
        || target[index + 5] != b'L'
        || target[index + 6] != b'i'
        || target[index + 7] != b's'
        || target[index + 8] != b't'
    {
        return false;
    }
    index += 9;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
