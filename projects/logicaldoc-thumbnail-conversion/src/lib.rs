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

/// Pause LogicalDOC Enterprise thumbnail and PDF conversion requests.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_logicaldoc_thumbnail_conversion(target) {
        return Ok(Decision::Refuse);
    }
    if matches_logicaldoc_thumbnail_conversion_2(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_logicaldoc_thumbnail_conversion(target: &[u8]) -> bool {
    // Match /thumbnail.
    let mut index = 0;
    if target.len() - index < 10
        || target[index] != b'/'
        || target[index + 1] != b't'
        || target[index + 2] != b'h'
        || target[index + 3] != b'u'
        || target[index + 4] != b'm'
        || target[index + 5] != b'b'
        || target[index + 6] != b'n'
        || target[index + 7] != b'a'
        || target[index + 8] != b'i'
        || target[index + 9] != b'l'
    {
        return false;
    }
    index += 10;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}

fn matches_logicaldoc_thumbnail_conversion_2(target: &[u8]) -> bool {
    // Match /convertpdf.
    let mut index = 0;
    if target.len() - index < 11
        || target[index] != b'/'
        || target[index + 1] != b'c'
        || target[index + 2] != b'o'
        || target[index + 3] != b'n'
        || target[index + 4] != b'v'
        || target[index + 5] != b'e'
        || target[index + 6] != b'r'
        || target[index + 7] != b't'
        || target[index + 8] != b'p'
        || target[index + 9] != b'd'
        || target[index + 10] != b'f'
    {
        return false;
    }
    index += 11;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
