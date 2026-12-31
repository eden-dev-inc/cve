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

/// Pause Langchain-Chatchat singular file handler requests.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_langchain_chatchat_file_handler(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_langchain_chatchat_file_handler(target: &[u8]) -> bool {
    // Match /v1/file.
    let mut index = 0;
    if target.len() - index < 8
        || target[index] != b'/'
        || target[index + 1] != b'v'
        || target[index + 2] != b'1'
        || target[index + 3] != b'/'
        || target[index + 4] != b'f'
        || target[index + 5] != b'i'
        || target[index + 6] != b'l'
        || target[index + 7] != b'e'
    {
        return false;
    }
    index += 8;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
