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

/// Pause Fonoster sound and speech file requests.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_fonoster_sound_tts_files(target) {
        return Ok(Decision::Refuse);
    }
    if matches_fonoster_sound_tts_files_2(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_fonoster_sound_tts_files(target: &[u8]) -> bool {
    // Match /sounds/{file}.
    let mut index = 0;
    if target.len() - index < 8
        || target[index] != b'/'
        || target[index + 1] != b's'
        || target[index + 2] != b'o'
        || target[index + 3] != b'u'
        || target[index + 4] != b'n'
        || target[index + 5] != b'd'
        || target[index + 6] != b's'
        || target[index + 7] != b'/'
    {
        return false;
    }
    index += 8;
    if index == target.len() || target[index] == b'/' || target[index] == b'?' {
        return false;
    }
    while index < target.len() && target[index] != b'/' && target[index] != b'?' {
        index += 1;
    }
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}

fn matches_fonoster_sound_tts_files_2(target: &[u8]) -> bool {
    // Match /tts/{file}.
    let mut index = 0;
    if target.len() - index < 5
        || target[index] != b'/'
        || target[index + 1] != b't'
        || target[index + 2] != b't'
        || target[index + 3] != b's'
        || target[index + 4] != b'/'
    {
        return false;
    }
    index += 5;
    if index == target.len() || target[index] == b'/' || target[index] == b'?' {
        return false;
    }
    while index < target.len() && target[index] != b'/' && target[index] != b'?' {
        index += 1;
    }
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
