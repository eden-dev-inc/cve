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

/// Pause Mattermost team channel lookups by identifiers.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_mattermost_team_channel_ids(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_mattermost_team_channel_ids(target: &[u8]) -> bool {
    // Match /api/v4/teams/{team_id}/channels/ids.
    let mut index = 0;
    if target.len() - index < 14
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'p'
        || target[index + 3] != b'i'
        || target[index + 4] != b'/'
        || target[index + 5] != b'v'
        || target[index + 6] != b'4'
        || target[index + 7] != b'/'
        || target[index + 8] != b't'
        || target[index + 9] != b'e'
        || target[index + 10] != b'a'
        || target[index + 11] != b'm'
        || target[index + 12] != b's'
        || target[index + 13] != b'/'
    {
        return false;
    }
    index += 14;
    if index == target.len() || target[index] == b'/' || target[index] == b'?' {
        return false;
    }
    while index < target.len() && target[index] != b'/' && target[index] != b'?' {
        index += 1;
    }
    if target.len() - index < 13
        || target[index] != b'/'
        || target[index + 1] != b'c'
        || target[index + 2] != b'h'
        || target[index + 3] != b'a'
        || target[index + 4] != b'n'
        || target[index + 5] != b'n'
        || target[index + 6] != b'e'
        || target[index + 7] != b'l'
        || target[index + 8] != b's'
        || target[index + 9] != b'/'
        || target[index + 10] != b'i'
        || target[index + 11] != b'd'
        || target[index + 12] != b's'
    {
        return false;
    }
    index += 13;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
