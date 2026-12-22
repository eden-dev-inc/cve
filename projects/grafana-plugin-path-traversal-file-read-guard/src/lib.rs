//! CVE-2021-43798. Keep GET asset paths within the selected Grafana plugin.
//! The origin-form path is decoded once. The raw query stays opaque.
//! The SDK supplies the HTTP/1 host. SPDX-License-Identifier: MIT

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};
use eden_gateway_remediation::native_http_v3::Request;

/// The host supplies the whole request on each call.
pub const STATE_BYTES: u32 = 0;
/// This guard never edits the request.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// No optional host decoders are needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Convert one ASCII hex digit to its numeric value.
fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Advance over a literal byte or one complete escape in the original path.
fn next_byte(target: &[u8], at: usize) -> Option<(u8, usize)> {
    if at >= target.len() {
        return None;
    }
    if target[at] != b'%' {
        return Some((target[at], at + 1));
    }
    if target.len() - at < 3 {
        return None;
    }
    let high = hex(target[at + 1])?;
    let low = hex(target[at + 2])?;
    Some(((high << 4) | low, at + 3))
}

/// Consume a component and its separator, keeping the raw query out of scope.
fn component(target: &[u8], start: usize) -> Option<(usize, usize, bool)> {
    let mut at = start;
    let mut size = 0usize;
    let mut dots = true;
    let mut valid = true;
    let mut done = false;
    while valid && !done && at < target.len() && target[at] != b'?' {
        match next_byte(target, at) {
            None => valid = false,
            Some((byte, end)) => {
                at = end;
                if byte == b'/' {
                    done = true;
                } else {
                    valid = byte != b'\\' && byte >= 32 && byte != 127;
                    dots = dots && byte == b'.';
                    size += 1;
                }
            }
        }
    }
    if valid { Some((at, size, dots)) } else { None }
}

/// Find the first component of the decoded public plugin route.
fn plugin_start(target: &[u8]) -> Option<usize> {
    let prefix = [
        b'/', b'p', b'u', b'b', b'l', b'i', b'c', b'/', b'p', b'l', b'u', b'g', b'i', b'n', b's',
        b'/',
    ];
    let mut at = 0;
    let mut i = 0;
    let mut found = true;
    while found && i < prefix.len() {
        match next_byte(target, at) {
            Some((byte, end)) if byte == prefix[i] => at = end,
            _ => found = false,
        }
        i += 1;
    }

    if found { Some(at) } else { None }
}

/// Depth counts only the segments below the plugin, so leaving and returning
/// still fails the guard.
fn contained(target: &[u8]) -> bool {
    let start = match plugin_start(target) {
        Some(start) => start,
        None => return true,
    };
    let mut at = match component(target, start) {
        Some((end, _, false)) => end,
        _ => return false,
    };
    let mut depth = 0usize;
    let mut valid = true;
    while valid && at < target.len() && target[at] != b'?' {
        match component(target, at) {
            None => valid = false,
            Some((end, size, dots)) => {
                at = end;
                if !dots {
                    depth += 1;
                } else if size == 2 && depth > 0 {
                    depth -= 1;
                } else {
                    // Empty and single-dot segments are harmless. Reject a
                    // parent at the root or an ambiguous longer all-dot run.
                    valid = size < 2;
                }
            }
        }
    }
    valid
}

/// Inspect the validated target only once the whole request has arrived.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let _ = match request.header_count() {
        Availability::Ready(count) => count,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    let message = request.message();
    if !message.is_complete() {
        return Ok(Decision::NeedMore);
    }
    let method = match request.method()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    if method.len() == 3
        && method[0] == b'G'
        && method[1] == b'E'
        && method[2] == b'T'
        && !contained(target)
    {
        Ok(Decision::Refuse)
    } else {
        Ok(Decision::Continue)
    }
}
