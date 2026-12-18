//! Cisco SD-WAN Manager fixture guard for CVE-2026-76504.
//!
//! The deployment selects POST on `/api/devices/config`. The callback also
//! covers PUT on that endpoint when selected. It checks for one nonblank
//! `x-cisco-session` header. The application must authenticate its value.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};
use eden_gateway_remediation::native_http_v3::Request;

/// No state persists between invocations.
pub const STATE_BYTES: u32 = 0;
/// The guard can continue, refuse or await more original input.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the standard request views are required.
pub const REQUIRED_INPUTS: u64 = 0;

/// Reject ambiguous bytes and empty or relative path segments.
fn segment_end(target: &[u8], start: usize) -> Option<usize> {
    let mut end = start;
    while end < target.len() && target[end] != b'/' && target[end] != b'?' {
        let byte = target[end];
        if byte <= b' ' || byte >= 127 || byte == b'%' || byte == b'\\' || byte == b'#' || byte == b';' {
            return None;
        }
        end += 1;
    }
    if end == start
        || (end - start == 1 && target[start] == b'.')
        || (end - start == 2 && target[start] == b'.' && target[start + 1] == b'.')
    {
        return None;
    }
    Some(end)
}

/// Return the canonical path length before the query. Match the gateway's
/// single trailing slash rule and reject ambiguous path spellings.
fn path_length(target: &[u8]) -> Option<usize> {
    if target.len() == 0 || target[0] != b'/' {
        return None;
    }
    let mut end = 1;
    while end < target.len() && target[end] != b'?' {
        end = match segment_end(target, end) {
            Some(next) => next,
            None => return None,
        };
        if end < target.len() && target[end] == b'/' {
            end += 1;
        }
    }
    if end > 1 && target[end - 1] == b'/' {
        end -= 1;
    }
    Some(end)
}

/// Select the exact `/api/devices/config` operation without matching descendants.
fn selected_path(target: &[u8], end: usize) -> bool {
    let expected = [
        b'/', b'a', b'p', b'i', b'/', b'd', b'e', b'v', b'i', b'c', b'e', b's', b'/', b'c', b'o', b'n', b'f', b'i', b'g',
    ];
    if end != expected.len() || end > target.len() {
        return false;
    }
    let mut i = 0;
    while i < end {
        if target[i] != expected[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Match a complete `x-cisco-session` field name with ASCII case folding.
fn binding_name(name: &[u8]) -> bool {
    let expected = [
        b'x', b'-', b'c', b'i', b's', b'c', b'o', b'-', b's', b'e', b's', b's', b'i', b'o', b'n',
    ];
    if name.len() != expected.len() {
        return false;
    }
    let mut i = 0;
    while i < name.len() {
        let mut byte = name[i];
        if byte >= b'A' && byte <= b'Z' {
            byte += 32;
        }
        if byte != expected[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Optional whitespace alone does not supply a binding.
fn nonblank(value: &[u8]) -> bool {
    let mut i = 0;
    while i < value.len() {
        if value[i] != b' ' && value[i] != b'\t' {
            return true;
        }
        i += 1;
    }
    false
}

/// Select only POST and PUT using the SDK's original method token.
fn write_method(method: &[u8]) -> bool {
    if method.len() == 4 {
        method[0] == b'P' && method[1] == b'O' && method[2] == b'S' && method[3] == b'T'
    } else {
        method.len() == 3 && method[0] == b'P' && method[1] == b'U' && method[2] == b'T'
    }
}

/// Locate a full CRLF delimiter within the SDK-qualified head.
fn line_end(head: &[u8], start: usize) -> Result<usize, Failure> {
    let mut i = start;
    while i < head.len() {
        if head[i] == b'\r' {
            if i + 1 < head.len() && head[i + 1] == b'\n' {
                return Ok(i);
            }
            return Err(Failure);
        }
        if head[i] == b'\n' {
            return Err(Failure);
        }
        i += 1;
    }
    Err(Failure)
}

/// Return the colon following a nonempty name on one complete line.
fn field_separator(head: &[u8], start: usize, stop: usize) -> Result<usize, Failure> {
    let mut colon = start;
    while colon < stop && head[colon] != b':' {
        if head[colon] <= b' ' || head[colon] >= 127 {
            return Err(Failure);
        }
        colon += 1;
    }
    if colon == start || colon == stop {
        return Err(Failure);
    }
    Ok(colon)
}

/// Walk each complete field once. The name and the value both come from
/// the same original line, excluding its trailing CRLF.
fn binding_field(head: &[u8], start: usize) -> Result<(usize, bool, bool), Failure> {
    let stop = line_end(head, start)?;
    let colon = field_separator(head, start, stop)?;
    if binding_name(&head[start..colon]) {
        Ok((stop + 2, true, nonblank(&head[colon + 1..stop])))
    } else {
        Ok((stop + 2, false, false))
    }
}

/// Require exactly one nonblank binding within the SDK's original head.
fn check_binding(head: &[u8], count: u32) -> Result<Decision, Failure> {
    let mut start = line_end(head, 0)? + 2;
    let mut index = 0;
    let mut found = false;
    loop {
        if index == count {
            if head.len() - start != 2 || head[start] != b'\r' || head[start + 1] != b'\n' {
                break Err(Failure);
            }
            break Ok(if found { Decision::Continue } else { Decision::Refuse });
        }
        match binding_field(head, start) {
            Ok((next, matched, present)) => {
                if matched && (found || !present) {
                    break Ok(Decision::Refuse);
                }
                found |= matched;
                start = next;
            }
            Err(_) => break Err(Failure),
        }
        index += 1;
    }
}

/// Require one binding on the selected write. Preserve the original body
/// readiness checks and consult only SDK-qualified header fields.
pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let _ = edits;
    let count = match request.header_count() {
        Availability::Ready(count) => count,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    let message = request.message();
    if !message.is_complete() {
        return Ok(Decision::NeedMore);
    }
    let body_range = match request.body_range() {
        Availability::Ready(range) => range,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    match message.bytes(body_range)? {
        Availability::Ready(_) => (),
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    }

    let method = match request.method()? {
        Availability::Ready(method) => method,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    if !write_method(method) {
        return Ok(Decision::Continue);
    }
    let target = match request.target()? {
        Availability::Ready(target) => target,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    let end = match path_length(target) {
        Some(end) => end,
        None => return Ok(Decision::Refuse),
    };
    if !selected_path(target, end) {
        return Ok(Decision::Continue);
    }

    let prefix = message.prefix();
    let body_start = body_range.start as usize;
    if body_start > prefix.len() {
        return Err(Failure);
    }
    check_binding(&prefix[..body_start], count)
}
