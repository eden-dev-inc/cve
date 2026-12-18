//! CVE-2026-129015. Guard ReviewX review uploads against SVG declarations.
//! The profile uses UTF-8 XML and CRLF-delimited multipart/form-data.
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

/// Fold only ASCII letters, preserving all other bytes.
fn lower(byte: u8) -> u8 {
    if byte >= b'A' && byte <= b'Z' {
        byte + 32
    } else {
        byte
    }
}

/// Compare a fixed lowercase token against an original byte span.
fn token<const N: usize>(bytes: &[u8], at: usize, expected: [u8; N]) -> bool {
    if at > bytes.len() || bytes.len() - at < N {
        return false;
    }
    let mut i = 0;
    while i < N {
        if lower(bytes[at + i]) != expected[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Decode one ASCII hex digit for the compatibility check.
fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Retain the historical one-pass check for percent-encoded declarations.
/// An encoded comment delimiter never opens a comment in the raw XML.
fn decoded(bytes: &[u8], at: usize) -> (u8, usize) {
    if bytes[at] == b'%' && bytes.len() - at >= 3 {
        if let (Some(high), Some(low)) = (hex(bytes[at + 1]), hex(bytes[at + 2])) {
            return ((high << 4) | low, at + 3);
        }
    }
    (bytes[at], at + 1)
}

/// Match a declaration keyword in an SVG, including mixed encoded spellings.
fn declaration<const N: usize>(bytes: &[u8], start: usize, word: [u8; N]) -> bool {
    let mut i = 0;
    let mut at = start;
    let mut same = true;
    while same && at < bytes.len() && i < N {
        let (byte, end) = decoded(bytes, at);
        same = lower(byte) == word[i];
        at = end;
        i += 1;
    }
    same && i == N
}

/// Keep literal comments separate from processing instructions and character
/// data. A double dash within a comment must be its closing delimiter.
fn safe_svg(bytes: &[u8]) -> bool {
    let mut at = 0;
    let mut comment = false;
    let mut instruction = false;
    let mut cdata = false;
    let mut valid = true;
    while valid && at < bytes.len() {
        if bytes[at] == 0 {
            valid = false;
        } else if instruction {
            if token(bytes, at, [b'?', b'>']) {
                instruction = false;
                at += 2;
            } else {
                at += 1;
            }
        } else if cdata {
            if token(bytes, at, [b']', b']', b'>']) {
                cdata = false;
                at += 3;
            } else {
                at += 1;
            }
        } else if comment {
            if token(bytes, at, [b'-', b'-']) {
                valid = token(bytes, at, [b'-', b'-', b'>']);
                comment = false;
                at += 3;
            } else {
                at += 1;
            }
        } else if token(bytes, at, [b'<', b'!', b'-', b'-']) {
            comment = true;
            at += 4;
        } else if token(bytes, at, [b'<', b'?']) {
            instruction = true;
            at += 2;
        } else if token(
            bytes,
            at,
            [b'<', b'!', b'[', b'c', b'd', b'a', b't', b'a', b'['],
        ) {
            cdata = true;
            at += 9;
        } else if bytes[at] == b'<' || bytes[at] == b'%' {
            valid = !declaration(
                bytes,
                at,
                [b'<', b'!', b'd', b'o', b'c', b't', b'y', b'p', b'e'],
            ) && !declaration(bytes, at, [b'<', b'!', b'e', b'n', b't', b'i', b't', b'y']);
            at += 1;
        } else {
            at += 1;
        }
    }
    valid && !comment && !instruction && !cdata
}

/// Skip horizontal whitespace surrounding header parameters.
fn skip_space(bytes: &[u8], start: usize) -> usize {
    let mut at = start;
    while at < bytes.len() && (bytes[at] == b' ' || bytes[at] == b'\t') {
        at += 1;
    }
    at
}

/// Exclude optional trailing whitespace from an unquoted token.
fn trim_end(bytes: &[u8], start: usize, end: usize) -> usize {
    let mut at = end;
    while at > start && (bytes[at - 1] == b' ' || bytes[at - 1] == b'\t') {
        at -= 1;
    }
    at
}

/// Find an original byte or stop at the end of this view.
fn find(bytes: &[u8], start: usize, byte: u8) -> usize {
    let mut at = start;
    while at < bytes.len() && bytes[at] != byte {
        at += 1;
    }
    at
}

/// Match a complete media type before its parameters.
fn media<const N: usize>(value: &[u8], expected: [u8; N]) -> bool {
    let start = skip_space(value, 0);
    let end = trim_end(value, start, find(value, start, b';'));
    end - start == N && token(value, start, expected)
}

/// Read a quoted or bare parameter, returning its content span and next
/// separator. The supported profile uses simple unescaped quoted strings.
fn value_span(bytes: &[u8], start: usize) -> Option<(usize, usize, usize)> {
    let at = skip_space(bytes, start);
    if at == bytes.len() {
        return None;
    }
    if bytes[at] == b'"' {
        let end = find(bytes, at + 1, b'"');
        if end == bytes.len() || find(&bytes[at + 1..end], 0, b'\\') < end - at - 1 {
            return None;
        }
        let next = skip_space(bytes, end + 1);
        if next < bytes.len() && bytes[next] != b';' {
            return None;
        }
        Some((at + 1, end, next))
    } else {
        let next = find(bytes, at, b';');
        let end = trim_end(bytes, at, next);
        if end == at {
            None
        } else {
            Some((at, end, next))
        }
    }
}

/// Select one exact boundary or filename parameter. A zero span means absent.
/// Duplicate parameters and extended filenames are outside this profile.
fn parameter(value: &[u8], boundary: bool) -> Option<(usize, usize)> {
    let mut at = find(value, 0, b';');
    let mut start = 0;
    let mut end = 0;
    let mut valid = true;
    while valid && at < value.len() {
        let name = skip_space(value, at + 1);
        let equals = find(value, name, b'=');
        let key_end = trim_end(value, name, equals);
        if equals == value.len()
            || name == key_end
            || find(&value[name..key_end], 0, b';') < key_end - name
        {
            valid = false;
        } else {
            let wanted = if boundary {
                key_end - name == 8
                    && token(
                        value,
                        name,
                        [b'b', b'o', b'u', b'n', b'd', b'a', b'r', b'y'],
                    )
            } else {
                key_end - name == 8
                    && token(
                        value,
                        name,
                        [b'f', b'i', b'l', b'e', b'n', b'a', b'm', b'e'],
                    )
            };
            if !boundary
                && key_end - name > 8
                && token(
                    value,
                    name,
                    [b'f', b'i', b'l', b'e', b'n', b'a', b'm', b'e', b'*'],
                )
            {
                valid = false;
            }
            match value_span(value, equals + 1) {
                None => valid = false,
                Some((left, right, next)) => {
                    if wanted {
                        if start != 0 {
                            valid = false;
                        }
                        start = left;
                        end = right;
                    }
                    at = next;
                }
            }
        }
    }
    if valid { Some((start, end)) } else { None }
}

/// Read one part's headers through its blank line. Classify only the MIME
/// type and the final extension of this part's own filename.
fn part_headers(body: &[u8], start: usize) -> Option<(usize, bool)> {
    let mut at = start;
    let mut disposition = false;
    let mut typed = false;
    let mut svg = false;
    let mut valid = true;
    while valid && at < body.len() && !token(body, at, [b'\r', b'\n']) {
        let end = find(body, at, b'\r');
        let colon = find(&body[at..end], 0, b':');
        if !token(body, end, [b'\r', b'\n']) || colon == 0 || colon == end - at {
            valid = false;
        } else {
            let value = &body[at + colon + 1..end];
            if colon == 19
                && token(
                    body,
                    at,
                    [
                        b'c', b'o', b'n', b't', b'e', b'n', b't', b'-', b'd', b'i', b's', b'p',
                        b'o', b's', b'i', b't', b'i', b'o', b'n',
                    ],
                )
            {
                if disposition {
                    valid = false;
                }
                disposition = true;
                match parameter(value, false) {
                    None => valid = false,
                    Some((left, right)) => {
                        if right - left >= 4 && token(value, right - 4, [b'.', b's', b'v', b'g']) {
                            svg = true;
                        }
                    }
                }
            } else if colon == 12
                && token(
                    body,
                    at,
                    [
                        b'c', b'o', b'n', b't', b'e', b'n', b't', b'-', b't', b'y', b'p', b'e',
                    ],
                )
            {
                if typed {
                    valid = false;
                }
                typed = true;
                if media(
                    value,
                    [
                        b'i', b'm', b'a', b'g', b'e', b'/', b's', b'v', b'g', b'+', b'x', b'm',
                        b'l',
                    ],
                ) {
                    svg = true;
                }
            }
            at = end + 2;
        }
    }
    if valid && disposition && token(body, at, [b'\r', b'\n']) {
        Some((at + 2, svg))
    } else {
        None
    }
}

/// Match the case-sensitive MIME boundary only at an actual delimiter line.
fn delimiter(body: &[u8], at: usize, boundary: &[u8]) -> bool {
    if !token(body, at, [b'-', b'-']) || body.len() - at - 2 < boundary.len() {
        return false;
    }
    let mut i = 0;
    while i < boundary.len() {
        if body[at + 2 + i] != boundary[i] {
            return false;
        }
        i += 1;
    }
    let end = at + 2 + boundary.len();
    token(body, end, [b'\r', b'\n']) || token(body, end, [b'-', b'-'])
}

/// Find the CRLF preceding the next delimiter, ignoring bare token text.
fn part_end(body: &[u8], start: usize, boundary: &[u8]) -> usize {
    let mut at = start;
    while at < body.len() && !(token(body, at, [b'\r', b'\n']) && delimiter(body, at + 2, boundary))
    {
        at += 1;
    }
    at
}

/// Walk each field independently and require a closing delimiter.
fn multipart(body: &[u8], boundary: &[u8]) -> bool {
    if boundary.len() == 0 || boundary.len() > 70 || !delimiter(body, 0, boundary) {
        return false;
    }
    let mut at = 2 + boundary.len();
    let mut valid = true;
    while valid && token(body, at, [b'\r', b'\n']) {
        match part_headers(body, at + 2) {
            None => valid = false,
            Some((start, svg)) => {
                let end = part_end(body, start, boundary);
                if end == body.len() || (svg && !safe_svg(&body[start..end])) {
                    valid = false;
                } else {
                    at = end + 4 + boundary.len();
                }
            }
        }
    }
    valid
        && token(body, at, [b'-', b'-'])
        && (at + 2 == body.len() || (at + 4 == body.len() && token(body, at + 2, [b'\r', b'\n'])))
}

/// Unrelated media pass untouched. A form submission needs a single usable boundary.
fn allowed(body: &[u8], value: &[u8]) -> bool {
    if !media(
        value,
        [
            b'm', b'u', b'l', b't', b'i', b'p', b'a', b'r', b't', b'/', b'f', b'o', b'r', b'm',
            b'-', b'd', b'a', b't', b'a',
        ],
    ) {
        return true;
    }
    match parameter(value, true) {
        Some((left, right)) => multipart(body, &value[left..right]),
        None => false,
    }
}

/// Inspect only the original head ending at the SDK's validated body offset.
/// The request line and body can contain unrelated parameter-like text.
fn check_form(head: &[u8], body: &[u8], count: u32) -> bool {
    let line = find(head, 0, b'\r');
    if !token(head, line, [b'\r', b'\n']) {
        return false;
    }
    let mut at = line + 2;
    let mut index = 0;
    let mut valid = true;
    let mut typed = false;
    while valid && index < count && at < head.len() {
        let end = find(head, at, b'\r');
        let colon = find(&head[at..end], 0, b':');
        if !token(head, end, [b'\r', b'\n']) || colon == 0 || colon == end - at {
            valid = false;
        } else {
            if colon == 12
                && token(
                    head,
                    at,
                    [
                        b'c', b'o', b'n', b't', b'e', b'n', b't', b'-', b't', b'y', b'p', b'e',
                    ],
                )
            {
                valid = !typed && allowed(body, &head[at + colon + 1..end]);
                typed = true;
            }
            at = end + 2;
            index += 1;
        }
    }
    valid && index == count && at + 2 == head.len() && token(head, at, [b'\r', b'\n'])
}

/// Inspect the original review submission only after the entire frame arrives.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let count = match request.header_count() {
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
    if method.len() != 4
        || method[0] != b'P'
        || method[1] != b'O'
        || method[2] != b'S'
        || method[3] != b'T'
        || !token(
            target,
            0,
            [
                b'/', b'w', b'p', b'-', b'j', b's', b'o', b'n', b'/', b'r', b'e', b'v', b'i', b'e',
                b'w', b'x', b'/', b'a', b'p', b'i', b'/', b'v', b'1', b'/', b's', b't', b'o', b'r',
                b'e', b'f', b'r', b'o', b'n', b't', b'/', b'r', b'e', b'v', b'i', b'e', b'w', b's',
            ],
        )
        || (target.len() > 42 && target[42] != b'?' && target[42] != b'/')
    {
        return Ok(Decision::Continue);
    }
    let range = match request.body_range() {
        Availability::Ready(range) => range,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    let body = match message.bytes(range)? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    let head_end = range.start as usize;
    let frame = message.prefix();
    if head_end > frame.len() {
        return Err(Failure);
    }
    if check_form(&frame[..head_end], body, count) {
        Ok(Decision::Continue)
    } else {
        Ok(Decision::Refuse)
    }
}
