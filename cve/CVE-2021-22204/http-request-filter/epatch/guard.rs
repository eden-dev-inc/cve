//! CVE-2021-22204. Inspect raw, single-page DjVu uploads on POST /upload.
//! The image bytes are opaque. Only top-level chunk headers determine policy.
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

/// Compare exactly one identifier without scanning the rest of the body.
fn token<const N: usize>(bytes: &[u8], at: usize, expected: [u8; N]) -> bool {
    if at > bytes.len() || bytes.len() - at < N {
        return false;
    }
    let mut i = 0;
    while i < N {
        if bytes[at + i] != expected[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Read a big-endian length after the caller has checked the four-byte extent.
fn length(bytes: &[u8], at: usize) -> usize {
    ((bytes[at] as usize) << 24)
        | ((bytes[at + 1] as usize) << 16)
        | ((bytes[at + 2] as usize) << 8)
        | bytes[at + 3] as usize
}

/// A complete FORM includes its type and every chunk's even-byte padding.
fn allowed(body: &[u8]) -> bool {
    if !token(body, 0, [b'A', b'T', b'&', b'T', b'F', b'O', b'R', b'M']) {
        return true;
    }
    if body.len() < 16 || length(body, 8) != body.len() - 12 {
        return false;
    }
    // A different form type or a nested FORM needs a different parser.
    if !token(body, 12, [b'D', b'J', b'V', b'U']) {
        return false;
    }

    let mut at = 16;
    while at < body.len() {
        if body.len() - at < 8 {
            return false;
        }
        if token(body, at, [b'A', b'N', b'T', b'a'])
            || token(body, at, [b'A', b'N', b'T', b'z'])
            || token(body, at, [b'F', b'O', b'R', b'M'])
        {
            return false;
        }
        let size = length(body, at + 4);
        at += 8;
        if size > body.len() - at {
            return false;
        }
        at += size;
        if size & 1 != 0 {
            if at == body.len() {
                return false;
            }
            at += 1;
        }
    }
    true
}

/// Wait for the full frame, then apply the upload policy without changing bytes.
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
    if method.len() != 4
        || !token(method, 0, [b'P', b'O', b'S', b'T'])
        || !token(target, 0, [b'/', b'u', b'p', b'l', b'o', b'a', b'd'])
        || (target.len() > 7 && target[7] != b'?')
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
    if allowed(body) {
        Ok(Decision::Continue)
    } else {
        Ok(Decision::Refuse)
    }
}
