//! Zyxel GS1900 CGI Request Guard.
//!
//! CVE-2026-7273 checks the encoded length of each query value and form value.
//! The configured route uses a literal prefix match. This callback does
//! no decoding and never counts the HTTP version as part of a value.

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

const ROUTE: &[u8] = b"/cgi-bin/";
const MAX_VALUE_BYTES: usize = 256;

/// Keep the byte comparison inside the module. The runtime does not provide libc.
fn in_scope(path: &[u8]) -> bool {
    path.len() >= ROUTE.len()
        && path
            .iter()
            .zip(ROUTE)
            .all(|(x, y)| core::hint::black_box(*x) == *y)
}

fn oversized(fields: &[u8]) -> bool {
    fields.split(|&b| b == b'&').any(|field| {
        field
            .iter()
            .position(|&b| b == b'=')
            .is_some_and(|eq| field.len() - eq - 1 > MAX_VALUE_BYTES)
    })
}

/// Check only complete messages using the request target supplied by the HTTP/1 SDK.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let message = request.message();
    if !message.is_complete() {
        return Ok(Decision::NeedMore);
    }
    let target = match request.target()? {
        Availability::Ready(target) => target,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    let mut parts = target.splitn(2, |&b| b == b'?');
    if !in_scope(parts.next().unwrap_or_default()) {
        return Ok(Decision::Continue);
    }
    if parts.next().is_some_and(oversized) {
        return Ok(Decision::Refuse);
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
    if oversized(body) {
        return Ok(Decision::Refuse);
    }

    Ok(Decision::Continue)
}
