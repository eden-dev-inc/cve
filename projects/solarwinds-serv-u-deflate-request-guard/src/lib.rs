//! SolarWinds Serv-U Deflate Request Guard (CVE-2026-28318).
//!
//! Refuse deflate-encoded POST requests.
//! This policy never decompresses data or inspects the decoded payload.

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

/// A field may contain several codings. Match whole tokens only.
fn limited_encoding(value: &[u8]) -> bool {
    value.split(|byte| *byte == b',').any(|item| {
        let coding = item.trim_ascii();
        coding.eq_ignore_ascii_case(b"deflate")
    })
}

/// Use the original request method and the parsed HTTP header fields.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    match request.method()? {
        Availability::Ready(b"POST") => {}
        Availability::Ready(_) => return Ok(Decision::Continue),
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    }
    let count = match request.header_count() {
        Availability::Ready(count) => count,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    for index in 0..count {
        match request.header(index)? {
            Availability::Ready(Some((name, value))) => {
                if name.eq_ignore_ascii_case(b"content-encoding") && limited_encoding(value) {
                    return Ok(Decision::Refuse);
                }
            }
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Ready(None) | Availability::Unavailable => return Err(Failure),
        }
    }
    Ok(Decision::Continue)
}
