//! aiohttp Concatenated Stream Guard (CVE-2026-128131).
//!
//! Limit Brotli, gzip and deflate request bodies to 4,096 encoded bytes.
//! This policy never decompresses data or inspects the decoded payload.

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

const MAX_ENCODED_BYTES: u32 = 4096;

/// A field may contain several codings. Match whole tokens only.
fn limited_encoding(value: &[u8]) -> bool {
    value.split(|byte| *byte == b',').any(|item| {
        let coding = item.trim_ascii();
        coding.eq_ignore_ascii_case(b"br") || coding.eq_ignore_ascii_case(b"gzip") || coding.eq_ignore_ascii_case(b"deflate")
    })
}

/// Read the original body range and only the headers indexed by the HTTP parser.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    if !request.message().is_complete() {
        return Ok(Decision::NeedMore);
    }
    let range = match request.body_range() {
        Availability::Ready(range) => range,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    let size = range.end.checked_sub(range.start).ok_or(Failure)?;
    if size <= MAX_ENCODED_BYTES {
        return Ok(Decision::Continue);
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
