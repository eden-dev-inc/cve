//! Pause selected default Active Storage routes while administrators update Rails.
//!
//! This checks canonical HTTP/1 origin-form targets on a dedicated listener.
//! It cannot inspect image content, signed URLs, jobs or storage traffic.

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// Each request is independent.
pub const STATE_BYTES: u32 = 0;
/// This module can wait for input or make a final request decision.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// The module reads the method and target. It needs no body or extra headers.
pub const REQUIRED_INPUTS: u64 = 0;

/// Remove an exact literal without allocating or calling an external comparison routine.
#[inline(never)]
fn consume<'a>(input: &'a [u8], text: &[u8]) -> Option<&'a [u8]> {
    if input.len() < text.len() {
        return None;
    }
    let mut i = 0;
    while i < text.len() {
        if input[i] != text[i] {
            return None;
        }
        i += 1;
    }
    Some(&input[i..])
}

/// Recognize the creation endpoint, including one optional format extension.
fn direct_upload(tail: &[u8]) -> bool {
    match consume(tail, b"direct_uploads") {
        Some([]) => true,
        Some([b'.', format @ ..]) => {
            !format.is_empty() && !format.contains(&b'/') && !format.contains(&b'.')
        }
        _ => false,
    }
}

/// Both named and unqualified representation routes end in two identifiers
/// and a file name. A file name may itself contain a slash.
fn representation(tail: &[u8]) -> bool {
    let Some(rest) = consume(tail, b"representations/") else {
        return false;
    };
    let ids = consume(rest, b"redirect/")
        .or_else(|| consume(rest, b"proxy/"))
        .unwrap_or(rest);
    let mut fields = ids.splitn(3, |b| *b == b'/');
    fields.next().is_some_and(|id| !id.is_empty())
        && fields.next().is_some_and(|key| !key.is_empty())
        && fields.next().is_some_and(|name| !name.is_empty() && name[0] != b'/')
}

/// Match the standard mount point exactly. The application must receive
/// the same canonical method and path as this listener.
fn paused(method: &[u8], target: &[u8]) -> bool {
    let Some(rest) = consume(target, b"/rails/active_storage/") else {
        return false;
    };
    let path = rest.split(|b| *b == b'?').next().unwrap_or_default();
    let tail = path.strip_suffix(b"/").unwrap_or(path);
    match method {
        b"POST" => direct_upload(tail),
        b"PUT" => consume(tail, b"disk/")
            .is_some_and(|token| !token.is_empty() && !token.contains(&b'/')),
        b"GET" | b"HEAD" => representation(tail),
        _ => false,
    }
}

/// Refuse the paused operations without editing or decoding any image bytes.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let method = match request.method()? {
        Availability::Ready(value) => value,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let target = match request.target()? {
        Availability::Ready(value) => value,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if paused(method, target) {
        Ok(Decision::Refuse)
    } else {
        Ok(Decision::Continue)
    }
}
