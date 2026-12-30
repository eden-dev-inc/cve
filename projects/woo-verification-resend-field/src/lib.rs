// SPDX-License-Identifier: MIT
use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// Each decision depends only on this request.
pub const STATE_BYTES: u32 = 0;
/// Wait for the head, then decide without rewriting the request.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// No body decoder is needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Check complete, canonical parameter names before any value is read.
fn has_key(target: &[u8], key: &[u8]) -> bool {
    let mut pos = 0;
    while pos < target.len() && target[pos] != b'?' {
        pos += 1;
    }
    while pos < target.len() {
        pos += 1;
        let mut i = 0;
        while i < key.len() && pos < target.len() && target[pos] == key[i] {
            pos += 1;
            i += 1;
        }
        if i == key.len() && (pos == target.len() || target[pos] == b'=' || target[pos] == b'&') {
            return true;
        }
        while pos < target.len() && target[pos] != b'&' {
            pos += 1;
        }
    }
    false
}

/// Suspend verification resend links on the designated storefront.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    match request.target()? {
        Availability::Ready(target) if has_key(target, b"cev_redirect_limit_resend") => {
            Ok(Decision::Refuse)
        }
        Availability::Ready(_) => Ok(Decision::Continue),
        Availability::NeedMore => Ok(Decision::NeedMore),
        Availability::Unavailable => Ok(Decision::Refuse),
    }
}
