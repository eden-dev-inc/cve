//! php2shell Session Upload Progress Guard.
//!
//! CVE-2026-115560 (mismatched session serializer upload-progress rule).
//!
//! While PHP parses an unauthenticated multipart/form-data request — before
//! the target script runs, and with no `session_start()` anywhere — the
//! session extension's RFC1867 upload-progress callback opens the request's
//! file-backed session (`sess_<SID>`), reads the current session, inserts
//! attacker-influenced upload-progress records built from the multipart field
//! names and filenames, serializes the whole session, and writes it back with
//! a buffered `pwrite()` plus `ftruncate()`. A worker death inside that update
//! (an OOM kill or any fatal signal mid-copy, or between the two syscalls on
//! the post-write-truncate families) leaves a spliced session file: the
//! replacement prefix joined to the retained carrier tail. Both source states
//! are valid; the splice can also be valid with a different meaning, and a
//! later `session_start()` promotes bytes that were inert string data in the
//! carrier into live session records — including serialized objects.
//!
//! The module applies the vendor's own workaround (`session.upload_progress`
//! disabled — "the upload-progress callback returns without opening the
//! Session"; keep upload progress off in every configuration that can write
//! to the affected session store) at the request boundary: it refuses
//! multipart/form-data requests that carry a `PHP_SESSION_UPLOAD_PROGRESS`
//! form part. The callback never runs, so no attacker-controlled session
//! records are written through the upload-progress path and no
//! serializer-mismatch splice can be produced from a request.
//!
//! Detection is boundary-aware: the part name is matched only inside multipart
//! part *header* regions (the `Content-Disposition` headers after each
//! boundary), never in part bodies, so file contents that merely mention the
//! field name do not trip the rule.
//!
//! Stated limits: upload progress is disabled outright for protected routes
//! (an application using the progress data on the same route loses that
//! feature — the identical trade-off of the vendor mitigation); non-multipart
//! requests and multipart requests without the progress field are unaffected.
//! The module does not inspect the save handler's on-disk behavior; the
//! interrupted-write primitive itself is a PHP/kernel property and requires
//! the PHP fixed release or the vendor's EOL mitigation branch.
//!
//! no_std; no allocator, storage, background work or state.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE, RemediationModule};
use eden_gateway_remediation::native_http_v3::Request;

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

/// The form field name that arms the RFC1867 upload-progress callback.
const PROGRESS_FIELD: &[u8] = b"PHP_SESSION_UPLOAD_PROGRESS";

fn lower(b: u8) -> u8 {
    if b.is_ascii_uppercase() { b + 32 } else { b }
}

/// Case-insensitive substring search (ASCII). Returns the match start.
fn find_ci(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    'outer: for i in 0..=(hay.len() - needle.len()) {
        for (j, nb) in needle.iter().enumerate() {
            if lower(hay[i + j]) != lower(*nb) {
                continue 'outer;
            }
        }
        return Some(i);
    }
    None
}

/// Byte-wise equality at an offset (no slice compare: the closed profile
/// rejects bcmp imports).
fn eq_at(hay: &[u8], at: usize, needle: &[u8]) -> bool {
    if at > hay.len() || hay.len() - at < needle.len() {
        return false;
    }
    for (j, nb) in needle.iter().enumerate() {
        if hay[at + j] != *nb {
            return false;
        }
    }
    true
}

/// Case-sensitive substring search. Returns the match start.
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    for i in 0..=(hay.len() - needle.len()) {
        if eq_at(hay, i, needle) {
            return Some(i);
        }
    }
    None
}

/// Extract the multipart boundary from a Content-Type header value.
/// `multipart/form-data; boundary=X` — X may be quoted.
fn boundary_of(ct: &[u8]) -> Option<&[u8]> {
    let at = find_ci(ct, b"boundary=")?;
    let mut rest = &ct[at + b"boundary=".len()..];
    if rest.first() == Some(&b'"') {
        rest = &rest[1..];
        let end = rest.iter().position(|&b| b == b'"')?;
        Some(&rest[..end])
    } else {
        let end = rest
            .iter()
            .position(|&b| b == b';' || b == b'\r' || b == b'\n' || b == b' ')
            .unwrap_or(rest.len());
        Some(&rest[..end])
    }
}

/// Does a part header region (the `Content-Disposition` etc. headers after a
/// boundary) declare a form field named `PHP_SESSION_UPLOAD_PROGRESS`?
fn part_header_has_progress(region: &[u8]) -> bool {
    let mut from = 0usize;
    while let Some(rel) = find_ci(&region[from..], b"name=") {
        let at = from + rel;
        let mut v = at + b"name=".len();
        if region.get(v) == Some(&b'"') || region.get(v) == Some(&b'\'') {
            v += 1;
        }
        if region[v..].len() < PROGRESS_FIELD.len() {
            return false;
        }
        if eq_at(region, v, PROGRESS_FIELD) {
            // Require a real field-name terminator: quote, CR, LF, ; or =
            let after = region.get(v + PROGRESS_FIELD.len()).copied();
            return matches!(
                after,
                None | Some(b'"') | Some(b'\'') | Some(b'\r') | Some(b'\n') | Some(b';') | Some(b'=')
            );
        }
        from = at + b"name=".len();
    }
    false
}

/// Scan a multipart body for any part whose header names the progress field.
fn multipart_carries_progress(body: &[u8], boundary: &[u8]) -> bool {
    let sep_prefix = b"--";
    let mut from = 0usize;
    while let Some(rel) = find(&body[from..], boundary) {
        let b_at = from + rel;
        // require the RFC 2046 dashes before the boundary (the first part
        // starts at byte 0 with no preceding bytes)
        let dashed = b_at == 0
            || (b_at >= sep_prefix.len() && eq_at(body, b_at - sep_prefix.len(), sep_prefix));
        let part = b_at + boundary.len();
        let headers_end = match find(&body[part..], b"\r\n\r\n") {
            Some(rel) => part + rel,
            None => match find(&body[part..], b"\n\n") {
                Some(rel) => part + rel,
                None => body.len(),
            },
        };
        if dashed && part_header_has_progress(&body[part..headers_end]) {
            return true;
        }
        from = b_at + boundary.len();
    }
    false
}

fn request_is_multipart_with_progress(head: &[u8], body: &[u8]) -> bool {
    // Request line first; headers follow. Find the Content-Type header value.
    let ct_at = match find_ci(head, b"content-type:") {
        Some(at) => at + b"content-type:".len(),
        None => return false,
    };
    let ct_end = head[ct_at..]
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .map(|rel| ct_at + rel)
        .unwrap_or(head.len());
    let ct = &head[ct_at..ct_end];
    if find_ci(ct, b"multipart/form-data").is_none() {
        return false;
    }
    let boundary = match boundary_of(ct) {
        Some(b) => b,
        None => return false,
    };
    multipart_carries_progress(body, boundary)
}

struct Php2ShellSessionUploadProgressGuard;

impl RemediationModule<Request<'_>> for Php2ShellSessionUploadProgressGuard {
    fn evaluate(&self, request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
        let _ = edits;
        let _ = match request.header_count() {
            Availability::Ready(count) => count,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        };
        let message = request.message();
        if !message.is_complete() {
            return Ok(Decision::NeedMore);
        }
        let head = message.prefix();
        let body_range = match request.body_range() {
            Availability::Ready(range) => range,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        };
        let body = match message.bytes(body_range)? {
            Availability::Ready(bytes) => bytes,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        };
        // The RFC1867 callback is armed by a multipart form part carrying the
        // progress field name. Refuse that request shape; the vendor's EOL
        // mitigation disables the same callback server-side.
        if request_is_multipart_with_progress(head, body) {
            return Ok(Decision::Refuse);
        }
        Ok(Decision::Continue)
    }
}

pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    Php2ShellSessionUploadProgressGuard.evaluate(request, edits)
}