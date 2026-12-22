//! Simple File List Executable Rename Guard.
//!
//! CVE-2020-36847 (ext_rename rule, lab fixture delivery shape).
//!
//! refuse .php targets in file-list rename bodies.
//! no_std; no allocator, storage, background work or state.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE, RemediationModule};
use eden_gateway_remediation::native_http_v3::Request;

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

fn eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b.iter()).all(|(x, y)| x.to_ascii_lowercase() == y.to_ascii_lowercase())
}
fn find_ignore_case(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if haystack.len() < needle.len() || needle.is_empty() { return None; }
    let mut i = 0usize;
    while i + needle.len() <= haystack.len() {
        let mut j = 0usize;
        let mut same = true;
        while j < needle.len() {
            if haystack[i + j].to_ascii_lowercase() != needle[j].to_ascii_lowercase() {
                same = false;
                break;
            }
            j += 1;
        }
        if same { return Some(i); }
        i += 1;
    }
    None
}
fn header_value<'a>(hdrs: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let mut i = 0usize;
    while i < hdrs.len() {
        let start = i;
        while i < hdrs.len() && hdrs[i] != b':' && hdrs[i] != b'\r' { i += 1; }
        let found = &hdrs[start..i.min(hdrs.len())];
        if eq_ignore_case(found, name) {
            if i < hdrs.len() && hdrs[i] == b':' { i += 1; }
            while i < hdrs.len() && (hdrs[i] == b' ' || hdrs[i] == b'\t') { i += 1; }
            let vstart = i;
            while i < hdrs.len() && hdrs[i] != b'\r' { i += 1; }
            return Some(&hdrs[vstart..i.min(hdrs.len())]);
        }
        while i + 1 < hdrs.len() && !(hdrs[i] == b'\r' && hdrs[i + 1] == b'\n') { i += 1; }
        i += 2;
    }
    None
}

struct SimpleFileListExecutableRenameGuard;

impl RemediationModule<Request<'_>> for SimpleFileListExecutableRenameGuard {
    fn evaluate(&self, request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
        let _ = edits;
        let _ = match request.header_count() {
            Availability::Ready(count) => count,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        };
        let message = request.message();
        if !message.is_complete() { return Ok(Decision::NeedMore); }
        let head = message.prefix();
        let line_end = head.iter().position(|&b| b == b'\r').unwrap_or(head.len());
        let request_line = &head[..line_end];
        let method_end = request_line.iter().position(|&b| b == b' ').unwrap_or(request_line.len());
        let _method = &request_line[..method_end];
        let target = &request_line[(method_end + 1).min(request_line.len())..];
        let hdrs = &head[(line_end + 2).min(head.len())..];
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
        let _ = body;
        const ROUTE: &[u8] = b"/wp-content/plugins/simple-file-list/rename.php";
        if !prefix_matches(target, ROUTE) { return Ok(Decision::Continue); }
        let needle: [u8; 4] = [b'.', b'p', b'h', b'p'];
        let mut i = 0usize;
        while i + 4 <= body.len() {
            let mut acc: u8 = 0;
            let mut k = 0usize;
            while k < 4 {
                acc = acc.wrapping_add(body[i + k].to_ascii_lowercase() ^ needle[k]);
                k += 1;
            }
            if acc == 0 { return Ok(Decision::Refuse); }
            i += 1;
        }
        Ok(Decision::Continue)
    }
}

pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    SimpleFileListExecutableRenameGuard.evaluate(request, edits)
}

/// Match the full prefix using only in-bounds reads of the original bytes.
fn prefix_matches(bytes: &[u8], prefix: &[u8]) -> bool {
    let Some(head) = bytes.get(..prefix.len()) else {
        return false;
    };
    // Keep the comparison local to the patch's import-free ABI.
    head.iter().zip(prefix).all(|(actual, expected)| core::hint::black_box(*actual) == *expected)
}

#[cfg(test)]
mod tests {
    use super::prefix_matches;

    #[test]
    fn agrees_with_complete_prefix_comparison() {
        let bytes: &[u8] = b"example";
        for prefix in [b"".as_slice(), b"ex", b"example", b"example suffix", b"Example"] {
            assert_eq!(prefix_matches(bytes, prefix), bytes.starts_with(prefix));
        }
    }
}
