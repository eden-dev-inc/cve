//! Gabriel module: CVE-2026-86829 (taskinstance_rule, lab fixture delivery shape).
//!
//! refuse unauthenticated writes, deserialization gadgets, and dag_id mismatches on task-instance routes.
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

struct AirflowXcomDeserializationGuard;

impl RemediationModule<Request<'_>> for AirflowXcomDeserializationGuard {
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
        let on_ti = find_ignore_case(target, b"/taskInstances").is_some();
        let on_xcom = find_ignore_case(target, b"/xcomEntries").is_some();
        if !on_ti && !on_xcom { return Ok(Decision::Continue); }
        let write = eq_ignore_case(_method, b"POST") || eq_ignore_case(_method, b"PATCH")
            || eq_ignore_case(_method, b"DELETE");
        if !write { return Ok(Decision::Continue); }
        if on_ti && (eq_ignore_case(_method, b"PATCH") || eq_ignore_case(_method, b"DELETE")) {
            let path_dag: Option<&[u8]> = {
                let mut pd = None;
                if let Some(p) = find_ignore_case(target, b"/dags/") {
                    let s = (p + 6).min(target.len());
                    let mut e = s;
                    while e < target.len() && target[e] != b'/' && target[e] != b'?'
                        && target[e] != b' ' { e += 1; }
                    if e > s { pd = Some(&target[s..e]); }
                }
                pd
            };
            let body_dag: Option<&[u8]> = {
                let mut bd = None;
                if let Some(p) = find_ignore_case(body, b"dag_id") {
                    let mut i = (p + 6).min(body.len());
                    while i < body.len() && (body[i] == b' ' || body[i] == b':'
                        || body[i] == b'"') { i += 1; }
                    let s = i;
                    while i < body.len() && body[i] != b'"' { i += 1; }
                    if i > s { bd = Some(&body[s..i]); }
                }
                bd
            };
            if let (Some(pd), Some(bd)) = (path_dag, body_dag) {
                let same = pd.len() == bd.len()
                    && pd.iter().zip(bd.iter()).all(|(x, y)| x.to_ascii_lowercase() == y.to_ascii_lowercase());
                if !same { return Ok(Decision::Refuse); }
            }
        }
        if header_value(hdrs, b"authorization").is_none() { return Ok(Decision::Refuse); }
        static GADGETS: [&[u8]; 6] = [b"__import__", b"os.system", b"import_string", b"subprocess", b"rO0AB", b"eval("];
        if GADGETS.iter().any(|g| find_ignore_case(body, g).is_some()) { return Ok(Decision::Refuse); }
        Ok(Decision::Continue)
    }
}

pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    AirflowXcomDeserializationGuard.evaluate(request, edits)
}
