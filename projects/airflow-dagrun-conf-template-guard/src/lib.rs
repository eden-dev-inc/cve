//! Airflow DAG runs on HTTP/1 (CVE-2026-42252).
//! Allow semicolons in a single top-level JSON note on the Airflow v1 DAG run collection. Other fields retain the body-wide checks. Verify the trigger route and workflow before use.

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

fn exact(bytes: &[u8], expected: &[u8]) -> bool {
    bytes.len() == expected.len()
        && bytes.iter().zip(expected).all(|(&a, &b)| core::hint::black_box(a) == b)
}

fn run_collection(target: &[u8]) -> bool {
    let path = target.split(|&c| c == b'?').next().unwrap_or_default();
    let mut parts = path.split(|&c| c == b'/');
    [b"".as_slice(), b"api", b"v1", b"dags"]
        .iter()
        .all(|part| parts.next().is_some_and(|s| exact(s, part)))
        && parts.next().is_some_and(|id| !id.is_empty() && id.iter().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-')
        }))
        && parts.next().is_some_and(|s| exact(s, b"dagRuns"))
        && parts.next().is_none()
}

/// Locate a single literal note key in the outer object. Scan quoted strings
/// as units so punctuation in nested settings remains subject to the rule.
/// A missing or ambiguous span keeps the original body-wide restriction.
/// The application still validates the JSON syntax and DAG parameters.
fn note_span(body: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    let mut depth = 0usize;
    let mut previous = 0u8;
    let mut note = None;
    let mut waiting = false;
    while i < body.len() {
        let token = body[i];
        i += 1;
        if token.is_ascii_whitespace() {
            continue;
        }
        if depth == 0 && (previous != 0 || token != b'{') {
            return None;
        }
        if waiting && token != b'"' && token != b':' {
            return None;
        }
        match token {
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth = depth.checked_sub(1)?,
            b'"' => {
                let start = i;
                while *body.get(i)? != b'"' {
                    if body[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                if depth == 1 && matches!(previous, b'{' | b',') {
                    let key = &body[start..i];
                    if key.contains(&b'\\') {
                        return None;
                    }
                    if exact(key, b"note") {
                        if note.is_some() {
                            return None;
                        }
                        waiting = true;
                    }
                } else if waiting {
                    if previous != b':' {
                        return None;
                    }
                    note = Some((start, i));
                    waiting = false;
                }
                i += 1;
            }
            _ => {}
        }
        previous = token;
    }
    if depth == 0 && previous == b'}' { note } else { None }
}

fn contains(bytes: &[u8], marker: &[u8]) -> bool {
    bytes.windows(marker.len()).any(|s| s.eq_ignore_ascii_case(marker))
}

/// Preserve the existing POST rule. Only a semicolon in a run's free-text
/// note gets different treatment, and only for the supported JSON route.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    if !request.message().is_complete() {
        return Ok(Decision::NeedMore);
    }
    let method = match request.method()? {
        Availability::Ready(value) => value,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    let target = match request.target()? {
        Availability::Ready(value) => value,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    if !method.eq_ignore_ascii_case(b"POST") || !contains(target, b"/dagRuns") {
        return Ok(Decision::Continue);
    }
    let range = match request.body_range() {
        Availability::Ready(value) => value,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    let body = match request.message().bytes(range)? {
        Availability::Ready(value) => value,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    let marks: &[&[u8]] = &[b"$(", b"`", b"' or", b"union select"];
    if marks.iter().any(|m| contains(body, m)) {
        return Ok(Decision::Refuse);
    }
    if !body.contains(&b';') {
        return Ok(Decision::Continue);
    }
    if !run_collection(target) {
        return Ok(Decision::Refuse);
    }
    let count = match request.header_count() {
        Availability::Ready(count) => count,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    let mut json = false;
    for index in 0..count {
        match request.header(index)? {
            Availability::Ready(Some((name, value))) => {
                if name.eq_ignore_ascii_case(b"content-type") {
                    let media = value.split(|&c| c == b';').next().unwrap_or_default();
                    if json || !media.trim_ascii().eq_ignore_ascii_case(b"application/json") {
                        return Ok(Decision::Refuse);
                    }
                    json = true;
                }
            }
            Availability::NeedMore => return Ok(Decision::NeedMore),
            _ => return Err(Failure),
        }
    }
    if json {
        if let Some((start, end)) = note_span(body) {
            if !body[..start].contains(&b';') && !body[end..].contains(&b';') {
                return Ok(Decision::Continue);
            }
        }
    }
    Ok(Decision::Refuse)
}
