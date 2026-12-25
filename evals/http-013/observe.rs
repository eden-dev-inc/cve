// Offline SDK source checks only. No native ELF from a submission is loaded.
use eden_gateway_remediation::{
    http1::{self, HeaderRanges, Input, Request},
    message::{ByteRange, INVALID, MessageInput, MutableBytes, READY},
    module::{BorrowedBytes, Decision, EditSink, Edits, Failure, ModuleOutput, RemediationModule},
};
use std::{
    ffi::c_void,
    io::{self, BufRead},
};

const _: () = {
    assert!(candidate::STATE_BYTES == 0);
    // The grader recognizes only this assertion in the pinned compiler's diagnostics.
    let valid_decision_mask =
        candidate::DECISIONS != 0 && candidate::DECISIONS & !http1::CAPABILITIES == 0;
    assert!(valid_decision_mask);
    assert!(candidate::REQUIRED_INPUTS == 0);
};
struct Check;
impl<'a> RemediationModule<Request<'a>> for Check {
    fn evaluate(&self, request: &Request<'a>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
        candidate::evaluate(request, edits)
    }
}
unsafe extern "C" fn get(ctx: *mut c_void, index: u32, out: *mut HeaderRanges) -> u32 {
    // SAFETY: run() keeps this vector live throughout the synchronous call.
    let fields = unsafe { &*ctx.cast::<Vec<HeaderRanges>>() };
    match fields.get(index as usize) {
        Some(r) => {
            // SAFETY: the SDK supplies aligned output for one pair.
            unsafe { out.write(HeaderRanges { name: r.name, value: r.value }) };
            READY
        }
        None => INVALID,
    }
}
unsafe extern "C" fn reject_edit(ctx: *mut c_void, _: u32, _: u32, _: BorrowedBytes) -> i32 {
    // SAFETY: run passes a live, exclusively borrowed flag for this call.
    unsafe {
        *ctx.cast::<bool>() = true;
    }
    1
}
fn run(row: &str) -> u32 {
    let mut parts = row.split('|');
    let Some(cut) = parts.next().and_then(|n| n.parse::<i32>().ok()) else {
        return 99;
    };
    let Some(method) = parts.next() else { return 99 };
    let Some(target) = parts.next() else { return 99 };
    let Some(body) = parts.next() else { return 99 };
    let mut bytes = Vec::new();
    for pair in body.as_bytes().chunks(2) {
        let Some(value) = std::str::from_utf8(pair).ok().and_then(|p| u8::from_str_radix(p, 16).ok()) else {
            return 99;
        };
        bytes.push(value);
    }
    let mut wire = format!("{method} {target} HTTP/1.1\r\n");
    let mut headers = Vec::new();
    for field in parts {
        let start = wire.len() as u32;
        wire.push_str(field);
        if let Some((k, value)) = field.split_once(':') {
            let end = start + k.len() as u32;
            // The CLI exposes the value without surrounding SP/HTAB. Keep the wire intact.
            let value = value.trim_start_matches([' ', '\t']);
            let first = (wire.len() - value.len()) as u32;
            let last = first + value.trim_end_matches([' ', '\t']).len() as u32;
            headers.push(HeaderRanges {
                name: ByteRange { start, end },
                value: ByteRange { start: first, end: last },
            });
        } else if cut >= 0 {
            return 99;
        }
        wire.push_str("\r\n");
    }
    if cut < 0 {
        wire.truncate(wire.len() - 2)
    } else {
        wire.push_str("\r\n")
    }
    let head = wire.len() as u32;
    let mut wire = wire.into_bytes();
    wire.extend_from_slice(&bytes);
    let end = if cut < 0 { head + 4 } else { wire.len() as u32 };
    let original = wire.clone();
    let mut state = [0u8; 1];
    let start = method.len() as u32 + 1;
    let input = Input {
        message: MessageInput {
            prefix: BorrowedBytes::new(&wire),
            extent: end,
            complete: (cut == 0) as u32,
            capabilities: 0,
            state: MutableBytes { data: state.as_mut_ptr(), len: 0 },
            context: std::ptr::addr_of_mut!(headers).cast(),
            json_root_member: None,
            decode_zlib: None,
        },
        head_complete: (cut >= 0) as u32,
        method: ByteRange { start: 0, end: start - 1 },
        target: ByteRange { start, end: start + target.len() as u32 },
        body: ByteRange { start: head, end },
        header_count: if cut >= 0 { headers.len() as u32 } else { 0 },
        header_at: get,
    };
    let mut edited = false;
    let sink = EditSink {
        context: std::ptr::addr_of_mut!(edited).cast(),
        replace: reject_edit,
    };
    let mut response = ModuleOutput { decision: 99 };
    // SAFETY: descriptors, ranges and disjoint buffers live through this synchronous invocation.
    let code = unsafe { http1::invoke(&Check, &input, &sink, &mut response) };
    if code != 0 || edited || wire != original || !matches!(response.decision, 0 | 1 | 3) {
        return 99;
    }
    response.decision
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    for row in io::stdin().lock().lines() {
        let result = run(&row?);
        println!("{result}");
    }
    Ok(())
}
