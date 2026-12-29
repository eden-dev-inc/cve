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
    let valid_decision_mask = candidate::DECISIONS != 0 && candidate::DECISIONS & !http1::CAPABILITIES == 0;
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
/// The ordinary observer rejects every edit. Synthetic tasks accept bounded
/// body proposals only, in ascending order against the original wire.
#[derive(Default)]
struct Offers {
    spans: Vec<(u32, u32, Vec<u8>)>,
    next: u32,
    extent: u32,
    bytes: usize,
    invalid: bool,
}

unsafe extern "C" fn replace(ctx: *mut c_void, start: u32, end: u32, data: BorrowedBytes) -> i32 {
    // SAFETY: run lends the sink exclusive access to its live Offers.
    let offers = unsafe { &mut *ctx.cast::<Offers>() };
    if !cfg!(synthetic)
        || offers.invalid
        || start < offers.next
        || end <= start
        || end > offers.extent
        || offers.spans.len() == 32
        || data.len > 65536 - offers.bytes
    {
        offers.invalid = true;
        return 1;
    }
    // SAFETY: the SDK borrows a live slice for this synchronous call. Copy
    // it here because the author's backing buffer may immediately change.
    let bytes = unsafe { std::slice::from_raw_parts(data.data, data.len) };
    if std::str::from_utf8(bytes).is_err() {
        offers.invalid = true;
        return 1;
    }
    offers.spans.push((start, end, bytes.to_vec()));
    offers.bytes += data.len;
    offers.next = end;
    0
}
fn run(row: &str, offers: &mut Offers) -> u32 {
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
    let end = if cut < 0 { head + 4 } else { wire.len() as u32 + cut as u32 };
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
    offers.next = head;
    offers.extent = original.len() as u32;
    let sink = EditSink { context: std::ptr::from_mut(offers).cast(), replace };
    let mut response = ModuleOutput { decision: 99 };
    // SAFETY: descriptors, ranges and disjoint buffers live through this synchronous invocation.
    let code = unsafe { http1::invoke(&Check, &input, &sink, &mut response) };
    if code != 0
        || offers.invalid
        || wire != original
        || response.decision > 3
        || (response.decision == 2) == offers.spans.is_empty()
        || (cfg!(synthetic) && candidate::DECISIONS & (1 << response.decision) == 0)
    {
        return 99;
    }
    response.decision
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    for row in io::stdin().lock().lines() {
        let mut offers = Offers::default();
        let result = run(&row?, &mut offers);
        print!("{result}");
        if result == 2 {
            for (start, end, bytes) in offers.spans {
                print!(" {start}:{end}:");
                for byte in bytes {
                    print!("{byte:02x}");
                }
            }
        }
        println!();
    }
    Ok(())
}
