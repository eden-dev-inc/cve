//! Borrowed decoded HTTP/3 requests over the common native module contract.
//!
//! The transport owner validates QPACK, pseudo-headers and DATA framing first.
//! This view does not serialize H3 as HTTP/1 or claim to protect its decoder.
//! Header values and body fragments retain their original host storage. Edit
//! ranges address a host-assigned logical space: each header value has its own
//! range, followed by the body. Gaps and pseudo-headers are never editable.
//! NeedMore retains the pre-origin request gate. Edits require a complete body;
//! the host validates fields, framing, grants and current authority separately.

use crate::message::{ByteRange, MAX_STATE_BYTES, MutableBytes};
use crate::module::{ApiHeader, BorrowedBytes, EditSink, Failure, ModuleOutput, RemediationModule};
use core::cell::RefCell;
use core::ffi::c_void;

/// Exact table exported as `eden_http3_remediation_v1`.
pub const VERSION: u32 = 1;
/// Shared decisions understood by this incremental protocol adapter.
pub const CAPABILITIES: u64 = crate::module::CAPABILITIES | crate::module::NEED_MORE;
/// Maximum duplicate-preserving regular header entries exposed by this profile.
pub const MAX_HEADERS: usize = 256;
/// Maximum retained DATA fragments, independently of their byte quota.
pub const MAX_BODY_FRAGMENTS: usize = 256;

/// One transport-validated regular header and its logical value edit range.
#[repr(C)]
pub struct Header {
    /// Original decoded name; renaming and pseudo-header edits are unsupported.
    pub name: BorrowedBytes,
    /// Original decoded value, without normalization or allocation.
    pub value: BorrowedBytes,
    /// This value's logical range; protected fields still refuse edits.
    pub value_range: ByteRange,
}

/// One arrived DATA fragment; offsets do not imply missing bytes have arrived.
#[repr(C)]
pub struct BodyFragment {
    /// Original fragment storage, retained by the host through this call.
    pub bytes: BorrowedBytes,
    /// Logical original body coordinates for exactly these bytes.
    pub range: ByteRange,
}

/// HTTP/3 input with no allocator-owned Rust objects crossing its C boundary.
#[repr(C)]
pub struct Input {
    /// Validated method; modules cannot change routing or dispatch identity.
    pub method: BorrowedBytes,
    /// Validated path and query, bound to the existing origin route.
    pub target: BorrowedBytes,
    /// Validated original authority, not an outbound credential.
    pub authority: BorrowedBytes,
    /// Number of regular headers, including repeated values.
    pub header_count: u32,
    /// Number of original DATA fragments currently retained.
    pub body_fragment_count: u32,
    /// Body start in the logical edit space.
    pub body_start: u32,
    /// Number of original body bytes actually received so far.
    pub body_bytes: u32,
    /// Admitted body byte ceiling; it is not a claim of completeness.
    pub body_limit: u32,
    /// One only after body length, end-of-stream and trailers are validated.
    pub complete: u32,
    /// Exclusive zero-initialized state for this request and module generation.
    pub state: MutableBytes,
    /// Host-owned immutable header/fragment index for this invocation only.
    pub context: *mut c_void,
    /// Return zero after initializing one borrowed header; other values fail.
    pub header_at: unsafe extern "C" fn(*mut c_void, u32, *mut Header) -> u32,
    /// Return zero after initializing one arrived fragment; other values fail.
    pub body_fragment_at: unsafe extern "C" fn(*mut c_void, u32, *mut BodyFragment) -> u32,
}

/// Safe module-side view; no borrowed header, fragment or state may escape.
pub struct Request<'a> {
    /// Host input retained throughout the synchronous invocation.
    input: &'a Input,
    /// Exclusive request state with reentrant mutable access refused.
    state: RefCell<&'a mut [u8]>,
}

/// Original header name/value and the host-assigned value edit range.
pub type HeaderView<'a> = (&'a [u8], &'a [u8], ByteRange);
/// Original fragment and its logical coordinates, without payload cloning.
pub type BodyView<'a> = (&'a [u8], ByteRange);

impl<'a> Request<'a> {
    /// Borrow the transport-validated method token.
    pub fn method(&self) -> &'a [u8] {
        // SAFETY: invoke retains the trusted input and its immutable metadata.
        unsafe { self.input.method.as_slice() }
    }

    /// Borrow the original validated path and query.
    pub fn target(&self) -> &'a [u8] {
        // SAFETY: invoke retains the trusted input and its immutable metadata.
        unsafe { self.input.target.as_slice() }
    }

    /// Borrow the original admitted authority; its bytes carry no edit grant.
    pub fn authority(&self) -> &'a [u8] {
        // SAFETY: invoke retains the trusted input and its immutable metadata.
        unsafe { self.input.authority.as_slice() }
    }

    /// Whether the transport owner has validated the complete original request.
    pub fn is_complete(&self) -> bool {
        self.input.complete == 1
    }

    /// Original body bytes actually present; a frozen fragment is still partial.
    pub fn body_bytes(&self) -> u32 {
        self.input.body_bytes
    }

    /// Logical range of only the arrived body, excluding any advertised tail.
    pub fn arrived_body_range(&self) -> ByteRange {
        ByteRange {
            start: self.input.body_start,
            end: self.input.body_start + self.input.body_bytes,
        }
    }

    /// Number of regular headers, preserving repetitions.
    pub fn header_count(&self) -> u32 {
        self.input.header_count
    }

    /// Borrow one original regular header; out-of-range is explicit absence.
    pub fn header(&self, index: u32) -> Result<Option<HeaderView<'a>>, Failure> {
        if index >= self.input.header_count {
            return Ok(None);
        }
        let mut header = core::mem::MaybeUninit::<Header>::uninit();
        // SAFETY: the host context/index remain live and immutable for this call.
        if unsafe { (self.input.header_at)(self.input.context, index, header.as_mut_ptr()) } != 0 {
            return Err(Failure);
        }
        // SAFETY: successful callback initializes both views and the scalar range.
        let header = unsafe { header.assume_init() };
        if header.value_range.start > header.value_range.end
            || header.value_range.end >= self.input.body_start
            || (header.value_range.end - header.value_range.start) as usize != header.value.len
        {
            return Err(Failure);
        }
        // SAFETY: callback promises immutable borrowed storage for this invocation.
        Ok(Some(unsafe { (header.name.as_slice(), header.value.as_slice(), header.value_range) }))
    }

    /// Count of arrived original fragments, not the eventual number on the wire.
    pub fn body_fragment_count(&self) -> u32 {
        self.input.body_fragment_count
    }

    /// Borrow one original DATA fragment. Missing indices do not mean body EOF;
    /// consult [`Self::is_complete`] before a conclusive whole-body decision.
    pub fn body_fragment(&self, index: u32) -> Result<Option<BodyView<'a>>, Failure> {
        if index >= self.input.body_fragment_count {
            return Ok(None);
        }
        let mut fragment = core::mem::MaybeUninit::<BodyFragment>::uninit();
        // SAFETY: the host index and fragment owners remain live for this call.
        if unsafe { (self.input.body_fragment_at)(self.input.context, index, fragment.as_mut_ptr()) } != 0 {
            return Err(Failure);
        }
        // SAFETY: successful callback initializes the view and range.
        let fragment = unsafe { fragment.assume_init() };
        if fragment.range.start < self.input.body_start
            || fragment.range.start > fragment.range.end
            || fragment.range.end > self.input.body_start + self.input.body_bytes
            || (fragment.range.end - fragment.range.start) as usize != fragment.bytes.len
        {
            return Err(Failure);
        }
        // SAFETY: the original fragment allocation is retained by the host.
        Ok(Some((unsafe { fragment.bytes.as_slice() }, fragment.range)))
    }

    /// Mutate only this request's bounded state without retaining a reference.
    pub fn with_state<T>(&self, inspect: impl FnOnce(&mut [u8]) -> T) -> Result<T, Failure> {
        let mut state = self.state.try_borrow_mut().map_err(|_| Failure)?;
        Ok(inspect(&mut state))
    }
}

/// Exact native table; all loading/signature/lifetime authority stays shared.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Api {
    /// Version and exact complete table size.
    pub header: ApiHeader,
    /// Expected [`Input`] layout size.
    pub input_size: u32,
    /// Expected [`ModuleOutput`] layout size.
    pub output_size: u32,
    /// Expected shared [`EditSink`] layout size.
    pub sink_size: u32,
    /// Required zero-initialized request state, at most [`MAX_STATE_BYTES`].
    pub state_bytes: u32,
    /// Shared decision bits, independently restricted by signed host grants.
    pub capabilities: u64,
    /// Synchronous entrypoint; zero initializes a scalar outcome.
    pub evaluate: Option<unsafe extern "C" fn(*const Input, *const EditSink, *mut ModuleOutput) -> i32>,
}

/// Adapt the same generic module trait to one decoded HTTP/3 invocation.
///
/// # Safety
/// Input/sink/output and every callback view must be aligned and live for this
/// synchronous call. The host exclusively owns state and retains immutable
/// original header/fragment storage. No view or callback may escape. The common
/// invocation contains Rust unwinding with `std`; native faults, aborts and
/// nonreturning calls retain the existing host-approval limitations.
pub unsafe fn invoke<M>(module: &M, input: *const Input, sink: *const EditSink, output: *mut ModuleOutput) -> i32
where
    for<'a> M: RemediationModule<Request<'a>>,
{
    if input.is_null() || output.is_null() {
        return 1;
    }
    // SAFETY: caller retains aligned input and writable output for this call.
    unsafe { output.write(ModuleOutput { decision: u32::MAX }) };
    // SAFETY: the protocol host supplies the documented live immutable layout.
    let input = unsafe { &*input };
    // SAFETY: the caller grants exclusive state throughout this invocation.
    let Some(request) = (unsafe { validated_view(input) }) else {
        return 1;
    };
    // SAFETY: forward only the current live borrowed input/sink/output contract.
    unsafe { crate::module::invoke(module, &request, sink, output) }
}

/// Validate the shared decoded layout and borrow its state for one invocation.
///
/// # Safety
/// All views and callbacks must remain valid for the lifetime of the returned
/// view. The host must grant exclusive access to the referenced state.
pub(crate) unsafe fn validated_view(input: &Input) -> Option<Request<'_>> {
    if input.complete > 1
        || input.state.len > MAX_STATE_BYTES
        || input.state.data.is_null()
        || input.header_count as usize > MAX_HEADERS
        || input.body_fragment_count as usize > MAX_BODY_FRAGMENTS
        || input.body_bytes > input.body_limit
        || input.body_start.checked_add(input.body_limit).is_none()
    {
        return None;
    }
    // SAFETY: the caller grants exclusive state throughout this invocation.
    let state = unsafe { core::slice::from_raw_parts_mut(input.state.data, input.state.len) };
    Some(Request { input, state: RefCell::new(state) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::module::{Decision, Edits};

    /// Native test input is retained by the caller, with no copied body buffer.
    struct Storage {
        /// Distinct original DATA allocations, including an incomplete prefix.
        fragments: [&'static [u8]; 2],
    }

    /// Return the same original validated header value and logical range.
    unsafe extern "C" fn header(_: *mut c_void, index: u32, output: *mut Header) -> u32 {
        if index != 0 || output.is_null() {
            return 1;
        }
        // SAFETY: invoke's test caller supplies aligned callback output storage.
        unsafe {
            output.write(Header {
                name: BorrowedBytes::new(b"x-mode"),
                value: BorrowedBytes::new(b"before"),
                value_range: ByteRange { start: 0, end: 6 },
            })
        };
        0
    }

    /// Borrow test DATA storage through the same C callback boundary as the host.
    unsafe extern "C" fn fragment(context: *mut c_void, index: u32, output: *mut BodyFragment) -> u32 {
        if context.is_null() || output.is_null() || index >= 2 {
            return 1;
        }
        // SAFETY: the test retains Storage for the entire native invocation.
        let storage = unsafe { &*context.cast::<Storage>() };
        let start = 7 + index * 3;
        // SAFETY: output is aligned callback storage for exactly one fragment.
        unsafe {
            output.write(BodyFragment {
                bytes: BorrowedBytes::new(storage.fragments[index as usize]),
                range: ByteRange { start, end: start + 3 },
            })
        };
        0
    }

    /// The probe inspects storage identity and explicit completeness, not a wire model.
    struct Probe {
        /// Addresses of the actual host-retained source fragments.
        expected: [usize; 2],
    }

    impl RemediationModule<Request<'_>> for Probe {
        fn evaluate(&self, request: &Request<'_>, _: &mut Edits<'_>) -> Result<Decision, Failure> {
            assert_eq!(request.method(), b"POST");
            assert_eq!(request.target(), b"/submit?q=1");
            assert_eq!(request.authority(), b"origin.test");
            assert_eq!(request.header(0)?, Some((&b"x-mode"[..], &b"before"[..], ByteRange { start: 0, end: 6 })));
            assert_eq!(request.header(1)?, None);
            let (first, range) = request.body_fragment(0)?.ok_or(Failure)?;
            assert_eq!(first.as_ptr() as usize, self.expected[0]);
            assert_eq!(range, ByteRange { start: 7, end: 10 });
            request.with_state(|state| {
                state[0] += 1;
                assert_eq!(request.with_state(|_| ()), Err(Failure));
            })?;
            if !request.is_complete() {
                assert_eq!(request.body_bytes(), 3);
                assert_eq!(request.body_fragment(1)?, None);
                return Ok(Decision::NeedMore);
            }
            assert_eq!(request.body_fragment(1)?.ok_or(Failure)?.0.as_ptr() as usize, self.expected[1]);
            assert_eq!(request.arrived_body_range(), ByteRange { start: 7, end: 13 });
            Ok(Decision::Continue)
        }
    }

    /// A complete frame is explicit; retained prefixes preserve state and pointers.
    #[test]
    fn borrowed_fragments_and_state_survive_only_through_host_ownership() {
        let mut storage = Storage { fragments: [b"abc", b"def"] };
        let probe = Probe {
            expected: [storage.fragments[0].as_ptr() as usize, storage.fragments[1].as_ptr() as usize],
        };
        let mut state = [0_u8; 2];
        let mut input = Input {
            method: BorrowedBytes::new(b"POST"),
            target: BorrowedBytes::new(b"/submit?q=1"),
            authority: BorrowedBytes::new(b"origin.test"),
            header_count: 1,
            body_fragment_count: 1,
            body_start: 7,
            body_bytes: 3,
            body_limit: 6,
            complete: 0,
            state: MutableBytes { data: state.as_mut_ptr(), len: state.len() },
            context: (&mut storage as *mut Storage).cast(),
            header_at: header,
            body_fragment_at: fragment,
        };
        let sink = EditSink { context: core::ptr::null_mut(), replace: refuse };
        let mut output = ModuleOutput { decision: u32::MAX };
        // SAFETY: every original view, exclusive state and output lives through the call.
        assert_eq!(unsafe { invoke(&probe, &input, &sink, &mut output) }, 0);
        assert_eq!(output.decision, 3);
        input.body_fragment_count = 2;
        input.body_bytes = 6;
        input.complete = 1;
        // SAFETY: the prior call ended; the same original allocations remain live.
        assert_eq!(unsafe { invoke(&probe, &input, &sink, &mut output) }, 0);
        assert_eq!(output.decision, 0);
        assert_eq!(state[0], 2);
        input.complete = 2;
        // SAFETY: bad scalar input remains valid memory and must refuse before entry.
        assert_eq!(unsafe { invoke(&probe, &input, &sink, &mut output) }, 1);
        assert_eq!(output.decision, u32::MAX);
        assert_eq!(state[0], 2);
    }

    /// No test call grants edits; this verifies the shared failure boundary.
    unsafe extern "C" fn refuse(_: *mut c_void, _: u32, _: u32, _: BorrowedBytes) -> i32 {
        1
    }
}
