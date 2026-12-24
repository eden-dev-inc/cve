//! Borrowed decoded HTTP/3 requests and origin responses in one native image.
//!
//! The request entrypoint retains the v1 input layout and invocation contract.
//! The response entrypoint sees the original request identity, the validated
//! origin status and the arrived response fields and DATA. It uses its own
//! bounded state. Response edits address the original response, and the host
//! validates these edits and framing before permitting them on the client stream.
//! A response decision cannot change the already admitted origin operation.

use crate::message::ByteRange;
use crate::module::{ApiHeader, EditSink, Failure, ModuleOutput, RemediationModule};
use crate::native_http3_v1::{self as v1, BodyView, HeaderView, Input, Request};

/// Version of the table exported as `eden_http3_remediation_v2`.
pub const VERSION: u32 = 2;
/// Decisions shared by the request and response entrypoints.
pub const CAPABILITIES: u64 = v1::CAPABILITIES;

/// Decoded origin response passed to the response entrypoint.
#[repr(C)]
pub struct ResponseInput {
    /// Original request method, target and authority plus the response's
    /// headers, DATA, completeness and independent state.
    pub message: Input,
    /// Transport-validated origin status, outside the editable range space.
    pub status: u16,
}

/// Safe call-scoped view of the original origin response.
pub struct Response<'a> {
    /// Shared layout validation and access to host-owned buffers and state.
    message: Request<'a>,
    /// Original status supplied by the origin transport.
    status: u16,
}

impl<'a> Response<'a> {
    /// Return the original origin status.
    pub fn status(&self) -> u16 {
        self.status
    }

    /// Borrow the method of the already admitted request.
    pub fn method(&self) -> &'a [u8] {
        self.message.method()
    }

    /// Borrow the original request path and query.
    pub fn target(&self) -> &'a [u8] {
        self.message.target()
    }

    /// Borrow the original admitted request authority.
    pub fn authority(&self) -> &'a [u8] {
        self.message.authority()
    }

    /// Whether the host has validated the original response body and trailers.
    pub fn is_complete(&self) -> bool {
        self.message.is_complete()
    }

    /// Number of response body bytes actually received.
    pub fn body_bytes(&self) -> u32 {
        self.message.body_bytes()
    }

    /// Logical body range covered by the received response DATA.
    pub fn arrived_body_range(&self) -> ByteRange {
        self.message.arrived_body_range()
    }

    /// Number of regular response headers, including repeated entries.
    pub fn header_count(&self) -> u32 {
        self.message.header_count()
    }

    /// Borrow one original response header and its logical value range.
    pub fn header(&self, index: u32) -> Result<Option<HeaderView<'a>>, Failure> {
        self.message.header(index)
    }

    /// Number of response DATA fragments received so far.
    pub fn body_fragment_count(&self) -> u32 {
        self.message.body_fragment_count()
    }

    /// Borrow one arrived response fragment and its original logical range.
    pub fn body_fragment(&self, index: u32) -> Result<Option<BodyView<'a>>, Failure> {
        self.message.body_fragment(index)
    }

    /// Mutate bounded response-local state for the duration of this closure.
    pub fn with_state<T>(&self, inspect: impl FnOnce(&mut [u8]) -> T) -> Result<T, Failure> {
        self.message.with_state(inspect)
    }
}

/// Exact native table for a single signed image with both entrypoints.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Api {
    /// Version and exact complete table size.
    pub header: ApiHeader,
    /// Expected request [`Input`] layout size.
    pub input_size: u32,
    /// Expected [`ResponseInput`] layout size.
    pub response_input_size: u32,
    /// Expected shared [`ModuleOutput`] layout size.
    pub output_size: u32,
    /// Expected shared [`EditSink`] layout size.
    pub sink_size: u32,
    /// State bytes for each stage, initialized separately, at most
    /// [`MAX_STATE_BYTES`](crate::message::MAX_STATE_BYTES).
    pub state_bytes: u32,
    /// Decision bits interpreted under the signed host grants.
    pub capabilities: u64,
    /// Synchronous request evaluation. See [`v1::invoke`].
    pub evaluate: Option<unsafe extern "C" fn(*const Input, *const EditSink, *mut ModuleOutput) -> i32>,
    /// Synchronous origin response evaluation. See [`invoke_response`].
    pub evaluate_response: Option<unsafe extern "C" fn(*const ResponseInput, *const EditSink, *mut ModuleOutput) -> i32>,
}

/// Adapt the shared module trait to one decoded HTTP/3 response invocation.
///
/// # Safety
/// Input, sink and output must be aligned and valid for the synchronous call.
/// The host retains immutable original request and response buffers and valid
/// callbacks, grants exclusive response state, and supplies a validated origin
/// status. No view or callback may escape. Unwinding is contained only with
/// `std`. Native faults, aborts and nonreturning calls retain the existing
/// host-approval limitations.
pub unsafe fn invoke_response<M>(module: &M, input: *const ResponseInput, sink: *const EditSink, output: *mut ModuleOutput) -> i32
where
    for<'a> M: RemediationModule<Response<'a>>,
{
    if input.is_null() || output.is_null() {
        return 1;
    }
    // SAFETY: the caller supplies aligned writable output storage.
    unsafe { output.write(ModuleOutput { decision: u32::MAX }) };
    // SAFETY: the host supplies the live response layout during this call.
    let input = unsafe { &*input };
    // SAFETY: the caller retains immutable callback views and exclusive state.
    let Some(message) = (unsafe { v1::validated_view(&input.message) }) else {
        return 1;
    };
    let response = Response { message, status: input.status };
    // SAFETY: borrow the validated response without retaining host storage.
    unsafe { crate::module::invoke(module, &response, sink, output) }
}
