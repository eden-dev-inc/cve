//! Decoded HTTP/3 request, response and lifecycle callbacks in one signed image.
//!
//! The request and response callbacks retain their original input layouts.
//! [`invoke_lifecycle`] adapts a payload-free connection or stream event with
//! separate bounded state to the shared [`RemediationModule`] trait.

use crate::message::{MAX_STATE_BYTES, MutableBytes};
use crate::module::{self, ApiHeader, BorrowedBytes, EditSink, Failure, ModuleOutput, RemediationModule};
use crate::native_http3_v1::Input;
use crate::native_http3_v2::{self, ResponseInput};
use core::cell::RefCell;
use core::ffi::c_void;

/// Version of the table exported as `eden_http3_remediation_v3`.
pub const VERSION: u32 = 3;
/// Request and response decision bits retained by this table.
pub const CAPABILITIES: u64 = native_http3_v2::CAPABILITIES;

/// Transport event that determines which owner lends its lifecycle state.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleEvent {
    /// An authenticated connection is eligible for admission.
    ConnectionOpened = 1,
    /// A stream is eligible for admission on its authenticated connection.
    StreamOpened = 2,
    /// The admitted stream completed normally.
    StreamCompleted = 3,
    /// The admitted stream ended with a reset.
    StreamReset = 4,
    /// The admitted stream exceeded its deadline.
    StreamTimeout = 5,
    /// The admitted connection closed.
    ConnectionClosed = 6,
    /// The admitted connection exceeded its deadline.
    ConnectionTimeout = 7,
}

/// Host-owned snapshot and writable state borrowed for one lifecycle callback.
#[repr(C)]
pub struct LifecycleInput {
    /// One of the exact [`LifecycleEvent`] discriminants.
    pub event: u32,
    /// Number of live connections in the serving owner's quota scope.
    pub active_connections: u64,
    /// Number of live streams in the serving owner's quota scope.
    pub active_streams: u64,
    /// Bytes currently retained by the serving owner's request queue.
    pub queued_request_bytes: u64,
    /// Bytes currently retained by the serving owner's response queue.
    pub queued_response_bytes: u64,
    /// Exclusive bounded state for this connection or stream.
    pub state: MutableBytes,
}

/// Call-scoped view of a typed event, quota counts and lifecycle-local state.
pub struct Lifecycle<'a> {
    /// Current snapshot held live by the caller.
    input: &'a LifecycleInput,
    /// Event discriminant validated before module entry.
    event: LifecycleEvent,
    /// Exclusively borrowed host state for this invocation.
    state: RefCell<&'a mut [u8]>,
}

impl Lifecycle<'_> {
    /// Return the event for this callback.
    pub fn event(&self) -> LifecycleEvent {
        self.event
    }

    /// Return the connection count in the owner's snapshot.
    pub fn active_connections(&self) -> u64 {
        self.input.active_connections
    }

    /// Return the stream count in the owner's snapshot.
    pub fn active_streams(&self) -> u64 {
        self.input.active_streams
    }

    /// Return retained request queue occupancy in bytes.
    pub fn queued_request_bytes(&self) -> u64 {
        self.input.queued_request_bytes
    }

    /// Return retained response queue occupancy in bytes.
    pub fn queued_response_bytes(&self) -> u64 {
        self.input.queued_response_bytes
    }

    /// Mutate the current owner's state for the duration of the closure.
    /// A nested borrow fails while the existing mutable borrow is live.
    pub fn with_state<T>(&self, inspect: impl FnOnce(&mut [u8]) -> T) -> Result<T, Failure> {
        let mut state = self.state.try_borrow_mut().map_err(|_| Failure)?;
        Ok(inspect(&mut state))
    }
}

/// Exact native function table for the v3 signed HTTP/3 profile.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Api {
    /// Exact ABI version and complete table size.
    pub header: ApiHeader,
    /// Expected decoded request [`Input`] layout size.
    pub input_size: u32,
    /// Expected decoded [`ResponseInput`] layout size.
    pub response_input_size: u32,
    /// Expected [`LifecycleInput`] layout size.
    pub lifecycle_input_size: u32,
    /// Expected shared [`ModuleOutput`] layout size.
    pub output_size: u32,
    /// Expected shared request and response [`EditSink`] layout size.
    pub sink_size: u32,
    /// Zero-initialized bytes for each request and response stage, at most [`MAX_STATE_BYTES`].
    pub state_bytes: u32,
    /// Zero-initialized bytes per connection or stream, at most [`MAX_STATE_BYTES`].
    pub lifecycle_state_bytes: u32,
    /// Request and response decision bits interpreted under the signed host grants.
    pub capabilities: u64,
    /// Synchronous request evaluation using the v1 decoded input.
    pub evaluate: Option<unsafe extern "C" fn(*const Input, *const EditSink, *mut ModuleOutput) -> i32>,
    /// Synchronous origin response evaluation using the v2 decoded input.
    pub evaluate_response: Option<unsafe extern "C" fn(*const ResponseInput, *const EditSink, *mut ModuleOutput) -> i32>,
    /// Synchronous lifecycle evaluation without host edit authority.
    pub evaluate_lifecycle: Option<unsafe extern "C" fn(*const LifecycleInput, *mut ModuleOutput) -> i32>,
}

/// Evaluate a typed lifecycle event through the shared module invocation.
/// The host applies Continue or Refuse at openings and ignores decisions at
/// terminal events. An invalid input or edit attempt returns nonzero.
///
/// # Safety
/// Input and output must be aligned and live for the synchronous call. The
/// caller grants exclusive access to the state allocation for the call, even
/// when its length is zero. The non-null state pointer must be valid for a
/// slice of that length and cannot alias the input or output. No borrowed
/// storage may escape. Panic handling follows [`module::invoke`].
pub unsafe fn invoke_lifecycle<M>(module: &M, input: *const LifecycleInput, output: *mut ModuleOutput) -> i32
where
    for<'a> M: RemediationModule<Lifecycle<'a>>,
{
    if input.is_null() || output.is_null() {
        return 1;
    }
    // SAFETY: the caller supplies aligned writable output.
    unsafe { output.write(ModuleOutput { decision: u32::MAX }) };
    // SAFETY: the caller retains the live aligned lifecycle input.
    let input = unsafe { &*input };
    let event = match input.event {
        1 => LifecycleEvent::ConnectionOpened,
        2 => LifecycleEvent::StreamOpened,
        3 => LifecycleEvent::StreamCompleted,
        4 => LifecycleEvent::StreamReset,
        5 => LifecycleEvent::StreamTimeout,
        6 => LifecycleEvent::ConnectionClosed,
        7 => LifecycleEvent::ConnectionTimeout,
        _ => return 1,
    };
    if input.state.data.is_null() || input.state.len > MAX_STATE_BYTES {
        return 1;
    }
    // SAFETY: the caller grants this bounded allocation exclusively for the call.
    let state = unsafe { core::slice::from_raw_parts_mut(input.state.data, input.state.len) };
    let lifecycle = Lifecycle { input, event, state: RefCell::new(state) };
    let mut attempted_edit = false;
    let sink = EditSink {
        context: core::ptr::from_mut(&mut attempted_edit).cast(),
        replace: reject_edit,
    };
    // SAFETY: the locally owned sink, view and output remain live for the call.
    let status = unsafe { module::invoke(module, &lifecycle, &sink, output) };
    if attempted_edit {
        // SAFETY: the output remains writable even if the module ignored the failed edit.
        unsafe { output.write(ModuleOutput { decision: u32::MAX }) };
        return 1;
    }
    status
}

/// Mark an edit attempt without reading its coordinates or bytes.
unsafe extern "C" fn reject_edit(context: *mut c_void, _: u32, _: u32, _: BorrowedBytes) -> i32 {
    // SAFETY: this private sink is called with its own live bool context.
    unsafe { *context.cast::<bool>() = true };
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::module::{Decision, Edits};

    /// Observe the host's original scalar snapshot and retained state.
    struct Rule;

    impl RemediationModule<Lifecycle<'_>> for Rule {
        fn evaluate(&self, view: &Lifecycle<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
            assert_eq!((view.active_connections(), view.active_streams()), (2, 3));
            assert_eq!((view.queued_request_bytes(), view.queued_response_bytes()), (11, 17));
            match view.event() {
                LifecycleEvent::StreamOpened => {
                    view.with_state(|state| {
                        assert_eq!(view.with_state(|_| ()), Err(Failure));
                        state[0] += 1;
                    })?;
                }
                LifecycleEvent::StreamReset => {
                    assert_eq!(view.with_state(|state| state[0]), Ok(1));
                    assert_eq!(edits.replace(0, 0, b"ignored"), Err(Failure));
                }
                _ => return Err(Failure),
            }
            Ok(Decision::Continue)
        }
    }

    /// Consecutive views reuse owner state and fail closed on edit attempts or unknown events.
    #[test]
    fn lifecycle_views_borrow_state_without_edit_authority() {
        let mut state = [0];
        let mut input = LifecycleInput {
            event: LifecycleEvent::StreamOpened as u32,
            active_connections: 2,
            active_streams: 3,
            queued_request_bytes: 11,
            queued_response_bytes: 17,
            state: MutableBytes { data: state.as_mut_ptr(), len: state.len() },
        };
        let mut output = ModuleOutput { decision: u32::MAX };
        // SAFETY: the test retains the input and exclusively owns its state and output.
        assert_eq!(unsafe { invoke_lifecycle(&Rule, &input, &mut output) }, 0);
        assert_eq!(output.decision, 0);
        for event in [LifecycleEvent::StreamReset as u32, u32::MAX] {
            input.event = event;
            // SAFETY: the test retains the input and exclusively owns its state and output.
            assert_ne!(unsafe { invoke_lifecycle(&Rule, &input, &mut output) }, 0);
            assert_eq!(output.decision, u32::MAX);
        }
        assert_eq!(state, [1]);
    }
}
