# Eden HTTP/1.1 authoring profile

The starter exposes a safe Rust callback over a parsed request. Use the pinned SDK source under the adapter’s `sdk/sdk/` directory as the reference when supplied. Use `eden_gateway_remediation::http1::Request` for the HTTP/1 view. The SDK exposes protocol names in `authoring.rs`, decisions in `module.rs` and availability states in `message.rs`. The SDK host supplies the standalone entry point and panic handler.

- `request.method()?` gives availability of the original method bytes.
- `request.header_count()` gives the count once the request head is complete. `request.header(index)?` gives availability of an optional name and value pair. Preserve repeated fields. The count is a `u32`.
- `Availability::Ready(value)` supplies an observation. `NeedMore` indicates incomplete input. `Unavailable` indicates a missing optional capability. For this exercise, wait for the complete head before deciding.
- `request.target()?` exposes the original target. `request.body_range()` and `request.message().bytes(range)?` expose the body when available. Wait for a complete head and any body the scoped decision needs. Test splits keep relevant data incomplete. Do not treat a partial observation as absence.
- Return a `Decision` within the starter's declared capabilities. Mask 11 permits continuation, refusal and waiting. Mask 15 also permits `Decision::Edit`. For that profile use `edits.replace(start, end, replacement)?` with disjoint, half-open original message ranges. A deletion has an empty replacement. Preserve every byte outside authorized ranges.
- The fixture host supplies bounded, well-framed HTTP/1.1 requests. The fixture pack must fit the installed SDK's resource and edit limits. All method and route scopes apply to the service in the brief. No external effects, persistent state or new dependencies are permitted.
- The host compiles the safe callback as a module under `no_std`. Preserve the constants and function signature. Keep work bounded, avoid allocation and do not use unsafe Rust.

A neutral exercise without the SDK is for calibration only. The supplied source is a baseline. No service, credentials, signing keys or external network are needed.
