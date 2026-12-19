# Catalogue Lean proofs

Each of the 300 inventoried HTTP filters has a decision or effect proof and a
`proof/RequestReadiness.lean` theorem for the evaluator in its pinned Rust source.
The checker requires one primary decision or effect proof per advisory.
Before reaching request policy,
unavailable header counts produce a failure and pending header counts
produce `NeedMore`. Where the evaluator waits for message completeness
immediately after the header count, the theorem also covers that wait.

The checker compares the local Rust source to the inventoried Git blob, then
matches the SDK entrypoint and reads its readiness prefix. It regenerates
the expected Lean source binding in memory and compares it to the checked-in
theorem. Lean proves the behavior of that projection for every readiness
input. The ready branch beyond the projected prefix belongs to each guard's
own policy.

[Tomcat's decision proof](../cve/CVE-2025-24813/http-request-filter/proof/TomcatGuard.lean)
also covers exact refusal and continuation for the route and suffix predicates,
waiting on incomplete messages and the absence of an edit decision. It models
the reviewed Rust evaluator with abstract byte constants and SDK observations.
The checker pins the exact source used for that review.

The request-line scanners in [CVE-2024-5196](../cve/CVE-2024-5196/http-request-filter/proof/TargetScan.lean),
[CVE-2024-5204](../cve/CVE-2024-5204/http-request-filter/proof/TargetScan.lean)
and [CVE-2024-5205](../cve/CVE-2024-5205/http-request-filter/proof/TargetScan.lean)
share the same [decision model](EdenTargetScan.lean). For a ready SDK view
with a parsed method separator, refusal requires both the configured route
prefix and a complete signature match within the bytes the guard scans.
The refusal proof places that window in the original first line after its
first method separator.
The model also proves continuation outside that condition and the absence
of an edit decision. Each proof is bound to its reviewed Rust source.


The [scoped body model](EdenBodyScan.lean) covers 45 filters that select
the request route before obtaining the original body. Each
`proof/BodyScan.lean` binds the reviewed Rust source and its comparison mode.
The proof covers immediate continuation outside the route, waiting on
incomplete input, and the exact refusal and continuation conditions on an
available body. It proves that a positive match uses a complete window
inside the observed bytes and that the guard issues no edit decision.
The model takes the SDK observations and the policy literals as inputs.

The [complete-body model](EdenCompleteScan.lean) covers 39 filters that
check completeness and obtain the original body before applying scope.
The individual `proof/CompleteScan.lean` files identify the selected
route or auxiliary marker test. Once the body is available, refusal
requires a scoped request and a whole signature window in the target or
body. The model also proves continuation on a selector or signature
miss, waiting on incomplete input, and the absence of an edit decision.

The [header policy model](EdenHeaderScan.lean) covers 28 guards that use
the same header lookup after the original-body gate. It proves that the
lookup stays within the supplied header slice and has enough scan steps
for the entire slice. Each `proof/HeaderScan.lean` binds the reviewed
source to its exact rule, including scoped method and header conditions,
signature checks, or body limits selected by a header value. The model
takes the SDK observations and the source policy literals as inputs.

[Log4j's redaction proof](../cve/CVE-2021-44228/http-request-filter/proof/Redaction.lean)
covers the original-body gate, the `Edit` result and the ranges and bytes
requested at the edit sink. Every callback, including one the sink rejects,
requires a scoped, complete body. Its range must cover a whole match inside
the SDK's original body range, using unsigned 32-bit coordinates and the
declared replacement. Planned edits are ordered and disjoint, and `Edit`
requires a nonempty plan with every callback accepted. The proposed frame
copies the original bytes between edits and preserves the prefix and suffix
outside the qualified body. A rejected callback yields no proposed frame,
even after an earlier callback accepted a write. Host validation still
governs forwarding. The checker pins the Rust source reviewed against
the model.

[The Next.js header deletion proof](../cve/CVE-2025-29927/http-request-filter/proof/HeaderDeletion.lean)
covers the Proof V1 port with an SDK-qualified original head. Each submitted
span is one complete field line whose name matches the configured name.
The spans are ordered and disjoint and leave the request line, final head
terminator, and body outside every edit. Applying the accepted plan to the
qualified original frame preserves those bytes and all nonmatching fields
in order. A rejected callback produces no proposed rewrite. The recipe
tests the Rust line walker with neutral names and pins both the legacy
source and generated port.

[The Jenkins token proof](../cve/CVE-2024-23897/http-request-filter/proof/JenkinsCliGuard.lean)
relates the scanner to a marker at a token boundary in the original body.
It covers refusal for a complete scoped request, continuation before body
inspection outside scope, waiting on incomplete scoped requests and the
absence of edit decisions. When the SDK returns the qualified original body
slice, the refusal proof identifies an original byte offset of a matching
token within that range. A preceding separator used as a token boundary
must also lie inside the same body.

[The Check Point query proof](../cve/CVE-2024-24919/http-request-filter/proof/QueryGuard.lean)
selects the suffix after the first query delimiter in the original request
target. On an SDK-qualified request line it proves the route, completeness
and bounded signature conditions for refusal, early continuation outside
scope or without a query, and the absence of edit decisions.
A refusal also identifies a whole signature window at an offset in the
original target after that first delimiter.

Each of the 112 scoped body, complete-body and header policy proofs ties its
refusal conditions to the SDK's valid, fully arrived original body range.
The scoped body family still checks the parsed route before reading the body.

The [original-region model](EdenRegionScan.lean) covers 140 complete-message
rules that distinguish the target, original body and selected header value
as separate scan regions. It proves the applicable method, route and
auxiliary marker conditions, whole signature windows, query value and body
length checks, continuation on a policy miss and the absence of edit
decisions. Each `proof/RegionScan.lean` identifies the reviewed Rust
evaluator and its rule. Each proof binds refusal to a valid, fully arrived
body range reported by the SDK and the policy applied to those exact
original bytes. The shared byte model covers pending reads and malformed
ranges and proves the length and original coordinates of a ready slice.
The region model includes cross-region identifier
comparison and preserves the accumulator rule's complete window bounds.
Located parameter values follow the first matching label and remain inside
their original target or body slice.
Decoded field policies inspect values only at recognized parameter edges.
Header suffix policies consume only the bytes after the first complete
label in the selected original field.
Policy bytes are parameters of the model.

The [multipart model](EdenMultipart.lean) reproduces the source's boundary
search and part-header selection for two of those guards. Its theorems
bound each selected header slice and show that a matched boundary advances
within the original body.

The [decoded multipart model](EdenMultipartDecoded.lean) covers
CVE-2026-129015. It requires a matching route, the first original boundary
value, and complete decoded signatures in the headers and content of the
same part. Its Proof V1 matcher reads one decoded byte at a time from a
bounded original slice. The build validates the generated source digest and
tests short and complete decoded windows with neutral data.

The [ordered gate model](EdenEarlyScan.lean) covers 40 guards that select
the original frame, first request line, target query or body. Each `proof/EarlyScan.lean`
identifies the source and its gate order. Theorems show when a request
outside scope bypasses inspection, which incomplete requests wait, and the
exact refusal and continuation conditions for the selected bytes. The field
scanner's label extent and value prefix are bounded in the original view.
Each refusal proof identifies the selected source as the arrived frame,
parsed target, query suffix, or SDK body range. A selected body requires a
valid, fully arrived range and uses the corresponding slice of original bytes.
The immediate query scan produces the same decision for either completion bit.
The qualified frame checks wait for completeness before testing the target.
They inspect the original arrived frame once the target is in scope.
The [header-field model](EdenHeaderFields.lean) compares the original origin
and host values after the request-line gate. It also bounds a separate
header-length scan, showing that each step advances and that refusal
requires an overlong value in a visited line.
The [scan limits model](EdenScanLimits.lean) includes witnesses for a
complete contiguous run and for the peak nesting depth in an original body.
Run checks use the original byte count as their scan budget. Each byte can
increase nesting depth by one level, so the peak cannot exceed the available
body length when the initial depth is zero.

Two ordered guards check a case-folded target prefix after completeness
and before reading the original body. The [decoding model](EdenDecodedScan.lean)
proves that each step consumes original bytes, that the original length
provides enough steps, and that rejection requires a policy transition in
one decoded view. The quoted-text guard checks only the original body
and uses a lexical condition on complete quoted spans. Both models take
the guard's byte predicates as parameters.

The [form-field model](EdenFormScan.lean) covers the first selected fields in
the original frame or body, the priority order for repeated body fields, and
the original ranges supplied to the decoders. The proofs bound the retained
operand and tie rejection to a selected value. The encoded-field guard checks
the route before reading the body and examines each field with fresh decoder
and recognizer state. The models take the source policy bytes and byte
predicates as parameters.

The Proof V1 port for CVE-2026-130159 borrows a selected field from the same
original view that supplied its range. The Lean model proves the body-first
selection and bounds the selected value in that view. The native helper tests
cover primary selection, fallback and invalid coordinates.

The bounded-window Proof V1 ports use a complete, nonempty signature width.
The proofs cover continuation on an available empty body for CVE-2026-105134,
CVE-2014-8361, CVE-2019-7256, CVE-2023-39780 and CVE-2025-28137, and on an empty target for
CVE-2026-110447. The build check exercises the same Rust scanner on empty,
short and mixed-case neutral inputs.

The Proof V1 recipe for CVE-2020-36847 uses a local byte comparison for
the route prefix. The build checks that the resulting ELF has no imports
and tests prefix comparison against Rust's slice operation on neutral inputs.

## Authored Proof V1 registrations

Registered authored HTTP/1 Proof V1 bundles carry the same source-bound proof
pair: `proof/RequestReadiness.lean` binds `src/lib.rs`, and
`proof/<DecisionProof>.lean` models the reviewed evaluator and proves refusal,
continuation, readiness, and no-edit decisions. The checker also pins each
advisory source digest and audits each theorem's axiom report.

| Advisory | Decision proof | Model namespace |
| --- | --- | --- |
| CVE-2026-102265 | `PyJwtHeaderGuard.lean` | `EdenPyJwtHeaderGuard` |
| CVE-2026-53539 | `MultipartQueryGuard.lean` | `EdenMultipartQueryGuard` |
| CVE-2026-114605 | `DnspythonPointerGuard.lean` | `EdenDnspythonPointerGuard` |
| CVE-2026-48710 | `StarletteHostGuard.lean` | `EdenStarletteHostGuard` |

`scripts/check-lean-proofs.py` checks these source bindings alongside the 300
inventoried advisories and replays them with the same pinned Lean toolchain
(`--lean-bin` for all proofs or `--advisory <CVE>` for one advisory).

## Revised SDK models

A versioned callback can have its own decision model in `epatch/GuardDecision.lean`.
For [CVE-2026-142748](../cve/CVE-2026-142748/http-request-filter/epatch/GuardDecision.lean),
the checker pins the reviewed theorem text and checks its declared source hash
against `guard.rs` and the versioned candidate. This is separate from the 304
original source bindings. The replay checks the ordering of classified tokens
and the handling of fullwidth punctuation. Token observations are assumptions.
The [SDK controls](sdk-controls.rs) exercise the compiled byte scanner separately.

## Replay

From the repository root, pass the directory containing `lean` and
`leanchecker` from the [pinned Lean release](https://github.com/leanprover/lean4/releases/tag/v4.36.0-rc2)
and ensure the Git history contains the migration inventory's source commit.

```bash
python3 scripts/check-lean-proofs.py --lean-bin /path/to/lean/bin
```

The command checks all source bindings, audits the theorems for axiom
dependencies and replays the compiled proofs in a fresh kernel. Run it without
`--lean-bin` for a source binding check alone.

To hand off the checked Lean sources for one advisory, run the replay with
its inventory identifier and a new archive path.

```bash
python3 scripts/check-lean-proofs.py --lean-bin /path/to/lean/bin \
  --advisory CVE-2025-24813 --proof-sources CVE-2025-24813-lean-sources.tar
```

The archive contains the advisory's readiness and decision or effect proofs
in `CatalogueProofs.lean`, their shared module dependencies, the pinned
toolchain, module order, and the expected axiom reports. Replay the extracted
sources with that toolchain by compiling the modules in `module-order.txt`
order, setting `LEAN_PATH` to the extraction directory, and running
`leanchecker --fresh CatalogueProofs`. The archive is a source handoff for
review. Release qualification requires the signed proof and its corresponding
contract-authorized solution export.

All 300 advisories have a source and ELF pin in the
[Proof V1 candidate manifest](abi-candidates.json). The source checker
requires the manifest to match the complete inventory and checks each
source digest against its inventoried Rust blob.

Run the ABI check for any pinned candidate on x86-64
Linux with Rust 1.93.1, binutils, bubblewrap and the public SDK archive.
[Pinned public SDK archive](https://raw.githubusercontent.com/eden-dev-inc/cve/737fb1f1c9ff19e4c45293c537d33d0a1a32a45f/sdk/releases/1.0.0/eden-epatch-sdk-1.0.0.tar.gz)

```bash
bash proof/check-abi.sh CVE-2024-23897 /path/to/eden-epatch-sdk-1.0.0.tar.gz
```

The recipe changes the exported entrypoint to Proof V1 and removes the
unused edit capability from refusal-only ports. It rebuilds the ELF twice,
checks its digest and sole export, then loads it without network access.
The check verifies the Proof V1 descriptor and the status, decision and
absence of callbacks for neutral complete, pending and invalid-metadata
inputs. The Lean theorems specify the modeled policies and allowed edits.

To hand the same checked native inputs to a release reviewer, supply a new
TAR path as the final argument.

```bash
bash proof/check-abi.sh CVE-2024-23897 /path/to/eden-epatch-sdk-1.0.0.tar.gz \
  CVE-2024-23897-abi-inputs.tar
```

The recipe writes the exact compiled `patch.bin` and its generated `guard.rs`
after the checks pass. Pair these inputs with the advisory's Lean source
archive when requesting release qualification.

These source proofs are inputs to the [signed .epatch workflow](../docs/sphinx-epatch.md).
Release qualification also requires the contract-authorized theorem and replay
of the exact compiled artifact. The deployed host checks ABI layout and keeps
authority over edit acceptance and the resulting request. A source theorem
covers the modeled decisions and effects under its stated SDK assumptions.
