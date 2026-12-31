# Local CLI and Sphinx listener measurements

[Project setup](README.md) · [Verify the released CLI](../proof/README.md#verify-the-released-cli) ·
[Earlier Sphinx release](#released-sphinx-image) · [Service fixture](#service-fixture) · [Earlier image](#private-listener-run) ·
[Signed PyJWT file](#test-a-signed-pyjwt-file)

## Current checkout

The [branch measurement](README.md#check-the-branch) checks local projects
with the published CLI. See the [current results](../proof/cli-current.json)
and [target archive](../proof/release-target.json). The target listener column
in the [index](INDEX.md) stays pending until a matching installation is tested.
Use the [listener comparison](#run-a-listener-comparison) on the actual image.

### Signed files on the target image

The following results describe the [earlier 271-project run](https://github.com/eden-dev-inc/cve/blob/b239d2301e2b571650ea39955c7e37c4289b5f58/proof/listener-current.json).
The current index keeps 261 unchanged results. The two
[PHP upload projects](../docs/verification/request-compatibility.md#php-file-uploads)
now include forms with files. The original listener checked neither
form, so both projects need another installed check. The two Brotli guards,
four revised aiohttp guards, Rails Active Storage guard and Apache Host
guard all need fresh installed checks for version 0.1.1.

We built, tested and packaged 271 projects with the published CLI and
installed each signed file on an isolated HTTP/1.1 listener. We used
disposable test publishers and the published Full Linux AMD64 image.
The listener required no optional evidence. A mismatched publisher pin
left the empty patch list and its revision unchanged.

We replayed 996 cases through baseline, shadow, promotion, removal,
direct installation and removal again. We also tested the editor with its
default action and after removal. Of 5,986 requests, the origin received
5,533, including 6 edits. It received none of the 453 refused requests.
All shadow requests arrived unchanged. No worker reported an error.

* 115 modules both forwarded and refused requests.
* One module demonstrated both Block and Sanitize.
* 155 modules forwarded every example. These cases show that the
  supplied traffic still works. Each module needs an independent example
  that exercises its intended protection.

[Find your project's result](INDEX.md) in the target listener column.
The public record excludes private controls and projects on hold.
See the [unresolved listener checks](#unresolved-listener-checks) for the
interrupted comparison and the file Sphinx declined.
The [PyJWT](pyjwt-deeply-nested-token-header-guard/) and
[Log4j](log4j-jndi-lookup-guard/) examples show how to read the counts.

| Module | Baseline and shadow | After promotion and on direct install | After each removal |
| --- | --- | --- | --- |
| PyJWT, Block | All 20 delivered unchanged | 15 unchanged, five refused | All 20 delivered unchanged |
| Log4j, Sanitize | All five delivered unchanged | Two unchanged, three edited | All five delivered unchanged |

For Log4j, installing the same file with the default Block action refused
those three requests and delivered two unchanged. We checked the received
body, Content-Length and unrelated test headers at the counting origin.

[Inspect the recorded events](../proof/listener-current.json) or
[repeat the stages](#run-a-listener-comparison). For the signed-file path,
follow the [file instructions](#test-a-signed-pyjwt-file) and keep the same
publisher pin throughout. Use [Sanitize](README.md#choose-block-or-sanitize)
only for the Log4j example on a dedicated text route that permits edits.

These results cover the recorded HTTP cases. They establish neither
application-wide protection nor a Registry publication. No tier or Lean
verification is claimed.

### Unresolved listener checks

**Keep both projects out of deployment and publication.** A passing
repeat leaves the original failure unresolved.

**[Barracuda](barracuda-timezone-setting-os-command-injection-guard/)**
returned `HTTP 422` with `PATCH_MODULE_INVALID` during shadow installation.
Sphinx left the patch list and revision unchanged. A fresh test publisher
installed the same Runtime on an isolated listener and both ordinary
cases passed. The new signature and listener prevent an exact replay.
Check the digest, SDK and process isolation before investigating the
installation error.

**[Wazuh](wazuh-server-api-deserialization-guard/)** has two offline cases that expect ordinary traffic to pass. After direct
installation, the second request returned HTTP 503 instead of 200.
A separate run of the same Runtime forwarded both ordinary cases.
The first failure remains unexplained. Keep this result pending
until the cause is understood and the comparison passes. These tests cover
ordinary traffic only. Neither module demonstrated protection.

The following sections describe older measurements.

## Released Sphinx image

We used the published Linux AMD64 Eden CLI 2.41.1 and the released
Sphinx Full 0.13.0 image. The [release record](../proof/sphinx-released-0.13.0.json)
identifies the exact CLI, SDK, engine, archive and Docker image. The
[per-project results](../proof/sphinx-released-0.13.0.csv) cover 301 projects
and 872 HTTP/1.1 cases. All six stages used the same cases in the same order.

| Stage | PyJWT forwarded | PyJWT blocked | All forwarded | All blocked |
| --- | ---: | ---: | ---: | ---: |
| Baseline through Sphinx | 20 | 0 | 872 | 0 |
| Shadow | 20 | 0 | 872 | 0 |
| Promoted to enforcement | 15 | 5 | 758 | 114 |
| Removed | 20 | 0 | 872 | 0 |
| Installed directly in enforcement | 15 | 5 | 758 | 114 |
| Removed again | 20 | 0 | 872 | 0 |

Shadow recorded five would-be refusals for PyJWT and 114 across the
catalogue. Both enforcement paths returned HTTP 403 for those cases.
No refused request reached the origin. Every other request returned
HTTP 200 and reached the origin exactly once with the expected method,
request target and body. There were no module worker errors. The 5,232
requests exclude endpoint and interlay setup probes.

One policy read returned HTTP 429 during direct installation for
`CVE-2026-94127`. We excluded that incomplete attempt, then ran the
ten remaining projects on a fresh test listener with paced management
requests. Each project contributes one complete result. If a read is
rate limited, wait before checking the installed revision and counters.
Reconcile the state before repeating any change.

To repeat the example, [build and test PyJWT](README.md#try-the-pyjwt-example),
[connect to your test listener](../docs/sphinx-remediation.md#connect-to-the-test-service)
and [run the six stages](#run-a-listener-comparison). Use the released CLI
for installation as well as local testing. The test used the project
directory, a running interlay named `web` and evidence policy `none`.
Use a fresh test interlay if your existing one requires more evidence.

The CLI ran on a Linux development host for local tests and on the
Service’s loopback network for management commands. Both used the
same executable. The test used an already acquired image, active
test licensing and a synthetic counting origin. It did not exercise
customer sign-in, managed image download, Registry publication or a
vulnerable application. Checks compared method, target and body at the
origin. Header preservation and complete response equivalence were
outside this test.

**Coverage matters.** 81 projects demonstrated both decisions. The
other 220 demonstrated forwarding only. The [index](INDEX.md) identifies
the 11 entries without a measurement in this run. A successful case does
not establish complete vulnerability coverage, a tier or a Lean proof.
The older preview observations below are retained for comparison.

## Local CLI check

On 23 December 2026, the released Linux AMD64 [Eden CLI 2.41.1](../proof/cli-encoding-2.41.1.json)
built and tested the 301 [projects](INDEX.md) available then. PyJWT passed
first with 15 continuations and five refusals. The
[per-project results](../proof/local-encoding-2.41.1.csv) cover 872 decisions,
including 758 continuations and 114 refusals. All matched expectations.
81 projects tested both outcomes. The 220 continuation-only projects
provide no evidence of refusal behavior.

Every project reported `isolated_compatible`, `unsigned` and a null tier.
A second test with example packaging metadata reported
`isolated_runtime_verified` for each project. Each unsigned local release
matched its tested Runtime digest. We checked the executable and source
inside the two archives, including the license and README. The totals count
each case once. The run made no listener requests or Registry calls.

The [first released CLI run](../proof/cli-2.41.1.json) and
[private CLI preview](../proof/preview-2.41.0.json) matched the
[original case and executable digests](../proof/local-checks-2.38.2.csv).
Between the preview and the released run, twelve callbacks changed and 42 projects gained cases.
The incremental offline comparison retested the [bundled Brotli](bundled-brotli-stream-guard/README.md),
[FrankenPHP](frankenphp-brotli-decoder-out-of-bounds-write-guard/README.md),
[aiohttp](aiohttp-concatenated-stream-guard/README.md) and
[Serv-U](solarwinds-serv-u-deflate-request-guard/README.md) modules. We reused
the prior results for 297 projects with identical inputs. The size guards now
read parsed headers. A plain-text body containing a header-like line passes.
These controls test the encoded size policy. They do not test a decoder.
Use the [current project index](INDEX.md) to see which inputs still match
the [original image run](#private-listener-run), the released image or
the [Service fixture](#service-fixture). The revised JSON and
[Airflow projects](../docs/verification/request-compatibility.md#airflow-run-notes)
have separate [branch checks](../proof/branch-checks.json). Earlier listener
observations apply only to the versions that ran.
[Check the earlier release archive and compare the inputs](../proof/README.md#reproduce-the-earlier-cli-check).

Eleven sources compiled separately at the time. Ten remain standalone.
Seven HTTP/3 modules need a semantic producer and remain on hold.
Next.js needs an application header change beyond the permitted fields.
Marimo has a guard hold and Barracuda is withdrawn.

## Log4j edit checks

The [Log4j project](README.md#choose-block-or-sanitize) was added after the
released-image checks. On 25 December 2026, the published CLI 2.41.1 built
the module but rejected `edit` in the test file. A development build of
CLI 2.42.2 compiled the same executable, matched two continuations and
three exact edit proposals and created the unsigned local release.

In earlier isolated tests with CLI 2.42.0 and Full Service 1.174.0,
both a source install and a signed-file install used that same executable.
Each 15-request run delivered four unchanged and six corrected bodies
exactly once, with the expected byte lengths. Four Block refusals and one
rejected correction under Sanitize had zero origin deliveries. The
receiver accepted inert text on one HTTP/1.1 route. These observations are
limited to that module, development build and request set.

A separate [project snapshot](https://github.com/eden-dev-inc/cve/tree/4884f043210a510ce6f47e6f1caccb28ebdaced7/projects/log4j-jndi-lookup-guard)
went through a network-isolated Registry with disposable signing identities,
a simulated prior qualification and a synthetic software target.
The authorized upload and identical retry created one version and one
storage write. An unauthorized publisher could not write. The pull matched
all 15,360 Runtime bytes, and the verifier checked both signatures and
recovered the 24,576-byte signed file. No production record, tier or
application qualification follows from this packaging test.

## Service fixture

On 23 December 2026, the released Linux AMD64 CLI drove an isolated
HTTP/1.1 listener on a test build of the Sphinx 0.13.0 Service.
An instrumented client checked responses and a counting origin verified
the method, request target and body. The listener ran with evidence mode
`none`. A read-only user’s attempt to change the configuration returned 403.
The [results by advisory](../proof/service-encoding-2.41.1.csv) bind each
module to its source, executable and cases. We matched existing measurements
for 259 projects and tested the 42 revised projects on the same engine revision.

| Action | Requests | Reached origin | HTTP 403 | Would refuse in shadow |
| --- | ---: | ---: | ---: | ---: |
| Start with no patch | 872 | 872 | 0 | — |
| Install in shadow | 872 | 872 | 0 | 114 |
| Promote to enforcement | 872 | 758 | 114 | — |
| Remove after promotion | 872 | 872 | 0 | — |
| Install directly | 872 | 758 | 114 | — |
| Remove after direct installation | 872 | 872 | 0 | — |

Each row covers the same 872 cases. None of the 228 enforced
refusals reached the origin. For [PyJWT](pyjwt-deeply-nested-token-header-guard/README.md)
each enforcement path forwarded 15 requests and refused five.
Only the listed inputs were tested. These checks establish neither coverage
of a vulnerable application nor qualification of a released Sphinx image.

The totals use one completed comparison per project. Interrupted comparisons
remain relevant to release testing.

- The initial test origin decoded the empty Brotli stream before comparing
  bytes and returned HTTP 400 with no patch installed. For all four content
  coding checks the origin now compares the raw body and ordered content
  codings. The same unmodified request passed the baseline. The gzip cases
  check header classification with plain bytes because the CLI accepts
  UTF-8 requests. They do not verify gzip decoding.
- Tinyproxy’s original sample options produced HTTP 400 on an empty listener.
  The [updated cases](tinyproxy-connection-header-guard/vectors.json) use
  supported HTTP/1.1 connection options with the same 64 and 65 byte boundaries.
- The listener returned HTTP 502 after removal for CVE-2026-124021. An earlier
  run also saw HTTP 502 after removal for CVE-2026-114604 and HTTP 503 after
  promotion for CVE-2026-48710. All three transitions passed on the
  [released image](#released-sphinx-image). The causes of the earlier
  fixture errors remain unknown.

## Separate PyJWT listener check

On 23 December 2026 an unsigned [CLI 2.41.0 preview](../proof/preview-2.41.0.json)
installed the [PyJWT project](pyjwt-deeply-nested-token-header-guard/README.md)
from source on an isolated Linux AMD64 Full development listener. It used
unmodified Service 1.171.3 preview libraries and a synthetic origin with a
test-only request counter. In an initial check, one ordinary request reached
the origin once after promotion from shadow mode. The module recorded one
continuation and zero errors before removal.

**Wait for each shadow decision.** An unpaced run forwarded all 21 requests
but lost 18 shadow observations and recorded 18 errors. An origin arrival
alone cannot confirm that the module evaluated a request.

In a separate paced run, the CLI checked module identity and counters after
each observation. The listener received the 20 project cases and one extra
control at each of five stages, then one final removal check. Each active
mode recorded 16 continuations, five refusal decisions and zero errors.
Shadow mode forwarded all 21 requests.

| Stage | Requests | Origin arrivals | HTTP 403 |
| --- | ---: | ---: | ---: |
| Empty baseline | 21 | 21 | 0 |
| Shadow | 21 | 21 | 0 |
| After promotion | 21 | 16 | 5 |
| Direct enforcement | 21 | 16 | 5 |
| After removal | 21 | 21 | 0 |
| Additional removal check | 1 | 1 | 0 |
| **Paced total** | **106** | **96** | **10** |

The ten enforced refusals covered five cases in each enforcement mode.
The totals exclude health checks and other fixture traffic. These observations
cover only the listed controls on a development fixture. They establish no
throughput target, production image qualification or protection against
every variant. The 20 emulator cases above and the catalogue listener run
below are separate measurements.

## Private listener run

[Exact CLI, Service and image identities](../proof/preview-2.38.2.json)

On 22 December 2026, all 301 projects in the [original checkout](https://github.com/eden-dev-inc/cve/tree/05c22c7867a0ec0ada757598fb3d91fab5c7f0b8) passed their 739
[local cases](../proof/local-checks-2.38.2.csv) with the Eden CLI 2.38.2
preview. Of those cases, 695 continued and 44 were refused as expected.
Only 39 projects included refusals. The other 262 checked continuations alone.

On 23 December 2026, all 301 projects ran on a private Sphinx Full 0.13.0
HTTP/1.1 listener for Linux AMD64 with Service 1.176.1. Each directory
installation used the executable measured by its local CLI check.
The [observations](../proof/sphinx-preview-2.38.2.csv) also identify 11
standalone modules that passed only the compile check in this comparison.

## What reached the origin

Each of the 739 cases ran once in each mode against an isolated origin
that returned HTTP 200 and counted requests. Shadow evaluation recorded
what the module would do while forwarding each request exactly once.

| Mode | Forwarded | HTTP 403 | Origin requests | Refusals observed by the module |
| --- | ---: | ---: | ---: | ---: |
| Empty baseline | 739 | 0 | 739 | — |
| Shadow | 739 | 0 | 739 | 44 |
| Enforcement | 695 | 44 | 695 | 44 |

All 44 enforced refusals stopped before the origin. The three batches
covered 101, 100 and 100 projects. Within each batch the Service stayed
in the same process. There were no worker errors or restarts. Removing
each module left the patch list empty. Each of the 24 additional requests
after removal reached the origin once.

These paced checks cover the listed inputs and listener decisions. They
establish no application-level guarantee, performance target, verified
tier or Lean proof. The private image and local test files are unpublished.
All [release and deployment holds](../docs/patch-readiness.md) still apply.

## Which check ran

| Preview column | What was observed |
| --- | --- |
| listener | The project passed the local CLI checks. Its executable ran in shadow mode and in enforcement on an HTTP/1.1 listener. |
| compile only | The unsigned ELF has its single expected export and zero imports. The listener comparison did not install it. |
| unmeasured | No matching record for the current project and cases. Check the changed inputs before reuse. |

## Run a listener comparison

[Check your Service context](../docs/sphinx-remediation.md#connect-to-the-test-service)
and substitute its name for `sphinx` below. Use a dedicated test interlay
named `web`, an empty patch list and an isolated counting origin that
returns HTTP 200. Keep real users and credentials out of the test.
If policy requires evidence, add `--evidence "$RECEIPT"` to each install
with the signed receipt for that executable.

For a project that proposes edits, first check [both action lists](README.md#choose-block-or-sanitize).
Use `--action sanitize` on **both** installs in steps 3 and 6. Keep
the same executable for the default Block comparison after step 7.
For every other project, use the commands as written.

1. Follow [the Linux setup](README.md#try-the-pyjwt-example). For a first build, run `eden patch build "$project"` and `eden patch test "$project"`. Otherwise [retest or rebuild](README.md#rebuild-a-project). Compare the artifact digest and case count to the local results. Check the source and case files with `sha256sum "$project/src/lib.rs" "$project/vectors.json"`.
2. Run `eden --context sphinx interlay patch-policy get web` and check that the listener is running with no patches. As a baseline, send each recorded request to this test listener and confirm a single origin hit. Use the exact UTF-8 bytes of the decoded JSON string, including CRLF and body bytes. Keep the destination fixed to the test listener.
3. Run `eden --context sphinx patch install web "$project" --name trial --shadow`. Check that the reported digest matches the build and that the mode is `shadow`. Send each case once. After each request, read `eden --context sphinx interlay patch-policy get web` until one decision appears. Compare that decision, the HTTP status and the origin count with the table below.
4. Run `eden --context sphinx patch promote web trial`. Confirm a newer interlay revision, the same executable digest and mode `enforce`. Repeat the cases and compare the change in the counters for each request.
5. Run `eden --context sphinx patch remove web trial --confirm`. Confirm the patch list is empty with `eden --context sphinx interlay patch-policy get web`. Repeat the baseline. Each request should return HTTP 200 and reach the origin once.
6. Install directly with `eden --context sphinx patch install web "$project" --name trial`. Confirm a newer revision, the same executable digest and mode `enforce`. Send each case once. Check the decision counters, HTTP status and origin hits against the enforced columns below. The results should match promotion in step 4.
7. Run `eden --context sphinx patch remove web trial --confirm` again. Confirm an empty patch list and repeat the baseline one last time before testing another project.

| Expected decision | Shadow status | Shadow origin hits | Enforced status | Enforced origin hits |
| --- | ---: | ---: | ---: | ---: |
| continue | 200 | 1 | 200 | 1 |
| refuse | 200 | 1 | 403 | 0 |
| edit with Sanitize | 200 | 1 unchanged | 200 | 1 corrected |

For an editor, after step 7 repeat the direct install **without** `--action`.
Confirm the policy reports `block`. Each proposed edit now returns 403 with
zero deliveries. Remove the module again and repeat the baseline.

Read the counters after each case. Each Continue increases `continued` by
one and each Refuse increases `refused` by one. Each edit increases
`proposed_edits` by one. Under Block it also increases `refused` by one.
Check that other counters stay unchanged and `errors` stays zero.
Shadow evaluation is asynchronous. Wait for each decision before continuing.

At the origin, compare the method, request target and exact body bytes on
every delivery, including baselines. For corrections, use offsets in the
original request bytes. Compare Content-Length with the number of **bytes**
in the delivered body, including any UTF-8 replacements. Check that each
X-Test value arrived unchanged and in order. Stop if a length is missing
from a body request, repeated or incorrect.

For an editor, keep [the receiver fields](../proof/README.md#target-listener-observations)
with the body digest from the same delivery. Read them at the origin.
Copying them from the input file would hide a forwarding error. A blocked
request must have no delivery and no receiver fields.

A timeout, a missing or extra decision while installed, or an unexpected origin count leaves the case unconfirmed. A paced run cannot establish throughput or completeness under load.

## Test a signed PyJWT file

On 23 December 2026, we tested version `0.1.0` of the
[PyJWT module](pyjwt-deeply-nested-token-header-guard/README.md) as a signed
`.epatch` on a private Sphinx Full 0.13.0 Linux AMD64 listener with Service
1.176.1 and CLI 2.38.2. The package contained the same 6,928-byte executable
as the [local CLI result](../proof/local-checks-2.38.2.csv). The test used a
temporary local publisher key that was erased after signing. An enrolled
publisher uses a separately authorized identity for Registry distribution.

The signed-file result applies only to that package. The current project
README includes the full patch notice, which changes both archive digests.
See the [input comparison](../proof/README.md#verify-the-preview-inputs).

The listener forwarded to a test origin that returned HTTP 200 and counted
requests. Each row below used the same 20 [project cases](pyjwt-deeply-nested-token-header-guard/vectors.json).

| Step | HTTP 200 | HTTP 403 | Origin requests | Refusals observed by the module |
| --- | ---: | ---: | ---: | ---: |
| Empty baseline | 20 | 0 | 20 | — |
| Direct enforcement | 15 | 5 | 15 | 5 |
| Removal | 20 | 0 | 20 | — |
| Shadow | 20 | 0 | 20 | 5 |
| Promotion to enforcement | 15 | 5 | 15 | 5 |
| Final removal | 20 | 0 | 20 | — |

None of the enforced refusals reached the origin. There were no worker
errors or restarts. The Service stayed in the same process and its readiness
check returned HTTP 200 before and after. This verifies the signed-file
workflow for these cases. It gives no application-level guarantee, Lean
proof, Registry tier or publication approval.

### Repeat the signed-file check

[Verify your Service context](../docs/sphinx-remediation.md#connect-to-the-test-service).
Use an empty test interlay called `web` and an isolated counting origin. Follow the [PyJWT setup](README.md#try-the-pyjwt-example)
and [private packaging steps](README.md#optional-private-packaging) to create
`dist/release.epatch`. Keep the signing key outside the project. Check
`PUBLISHER_PIN` through an independent trusted channel and meet the
interlay’s evidence policy before installing.

From the repository root, set the file path and confirm the empty baseline.
Send the 20 recorded requests one at a time, comparing status and origin
counts with the table. Repeat this comparison after **each** change below.

```sh
project=projects/pyjwt-deeply-nested-token-header-guard
file="$project/dist/release.epatch"
eden --context sphinx interlay patch-policy get web
```

Use direct enforcement only on an isolated test listener. Verify the
executable digest against the build and read the policy counters after
each request.

```sh
eden --context sphinx patch install web "$file" --name pyjwt-file --publisher-pin "$PUBLISHER_PIN"
eden --context sphinx interlay patch-policy get web
```

Remove the module and verify that all 20 requests reach the origin again.

```sh
eden --context sphinx patch remove web pyjwt-file --confirm
eden --context sphinx interlay patch-policy get web
```

Install the same file in shadow mode. Wait for each decision before the
next request. Confirm the same executable digest and five observed refusals.

```sh
eden --context sphinx patch install web "$file" --name pyjwt-file --publisher-pin "$PUBLISHER_PIN" --shadow
eden --context sphinx interlay patch-policy get web
```

After checking the shadow results, promote the same installed module and
repeat the cases. The interlay configuration revision should advance. In
this run it changed from 3 to 4 while the executable digest and patch
version `0.1.0` stayed the same.

```sh
eden --context sphinx patch promote web pyjwt-file
eden --context sphinx interlay patch-policy get web
```

Remove it, confirm the patch list is empty and repeat the baseline.

```sh
eden --context sphinx patch remove web pyjwt-file --confirm
eden --context sphinx interlay patch-policy get web
```
