# Sphinx 0.13 preview with the protocol SDK

On 22 December 2026, all 301 [CLI projects](INDEX.md) passed their 739
[local cases](../proof/local-checks-2.38.2.csv) with the Eden CLI 2.38.2
preview. Of those cases, 695 continued and 44 were refused as expected.
Only 39 projects included refusals. The other 262 checked continuations alone.

On 23 December 2026, all 301 projects ran on a private Sphinx Full 0.13.0
HTTP/1.1 listener for Linux AMD64 with Service 1.176.1. Each directory
installation used the executable measured by its local CLI check.
The [observations](../proof/sphinx-preview-2.38.2.csv) also identify 11
standalone modules that passed only the compile check in this comparison.

[Project setup](README.md) · [Exact preview builds](../proof/preview-2.38.2.json) ·
[Verify this checkout](../proof/README.md#verify-the-preview-inputs) ·
[Signed PyJWT file](#test-a-signed-pyjwt-file)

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

Use a dedicated test interlay named `web`, an empty patch list and an isolated origin that returns HTTP 200 and counts requests. Keep real users and credentials out of the test. If your policy requires evidence, meet those requirements first.

1. Follow [the Linux setup](README.md#try-the-pyjwt-example). Run `eden patch build "$project"` and `eden patch test "$project"`. Compare the artifact digest and case count to the local results. Check the source and case files with `sha256sum "$project/src/lib.rs" "$project/vectors.json"`.
2. Run `eden interlay patch-policy get web` and check that the listener is running with no patches. As a baseline, send each recorded request to this test listener and confirm a single origin hit. Use the exact UTF-8 bytes of the decoded JSON string, including CRLF and body bytes. Keep the destination fixed to the test listener.
3. Run `eden patch install web "$project" --name trial --shadow`. Check that the reported digest matches the build and that the mode is `shadow`. Send each case once. After each request, read `eden interlay patch-policy get web` until one decision appears. Compare that decision, the HTTP status and the origin count with the table below.
4. Run `eden patch promote web trial`. Confirm a newer interlay revision, the same executable digest and mode `enforce`. Repeat the cases and compare the change in the counters for each request.
5. Run `eden patch remove web trial --confirm`. Check that the patch list is empty before trying the next module. Recheck the baseline to confirm removal.

| Expected decision | Shadow status | Shadow origin hits | Enforced status | Enforced origin hits |
| --- | ---: | ---: | ---: | ---: |
| continue | 200 | 1 | 200 | 1 |
| refuse | 200 | 1 | 403 | 0 |

For each request exactly one of `continued` and `refused` must increase by one, with no increase in `errors`. A timeout, a missing or extra decision or an unexpected origin count leaves the case unconfirmed. Shadow evaluation is asynchronous. Wait for each decision before continuing. A paced run cannot establish throughput or completeness under load.

## Test a signed PyJWT file

On 23 December 2026, we tested version `0.1.0` of the
[PyJWT module](pyjwt-deeply-nested-token-header-guard/README.md) as a signed
`.epatch` on a private Sphinx Full 0.13.0 Linux AMD64 listener with Service
1.176.1 and CLI 2.38.2. The package contained the same 6,928-byte executable
as the [local CLI result](../proof/local-checks-2.38.2.csv). The test used a
temporary local publisher key that was erased after signing. An enrolled
publisher uses a separately authorized identity for Registry distribution.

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

Use a dedicated test interlay called `web`, an empty patch list and an
isolated counting origin. Follow the [PyJWT setup](README.md#try-the-pyjwt-example)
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
eden interlay patch-policy get web
```

Use direct enforcement only on an isolated test listener. Verify the
executable digest against the build and read the policy counters after
each request.

```sh
eden patch install web "$file" --name pyjwt-file --publisher-pin "$PUBLISHER_PIN"
eden interlay patch-policy get web
```

Remove the module and verify that all 20 requests reach the origin again.

```sh
eden patch remove web pyjwt-file --confirm
eden interlay patch-policy get web
```

Install the same file in shadow mode. Wait for each decision before the
next request. Confirm the same executable digest and five observed refusals.

```sh
eden patch install web "$file" --name pyjwt-file --publisher-pin "$PUBLISHER_PIN" --shadow
eden interlay patch-policy get web
```

After checking the shadow results, promote the same installed module and
repeat the cases. The interlay configuration revision should advance. In
this run it changed from 3 to 4 while the executable digest and patch
version `0.1.0` stayed the same.

```sh
eden patch promote web pyjwt-file
eden interlay patch-policy get web
```

Remove it, confirm the patch list is empty and repeat the baseline.

```sh
eden patch remove web pyjwt-file --confirm
eden interlay patch-policy get web
```
