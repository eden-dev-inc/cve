# Sphinx 0.13 preview on Linux AMD64

On 22 December 2026 we ran the [local projects](INDEX.md) against a private Sphinx Full preview. Use this page to compare the same inputs on an isolated development listener. The image ID identifies the local build. Use a matching test installation to reproduce these observations.

## Which check ran

| Preview column | What was observed |
| --- | --- |
| listener | The project passed the local CLI checks. Its executable ran in shadow mode and in enforcement on an HTTP/1.1 listener. |
| compile only | The source produced an x86-64 shared object with the expected single export and zero imports. We left it unloaded. |
| unmeasured | No matching record for the current project and cases. Check the changed inputs before reuse. |

[Local results](../proof/local-checks-1.0.0.csv) · [Listener and compilation records](../proof/sphinx-preview-1.0.0.csv) · [Project setup](README.md)

## Repeat the listener comparison

Use a dedicated test interlay named `web`, an empty patch list and an isolated origin that returns HTTP 200 and counts requests. The origin for this comparison had no application effects. Keep real users and credentials out of the test. The listener allowed local isolated modules under its existing evidence policy of `none`. If your policy requires evidence, meet those requirements first.

1. Follow [the Linux setup](README.md#try-the-pyjwt-example). Run `eden patch build "$project"` and `eden patch test "$project"`. Compare the artifact digest and case count to the local results. Check the source and case files with `sha256sum "$project/src/lib.rs" "$project/vectors.json"`.
2. Run `eden interlay patch-policy get web` and check that the listener is running with no patches. As a baseline, send each recorded request to this test listener and confirm a single origin hit. Use the exact UTF-8 bytes of the decoded JSON string, including CRLF and body bytes. Keep the destination fixed to the test listener.
3. Run `eden patch install web "$project" --name trial --shadow`. Check that the reported digest matches the build and that the mode is `shadow`. Send each case once. After each request, read `eden interlay patch-policy get web` until one decision appears. Compare that decision, the HTTP status and the origin count with the table below.
4. Run `eden patch promote web trial`. Confirm the same digest and mode `enforce`. Repeat the cases and compare the change in the counters for each request.
5. Run `eden patch remove web trial --confirm`. Check that the patch list is empty before trying the next module. Recheck the baseline to confirm removal.

| Expected decision | Shadow status | Shadow origin hits | Enforced status | Enforced origin hits |
| --- | ---: | ---: | ---: | ---: |
| continue | 200 | 1 | 200 | 1 |
| refuse | 200 | 1 | 403 | 0 |

For each request exactly one of `continued` and `refused` must increase by one, with no increase in `errors`. A timeout, a missing or extra decision or an unexpected origin count leaves the case unconfirmed. Shadow evaluation is asynchronous. In an earlier back-to-back trial, the first 11 projects recorded 33 shadow errors across 44 cases and zero enforcement errors. We excluded that trial from the table. The recorded comparison waited for each decision before sending the next case. This procedure measures behavior with one request at a time. It makes no claim about throughput or completeness under load.

## Recorded results

We measured all 301 linked projects. All 739 recorded cases matched the expected decision in both modes, with zero worker errors in these paced comparisons. Of those projects, **39 exercised both decisions and 262 only checked ordinary traffic**. Ordinary requests alone cannot demonstrate mitigation.

| Listener state | HTTP 200 | HTTP 403 | Origin hits | Origin hits for a blocked request |
| --- | ---: | ---: | ---: | ---: |
| Empty baseline | 739 | 0 | 739 | — |
| Shadow | 739 | 0 | 739 | — |
| Enforcement | 695 | 44 | 695 | 0 |

The 44 shadow refusals were observations. Each corresponding request still reached the origin once. Enforcement blocked those same cases. Every project ended with an empty patch list. The first session completed 281 projects before the next install returned HTTP 401. A fresh isolated session completed the remaining 20 on the same image and CLI. We excluded the incomplete comparison, then checked that each advisory had exactly one complete result.

The remaining 11 sources passed a separate compilation and binary inspection. Seven require HTTP/3 controls, two require an edit-capable host, one has a guard hold and one is withdrawn. See the [index](INDEX.md) for the reason on each row. Blank measurement cells in the [CSV](../proof/sphinx-preview-1.0.0.csv) mean no listener test ran.

### PyJWT example

For [CVE-2026-102265](pyjwt-deeply-nested-token-header-guard/) the listener forwarded all 20 baseline requests and all 20 shadow requests. The module recorded five refusals in shadow mode. In enforcement, 15 requests reached the origin once each and five received HTTP 403 before the origin. Removing the module left the patch list empty.

We also tested the same 6,928-byte module against an isolated application running PyJWT 2.15.1 with synthetic inputs. In a separate 32-request comparison, installing the local project, promoting from shadow and installing a signed local file each blocked the same six requests and forwarded the other 26 once each. Shadow mode allowed all 32 through. The module refused requests without rewriting them. After removal all 32 requests reached that test application. The check covered the documented HTTP locations and depth policy. A legitimate token can also exceed the limit. Keep PyJWT updated and verify signatures normally. It does not establish protection for untested inputs, opaque traffic or non-HTTP paths.

## Exact inputs

| Input | Identifier |
| --- | --- |
| Service | 1.176.0 on revision `6e65240ee2869056d9bf517ba0117619900c213d` |
| Service executable SHA-256 | `b69a3102f89340a3c540db645b1c37fc78d03fa0bdd94d2af3b2d89e356c8e5b` |
| Sphinx Full image ID | `sha256:6f023d4ac0565ae64ca9001162e9324493c3d3ea13777cf763d97ffe06f3da1d` |
| Eden CLI 2.38.0 preview SHA-256 | `e380eb7ea6e8a9882a0fb4321fdf05593492634e5accaf889dd00e941f1257a2` |
| SDK archive SHA-256 | `8cb1de445fff57f8a6d552326e3c4f668e9dc87b74d44424d6d1fcd5f271fbfb` |
| Target and Rust toolchain | `x86_64-unknown-linux-gnu` and `nightly-2026-09-17` |

Match each advisory to its own source, case file and executable even when the executable digest is shared. The image used an isolated worker. The measurements grant no Registry tier, Lean proof or authorization to publish. Existing [holds](../docs/patch-readiness.md) still apply.
