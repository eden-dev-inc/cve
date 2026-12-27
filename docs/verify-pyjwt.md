# Verify the PyJWT HTTP/1 guard

Use the [PyJWT project](../projects/pyjwt-deeply-nested-token-header-guard/README.md)
to check CVE-2026-102265. It can block a request before the application
reads its token. It leaves allowed requests unchanged. A valid but deeply
nested header can also be blocked. Keep the upstream fix in place.

| PyJWT | Purpose |
| --- | --- |
| [2.13.0](https://github.com/jpadilla/pyjwt/security/advisories/GHSA-8wjv-2p76-3863) | Affected application version in the comparison |
| [2.14.0](https://pyjwt.readthedocs.io/en/stable/changelog.html) | First fixed version and a compatibility control |
| [2.15.1](https://pypi.org/project/PyJWT/2.15.1/#files) | Fixed version used for the repeatable offline library check |

## Build and test locally

Use a clean checkout of the branch you intend to test on Linux AMD64.
Install Python 3.11 or newer and check the [build prerequisites](../projects/README.md#try-the-pyjwt-example)
for Rust, the linker, SDK symlinks, Bubblewrap and user namespaces.
Use its latest verified Eden CLI and the [SDK supplied in the checkout](../projects/README.md#which-sdk-do-these-modules-use).
To compare with the [current CLI run](../proof/cli-current.json), follow
the [branch check](../projects/README.md#check-the-branch). Confirm the archive
and repeat the listener steps before attributing results to a newer image.
In a release job, put the verified executable selected for that branch
first on `PATH`. A developer using the public channel can [check for updates](../projects/README.md#check-your-tools).
Record the actual commit and tool versions for each run. No sign-in,
license or Registry access is required for the local test.

```sh
git rev-parse HEAD
eden --version
python3 -B scripts/check-patches.py --advisory CVE-2026-102265
project=projects/pyjwt-deeply-nested-token-header-guard
eden patch build "$project"
eden patch test "$project"
```

Match `artifact_sha256` in both reports. Check `sdk_sha256` against
the project's `patch.toml` and `sdk_manifest_sha256` against
`sha256sum projects/sdk/release.json`. If the SDK check fails, restore
the project and SDK together. If you already built the module, follow
[the rebuild instructions](../projects/README.md#rebuild-a-project).

Expect 20 cases, 15 continuations and five refusals. The
[local cases](../projects/pyjwt-deeply-nested-token-header-guard/vectors.json)
exercise a query parameter, a bearer token, a cookie, a JSON field and a
form field. Check for `runtime.status` of `isolated_compatible`. The
module is unsigned at this point. The test grants no evidence tier.

## Optional offline library check

This adds valid, locally signed tokens to the emulator comparison. It
requires Python 3.11 or newer. Download the exact compatibility wheel into
a temporary directory, then run the check from the repository root.
The [checker](../scripts/test-pyjwt-compatibility.py) verifies the wheel
digest before importing it. No package installation or customer keys are needed.

```sh
inputs=$(mktemp -d)
wheel="$inputs/pyjwt-2.15.1-py3-none-any.whl"
curl --fail --proto '=https' --output "$wheel" \
  https://files.pythonhosted.org/packages/50/ca/44de4e75f8aadc457f0634be3b542815078ded46dca30efb960edeecad6e/pyjwt-2.15.1-py3-none-any.whl
printf '%s  %s\n' 42d59d631f7768a1028a64c7ff581a9bf7519804daf91fc5b6c56e30eec5e193 "$wheel" | sha256sum --check -
python3 -IBS scripts/test-pyjwt-compatibility.py --wheel "$wheel"
```

The last command runs offline in a fresh temporary project. It checks all
20 cases and verifies three freshly signed tokens locally. The emulator must
continue each token in all five request locations. Each test rebuilds the
source and the script checks both sets against the same executable digest.
Expect `cases_passed` of 20, `ordinary_passed` of 15 and a null `tier`.
Keep the report with your commit. The script removes its scratch files.
Delete your copy of the wheel when finished.

## Check the running listener

Use an authorized [isolated Service context](sphinx-remediation.md#connect-to-the-test-service)
called `sphinx` with a test HTTP/1 interlay named `web` and a counting
application. Keep the listener's evidence policy. If required, use the
[matching evidence receipt](../projects/README.md#try-a-module-on-a-test-listener).
Only send synthetic controls to the isolated listener. Do not use production tokens.

1. Verify an empty patch list. Record the response and count at the application for each control before installing.
2. Install the tested directory in shadow mode and compare the reported module digest with the build. Repeat the controls and wait for each decision. Every request should still reach the receiver exactly once.
3. Promote the same module. Check for five HTTP 403 responses with zero receiver arrivals for those requests. Each allowed request should arrive once, unchanged.
4. Remove the module and confirm that the original baseline returns.

Run one group at a time and check the observations above before moving on.

```sh
unset EDEN_CLI_SERVICE_URL EDEN_CLI_BEARER_TOKEN EDEN_CLI_ORGANIZATION
eden --context sphinx doctor
eden --context sphinx interlay patch-policy get web

eden --context sphinx patch install web "$project" --name pyjwt --shadow
eden --context sphinx interlay patch-policy get web

eden --context sphinx patch promote web pyjwt
eden --context sphinx interlay patch-policy get web

eden --context sphinx patch remove web pyjwt --confirm
eden --context sphinx interlay patch-policy get web
```

If you stop in shadow, add `--shadow` to the removal command. Stop on a
missing decision, an increased error count or a digest mismatch. A missing
request alone cannot establish a refusal. Match the HTTP response, module
counter and application log. Check direct installation separately by
omitting `--shadow` on a cleared listener, then repeat the removal.

## What was measured

We built and packaged the module with the published CLI. We installed
the signed file on an isolated HTTP/1 listener running the
[released Full image](../proof/release-target.json) and counted deliveries
at the receiver. To repeat the file installation,
use the [signed-file instructions](../projects/PREVIEW.md#repeat-the-signed-file-check)
and the same independent publisher pin throughout. Compare the phases
below with the [recorded events](../proof/listener-current.json) for
`CVE-2026-102265`. Repeat the checks when inputs change.

| Phase | Supplied controls | Arrived at receiver | Blocked before arrival |
| --- | ---: | ---: | ---: |
| Baseline | 20 | 20 | 0 |
| Shadow | 20 | 20 | 0 |
| Promoted | 20 | 15 | 5 |
| Removed | 20 | 20 | 0 |
| Installed directly | 20 | 15 | 5 |
| Cleared | 20 | 20 | 0 |

Of 120 requests, 110 arrived at the receiver. The ten enforced refusals
never reached it. The module reported zero worker errors. This check used
a disposable test key. It establishes listener behavior for the supplied
requests only. The [public release still needs qualification](patch-readiness.md#release-intake).

The [earlier private measurements](verification/pyjwt-http1.md) include a
separate application comparison using all three PyJWT versions, six phases and five additional
valid-token requests per phase. All 90 valid requests reached the
application and returned 200. All 30 enforced refusals returned 403
without reaching the application. The 330 other requests reached the
application and returned 401. These checks establish the observed HTTP/1
behavior only. Other input formats and traffic outside the listener
remain untested. The module does not rewrite signed tokens.

## Before claiming Tier 3

The [signed lab comparison](https://github.com/eden-dev-inc/cve/tree/f9cd8fe128a4f1013009ce247ed589e08629b73e/cve/CVE-2026-102265/http-request-filter/evidence)
belongs to a different executable. None of its signatures or proof
claims transfers to this module. The public Registry release, independent
production download, Tier 3 and Lean verification remain pending.

Complete the [verification record](tier-3-verification-record.md) for
the exact signed release. Follow the [publisher and reader checks](../projects/README.md#distribute-through-the-registry).
Use the real immutable version ID and an independent publisher pin. A
reviewer must verify the matching signed installation, origin comparison,
release metadata and downloaded bytes before reporting a verified tier.
