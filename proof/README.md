# SDK checks and release evidence

The [current CLI sweep](cli-current.json) covers 1840 CLI projects and
identifies the other ten by reason. [Repeat the branch check](../projects/README.md#check-the-branch)
on clean copies. Compare the actual CLI and SDK digests before comparing
outputs. The [release target](release-target.json) records the Linux AMD64
CLI and Sphinx archive identities. A matching archive alone cannot establish
that a listener installed a module or forwarded the expected bytes.

Run `python3 -B scripts/check-patches.py` from the repository root for
the recorded counts on this checkout. The offline summary counts each
project case once. It separates continuations, refusals and proposed edits.
A project with only continuations still needs an intervention case to
show protection. These checks award no evidence tier.

The [route samples](route-samples.json) are a separate offline comparison.
The CLI reproduced 137 continuations and 71 refusals in 208 executions
across 31 projects. Of these, 25 repeat a project control that continued.
[Repeat the comparison](../docs/verification/request-compatibility.md#route-samples)
before deciding which normal requests need an application check. Compare
the returned module, vector and decision digests with the recorded checks.
The summary excludes these samples from project and listener counts.

The [aiohttp comparison](aiohttp-compatibility.json) records ordinary inputs
accepted by a local receiver and the results from five modules in isolation.
[Reproduce both sides](../docs/verification/request-compatibility.md#compare-ordinary-aiohttp-requests).
The results do not count toward installed evidence or an evidence tier.

[Branch checks](branch-checks.json) record the verified branch CLI used
for revised modules. For a fresh run, use the latest verified executable
from your selected CLI branch and the SDK from this checkout. Build and
test each revised project. Compare the module, cases, decisions and SDK
hashes. Record the actual CLI version and executable hash with the run.
These are offline checks. Earlier listener and released CLI observations
stay with the source, cases and candidate version they measured.

[Source index](sdk-catalogue.csv) · [Project coverage](../projects/INDEX.md) ·
[Build instructions](../docs/sdk-catalogue.md) · [Release requirements](../docs/epatch-standard.md)

The source index binds each of 1850 advisory IDs to its single current
callback, SHA-256, version, profile, capabilities and release intake.
A blank migration cell means the advisory has no ledger entry.

## Target listener observations

The [current image target](release-target.json) identifies the release to
test. Check the original archive, then follow the [listener comparison](../projects/PREVIEW.md#run-a-listener-comparison).
Keep the original observations private for review. The catalogue reports
`pending` for every available project without a reviewed observation.
Earlier runs never fill in gaps, even if the version labels match.

[Reviewed events](listener-current.json) cover 261 signed local files that still match this branch.
Eight revised policies and two PHP projects with more test cases need
a new listener check. The PHP programs have the same executable digests.
The checker verifies the original cases as a prefix of the new list and
checks all new decisions. It uses
[ten previous CLI measurements](listener-prior-checks.json) to reconstruct
the exact original CLI run. It rejects observations on superseded modules.
The earlier
[271-project report](https://github.com/eden-dev-inc/cve/blob/b239d2301e2b571650ea39955c7e37c4289b5f58/proof/listener-current.json)
remains available for comparison.
Of the 261 retained results, 152 show only unchanged traffic. Check the
[per-project status](../projects/INDEX.md) and [observed deliveries](../projects/PREVIEW.md#signed-files-on-the-target-image)
before drawing conclusions about a particular patch. The current CLI
sweep is independent of this installed run. In the release target,
`cli` identifies the tool for the offline checks and `listener_cli`
identifies the earlier tool that installed these modules. The installer
and the image must both match the listener record. When replacing the
entire run with the current CLI, remove `listener_cli` or set it to the
same manifest as `cli`.

The public record
leaves out 11 private controls, 13 held projects and five projects awaiting
application review. The [unresolved listener checks](../projects/PREVIEW.md#unresolved-listener-checks)
are also excluded. Ten standalone sources have no local CLI project.

For maintainers, `listener-current.json` is optional. Add it only with an
independently reviewed run, its file SHA-256 in `listener_sha256` in the
target record and the updated target digest in the checker. Exclude
credentials, account IDs, raw traffic, logs and timings. A digest binds
the reviewed files. It cannot establish that a listener was running.

* Use schema `eden.catalogue.listener.v1`. Record `archive_sha256` and
  `archive_bytes` from the original OCI file, `cli_sha256` from the
  executable and `cli_record_sha256` from the CLI report for that run.
  New runs use [the current measurements](cli-current.json). The retained
  subset still points to [the original CLI report](https://github.com/eden-dev-inc/cve/blob/b239d2301e2b571650ea39955c7e37c4289b5f58/proof/cli-current.json).
* Key `advisories` by the IDs actually measured. Each entry contains the
  installed `artifact_sha256`, integer `worker_errors` and observed `events`.
  Include each case once per stage, in file order. The stages are
  `baseline`, `shadow`, `promoted`, `removed`, `direct` and `cleared`.
  Editors also require `default` and `restored` after the Sanitize run.
* Each event records `stage`, zero-based `index`, `mode`, `action`,
  `decision` from the case, integer HTTP `status`, integer `deliveries`,
  boolean `edited` and cumulative `counters` for that stage in the order
  continued, refused, proposed edits. Record null for mode, action and
  counters while the module is absent.
* Record `wire_sha256` on the original request. For `original_sha256` and
  `delivered_sha256`, hash the method, one space, the request target,
  one zero byte and the original or received body. Use null for the
  delivery digest when no request arrived.
* For a project with edits, include `receiver` on every event, even for
  unchanged cases and baselines. Use null if nothing reached the origin.
  Otherwise record exactly two fields from that same delivery. Set
  `length` to the integer Content-Length in bytes. Stop if the header is
  duplicated or invalid. Only use null for an absent length on an empty
  request that had no length header. Set `test_sha256` to the ordered
  list of lowercase SHA-256 digests of the received X-Test values, or
  `[]` if absent. Match field names case-insensitively, trim only leading
  and trailing spaces and tabs from each value and hash the remaining bytes.
  Keep repeated fields separate. Omit `receiver` for projects without edits.

The offline check distinguishes `continuations_only`, `both_decisions`
(continued and refused requests) and `block_and_sanitize` (the editor
in both actions). Results apply only to the supplied cases. They leave
release holds, evidence tiers and the publication ledger unchanged.

## Released listener results

The [image receipt](sphinx-released-0.13.0.json) binds the
[six-stage observations](sphinx-released-0.13.0.csv) to the same project
manifest, compiler inputs, SDK and CLI as the [offline run](cli-encoding-2.41.1.json).
Use [the comparison procedure](../projects/PREVIEW.md#run-a-listener-comparison)
to repeat the test. Check the executable, decisions, origin hits and worker
errors against the advisory’s row. Counts apply only to the
recorded cases.

The archive SHA-256 identifies the compressed Sphinx download. Compare the
Docker image ID separately with `docker image inspect --format '{{.Id}}' "$IMAGE"`.
Use the exact image that started the test listener. A matching tag alone
cannot establish that identity.

For audit or recovery, the [catalogue at `756ceba9`](https://github.com/eden-dev-inc/cve/tree/756ceba9f89e60b3d053aa41a90956d6a7156f9c)
preserves retired records. They apply only to the source and tools at
that revision. Use the current tables below for this checkout.

| Input or result | What it binds |
| --- | --- |
| [Local controls](local-controls.csv) | Source and case digests, advisory reference and purpose for each of 1840 projects |
| [Earlier CLI](cli-encoding-2.41.1.json) | Linux AMD64 archive, executable and project files for the earlier listener comparison |
| [CLI checks](local-encoding-2.41.1.csv) | Exact source, vectors, ordered decisions and executable for the 301 measured projects |
| [Service fixture](service-encoding-2.41.1.csv) | Listener decisions and origin counts under the released CLI for those 301 projects |
| [Prior CLI check](cli-controls-2.41.1.json) | [Offline results](local-checks-2.41.1.csv) before revising the two Tinyproxy inputs |
| [Sphinx preview](sphinx-preview-2.38.2.csv) | Historical listener counters or an explicit compile-only result for the [original inputs](local-checks-2.38.2.csv) |
| [SDK control results](sdk-control-results.csv) | Nine freshly built modules and [their isolated controls](sdk-controls.rs) |

Check [both SDK digests](../projects/README.md#which-sdk-do-these-modules-use)
and the patch version before comparing results. A local pass verifies only
the listed controls. A compile-only row has no listener counters. An
observation for different inputs stays in the original record. The index
shows the image preview and the Service fixture in separate columns.

## Check the Service fixture results

The [six-stage comparison](../projects/PREVIEW.md#service-fixture) used a
Linux AMD64 HTTP/1.1 Service test build at engine revision
`831bb182efd01da82d24b8fac1370b12f2bec7f9`. Each `recorded_revision`
identifies the catalogue inputs for that row. Compare its three input digests
with the [recorded CLI checks](local-encoding-2.41.1.csv). The observation digest
identifies the private per-request result. It carries no publisher signature.

The measured [Service table](service-encoding-2.41.1.csv) has SHA-256
`dbd9897e9e586037b14a22e535ee53a9e5cb367c52680206c50f79c7431b2ec1`.
The [local checker](../scripts/local_projects.py) verifies that digest, the
input bindings, forwarding counts and both enforcement paths. For how to
repeat the steps, see [Run a listener comparison](../projects/PREVIEW.md#run-a-listener-comparison).

## Verify the released CLI

Start with the [signed CLI installation](https://eden.dev/docs/cli) for
Linux AMD64. From a trusted checkout, compare your installed executable
with the [CLI measured on this branch](release-target.json).

```sh
python3 -B scripts/check-patches.py --cli "$(command -v eden)"
```

This compares the file length and SHA-256 without executing the CLI.
Pass the binary path directly if you use an alias or wrapper. The check
works offline. It cannot determine whether a newer release is available.
If the files differ, check `type -a eden` in Bash and the
[release notes](https://eden.dev/changelog/cli). If you already have a
newer signed release, [repeat the branch measurement](../projects/README.md#check-the-branch)
and keep the results separate. To check the original image too, add
`--image "$SPHINX_ARCHIVE"`.

## Reproduce the earlier CLI check

The [earlier offline check](../projects/PREVIEW.md#local-cli-check) used the
[original Linux AMD64 archive](https://eden.dev/eden/releases/2.41.1/linux-amd64/eden-cli.tar.gz)
and [catalogue revision `9ac0577f`](https://github.com/eden-dev-inc/cve/tree/9ac0577f9ffe692275a62d204431794096d481e1).
For normal use, follow the [CLI installation guide](https://eden.dev/docs/cli).
To identify a saved copy of that release, set `CLI_ARCHIVE` to its path.
From the checkout root, run this with Python 3.11 or newer. It compares
bytes without installing or executing the archive. The digest comparison
does not verify a publisher signature.

```sh
python3 -B - "$CLI_ARCHIVE" <<'PY'
from hashlib import file_digest
from pathlib import Path
import json, sys, tarfile

cli = json.loads(Path("proof/cli-encoding-2.41.1.json").read_bytes())["cli"]
path = Path(sys.argv[1])
if path.stat().st_size != cli["archive_bytes"]:
    raise SystemExit("CLI archive size mismatch")
with path.open("rb") as archive:
    if file_digest(archive, "sha256").hexdigest() != cli["archive_sha256"]:
        raise SystemExit("CLI archive digest mismatch")
    archive.seek(0)
    with tarfile.open(fileobj=archive, mode="r:gz") as bundle:
        member, = (item for item in bundle if item.name == "eden")
        if not member.isfile() or member.size != cli["executable_bytes"]:
            raise SystemExit("Unexpected CLI member")
        with bundle.extractfile(member) as binary:
            if file_digest(binary, "sha256").hexdigest() != cli["executable_sha256"]:
                raise SystemExit("CLI executable digest mismatch")
print("Matched CLI archive and executable", cli["version"], cli["platform"])
PY
```

To compare one project, [build and test it](../projects/README.md#try-the-pyjwt-example)
and find its advisory in the [local results](local-encoding-2.41.1.csv).
Compare `source_sha256`, `vectors_sha256`, `artifact_sha256`,
`cases_passed` and `decisions_sha256` with the test report. Match
`sdk_archive_sha256` in the row to `sdk_sha256` in the report and
compare `sdk_manifest_sha256` in both. Each ordered decision contributes
one byte to the decision digest, 0 for continue and 1 for refuse.

## Verify the preview inputs

The [local CLI preview](preview-2.41.0.json) records the exact private
executable, project files at the time of the run, SDK and date of the offline run.
The [listener preview](preview-2.38.2.json) binds a different CLI build,
the private Sphinx Full image and Service executable to their original
inputs and dates. Both use the same [public SDK](../docs/sdk-catalogue.md#verify-the-sdk).

Both previews and the [original release check](cli-2.41.1.json) matched the same
[local results](local-checks-2.38.2.csv). All three records pin the source
index, independent case references and that table. The listener record
also pins the SDK controls and listener table.
See [what each run measured](../projects/PREVIEW.md). Use the
[tool checks](../projects/README.md#check-your-tools) to determine what
your signed release supports.

The separate [signed PyJWT check](../projects/PREVIEW.md#test-a-signed-pyjwt-file)
used the same executable as its CLI result. The private signing identity
was temporary. The preview record identifies that executable and its
release profile. No publisher credential or signed test file is distributed.

Run `python3 -B scripts/check-patches.py` from a clean checkout to compare
the records with their reviewed digests and verify the checked-out inputs.
The independent comparison below reads historical indexes from the
[original release checkout](https://github.com/eden-dev-inc/cve/tree/7eb2d1411629c629884afe917329775bed6664bc)
alongside the [prior controls](https://github.com/eden-dev-inc/cve/tree/aac480db53bad29c02487015013fa5a2392d5f94)
and [routing checks](https://github.com/eden-dev-inc/cve/tree/6d57020e5f280b73d2f4d1d0bd3bf25994917e58).
Use a clone with these commits available. The [listener checkout](https://github.com/eden-dev-inc/cve/tree/05c22c7867a0ec0ada757598fb3d91fab5c7f0b8)
and [local CLI checkout](https://github.com/eden-dev-inc/cve/tree/654bffca57054eb65483fa711994a0e69c2ec8df)
retain the inputs for their respective manifests. The checker pins each
manifest separately from the current checkout.

Between the private previews and the first released CLI run, only the 301
project READMEs changed among the measured inputs. All 2,133 other files
and all 301 SDK links stayed the same. The current READMEs
include the complete [patch notice](../PATCH-LICENSE). Both source and
Runtime archives include these bytes. Rebuild and verify both archives
before signing. The follow-up runs changed twelve sources and added cases
to 42 projects. The previous [CLI receipt](cli-routed-2.41.1.json),
[local checks](local-routed-2.41.1.csv) and [Service observations](service-checks-2.41.1.csv)
preserve the results before the four content coding changes. The [project index](../projects/INDEX.md) identifies the
local projects that still match the historical listener measurements.

The [Log4j editor](../projects/README.md#choose-block-or-sanitize) moved
unchanged into the project kit after those runs. Its earlier compile-only
record cannot establish delivery. The checker compares the 301 measured
projects to the original manifest and verifies the 302-project checkout
separately. Its five new cases add no earlier CLI or listener passes.

The comparison covers regular files under
each project directory and the shared SDK. Compare both manifests from
the repository root in a full checkout that includes the [encoding revision](https://github.com/eden-dev-inc/cve/tree/9ac0577f9ffe692275a62d204431794096d481e1).
The earlier run predates the editor and the revised JSON and Airflow projects. Each manifest excludes files directly in
`projects/` and local build outputs. Each project SDK link must point to
`../sdk` and is counted separately.

Sort repository-relative POSIX paths by path component, preserving case.
For each file hash the exact bytes with SHA-256. Append lowercase hexadecimal,
two ASCII spaces, the UTF-8 path and a single LF to the manifest. Hash the
concatenated manifest bytes with SHA-256.

```sh
python3 -B - <<'PY'
from hashlib import sha256
from pathlib import Path
import json, subprocess
import io, sys, tarfile
sys.path.insert(0, str(Path("scripts").resolve()))
from catalogue_public import CURRENT_PROJECTS, check_project_paths

current = check_project_paths(Path.cwd())
assert current["manifest_sha256"] == CURRENT_PROJECTS

def measured_projects(revision):
    # Reproduce the recorded tree even when the branch has newer modules.
    data = subprocess.check_output(["git", "archive", "--format=tar", revision, "projects"])
    manifest = sha256()
    files = links = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tree:
        for item in sorted(tree, key=lambda entry: Path(entry.name)):
            path = Path(item.name)
            if item.isdir() or len(path.parts) < 3:
                continue
            if item.issym():
                assert path.name == "sdk" and item.linkname == "../sdk"
                links += 1
                continue
            assert item.isfile()
            digest = sha256(tree.extractfile(item).read()).hexdigest()
            manifest.update(f"{digest}  {path.as_posix()}\n".encode())
            files += 1
    return dict(regular_files=files, sdk_links=links, manifest_sha256=manifest.hexdigest())

release = json.loads(Path("proof/cli-encoding-2.41.1.json").read_bytes())
routed = json.loads(Path("proof/cli-routed-2.41.1.json").read_bytes())
controls = json.loads(Path("proof/cli-controls-2.41.1.json").read_bytes())
original = json.loads(Path("proof/cli-2.41.1.json").read_bytes())
local = json.loads(Path("proof/preview-2.41.0.json").read_bytes())
listener = json.loads(Path("proof/preview-2.38.2.json").read_bytes())
actual = measured_projects(release["catalogue_revision"])
assert actual == release["project_files"]
assert release["cli"] == routed["cli"] == controls["cli"] == original["cli"]
assert routed["project_files"] == actual | {"manifest_sha256": "82758bc2d17540d50516390fce46ef44fc5c5ed17b85d9a9d9d230ac2959f8b1"}
assert controls["project_files"] == actual | {"manifest_sha256": "c770f51336b08e0e2aad9eda63580a8ca76082056f1e3112a2ea425ed002d615"}
assert original["project_files"] == actual | {"manifest_sha256": "c79285da7cf94fcff550898f6f215dcad4e13cd889d938057fc51239e6f69b07"}
assert local["project_files"] == actual | {"manifest_sha256": "6016f3b3b250af42866f70dd9e4a958342f7323e0559eeae8b644282deba21f4"}
assert listener["project_files"] == actual | {"manifest_sha256": "36ac779ec999f172788ee428ea495ba0185e4ec51fa73c17fa908b504249a3cb"}
for receipt in (release, routed, controls, original, local, listener):
    for filename, expected in receipt["proof_files_sha256"].items():
        path = Path("proof") / filename
        if receipt is release and filename in {"sdk-catalogue.csv", "local-controls.csv"}:
            data = subprocess.check_output(["git", "show", f"{release['catalogue_revision']}:{path.as_posix()}"])
        elif receipt is routed and filename in {"sdk-catalogue.csv", "local-controls.csv"}:
            data = subprocess.check_output(["git", "show", f"6d57020e5f280b73d2f4d1d0bd3bf25994917e58:{path.as_posix()}"])
        elif receipt is controls and filename in {"sdk-catalogue.csv", "local-controls.csv"}:
            data = subprocess.check_output(["git", "show", f"aac480db53bad29c02487015013fa5a2392d5f94:{path.as_posix()}"])
        elif receipt is not release and filename in {"sdk-catalogue.csv", "local-controls.csv"}:
            data = subprocess.check_output(["git", "show", f"7eb2d1411629c629884afe917329775bed6664bc:{path.as_posix()}"])
        else:
            data = path.read_bytes()
        assert sha256(data).hexdigest() == expected

print("Recorded run", actual)
print("Current checkout", current)
PY
```

Keep existing records immutable. After checking new measurements against
their exact inputs, add a separate record and review its digest in
[the public checker](../scripts/catalogue_public.py) with the record. A
matching digest identifies the measured bytes and grants no deployment
or publication approval.

## Lean and release review

The [1538 HTTP/1 operation controls](../docs/case-studies/README.md#http1-operation-controls-under-review)
have source-bound Lean models. Check the registered project plans, Rust
digests, proof modules and fixture digests without invoking Lean.

```sh
python3 -B scripts/check-lean-proofs.py
```

Replay one model from the repository root with the [pinned toolchain](lean-toolchain).
Set `LEAN_BIN` to the directory containing `lean` and `leanchecker`.

```sh
python3 -B scripts/check-lean-proofs.py --lean-bin "$LEAN_BIN" --advisory CVE-2026-160657
```

For this project, expect 16 matching decisions and five theorems with no
axiom dependencies. Each model covers the callback's read order, incomplete
and unavailable fields, SDK errors and the decision on ready bytes. The
decision rules model the fields the callback reads. For method and target
controls, the checker translates the request line into byte lists. For
header controls, the checker keeps the header names in order, including
duplicates and original casing. These models do not inspect header values.
Each model uses exactly one of these input formats.

For a header example, run the same command with `CVE-2026-150549`. The
examples include requests with identical request lines and different
expected decisions. Lean checks each one against the corresponding model.
The temporary examples stay out of the portable proof archive.

Across all 1538 projects, the models cover 18117 recorded decisions. The
proofs apply to the Lean definitions. They do not establish Rust or binary
equivalence, HTTP parser behavior, or protection on an affected application.
A signed Tier 3 reproduction is still required for each new advisory.
The models alone confer no Registry evidence tier.

A new binding requires independent review of the exact candidate digest,
ordered source modules and theorem axiom reports. Include `RequestReadiness.lean`
and the decision or effect proof under the adapter's `proof/` directory.
Pin them in [the replay checker](../scripts/check-lean-proofs.py). The
readiness theorem must name the canonical Rust source digest.

For an approved binding, use the [pinned toolchain](lean-toolchain) with
`--advisory ID --lean-bin DIRECTORY`. Replay checks the compiler version,
treats Lean warnings as errors, audits theorem dependencies and runs
`leanchecker --fresh`. With `--proof-sources NEW_FILE` the command also
writes a deterministic archive after successful replay. Missing bindings
prevent replay and block qualification. Proof authority signatures, exact
artifact reproduction and publication review remain separate gates.
