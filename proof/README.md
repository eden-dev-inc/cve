# SDK checks and release evidence

[Source index](sdk-catalogue.csv) · [Project coverage](../projects/INDEX.md) ·
[Build instructions](../docs/sdk-catalogue.md) · [Release requirements](../docs/epatch-standard.md)

The source index binds each of 312 advisory IDs to its single current
callback, SHA-256, version, profile, capabilities and release intake.
A blank migration cell means the advisory has no ledger entry.

For audit or recovery, the [catalogue at `756ceba9`](https://github.com/eden-dev-inc/cve/tree/756ceba9f89e60b3d053aa41a90956d6a7156f9c)
preserves retired records. They apply only to the source and tools at
that revision. Use the current tables below for this checkout.

| Input or result | What it binds |
| --- | --- |
| [Local controls](local-controls.csv) | Source and case digests, advisory reference and purpose for each of 301 projects |
| [CLI checks](local-checks-2.38.2.csv) | Exact source, vectors, ordered decisions and executable for each measured local run |
| [Sphinx preview](sphinx-preview-2.38.2.csv) | Listener counters or an explicit compile-only result |
| [SDK control results](sdk-control-results.csv) | Nine freshly built modules and [their isolated controls](sdk-controls.rs) |

Check [both SDK digests](../projects/README.md#which-sdk-do-these-modules-use)
and the patch version before comparing results. A local pass verifies only
the listed controls. A compile-only row has no listener counters. An
observation for different inputs must be removed and measured again.

## Verify the preview inputs

The [local CLI preview](preview-2.41.0.json) records the exact private
executable, project files at the time of the run, SDK and date of the offline run.
The [listener preview](preview-2.38.2.json) binds a different CLI build,
the private Sphinx Full image and Service executable to their original
inputs and dates. Both use the same [public SDK](../docs/sdk-catalogue.md#verify-the-sdk).

The two runs produced byte-identical [local results](local-checks-2.38.2.csv).
The local record pins the source index, independent case references and
that table. The listener record additionally pins the SDK controls and
listener table. See [what each run measured](../projects/PREVIEW.md).
These records identify private preview builds. Use the
[tool checks](../projects/README.md#check-your-tools) to determine what
your signed release supports.

The separate [signed PyJWT check](../projects/PREVIEW.md#test-a-signed-pyjwt-file)
used the same executable as its CLI result. The private signing identity
was temporary. The preview record identifies that executable and its
release profile. No publisher credential or signed test file is distributed.

Run `python3 -B scripts/check-patches.py` from a clean checkout to compare
both records with their reviewed digests and verify the checked-out inputs. An
independent comparison follows. The [listener checkout](https://github.com/eden-dev-inc/cve/tree/05c22c7867a0ec0ada757598fb3d91fab5c7f0b8)
and [local CLI checkout](https://github.com/eden-dev-inc/cve/tree/654bffca57054eb65483fa711994a0e69c2ec8df)
retain the inputs for their respective manifests. The checker pins each
manifest separately from the current checkout.

Only the 301 project READMEs changed among the measured inputs. All 2,133
other files and all 301 SDK links stayed the same. The current READMEs
include the complete [patch notice](../PATCH-LICENSE). Both source and
Runtime archives include these bytes. Rebuild and verify both archives
before signing. The existing records describe the recorded builds only.

The comparison covers regular files under
each project directory and the shared SDK. It excludes files directly in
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
tracked = subprocess.check_output(["git", "ls-files", "-z", "--", "projects"])
paths = sorted(Path(name) for name in tracked.decode().split("\0") if name)
manifest = sha256()
files = links = 0
for path in paths:
    if len(path.parts) < 3:
        continue
    if path.is_symlink():
        assert path.name == "sdk" and path.readlink() == Path("../sdk")
        links += 1
        continue
    digest = sha256(path.read_bytes()).hexdigest()
    manifest.update(f"{digest}  {path.as_posix()}\n".encode())
    files += 1
actual = dict(regular_files=files, sdk_links=links, manifest_sha256=manifest.hexdigest())
local = json.loads(Path("proof/preview-2.41.0.json").read_bytes())
listener = json.loads(Path("proof/preview-2.38.2.json").read_bytes())
assert actual == dict(regular_files=2434, sdk_links=301, manifest_sha256="c79285da7cf94fcff550898f6f215dcad4e13cd889d938057fc51239e6f69b07")
assert local["project_files"] == actual | {"manifest_sha256": "6016f3b3b250af42866f70dd9e4a958342f7323e0559eeae8b644282deba21f4"}
assert listener["project_files"] == actual | {"manifest_sha256": "36ac779ec999f172788ee428ea495ba0185e4ec51fa73c17fa908b504249a3cb"}
for receipt in (local, listener):
    for filename, expected in receipt["proof_files_sha256"].items():
        assert sha256((Path("proof") / filename).read_bytes()).hexdigest() == expected

print(actual)
PY
```

Keep existing records immutable. After checking new measurements against
their exact inputs, add a separate record and review its digest in
[the public checker](../scripts/catalogue_public.py) with the record. A
matching digest identifies the measured bytes and grants no deployment
or publication approval.

## Lean and release review

No current SDK source has a reviewed Lean binding. Unsigned source plans
and control observations confer no tier. Check the current registrations
without invoking Lean.

```sh
python3 -B scripts/check-lean-proofs.py
```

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
