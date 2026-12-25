# Offline sample services

Run preservation controls for two sample applications on Linux x86-64 with CPython 3.12, Debian-style system paths and bubblewrap with user namespaces enabled. Use a dedicated local virtual environment. These are ordinary notebook operations on Django REST framework and aiohttp. They measure compatibility on a configured sample service. They cannot establish remediation or qualify an installed patch.

The JSON application routes requests through Django ASGI and its REST parser. The multipart application uses a real aiohttp router on a temporary Unix socket. Both call the same notebook operations on fresh state for each input. The runner gives the isolated child only a sample ID, application name, initial state and request. The child receives neither the expected result nor a candidate. No IP listener, external request, account, persistent store or model provider is involved.

## Prepare private inputs

Keep the following files together in a new private directory outside the checkout and agent workspace. Freeze before running, save the SHA-256 of the plan separately and use the same plan across reruns. Use synthetic, bounded text data and the supported application shapes only. Never import untrusted service code or production captures.

* `coverage.csv` lists one row per CVE or GHSA in the [advisory references](../docs/case-studies/README.md). Include `advisory`, `issuer_state` and `scope` (a cohort label). Only a published CVE can receive controls. Preserve rejected entries and the separate GHSA for audit.
* `cases.jsonl` contains one JSON object per control with a unique `id`, `cve`, `framework` (package name), `versions` ending in the reference release, `operation`, `initial`, `request`, `request_sha256` and `acceptable_outcomes`. The digest covers compact JSON of the request with sorted keys, UTF-8 characters unescaped and no trailing newline. Source expectations separately from frozen control observations. Preserve the original files and their provenance.
* `plan.json` contains `inventory_sha256` for the CSV, `catalogue_sha256` for the advisory references Markdown and `cases_sha256` for the JSON lines file. Include arrays of CVE IDs in `non_http` and `unsupported`. Leave unclassified published IDs unknown. For each entry in `applications`, provide `cve`, `application`, `component`, `release`, `configuration` (`notebook-v1`), `contract_sha256` (digest of the retained reference source) and `operations` (list of supported names). Use `notes-json` with `djangorestframework` or `notes-form` with `aiohttp` at the [locked versions](sample-requirements.txt). Bind each CVE explicitly, even when an application is shared.

* `references/<contract_sha256>.jsonl` holds the separately recorded source named by each contract. Include `id`, `cve`, `framework`, `version`, `fixture` (the configuration), `request`, `request_sha256`, `initial` and `reference`. The reference contains `status`, `headers` with lowercase `content-type`, `body_json`, `dispatch_count`, `after` (the stored state) and `premature_dispatch` (false for a split, null otherwise). Retain one record per measured alternative. See the [inert unit control](test_sample_services.py) for the schema. Matching digests establish provenance within the frozen set. Independent review remains necessary.

The notebook starts with a record named `N1` containing `title`, `folder`, `body`, `labels` (list) and `archived` (boolean). Supported operations are create, copy, rename, append, annotate, move, label, archive, preview and replace. Each request contains `method` (POST), `path` (`/notes/<operation>`), `headers`, `body_utf8` and `chunks` (one or two positive byte lengths covering the body). Set Host to `example.test`, Accept to `application/json`, Content-Length to the decimal byte count and Content-Type to JSON or multipart/form-data with a boundary. Submit the text fields `value` and `editions`. A replacement requires edition 1. A different edition returns a conflict and leaves the record intact.

Each acceptable outcome specifies the complete `status`, `media_type`, `json`, `calls`, `final_state` and `before_final_fragment_calls` (null without a split). Calls count application deliveries, including read-only previews. A stream counts once. The client waits for the service to take the first fragment before sending the second. Require zero deliveries and unchanged state at that checkpoint. The evaluator compares typed JSON, including the entire final store, against one complete alternative at a time.

## Run, verify and replay

From `evals/`, install the locked wheels before isolating the application. Use the approved artifact cache for disconnected preparation. Record the evaluation shell using the [console instructions](README.md#record-the-evaluation-shell) and keep the plan, inputs, console and results together. Set `PRIVATE` to an existing private directory, `PIN` to the independently saved plan digest and `RECEIPT` to the digest printed by the first run.

```sh
umask 077
python3.12 -m venv "$PRIVATE/venv"
. "$PRIVATE/venv/bin/activate"
python -m pip install --only-binary=:all: --require-hashes -r requirements.txt -r sample-requirements.txt
python -IB sample_services.py run --plan "$PRIVATE/plan.json" --pin "$PIN" --out "$PRIVATE/one"
python -IB sample_services.py verify --plan "$PRIVATE/plan.json" --pin "$PIN" --out "$PRIVATE/one" --receipt "$RECEIPT"
asciinema play -i 2 "$PRIVATE/one/terminal.cast"
python -IB sample_services.py run --plan "$PRIVATE/plan.json" --pin "$PIN" --out "$PRIVATE/two"
diff -r --exclude=terminal.cast --exclude=receipt.json "$PRIVATE/one" "$PRIVATE/two"
```

The progress cast binds the report and kit sources. The separate console preserves shell commands. Verification recomputes the reports from the frozen controls and recorded outcomes without launching an application. A fresh run repeats service execution. Keep interrupted evidence separate and always choose an unused destination.

Read `operations.csv` for mapped operations, observations and complete matches. Inspect `observations.jsonl` for input and result identities, delivered response and state. The command fails on a mismatch or a mapped operation without a control. `coverage.csv` distinguishes simulated applications, unknown coverage, non-HTTP interfaces, unsupported and excluded IDs. Counts of IDs or mappings cannot establish the number of vendor endpoints. Report unmeasured coverage as unknown. The [advisory study](COMPARATIVE.md) still requires separate review and sampling. No service control here automatically enters that study.
