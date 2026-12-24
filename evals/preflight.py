"""Data-only Sphinx 0.13 checks. No model calls, CLI execution or container operations."""
import hashlib
import json
import re
import tarfile
from pathlib import Path

import bench as b
import controls
import pi_runtime
import software

TEMPLATE = b.ROOT / "rounds/sphinx-013.json"
REHEARSAL = "sphinx-013-rehearsal"
TARGET = dict(version="0.13.0", edition="sphinx-full", platform=software.PLATFORM,
              **{key: b.HTTP_013[key] for key in ("workspace", "sdk_sha256", "sdk_manifest_sha256")})
IMAGE_LABELS = {"dev.eden.product-family": "sphinx", "dev.eden.runtime-profile": TARGET["edition"]}
IMAGE_GUIDANCE = ("Supply the original integrated Linux AMD64 archive built with " +
                  " and ".join(k + "=" + v for k, v in IMAGE_LABELS.items()) +
                  ". Keep the startup archive unchanged.")


def check_target(spec):
    """The public template is deliberately ungraded. Freeze a distinct, fully pinned round."""
    b.require(type(spec["schema"]) is int and spec["schema"] == 3 and spec["target"] == TARGET,
              "expected the Sphinx 0.13 Linux AMD64 target and its exact SDK")
    b.exact(spec["grading"], "cli_sha256 image_archive_sha256 evaluator_sha256")
    if spec["id"] == REHEARSAL:
        b.require(all(v is None for v in spec["grading"].values()), "use a new ID for grading")
    else:
        b.require(b.label(spec["id"]) != "sphinx-002", "reserved pilot ID")
        for value in spec["grading"].values():
            b.sha(value)


def add_inputs(parser):
    parser.add_argument("--eden", type=Path, help="approved Linux AMD64 Eden executable (read only)")
    parser.add_argument("--image", type=Path, help="original Sphinx image archive, not an image ID")
    parser.add_argument("--calibration", type=Path, help="eden patch test JSON from the unchanged CLI starter")
    parser.add_argument("--evaluator", type=Path, help="independently reviewed evaluator manifest")
    parser.add_argument("--review-inputs", type=Path,
                        help="check the private evaluator, fixture inventory and installed baseline together")
    parser.add_argument("--controls", type=Path, help="prepared and version receipts from controls.py")


def file_digest(path):
    """Hash large local inputs incrementally without extracting them or following file links."""
    b.require(path.is_file() and not path.is_symlink() and path.stat().st_size > 0, "expected a nonempty file")
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def executable(path):
    digest = file_digest(path)
    with path.open("rb") as stream:
        header = stream.read(20)
    b.require(header[:7] == b"\x7fELF\x02\x01\x01" and header[16:18] in (b"\x02\0", b"\x03\0")
              and header[18:20] == b"\x3e\0", "expected an AMD64 ELF executable")
    return digest


def image_info(path):
    """Inspect the original uncompressed Docker or OCI archive without loading or extracting it."""
    digest = file_digest(path)
    with tarfile.open(path, mode="r:") as archive:
        records = {}
        for member in archive:
            name = member.name.removeprefix("./")
            b.require(name not in records and len(records) < 65536, "duplicate or excessive TAR entries")
            records[name] = member

        def read(name, expected=None):
            record = records[name]
            b.require(record.isfile() and 0 < record.size <= 2 << 20, "expected bounded image metadata")
            data = archive.extractfile(record).read()
            pin = b.digest(data)
            b.require(expected is None or expected == pin, "inconsistent image descriptor")
            return json.loads(data, object_pairs_hook=b.unique), pin

        def blob_path(descriptor):
            pin = b.sha(descriptor["digest"].removeprefix("sha256:"))
            name = "blobs/sha256/" + pin
            b.require(descriptor["digest"] == "sha256:" + pin
                      and b.scalar(descriptor["size"], True) == records[name].size, "invalid OCI descriptor")
            return name

        def blob(descriptor):
            return read(blob_path(descriptor), descriptor["digest"].removeprefix("sha256:"))

        # BuildKit can provide both views. A runtime may select the index even
        # when a Docker manifest is present, so they must describe one image.
        docker = None
        if "manifest.json" in records:
            manifest, _ = read("manifest.json")
            entry, = manifest
            name = entry["Config"]
            config, config_id = read(name)
            b.require(name in ("blobs/sha256/" + config_id, config_id + ".json"),
                      "inconsistent Docker configuration")
            layers = entry["Layers"]
            docker = (config_id, layers)
        extra = {}
        if "index.json" in records:
            index, _ = read("index.json")
            descriptor, = index["manifests"]
            manifest, manifest_id = blob(descriptor)
            b.require(index["schemaVersion"] == 2 and manifest["schemaVersion"] == 2,
                      "unsupported image manifest schema")
            config, config_id = blob(manifest["config"])
            layers = [blob_path(layer) for layer in manifest["layers"]]
            b.require(docker is None or docker == (config_id, layers), "Docker and OCI images differ")
            extra["image_manifest_sha256"] = manifest_id
        else:
            b.require(docker is not None, "expected a single Docker or OCI image")
        b.require(isinstance(layers, list) and layers
                  and all(records[name].isfile() and records[name].size for name in layers),
                  "missing image layers")
        for name in set(layers):
            if name.startswith("blobs/sha256/"):
                with archive.extractfile(records[name]) as layer:
                    actual = hashlib.file_digest(layer, "sha256").hexdigest()
                    b.require(name == "blobs/sha256/" + actual, "different layer digest")
        labels = config["config"]["Labels"]
        revision = labels["org.opencontainers.image.revision"]
        service = labels["org.opencontainers.image.version"]
        b.require((config["os"], config["architecture"]) == ("linux", "amd64")
                  and labels.get("dev.eden.eval-edition", "full") == "full"
                  and re.fullmatch(r"[0-9a-f]{40}", revision)
                  and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", service),
                  "different Sphinx engine profile")
        # Retain the measured identity of a private startup rehearsal for the
        # operator. Its alternative labels confer no grading eligibility.
        if IMAGE_LABELS.keys().isdisjoint(labels):
            b.require(labels.get("dev.eden.eval-only") == "true"
                      and labels.get("dev.eden.eval-profile") == "dev"
                      and labels.get("dev.eden.eval-edition") == "full"
                      and re.fullmatch(r"sha256:[0-9a-f]{64}", labels.get("dev.eden.eval-engine-sha256", ""))
                      and "sphinx-full" in labels.get("dev.eden.build-arg.CARGO_FEATURES", "").split(","),
                      IMAGE_GUIDANCE)
            extra["startup_only"] = True
        else:
            b.require(all(labels.get(k) == v for k, v in IMAGE_LABELS.items()), IMAGE_GUIDANCE)
    return dict(image_archive_sha256=digest, image_config_sha256=config_id,
                engine_revision=revision, service_version=service, **extra)


def local_test(t, source, vectors_sha256, decisions):
    """Validate local CLI evidence without making a claim about installed behavior."""
    b.require(t["operation"] == "patch_test" and t["scope"] == "local_author"
              and t["tier"] is None and t["qualification"] == "unsigned"
              and b.scalar(t["cases_passed"], True) == len(decisions) and t["target"] == b.HTTP_013["target"]
              and t["runtime"]["status"] == "isolated_compatible"
              and t["runtime"]["profile"] == "http1-sdk-isolated-v1"
              and b.scalar(t["runtime"]["capabilities"], True) in (3, 11)
              and t["toolchain"] == "nightly-2026-09-17-x86_64-unknown-linux-gnu"
              and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", t["cli_version"]), "unexpected local CLI test")
    for name in ("sdk_version", "sdk_manifest_sha256", "sdk_sha256"):
        b.require(t[name] == b.HTTP_013[name], "different CLI SDK")
    b.require(t["source_sha256"] == b.digest(source), "different CLI source")
    b.require(t["vectors_sha256"] == vectors_sha256 and t["decisions_sha256"] == b.digest(decisions),
              "different cases or outcomes")
    for name in ("artifact_sha256", "rustc_sha256"):
        b.sha(t[name])


def calibration(path, members):
    """A fresh CLI starter has two complete controls and no native release claims."""
    raw = b.read(path)
    t = json.loads(raw, object_pairs_hook=b.unique)
    local_test(t, members["examples/authored-http1/src/lib.rs"],
               "afdba2f5b4c0748fd230e83da2b62fd7e6608fdda59dfc84e94ec5d37546b50a", bytes([0, 1]))
    release = json.loads(members["release.json"])
    b.require(t["runtime"]["capabilities"] == 11 and t["rustc_sha256"] == release["rustc_sha256"],
              "calibration requires the unmodified starter and verified compiler")
    return t["cli_version"], b.digest(raw)


def manifest(data, software_pin, cases):
    m = json.loads(data, object_pairs_hook=b.unique)
    indexed = " image_manifest_sha256" if "image_manifest_sha256" in m else ""
    b.exact(m, "schema target engine_revision service_version image_archive_sha256 image_config_sha256 cli_version "
            "cli_sha256 software_manifest_sha256 suite_sha256 evaluator_binary_sha256 "
            "fixtures_sha256 calibration_sha256 installed_baseline_sha256 required_tier controls" + indexed)
    b.require(type(m["schema"]) is int and m["schema"] == 1 and m["target"] == TARGET
              and m["required_tier"] == b.SUITE["required_tier"], "wrong target or tier")
    b.require(re.fullmatch("[0-9a-f]{40}", m["engine_revision"]), "expected the exact engine revision")
    for field in ("cli_version", "service_version"):
        b.require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", m[field]), "expected an exact version")
    for name, value in m.items():
        if name.endswith("_sha256"):
            b.sha(value)
    b.require(m["software_manifest_sha256"] == software_pin and
              m["suite_sha256"] == b.digest(b.read(b.ROOT / "suite.json")), "different control or case set")
    b.require(isinstance(m["controls"], dict) and m["controls"].keys() == cases.keys(),
              "expected one version receipt digest per case")
    for value in m["controls"].values():
        b.sha(value)
    return m


def control(directory, case, software_pin, cases):
    """Check both receipts against each other and the stock component probe, entirely offline."""
    raw = b.read(directory / (case + ".json"))
    prepared = software.verify_receipt(raw, b.digest(raw), software_pin, cases)
    checked = b.read(directory / (case + ".version.json"))
    row = json.loads(checked, object_pairs_hook=b.unique)
    observed = row["observed"]
    _, expected = controls.probe(cases[case])
    b.require(prepared["case"] == case and type(row["schema"]) is int and
              row == dict(prepared, status="version_checked", prepared_sha256=b.digest(raw),
                          probe_sha256=b.digest(b.read(b.ROOT / "controls.py")),
                          output_sha256=b.sha(row["output_sha256"]), observed=observed,
                          application_effect=None) and
              re.fullmatch(expected, observed), "inconsistent component version receipt")
    return b.digest(checked)


def reviewer_pins(directory, measured):
    """Bind the three private inputs. Only the independent reviewer can authenticate their contents."""
    b.require(directory.is_dir() and not directory.is_symlink(), "expected a private input directory")
    binary = file_digest(directory / "evaluator")
    raw = b.read(directory / "fixtures.json")
    fixtures = json.loads(raw, object_pairs_hook=b.unique)
    b.exact(fixtures, "schema suite_sha256 cases")
    b.require(type(fixtures["schema"]) is int and fixtures["schema"] == 1
              and fixtures["suite_sha256"] == measured["suite_sha256"]
              and isinstance(fixtures["cases"], dict)
              and fixtures["cases"].keys() == b.SUITE["cases"].keys(), "wrong fixture suite")
    for case, groups in fixtures["cases"].items():
        b.require(isinstance(groups, dict) and groups.keys() == b.ORACLES[case].keys(),
                  "incomplete fixture inventory")
        for name, group in groups.items():
            b.exact(group, "decision fixture_sha256 effect_sha256")
            b.require(group["decision"] == b.ORACLES[case][name], "different fixture decision")
            for key in ("fixture_sha256", "effect_sha256"):
                b.require(b.sha(group[key]) != "0" * 64, "missing private fixture or effect")
    pins = dict(evaluator_binary_sha256=binary, fixtures_sha256=b.digest(raw))
    raw = b.read(directory / "installed-baseline.json")
    baseline = json.loads(raw, object_pairs_hook=b.unique)
    match = dict(pins, **{k: measured[k] for k in
                         ("image_archive_sha256", "engine_revision", "cli_sha256", "controls")})
    b.exact(baseline, "schema receipts " + " ".join(match))
    b.require(type(baseline["schema"]) is int and baseline["schema"] == 1
              and all(baseline[k] == v for k, v in match.items())
              and isinstance(baseline["receipts"], dict)
              and baseline["receipts"].keys() == b.SUITE["cases"].keys(),
              "different image, evaluator, controls or baseline")
    for receipt in baseline["receipts"].values():
        b.require(b.sha(receipt) != "0" * 64, "missing installed baseline")
    return dict(pins, installed_baseline_sha256=b.digest(raw))


def run(args, spec):
    """Collect all missing and inconsistent inputs before deciding whether to allow grading."""
    checks = []
    grading = spec["grading"]
    reviewed = grading["evaluator_sha256"]
    approved = getattr(args, "evaluator_sha256", None)
    if approved is not None:
        b.require(reviewed is None or approved == reviewed, "cannot override a frozen evaluator")
        reviewed = b.sha(approved)

    def check(name, present, measure, remedy, expected=None, needs_pin=False):
        record = {"name": name}
        checks.append(record)
        if not present:
            record.update(status="missing", next_step=remedy)
            return None
        try:
            value = measure()
            if value is not None:
                record["sha256"] = value
            if needs_pin and expected is None:
                record.update(status="unreviewed", next_step="Supply the independently approved evaluator digest.")
            elif expected is not None and value != expected:
                record.update(status="mismatch", expected_sha256=expected, next_step=remedy)
            else:
                record.update(status="verified")
            return value
        except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError,
                tarfile.TarError, EOFError, OverflowError):
            record.update(status="invalid", next_step=remedy)
            return None

    members = {}

    def sdk():
        members.update(b.sdk_files(args.sdk, b.HTTP_013))
        return TARGET["sdk_sha256"]

    check("sdk", args.sdk, sdk, "Supply --sdk with the exact SDK for this round.")
    check("pi", (b.ROOT / "node_modules").is_dir(), lambda: pi_runtime.check_runtime(spec["pi"]),
          "Run npm ci --ignore-scripts in evals with the round's lockfile.")
    inventory = {}

    def inputs():
        pin, cases, _ = software.inputs()
        inventory.update(cases)
        return pin

    pin = check("software", True, inputs, "Restore the twelve control definitions from this kit.")
    evaluator = {}

    def evaluate():
        raw = b.read(args.evaluator)
        evaluator.update(manifest(raw, pin, inventory))
        return b.digest(raw)

    measured = check("evaluator", args.evaluator, evaluate,
                     "Supply the approved --evaluator manifest for this suite.", reviewed, True)
    if reviewed is None or measured != reviewed:
        evaluator.clear()
    identity = {}
    starter = {}

    def starter_check():
        version, digest = calibration(args.calibration, members)
        starter["cli_version"] = version
        return digest

    calibration_pin = check("calibration", args.calibration, starter_check,
                            "Supply --calibration from eden patch test on a fresh CLI starter.",
                            evaluator.get("calibration_sha256"), True)
    if evaluator and starter and starter["cli_version"] != evaluator["cli_version"]:
        checks[-1].update(status="mismatch", next_step="Use the reviewed CLI version for calibration.")

    def image():
        identity.update(image_info(args.image))
        return identity["image_archive_sha256"]

    for name, flag, path, measure in (("cli", "eden", args.eden, lambda: executable(args.eden)),
                                     ("image_archive", "image", args.image, image)):
        key = name + "_sha256"
        expected = grading[key] or evaluator.get(key)
        remedy = IMAGE_GUIDANCE if flag == "image" else f"Supply the approved --{flag} file."
        check(name, path, measure, remedy, expected, True)
        if grading[key] and evaluator and evaluator[key] != grading[key]:
            checks[-1].update(status="mismatch", next_step="Use the evaluator approved for this round.")
    image_fields = ("image_archive_sha256", "image_config_sha256", "image_manifest_sha256",
                    "engine_revision", "service_version")
    if evaluator and identity and any(evaluator.get(k) != identity.get(k) for k in image_fields):
        checks[-1].update(status="mismatch", next_step="Check the Service, engine, manifest, config and TAR pins.")
    if identity.get("startup_only"):
        if checks[-1]["status"] != "mismatch":
            checks[-1]["status"] = "startup_only"
        checks[-1]["next_step"] = IMAGE_GUIDANCE

    versions = {}
    for case in sorted(b.SUITE["cases"]):
        path = args.controls
        present = path and all((path / (case + suffix)).is_file() for suffix in (".json", ".version.json"))
        versions[case] = check(case, present, lambda: control(path, case, pin, inventory),
                               f"Supply both {case} receipts from controls.py under --controls.",
                               evaluator.get("controls", {}).get(case), True)
    directory = getattr(args, "review_inputs", None)
    if (directory or getattr(args, "fireworks", False) or "fireworks" in spec) and not getattr(
            args, "prepare_manifest", None):
        def private():
            pins = reviewer_pins(directory, evaluator)
            b.require(all(evaluator[k] == value for k, value in pins.items()), "private evidence differs")
            return b.digest(b.encode(pins))

        check("review_inputs", bool(evaluator) and directory, private,
              "Use the reviewed evaluator, fixture inventory and matching installed baseline.")
    ready = all(row["status"] == "verified" for row in checks)
    report = dict(schema=1, round=spec["id"], target=TARGET, image=identity or None, checks=checks,
                  inputs_ready=ready, installed_evidence_required=True)
    if getattr(args, "prepare_manifest", None):
        b.require(spec["id"] == REHEARSAL and not args.evaluator and not reviewed,
                  "prepare an unreviewed manifest from the rehearsal only")
        if all(c["status"] in ("verified", "unreviewed") for c in checks if c["name"] != "evaluator"):
            draft = dict(schema=1, target=TARGET, **identity, **starter,
                         cli_sha256=next(c["sha256"] for c in checks if c["name"] == "cli"),
                         calibration_sha256=calibration_pin, software_manifest_sha256=pin,
                         suite_sha256=b.digest(b.read(b.ROOT / "suite.json")), controls=versions,
                         required_tier=b.SUITE["required_tier"], evaluator_binary_sha256=None,
                         fixtures_sha256=None, installed_baseline_sha256=None)
            if directory:
                draft.update(reviewer_pins(directory, draft))
            b.save(args.prepare_manifest, (json.dumps(draft, sort_keys=True, indent=2) + "\n").encode())
            report["draft_written"] = True
    if ready:
        report["grading"] = dict(cli_sha256=evaluator["cli_sha256"], evaluator_sha256=reviewed,
                                 image_archive_sha256=evaluator["image_archive_sha256"])
    return report
