#!/usr/bin/env python3
"""Exercise local metadata without executing catalogue submissions."""

import csv
import io
import json
from pathlib import Path
import runpy
import shutil
import tempfile
import tomllib
import unittest
from unittest.mock import patch

import local_projects as local

SDK = runpy.run_path(str(Path(__file__).with_name("prepare-sdk-catalogue.py")))
MEASURE = runpy.run_path(str(Path(__file__).with_name("measure-projects.py")))
PYJWT = "CVE-2026-102265"


class LocalProjects(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = SDK["catalogue"]()
        cls.row, cls.source = cls.records[PYJWT]
        cls.project = local.PROJECTS / cls.row["module"]
        cls.control = local.controls(local.CONTROLS)[PYJWT]
        cls.installed = json.loads(local.read(local.TARGET_LISTENER))["advisories"]

    def test_earlier_listener_requires_the_complete_original_cli_run(self):
        checks = local.current_results()["checks"]
        original = local.listener_measurements(self.records, checks, local.LISTENER_BASE_SHA256, self.installed)
        self.assertEqual(len(original), 302)
        self.assertEqual(len(checks) - len(original), 1538)
        self.assertIn(PYJWT, original)
        self.assertNotIn("CVE-2026-160657", original)
        for altered in (dict(checks, **{PYJWT: dict(checks[PYJWT], cases_passed=1)}),
                        {name: item for name, item in checks.items() if name != PYJWT}):
            with self.assertRaisesRegex(ValueError, "Listener report must match"):
                local.listener_measurements(self.records, altered, local.LISTENER_BASE_SHA256, self.installed)
        with self.assertRaisesRegex(ValueError, "Listener report must match"):
            local.listener_measurements(self.records, checks, "0" * 64, self.installed)

    def test_intake_does_not_extend_the_historical_measurements(self):
        checks = local.current_results()["checks"]
        addition = "CVE-2026-160657"
        row, source = self.records[addition]
        self.assertEqual(row["migration"], "pending")
        old = self.records | {addition: (dict(row, migration=None), source)}
        expected = local.listener_measurements(old, checks, local.LISTENER_BASE_SHA256, self.installed)
        actual = local.listener_measurements(self.records, checks, local.LISTENER_BASE_SHA256, self.installed)
        self.assertEqual(actual, expected)
        self.assertNotIn(addition, actual)
        with self.assertRaisesRegex(ValueError, "Listener report must match"):
            local.listener_measurements(self.records, checks, local.LISTENER_BASE_SHA256,
                                        self.installed | {addition: {}})

    def test_changed_projects_cannot_inherit_an_installed_result(self):
        checks = local.current_results()["checks"]
        original = local.listener_measurements(self.records, checks, local.LISTENER_BASE_SHA256, self.installed)
        revisions = {name for name in original if original[name] != checks[name]}
        additions = {"CVE-2026-115560", "CVE-2026-126714"}
        self.assertTrue(additions <= revisions)
        self.assertEqual(revisions - additions, {"CVE-2026-109163", "CVE-2026-111497", "CVE-2026-128014", "CVE-2026-128126",
                                     "CVE-2026-128127", "CVE-2026-128130", "CVE-2026-128131", "CVE-2026-66066"})
        observed = local.target_results(self.records, checks)
        self.assertEqual(len(observed), 261)
        self.assertFalse(revisions.intersection(observed))
        with patch.object(local, "PRIOR_SHA256", "0" * 64), self.assertRaisesRegex(ValueError, "earlier"):
            local.listener_measurements(self.records, checks, local.LISTENER_BASE_SHA256, self.installed)
        for name in additions:
            self.assertEqual(original[name]["cases_passed"], 2)
            self.assertEqual(checks[name]["cases_passed"], 4)
            for key in ("patch_version", "source_sha256", "artifact_sha256", "artifact_bytes"):
                self.assertEqual(original[name][key], checks[name][key])
            for field in ("vectors_sha256", "decisions_sha256", "expected_refusals", "cases_passed"):
                changed = checks | {name: checks[name] | {field: original[name][field]}}
                with self.subTest(name=name, field=field), self.assertRaisesRegex(ValueError, "remeasure"):
                    local.listener_measurements(self.records, changed, local.LISTENER_BASE_SHA256, self.installed)
        for name in revisions - additions:
            for field in ("patch_version", "source_sha256", "artifact_sha256"):
                changed = checks | {name: checks[name] | {field: original[name][field]}}
                with self.subTest(name=name, field=field), self.assertRaisesRegex(ValueError, "identities"):
                    local.listener_measurements(self.records, changed, local.LISTENER_BASE_SHA256, self.installed)
        stale = dict(original)
        stale[PYJWT] = dict(original[PYJWT], cases_passed=1)
        with patch.object(local, "listener_measurements", return_value=stale), self.assertRaisesRegex(
                ValueError, "superseded"):
            local.target_results(self.records, checks)

    def test_php_forms_only_differ_by_the_progress_field(self):
        for name in ("CVE-2026-115560", "CVE-2026-126714"):
            project = local.PROJECTS / self.records[name][0]["module"]
            vectors = json.loads(local.read(project / "vectors.json"))
            self.assertEqual([v["expected"] for v in vectors], ["continue", "continue", "continue", "refuse"])
            parts = []
            for case, size in zip(vectors[2:], (217, 308)):
                headers, body = case["request"].split("\r\n\r\n", 1)
                self.assertIn("Content-Type: multipart/form-data; boundary=EdenDocs\r\n", headers)
                self.assertEqual(len(body.encode("ascii")), size)
                self.assertTrue(headers.endswith(f"Content-Length: {size}"))
                self.assertIn('filename="notes.txt"', body)
                self.assertIn("\r\n\r\nquarterly report\r\n", body)
                parts.append((headers.rsplit("\r\n", 1)[0], body))
            extra = ('--EdenDocs\r\nContent-Disposition: form-data; '
                     'name="PHP_SESSION_UPLOAD_PROGRESS"\r\n\r\nmonthly\r\n')
            self.assertNotIn("PHP_SESSION_UPLOAD_PROGRESS", parts[0][1])
            self.assertEqual(parts[1], (parts[0][0], extra + parts[0][1]))

    def test_historical_listener_needs_its_original_installer(self):
        checks = local.current_results()["checks"]
        target = local.release_target()
        self.assertNotEqual(target["listener_cli"]["binary_sha256"], target["cli"]["binary_sha256"])
        for field in ("binary_sha256", "version"):
            substituted = dict(target["listener_cli"], **{field: target["cli"][field]})
            with self.subTest(field=field), patch.object(
                    local, "release_target", return_value=dict(target, listener_cli=substituted)):
                with self.assertRaisesRegex(ValueError, "Listener report"):
                    local.target_results(self.records, checks)

    def test_cli_observations_are_specific_to_the_measured_inputs(self):
        sweep = local.current_results()
        measured = sweep["checks"][PYJWT]
        result = dict(cases=20, refusal_cases=5, edit_cases=0, project_actions=["block"])
        vectors = self.control["vectors_sha256"]
        local.verify_measurement(self.row, result, vectors, measured)
        for field, value in (("source_sha256", "a" * 64), ("vectors_sha256", "b" * 64),
                             ("patch_version", "0.0.0"), ("cases_passed", 19),
                             ("expected_refusals", 4), ("expected_edits", False),
                             ("runtime_status", "unknown"), ("supported_actions", ["block", "sanitize"]),
                             ("artifact_bytes", True), ("artifact_sha256", "0" * 64),
                             ("decisions_sha256", "")):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "refresh"):
                local.verify_measurement(self.row, result, vectors, {**measured, field: value})
        self.assertEqual(sum(x["cases_passed"] for x in sweep["checks"].values()), 19347)
        self.assertEqual(sum(x["expected_refusals"] for x in sweep["checks"].values()), 8000)
        self.assertEqual(sum(x["expected_edits"] for x in sweep["checks"].values()), 3)

    def test_appended_cases_require_the_original_prefix_and_fresh_measurements(self):
        name = "CVE-2026-110279"
        row = self.records[name][0]
        original = local.check_rows(local.LOCAL_CHECKS)[name]
        current = local.current_results()["checks"][name]
        vectors = local.read(local.PROJECTS / row["module"] / "vectors.json")
        self.assertEqual([case["expected"] for case in json.loads(vectors)],
                         ["continue"] * 4 + ["refuse"] * 2)
        revised = local.extended_cases(name, vectors, original, current)
        self.assertEqual(revised["vectors_sha256"], local.digest(vectors))
        self.assertEqual((original["cases_passed"], revised["cases_passed"]), ("2", "6"))
        for entries in (json.loads(vectors)[:2], json.loads(vectors)[::-1]):
            with self.assertRaisesRegex(ValueError, "earlier cases"):
                local.extended_cases(name, json.dumps(entries).encode(), original, current)
        for field in ("source_sha256", "patch_version", "artifact_sha256", "artifact_bytes"):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "same measured module"):
                local.extended_cases(name, vectors, original, current | {field: "changed"})
        _, branch = local.branch_results()
        for field in ("vectors_sha256", "cases_passed", "expected_refusals", "decisions_sha256"):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "decision digest"):
                local.local_results(local.LOCAL_CHECKS, self.records, replacements=branch,
                                    measurements=local.current_results()["checks"]
                                    | {name: current | {field: original[field]}})

    def test_route_comparisons_are_bound_to_the_module_and_decisions(self):
        measured = local.current_results()["checks"]
        data = local.read(local.ROUTE_SAMPLES)
        self.assertEqual(len(local.route_samples()), 31)
        for field in ("artifact_sha256", "vectors_sha256", "decisions_sha256"):
            with self.subTest(field=field):
                record = json.loads(data)
                record["checks"]["CVE-2020-11978"][field] = "0" * 64
                with self.assertRaisesRegex(ValueError, "review the route samples"):
                    local.verify_route_samples(record, measured)
        record = json.loads(data)
        record["cli_record_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "current CLI sweep"):
            local.verify_route_samples(record, measured)

    def test_route_sample_selection_never_falls_back_to_project_cases(self):
        with patch.object(shutil, "which") as lookup:
            with self.assertRaisesRegex(ValueError, "no route samples"):
                MEASURE["run"](PYJWT, route_samples=True)
            lookup.assert_not_called()

    def test_public_releases_use_available_build_and_exact_bytes(self):
        target = local.release_target()
        content = b"sample CLI"
        cli = dict(target["cli"], binary_sha256=local.digest(content), binary_size_bytes=len(content))
        target["cli"] = cli
        image = target["sphinx"]
        build = dict(arch="linux-amd64", variant="sphinx-full", form="oci", sha256=image["sha256"],
                     sizeBytes=image["size_bytes"], offers=[dict(mode=m, installable=True)
                                                           for m in ("online", "offline")])
        image["version"] = "1.10.0"
        def feed(*extra):
            return dict(schema_version=1, releases=[
                dict(version="1.10.0", builds=[build]),
                dict(version="1.9.0", builds=[dict(build, sha256="a" * 64)]),
                dict(version="2.0.0", builds=[dict(build, arch="linux-arm64"), dict(build, offers=[])]),
                *extra,
            ])

        check = MEASURE["check_public"]
        with tempfile.TemporaryDirectory() as tmp, patch.object(local, "release_target", return_value=target):
            executable = Path(tmp).resolve() / "eden"
            executable.write_bytes(content)

            def observe(manifest, images):
                with patch.dict(check.__globals__, public_json=lambda host, *_:
                                manifest if host == "eden.dev" else images):
                    return check(executable)

            self.assertEqual(observe(cli, feed()), "1.10.0")
            for release, error in (("1.11.0", "differs"), ("1.10.0", "Ambiguous")):
                with self.assertRaisesRegex(ValueError, error):
                    observe(cli, feed(dict(version=release, builds=[build])))
            for change in (dict(sha256="b" * 64), dict(sizeBytes=image["size_bytes"] + 1),
                           dict(offers=build["offers"][:1]), dict(offers=[dict(installable=1, mode="offline")])):
                with self.subTest(change=change), patch.dict(build, change), self.assertRaises(ValueError):
                    observe(cli, feed())
            with self.assertRaisesRegex(ValueError, "Public CLI"):
                observe(dict(cli, archive_sha256="a" * 64), feed())
            executable.write_bytes(b"stale tool")
            with self.assertRaisesRegex(ValueError, "signed public Linux AMD64 CLI"):
                observe(cli, feed())

    def test_public_metadata_rejects_redirects_oversize_and_duplicate_fields(self):
        for status, response in ((302, b"{}"), (200, b" " * 21), (200, b'{"a":1,"a":2}')):
            with self.subTest(status=status), patch("http.client.HTTPSConnection") as connect:
                client = connect.return_value
                reply = client.getresponse.return_value.__enter__.return_value
                reply.status = status
                reply.read.return_value = response
                with self.assertRaises(ValueError):
                    MEASURE["public_json"]("example.invalid", "/test", 20)
                client.request.assert_called_once()
                client.close.assert_called_once()

    def test_public_comparison_requires_the_selected_results_and_all_exclusions(self):
        compare = MEASURE["compare_results"]
        full = local.current_results()
        compare(full, None)
        single = dict(full, checks={PYJWT: full["checks"][PYJWT]}, excluded={})
        compare(single, PYJWT)
        with self.assertRaisesRegex(ValueError, "inventory"):
            compare(dict(full, excluded={}), None)
        with self.assertRaisesRegex(ValueError, "inventory"):
            compare(single, None)
        with self.assertRaisesRegex(ValueError, PYJWT):
            changed = dict(single["checks"][PYJWT], decisions_sha256="a" * 64)
            compare(dict(single, checks={PYJWT: changed}), PYJWT)

    def test_full_public_check_inspects_exclusions_and_keeps_stdout_clean(self):
        excluded = local.current_results()["excluded"]

        def stop_after_selection(root, selected, release):
            self.assertEqual(set(selected), set(excluded))
            self.assertNotIn(PYJWT, selected)
            print("standalone progress")
            raise ValueError("unexpected exports")

        with patch("sys.stdout", new_callable=io.StringIO) as out, \
                patch("sys.stderr", new_callable=io.StringIO) as err:
            with self.assertRaisesRegex(ValueError, "unexpected exports"):
                MEASURE["check_standalone"](dict(SDK, compile_all=stop_after_selection), self.records)
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(err.getvalue(), "standalone progress\n")

    def test_measurement_stops_on_an_incompatible_starter(self):
        response = json.dumps({"sdk_manifest_sha256": "0" * 64})
        with patch.dict(MEASURE["identify"].__globals__,
                        invoke=lambda exe, root, *args: "eden 9.9.9" if args == ("--version",) else response):
            with self.assertRaisesRegex(ValueError, "Starter and branch SDK differ"):
                MEASURE["identify"](Path("eden"), local.ROOT)

    def test_measurement_explains_standalone_projects_without_launching_the_cli(self):
        with patch.object(shutil, "which", return_value=None) as lookup:
            with self.assertRaisesRegex(ValueError, "application header"):
                MEASURE["run"]("CVE-2025-29927")
            with self.assertRaisesRegex(ValueError, "Unknown advisory"):
                MEASURE["run"]("CVE-1900-0000")
            lookup.assert_not_called()
            with self.assertRaisesRegex(ValueError, "Install the signed Eden CLI"):
                MEASURE["run"](PYJWT)

    def test_cli_observations_cannot_move_to_a_different_executable(self):
        target = local.release_target()
        target["cli"]["binary_sha256"] = "0" * 64
        with patch.object(local, "release_target", return_value=target):
            with self.assertRaisesRegex(ValueError, "identity differs"):
                local.current_results()

    def test_target_receipt_needs_review_and_the_same_image_cli_and_module(self):
        target = local.release_target()
        target.pop("listener_cli", None)  # This fixture uses the current CLI.
        request = "GET /title HTTP/1.1\r\nHost: example.invalid\r\n\r\n"
        vectors = json.dumps([{"request": request, "expected": "continue"}]).encode()
        artifact = local.digest(b"test module")
        received = local.digest(b"GET /title\0")
        checks = {"sample": {"artifact_sha256": artifact, "vectors_sha256": local.digest(vectors)}}
        records = {"sample": ({"module": "example"}, None)}
        events = [
            dict(stage=stage, index=0, mode=mode, action="block" if mode else None,
                 decision="continue", wire_sha256=local.digest(request.encode()), original_sha256=received,
                 status=200, deliveries=1, delivered_sha256=received, edited=False,
                 counters=[1, 0, 0] if mode else None)
            for stage, mode in (("baseline", None), ("shadow", "shadow"), ("promoted", "enforce"),
                                ("removed", None), ("direct", "enforce"), ("cleared", None))
        ]
        receipt = dict(schema="eden.catalogue.listener.v1", archive_sha256=target["sphinx"]["sha256"],
                       archive_bytes=target["sphinx"]["size_bytes"], cli_sha256=target["cli"]["binary_sha256"],
                       cli_record_sha256=local.CURRENT_SHA256,
                       advisories={"sample": dict(artifact_sha256=artifact, worker_errors=0, events=events)})
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            path = root / "listener.json"
            (root / "example").mkdir()
            (root / "example/vectors.json").write_bytes(vectors)
            with patch.object(local, "PROJECTS", root), patch.object(local, "TARGET_LISTENER", path), \
                    patch.object(local, "release_target", return_value=target):
                target.pop("listener_sha256", None)
                self.assertEqual(local.target_results(records, checks), {})
                path.write_text(json.dumps(receipt))
                with self.assertRaisesRegex(ValueError, "Unreviewed"):
                    local.target_results(records, checks)
                target["listener_sha256"] = local.digest(path.read_bytes())
                self.assertEqual(local.target_results(records, checks), {"sample": "continuations_only"})
                path.write_bytes(path.read_bytes() + b"\n")
                with self.assertRaisesRegex(ValueError, "Restore"):
                    local.target_results(records, checks)
                for obj, key, replacement in (
                    (receipt, "archive_sha256", "f" * 64), (receipt, "archive_bytes", 1),
                    (receipt, "cli_sha256", "a" * 64), (receipt, "cli_record_sha256", "b" * 64),
                    (receipt, "advisories", {}), (receipt["advisories"]["sample"], "worker_errors", False),
                    (receipt["advisories"]["sample"], "artifact_sha256", "0" * 64),
                    (events[0], "deliveries", True), (events[1], "counters", [True, 0, 0]),
                    (events[2], "stage", "direct"), (events[3], "delivered_sha256", None),
                    (events[4], "mode", "shadow"), (events[5], "deliveries", 2),
                ):
                    with self.subTest(field=key), patch.dict(obj, {key: replacement}):
                        path.write_text(json.dumps(receipt))
                        target["listener_sha256"] = local.digest(path.read_bytes())
                        with self.assertRaises(ValueError):
                            local.target_results(records, checks)

    def test_editor_checks_original_offsets_shadow_sanitize_and_default_block(self):
        request = ("POST /title HTTP/1.1\r\nContent-Type: text/plain\r\nContent-Length: 6\r\n"
                   "X-Test: first\r\nx-test:\tsecond \r\n\r\náx /y")
        frame = request.encode()
        first = frame.index(b"x", frame.index(b"\r\n\r\n"))
        edits = [dict(start=first, end=first + 1, replacement="Title"),
                 dict(start=len(frame) - 1, end=len(frame), replacement="é")]
        case = dict(request=request, expected="edit", edits=edits)
        original = local.digest("POST /title\0áx /y".encode())
        edited = local.digest("POST /title\0áTitle /é".encode())
        tests = [local.digest(b"first"), local.digest(b"second")]

        def event(stage, mode=None, action=None, output=original, counters=None):
            receiver = None if output is None else dict(length=11 if output == edited else 6, test_sha256=tests)
            return dict(stage=stage, index=0, mode=mode, action=action, counters=counters,
                        decision="edit", wire_sha256=local.digest(frame), original_sha256=original,
                        status=403 if output is None else 200, deliveries=0 if output is None else 1,
                        delivered_sha256=output, edited=output == edited, receiver=receiver)

        events = [event("baseline"), event("shadow", "shadow", "sanitize", original, [0, 0, 1]),
                  event("promoted", "enforce", "sanitize", edited, [0, 0, 1]), event("removed"),
                  event("direct", "enforce", "sanitize", edited, [0, 0, 1]), event("cleared"),
                  event("default", "enforce", "block", None, [0, 1, 1]), event("restored")]
        self.assertEqual(local.check_deliveries("sample", [case], events), "block_and_sanitize")
        with patch.dict(events[2]):
            del events[2]["receiver"]
            with self.assertRaisesRegex(ValueError, "missing editor receiver"):
                local.check_deliveries("sample", [case], events)
        for i, receiver in (
            (0, None), (1, events[2]["receiver"]), (2, events[1]["receiver"]),
            (2, dict(length=9, test_sha256=tests)), (3, dict(length=[6, 6], test_sha256=tests)),
            (4, dict(length=11, test_sha256=tests[::-1])), (4, dict(length=11, test_sha256=tests[:1])),
            (5, dict(length=6, test_sha256=tests + tests)), (6, events[0]["receiver"]),
            (7, dict(length=6, test_sha256=tests, extra="unreviewed")),
        ):
            with self.subTest(stage=i, receiver=receiver), patch.dict(events[i], receiver=receiver):
                with self.assertRaisesRegex(ValueError, "receiver|received|Content-Length"):
                    local.check_deliveries("sample", [case], events)
        for index, changed in ((1, dict(delivered_sha256=edited)), (2, dict(delivered_sha256=original)),
                               (4, dict(counters=[1, 0, 0])), (6, dict(deliveries=1)),
                               (6, dict(action="sanitize")), (7, dict(status=403))):
            with self.subTest(index=index, change=changed), patch.dict(events[index], changed):
                with self.assertRaises(ValueError):
                    local.check_deliveries("sample", [case], events)
        with self.assertRaisesRegex(ValueError, "incomplete"):
            local.check_deliveries("sample", [case], events[:6])

    def test_editor_receiver_distinguishes_empty_absent_and_invalid_lengths(self):
        empty = dict(request="GET / HTTP/1.1\r\nHost: example.invalid\r\n\r\n")
        explicit = dict(request="POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n")
        one = dict(request="POST / HTTP/1.1\r\nContent-Length: 1\r\n\r\nx")
        local.check_editor_receiver("empty", empty, dict(length=None, test_sha256=[]), 0)
        local.check_editor_receiver("explicit", explicit, dict(length=0, test_sha256=[]), 0)
        for case, size, observed in [(explicit, 0, None), (explicit, 0, False), (one, 1, True),
                                     (one, 1, None), (one, 1, 1.0), (one, 1, "1")]:
            with self.subTest(observed=observed), self.assertRaisesRegex(ValueError, "Content-Length"):
                local.check_editor_receiver("sample", case, dict(length=observed, test_sha256=[]), size)

    def test_projects_are_independent_of_release_status(self):
        reports = local.verify(self.records)
        self.assertEqual(self.records.keys(), reports.keys())
        self.assertEqual(reports[PYJWT]["path"], "projects/pyjwt-deeply-nested-token-header-guard")
        self.assertEqual(reports[PYJWT]["cases"], 20)
        self.assertEqual(reports[PYJWT]["refusal_cases"], 5)
        checks = local.check_rows(local.LOCAL_CHECKS)
        self.assertEqual(len(checks), 301)
        self.assertEqual(sum(int(item["cases_passed"]) for item in checks.values()), 872)
        self.assertEqual(sum(int(item["expected_refusals"]) for item in checks.values()), 114)
        self.assertEqual(sum(int(item["expected_refusals"]) > 0 for item in checks.values()), 81)
        prior = local.check_rows(local.PREVIEW_CHECKS)
        observations = local.preview_results(local.PREVIEW, prior)
        changed = {name for name in checks if checks[name] != prior[name]}
        self.assertEqual(len(changed), 42)
        self.assertEqual(sum(checks[n]["source_sha256"] != prior[n]["source_sha256"] for n in changed), 12)
        version, branch = local.branch_results()
        sweep = local.current_results()
        pending = {
            "CVE-2023-2245", "CVE-2023-3744", "CVE-2023-40784", "CVE-2023-4613", "CVE-2023-4614",
            "CVE-2026-160556", "CVE-2026-160567", "CVE-2026-160657", "CVE-2026-160675",
            "CVE-2026-160873", "CVE-2026-161356", "CVE-2026-161571", "CVE-2026-162051",
            "CVE-2026-162058", "CVE-2026-162065", "CVE-2026-162574", "CVE-2026-82030",
            "CVE-2026-105159", "CVE-2026-160840", "CVE-2026-160967", "CVE-2026-161185",
            "CVE-2026-161188", "CVE-2026-161262", "CVE-2026-161268", "CVE-2026-161281",
            "CVE-2026-161355", "CVE-2026-161360", "CVE-2026-162161", "CVE-2026-162435",
            "CVE-2026-162530", "CVE-2026-162531", "CVE-2026-162532", "CVE-2026-162534",
            "CVE-2026-162535", "CVE-2026-162547",
            "CVE-2008-10003", "CVE-2019-25139", "CVE-2020-36706", "CVE-2022-4933",
            "CVE-2022-4957", "CVE-2023-1165", "CVE-2023-1483", "CVE-2023-1484",
            "CVE-2023-1608", "CVE-2023-1609", "CVE-2023-2299", "CVE-2023-2303",
            "CVE-2023-2405", "CVE-2023-2681", "CVE-2023-2862", "CVE-2023-3029",
            "CVE-2023-3683", "CVE-2023-3852", "CVE-2023-3875", "CVE-2023-41314",
            "CVE-2023-4173", "CVE-2023-4220", "CVE-2023-4223", "CVE-2023-4224",
            "CVE-2023-4225", "CVE-2023-4226", "CVE-2023-43713", "CVE-2023-4446",
            "CVE-2023-4447", "CVE-2023-4615", "CVE-2023-4616", "CVE-2023-4707",
            "CVE-2023-4712", "CVE-2023-4743", "CVE-2023-4769", "CVE-2023-4939",
            "CVE-2023-50291", "CVE-2023-50298", "CVE-2023-5031", "CVE-2023-5032",
            "CVE-2023-5033", "CVE-2023-5054", "CVE-2023-5118", "CVE-2023-5258",
            "CVE-2023-5262", "CVE-2023-6307", "CVE-2023-6553", "CVE-2023-6902",
            "CVE-2023-6903", "CVE-2023-7091", "CVE-2024-0405", "CVE-2024-0545",
            "CVE-2024-1005",
            "CVE-2012-10064", "CVE-2018-25412", "CVE-2019-25337", "CVE-2020-36849",
            "CVE-2020-37002", "CVE-2021-47851", "CVE-2024-12264", "CVE-2024-21574",
            "CVE-2024-21575", "CVE-2024-55585", "CVE-2024-58353", "CVE-2025-0868",
            "CVE-2025-11749", "CVE-2025-12421", "CVE-2025-12999", "CVE-2025-15501",
            "CVE-2025-1751", "CVE-2025-34328", "CVE-2025-34329", "CVE-2025-40635",
            "CVE-2025-6187", "CVE-2025-7401", "CVE-2025-7441", "CVE-2026-103663",
            "CVE-2026-10580", "CVE-2026-109516", "CVE-2026-110116", "CVE-2026-114278",
            "CVE-2026-120447", "CVE-2026-120753", "CVE-2026-126937", "CVE-2026-130683",
            "CVE-2026-133941", "CVE-2026-135150", "CVE-2026-136522", "CVE-2026-138046",
            "CVE-2026-140385", "CVE-2026-14281", "CVE-2026-147652", "CVE-2026-147724",
            "CVE-2026-149408", "CVE-2026-150549", "CVE-2026-155594", "CVE-2026-15704",
            "CVE-2026-20896", "CVE-2026-23693", "CVE-2026-2550", "CVE-2026-3141",
            "CVE-2026-3325", "CVE-2026-41460", "CVE-2026-4290", "CVE-2026-5779",
            "CVE-2026-61451", "CVE-2026-64618", "CVE-2026-72589", "CVE-2026-72590",
            "CVE-2026-76178", "CVE-2026-77806", "CVE-2026-7834", "CVE-2026-78370",
            "CVE-2026-78372", "CVE-2026-78387", "CVE-2026-85614", "CVE-2026-93483",
            "CVE-2026-97404", "CVE-2026-97637",
            "CVE-2023-1464", "CVE-2023-1734", "CVE-2023-2094", "CVE-2023-2523",
            "CVE-2023-2660", "CVE-2023-3767", "CVE-2023-3991", "CVE-2023-4180",
            "CVE-2023-43014", "CVE-2023-43739", "CVE-2023-44163", "CVE-2023-44480",
            "CVE-2023-45015", "CVE-2023-45115", "CVE-2023-45117", "CVE-2023-45120",
            "CVE-2023-45121", "CVE-2023-45323", "CVE-2023-45325", "CVE-2023-45334",
            "CVE-2023-45338", "CVE-2023-45340", "CVE-2023-45341", "CVE-2023-45342",
            "CVE-2023-45343", "CVE-2023-45347", "CVE-2023-46677", "CVE-2023-46785",
            "CVE-2023-46787", "CVE-2023-5185", "CVE-2023-5780", "CVE-2023-5804",
            "CVE-2023-6412", "CVE-2023-6413", "CVE-2023-6414", "CVE-2023-6415",
            "CVE-2023-6418", "CVE-2023-6648", "CVE-2023-6651", "CVE-2023-6652",
            "CVE-2024-0264", "CVE-2024-0306", "CVE-2024-1009",
            "CVE-2023-0997", "CVE-2023-1432", "CVE-2023-3305", "CVE-2023-3337",
            "CVE-2023-39358", "CVE-2023-39359", "CVE-2023-6906", "CVE-2024-0182",
            "CVE-2024-0531", "CVE-2024-0532", "CVE-2024-0534", "CVE-2024-0535",
            "CVE-2024-0920",
            "CVE-2023-54417", "CVE-2024-58405", "CVE-2025-55702", "CVE-2025-71458",
            "CVE-2026-100628", "CVE-2026-100629", "CVE-2026-100849", "CVE-2026-100851",
            "CVE-2026-100859", "CVE-2026-103422", "CVE-2026-103886", "CVE-2026-105000",
            "CVE-2026-105123", "CVE-2026-105934", "CVE-2026-107659", "CVE-2026-107743",
            "CVE-2026-108695", "CVE-2026-108853", "CVE-2026-109119", "CVE-2026-109326",
            "CVE-2026-109384", "CVE-2026-109586", "CVE-2026-110108", "CVE-2026-110109",
            "CVE-2026-110115", "CVE-2026-110118", "CVE-2026-110723", "CVE-2026-110732",
            "CVE-2026-111446", "CVE-2026-111907", "CVE-2026-111909", "CVE-2026-111914",
            "CVE-2026-112347", "CVE-2026-112779", "CVE-2026-114066", "CVE-2026-114069",
            "CVE-2026-114084", "CVE-2026-114089", "CVE-2026-114359", "CVE-2026-114476",
            "CVE-2026-114659", "CVE-2026-116167", "CVE-2026-116183", "CVE-2026-116219",
            "CVE-2026-116818", "CVE-2026-116825", "CVE-2026-116826", "CVE-2026-118267",
            "CVE-2026-118804", "CVE-2026-119049", "CVE-2026-119325", "CVE-2026-119611",
            "CVE-2026-120448", "CVE-2026-120526", "CVE-2026-121427", "CVE-2026-121448",
            "CVE-2026-121451", "CVE-2026-121719", "CVE-2026-122991", "CVE-2026-123769",
            "CVE-2026-124424", "CVE-2026-124433", "CVE-2026-124457", "CVE-2026-124458",
            "CVE-2026-124468", "CVE-2026-124471", "CVE-2026-124472", "CVE-2026-124473",
            "CVE-2026-124476", "CVE-2026-124480", "CVE-2026-124487", "CVE-2026-124489",
            "CVE-2026-125010", "CVE-2026-125380", "CVE-2026-125398", "CVE-2026-126321",
            "CVE-2026-126437", "CVE-2026-126461", "CVE-2026-126483", "CVE-2026-126486",
            "CVE-2026-126941", "CVE-2026-126949", "CVE-2026-126950", "CVE-2026-127076",
            "CVE-2026-127077", "CVE-2026-127102", "CVE-2026-127211", "CVE-2026-127223",
            "CVE-2026-127224", "CVE-2026-129700", "CVE-2026-130055", "CVE-2026-130737",
            "CVE-2026-130742", "CVE-2026-130791", "CVE-2026-131579", "CVE-2026-131589",
            "CVE-2026-133408", "CVE-2026-133940", "CVE-2026-134249", "CVE-2026-134261",
            "CVE-2026-134448", "CVE-2026-134451", "CVE-2026-135623", "CVE-2026-135643",
            "CVE-2026-136889", "CVE-2026-137556", "CVE-2026-138408", "CVE-2026-140023",
            "CVE-2026-140384", "CVE-2026-144441", "CVE-2026-144463", "CVE-2026-144467",
            "CVE-2026-144489", "CVE-2026-144709", "CVE-2026-145028", "CVE-2026-145043",
            "CVE-2026-145581", "CVE-2026-145617", "CVE-2026-145635", "CVE-2026-145639",
            "CVE-2026-145661", "CVE-2026-147758", "CVE-2026-147782", "CVE-2026-147820",
            "CVE-2026-149121", "CVE-2026-149409", "CVE-2026-149412", "CVE-2026-149587",
            "CVE-2026-150091", "CVE-2026-150449", "CVE-2026-150541", "CVE-2026-151496",
            "CVE-2026-151526", "CVE-2026-151529", "CVE-2026-154393", "CVE-2026-155593",
            "CVE-2026-155820", "CVE-2026-156131", "CVE-2026-156132", "CVE-2026-156138",
            "CVE-2026-156147", "CVE-2026-22311", "CVE-2026-29019", "CVE-2026-31278",
            "CVE-2026-32858", "CVE-2026-65874", "CVE-2026-71198", "CVE-2026-72002",
            "CVE-2026-7369", "CVE-2026-75066", "CVE-2026-75067", "CVE-2026-75068",
            "CVE-2026-75069", "CVE-2026-75073", "CVE-2026-76009", "CVE-2026-83625",
            "CVE-2026-86671", "CVE-2026-86724", "CVE-2026-86733", "CVE-2026-86734",
            "CVE-2026-86759", "CVE-2026-86764", "CVE-2026-86765", "CVE-2026-86766",
            "CVE-2026-89295", "CVE-2026-90933", "CVE-2026-91136", "CVE-2026-92174",
            "CVE-2026-92566", "CVE-2026-92783", "CVE-2026-93755", "CVE-2026-93852",
            "CVE-2026-93854", "CVE-2026-93860", "CVE-2026-95615", "CVE-2026-95670",
            "CVE-2026-95810",
            "CVE-2015-10145", "CVE-2015-20121", "CVE-2018-25248", "CVE-2018-25393",
            "CVE-2018-25409", "CVE-2018-25410", "CVE-2018-25413", "CVE-2018-25414",
            "CVE-2018-25415", "CVE-2018-25416", "CVE-2018-25417", "CVE-2018-25418",
            "CVE-2018-25419", "CVE-2018-25420", "CVE-2019-25258", "CVE-2019-25506",
            "CVE-2019-25671", "CVE-2019-25676", "CVE-2019-25684", "CVE-2019-25699",
            "CVE-2019-25703", "CVE-2019-25713", "CVE-2020-36848", "CVE-2020-36896",
            "CVE-2020-36909", "CVE-2020-36968", "CVE-2020-36969", "CVE-2020-37104",
            "CVE-2020-37214", "CVE-2021-47747", "CVE-2021-47872", "CVE-2021-47897",
            "CVE-2021-47938", "CVE-2021-47942", "CVE-2021-47954", "CVE-2022-4985",
            "CVE-2022-50939", "CVE-2023-49573", "CVE-2023-49574", "CVE-2023-53902",
            "CVE-2024-12025", "CVE-2024-12315", "CVE-2024-13567", "CVE-2024-13568",
            "CVE-2024-13600", "CVE-2024-13604", "CVE-2024-13606", "CVE-2024-13611",
            "CVE-2024-2782", "CVE-2024-4336", "CVE-2024-4337", "CVE-2024-58275",
            "CVE-2024-58309", "CVE-2024-58312", "CVE-2025-11046", "CVE-2025-11451",
            "CVE-2025-11504", "CVE-2025-11517", "CVE-2025-11653", "CVE-2025-11890",
            "CVE-2025-12399", "CVE-2025-12633", "CVE-2025-12980", "CVE-2025-14977",
            "CVE-2025-15503", "CVE-2025-1565", "CVE-2025-2219", "CVE-2025-34331",
            "CVE-2025-34334", "CVE-2025-34335", "CVE-2025-3758", "CVE-2025-3759",
            "CVE-2025-37736", "CVE-2025-3774", "CVE-2025-40677", "CVE-2025-41032",
            "CVE-2025-41033", "CVE-2025-41035", "CVE-2025-41347", "CVE-2025-41348",
            "CVE-2025-6772", "CVE-2025-69240", "CVE-2025-7443", "CVE-2025-7641",
            "CVE-2025-7664", "CVE-2025-7875", "CVE-2026-0692", "CVE-2026-0807",
            "CVE-2026-12609", "CVE-2026-1273", "CVE-2026-12736", "CVE-2026-12800",
            "CVE-2026-1320", "CVE-2026-13425", "CVE-2026-13468", "CVE-2026-13756",
            "CVE-2026-14262", "CVE-2026-14328", "CVE-2026-14946", "CVE-2026-14949",
            "CVE-2026-14952", "CVE-2026-15162", "CVE-2026-15291", "CVE-2026-15335",
            "CVE-2026-1648", "CVE-2026-18353", "CVE-2026-18359", "CVE-2026-2262",
            "CVE-2026-2495", "CVE-2026-26234", "CVE-2026-28377", "CVE-2026-2992",
            "CVE-2026-3025", "CVE-2026-30778", "CVE-2026-34790", "CVE-2026-34791",
            "CVE-2026-34792", "CVE-2026-34793", "CVE-2026-34794", "CVE-2026-34795",
            "CVE-2026-34796", "CVE-2026-34797", "CVE-2026-35672", "CVE-2026-35675",
            "CVE-2026-35676", "CVE-2026-3599", "CVE-2026-3818", "CVE-2026-38820",
            "CVE-2026-40040", "CVE-2026-4020", "CVE-2026-40452", "CVE-2026-40865",
            "CVE-2026-41461", "CVE-2026-4220", "CVE-2026-4226", "CVE-2026-4227",
            "CVE-2026-4232", "CVE-2026-4955", "CVE-2026-5217", "CVE-2026-5261",
            "CVE-2026-54415", "CVE-2026-5464", "CVE-2026-56216", "CVE-2026-56222",
            "CVE-2026-56226", "CVE-2026-56230", "CVE-2026-56238", "CVE-2026-56245",
            "CVE-2026-56246", "CVE-2026-56249", "CVE-2026-56280", "CVE-2026-56287",
            "CVE-2026-56303", "CVE-2026-56320", "CVE-2026-56323", "CVE-2026-5780",
            "CVE-2026-5781", "CVE-2026-57821", "CVE-2026-57996", "CVE-2026-60009",
            "CVE-2026-61891", "CVE-2026-6227", "CVE-2026-63307", "CVE-2026-69091",
            "CVE-2026-69093", "CVE-2026-71445", "CVE-2026-72582", "CVE-2026-72591",
            "CVE-2026-72825", "CVE-2026-72856", "CVE-2026-7288", "CVE-2026-7289",
            "CVE-2026-73160", "CVE-2026-7459", "CVE-2026-75105", "CVE-2026-7534",
            "CVE-2026-76175", "CVE-2026-76176", "CVE-2026-76177", "CVE-2026-7675",
            "CVE-2026-7694", "CVE-2026-7695", "CVE-2026-7698", "CVE-2026-7727",
            "CVE-2026-78369", "CVE-2026-78551", "CVE-2026-80183", "CVE-2026-80195",
            "CVE-2026-81729", "CVE-2026-82262", "CVE-2026-82278", "CVE-2026-82279",
            "CVE-2026-82282", "CVE-2026-82284", "CVE-2026-82286", "CVE-2026-82288",
            "CVE-2026-8234", "CVE-2026-82657", "CVE-2026-8335", "CVE-2026-85590",
            "CVE-2026-85613", "CVE-2026-85700", "CVE-2026-8679", "CVE-2026-9816",
            "CVE-2023-2520", "CVE-2023-25573", "CVE-2023-32306", "CVE-2023-32308",
            "CVE-2023-3349", "CVE-2023-34105", "CVE-2023-34446", "CVE-2023-37477",
            "CVE-2023-37544", "CVE-2023-37895", "CVE-2023-39349", "CVE-2023-40017",
            "CVE-2023-43478", "CVE-2023-43740", "CVE-2023-45672", "CVE-2023-46730",
            "CVE-2023-7109", "CVE-2023-7209", "CVE-2024-23831",
            "CVE-2012-20003", "CVE-2012-20004", "CVE-2014-125132", "CVE-2015-20117",
            "CVE-2015-20130", "CVE-2018-25186", "CVE-2019-25404", "CVE-2019-25412",
            "CVE-2019-25413", "CVE-2019-25414", "CVE-2019-25418", "CVE-2019-25423",
            "CVE-2019-25577", "CVE-2024-43035", "CVE-2024-58394", "CVE-2025-11455",
            "CVE-2025-40701", "CVE-2025-71460", "CVE-2026-10023", "CVE-2026-100624",
            "CVE-2026-100626", "CVE-2026-103057", "CVE-2026-104440", "CVE-2026-104461",
            "CVE-2026-105205", "CVE-2026-105936", "CVE-2026-106075", "CVE-2026-108850",
            "CVE-2026-108854", "CVE-2026-109327", "CVE-2026-109959", "CVE-2026-110107",
            "CVE-2026-110126", "CVE-2026-110127", "CVE-2026-110212", "CVE-2026-110214",
            "CVE-2026-110230", "CVE-2026-110337", "CVE-2026-110617", "CVE-2026-110728",
            "CVE-2026-111106", "CVE-2026-111888", "CVE-2026-111913", "CVE-2026-111916",
            "CVE-2026-112189", "CVE-2026-114072", "CVE-2026-114093", "CVE-2026-11446",
            "CVE-2026-114477", "CVE-2026-11454", "CVE-2026-116069", "CVE-2026-116070",
            "CVE-2026-116206", "CVE-2026-116217", "CVE-2026-116817", "CVE-2026-117566",
            "CVE-2026-118691", "CVE-2026-118754", "CVE-2026-119545", "CVE-2026-119547",
            "CVE-2026-119565", "CVE-2026-119596", "CVE-2026-119598", "CVE-2026-119630",
            "CVE-2026-119648", "CVE-2026-119650", "CVE-2026-119651", "CVE-2026-119652",
            "CVE-2026-119705", "CVE-2026-119709", "CVE-2026-119751", "CVE-2026-120428",
            "CVE-2026-120550", "CVE-2026-120741", "CVE-2026-12124", "CVE-2026-121430",
            "CVE-2026-121433", "CVE-2026-121562", "CVE-2026-121728", "CVE-2026-12400",
            "CVE-2026-12408", "CVE-2026-12428", "CVE-2026-12433", "CVE-2026-124452",
            "CVE-2026-125363", "CVE-2026-125381", "CVE-2026-126422", "CVE-2026-126946",
            "CVE-2026-126947", "CVE-2026-126951", "CVE-2026-127081", "CVE-2026-127136",
            "CVE-2026-127171", "CVE-2026-127219", "CVE-2026-1291", "CVE-2026-12918",
            "CVE-2026-12956", "CVE-2026-131581", "CVE-2026-13323", "CVE-2026-133521",
            "CVE-2026-133542", "CVE-2026-133924", "CVE-2026-134060", "CVE-2026-134256",
            "CVE-2026-134260", "CVE-2026-134355", "CVE-2026-137515", "CVE-2026-137956",
            "CVE-2026-138152", "CVE-2026-141332", "CVE-2026-14250", "CVE-2026-144230",
            "CVE-2026-144440", "CVE-2026-145049", "CVE-2026-145063", "CVE-2026-145089",
            "CVE-2026-145093", "CVE-2026-145594", "CVE-2026-145616", "CVE-2026-145619",
            "CVE-2026-145626", "CVE-2026-145640", "CVE-2026-145641", "CVE-2026-145644",
            "CVE-2026-145645", "CVE-2026-145662", "CVE-2026-147618", "CVE-2026-147648",
            "CVE-2026-147807", "CVE-2026-147808", "CVE-2026-149474", "CVE-2026-14953",
            "CVE-2026-15022", "CVE-2026-150660", "CVE-2026-150661", "CVE-2026-15095",
            "CVE-2026-151498", "CVE-2026-151523", "CVE-2026-154358", "CVE-2026-1558",
            "CVE-2026-155806", "CVE-2026-155817", "CVE-2026-155825", "CVE-2026-156041",
            "CVE-2026-156046", "CVE-2026-156049", "CVE-2026-156050", "CVE-2026-156052",
            "CVE-2026-156053", "CVE-2026-156055", "CVE-2026-156056", "CVE-2026-156114",
            "CVE-2026-156118", "CVE-2026-156119", "CVE-2026-156122", "CVE-2026-156126",
            "CVE-2026-156137", "CVE-2026-156139", "CVE-2026-156140", "CVE-2026-15827",
            "CVE-2026-18436", "CVE-2026-19076", "CVE-2026-19944", "CVE-2026-21723",
            "CVE-2026-21726", "CVE-2026-2301", "CVE-2026-2307", "CVE-2026-2325",
            "CVE-2026-2375", "CVE-2026-24059", "CVE-2026-2707", "CVE-2026-27659",
            "CVE-2026-3335", "CVE-2026-3454", "CVE-2026-34798", "CVE-2026-34799",
            "CVE-2026-34800", "CVE-2026-34801", "CVE-2026-34802", "CVE-2026-34803",
            "CVE-2026-34804", "CVE-2026-34805", "CVE-2026-34806", "CVE-2026-34807",
            "CVE-2026-34808", "CVE-2026-34809", "CVE-2026-34810", "CVE-2026-34811",
            "CVE-2026-34812", "CVE-2026-34813", "CVE-2026-34814", "CVE-2026-34815",
            "CVE-2026-34816", "CVE-2026-34817", "CVE-2026-34818", "CVE-2026-34819",
            "CVE-2026-34820", "CVE-2026-34821", "CVE-2026-34822", "CVE-2026-34823",
            "CVE-2026-35023", "CVE-2026-3569", "CVE-2026-3595", "CVE-2026-3616",
            "CVE-2026-3641", "CVE-2026-4019", "CVE-2026-4228", "CVE-2026-4246",
            "CVE-2026-46365", "CVE-2026-4664", "CVE-2026-47096", "CVE-2026-49447",
            "CVE-2026-5013", "CVE-2026-50743", "CVE-2026-5117", "CVE-2026-55496",
            "CVE-2026-56138", "CVE-2026-56234", "CVE-2026-56252", "CVE-2026-56255",
            "CVE-2026-56284", "CVE-2026-56307", "CVE-2026-56309", "CVE-2026-56310",
            "CVE-2026-56318", "CVE-2026-56319", "CVE-2026-56321", "CVE-2026-56331",
            "CVE-2026-56337", "CVE-2026-5696", "CVE-2026-5737", "CVE-2026-57994",
            "CVE-2026-58001", "CVE-2026-59076", "CVE-2026-59341", "CVE-2026-63044",
            "CVE-2026-6378", "CVE-2026-6565", "CVE-2026-6566", "CVE-2026-6673",
            "CVE-2026-67601", "CVE-2026-6909", "CVE-2026-6956", "CVE-2026-7004",
            "CVE-2026-71976", "CVE-2026-71977", "CVE-2026-72588", "CVE-2026-73058",
            "CVE-2026-73162", "CVE-2026-73405", "CVE-2026-73628", "CVE-2026-75064",
            "CVE-2026-75065", "CVE-2026-75070", "CVE-2026-75071", "CVE-2026-75072",
            "CVE-2026-75074", "CVE-2026-75919", "CVE-2026-7615", "CVE-2026-76209",
            "CVE-2026-7638", "CVE-2026-76643", "CVE-2026-7696", "CVE-2026-77164",
            "CVE-2026-77821", "CVE-2026-78378", "CVE-2026-81664", "CVE-2026-81819",
            "CVE-2026-8198", "CVE-2026-82650", "CVE-2026-82920", "CVE-2026-84805",
            "CVE-2026-84807", "CVE-2026-8499", "CVE-2026-8502", "CVE-2026-85605",
            "CVE-2026-86590", "CVE-2026-86719", "CVE-2026-86737", "CVE-2026-86742",
            "CVE-2026-86747", "CVE-2026-86753", "CVE-2026-86760", "CVE-2026-86767",
            "CVE-2026-8682", "CVE-2026-8839", "CVE-2026-88894", "CVE-2026-88896",
            "CVE-2026-89248", "CVE-2026-89280", "CVE-2026-89419", "CVE-2026-9027",
            "CVE-2026-9028", "CVE-2026-90960", "CVE-2026-91181", "CVE-2026-91199",
            "CVE-2026-9180", "CVE-2026-92711", "CVE-2026-95666", "CVE-2026-96610",
            "CVE-2018-25152", "CVE-2018-25349", "CVE-2019-25277", "CVE-2019-25280",
            "CVE-2020-36966", "CVE-2022-50896", "CVE-2023-5052", "CVE-2023-53909",
            "CVE-2023-53910", "CVE-2024-10286", "CVE-2024-10287", "CVE-2024-10288",
            "CVE-2024-10289", "CVE-2024-10585", "CVE-2024-11275", "CVE-2024-12041",
            "CVE-2024-12265", "CVE-2024-13109", "CVE-2024-13640", "CVE-2024-13641",
            "CVE-2024-13796", "CVE-2024-1704", "CVE-2024-29221", "CVE-2024-3688",
            "CVE-2024-3737", "CVE-2024-43710", "CVE-2024-4653", "CVE-2024-47261",
            "CVE-2024-52972", "CVE-2024-5350", "CVE-2024-8165", "CVE-2024-8772",
            "CVE-2025-10105", "CVE-2025-10106", "CVE-2025-10211", "CVE-2025-10342",
            "CVE-2025-10343", "CVE-2025-10732", "CVE-2025-10989", "CVE-2025-11146",
            "CVE-2025-11308", "CVE-2025-11448", "CVE-2025-11510", "CVE-2025-11519",
            "CVE-2025-1154", "CVE-2025-11734", "CVE-2025-11794", "CVE-2025-11908",
            "CVE-2025-11909", "CVE-2025-11910", "CVE-2025-11911", "CVE-2025-11912",
            "CVE-2025-11913", "CVE-2025-11914", "CVE-2025-12030", "CVE-2025-12042",
            "CVE-2025-12094", "CVE-2025-12129", "CVE-2025-12130", "CVE-2025-12136",
            "CVE-2025-12559", "CVE-2025-12574", "CVE-2025-12577", "CVE-2025-12655",
            "CVE-2025-12777", "CVE-2025-12809", "CVE-2025-12847", "CVE-2025-12923",
            "CVE-2025-13092", "CVE-2025-13093", "CVE-2025-13114", "CVE-2025-13187",
            "CVE-2025-13419", "CVE-2025-13443", "CVE-2025-13666", "CVE-2025-13694",
            "CVE-2025-13750", "CVE-2025-13864", "CVE-2025-13879", "CVE-2025-14016",
            "CVE-2025-14078", "CVE-2025-14230", "CVE-2025-14348", "CVE-2025-14384",
            "CVE-2025-14441", "CVE-2025-1447", "CVE-2025-14574", "CVE-2025-14609",
            "CVE-2025-14692", "CVE-2025-14799", "CVE-2025-15115", "CVE-2025-1548",
            "CVE-2025-1608", "CVE-2025-1609", "CVE-2025-1610", "CVE-2025-1645",
            "CVE-2025-1676", "CVE-2025-1743", "CVE-2025-1845", "CVE-2025-2040",
            "CVE-2025-2127", "CVE-2025-2706", "CVE-2025-2714", "CVE-2025-27579",
            "CVE-2025-2841", "CVE-2025-2881", "CVE-2025-2882", "CVE-2025-2997",
            "CVE-2025-3214", "CVE-2025-32896", "CVE-2025-3369", "CVE-2025-34330",
            "CVE-2025-3558", "CVE-2025-3613", "CVE-2025-3652", "CVE-2025-3654",
            "CVE-2025-3660", "CVE-2025-3676", "CVE-2025-3856", "CVE-2025-3913",
            "CVE-2025-3965", "CVE-2025-40678", "CVE-2025-40681", "CVE-2025-40702",
            "CVE-2025-40703", "CVE-2025-40704", "CVE-2025-40705", "CVE-2025-40706",
            "CVE-2025-40707", "CVE-2025-40708", "CVE-2025-40709", "CVE-2025-41036",
            "CVE-2025-41037", "CVE-2025-41038", "CVE-2025-41039", "CVE-2025-41040",
            "CVE-2025-41041", "CVE-2025-41042", "CVE-2025-41043", "CVE-2025-41045",
            "CVE-2025-41046", "CVE-2025-41047", "CVE-2025-41048", "CVE-2025-41049",
            "CVE-2025-41050", "CVE-2025-41051", "CVE-2025-41052", "CVE-2025-41053",
            "CVE-2025-41054", "CVE-2025-41055", "CVE-2025-41056", "CVE-2025-41057",
            "CVE-2025-41058", "CVE-2025-41059", "CVE-2025-41060", "CVE-2025-41061",
            "CVE-2025-41062", "CVE-2025-41063", "CVE-2025-41066", "CVE-2025-41074",
            "CVE-2025-41075", "CVE-2025-41085", "CVE-2025-41350", "CVE-2025-41443",
            "CVE-2025-43717", "CVE-2025-4573", "CVE-2025-47870", "CVE-2025-4795",
            "CVE-2025-5127", "CVE-2025-5181", "CVE-2025-5325", "CVE-2025-5326",
            "CVE-2025-53602", "CVE-2025-5493", "CVE-2025-5509", "CVE-2025-5510",
            "CVE-2025-5513", "CVE-2025-55673", "CVE-2025-55675", "CVE-2025-6005",
            "CVE-2025-6006", "CVE-2025-6007", "CVE-2025-6008", "CVE-2025-6009",
            "CVE-2025-6173", "CVE-2025-6214", "CVE-2025-6215", "CVE-2025-6267",
            "CVE-2025-6700", "CVE-2025-6701", "CVE-2025-6702", "CVE-2025-6792",
            "CVE-2025-6855", "CVE-2025-7575", "CVE-2025-7873", "CVE-2025-7874",
            "CVE-2025-7876", "CVE-2025-7877", "CVE-2025-7878", "CVE-2025-7879",
            "CVE-2025-7880", "CVE-2025-8226", "CVE-2025-8227", "CVE-2025-8228",
            "CVE-2025-8528", "CVE-2025-8806", "CVE-2025-8847", "CVE-2025-9151",
            "CVE-2025-9603", "CVE-2025-9842", "CVE-2025-9843", "CVE-2025-9936",
            "CVE-2026-0717", "CVE-2026-0997", "CVE-2026-105396", "CVE-2026-108555",
            "CVE-2026-111443", "CVE-2026-116552", "CVE-2026-119711", "CVE-2026-126400",
            "CVE-2026-1325", "CVE-2026-1437", "CVE-2026-1438", "CVE-2026-1440",
            "CVE-2026-1441", "CVE-2026-145615", "CVE-2026-147205", "CVE-2026-1596",
            "CVE-2026-1624", "CVE-2026-2168", "CVE-2026-2169", "CVE-2026-2955",
            "CVE-2026-34959", "CVE-2026-50221", "CVE-2026-66139", "CVE-2026-71192",
            "CVE-2026-72574", "CVE-2026-89093", "CVE-2026-97149",
            "CVE-2024-42000", "CVE-2024-8160", "CVE-2025-10545", "CVE-2025-11244",
            "CVE-2025-24866", "CVE-2025-27538", "CVE-2025-4128", "CVE-2025-41423",
            "CVE-2025-53971", "CVE-2025-59377", "CVE-2025-62690", "CVE-2026-105931",
            "CVE-2026-105932", "CVE-2026-129916", "CVE-2026-141361", "CVE-2026-147197",
            "CVE-2026-35867", "CVE-2026-77648", "CVE-2026-8074", "CVE-2026-82983",
            "CVE-2023-1718", "CVE-2023-1934", "CVE-2023-37470", "CVE-2023-38702",
            "CVE-2023-44393", "CVE-2023-4634",
            "CVE-2015-10081", "CVE-2021-4431", "CVE-2023-0706", "CVE-2023-0781",
            "CVE-2023-0785", "CVE-2023-0903", "CVE-2023-0904", "CVE-2023-0912",
            "CVE-2023-0913", "CVE-2023-0915", "CVE-2023-0945", "CVE-2023-0987",
            "CVE-2023-1035", "CVE-2023-1038", "CVE-2023-1041", "CVE-2023-1042",
            "CVE-2023-1053", "CVE-2023-1054", "CVE-2023-1056", "CVE-2023-1061",
            "CVE-2023-1099", "CVE-2023-1131", "CVE-2023-1180", "CVE-2023-1254",
            "CVE-2023-1290", "CVE-2023-1291", "CVE-2023-1302", "CVE-2023-1309",
            "CVE-2023-1328", "CVE-2023-1351", "CVE-2023-1394", "CVE-2023-1395",
            "CVE-2023-1398", "CVE-2023-1459", "CVE-2023-1461", "CVE-2023-1475",
            "CVE-2023-1479", "CVE-2023-1497", "CVE-2023-1502", "CVE-2023-1505",
            "CVE-2023-1556", "CVE-2023-1561", "CVE-2023-1569", "CVE-2023-1591",
            "CVE-2023-1593", "CVE-2023-1688", "CVE-2023-1689", "CVE-2023-1736",
            "CVE-2023-1738", "CVE-2023-1845", "CVE-2023-1846", "CVE-2023-1848",
            "CVE-2023-1849", "CVE-2023-1851", "CVE-2023-1852", "CVE-2023-1853",
            "CVE-2023-1857", "CVE-2023-1860", "CVE-2023-1940", "CVE-2023-1951",
            "CVE-2023-1953", "CVE-2023-1954", "CVE-2023-1958", "CVE-2023-1959",
            "CVE-2023-1960", "CVE-2023-1961", "CVE-2023-1985", "CVE-2023-1986",
            "CVE-2023-1987", "CVE-2023-1988", "CVE-2023-2095", "CVE-2023-2096",
            "CVE-2023-2100", "CVE-2023-2108", "CVE-2023-2151", "CVE-2023-2154",
            "CVE-2023-2155", "CVE-2023-2217", "CVE-2023-2246", "CVE-2023-2293",
            "CVE-2023-2345", "CVE-2023-2363", "CVE-2023-2364", "CVE-2023-2365",
            "CVE-2023-2366", "CVE-2023-2367", "CVE-2023-2368", "CVE-2023-2372",
            "CVE-2023-2397", "CVE-2023-2408", "CVE-2023-2409", "CVE-2023-2410",
            "CVE-2023-2413", "CVE-2023-2648", "CVE-2023-2652", "CVE-2023-2653",
            "CVE-2023-2659", "CVE-2023-2677", "CVE-2023-2770", "CVE-2023-2771",
            "CVE-2023-2773", "CVE-2023-2774", "CVE-2023-2901", "CVE-2023-2902",
            "CVE-2023-2903", "CVE-2023-2951", "CVE-2023-2962", "CVE-2023-3015",
            "CVE-2023-3018", "CVE-2023-3059", "CVE-2023-3121", "CVE-2023-3145",
            "CVE-2023-3183", "CVE-2023-3528", "CVE-2023-3541", "CVE-2023-3542",
            "CVE-2023-3753", "CVE-2023-3792", "CVE-2023-3797", "CVE-2023-3798",
            "CVE-2023-3802", "CVE-2023-3804", "CVE-2023-3830", "CVE-2023-3836",
            "CVE-2023-3855", "CVE-2023-3856", "CVE-2023-3857", "CVE-2023-3860",
            "CVE-2023-3984", "CVE-2023-3987", "CVE-2023-4436", "CVE-2023-4437",
            "CVE-2023-4438", "CVE-2023-4440", "CVE-2023-4441", "CVE-2023-44484",
            "CVE-2023-4449", "CVE-2023-4492", "CVE-2023-4534", "CVE-2023-4555",
            "CVE-2023-4556", "CVE-2023-4557", "CVE-2023-4558", "CVE-2023-4844",
            "CVE-2023-4845", "CVE-2023-4846", "CVE-2023-5014", "CVE-2023-5260",
            "CVE-2023-5270", "CVE-2023-5273", "CVE-2023-5276", "CVE-2023-5279",
            "CVE-2023-5280", "CVE-2023-5281", "CVE-2023-5282", "CVE-2023-5284",
            "CVE-2023-5327", "CVE-2023-5423", "CVE-2023-5494", "CVE-2023-5497",
            "CVE-2023-5681", "CVE-2023-5683", "CVE-2023-5696", "CVE-2023-5699",
            "CVE-2023-5700", "CVE-2023-5781", "CVE-2023-5783", "CVE-2023-5784",
            "CVE-2023-5785", "CVE-2023-5790", "CVE-2023-5791", "CVE-2023-5792",
            "CVE-2023-5805", "CVE-2023-5813", "CVE-2023-5814", "CVE-2023-5826",
            "CVE-2023-5827", "CVE-2023-5836", "CVE-2023-6052", "CVE-2023-6053",
            "CVE-2023-6054", "CVE-2023-6084", "CVE-2023-6100", "CVE-2023-6102",
            "CVE-2023-6276", "CVE-2023-6282", "CVE-2023-6305", "CVE-2023-6306",
            "CVE-2023-6309", "CVE-2023-6310", "CVE-2023-6422", "CVE-2023-6423",
            "CVE-2023-6424", "CVE-2023-6425", "CVE-2023-6428", "CVE-2023-6429",
            "CVE-2023-6440", "CVE-2023-6462", "CVE-2023-6465", "CVE-2023-6473",
            "CVE-2023-6474", "CVE-2023-6577", "CVE-2023-6607", "CVE-2023-6608",
            "CVE-2023-6611", "CVE-2023-6619", "CVE-2023-6657", "CVE-2023-6658",
            "CVE-2023-6767", "CVE-2023-6775", "CVE-2023-6885", "CVE-2023-6893",
            "CVE-2023-6895", "CVE-2023-6900", "CVE-2023-7026", "CVE-2023-7039",
            "CVE-2023-7053", "CVE-2023-7054", "CVE-2023-7056", "CVE-2023-7057",
            "CVE-2023-7075", "CVE-2023-7094", "CVE-2023-7097", "CVE-2023-7100",
            "CVE-2023-7141", "CVE-2023-7149", "CVE-2023-7155", "CVE-2023-7157",
            "CVE-2024-0191", "CVE-2024-0302", "CVE-2024-0460", "CVE-2024-0468",
            "CVE-2024-0470", "CVE-2024-0471", "CVE-2024-0477", "CVE-2024-0478",
            "CVE-2024-0486", "CVE-2024-0487", "CVE-2024-0488", "CVE-2024-0489",
            "CVE-2024-0554", "CVE-2024-0784", "CVE-2024-0890", "CVE-2024-0938",
            "CVE-2024-0939", "CVE-2024-1252", "CVE-2024-1269",
            "CVE-2019-25156", "CVE-2023-0964", "CVE-2023-1366", "CVE-2023-1397",
            "CVE-2023-1407", "CVE-2023-1559", "CVE-2023-1567", "CVE-2023-1739",
            "CVE-2023-1785", "CVE-2023-1791", "CVE-2023-1847", "CVE-2023-2092",
            "CVE-2023-2218", "CVE-2023-2346", "CVE-2023-2348", "CVE-2023-2411",
            "CVE-2023-2412", "CVE-2023-2656", "CVE-2023-2769", "CVE-2023-3120",
            "CVE-2023-3184", "CVE-2023-3554", "CVE-2023-3555", "CVE-2023-3556",
            "CVE-2023-3557", "CVE-2023-3644", "CVE-2023-3661", "CVE-2023-3861",
            "CVE-2023-4414", "CVE-2023-45203", "CVE-2023-4546", "CVE-2023-4593",
            "CVE-2023-4739", "CVE-2023-4873", "CVE-2023-5277", "CVE-2023-5490",
            "CVE-2023-5491", "CVE-2023-5492", "CVE-2023-5493", "CVE-2023-5918",
            "CVE-2023-5959", "CVE-2023-6419", "CVE-2023-6420", "CVE-2023-6427",
            "CVE-2023-6442", "CVE-2023-6464", "CVE-2023-6617", "CVE-2023-6650",
            "CVE-2023-6774", "CVE-2023-6898", "CVE-2023-7143",
            "CVE-2023-2682", "CVE-2023-30854", "CVE-2023-4491", "CVE-2023-6901",
            "CVE-2024-0990", "CVE-2024-0991", "CVE-2024-0992", "CVE-2024-0993",
            "CVE-2024-0994", "CVE-2024-0995", "CVE-2024-0996", "CVE-2024-23855",
            "CVE-2024-23856", "CVE-2024-23857", "CVE-2024-23858", "CVE-2024-23859",
            "CVE-2024-23860", "CVE-2024-23861", "CVE-2024-23862", "CVE-2024-23863",
            "CVE-2024-23864", "CVE-2024-23865", "CVE-2024-23866", "CVE-2024-23867",
            "CVE-2024-23868", "CVE-2024-23869", "CVE-2024-23870", "CVE-2024-23871",
            "CVE-2024-23872", "CVE-2024-23873", "CVE-2024-23874", "CVE-2024-23875",
            "CVE-2024-23876", "CVE-2024-23877", "CVE-2024-23878", "CVE-2024-23879",
            "CVE-2024-23880", "CVE-2024-23881", "CVE-2024-23882", "CVE-2024-23883",
            "CVE-2024-23884", "CVE-2024-23885", "CVE-2024-23886", "CVE-2024-23887",
            "CVE-2024-23888", "CVE-2024-23889", "CVE-2024-23890", "CVE-2024-23891",
            "CVE-2024-23892", "CVE-2024-23893", "CVE-2024-23894", "CVE-2024-23895",
            "CVE-2024-23896",
            "CVE-2023-27479", "CVE-2023-29193", "CVE-2023-30626", "CVE-2023-35153",
            "CVE-2023-43662", "CVE-2023-47637", "CVE-2023-48702",
            "CVE-2026-162408", "CVE-2026-162409", "CVE-2026-162410", "CVE-2026-162411",
            "CVE-2026-162412",
        }
        self.assertEqual(len(pending), 1538)
        self.assertEqual(set(sweep["checks"]), set(checks) | {"CVE-2021-44228"} | pending)
        for name in pending:
            self.assertEqual(self.records[name][0]["migration"], "pending")
            self.assertEqual(reports[name]["target_listener"], "pending")
            self.assertEqual(reports[name]["preview"], "unmeasured")
        self.assertEqual(len(sweep["excluded"]), 10)
        warnings = {n for n, report in reports.items() if report["ordinary_refusal_warning"]}
        self.assertEqual(len(warnings), 11)
        self.assertIn("CVE-2026-128126", warnings)
        self.assertNotIn(PYJWT, warnings)
        review = local.read(local.ROOT / "docs/verification/request-compatibility.md").decode()
        for name in warnings:
            self.assertIn(name, review)
            self.assertEqual(reports[name]["cli"], "passed")
        self.assertEqual(set(branch), {
            "CVE-2024-5223", "CVE-2026-119171", "CVE-2026-123668", "CVE-2026-44578", "CVE-2026-9859",
            "CVE-2026-126613", "CVE-2026-126623", "CVE-2026-63655",
            "CVE-2026-111497", "CVE-2026-128014", "CVE-2026-128126", "CVE-2026-128130", "CVE-2026-128131",
            "CVE-2026-66066", "CVE-2026-109163", "CVE-2026-128127",
            "CVE-2020-11978", "CVE-2022-24288", "CVE-2022-40127", "CVE-2023-22884", "CVE-2026-42252",
        })
        for name, item in reports.items():
            self.assertEqual(item["cli"], "passed" if item["path"] else "unavailable")
            self.assertEqual(item["target_listener"] == "unavailable", item["path"] is None)
            self.assertEqual(item["cli_artifact_sha256"], sweep["checks"].get(name, {}).get("artifact_sha256"))
            if name in branch:
                self.assertEqual(item["branch_cli"], {"version": version,
                                                     "artifact_sha256": branch[name]["artifact_sha256"]})
                self.assertTrue(all(item[key] == "unmeasured"
                                    for key in ("service_fixture", "sphinx_release", "preview")))
                self.assertIsNone(item["preview_artifact_sha256"])
                continue
            self.assertNotIn("branch_cli", item)
            if name in checks:
                self.assertEqual(item["cli_artifact_sha256"], checks[name]["artifact_sha256"])
            if name in changed or (name in checks and item["vectors_sha256"] != checks[name]["vectors_sha256"]):
                self.assertEqual(item["preview"], "unmeasured")
                self.assertIsNone(item["preview_artifact_sha256"])
                self.assertEqual(prior[name]["expected_refusals"], "0")
                self.assertGreater(item["refusal_cases"], 0)
            else:
                if name in pending:
                    self.assertNotIn(name, observations)
                    self.assertEqual(item["preview"], "unmeasured")
                else:
                    self.assertEqual(item["preview"], observations[name]["observation"])
        self.assertEqual(reports["CVE-2026-116606"]["status"], "withdrawn")
        self.assertIsNone(reports["CVE-2026-116606"]["path"])
        self.assertEqual(SDK["SDK_ARCHIVE"], local.ARCHIVE)
        self.assertEqual(SDK["SDK_MANIFEST"], local.MANIFEST)
        for name, (row, _) in self.records.items():
            result = reports[name]
            if name in local.GUARD_HOLDS:
                self.assertIsNone(result["path"])
                self.assertIn(local.GUARD_HOLDS[name], result["next_step"])
            elif name == "CVE-2021-44228":
                self.assertEqual(result["status"], "local")
                self.assertEqual(result["edit_cases"], 3)
                self.assertEqual(result["preview"], "compile_only")
                self.assertEqual(result["service_fixture"], "unmeasured")
                self.assertEqual(result["preview_artifact_sha256"], observations[name]["artifact_sha256"])
            elif row["required_capabilities"] & 4:
                self.assertEqual(result["status"], "edits")
                self.assertIsNone(result["path"])
            elif result["path"]:
                self.assertGreater(result["cases"], 0)
                self.assertEqual(row["profile"], SDK["PROOF"])
                if row["migration"] == "blocked":
                    self.assertIn("Release held", (local.ROOT / result["path"] / "README.md").read_text())
        self.assertEqual(reports["CVE-2026-0342"]["status"], "http3")
        self.assertEqual(reports["CVE-2026-0342"]["preview"], "compile_only")
        self.assertEqual(reports["CVE-2026-39987"]["status"], "guard_hold")

    def test_release_examples_keep_limits_when_copied_out_of_the_catalogue(self):
        for name, report in local.verify(self.records).items():
            if not report["path"]:
                continue
            with self.subTest(advisory=name):
                directory = local.ROOT / report["path"]
                manifest = tomllib.loads((directory / "epatch.example.toml").read_text())
                self.assertEqual(manifest["visibility"], "tenant_private")
                self.assertEqual(manifest["affected_component"], "REVIEW_COMPONENT")
                self.assertEqual(manifest["affected_versions"], "REVIEW_VERSIONS")
                self.assertLessEqual(len(manifest["summary"]), 320)
                held = self.records[name][0]["migration"] == "blocked"
                ordinary = report["ordinary_refusal_warning"]
                route = report["route_samples"] is not None
                review = report["supplemental_review"]
                if review:
                    self.assertIn(review, (directory / "README.md").read_text())
                for field in ("summary", "limitations"):
                    text = manifest[field]
                    self.assertEqual(text.startswith("Release held."), held)
                    self.assertEqual("Protection remains unverified." in text, report["continuations_only"])
                    self.assertEqual("blocked an ordinary request" in text, ordinary)
                    self.assertEqual("Blocked a route sample." in text, route)
                    self.assertEqual("Supplemental check unresolved. Do not deploy." in text, bool(review))
                self.assertEqual("Check ordinary traffic." in (directory / "README.md").read_text(), ordinary)
                self.assertEqual("Check the route." in (directory / "README.md").read_text(), route)

    def test_airflow_note_scope(self):
        for name in ("CVE-2020-11978", "CVE-2022-24288", "CVE-2022-40127", "CVE-2023-22884", "CVE-2026-42252"):
            with self.subTest(advisory=name):
                row, _ = self.records[name]
                project = local.PROJECTS / row["module"]
                entries = json.loads((project / "vectors.json").read_bytes())
                examples = {(item["request"].split("\r\n\r\n", 1)[1], item["expected"]) for item in entries}
                text = "Weekly summary; approved"
                for fields, decision in [
                    ({"conf": {}, "note": text}, "continue"),
                    ({"conf": {"note": text}}, "refuse"),
                    ({"note": text, "conf": {"title": text}}, "refuse"),
                    ({"dag_run_id": text, "note": "Completed"}, "refuse"),
                ]:
                    self.assertIn((json.dumps(fields, separators=(",", ":")), decision), examples)

    def test_revised_modules_require_fresh_source_version_and_cases(self):
        _, branch = local.branch_results()
        with self.assertRaisesRegex(ValueError, "invalid CLI result"):
            local.local_results(local.LOCAL_CHECKS, self.records)
        name = "CVE-2026-126623"
        for field in ("source_sha256", "patch_version", "vectors_sha256", "decisions_sha256"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                old = local.check_rows(local.LOCAL_CHECKS)[name]
                changed = branch | {name: branch[name] | {field: old[field]}}
                local.local_results(local.LOCAL_CHECKS, self.records, replacements=changed)
        with patch.object(local, "BRANCH_SHA256", "0" * 64), self.assertRaisesRegex(ValueError, "measurements"):
            local.branch_results()

    def test_json_limits_use_original_body_bytes_and_path_boundaries(self):
        for number, limit in (("126613", 16384), ("63655", 32768)):
            row = self.records[f"CVE-2026-{number}"][0]
            entries = json.loads((local.PROJECTS / row["module"] / "vectors.json").read_bytes())
            route = entries[0]["request"].split()[1]
            checks = set()
            for entry in entries:
                path = entry["request"].split()[1]
                body = entry["request"].split("\r\n\r\n")[1]
                if body:
                    json.loads(body)
                    checks.add((path, len(body.encode()), entry["expected"]))
            self.assertIn((route, limit, "continue"), checks)
            self.assertIn((route, limit + 1, "refuse"), checks)
            self.assertIn((route + "?view=summary", limit + 1, "refuse"), checks)
            self.assertIn((route + "-status", limit + 1, "continue"), checks)

    def test_measured_listener_coverage_excludes_standalone_sources(self):
        checks = local.check_rows(local.PREVIEW_CHECKS)
        results = local.preview_results(local.PREVIEW, checks)
        with self.assertRaisesRegex(ValueError, "matching CLI result"):
            local.preview_results(local.PREVIEW, local.check_rows(local.LOCAL_CHECKS))
        listeners = {name for name, item in results.items() if item["observation"] == "listener"}
        standalone = {name for name, (row, _) in self.records.items() if local.eligibility(row)[0] != "local"}
        self.assertEqual(listeners, checks.keys())
        self.assertEqual(results.keys() - listeners, standalone | {"CVE-2021-44228"})
        self.assertEqual((len(listeners), len(standalone)), (301, 10))
        self.assertEqual(sum(int(results[name]["enforced_refused"]) > 0 for name in listeners), 39)
        self.assertEqual(
            {key: sum(int(results[name][key]) for name in listeners) for key in local.PREVIEW_FIELDS[7:14]},
            dict(baseline_forwarded=739, shadow_forwarded=739, shadow_would_refuse=44,
                 enforced_forwarded=695, enforced_refused=44, refused_origin_hits=0, worker_errors=0),
        )
        record = json.loads(local.PREVIEW_RECORD.read_bytes())
        release = json.loads((local.PROJECTS / "sdk/release.json").read_bytes())
        self.assertEqual(record["sdk"]["rustc_sha256"], release["rustc_sha256"])
        self.assertEqual(record["sdk"]["toolchain"], release["rust_version"])
        self.assertEqual(record["sdk"]["target"], release["target"])
        signed = record["signed_file_check"]
        self.assertEqual(signed["advisory"], PYJWT)
        example = tomllib.loads((self.project / "epatch.example.toml").read_text())
        self.assertEqual(signed["profile"], example["remediation"]["profile"])
        self.assertEqual(signed["artifact_sha256"], checks[PYJWT]["artifact_sha256"])
        self.assertEqual(signed["patch_version"], example["version"])

    def observation_fixtures(self):
        """Exercise the reader without depending on published listener observations."""
        pins = dict(sdk_archive_sha256=local.ARCHIVE, sdk_manifest_sha256=local.MANIFEST,
                    patch_version=self.row["candidate_version"])
        shared = dict(advisory=PYJWT, source_sha256=self.row["source_sha256"],
                      vectors_sha256=self.control["vectors_sha256"], artifact_sha256="a" * 64, **pins)
        observation = dict(**shared, module=self.row["module"], source_profile=self.row["profile"],
                           observation="listener", baseline_forwarded="20", shadow_forwarded="20",
                           shadow_would_refuse="5", enforced_forwarded="15", enforced_refused="5",
                           refused_origin_hits="0", worker_errors="0")
        expected = json.loads((self.project / "vectors.json").read_bytes())
        decisions = bytes(entry["expected"] == "refuse" for entry in expected)
        check = dict(**shared, cases_passed="20", expected_refusals="5", artifact_bytes="1",
                     decisions_sha256=local.digest(decisions))
        return observation, check

    def test_serv_u_cases_cover_the_same_deflate_body_on_post_and_put(self):
        folder = local.PROJECTS / self.records["CVE-2026-28318"][0]["module"]
        cases = json.loads((folder / "vectors.json").read_bytes())
        pairs = set()
        for case in cases:
            head, body = case["request"].encode().split(b"\r\n\r\n", 1)
            if b"\r\nContent-Encoding: deflate\r\n" in head:
                pairs.add((head.split()[0], body, case["expected"]))
            if body.startswith(b"Content-Encoding: deflate\r\n"):
                self.assertEqual(case["expected"], "continue")
        self.assertTrue(any((b"PUT", body, "continue") in pairs
                            for method, body, action in pairs if method == b"POST" and action == "refuse"))

    def test_content_coding_cases_separate_fields_from_body_text(self):
        for number in ("111497", "128014", "128131"):
            name = f"CVE-2026-{number}"
            folder = local.PROJECTS / self.records[name][0]["module"]
            cases = json.loads((folder / "vectors.json").read_bytes())
            limited = {b"br", b"gzip", b"deflate"} if number == "128131" else {b"br"}
            seen = set()
            for case in cases:
                head, body = case["request"].encode().split(b"\r\n\r\n", 1)
                if len(body) < 4096:
                    continue
                fields = [line.split(b":", 1)[1].strip().lower() for line in head.split(b"\r\n")
                          if line.lower().startswith(b"content-encoding:")]
                tokens = tuple(value.strip() for field in fields for value in field.split(b","))
                seen.add((tokens, len(body), len(fields)))
                if not fields:
                    if body.startswith(b"Content-Encoding: br\r\n"):
                        seen.add("body-only")
                if number == "128131":
                    refuse = any(token != b"identity" for token in tokens)
                else:
                    refuse = b"br" in tokens
                self.assertEqual(case["expected"], "refuse" if refuse else "continue", name)
            for coding in limited:
                for size in (4096, 4097):
                    self.assertIn(((coding,), size, 1), seen)
            self.assertIn(((), 4097, 0), seen)
            self.assertIn("body-only", seen)
            self.assertIn(((b"bravo",), 4097, 1), seen)
            for count in (1, 2):
                self.assertIn(((b"example", b"br"), 4097, count), seen)

    def test_released_listener_requires_a_matching_release_and_both_enforcement_paths(self):
        checks = local.check_rows(local.LOCAL_CHECKS)
        result = local.released_results(self.records, checks)
        self.assertEqual(result[PYJWT], "both_decisions")
        self.assertEqual(result.keys(), checks.keys())
        with local.SPHINX_CHECKS.open() as source:
            item = next(row for row in csv.DictReader(source) if row["advisory"] == PYJWT)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve() / local.SPHINX_CHECKS.name
            with patch.object(local, "SPHINX_CHECKS", path):
                path.write_bytes(local.SERVICE_CHECKS.read_bytes())
                with self.assertRaisesRegex(ValueError, "observations differ"):
                    local.released_results(self.records, checks)
            for field in ("recorded_revision", "promoted_http_403", "direct_http_403", "worker_errors"):
                changed = "0" * 40 if field == "recorded_revision" else "1"
                with path.open("w", newline="") as stream:
                    writer = csv.DictWriter(stream, fieldnames=item.keys())
                    writer.writeheader()
                    writer.writerow(item | {field: changed})
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, "listener"):
                    local.listener_results(path.read_bytes(), self.records, {PYJWT: checks[PYJWT]},
                                           item["recorded_revision"])

    def test_service_fixture_requires_both_enforcement_paths_and_matching_inputs(self):
        checks = local.check_rows(local.LOCAL_CHECKS)
        with local.SERVICE_CHECKS.open() as source:
            reader = csv.DictReader(source)
            item = next(row for row in reader if row["advisory"] == PYJWT)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder).resolve() / "fixture.csv"

            def validate(rows):
                with path.open("w", newline="") as stream:
                    writer = csv.DictWriter(stream, fieldnames=item.keys())
                    writer.writeheader()
                    writer.writerows(rows)
                # Exercise the row checks separately from the file digest.
                with patch.object(local, "SERVICE_SHA256", local.digest(path.read_bytes())):
                    return local.service_results(path, self.records, {PYJWT: checks[PYJWT]})

            self.assertEqual(validate([item]), {PYJWT})
            for field in item:
                with self.subTest(field=field), self.assertRaises(ValueError):
                    validate([item | {field: "1"}])
            for rows in ([], [item, item]):
                with self.assertRaises(ValueError):
                    validate(rows)
            with self.assertRaisesRegex(ValueError, "Restore the measured"):
                local.service_results(path, self.records, checks)

    def test_preview_is_bound_to_the_exact_inputs(self):
        observation, _ = self.observation_fixtures()
        report = dict(path=self.project, cases=20, refusal_cases=5)
        vectors = self.control["vectors_sha256"]
        recorded = self.row
        self.assertEqual(local.preview_match(recorded, report, vectors, observation), "listener")
        for field in ("module", "source_profile", "source_sha256", "vectors_sha256", *local.PIN_FIELDS):
            with self.subTest(field=field):
                changed = observation | {field: "b" * 64}
                self.assertEqual(local.preview_match(recorded, report, vectors, changed), "unmeasured")
        self.assertEqual(local.preview_match(recorded, report, vectors, None), "unmeasured")
        self.assertEqual(local.preview_match(recorded, dict(path=None), vectors, observation), "unmeasured")
        with self.assertRaisesRegex(ValueError, "counts differ"):
            local.preview_match(recorded, report | {"refusal_cases": 4}, vectors, observation)

    def test_preview_refuses_inconsistent_or_unmatched_records(self):
        row, check = self.observation_fixtures()
        published = local.check_rows(local.PREVIEW_CHECKS)
        other = local.preview_results(local.PREVIEW, published)["CVE-2026-0342"]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / "preview.csv"
            checks = path.with_name("checks.csv")

            def write(destination, fields, items):
                with destination.open("w", newline="") as handle:
                    writer = csv.DictWriter(handle, fields)
                    writer.writeheader()
                    writer.writerows(items)

            write(checks, local.CHECK_FIELDS, [check])
            measured = local.local_results(checks, self.records)
            write(path, local.PREVIEW_FIELDS, [other])
            self.assertEqual(local.preview_results(path, measured), {other["advisory"]: other})
            self.assertEqual(measured, {PYJWT: check})
            write(path, local.PREVIEW_FIELDS, [row])
            with self.assertRaisesRegex(ValueError, "matching CLI result"):
                local.preview_results(path, {})
            self.assertEqual(local.preview_results(path, measured), {PYJWT: row})
            for bad, reason in (
                ([row, row], "complete preview record"),
                ([row | {"artifact_sha256": "b" * 64}], "listener inputs"),
                ([row | {"patch_version": "0.1.1"}], "listener inputs"),
                ([row | {"sdk_archive_sha256": "0" * 64}], "wrong preview SDK"),
                ([row | {"sdk_manifest_sha256": "0" * 64}], "wrong preview SDK"),
                ([row | {"shadow_would_refuse": "0"}], "inconsistent"),
                ([row | {"worker_errors": "1"}], "inconsistent"),
                ([row | {"refused_origin_hits": "1"}], "inconsistent"),
                ([row | {"observation": "installed"}], "invalid listener"),
                ([other | {"baseline_forwarded": "0"}], "compile-only"),
            ):
                with self.subTest(reason=reason):
                    write(path, local.PREVIEW_FIELDS, bad)
                    with self.assertRaisesRegex(ValueError, reason):
                        local.preview_results(path, measured)
            write(path, local.PREVIEW_FIELDS, [])
            for field, value in [("advisory", "CVE-2026-0342"), ("source_sha256", "b" * 64),
                                 ("vectors_sha256", "b" * 64), ("decisions_sha256", "b" * 64),
                                 ("cases_passed", "19"), ("expected_refusals", "0"),
                                 ("artifact_sha256", "missing"), ("artifact_bytes", "0"),
                                 ("sdk_archive_sha256", "0" * 64), ("sdk_manifest_sha256", "0" * 64),
                                 ("patch_version", "0.1.1")]:
                with self.subTest(field=field), self.assertRaises(ValueError):
                    write(checks, local.CHECK_FIELDS, [check | {field: value}])
                    local.local_results(checks, self.records)
            write(checks, local.CHECK_FIELDS, [check, check])
            with self.assertRaisesRegex(ValueError, "advisory IDs"):
                local.local_results(checks, self.records)

    def test_no_stale_projects_or_implicit_profile_downgrade(self):
        for change in ({"profile": "future"}, {"abi_version": 3},
                       {"required_capabilities": 27}, {"entrypoint": "other"}):
            with self.assertRaisesRegex(ValueError, "unsupported"):
                local.eligibility(self.row | change)
        with self.assertRaisesRegex(ValueError, "invalid project name"):
            local.project_name(self.row | {"module": "../sdk"})

    def test_sdk_is_a_path_dependency_outside_each_workspace(self):
        for name, (row, _) in self.records.items():
            if local.eligibility(row)[0] != "local":
                continue
            with self.subTest(advisory=name):
                path = local.PROJECTS / row["module"] / "Cargo.toml"
                manifest = tomllib.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(manifest["package"]["name"], row["module"])
                self.assertEqual(manifest["package"]["version"], row["candidate_version"])
                self.assertEqual(manifest["workspace"]["exclude"], ["sdk"])
                self.assertEqual(manifest["dependencies"]["eden_gateway_remediation"]["path"], "sdk")

    def test_generated_projects_use_the_pinned_sdk_and_shared_setup(self):
        sdk = json.loads((local.PROJECTS / "sdk/release.json").read_bytes())
        for name, (row, _) in self.records.items():
            if local.eligibility(row)[0] != "local":
                continue
            with self.subTest(advisory=name):
                folder = local.PROJECTS / row["module"]
                release = tomllib.loads((folder / "epatch.example.toml").read_text())
                self.assertEqual(release["version"], row["candidate_version"])
                self.assertEqual(release["compatibility"]["sdk_requirement"], sdk["version"])
                self.assertEqual(release["remediation"]["policy"]["sdk_sha256"], local.ARCHIVE)
                readme = (folder / "README.md").read_text()
                self.assertIn("](../README.md#check-your-tools)", readme)
                self.assertIn("](../README.md#rebuild-a-project)", readme)

    def test_runtime_and_source_notices_keep_the_sdk_separate(self):
        notice = (local.ROOT / "PATCH-LICENSE").read_bytes()
        sdk_license = (local.PROJECTS / "sdk/LICENSE").read_bytes()
        self.assertNotEqual(sdk_license, notice)
        for marker in local.PROJECTS.glob("*/patch.toml"):
            folder = marker.parent
            with self.subTest(project=folder.name):
                readme = (folder / "README.md").read_bytes()
                self.assertEqual(readme.count(notice), 1)
                self.assertLessEqual(len(readme), 128 * 1024)
                self.assertEqual((folder / "LICENSE").read_bytes(), notice)
                self.assertEqual((folder / "sdk/LICENSE").read_bytes(), sdk_license)
                self.assertEqual(tomllib.loads((folder / "Cargo.toml").read_text())["package"]["license"], "MIT")
                self.assertEqual(tomllib.loads((folder / "epatch.example.toml").read_text())["license"], "MIT")

    def test_generation_models_reach_both_readmes_without_changing_the_module(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            adapter = root / "cve" / PYJWT / "http-request-filter"
            adapter.mkdir(parents=True)
            shutil.copy(local.ROOT / "PATCH-LICENSE", root)
            shutil.copy(local.ROOT / adapter.parent.relative_to(root) / "README.md", adapter.parent)
            module = adapter / "module.toml"
            original = (local.ROOT / module.relative_to(root)).read_text()
            module.write_text(original + 'generation_models = ["example/model-a", "model-b:2"]\n')
            path = root / self.row["source"]
            path.parent.mkdir(parents=True)
            path.write_bytes(self.source)
            row, source = SDK["candidate"](adapter, self.row["migration"], root)
            self.assertEqual((row, source), (self.row, self.source))
            args = root, {PYJWT: (row, source)}, SDK["candidate_bytes"], SDK["HTTP3"]
            SDK["layouts"](*args, write=True)
            self.assertEqual(SDK["layouts"](*args), 0)
            sdk = {key: local.read(local.PROJECTS / "sdk" / key)
                   for key in ("examples/authored-http1/Cargo.toml", "rust-toolchain.toml")}
            with patch.dict(SDK["materialize"].__globals__, ROOT=root):
                native = SDK["materialize"](root / "native", row, source, sdk)
            with patch.object(local, "ROOT", root):
                local.verify_project(self.project, row, source, self.control, root / "render")
            project = root / "render" / self.project.name
            section = "## Models used to write this patch\n\nReported by the author.\n\n- `example/model-a`\n- `model-b:2`"
            for folder in (adapter.parent, project, native):
                self.assertEqual((folder / "README.md").read_text().count(section), 1)
            for folder in (project, native):
                self.assertTrue((folder / "README.md").read_bytes().endswith(local.read(root / "PATCH-LICENSE")))
            self.assertEqual((project / "README.md").read_text().replace("\n\n" + section, ""),
                             (self.project / "README.md").read_text())

    def test_generation_models_reject_ambiguous_or_unsafe_values(self):
        with tempfile.TemporaryDirectory() as directory:
            adapter = Path(directory).resolve()
            for value in ('"model"', '[]', '[""]', '[true]', '["one", "one"]', '[" wrong "]',
                          '["a/`link`"]', '["https://example.org/id"]', '["../name"]', '["' + "x" * 161 + '"]'):
                (adapter / "module.toml").write_text("generation_models = " + value)
                with self.subTest(value=value), self.assertRaisesRegex(ValueError, "generation_models"):
                    local.read_module(adapter)

    def test_runtime_readme_limit_counts_bytes_including_the_notice(self):
        notice = (local.ROOT / "PATCH-LICENSE").read_bytes()
        remaining = 128 * 1024 - len(local.runtime_readme("", notice))
        self.assertEqual(len(local.runtime_readme("a" * remaining, notice)), 128 * 1024)
        with self.assertRaisesRegex(ValueError, "128 KiB"):
            local.runtime_readme("a" * (remaining - 1) + "é", notice)

    def test_no_sdk_drift_or_redirect(self):
        with tempfile.TemporaryDirectory() as directory:
            sdk = Path(directory).resolve() / "sdk"
            shutil.copytree(local.PROJECTS / "sdk", sdk)
            local.verify_sdk(sdk)
            extra = sdk / "unexpected"
            extra.touch()
            with self.assertRaisesRegex(ValueError, "exact contents"):
                local.verify_sdk(sdk)
            extra.unlink()
            member = sdk / "sdk/lib.rs"
            member.write_bytes(member.read_bytes() + b" ")
            with self.assertRaisesRegex(ValueError, "pinned SDK member"):
                local.verify_sdk(sdk)
            member.unlink()
            member.symlink_to(local.PROJECTS / "sdk/sdk/lib.rs")
            with self.assertRaisesRegex(ValueError, "link"):
                local.verify_sdk(sdk)

    def test_sources_vectors_and_links_must_match(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve() / self.project.name
            shutil.copytree(self.project, project, symlinks=True)

            def verify(ctrl):
                local.verify_project(project, self.row, self.source, ctrl)

            verify(self.control)
            with self.assertRaisesRegex(ValueError, "changed SDK source"):
                verify(self.control | {"source_sha256": "f" * 64})
            for name in ("src/lib.rs", "README.md", "patch.toml", "Cargo.toml",
                         "LICENSE", "rust-toolchain.toml", "epatch.example.toml", "vectors.json"):
                path = project / name
                original = path.read_bytes()
                path.write_bytes(original + b"\n")
                with self.assertRaisesRegex(ValueError, "stale|vectors_sha256"):
                    verify(self.control)
                path.write_bytes(original)
            marker = project / "patch.toml"
            marker.write_bytes(b'schema = 1\nprofile = "local-http1-author"\n')
            with self.assertRaisesRegex(ValueError, "stale"):
                verify(self.control)
            marker.write_bytes(local.PROFILE)
            link = project / "sdk"
            link.unlink()
            link.symlink_to(local.PROJECTS / "sdk")
            with self.assertRaisesRegex(ValueError, "restore sdk"):
                verify(self.control)

    def test_duplicate_case_bindings_or_unrelated_reference(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / "index"
            for rows in ([self.control, self.control],
                         [self.control | {"reference": "cve/CVE-2025-24813/README.md"}],
                         [self.control | {"reference": "../../README.md"}]):
                with path.open("w", newline="") as handle:
                    writer = csv.DictWriter(handle, local.HEADERS)
                    writer.writeheader()
                    writer.writerows(rows)
                with self.assertRaises(ValueError):
                    local.controls(path)

    def test_body_edits_use_ordered_offsets_in_the_original_request(self):
        name = "CVE-2021-44228"
        raw = (local.PROJECTS / self.records[name][0]["module"] / "vectors.json").read_bytes()
        self.assertEqual(local.cases(raw, name, editable=True), (5, 0, 3))
        with self.assertRaises(ValueError):
            local.cases(raw, name)
        ordinary, *_, multiple = json.loads(raw)
        first, second = multiple["edits"]
        frame = multiple["request"].encode()
        middle = frame.index("é".encode()) + 1
        for edits in (
            [], None, [first] * 33, [second, first], [first, first],
            [first | {"start": True}], [first | {"end": float(first["end"])}],
            [first | {"start": first["end"]}], [first | {"start": middle}],
            [first | {"start": 0}], [second | {"end": len(frame) + 1}],
            [first | {"replacement": 42}], [first | {"unknown": 1}],
            [first | {"replacement": "é" * 32768}, second],
            [first | {"replacement": frame[first["start"]:first["end"]].decode()}],
        ):
            with self.subTest(fields=type(edits).__name__), self.assertRaises(ValueError):
                local.cases(json.dumps([ordinary, multiple | {"edits": edits}]).encode(), name, editable=True)
        for entries in ([ordinary], [ordinary | {"edits": []}, multiple],
                        [ordinary, {k: v for k, v in multiple.items() if k != "edits"}],
                        [ordinary, multiple | {"request": multiple["request"].replace("text/plain", "other/type")}]):
            with self.assertRaises(ValueError):
                local.cases(json.dumps(entries).encode(), name, editable=True)

    def test_case_format_and_framing(self):
        valid = dict(request="GET /books HTTP/1.1\r\nHost: library.invalid\r\n\r\n", expected="continue")
        self.assertEqual(local.cases(json.dumps([valid]).encode(), PYJWT), (1, 0, 0))
        for rows in ([], [valid] * 65, [valid, valid], [valid | {"expected": "allow"}],
                     [valid | {"extra": True}], [valid | {"expected": "refuse"}],
                     [valid | {"request": valid["request"] + "leftover"}],
                     [valid | {"request": valid["request"].replace("\r", "")}],
                     [valid | {"request": "POST /route HTTP/1.1\r\nHost: lab\r\nX-Test: b\r\nContent-Length: 4\r\n\r\nbody"}]):
            with self.assertRaises(ValueError):
                local.cases(json.dumps(rows).encode(), PYJWT)
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            local.cases(b'[{"request":"a","request":"b"}]', PYJWT)

    def test_render_directory_cannot_replace_a_project(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            local.verify_project(self.project, self.row, self.source, self.control, root)
            target = root / self.project.name / "src/lib.rs"
            self.assertEqual(target.read_bytes(), self.source)
            target.write_bytes(b"keep this change")
            with self.assertRaises(FileExistsError):
                local.verify_project(self.project, self.row, self.source, self.control, root)
            self.assertEqual(target.read_bytes(), b"keep this change")

    def test_preview_precedes_measurement_but_cannot_pass_as_a_checked_index(self):
        editor = "CVE-2021-44228"
        for name in (PYJWT, editor):
            sweep = local.current_results()
            if name == PYJWT:
                del sweep["checks"][name]
            else:
                sweep["checks"][name]["vectors_sha256"] = "a" * 64
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp, patch.object(
                    local, "current_results", return_value=sweep):
                output = Path(tmp).resolve()
                summary = local.verify(self.records, output)
                project = output / self.records[name][0]["module"]
                self.assertEqual((project / "src/lib.rs").read_bytes(), self.records[name][1])
                self.assertEqual(summary[name]["cli"], "unmeasured")
                self.assertEqual(summary[name]["sphinx_release"], "unmeasured")
                self.assertIn("Unmeasured preview", (output / "INDEX.md").read_text())
                if name == editor:
                    with self.assertRaisesRegex(ValueError, f"{editor}: listener cases changed"):
                        local.verify(self.records)
                # An unmeasured target must still reject stale or missing CLI inputs.
                reason = "one CLI measurement" if name == PYJWT else "refresh the CLI observation"
                with patch.object(local, "target_results", return_value={}), self.assertRaisesRegex(ValueError, reason):
                    local.verify(self.records)


class Traffic(unittest.TestCase):
    # All expectations come from an independent, fictional application contract.
    normal = {"request": "GET /titles HTTP/1.1\r\nHost: example.invalid\r\n\r\n", "expected": "continue"}

    def test_json_families_keep_counts_and_utf8_values_in_both_layouts(self):
        sample = dict(path="/orders", ordinary=[dict(count=10)],
                      lookalike=[dict(label="café: 2.5", count=2)], refuse=[dict(count=2.5)])
        raw = json.dumps(sample).encode()
        controls, counts = MEASURE["json_controls"](raw)
        self.assertEqual(counts, {"ordinary": 1, "lookalike": 1, "refuse": 1})
        self.assertEqual(controls, MEASURE["json_controls"](raw)[0])
        batches = MEASURE["traffic_batches"](json.dumps([self.normal]).encode(), 13, controls)
        objects = sample["ordinary"] + sample["lookalike"] + sample["refuse"]
        self.assertEqual(len(batches), 6)
        for name in ("controls", "controls_short", "controls_long"):
            data, matched = batches[name]
            self.assertEqual(matched, {"continue": 4, "refuse": 2, "edit": 0})
            bodies = []
            for i, case in enumerate(json.loads(data)):
                head, body = case["request"].split("\r\n\r\n")
                self.assertTrue(head.startswith("POST /orders HTTP/1.1\r\nHost: example.invalid\r\n"))
                self.assertIn(f"Content-Length: {len(body.encode())}", head.split("\r\n"))
                self.assertEqual(case["expected"], "continue" if i < 4 else "refuse")
                self.assertEqual(json.loads(body), objects[i // 2])
                bodies.append(body)
            self.assertEqual(len(set(bodies)), 6)
            self.assertIn('{"label":"café: 2.5","count":2}', bodies)

    def test_json_families_reject_ambiguous_or_incomplete_examples(self):
        make = MEASURE["json_controls"]
        base = dict(path="/orders", ordinary=[dict(count=1)], lookalike=[dict(count=2)],
                    refuse=[dict(count=2.5)])
        for change in (dict(path="https://example.invalid"), dict(path="//example"),
                       dict(path="/orders\r\n"), dict(headers={}), dict(lookalike=[]),
                       dict(ordinary=[{}]), dict(refuse=[dict(count=1)]),
                       dict(refuse=[dict(count=i) for i in range(31)])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                make(json.dumps(base | change).encode())
        raw = json.dumps(base).encode()
        for value in (b"-0", b"2.50", b"NaN", b'2, "count": 3'):
            with self.assertRaises(ValueError):
                make(raw.replace(b"2.5", value))

    def test_json_families_do_not_repeat_project_examples(self):
        raw = dict(path="/orders", ordinary=[dict(count=1)], lookalike=[dict(count=2)],
                   refuse=[dict(count=2.5)])
        controls, _ = MEASURE["json_controls"](json.dumps(raw).encode())
        with self.assertRaisesRegex(ValueError, "repeated request"):
            MEASURE["traffic_batches"](json.dumps(json.loads(controls)[:1]).encode(), 1, controls)

    def test_json_family_hints_use_the_generated_case_order(self):
        hint = MEASURE["family_hint"]
        sizes = dict(ordinary=2, lookalike=1, refuse=2)
        self.assertIn("lookalike example 1 (spaced JSON)", hint(sizes, "case 6 expected Continue"))
        self.assertIn("refuse example 2 (compact JSON)", hint(sizes, "case 9 expected Refuse"))
        for error in ("other error", "case 0 expected Continue", "case 11 expected Refuse"):
            self.assertEqual(hint(sizes, error), "")

    def test_blocked_runtime_reports_cli_code_even_when_examples_pass(self):
        result = {"cases_passed": 1, "runtime": {"status": "blocked", "code": "PATCH_MODULE_INVALID"}}
        with tempfile.TemporaryDirectory() as scratch:
            folder = Path(scratch)
            (folder / "patches").mkdir()
            (folder / "patches/patch.bin").write_bytes(b"fixture")
            for edited in (False, True):
                with self.assertRaisesRegex(MEASURE["RuntimeCheckError"],
                                            "PATCH_MODULE_INVALID.*eden patch test PROJECT.*runtime.next_step"):
                    MEASURE["verify_test"](folder, {}, result, "version", b"", "", 1, edited, "")

    def test_incomplete_runtime_reports_do_not_pass_or_print_untrusted_text(self):
        with tempfile.TemporaryDirectory() as scratch:
            folder = Path(scratch)
            (folder / "patches").mkdir()
            (folder / "patches/patch.bin").write_bytes(b"fixture")
            for runtime in (None, {}, {"supported_actions": "block"},
                            {"status": "blocked", "code": "BAD\nUNTRUSTED"}):
                with self.assertRaisesRegex(MEASURE["RuntimeCheckError"], "eden patch test PROJECT") as raised:
                    MEASURE["verify_test"](folder, {}, {"runtime": runtime}, "version", b"", "", 1, 0, "")
                self.assertNotIn("UNTRUSTED", str(raised.exception))

    def test_traffic_is_repeatable_and_keeps_the_expected_effect(self):
        similar = dict(self.normal, request=self.normal["request"].replace("/titles ", "/titles/current "))
        refuse = dict(self.normal, request=self.normal["request"].replace("/titles ", "/titles/retired "),
                      expected="refuse")
        raw = json.dumps([self.normal, similar, refuse]).encode()
        batches = MEASURE["traffic_batches"](raw, 42)
        self.assertEqual(batches, MEASURE["traffic_batches"](raw, 42))
        self.assertNotEqual(batches["project_long"], MEASURE["traffic_batches"](raw, 43)["project_long"])
        self.assertEqual(batches["project"][0], raw)
        self.assertEqual(len(batches), 3)
        requests = set()
        for data, counts in batches.values():
            self.assertEqual(counts, {"continue": 2, "refuse": 1, "edit": 0})
            for case, original in zip(json.loads(data), json.loads(raw), strict=True):
                requests.add(case["request"])
                self.assertEqual(case["expected"], original["expected"])
                self.assertEqual(local.expected_delivery(case, False), local.expected_delivery(original, False))
        self.assertEqual(len(requests), 9)

    def test_traffic_preserves_byte_offsets_and_multiple_replacements(self):
        body = "café abc def"
        header = ("POST /titles HTTP/1.1\r\nHost: example.invalid\r\nContent-Type: text/plain\r\n"
                  f"Content-Length: {len(body.encode())}\r\n\r\n")
        frame = header + body
        start = len((header + "café ").encode())
        edits = [dict(start=start, end=start + 3, replacement="a"),
                 dict(start=start + 4, end=start + 7, replacement="four")]
        raw = json.dumps([self.normal, dict(request=frame, expected="edit", edits=edits)]).encode()
        extra = json.dumps([dict(self.normal, request=self.normal["request"].replace("/titles", "/other"))]).encode()
        with self.assertRaisesRegex(ValueError, "reviewed edit"):
            MEASURE["traffic_batches"](extra, 42, raw)
        batches = MEASURE["traffic_batches"](raw, 42, extra)
        self.assertEqual(len(batches), 6)
        for name, (data, counts) in batches.items():
            if name.startswith("controls"):
                self.assertEqual(counts["edit"], 0)
                continue
            case = json.loads(data)[1]
            wire = case["request"].encode()
            self.assertEqual([wire[e["start"]:e["end"]] for e in case["edits"]], [b"abc", b"def"])
            desired = "café a four".encode()
            self.assertEqual(local.expected_delivery(case, True),
                             (local.digest(b"POST /titles\0" + desired), len(desired)))

    def test_traffic_rejects_repeated_inputs_and_conflicting_trace_headers(self):
        generate = MEASURE["traffic_batches"]
        raw = json.dumps([self.normal]).encode()
        with self.assertRaisesRegex(ValueError, "repeated request"):
            generate(raw, 0, raw)
        with self.assertRaisesRegex(ValueError, "already present"):
            generate(raw.replace(b"Host:", b"x-EXAMPLE-trace:"), 0)
        for invalid in (-1, 2**64):
            with self.assertRaisesRegex(ValueError, "seed"):
                generate(raw, invalid)
        with self.assertRaisesRegex(ValueError, "1 to 64"):
            generate(json.dumps([self.normal] * 65).encode(), 1)

    def test_traffic_does_not_create_an_intervention_from_normal_traffic(self):
        original = json.dumps([self.normal]).encode()
        for data, counts in MEASURE["traffic_batches"](original, 3).values():
            self.assertEqual(counts, {"continue": 1, "refuse": 0, "edit": 0})
            self.assertEqual(json.loads(data)[0]["expected"], "continue")


class AiohttpCompatibility(unittest.TestCase):
    """Verify the recorded ordinary controls without requiring aiohttp in CI."""

    def setUp(self):
        self.script = Path(__file__).with_name("check-aiohttp-traffic.py")
        self.cases = runpy.run_path(str(self.script))["examples"]()
        raw = local.read(local.ROOT / "proof/aiohttp-compatibility.json")
        self.record = json.loads(raw, object_pairs_hook=local.unique_fields)

    def test_ordinary_receivers_are_separate_from_installed_evidence(self):
        self.assertEqual(self.record["schema"], "eden.catalogue.aiohttp-compatibility.v1")
        self.assertEqual(self.record["script_sha256"], local.digest(self.script.read_bytes()))
        self.assertIs(self.record["installed"], False)
        self.assertIsNone(self.record["tier"])
        self.assertEqual(self.record["request_sha256"],
                         {key: local.digest(req.encode()) for key, (req, _) in self.cases.items()})
        self.assertEqual(self.record["parsed_sha256"],
                         {key: value for key, (_, value) in self.cases.items()})
        runs = self.record["receivers"]
        self.assertEqual(len(runs), 4)
        self.assertEqual({(row["aiohttp"], row["parser"]) for row in runs},
                         {(version, parser) for version in ("3.14.3", "3.14.4")
                          for parser in ("aiohttp.http_parser", "aiohttp._http_parser")})
        self.assertTrue(all(row["matched"] == len(self.cases) == 20 for row in runs))

    def test_ordinary_decisions_match_the_current_module_inputs(self):
        current = local.current_results()
        measured = self.record["emulator"]
        self.assertEqual(measured["cli"], current["cli"])
        self.assertEqual(measured["sdk_sha256"], current["sdk_archive_sha256"])
        denied = {"CVE-2026-128124": ["hostname-129"], "CVE-2026-128126": [],
                  "CVE-2026-128127": ["multipart-4097"], "CVE-2026-128130": [],
                  "CVE-2026-128131": []}
        self.assertEqual(measured["checks"].keys(), denied.keys())
        for name, row in measured["checks"].items():
            with self.subTest(advisory=name):
                for key in ("artifact_sha256", "source_sha256", "patch_version", "artifact_bytes",
                            "runtime_status", "supported_actions"):
                    self.assertEqual(row[key], current["checks"][name][key])
                self.assertEqual(row["refused_examples"], denied[name])
                self.assertEqual(row["expected_refusals"], len(denied[name]))
                self.assertEqual(row["expected_edits"], 0)
                self.assertEqual(row["cases_passed"], len(self.cases))
                vectors = [{"request": req, "expected": "refuse" if key in denied[name] else "continue"}
                           for key, (req, _) in self.cases.items()]
                raw = local.sample_bytes({"vectors": vectors})
                self.assertEqual(row["vectors_sha256"], local.digest(raw))
                decisions = bytes(k in denied[name] for k in self.cases)
                self.assertEqual(row["decisions_sha256"], local.digest(decisions))


if __name__ == "__main__":
    unittest.main()
