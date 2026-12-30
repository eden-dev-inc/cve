#!/usr/bin/env python3
"""Regressions for the public catalogue check. No SDK, compiler or service required."""

from collections import Counter
import csv
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
from hashlib import sha256
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import catalogue_public

COMMAND = Path(__file__).resolve().with_name("check-patches.py")
CHECK = runpy.run_path(str(COMMAND))
SDK = CHECK["SDK"]
ROOT = CHECK["ROOT"]


def report(*args, expected=0):
    result = subprocess.run([sys.executable, "-B", COMMAND, "--json", *args],
                            cwd=ROOT, capture_output=True, text=True)
    if result.returncode != expected:
        raise AssertionError((result.returncode, result.stderr, result.stdout[:500]))
    return json.loads(result.stdout)


class ReadinessTests(unittest.TestCase):
    def test_offline_summary_uses_the_recorded_cli_cases_only(self):
        checks = catalogue_public.local_projects.current_results()["checks"].values()
        cases = sum(check["cases_passed"] for check in checks)
        refused = sum(check["expected_refusals"] for check in checks)
        edits = sum(check["expected_edits"] for check in checks)
        result = subprocess.run([sys.executable, "-B", COMMAND], cwd=ROOT,
                                capture_output=True, text=True, check=True)
        self.assertIn(f"Recorded project cases {cases:,} · {cases - refused - edits:,} continued · "
                      f"{refused:,} refused · {edits:,} proposed edits", result.stdout.splitlines())

    def test_route_sample_guidance_distinguishes_separate_checks(self):
        result = subprocess.run([sys.executable, "-B", COMMAND, "--advisory", "CVE-2020-11978"],
                                cwd=ROOT, capture_output=True, text=True, check=True)
        self.assertIn("refused 2 of 7 route samples", result.stdout)
        self.assertIn("--route-samples --advisory CVE-2020-11978", result.stdout)
        self.assertIn("Check the refused synthetic route samples", result.stdout)
        self.assertNotIn("eden patch whoami", result.stdout)

    def test_route_overlap_compares_exact_measured_requests_and_decisions(self):
        compare = CHECK["route_listener_overlap"]
        local = catalogue_public.local_projects
        allowed = {"request": "GET /index HTTP/1.1\r\n\r\n", "expected": "continue"}
        refused = {"request": "POST /index HTTP/1.1\r\n\r\n", "expected": "refuse"}
        other = dict(allowed, request=allowed["request"].replace("/index", "/other"))
        raw = json.dumps([allowed, refused]).encode()
        project = dict(target_listener="pending", route_samples={"cases": 2, "refused": 1},
                       path="projects/test", vectors_sha256=sha256(raw).hexdigest())
        self.assertIsNone(compare("example", project))
        project["target_listener"] = "both_decisions"
        sample = {"vectors": [other, refused]}
        with patch.object(local, "read", return_value=raw), patch.object(
                local, "route_samples", return_value={"example": sample}):
            self.assertEqual(compare("example", project), {"cases": 1, "refused": 1})
            sample["vectors"] = [other]
            self.assertEqual(compare("example", project), {"cases": 0, "refused": 0})
            sample["vectors"] = [dict(refused, expected="continue")]
            with self.assertRaisesRegex(ValueError, "disagree"):
                compare("example", project)
            with self.assertRaisesRegex(ValueError, "changed during"):
                compare("example", dict(project, vectors_sha256="0" * 64))

    def test_cli_comparison_uses_executable_bytes_without_running_the_file(self):
        data = b"local example"
        target = {"binary_size_bytes": len(data), "binary_sha256": sha256(data).hexdigest(),
                  "archive_size_bytes": 1, "archive_sha256": sha256(b"x").hexdigest()}
        with TemporaryDirectory() as work, patch.object(
                catalogue_public.local_projects, "release_target", return_value={"cli": target}):
            binary = Path(work) / "eden"
            binary.write_bytes(data)
            link = Path(work) / "installed"
            link.symlink_to(binary.name)
            self.assertEqual(CHECK["verify_cli"](link), target)
            binary.write_bytes(data.upper())
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                CHECK["verify_cli"](binary)
            binary.write_bytes(b"x")
            with self.assertRaisesRegex(ValueError, "byte count"):
                CHECK["verify_cli"](binary)
            failed = report("--cli", str(binary), expected=1)
            self.assertEqual(failed["stage"], "cli")
            self.assertIn("proof/release-target.json", failed["next_action"])
            with self.assertRaisesRegex(ValueError, "regular file"):
                CHECK["verify_cli"](binary.parent)

    def test_archive_comparison_only_accepts_the_exact_original_bytes(self):
        data = b"isolated example"
        target = {"size_bytes": len(data), "sha256": sha256(data).hexdigest()}
        with TemporaryDirectory() as work, patch.object(
                catalogue_public.local_projects, "release_target", return_value={"sphinx": target}):
            path = Path(work) / "example.tar"
            path.write_bytes(data)
            self.assertEqual(CHECK["verify_archive"](path), target)
            path.write_bytes(data.upper())
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                CHECK["verify_archive"](path)
            path.write_bytes(data[:-1])
            with self.assertRaisesRegex(ValueError, "byte count"):
                CHECK["verify_archive"](path)
            failed = report("--image", str(path), expected=1)
            self.assertEqual(failed["stage"], "image")
            self.assertIn("release-target.json", failed["next_action"])

    def test_http_control_models_bind_the_reviewed_source_and_cases(self):
        lean = CHECK["LEAN"]
        records = SDK["catalogue"]()
        counts = {
            "CVE-2023-2245": 18,
            "CVE-2023-3744": 10,
            "CVE-2023-40784": 10,
            "CVE-2023-4613": 10,
            "CVE-2023-4614": 10,
            "CVE-2026-160556": 16,
            "CVE-2026-160567": 42,
            "CVE-2026-160657": 16,
            "CVE-2026-160675": 16,
            "CVE-2026-160873": 14,
            "CVE-2026-161356": 11,
            "CVE-2026-161571": 12,
            "CVE-2026-162051": 21,
            "CVE-2026-162058": 11,
            "CVE-2026-162065": 14,
            "CVE-2026-162574": 13,
            "CVE-2026-82030": 13,
            "CVE-2026-105159": 14,
            "CVE-2026-160840": 13,
            "CVE-2026-160967": 12,
            "CVE-2026-161185": 16,
            "CVE-2026-161188": 14,
            "CVE-2026-161262": 17,
            "CVE-2026-161268": 17,
            "CVE-2026-161281": 16,
            "CVE-2026-161355": 11,
            "CVE-2026-161360": 13,
            "CVE-2026-162161": 14,
            "CVE-2026-162435": 17,
            "CVE-2026-162530": 12,
            "CVE-2026-162531": 14,
            "CVE-2026-162532": 11,
            "CVE-2026-162534": 13,
            "CVE-2026-162535": 14,
            "CVE-2026-162547": 14,
            "CVE-2008-10003": 10,
            "CVE-2019-25139": 10,
            "CVE-2020-36706": 10,
            "CVE-2022-4933": 10,
            "CVE-2022-4957": 10,
            "CVE-2023-1165": 10,
            "CVE-2023-1483": 10,
            "CVE-2023-1484": 10,
            "CVE-2023-1608": 10,
            "CVE-2023-1609": 10,
            "CVE-2023-2299": 10,
            "CVE-2023-2303": 10,
            "CVE-2023-2405": 10,
            "CVE-2023-2681": 10,
            "CVE-2023-2862": 10,
            "CVE-2023-3029": 10,
            "CVE-2023-3683": 14,
            "CVE-2023-3852": 14,
            "CVE-2023-3875": 14,
            "CVE-2023-41314": 20,
            "CVE-2023-4173": 14,
            "CVE-2023-4220": 10,
            "CVE-2023-4223": 10,
            "CVE-2023-4224": 10,
            "CVE-2023-4225": 10,
            "CVE-2023-4226": 10,
            "CVE-2023-43713": 10,
            "CVE-2023-4446": 10,
            "CVE-2023-4447": 10,
            "CVE-2023-4615": 10,
            "CVE-2023-4616": 10,
            "CVE-2023-4707": 10,
            "CVE-2023-4712": 10,
            "CVE-2023-4743": 11,
            "CVE-2023-4769": 10,
            "CVE-2023-4939": 10,
            "CVE-2023-50291": 14,
            "CVE-2023-50298": 14,
            "CVE-2023-5031": 10,
            "CVE-2023-5032": 10,
            "CVE-2023-5033": 10,
            "CVE-2023-5054": 10,
            "CVE-2023-5118": 10,
            "CVE-2023-5258": 10,
            "CVE-2023-5262": 10,
            "CVE-2023-6307": 10,
            "CVE-2023-6553": 10,
            "CVE-2023-6902": 10,
            "CVE-2023-6903": 18,
            "CVE-2023-7091": 14,
            "CVE-2024-0405": 14,
            "CVE-2024-0545": 14,
            "CVE-2024-1005": 14,
            "CVE-2012-10064": 10,
            "CVE-2018-25412": 9,
            "CVE-2019-25337": 12,
            "CVE-2020-36849": 10,
            "CVE-2020-37002": 11,
            "CVE-2021-47851": 10,
            "CVE-2024-12264": 20,
            "CVE-2024-21574": 9,
            "CVE-2024-21575": 9,
            "CVE-2024-55585": 14,
            "CVE-2024-58353": 9,
            "CVE-2025-0868": 14,
            "CVE-2025-11749": 10,
            "CVE-2025-12421": 11,
            "CVE-2025-12999": 17,
            "CVE-2025-15501": 10,
            "CVE-2025-1751": 14,
            "CVE-2025-34328": 10,
            "CVE-2025-34329": 10,
            "CVE-2025-40635": 11,
            "CVE-2025-6187": 10,
            "CVE-2025-7401": 10,
            "CVE-2025-7441": 11,
            "CVE-2026-103663": 11,
            "CVE-2026-10580": 10,
            "CVE-2026-109516": 11,
            "CVE-2026-110116": 11,
            "CVE-2026-114278": 16,
            "CVE-2026-120447": 19,
            "CVE-2026-120753": 14,
            "CVE-2026-126937": 10,
            "CVE-2026-130683": 8,
            "CVE-2026-133941": 10,
            "CVE-2026-135150": 8,
            "CVE-2026-136522": 10,
            "CVE-2026-138046": 10,
            "CVE-2026-140385": 8,
            "CVE-2026-14281": 13,
            "CVE-2026-147652": 10,
            "CVE-2026-147724": 9,
            "CVE-2026-149408": 8,
            "CVE-2026-150549": 7,
            "CVE-2026-155594": 8,
            "CVE-2026-15704": 10,
            "CVE-2026-20896": 9,
            "CVE-2026-23693": 11,
            "CVE-2026-2550": 11,
            "CVE-2026-3141": 11,
            "CVE-2026-3325": 7,
            "CVE-2026-41460": 11,
            "CVE-2026-4290": 10,
            "CVE-2026-5779": 11,
            "CVE-2026-61451": 10,
            "CVE-2026-64618": 11,
            "CVE-2026-72589": 13,
            "CVE-2026-72590": 13,
            "CVE-2026-76178": 14,
            "CVE-2026-77806": 8,
            "CVE-2026-7834": 11,
            "CVE-2026-78370": 9,
            "CVE-2026-78372": 9,
            "CVE-2026-78387": 9,
            "CVE-2026-85614": 12,
            "CVE-2026-93483": 10,
            "CVE-2026-97404": 7,
            "CVE-2026-97637": 12,
            "CVE-2023-1464": 11,
            "CVE-2023-1734": 11,
            "CVE-2023-2094": 10,
            "CVE-2023-2523": 18,
            "CVE-2023-2660": 10,
            "CVE-2023-3767": 11,
            "CVE-2023-3991": 10,
            "CVE-2023-4180": 14,
            "CVE-2023-43014": 10,
            "CVE-2023-43739": 10,
            "CVE-2023-44163": 10,
            "CVE-2023-44480": 10,
            "CVE-2023-45015": 10,
            "CVE-2023-45115": 15,
            "CVE-2023-45117": 15,
            "CVE-2023-45120": 15,
            "CVE-2023-45121": 15,
            "CVE-2023-45323": 10,
            "CVE-2023-45325": 10,
            "CVE-2023-45334": 10,
            "CVE-2023-45338": 10,
            "CVE-2023-45340": 10,
            "CVE-2023-45341": 10,
            "CVE-2023-45342": 10,
            "CVE-2023-45343": 10,
            "CVE-2023-45347": 10,
            "CVE-2023-46677": 10,
            "CVE-2023-46785": 10,
            "CVE-2023-46787": 10,
            "CVE-2023-5185": 10,
            "CVE-2023-5780": 10,
            "CVE-2023-5804": 10,
            "CVE-2023-6412": 10,
            "CVE-2023-6413": 10,
            "CVE-2023-6414": 10,
            "CVE-2023-6415": 10,
            "CVE-2023-6418": 10,
            "CVE-2023-6648": 10,
            "CVE-2023-6651": 10,
            "CVE-2023-6652": 10,
            "CVE-2024-0264": 14,
            "CVE-2024-0306": 14,
            "CVE-2024-1009": 14,
            "CVE-2023-0997": 9,
            "CVE-2023-1432": 13,
            "CVE-2023-3305": 19,
            "CVE-2023-3337": 14,
            "CVE-2023-39358": 10,
            "CVE-2023-39359": 10,
            "CVE-2023-6906": 10,
            "CVE-2024-0182": 14,
            "CVE-2024-0531": 14,
            "CVE-2024-0532": 14,
            "CVE-2024-0534": 14,
            "CVE-2024-0535": 14,
            "CVE-2024-0920": 10,
            "CVE-2023-54417": 14,
            "CVE-2024-58405": 10,
            "CVE-2025-55702": 8,
            "CVE-2025-71458": 10,
            "CVE-2026-100628": 12,
            "CVE-2026-100629": 13,
            "CVE-2026-100849": 14,
            "CVE-2026-100851": 13,
            "CVE-2026-100859": 13,
            "CVE-2026-103422": 11,
            "CVE-2026-103886": 9,
            "CVE-2026-105000": 9,
            "CVE-2026-105123": 18,
            "CVE-2026-105934": 8,
            "CVE-2026-107659": 18,
            "CVE-2026-107743": 11,
            "CVE-2026-108695": 8,
            "CVE-2026-108853": 8,
            "CVE-2026-109119": 11,
            "CVE-2026-109326": 8,
            "CVE-2026-109384": 11,
            "CVE-2026-109586": 11,
            "CVE-2026-110108": 11,
            "CVE-2026-110109": 12,
            "CVE-2026-110115": 11,
            "CVE-2026-110118": 11,
            "CVE-2026-110723": 10,
            "CVE-2026-110732": 12,
            "CVE-2026-111446": 12,
            "CVE-2026-111907": 11,
            "CVE-2026-111909": 11,
            "CVE-2026-111914": 11,
            "CVE-2026-112347": 12,
            "CVE-2026-112779": 12,
            "CVE-2026-114066": 10,
            "CVE-2026-114069": 9,
            "CVE-2026-114084": 10,
            "CVE-2026-114089": 8,
            "CVE-2026-114359": 8,
            "CVE-2026-114476": 8,
            "CVE-2026-114659": 8,
            "CVE-2026-116167": 8,
            "CVE-2026-116183": 8,
            "CVE-2026-116219": 8,
            "CVE-2026-116818": 10,
            "CVE-2026-116825": 10,
            "CVE-2026-116826": 10,
            "CVE-2026-118267": 8,
            "CVE-2026-118804": 11,
            "CVE-2026-119049": 11,
            "CVE-2026-119325": 11,
            "CVE-2026-119611": 9,
            "CVE-2026-120448": 12,
            "CVE-2026-120526": 11,
            "CVE-2026-121427": 11,
            "CVE-2026-121448": 11,
            "CVE-2026-121451": 11,
            "CVE-2026-121719": 8,
            "CVE-2026-122991": 11,
            "CVE-2026-123769": 10,
            "CVE-2026-124424": 8,
            "CVE-2026-124433": 14,
            "CVE-2026-124457": 8,
            "CVE-2026-124458": 10,
            "CVE-2026-124468": 19,
            "CVE-2026-124471": 8,
            "CVE-2026-124472": 8,
            "CVE-2026-124473": 11,
            "CVE-2026-124476": 8,
            "CVE-2026-124480": 9,
            "CVE-2026-124487": 8,
            "CVE-2026-124489": 8,
            "CVE-2026-125010": 13,
            "CVE-2026-125380": 8,
            "CVE-2026-125398": 10,
            "CVE-2026-126321": 10,
            "CVE-2026-126437": 10,
            "CVE-2026-126461": 10,
            "CVE-2026-126483": 10,
            "CVE-2026-126486": 10,
            "CVE-2026-126941": 22,
            "CVE-2026-126949": 10,
            "CVE-2026-126950": 10,
            "CVE-2026-127076": 10,
            "CVE-2026-127077": 11,
            "CVE-2026-127102": 11,
            "CVE-2026-127211": 9,
            "CVE-2026-127223": 9,
            "CVE-2026-127224": 9,
            "CVE-2026-129700": 18,
            "CVE-2026-130055": 10,
            "CVE-2026-130737": 8,
            "CVE-2026-130742": 9,
            "CVE-2026-130791": 8,
            "CVE-2026-131579": 15,
            "CVE-2026-131589": 9,
            "CVE-2026-133408": 8,
            "CVE-2026-133940": 10,
            "CVE-2026-134249": 11,
            "CVE-2026-134261": 11,
            "CVE-2026-134448": 14,
            "CVE-2026-134451": 13,
            "CVE-2026-135623": 9,
            "CVE-2026-135643": 18,
            "CVE-2026-136889": 9,
            "CVE-2026-137556": 8,
            "CVE-2026-138408": 10,
            "CVE-2026-140023": 9,
            "CVE-2026-140384": 8,
            "CVE-2026-144441": 9,
            "CVE-2026-144463": 25,
            "CVE-2026-144467": 9,
            "CVE-2026-144489": 8,
            "CVE-2026-144709": 8,
            "CVE-2026-145028": 14,
            "CVE-2026-145043": 11,
            "CVE-2026-145581": 9,
            "CVE-2026-145617": 8,
            "CVE-2026-145635": 8,
            "CVE-2026-145639": 9,
            "CVE-2026-145661": 8,
            "CVE-2026-147758": 9,
            "CVE-2026-147782": 6,
            "CVE-2026-147820": 11,
            "CVE-2026-149121": 11,
            "CVE-2026-149409": 8,
            "CVE-2026-149412": 8,
            "CVE-2026-149587": 9,
            "CVE-2026-150091": 7,
            "CVE-2026-150449": 9,
            "CVE-2026-150541": 7,
            "CVE-2026-151496": 13,
            "CVE-2026-151526": 8,
            "CVE-2026-151529": 14,
            "CVE-2026-154393": 17,
            "CVE-2026-155593": 7,
            "CVE-2026-155820": 9,
            "CVE-2026-156131": 11,
            "CVE-2026-156132": 13,
            "CVE-2026-156138": 11,
            "CVE-2026-156147": 11,
            "CVE-2026-22311": 10,
            "CVE-2026-29019": 9,
            "CVE-2026-31278": 24,
            "CVE-2026-32858": 9,
            "CVE-2026-65874": 24,
            "CVE-2026-71198": 11,
            "CVE-2026-72002": 11,
            "CVE-2026-7369": 9,
            "CVE-2026-75066": 11,
            "CVE-2026-75067": 11,
            "CVE-2026-75068": 11,
            "CVE-2026-75069": 11,
            "CVE-2026-75073": 11,
            "CVE-2026-76009": 21,
            "CVE-2026-83625": 13,
            "CVE-2026-86671": 19,
            "CVE-2026-86724": 12,
            "CVE-2026-86733": 17,
            "CVE-2026-86734": 12,
            "CVE-2026-86759": 10,
            "CVE-2026-86764": 15,
            "CVE-2026-86765": 11,
            "CVE-2026-86766": 11,
            "CVE-2026-89295": 21,
            "CVE-2026-90933": 29,
            "CVE-2026-91136": 8,
            "CVE-2026-92174": 12,
            "CVE-2026-92566": 9,
            "CVE-2026-92783": 9,
            "CVE-2026-93755": 9,
            "CVE-2026-93852": 14,
            "CVE-2026-93854": 18,
            "CVE-2026-93860": 13,
            "CVE-2026-95615": 10,
            "CVE-2026-95670": 11,
            "CVE-2026-95810": 9,
            "CVE-2015-10145": 10,
            "CVE-2015-20121": 19,
            "CVE-2018-25248": 10,
            "CVE-2018-25393": 11,
            "CVE-2018-25409": 10,
            "CVE-2018-25410": 11,
            "CVE-2018-25413": 11,
            "CVE-2018-25414": 11,
            "CVE-2018-25415": 11,
            "CVE-2018-25416": 11,
            "CVE-2018-25417": 11,
            "CVE-2018-25418": 11,
            "CVE-2018-25419": 11,
            "CVE-2018-25420": 11,
            "CVE-2019-25258": 25,
            "CVE-2019-25506": 19,
            "CVE-2019-25671": 9,
            "CVE-2019-25676": 17,
            "CVE-2019-25684": 11,
            "CVE-2019-25699": 31,
            "CVE-2019-25703": 9,
            "CVE-2019-25713": 9,
            "CVE-2020-36848": 17,
            "CVE-2020-36896": 11,
            "CVE-2020-36909": 9,
            "CVE-2020-36968": 20,
            "CVE-2020-36969": 7,
            "CVE-2020-37104": 15,
            "CVE-2020-37214": 11,
            "CVE-2021-47747": 16,
            "CVE-2021-47872": 10,
            "CVE-2021-47897": 10,
            "CVE-2021-47938": 14,
            "CVE-2021-47942": 14,
            "CVE-2021-47954": 10,
            "CVE-2022-4985": 11,
            "CVE-2022-50939": 10,
            "CVE-2023-49573": 14,
            "CVE-2023-49574": 14,
            "CVE-2023-53902": 11,
            "CVE-2024-12025": 10,
            "CVE-2024-12315": 14,
            "CVE-2024-13567": 10,
            "CVE-2024-13568": 14,
            "CVE-2024-13600": 14,
            "CVE-2024-13604": 10,
            "CVE-2024-13606": 14,
            "CVE-2024-13611": 14,
            "CVE-2024-2782": 14,
            "CVE-2024-4336": 10,
            "CVE-2024-4337": 10,
            "CVE-2024-58275": 11,
            "CVE-2024-58309": 11,
            "CVE-2024-58312": 11,
            "CVE-2025-11046": 14,
            "CVE-2025-11451": 10,
            "CVE-2025-11504": 14,
            "CVE-2025-11517": 14,
            "CVE-2025-11653": 14,
            "CVE-2025-11890": 10,
            "CVE-2025-12399": 10,
            "CVE-2025-12633": 10,
            "CVE-2025-12980": 14,
            "CVE-2025-14977": 10,
            "CVE-2025-15503": 10,
            "CVE-2025-1565": 11,
            "CVE-2025-2219": 10,
            "CVE-2025-34331": 10,
            "CVE-2025-34334": 10,
            "CVE-2025-34335": 10,
            "CVE-2025-3758": 11,
            "CVE-2025-3759": 11,
            "CVE-2025-37736": 27,
            "CVE-2025-3774": 9,
            "CVE-2025-40677": 7,
            "CVE-2025-41032": 11,
            "CVE-2025-41033": 11,
            "CVE-2025-41035": 11,
            "CVE-2025-41347": 9,
            "CVE-2025-41348": 9,
            "CVE-2025-6772": 14,
            "CVE-2025-69240": 9,
            "CVE-2025-7443": 10,
            "CVE-2025-7641": 11,
            "CVE-2025-7664": 11,
            "CVE-2025-7875": 10,
            "CVE-2026-0692": 18,
            "CVE-2026-0807": 17,
            "CVE-2026-12609": 13,
            "CVE-2026-1273": 25,
            "CVE-2026-12736": 9,
            "CVE-2026-12800": 7,
            "CVE-2026-1320": 9,
            "CVE-2026-13425": 12,
            "CVE-2026-13468": 13,
            "CVE-2026-13756": 21,
            "CVE-2026-14262": 40,
            "CVE-2026-14328": 12,
            "CVE-2026-14946": 9,
            "CVE-2026-14949": 9,
            "CVE-2026-14952": 16,
            "CVE-2026-15162": 21,
            "CVE-2026-15291": 21,
            "CVE-2026-15335": 21,
            "CVE-2026-1648": 14,
            "CVE-2026-18353": 7,
            "CVE-2026-18359": 14,
            "CVE-2026-2262": 11,
            "CVE-2026-2495": 11,
            "CVE-2026-26234": 9,
            "CVE-2026-28377": 10,
            "CVE-2026-2992": 14,
            "CVE-2026-3025": 11,
            "CVE-2026-30778": 11,
            "CVE-2026-34790": 10,
            "CVE-2026-34791": 10,
            "CVE-2026-34792": 10,
            "CVE-2026-34793": 10,
            "CVE-2026-34794": 10,
            "CVE-2026-34795": 10,
            "CVE-2026-34796": 10,
            "CVE-2026-34797": 10,
            "CVE-2026-35672": 23,
            "CVE-2026-35675": 10,
            "CVE-2026-35676": 9,
            "CVE-2026-3599": 11,
            "CVE-2026-3818": 14,
            "CVE-2026-38820": 11,
            "CVE-2026-40040": 10,
            "CVE-2026-4020": 10,
            "CVE-2026-40452": 12,
            "CVE-2026-40865": 12,
            "CVE-2026-41461": 11,
            "CVE-2026-4220": 14,
            "CVE-2026-4226": 14,
            "CVE-2026-4227": 14,
            "CVE-2026-4232": 14,
            "CVE-2026-4955": 10,
            "CVE-2026-5217": 10,
            "CVE-2026-5261": 10,
            "CVE-2026-54415": 39,
            "CVE-2026-5464": 11,
            "CVE-2026-56216": 7,
            "CVE-2026-56222": 7,
            "CVE-2026-56226": 10,
            "CVE-2026-56230": 9,
            "CVE-2026-56238": 21,
            "CVE-2026-56245": 7,
            "CVE-2026-56246": 17,
            "CVE-2026-56249": 10,
            "CVE-2026-56280": 13,
            "CVE-2026-56287": 13,
            "CVE-2026-56303": 21,
            "CVE-2026-56320": 10,
            "CVE-2026-56323": 12,
            "CVE-2026-5780": 11,
            "CVE-2026-5781": 11,
            "CVE-2026-57821": 13,
            "CVE-2026-57996": 10,
            "CVE-2026-60009": 7,
            "CVE-2026-61891": 17,
            "CVE-2026-6227": 10,
            "CVE-2026-63307": 15,
            "CVE-2026-69091": 11,
            "CVE-2026-69093": 12,
            "CVE-2026-71445": 13,
            "CVE-2026-72582": 13,
            "CVE-2026-72591": 14,
            "CVE-2026-72825": 10,
            "CVE-2026-72856": 10,
            "CVE-2026-7288": 11,
            "CVE-2026-7289": 11,
            "CVE-2026-73160": 20,
            "CVE-2026-7459": 10,
            "CVE-2026-75105": 40,
            "CVE-2026-7534": 9,
            "CVE-2026-76175": 14,
            "CVE-2026-76176": 14,
            "CVE-2026-76177": 14,
            "CVE-2026-7675": 11,
            "CVE-2026-7694": 11,
            "CVE-2026-7695": 11,
            "CVE-2026-7698": 11,
            "CVE-2026-7727": 11,
            "CVE-2026-78369": 9,
            "CVE-2026-78551": 9,
            "CVE-2026-80183": 12,
            "CVE-2026-80195": 8,
            "CVE-2026-81729": 7,
            "CVE-2026-82262": 8,
            "CVE-2026-82278": 7,
            "CVE-2026-82279": 13,
            "CVE-2026-82282": 11,
            "CVE-2026-82284": 22,
            "CVE-2026-82286": 7,
            "CVE-2026-82288": 11,
            "CVE-2026-8234": 14,
            "CVE-2026-82657": 22,
            "CVE-2026-8335": 11,
            "CVE-2026-85590": 17,
            "CVE-2026-85613": 13,
            "CVE-2026-85700": 17,
            "CVE-2026-8679": 16,
            "CVE-2026-9816": 20,
            "CVE-2023-2520": 18,
            "CVE-2023-25573": 10,
            "CVE-2023-32306": 6,
            "CVE-2023-32308": 6,
            "CVE-2023-3349": 10,
            "CVE-2023-34105": 6,
            "CVE-2023-34446": 10,
            "CVE-2023-37477": 14,
            "CVE-2023-37544": 14,
            "CVE-2023-37895": 14,
            "CVE-2023-39349": 14,
            "CVE-2023-40017": 10,
            "CVE-2023-43478": 10,
            "CVE-2023-43740": 10,
            "CVE-2023-45672": 10,
            "CVE-2023-46730": 10,
            "CVE-2023-7109": 14,
            "CVE-2023-7209": 14,
            "CVE-2024-23831": 14,
            "CVE-2012-20003": 11,
            "CVE-2012-20004": 19,
            "CVE-2014-125132": 11,
            "CVE-2015-20117": 25,
            "CVE-2015-20130": 11,
            "CVE-2018-25186": 10,
            "CVE-2019-25404": 7,
            "CVE-2019-25412": 7,
            "CVE-2019-25413": 11,
            "CVE-2019-25414": 11,
            "CVE-2019-25418": 7,
            "CVE-2019-25423": 7,
            "CVE-2019-25577": 17,
            "CVE-2024-43035": 29,
            "CVE-2024-58394": 10,
            "CVE-2025-11455": 11,
            "CVE-2025-40701": 11,
            "CVE-2025-71460": 10,
            "CVE-2026-10023": 11,
            "CVE-2026-100624": 21,
            "CVE-2026-100626": 13,
            "CVE-2026-103057": 17,
            "CVE-2026-104440": 12,
            "CVE-2026-104461": 12,
            "CVE-2026-105205": 12,
            "CVE-2026-105936": 10,
            "CVE-2026-106075": 10,
            "CVE-2026-108850": 8,
            "CVE-2026-108854": 8,
            "CVE-2026-109327": 9,
            "CVE-2026-109959": 12,
            "CVE-2026-110107": 14,
            "CVE-2026-110126": 28,
            "CVE-2026-110127": 28,
            "CVE-2026-110212": 11,
            "CVE-2026-110214": 11,
            "CVE-2026-110230": 11,
            "CVE-2026-110337": 10,
            "CVE-2026-110617": 11,
            "CVE-2026-110728": 29,
            "CVE-2026-111106": 11,
            "CVE-2026-111888": 11,
            "CVE-2026-111913": 11,
            "CVE-2026-111916": 11,
            "CVE-2026-112189": 10,
            "CVE-2026-114072": 10,
            "CVE-2026-114093": 9,
            "CVE-2026-11446": 10,
            "CVE-2026-114477": 9,
            "CVE-2026-11454": 13,
            "CVE-2026-116069": 8,
            "CVE-2026-116070": 8,
            "CVE-2026-116206": 8,
            "CVE-2026-116217": 8,
            "CVE-2026-116817": 8,
            "CVE-2026-117566": 20,
            "CVE-2026-118691": 12,
            "CVE-2026-118754": 11,
            "CVE-2026-119545": 11,
            "CVE-2026-119547": 12,
            "CVE-2026-119565": 12,
            "CVE-2026-119596": 12,
            "CVE-2026-119598": 11,
            "CVE-2026-119630": 9,
            "CVE-2026-119648": 11,
            "CVE-2026-119650": 16,
            "CVE-2026-119651": 11,
            "CVE-2026-119652": 12,
            "CVE-2026-119705": 11,
            "CVE-2026-119709": 11,
            "CVE-2026-119751": 9,
            "CVE-2026-120428": 20,
            "CVE-2026-120550": 9,
            "CVE-2026-120741": 9,
            "CVE-2026-12124": 12,
            "CVE-2026-121430": 12,
            "CVE-2026-121433": 11,
            "CVE-2026-121562": 11,
            "CVE-2026-121728": 11,
            "CVE-2026-12400": 13,
            "CVE-2026-12408": 12,
            "CVE-2026-12428": 12,
            "CVE-2026-12433": 13,
            "CVE-2026-124452": 8,
            "CVE-2026-125363": 10,
            "CVE-2026-125381": 8,
            "CVE-2026-126422": 10,
            "CVE-2026-126946": 10,
            "CVE-2026-126947": 10,
            "CVE-2026-126951": 11,
            "CVE-2026-127081": 11,
            "CVE-2026-127136": 10,
            "CVE-2026-127171": 9,
            "CVE-2026-127219": 11,
            "CVE-2026-1291": 11,
            "CVE-2026-12918": 19,
            "CVE-2026-12956": 12,
            "CVE-2026-131581": 9,
            "CVE-2026-13323": 12,
            "CVE-2026-133521": 10,
            "CVE-2026-133542": 14,
            "CVE-2026-133924": 10,
            "CVE-2026-134060": 9,
            "CVE-2026-134256": 11,
            "CVE-2026-134260": 11,
            "CVE-2026-134355": 14,
            "CVE-2026-137515": 8,
            "CVE-2026-137956": 10,
            "CVE-2026-138152": 10,
            "CVE-2026-141332": 9,
            "CVE-2026-14250": 12,
            "CVE-2026-144230": 9,
            "CVE-2026-144440": 9,
            "CVE-2026-145049": 11,
            "CVE-2026-145063": 9,
            "CVE-2026-145089": 11,
            "CVE-2026-145093": 11,
            "CVE-2026-145594": 10,
            "CVE-2026-145616": 9,
            "CVE-2026-145619": 10,
            "CVE-2026-145626": 10,
            "CVE-2026-145640": 10,
            "CVE-2026-145641": 9,
            "CVE-2026-145644": 9,
            "CVE-2026-145645": 9,
            "CVE-2026-145662": 10,
            "CVE-2026-147618": 10,
            "CVE-2026-147648": 8,
            "CVE-2026-147807": 9,
            "CVE-2026-147808": 9,
            "CVE-2026-149474": 8,
            "CVE-2026-14953": 9,
            "CVE-2026-15022": 26,
            "CVE-2026-150660": 9,
            "CVE-2026-150661": 10,
            "CVE-2026-15095": 13,
            "CVE-2026-151498": 8,
            "CVE-2026-151523": 12,
            "CVE-2026-154358": 13,
            "CVE-2026-1558": 11,
            "CVE-2026-155806": 9,
            "CVE-2026-155817": 9,
            "CVE-2026-155825": 12,
            "CVE-2026-156041": 9,
            "CVE-2026-156046": 9,
            "CVE-2026-156049": 9,
            "CVE-2026-156050": 10,
            "CVE-2026-156052": 9,
            "CVE-2026-156053": 9,
            "CVE-2026-156055": 13,
            "CVE-2026-156056": 9,
            "CVE-2026-156114": 11,
            "CVE-2026-156118": 13,
            "CVE-2026-156119": 11,
            "CVE-2026-156122": 11,
            "CVE-2026-156126": 15,
            "CVE-2026-156137": 13,
            "CVE-2026-156139": 11,
            "CVE-2026-156140": 13,
            "CVE-2026-15827": 16,
            "CVE-2026-18436": 8,
            "CVE-2026-19076": 11,
            "CVE-2026-19944": 16,
            "CVE-2026-21723": 9,
            "CVE-2026-21726": 12,
            "CVE-2026-2301": 11,
            "CVE-2026-2307": 10,
            "CVE-2026-2325": 10,
            "CVE-2026-2375": 14,
            "CVE-2026-24059": 13,
            "CVE-2026-2707": 16,
            "CVE-2026-27659": 11,
            "CVE-2026-3335": 10,
            "CVE-2026-3454": 11,
            "CVE-2026-34798": 10,
            "CVE-2026-34799": 10,
            "CVE-2026-34800": 10,
            "CVE-2026-34801": 10,
            "CVE-2026-34802": 10,
            "CVE-2026-34803": 10,
            "CVE-2026-34804": 10,
            "CVE-2026-34805": 10,
            "CVE-2026-34806": 10,
            "CVE-2026-34807": 10,
            "CVE-2026-34808": 10,
            "CVE-2026-34809": 10,
            "CVE-2026-34810": 10,
            "CVE-2026-34811": 10,
            "CVE-2026-34812": 10,
            "CVE-2026-34813": 10,
            "CVE-2026-34814": 10,
            "CVE-2026-34815": 10,
            "CVE-2026-34816": 10,
            "CVE-2026-34817": 10,
            "CVE-2026-34818": 10,
            "CVE-2026-34819": 10,
            "CVE-2026-34820": 10,
            "CVE-2026-34821": 10,
            "CVE-2026-34822": 10,
            "CVE-2026-34823": 10,
            "CVE-2026-35023": 10,
            "CVE-2026-3569": 11,
            "CVE-2026-3595": 7,
            "CVE-2026-3616": 14,
            "CVE-2026-3641": 14,
            "CVE-2026-4019": 12,
            "CVE-2026-4228": 14,
            "CVE-2026-4246": 11,
            "CVE-2026-46365": 12,
            "CVE-2026-4664": 9,
            "CVE-2026-47096": 12,
            "CVE-2026-49447": 12,
            "CVE-2026-5013": 10,
            "CVE-2026-50743": 10,
            "CVE-2026-5117": 9,
            "CVE-2026-55496": 12,
            "CVE-2026-56138": 11,
            "CVE-2026-56234": 7,
            "CVE-2026-56252": 10,
            "CVE-2026-56255": 7,
            "CVE-2026-56284": 10,
            "CVE-2026-56307": 11,
            "CVE-2026-56309": 21,
            "CVE-2026-56310": 12,
            "CVE-2026-56318": 12,
            "CVE-2026-56319": 13,
            "CVE-2026-56321": 13,
            "CVE-2026-56331": 12,
            "CVE-2026-56337": 7,
            "CVE-2026-5696": 13,
            "CVE-2026-5737": 10,
            "CVE-2026-57994": 41,
            "CVE-2026-58001": 10,
            "CVE-2026-59076": 10,
            "CVE-2026-59341": 18,
            "CVE-2026-63044": 9,
            "CVE-2026-6378": 11,
            "CVE-2026-6565": 10,
            "CVE-2026-6566": 12,
            "CVE-2026-6673": 7,
            "CVE-2026-67601": 8,
            "CVE-2026-6909": 14,
            "CVE-2026-6956": 14,
            "CVE-2026-7004": 13,
            "CVE-2026-71976": 9,
            "CVE-2026-71977": 11,
            "CVE-2026-72588": 12,
            "CVE-2026-73058": 40,
            "CVE-2026-73162": 32,
            "CVE-2026-73405": 15,
            "CVE-2026-73628": 14,
            "CVE-2026-75064": 11,
            "CVE-2026-75065": 11,
            "CVE-2026-75070": 11,
            "CVE-2026-75071": 11,
            "CVE-2026-75072": 11,
            "CVE-2026-75074": 8,
            "CVE-2026-75919": 16,
            "CVE-2026-7615": 10,
            "CVE-2026-76209": 16,
            "CVE-2026-7638": 7,
            "CVE-2026-76643": 9,
            "CVE-2026-7696": 11,
            "CVE-2026-77164": 16,
            "CVE-2026-77821": 9,
            "CVE-2026-78378": 17,
            "CVE-2026-81664": 12,
            "CVE-2026-81819": 11,
            "CVE-2026-8198": 14,
            "CVE-2026-82650": 7,
            "CVE-2026-82920": 10,
            "CVE-2026-84805": 8,
            "CVE-2026-84807": 22,
            "CVE-2026-8499": 10,
            "CVE-2026-8502": 10,
            "CVE-2026-85605": 14,
            "CVE-2026-86590": 12,
            "CVE-2026-86719": 12,
            "CVE-2026-86737": 14,
            "CVE-2026-86742": 10,
            "CVE-2026-86747": 19,
            "CVE-2026-86753": 11,
            "CVE-2026-86760": 11,
            "CVE-2026-86767": 13,
            "CVE-2026-8682": 10,
            "CVE-2026-8839": 11,
            "CVE-2026-88894": 11,
            "CVE-2026-88896": 10,
            "CVE-2026-89248": 21,
            "CVE-2026-89280": 11,
            "CVE-2026-89419": 8,
            "CVE-2026-9027": 10,
            "CVE-2026-9028": 12,
            "CVE-2026-90960": 12,
            "CVE-2026-91181": 15,
            "CVE-2026-91199": 10,
            "CVE-2026-9180": 10,
            "CVE-2026-92711": 9,
            "CVE-2026-95666": 10,
            "CVE-2026-96610": 15,
        }
        self.assertEqual(lean["source_proofs"](records), counts.keys())
        self.assertEqual(set(lean["HEADER_CASES"]), {
            "CVE-2025-12999",
            "CVE-2025-3774",
            "CVE-2025-55702",
            "CVE-2025-69240",
            "CVE-2026-0692",
            "CVE-2026-110723",
            "CVE-2026-121719",
            "CVE-2026-126950",
            "CVE-2026-129700",
            "CVE-2026-1320",
            "CVE-2026-135150",
            "CVE-2026-135643",
            "CVE-2026-144709",
            "CVE-2026-147782",
            "CVE-2026-150541",
            "CVE-2026-150549",
            "CVE-2026-20896",
            "CVE-2026-22311",
            "CVE-2026-26234",
            "CVE-2026-56230",
            "CVE-2026-77806",
            "CVE-2026-83625",
            "CVE-2026-93483",
            "CVE-2026-93755",
            "CVE-2026-97404",
        })
        self.assertTrue(lean["HEADER_CASES"].keys().isdisjoint(lean["HTTP_CASES"]))
        self.assertEqual(lean["HTTP_CASES"].keys() | lean["HEADER_CASES"].keys(), counts.keys())
        for advisory, count in counts.items():
            with self.subTest(advisory=advisory):
                row, source = records[advisory]
                modules, reports = lean["replay_sources"](advisory, records)
                self.assertEqual(list(modules), ["RequestReadiness", "Decision", "CatalogueProofs"])
                theorem = modules["RequestReadiness"].split(b"theorem requestReadiness ", 1)[1]
                statement = theorem.split(b":=", 1)[0]
                self.assertIn(f'sourceSHA256 = "{row["source_sha256"]}"'.encode(), statement)
                self.assertTrue(all(value == f"'{key}' does not depend on any axioms"
                                    for key, value in reports.items()))
                examples, observed = lean["model_cases"](advisory, row)
                self.assertEqual(observed, count)
                self.assertEqual(examples.count(b"example : evaluate "), count)
                self.assertIn(b" = .refuse := rfl", examples)
                self.assertIn(b" = .forward := rfl", examples)
                with self.assertRaisesRegex(ValueError, "build plan"):
                    lean["replay_sources"](advisory, {advisory: (row, source + b" ")})
                if advisory in lean["HEADER_CASES"]:
                    with patch.dict(lean["HEADER_CASES"], {advisory: "0" * 64}):
                        with self.assertRaisesRegex(ValueError, "changed HTTP/1 header cases"):
                            lean["model_cases"](advisory, row)
                    with patch.dict(lean["HTTP_CASES"], {advisory: ("0" * 64, False)}):
                        with self.assertRaisesRegex(ValueError, "ambiguous HTTP/1 input shape"):
                            lean["model_cases"](advisory, row)
                else:
                    with patch.dict(lean["HTTP_CASES"], {advisory: ("0" * 64, False)}):
                        with self.assertRaisesRegex(ValueError, "changed HTTP/1 cases"):
                            lean["model_cases"](advisory, row)

    def test_header_controls_preserve_distinct_inputs_on_the_same_route(self):
        lean = CHECK["LEAN"]
        records = SDK["catalogue"]()
        for advisory in lean["HEADER_CASES"]:
            with self.subTest(advisory=advisory):
                row, _ = records[advisory]
                project = ROOT / "projects" / row["module"]
                cases = json.loads((project / "vectors.json").read_bytes())
                examples, count = lean["model_cases"](advisory, row)
                args = re.findall(rb"example : evaluate (.+?) = \.(?:refuse|forward) := rfl",
                                  examples, flags=re.DOTALL)
                self.assertEqual(len(args), count)
                pairs = [(i, j) for i, x in enumerate(cases) for j, y in enumerate(cases[:i])
                         if x["request"].split("\r\n", 1)[0] == y["request"].split("\r\n", 1)[0]
                         and x["expected"] != y["expected"]]
                self.assertTrue(pairs)
                for i, j in pairs:
                    self.assertNotEqual(args[i], args[j])

    def test_source_approval_cannot_be_derived_from_candidate_metadata(self):
        name = "CVE-2026-142748"
        lean = CHECK["LEAN"]
        records = SDK["catalogue"]()
        with self.assertRaisesRegex(ValueError, "no reviewed Lean"):
            lean["replay_sources"](name, records)
        with TemporaryDirectory() as temp:
            root = Path(temp)
            proof = root / "cve" / name / "http-request-filter/proof"
            proof.mkdir(parents=True)
            row, source = records[name]
            plan = SDK["candidate_bytes"](row)
            modules = {
                "RequestReadiness": f'prelude\n-- "{row["source_sha256"]}"\ntheorem requestReadiness : True := trivial\n',
                "Decision": "prelude\ntheorem testDecision : True := trivial\n",
            }
            for module, body in modules.items():
                (proof / f"{module}.lean").write_text(body)
            approved = (sha256(plan).hexdigest(),
                        {k: sha256(text.encode()).hexdigest() for k, text in modules.items()},
                        {"testDecision": "'testDecision' does not depend on any axioms"})
            checker = lean["replay_sources"]
            with patch.dict(checker.__globals__, ROOT=root, REVIEWED={name: approved}):
                checker(name, records)
                for changed in [dict(row, candidate_version="0.1.1"), dict(row, source_sha256="0" * 64)]:
                    with self.assertRaisesRegex(ValueError, "build plan"):
                        checker(name, {name: (changed, source)})
                with self.assertRaisesRegex(ValueError, "build plan"):
                    checker(name, {name: (row, source + b" ")})
                (proof / "Decision.lean").write_text("prelude\n")
                with self.assertRaisesRegex(ValueError, "changed proof module"):
                    checker(name, records)

    def test_articles_reject_obsolete_claims_and_embedded_signatures(self):
        row = SDK["catalogue"]()["CVE-2026-102265"][0]
        article = ROOT / "docs/case-studies/CVE_2026_102265.md"
        current = article.read_text()
        check = catalogue_public.check_article
        check(article, current, row)
        for addition in ("## Measured comparison", "a" * 64, "pack-signature.json",
                         "epatch/rebuild.sh", "native_http_v3", "| Evidence status | demo |"):
            with self.subTest(addition=addition), self.assertRaisesRegex(ValueError, "stale"):
                check(article, current + "\n" + addition, row)
        with self.assertRaisesRegex(ValueError, "restore"):
            check(article, current.replace(row["source"], "other.rs"), row)

    def test_article_cannot_call_intervention_cases_continuation_only(self):
        row = SDK["catalogue"]()["CVE-2026-110279"][0]
        article = ROOT / "docs/case-studies/CVE_2026_110279.md"
        stale = article.read_text() + "\nOnly continuation is covered."
        check = catalogue_public.check_article
        check(article, stale, row, {"refusal_cases": 0, "edit_cases": 0})
        for refused, edited in [(1, 0), (0, 1)]:
            with self.subTest(refused=refused, edited=edited), self.assertRaisesRegex(ValueError, "case study"):
                check(article, stale, row, {"refusal_cases": refused, "edit_cases": edited})

    def test_project_manifest_orders_components_and_counts_links_separately(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            subprocess.run(["git", "init", "--quiet", str(root)], check=True)
            files = ["projects/demo/patch.toml", "projects/sdk/sdk/message/validation.rs",
                     "projects/sdk/sdk/message.rs"]
            for name in files:
                target = root / name
                target.parent.mkdir(exist_ok=True, parents=True)
                target.write_text(name)
            (root / "projects/INDEX.md").write_text("outside the input set")
            link = root / "projects/demo/sdk"
            link.symlink_to("../sdk")
            manifest = "".join(f"{sha256(name.encode()).hexdigest()}  {name}\n" for name in files)
            self.assertEqual(catalogue_public.check_project_paths(root), {
                "regular_files": 3, "sdk_links": 1,
                "manifest_sha256": sha256(manifest.encode()).hexdigest(),
            })
            bad = root / "projects/demo/archive.sig"
            bad.write_bytes(b"unexpected")
            with self.assertRaisesRegex(ValueError, "sidecar"):
                catalogue_public.check_project_paths(root)
            bad.unlink()
            link.unlink()
            link.symlink_to("elsewhere")
            with self.assertRaisesRegex(ValueError, "SDK link"):
                catalogue_public.check_project_paths(root)

    def test_preview_record_binds_the_tools_projects_and_measurements(self):
        current = catalogue_public.check_project_paths(ROOT)
        self.assertEqual(current["manifest_sha256"], catalogue_public.CURRENT_PROJECTS)
        self.assertEqual((current["regular_files"], current["sdk_links"]), (9722, 1212))
        manifest = catalogue_public.ENCODING_MANIFEST
        self.assertEqual((manifest["regular_files"], manifest["sdk_links"]), (2434, 301))
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            proof = root / "proof"
            proof.mkdir()
            for name in (*catalogue_public.PROOF_CSV, catalogue_public.PREVIEW_RECORD,
                         catalogue_public.local_projects.SPHINX_RECORD.name,
                         catalogue_public.local_projects.SPHINX_CHECKS.name,
                         catalogue_public.CLI_RECORD, catalogue_public.ORIGINAL_RELEASE,
                         catalogue_public.CONTROL_RELEASE, catalogue_public.ROUTED_RELEASE,
                         catalogue_public.RELEASE_RECORD):
                (proof / name).write_bytes((ROOT / "proof" / name).read_bytes())
            check = catalogue_public.verify_preview_record
            versions = check(root, manifest)
            listener = json.loads((proof / catalogue_public.PREVIEW_RECORD).read_bytes())
            local_path = proof / catalogue_public.CLI_RECORD
            local = json.loads(local_path.read_bytes())
            release_path = proof / catalogue_public.RELEASE_RECORD
            original_release = release_path.read_bytes()
            release = json.loads(original_release)
            installed_path = proof / catalogue_public.local_projects.SPHINX_RECORD.name
            original_installed = installed_path.read_bytes()
            installed = json.loads(original_installed)
            self.assertEqual(versions, {"cli": release["cli"]["version"],
                                        "sphinx_release": installed["sphinx"]["version"],
                                        "listener_cli": listener["cli"]["version"],
                                        "sphinx": listener["sphinx"]["version"]})
            self.assertEqual(installed["scope"], "isolated_released_image_http1")
            installed_path.write_bytes((proof / catalogue_public.PREVIEW_RECORD).read_bytes())
            with self.assertRaisesRegex(ValueError, "unreviewed identities"):
                check(root, manifest)
            wrong = installed | {"cli": listener["cli"]}
            data = json.dumps(wrong).encode()
            installed_path.write_bytes(data)
            with (patch.object(catalogue_public.local_projects, "SPHINX_SHA256", sha256(data).hexdigest()),
                  self.assertRaisesRegex(ValueError, "same CLI")):
                check(root, manifest)
            installed_path.write_bytes(original_installed)
            self.assertEqual(release["scope"], "offline_released_cli")
            self.assertEqual(release["project_files"], manifest)
            original = json.loads((proof / catalogue_public.ORIGINAL_RELEASE).read_bytes())
            self.assertEqual(original["proof_files_sha256"], local["proof_files_sha256"])
            self.assertEqual(original["cli"], release["cli"])
            self.assertNotEqual(original["proof_files_sha256"], release["proof_files_sha256"])
            self.assertEqual(set(release["proof_files_sha256"]), set(catalogue_public.CLI_CSV))
            self.assertNotIn("sphinx", release)
            self.assertNotIn("service", release)
            for field in ("archive_sha256", "executable_sha256"):
                changed = release | {"cli": release["cli"] | {field: "0" * 64}}
                release_path.write_text(json.dumps(changed, indent=2, sort_keys=True) + "\n")
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, "unreviewed identities"):
                    check(root, manifest)
            release_path.write_bytes(original_release)
            self.assertEqual(local["scope"], "isolated_private_cli_preview")
            self.assertNotIn("sphinx", local)
            self.assertNotIn("service", local)
            # No previous run can replace the current checkout pin.
            for record in (original, local, listener, {"project_files": current}):
                with self.assertRaisesRegex(ValueError, "measured inputs"):
                    check(root, record["project_files"])
            current_local = local_path.read_bytes()
            changed = (json.dumps(local | {"project_files": manifest}) + "\n").encode()
            local_path.write_bytes(changed)
            with (patch.object(catalogue_public, "CLI_SHA256", sha256(changed).hexdigest()),
                  self.assertRaisesRegex(ValueError, "measured inputs")):
                check(root, manifest)
            local_path.write_bytes((proof / catalogue_public.PREVIEW_RECORD).read_bytes())
            with self.assertRaisesRegex(ValueError, "unreviewed identities"):
                check(root, manifest)
            local_path.write_bytes(current_local)
            for field, changed in (("manifest_sha256", "0" * 64), ("sdk_links", 300)):
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, "measured inputs"):
                    check(root, manifest | {field: changed})
            receipt = proof / catalogue_public.PREVIEW_RECORD
            current = receipt.read_bytes()
            record = json.loads(current)
            for field in ("cli", "service", "sphinx", "sdk", "test_dates_utc", "signed_file_check"):
                receipt.write_text(json.dumps(record | {field: {}}, indent=2, sort_keys=True) + "\n")
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, "unreviewed identities"):
                    check(root, manifest)
            for field, value in (("artifact_sha256", "a" * 64), ("patch_version", "0.1.1"),
                                 ("profile", "native-http-proof-v1"), ("advisory", "CVE-2026-0342")):
                changed = record | {"signed_file_check": record["signed_file_check"] | {field: value}}
                raw = (json.dumps(changed, indent=2, sort_keys=True) + "\n").encode()
                receipt.write_bytes(raw)
                with (self.subTest(field=field),
                      patch.object(catalogue_public, "PREVIEW_SHA256", sha256(raw).hexdigest()),
                      self.assertRaisesRegex(ValueError, "signed preview")):
                    check(root, manifest)
            receipt.write_bytes(current)
            for name in catalogue_public.PROOF_CSV:
                table = proof / name
                original = table.read_bytes()
                table.write_bytes(original + b"\n")
                with self.subTest(table=name), self.assertRaisesRegex(ValueError, "observations differ"):
                    check(root, manifest)
                table.write_bytes(original)

    def test_control_and_preview_artifacts_must_agree(self):
        records = SDK["catalogue"]()
        rows = catalogue_public.control_results(records)
        projects = {name: {"preview_artifact_sha256": row["artifact_sha256"], "cli_artifact_sha256": None}
                    for name, row in rows.items()}
        self.assertEqual(catalogue_public.control_results(records, projects=projects), rows)
        for field in ("preview_artifact_sha256", "cli_artifact_sha256"):
            incorrect = projects | {"CVE-2025-29927": projects["CVE-2025-29927"] | {field: "a" * 64}}
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "different artifacts"):
                catalogue_public.control_results(records, projects=incorrect)

    def test_catalogue_pages_reject_unbound_digests_and_retired_receipts(self):
        for page in (ROOT / "cve/CVE-2026-102265/README.md",
                     ROOT / "projects/INDEX.md"):
            current = page.read_text()
            catalogue_public.check_page(page, current, ROOT)
            for stale in ("pack-signature.json", "a" * 64, "epatch/prepared.rs"):
                with self.subTest(page=page, stale=stale), self.assertRaises(ValueError):
                    catalogue_public.check_page(page, current + "\n" + stale, ROOT)

    def test_ordinary_http1_publication_keeps_the_verifier_at_the_correct_steps(self):
        guide = (ROOT / "docs/sphinx-epatch.md").read_text()
        verify, _, publish = guide.partition("## Preview an HTTP/1 upload")
        preview, _, download = publish.partition("## Verify the registered bytes")
        self.assertIn("bundle verify release.epatch --proof-public-key", verify)
        self.assertIn("--contract-sha256", preview)
        self.assertIn("eden patch publish", preview)
        self.assertIn("--dry-run", preview)
        self.assertNotIn("--proof-public-key", preview)
        self.assertIn("--bundle --proof-public-key", download)

    def test_publish_example_preserves_all_arguments_after_preview(self):
        guide = (ROOT / "skills/eden-patch-publish/SKILL.md").read_text()
        section = guide.split("## Preview the isolated release", 1)[1].split("## Native release inputs", 1)[0]
        preview, submit = re.findall(r"^```bash\n(.*?)^```", section, re.MULTILINE | re.DOTALL)

        # Only expand the array and the two calls. No shell operators or command substitutions.
        call = r'eden patch publish "[a-zA-Z0-9_$@{}\[\]]*"(?: --dry-run)?\n\Z'
        self.assertRegex(preview, r'\Aupload=\([-A-Za-z0-9_./"$ \n]+\)\n' + call)
        self.assertRegex(submit, r"\A" + call)
        stub = r"""eden() { printf '%s\0' "$@"; printf '\n'; }"""
        env = {"PATH": "/dev/null", "project": "workspace/patch project", "PACKAGE": "example",
               "COMMIT_URL": "https://example.invalid/commit/stub", "STATEMENT": "review files/statement.json"}
        result = subprocess.run(["/bin/bash", "--noprofile", "--norc", "-euc", stub + "\n" + preview + submit],
                                env=env, check=True, capture_output=True, text=True, timeout=5)
        calls = [line.removesuffix("\0").split("\0") for line in result.stdout.splitlines()]
        expected = ["patch", "publish", "workspace/patch project/dist/runtime.tar", "--package", "example",
                    "--targets", "targets.json", "--source-commit", env["COMMIT_URL"],
                    "--publisher-source", "workspace/patch project/dist/source.tar", "--publisher-statement",
                    env["STATEMENT"], "--without-lean"]
        self.assertEqual(calls, [expected + ["--dry-run"], expected])

    def test_local_and_registry_examples_do_not_select_a_service(self):
        for filename in ("projects/README.md", "projects/PREVIEW.md", "docs/sphinx-remediation.md",
                         "skills/eden-patch-publish/SKILL.md"):
            text = (ROOT / filename).read_text()
            for command in re.findall(r"^eden .+$", text, re.MULTILINE):
                if "--help" in command:
                    continue
                service = re.search(r"\b(?:interlay patch-policy|patch (?:install|promote|rollback|remove)|doctor)\b",
                                    command)
                with self.subTest(file=filename, command=command):
                    self.assertEqual(command.startswith("eden --context sphinx "), bool(service))

    def test_current_instructions_follow_release_metadata(self):
        skill = ROOT / "skills/eden-patch-publish/SKILL.md"
        link = "[Check the tools](../../projects/README.md#check-your-tools)"
        catalogue_public.check_page(skill, link, ROOT)
        with self.assertRaisesRegex(ValueError, "link to the shared"):
            catalogue_public.check_page(skill, "Publish the project.", ROOT)
        for product in ("Eden CLI", "Sphinx Full", "IP SDK", "Registry Data API"):
            text = f"{link} with {product} v99.98.97"
            with self.subTest(product=product), self.assertRaisesRegex(ValueError, "release metadata"):
                catalogue_public.check_page(skill, text, ROOT)
            catalogue_public.check_page(ROOT / "projects/PREVIEW.md", text, ROOT)

    def test_preview_only_uses_the_same_sdk_as_the_catalogue(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for filename in ("rounds/sphinx-013.json", "starter.rs", "http-013/patch.toml"):
                file = root / "evals" / filename
                file.parent.mkdir(exist_ok=True, parents=True)
                file.write_bytes((ROOT / "evals" / filename).read_bytes())
            catalogue_public.check_preview_authoring(root)
            for filename, token in [("rounds/sphinx-013.json", catalogue_public.SDK_MANIFEST),
                                    ("http-013/patch.toml", catalogue_public.SDK_ARCHIVE),
                                    ("starter.rs", "http1::Request")]:
                file = root / "evals" / filename
                current = file.read_text()
                file.write_text(current.replace(token, "obsolete"))
                with self.subTest(file=file), self.assertRaises(ValueError):
                    catalogue_public.check_preview_authoring(root)
                file.write_text(current)

    def test_advisories_reject_deprecated_sidecars_and_duplicate_sources(self):
        row = SDK["catalogue"]()["CVE-2026-102265"][0]
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for extra in ("artifact.sig", "src/lib.rs", "epatch/guard.rs",
                          "epatch/renamed.json", "evidence/extra.sig", "rebuild.sh"):
                file = root / "http-request-filter" / extra
                file.parent.mkdir(exist_ok=True, parents=True)
                file.write_text("sample")
                with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "sidecar"):
                    catalogue_public.verify_adapter(root, row, set())
                file.unlink()

    def test_public_links_fail_for_missing_paths_and_headings(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "README.md"
            path.write_text("# First section\n")
            catalogue_public.check_links(path, "[go](#first-section)", root, {})
            for target in ("#other-section", "missing.md", "../"):
                with self.assertRaisesRegex(ValueError, "broken"):
                    catalogue_public.check_links(path, f"[go]({target})", root, {})

    def test_report_covers_the_sdk_without_moving_ledger_rows(self):
        ledger = ROOT / "docs/epatch-migration.csv"
        original = ledger.read_bytes()
        with ledger.open() as handle:
            history = {r["advisory"]: r for r in csv.DictReader(handle)}
        with (ROOT / "docs/epatch-supplement.csv").open() as handle:
            additions = {r["advisory"]: r for r in csv.DictReader(handle)}
        self.assertTrue(additions.keys().isdisjoint(history))
        history.update(additions)
        with SDK["INDEX"].open() as handle:
            sdk = {r["advisory"]: r for r in csv.DictReader(handle)}
        result = report("--base", "HEAD")
        self.assertEqual(result["schema"], "eden.catalogue.readiness.v2")
        self.assertTrue(result["ok"])
        rows = result["advisories"]
        self.assertEqual(rows.keys(), sdk.keys())
        self.assertTrue(any(k.startswith("GHSA-") for k in rows))
        self.assertEqual(sum(result["counts"].values()), len(rows))
        self.assertEqual(result["cli_counts"], {"passed": 1212, "unavailable": 10})
        self.assertEqual(result["software_review_counts"], {
            "missing_product": 8, "scope_review": 5, "rejected_id": 1, "protocol_mismatch": 1,
        })
        reviewed = {name: row for name, row in rows.items() if row["software_review"]}
        self.assertEqual(len(reviewed), 15)
        for name, row in reviewed.items():
            with self.subTest(software_review=name):
                self.assertEqual(row["local"]["cli"], "passed")
                self.assertTrue(row["software_review"]["guidance"])
                self.assertTrue(row["software_review"]["record"].endswith(f"/{name}.json"))
        self.assertEqual(rows["CVE-2026-126082"]["intake"], "held")
        self.assertEqual(rows["CVE-2026-126082"]["software_review"]["code"], "rejected_id")
        self.assertEqual(rows["CVE-2026-88772"]["software_review"]["code"], "protocol_mismatch")
        self.assertIsNone(rows["CVE-2026-102265"]["software_review"])
        self.assertEqual(result["continuations_only_count"], 171)
        unresolved = {n for n, row in rows.items() if row["local"]["supplemental_review"]}
        self.assertEqual(unresolved, {"CVE-2026-111560", "CVE-2025-24016", "CVE-2024-5223", "CVE-2026-9859", "CVE-2026-44578",
                                      "CVE-2026-119171", "CVE-2026-123668"})
        for name in unresolved:
            project = rows[name]["local"]
            self.assertEqual(project["cli"], "passed")
            if name == "CVE-2026-111560":
                self.assertIn("PATCH_MODULE_INVALID", project["supplemental_review"])
                self.assertEqual(project["target_listener"], "pending")
            elif name == "CVE-2025-24016":
                self.assertIn("HTTP 503", project["supplemental_review"])
                self.assertEqual(project["target_listener"], "pending")
                self.assertEqual(project["refusal_cases"], 0)
            else:
                self.assertGreater(project["refusal_cases"], 0)
                for field in ("sphinx_release", "service_fixture", "preview"):
                    self.assertEqual(project[field], "unmeasured", name)
            self.assertGreater(project["cases"], project["refusal_cases"])
            self.assertTrue(rows[name]["next_action"].startswith("Do not publish or deploy."))
            self.assertIn(rows[name]["local"]["supplemental_review"], rows[name]["next_action"])
        seven_cases = {
            "CVE-2026-105948", "CVE-2026-119302", "CVE-2026-48710", "CVE-2026-95814",
            "CVE-2026-96455",
        }
        six_cases = {
            "CVE-2026-102764", "CVE-2026-110178", "CVE-2026-110279", "CVE-2026-111214",
            "CVE-2026-114625", "CVE-2026-126155", "CVE-2026-126156", "CVE-2026-126157",
            "CVE-2026-126170", "CVE-2026-126229", "CVE-2026-127213", "CVE-2026-127215",
            "CVE-2026-127216", "CVE-2026-127217", "CVE-2026-129433", "CVE-2026-18053",
            "CVE-2026-21858", "CVE-2026-33017", "CVE-2026-49236", "CVE-2026-64849",
            "CVE-2026-71519", "CVE-2026-71531", "CVE-2026-82102", "CVE-2026-88711",
            "CVE-2026-89037", "CVE-2026-96654", "CVE-2026-96655", "CVE-2026-96656",
        }
        for name in sorted(six_cases | seven_cases):
            extended = rows[name]["local"]
            count = 7 if name in seven_cases else 6
            self.assertEqual((extended["cases"], extended["refusal_cases"]), (count, 2), name)
            for field in ("sphinx_release", "service_fixture", "preview"):
                self.assertEqual(extended[field], "unmeasured", name)
        samples = [r["local"]["route_samples"] for r in rows.values() if r["local"]["route_samples"]]
        self.assertEqual(len(samples), 31)
        self.assertEqual(sum(x["cases"] for x in samples), 208)
        self.assertEqual(sum(x["refused"] for x in samples), 71)
        self.assertIsNone(rows["CVE-2026-102265"]["local"]["route_samples"])
        self.assertEqual(rows["CVE-2026-95645"]["local"]["route_samples"], {"cases": 19, "refused": 15})
        self.assertTrue(rows["CVE-2026-95645"]["local"]["continuations_only"])
        self.assertFalse(rows["CVE-2021-44228"]["local"]["continuations_only"])
        self.assertIsNone(rows["CVE-2025-29927"]["local"]["continuations_only"])
        self.assertIsNone(result["matched_archive"])
        self.assertIsNone(result["matched_cli"])
        target = catalogue_public.local_projects.release_target()
        observed = set()
        if "listener_sha256" in target:
            raw = catalogue_public.local_projects.TARGET_LISTENER.read_bytes()
            self.assertEqual(sha256(raw).hexdigest(), target["listener_sha256"])
            observed = set(json.loads(raw)["advisories"])
        expected = Counter()
        for name, row in rows.items():
            project = row["local"]
            if name in observed:
                self.assertTrue(project["path"])
                status = ("block_and_sanitize" if project["edit_cases"] else
                          "both_decisions" if project["refusal_cases"] else "continuations_only")
            else:
                status = "pending" if project["path"] else "unavailable"
            self.assertEqual(project["target_listener"], status, name)
            expected[status] += 1
        self.assertEqual(expected["unavailable"], 10)
        self.assertEqual(expected["pending"], 1212 - len(observed))
        self.assertEqual(result["target_listener_counts"], dict(expected))
        for name, row in rows.items():
            local = row["local"]
            overlap = local["route_listener_overlap"]
            if not local["route_samples"] or name not in observed:
                self.assertIsNone(overlap, name)
            else:
                self.assertLessEqual(overlap["refused"], overlap["cases"], name)
                self.assertLessEqual(overlap["cases"], local["route_samples"]["cases"], name)
                self.assertLessEqual(overlap["refused"], local["refusal_cases"], name)
                if not row["software_review"]:
                    self.assertIn("synthetic route samples", row["next_action"], name)
        self.assertEqual(result["measured_versions"]["cli"], target["cli"]["version"])
        self.assertEqual(result["measured_versions"]["sphinx_target"], target["sphinx"]["version"])
        self.assertEqual(result["service_fixture_counts"], {"passed": 245, "unmeasured": 977})
        self.assertEqual(result["sphinx_release_counts"],
                         {"both_decisions": 74, "continuations_only": 171, "unmeasured": 977})
        self.assertEqual(rows["CVE-2026-102265"]["local"]["sphinx_release"], "both_decisions")
        self.assertEqual(rows["CVE-2026-116606"]["local"]["sphinx_release"], "unmeasured")
        self.assertEqual(rows["CVE-2026-102265"]["local"]["service_fixture"], "passed")
        self.assertEqual(rows["CVE-2026-116606"]["local"]["service_fixture"], "unmeasured")
        self.assertEqual(result["preview_counts"], {"listener": 210, "compile_only": 11, "unmeasured": 1001})
        for name in ("CVE-2026-115560", "CVE-2026-126714"):
            upload = rows[name]["local"]
            self.assertEqual((upload["cases"], upload["refusal_cases"]), (4, 1))
            self.assertTrue(upload["ordinary_refusal_warning"])
            self.assertEqual(upload["target_listener"], "pending")
            for key in ("preview", "service_fixture", "sphinx_release"):
                self.assertEqual(upload[key], "unmeasured")
        self.assertEqual(result["sdk_archive_sha256"], result["local_sdk_archive_sha256"])
        self.assertEqual(result["sdk_manifest_sha256"], result["local_sdk_manifest_sha256"])
        self.assertEqual(len(rows), 1222)
        self.assertEqual(result["counts"], {"held": 20, "awaiting_qualification": 1202})
        self.assertEqual(result["inventory_counts"], {
            "migration": {"held": 13, "awaiting_qualification": 287},
            "supplemental": {"held": 7, "awaiting_qualification": 915},
        })
        self.assertEqual(result["local_counts"], {"local": 1212, "edits": 1, "withdrawn": 1, "guard_hold": 1, "http3": 7})
        self.assertEqual(sum(r["local"]["cases"] for r in rows.values()), 11921)
        self.assertEqual(sum(r["local"]["edit_cases"] for r in rows.values()), 3)
        editor = rows["CVE-2021-44228"]["local"]
        self.assertEqual(editor["project_actions"], ["block", "sanitize"])
        self.assertEqual(editor["sphinx_release"], "unmeasured")
        self.assertEqual(editor["cli"], "passed")
        self.assertEqual(rows["CVE-2026-102265"]["local"]["project_actions"], ["block"])
        self.assertEqual(rows["CVE-2025-29927"]["local"]["project_actions"], [])
        self.assertIn("application header", rows["CVE-2025-29927"]["next_action"])
        self.assertEqual(sum(r["local"]["refusal_cases"] for r in rows.values()), 4925)
        withdrawn = rows["CVE-2026-116606"]
        self.assertEqual(withdrawn["local"]["status"], "withdrawn")
        self.assertIsNone(withdrawn["local"]["path"])
        self.assertEqual(withdrawn["local"]["preview"], "compile_only")
        self.assertIn("Do not deploy", withdrawn["next_action"])
        self.assertIn(withdrawn["local"]["next_step"], withdrawn["next_action"])
        for name, row in rows.items():
            with self.subTest(name=name):
                self.assertEqual(row["source_sha256"], sdk[name]["source_sha256"])
                self.assertTrue(row["next_action"])
                self.assertEqual(row["target"], "x86_64-unknown-linux-gnu")
                if sdk[name]["profile"] == SDK["HTTP3"]:
                    self.assertIn("HTTP/3 producer", row["next_action"])
                if name in SDK["GUARD_HOLDS"]:
                    self.assertIn("Do not deploy", row["next_action"])
                    self.assertIn(row["guard_hold"], row["next_action"])
                else:
                    self.assertIsNone(row["guard_hold"])
                self.assertEqual(row["guard_source"], sdk[name]["source"])
                self.assertEqual(row["candidate_version"], sdk[name]["candidate_version"])
                self.assertEqual(row["evidence"]["lean_source_binding"], name in CHECK["LEAN"]["REVIEWED"])
                self.assertFalse(row["evidence"]["reproduction_record_present"])
                if name not in history:
                    self.assertEqual(row["intake"], "needs_intake")
                    self.assertIsNone(row["note"])
                elif history[name]["qualification_status"] == "blocked":
                    self.assertEqual(row["intake"], "held")
                    self.assertEqual(row["note"], history[name]["qualification_note"])
                elif history[name]["qualification_status"] == "pending":
                    self.assertEqual(row["intake"], "awaiting_qualification")
        self.assertEqual(ledger.read_bytes(), original)

    def test_single_review_keeps_the_intake_and_points_to_the_issuer(self):
        result = report("--advisory", "CVE-2026-9852")
        self.assertEqual(result["software_review_counts"], {"scope_review": 1})
        row = result["advisories"]["CVE-2026-9852"]
        self.assertEqual(row["intake"], "awaiting_qualification")
        self.assertIn("RTU500", row["software_review"]["guidance"])
        self.assertIn("SYS600", row["software_review"]["guidance"])
        self.assertRegex(row["software_review"]["record"],
                         r"^https://github.com/CVEProject/cvelistV5/blob/[0-9a-f]{40}/cves/2026/9xxx/CVE-2026-9852\.json$")

    def test_human_review_shows_guidance_before_local_commands(self):
        result = subprocess.run([sys.executable, "-B", COMMAND, "--advisory", "CVE-2014-8361"],
                                cwd=ROOT, capture_output=True, text=True, check=True)
        self.assertIn("Publication warning · missing_product", result.stdout)
        self.assertLess(result.stdout.index("Confirm the vendor"), result.stdout.index("eden patch test"))
        self.assertIn("/cves/2014/8xxx/CVE-2014-8361.json", result.stdout)

    def test_current_source_versions_and_manifest_identity(self):
        name = "CVE-2026-102265"
        adapter = ROOT / "cve" / name / "http-request-filter"
        reservations = json.loads((ROOT / "cve/patch-titles.json").read_bytes())
        check = CHECK["BUNDLES"]["check_adapter"]
        self.assertFalse(list(check(adapter, name, reservations)))
        self.assertTrue(list(check(adapter, name, {})))

    def test_single_later_advisory_is_visible_without_a_base(self):
        name = "CVE-2026-102265"
        result = report("--advisory", name)
        self.assertIsNone(result["base"])
        self.assertEqual(list(result["advisories"]), [name])
        row = result["advisories"][name]
        self.assertIsNone(row["new_since_base"])
        self.assertEqual(row["source"], "checked")
        self.assertEqual(row["sdk"], "1.0.0")
        self.assertEqual(row["profile"], SDK["PROOF"])
        self.assertEqual(row["inventory"], "supplemental")
        self.assertEqual(row["intake"], "awaiting_qualification")
        self.assertIn("eden patch whoami --public", row["next_action"])
        self.assertIn("activation receipt", row["next_action"])

    def test_pending_reviews_take_precedence_over_publication_steps(self):
        action = CHECK["publication_action"]
        project = dict(status="local", path="projects/example", target_listener="pending",
                       supplemental_review=None, ordinary_refusal_warning=False, continuations_only=False,
                       route_samples=None)
        row = dict(intake="awaiting_qualification", guard_hold=None, software_review=None,
                   local=project, next_action="Reconcile the existing upload.")
        self.assertIn("target listener", action(row))
        project.update(target_listener="continuations_only", continuations_only=True)
        self.assertIn("refusal or edit case", action(row))
        project["route_samples"] = {"cases": 4, "refused": 1}
        self.assertIn("synthetic route samples", action(row))
        self.assertIn("refusal or edit case", action(row))
        project.update(target_listener="both_decisions", continuations_only=False)
        self.assertIn("synthetic route samples", action(row))
        self.assertNotIn("whoami", action(row))
        project["ordinary_refusal_warning"] = True
        self.assertIn("ordinary request", action(row))
        row["software_review"] = {"guidance": "Confirm the affected product first."}
        self.assertEqual(action(row), row["software_review"]["guidance"])
        project["supplemental_review"] = "Install failed."
        self.assertIn("Do not publish or deploy. Install failed.", action(row))
        for state in ("held", "reconciliation_required", "runtime_readback_required", "already_published"):
            current = dict(row, intake=state)
            self.assertIn("Install failed.", action(current))
            self.assertIn(row["next_action"], action(current))
            self.assertEqual(action(dict(current, local=dict(project, supplemental_review=None))), row["next_action"])

    def test_invalid_identity_has_no_success_rows(self):
        result = report("--advisory", "../bad", expected=1)
        self.assertFalse(result["ok"])
        self.assertNotIn("advisories", result)
        self.assertIn("unknown advisory", result["error"])

    def test_unavailable_base_is_an_error(self):
        result = report("--base=--help", expected=1)
        self.assertEqual(result["stage"], "base")
        self.assertFalse(result["ok"])

    def test_new_entry_is_classified_before_commit(self):
        older, newer = "CVE-2014-8361", "CVE-2026-102265"
        snapshot = f"cve/{older}/README.md\ncve/{newer}/http-request-filter/README.md"
        with patch.dict(CHECK["additions"].__globals__,
                        git=lambda *args: snapshot if "ls-tree" in args else "commit"):
            _, new = CHECK["additions"]("main", [older, newer])
        self.assertEqual(new, {newer})
        check = CHECK["BUNDLES"]["check_bundles"]
        _, existing_errors = check(set(), selected=[older])
        self.assertFalse(existing_errors)
        _, errors = check({older}, selected=[older])
        self.assertTrue(any("missing T3" in message for message in errors))

    def test_duplicate_keys_and_stale_or_missing_sdk_rows_fail_closed(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            json.loads('{"id":1,"id":2}', object_pairs_hook=SDK["unique_fields"])
        records = SDK["catalogue"]()
        checked = SDK["index_bytes"](records)
        for bad in (checked + checked.splitlines(keepends=True)[1],
                    checked.split(b"\n", 1)[0] + b"\n", checked.replace(b"0.1.0", b"0.2.0", 1)):
            with patch.dict(SDK["verify_index"].__globals__, read_file=lambda _: bad):
                with self.assertRaisesRegex(ValueError, "stale SDK"):
                    SDK["verify_index"](records)

    def test_contributor_template_uses_current_metadata(self):
        template = ROOT / "docs/case-studies/TEMPLATE.md"
        text = template.read_text()
        link = re.search(r"\[HTTP/1 module declaration\]\(([^)]+)\)", text)
        self.assertIsNotNone(link)
        adapter = (template.parent / link[1]).resolve().parent
        row, _ = SDK["candidate"](adapter, None)
        self.assertEqual((row["profile"], row["candidate_version"]), (SDK["PROOF"], "0.1.0"))
        self.assertIn("projects/README.md#check-your-tools", text)
        starter = text.split("```markdown\n", 1)[1].split("\n```", 1)[0]
        self.assertEqual(starter.split("\n\n")[2], "[Module and release limits](http-request-filter/README.md)")


if __name__ == "__main__":
    unittest.main()
