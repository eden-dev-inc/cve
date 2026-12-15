"""Control measurement exercises only fixed package metadata."""
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import controls
import software


class Controls(unittest.TestCase):
    def test_known_versions_and_no_service(self):
        pin, cases, _ = software.inputs()
        observed = {
            "Apache Log4j": "org.apache.logging.log4j.core@2.26.1 jar:file",
            "Apache NiFi": "nifi-runtime-2.13.0.jar",
            "Grafana": "Version 13.3.3 (test)",
            "hMailServer": "6.3.8-1~debian13",
            "Tinyproxy": "tinyproxy 1.11.2",
            "ExifTool": "13.25",
        }
        for case, spec in cases.items():
            with self.subTest(case=case):
                row = dict(spec, case=case, image_id="sha256:" + "5" * 64)
                sample = observed.get(spec["product"], spec["version"]).encode()
                with patch.object(software, "verify", return_value=row), \
                        patch.object(controls.subprocess, "run") as run:
                    run.return_value = SimpleNamespace(stdout=sample)
                    result = controls.measure(b"", "a" * 64, pin, cases)
                    self.assertEqual(result["status"], "version_checked")
                    self.assertIsNone(result["application_effect"])
                    argv = run.call_args.args[0]
                    for value in ("--network=none", "--read-only", "--pull=never",
                                  "--cap-drop=ALL", "--entrypoint", row["image_id"]):
                        self.assertIn(value, argv)
                    run.return_value = SimpleNamespace(stdout=b"version mismatch")
                    with self.assertRaises(ValueError):
                        controls.measure(b"", "a" * 64, pin, cases)


if __name__ == "__main__":
    unittest.main()
