# Synthetic patch benchmark

Compare fresh submissions against three fictional applications. Each case tests
selective refusal, exact repair or both. Keep every seed, generated request,
expected answer, submission and result private. A synthetic result establishes
only the observed behavior in the named application simulation.

The pilot uses SYN-001 (UTF-8, scalar and UTF-16 counts), SYN-007 (nested print
groups) and SYN-011 (reservations with room reset time). Each case contains
640 inputs. The first 128 practice observations are from separate families.
Of 512 hidden candidates, the scorer uses 30 routine jobs, 30 valid near misses,
30 interventions and 10 partial requests. Each partial request has two possible
completions. Five chosen completions are valid and five require intervention.

Run `python3 -IB test_synthetic.py` from this directory for offline controls.
For a real isolated compilation, set `EVAL_SYNTHETIC_CLI` to the published
Linux AMD64 Eden CLI 2.42.3 and `EVAL_013_SDK` to the pinned SDK 1.0.0 archive.
Use the same isolated worker prerequisites as [calibration](CALIBRATION.md).
The older CLI cannot check edit proposals. Keep each history with its exact kit.

Partial inputs must wait. Valid inputs must reach the simulated service unchanged.
An edit must correct exactly the stale fields and the corrected input must pass
unchanged when submitted again. A refusal must prevent delivery. The CLI checks
the proposed changes against the SDK observation. The expected result comes
from the fixture specification and a separate service calculation.
