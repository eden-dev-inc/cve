# Select a private application panel

Run the selector before collecting submissions. It reads reviewed metadata offline and prints one JSON report. It never starts an application, contacts a provider or evaluates a patch.

From `evals/` with Python 3.11 or later, use a private directory outside the checkout. Keep the catalogue snapshot, source evidence, reviewer decisions, inputs and outputs together. Keep these files out of participant workspaces, Git and CI.

```sh
python3 -IB test_application_selection.py
umask 077
set -C
python3 -IB application_selection.py "$private/register.json" --evidence "$private/sources.jsonl" > "$private/panel.json"
```

The report includes the input SHA-256 and catalogue commit. Compare both with the independently retained review record. Repeating the command on identical inputs with the same kit gives identical bytes. Exit 1 means that the panel has an empty position or the initial reserve list fell short. Exit 2 indicates invalid input or arguments. Keep the original report even if the target is missed.

## Prepare the register

Supply a JSON object with `catalogue` (full lowercase Git commit), `count` (number of distinct CVEs in the snapshot) and `rows` (one per CVE). Reconcile the ID set against the snapshot before use. Each row needs `id` and the lowercase SHA-256 of its private evidence record. With `--evidence`, supply one nonempty line per row in register order, including exclusions. Hash the exact bytes of each line excluding the final LF. Missing, reordered, modified or extra lines fail verification. Without that option the report records `evidence_digests_checked: false`. Only the reviewer can establish provenance, eligibility and coverage.

For an exclusion add only `excluded` with a nonempty reason. For an admitted candidate use this shape. The example and digest are fictional.

```json
{
  "id": "CVE-2000-0001",
  "evidence_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "application": "example/stationery",
  "standalone": true,
  "open_source": true,
  "affected_release": true,
  "sphinx_http1": true,
  "cvss": "9.1",
  "impact": ["high", "high", "none"],
  "weakness": "cwe-20",
  "remediation": "message inspection",
  "ecosystem": "python"
}
```

- Review the upstream application, its licence, the affected versions and the HTTP/1 inspection boundary. A plugin or library alone does not qualify. Keep unresolved scope, withdrawn releases and deployment holds out of the panel.
- Record the authority, CVSS version, base score and vector together. Use one decimal place as text. Take confidentiality, integrity and availability from the same vector, in that order. Use vulnerable-system impacts for CVSS 4.0. Use `none`, `low` or `high`.
- Use stable, lowercase, space-normalized labels. Collapse application aliases. Use one primary weakness, one defensive technique and one ecosystem per case. Check classifications against source evidence. An operation pause may also prevent ordinary use.
- Account for package distribution separately. A publisher matching a download establishes artifact identity only. Catalogue examples, listener decisions, independent application qualification and scoreability are distinct. No selected case automatically earns any of them.

## Interpret the order

Exhaust eligible Critical cases (9.0–10.0), then High (7.0–8.9). A Medium case (4.0–6.9) can fill a missing weakness or technique. Within each severity tier prefer a new application. A second case for the same application requires a different technique. The combined panel and reserves have a two-case cap per application.

At every position, maximize the following total within the preferred group.

| Component | Points |
| --- | --- |
| Severity | Four times the CVSS base score |
| Documented impact | Ten times the mean of the three impacts, using 0, ½ and 1 |
| Weakness | 20 divided by one plus prior selections with this weakness |
| Remediation | 20 divided by one plus prior selections with this technique |
| Ecosystem | 10 divided by one plus prior selections in this ecosystem |

Ties favor greater combined severity and impact, then ascending CVE identifier as text. The report records exact fractions of a point at selection time. The goals of 80 Critical cases and 100 distinct applications are reported even when eligibility limits coverage. Inspect `unranked` for eligible records left outside the 100 positions and 30 reserves. These selection points never change model scores.

## Replace an ineligible candidate

Before freezing a study, rerun on the original register with one `--remove CVE-YYYY-NNNN` per rejected primary **and** reserve. Supply all removals together. The next retained reserve fills each vacancy in position order. The report preserves the initial ranking points, records vacancies when reserves run out and recomputes coverage. Review substitutions before registration. Changes after registration require a separate study.
