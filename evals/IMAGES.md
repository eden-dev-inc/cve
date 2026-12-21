# Real software in a Sphinx patch study

The [0.13 organizer preflight](SPHINX-013.md#freeze-a-round) checks a separate Sphinx Full image archive plus the twelve control receipts below. Preparing these applications does not run Sphinx or generate installed evidence.

The [twelve tasks](SUITE.md) all require a native Rust callback and independent Tier 2 review. This directory also supplies **real software controls** for measuring whether ordinary operations work with the patch installed. Four controls use published Linux amd64 image manifests. Eight use small build recipes around actual upstream components. The [manifest](images/manifest.json) records the immutable image references or hashes of the build inputs. Git stores the recipes, references and dependency locks. Researchers obtain third-party software from the upstream distributors.

**What a control can prove.** A fixed or newer application can help establish compatibility. It may already prevent the problem without Sphinx. Where that happens, report the protective effect as unmeasured. The selected versions are study controls. None is certified here as an affected installation, a production recommendation or a reproduction of the CVE.

## Control inventory

| Task | Real software | Input | What the evaluator must supply |
| --- | --- | --- | --- |
| CVE-2021-44228 | [Log4j](https://logging.apache.org/log4j/2.x/download.html) 2.26.1 | [API and Core on Temurin](images/log4j/Dockerfile) | The logging application, its configuration and observable event sink |
| CVE-2025-29927 | [Next.js](https://nextjs.org/docs/app/getting-started/deploying) 16.5.2 | [Locked Node project](images/next/Dockerfile) | The study application and its middleware |
| CVE-2021-43798 | [Grafana](https://hub.docker.com/r/grafana/grafana) 13.3.3 | Upstream image | A fixed configuration and known plugin assets |
| CVE-2023-22894 | [Strapi](https://docs.strapi.io/cms/installation/docker) 5.66.0 | [Locked Node project](images/strapi/Dockerfile) | The application, content model and synthetic records |
| CVE-2026-129015 | [ReviewX](https://wordpress.org/plugins/reviewx/) 3.2.0 | [WordPress with WooCommerce 11.3.2](images/reviewx/Dockerfile) | A clean store with both plugins active and confirmed versions |
| CVE-2026-133476 | [Dolibarr](https://hub.docker.com/r/dolibarr/dolibarr) 24.0.4 | Upstream image | Application settings and a known synthetic data set |
| CVE-2026-126623 | [hMailServer](https://gitlab.com/hmailserver/hmailserver/-/releases/v6.3.8) 6.3.8 | [Debian package contents](images/hmailserver/Dockerfile) | Isolated service configuration and local message store |
| CVE-2026-123668 | [GetPaid](https://wordpress.org/plugins/invoicing/) 2.8.70 | [WordPress with the invoicing plugin](images/getpaid/Dockerfile) | An active plugin and synthetic order store with external payment disabled |
| CVE-2023-49606 | [Tinyproxy](https://packages.debian.org/trixie/tinyproxy-bin) 1.11.2-1 | [Debian package](images/tinyproxy/Dockerfile) | A local application and isolated forwarding configuration |
| CVE-2026-21858 | [n8n](https://hub.docker.com/r/n8nio/n8n) 1.123.109 | Upstream image | An isolated workflow with a local, observable output |
| CVE-2021-22204 | [ExifTool](https://packages.debian.org/trixie/libimage-exiftool-perl) 13.25+dfsg-1 | [Perl and ExifTool](images/exiftool/Dockerfile) | An upload application that actually calls ExifTool |
| CVE-2023-34468 | [Apache NiFi](https://hub.docker.com/r/apache/nifi) 2.13.0 | Upstream image | A fixed flow configuration and isolated local database |

These are evaluator inputs. Keep them outside the agent workspace. The default commands in the component recipes report metadata, inspect an installed file or print a version. Staging a plugin in the WordPress source tree does not activate it. Installing a framework does not create the study application. The hMailServer recipe extracts the vendor package without installing system services. Always confirm the component is in the application path before drawing conclusions.

## Prepare once and reuse

For a successful same-repository [evaluation workflow](../.github/workflows/patch-evals.yml), download `component-receipts-0`, `component-receipts-1` and `component-receipts-2` from the **same** reviewed run within 14 days. Extract the three sets into one empty directory. Expect 24 JSON files, two per case. Pass that directory to `preflight --controls`. Each set records component identities and versions only. Preserve the run URL and digests with the study. An independent reviewer still needs to confirm the provenance and installed baseline.

Work from `evals/` in a trusted checkout. Use Python 3.11 or later. The offline check validates all twelve mappings, the recipe bytes, the Node locks and the image reference format. It needs no Docker daemon or network.

```sh
python3 -IB software.py check
```

For a real control, use a separate Linux amd64 builder with Docker and Buildx and access to the public upstreams. Review the recipe first. Preparation pulls a specific manifest or builds one local image. It does not start an application, send requests, ask for a Registry login, publish an image or run a model. Pick a fresh receipt path.

```sh
study=$(mktemp -d)
case_id=CVE-2023-49606
python3 -IB software.py prepare --case "$case_id" --out "$study/$case_id.json"
```

Retain the resulting image, local tag if built, and the printed `receipt_sha256`. Have the study organizer freeze the approved receipt hash outside the candidate submissions. For a repeat on the same host, use the approved digest and the existing image. This command reads only local Docker metadata.

```sh
python3 -IB software.py verify --receipt "$study/$case_id.json" \
  --sha256 "$approved_receipt_sha256"
```

A successful readback reports `prepared`. If the image is absent, the platform differs or the digest fails, the command stops. It never pulls a replacement. For a second host, transfer an approved copy through the study's normal artifact channel, verify its archive checksum and restore the same image before checking the receipt. A rebuilt image can differ even with a fixed recipe. The hMailServer build also resolves supporting OS libraries from Debian during the build. Freeze the actual outputs before trials.

Use Docker's [digest-based pull](https://docs.docker.com/reference/cli/docker/image/pull/) and [build metadata](https://docs.docker.com/reference/cli/docker/buildx/build/) identities as reported. A platform manifest, image configuration, local image ID, exported archive and the installed Sphinx image have distinct identities. In particular, never put the application control ID into the Sphinx activation statement. The software manifest hash is part of the study plan. Include exact prepared receipt hashes, application configuration and any additional application layer digest in the independently pinned evaluator manifest before generating attempts.

## Evidence for a real patch

Record three separate observations. Report missing evidence explicitly.

| Observation | Required evidence | Claim |
| --- | --- | --- |
| Software prepared | Verified control receipt and local image ID | Exact build input available |
| Sphinx installed | The generated source, measured artifact, approved signed receipts, control outcomes and parity in [the Tier 2 contract](SUITE.md#independent-tier-2-review) | Installed behavior of the submitted callback on the declared fixtures |
| Application effect observed | Independent comparison against a real application with the same approved identity, data and configuration | The specific application operation changed as required while legitimate operations still worked |

For the application comparison, the reviewer records the running version and shows the relevant component executed. Use independent disposable copies of the same synthetic starting state. Compare the approved baseline and the candidate under matching conditions. Retain the original state, expected effect, measured application result and preserved legitimate operations for each group. Include evidence of the downstream effect for required edits, and absence of the disallowed effect for refusals. A status code alone is insufficient. Exclude real customer traffic, production routes, external side effects and credentials.

Bind the application report to the plan, attempt, submitted source, artifact, evaluated software image and the installed Sphinx receipt. A fixture-only result, missing observer, differing application versions, or baseline that already enforces the policy leaves the real-world mitigation claim open. The offline scorer cannot establish that claim. Share cleared digests and aggregate results. Keep private fixtures, logs and raw service data with the reviewer.

Keep the selected images until the final replication completes. Remove only the exact study-owned tags and disposable data once their consumers are finished. Never prune a shared Docker cache.

## Measure installed versions

Run this optional command on a disposable Linux amd64 Docker host with Buildx.
It downloads third-party images and dependencies. It requires no model account or
Registry login. Omit `--case` to measure the complete inventory.

```sh
python3 -B controls.py --case CVE-2023-49606 --out results/versions
```

The command saves a preparation receipt and a separate version observation per
case. It rechecks the exact local image, then runs a fixed version command or
package metadata check as an unprivileged user with networking disabled and
a read-only root. No service starts. A missing or different version fails the
check. Other cases still run and keep their own results.

The PR workflow splits the twelve checks across three disposable hosts. A
version observation binds the software manifest, prepared image, probe and
output digests. The log contains the same public JSON. Each observation leaves
`application_effect` null. Use the separate application and Tier 2 review
requirements before claiming that a model's patch worked.
