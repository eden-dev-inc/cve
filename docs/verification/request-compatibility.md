# Check ordinary requests before deploying a module

The first review flagged 31 pending projects because they refused a text file,
a write to a read example or a change to a sample string. Before changing a
rule, check which requests the application accepts on that route. Keep the
two previously held advisories [CVE-2025-28137](../../cve/CVE-2025-28137/README.md)
and [CVE-2026-106931](../../cve/CVE-2026-106931/README.md) out of deployment.

## Route samples

Before enforcing a patch, check whether it would interrupt normal work.
The emulator refused **71 of 208 synthetic requests** across the 31
projects flagged in the first review. The run repeats 25 of the projects'
own pass-through controls and adds 183 cases. The samples include a text file,
different HTTP methods and ordinary punctuation. Some combinations may be
invalid for your application. A refusal here tells you what to review.
It does not establish a false positive or prove protection.

From the checkout root, run one project or all 31 with the installed CLI.

```sh
python3 -B scripts/measure-projects.py --route-samples --advisory CVE-2020-11978
python3 -B scripts/measure-projects.py --route-samples
```

The command builds a temporary copy and runs `eden patch test` with the
[route samples](../../proof/route-samples.json). The expected decisions
describe observed behavior. For example, a successful comparison with
`expected_refusals` of 2 means two requests were refused as recorded.
It does not mean those refusals suit your application. Keep this result
separate from the project's own cases and from listener evidence.

Check one representative request against an isolated copy of your
application without a patch. If the application accepts it, replay it in
shadow and confirm that the receiver gets it exactly once. Review any
proposed refusal with the application owner before enabling enforcement.

## PHP file uploads

The [first upload project](../../projects/phpaftershell-session-upload-progress-guard/README.md)
for CVE-2026-126714 and the [second upload project](../../projects/php2shell-session-upload-progress-guard/README.md)
for CVE-2026-115560 have the same effect on these HTTP/1 examples.
**A form with the progress field loses the whole upload.** Check your
application in shadow mode. Leave the rule off routes that require that
field until you have a compatible upload workflow.

From the repository root, follow the [tool setup](../../projects/README.md#check-your-tools)
and run the two tests on a fresh checkout.

~~~sh
eden patch build projects/phpaftershell-session-upload-progress-guard
eden patch test projects/phpaftershell-session-upload-progress-guard
eden patch build projects/php2shell-session-upload-progress-guard
eden patch test projects/php2shell-session-upload-progress-guard
~~~

Each project has four cases. The health request and the text upload pass.
The last two requests carry the same file and note.

| Form sent to /upload | Body bytes | PHP parsed notes.txt | Emulator decision |
| --- | ---: | --- | --- |
| File and note | 217 | Yes | Continue |
| Same form plus PHP_SESSION_UPLOAD_PROGRESS | 308 | Yes | Refuse |

The receiver check sent each form body directly to PHP CGI 8.3.6 with
upload progress and session startup disabled. It compared the file name,
file digest and form values. The emulator ran separately. These checks
do not exercise session handling, a live listener or an affected release.
Keep both projects pending until the installed path is checked.

## Ordinary refusals

For CVE-2026-126714 and CVE-2026-115560, read the separate
[PHP file upload comparison](#php-file-uploads). Both refusals were
observed in the emulator. The listener results below cover other projects.

CVE-2026-128127 version 0.1.1 checks the declared media type before
applying its multipart form limit. A large plain text upload now passes
when only a parameter mentions multipart/form-data. A genuine multipart
form above 4096 bytes still receives a refusal. Include part headers
and boundaries in the budget. Check your largest ordinary form in
shadow mode first. The revised module needs a new listener test.

The CVE-2026-109163 0.1.1 candidate limits the Host field to 64 bytes,
including any port. A long reporting field no longer causes a refusal
when Host is short. The CLI examples check both field orders. A valid
Host can still exceed this policy. Confirm the names and ports your
application needs in shadow mode before enforcing it. Listener and
application results for this revision are pending.

The following observations describe the original versions. The 0.1.1
candidates for CVE-2026-128014 and CVE-2026-111497 refuse all declared
Brotli uploads. CVE-2026-128131 permits only plain or identity-coded
requests. These restrictions also affect valid traffic.

For CVE-2026-128126, try a single long value separately from the field
count check. CVE-2026-128130 is for listeners that never switch protocols.
Check ordinary headers and the impact on clients needing WebSockets.
All five revisions need new listener checks. The [ordinary comparison](#compare-ordinary-aiohttp-requests)
covers selected requests on three of them. Check actual application use separately.

These nine projects passed their supplied emulator cases. A separate
private listener check refused an additional ordinary request for each.
Start in shadow mode and review representative traffic before enforcement.
The observations below apply to that private run. Repeat them on your image.

| Advisory | Ordinary input | Application without enforcement | With enforcement |
| --- | --- | --- | --- |
| CVE-2026-128124 | Long hostname | 421 | 403 before delivery |
| CVE-2026-128126 | URL-encoded form | 200 | 403 before delivery |
| CVE-2026-128127 | Multipart form | 200 | 403 before delivery |
| CVE-2026-128130 | Long sample header | 200 | 403 before delivery |
| CVE-2026-128131 | Single gzip stream | 200 | 403 before delivery |

The five application comparisons used aiohttp 3.14.3 and 3.14.4. For
CVE-2026-109163, CVE-2026-111497, CVE-2026-126251 and CVE-2026-128014,
the listener also refused an ordinary example. Whether the application
itself would accept that request still needs verification. Preserve the
warning in release summaries until the application review is complete.

## Compare ordinary aiohttp requests

All 20 ordinary requests reached the local application handler once and
returned the expected value on aiohttp 3.14.3 and 3.14.4. Both the Python
and compiled HTTP parsers gave the same results. Each module then saw the
same 20 requests separately in the CLI emulator. The two refusals below
would interrupt requests the application accepted.

| Module | Continued | Refused | What to check before deployment |
| --- | ---: | ---: | --- |
| [Host mask](../../projects/aiohttp-host-header-mask-guard/) | 19 | 1 | A 128-byte hostname passed. A valid 129-byte hostname was refused. |
| [URL-encoded form](../../projects/aiohttp-form-post-guard/) | 20 | 0 | A single field passed even in a 4,097-byte form. Check the field count separately. |
| [Multipart form](../../projects/aiohttp-multipart-post-guard/) | 19 | 1 | A 4,096-byte form passed. A 4,097-byte form was refused. Plain text mentioning multipart data passed. |
| [Python parser](../../projects/aiohttp-python-parser-buffer-guard/) | 20 | 0 | A 1,025-byte label passed. This listener must not require protocol upgrades. |
| [Content coding](../../projects/aiohttp-concatenated-stream-guard/) | 20 | 0 | Plain and identity-coded documents passed. Compressed requests are outside this comparison. |

### Repeat the comparison

Run these commands from the repository root on Linux AMD64. Use a trusted
checkout and [check your CLI and SDK](../../projects/README.md#check-your-tools).
The module command uses the CLI identified in this checkout. It copies the
projects to temporary storage and runs `eden patch build` and `eden patch test`.

```sh
python3 -B scripts/check-aiohttp-traffic.py modules
```

For the application side, use a disposable test environment with Python
3.12 and the aiohttp version under review. Run each command once per
environment. The [receiver](../../scripts/check-aiohttp-traffic.py) uses a
private Unix socket. It accepts no external connections and removes the
socket when it exits.

```sh
AIOHTTP_NO_EXTENSIONS=1 python3 -I -B scripts/check-aiohttp-traffic.py application
env -u AIOHTTP_NO_EXTENSIONS python3 -I -B scripts/check-aiohttp-traffic.py application
```

Compare `request_sha256` across both commands and the module run. The
[recorded results](../../proof/aiohttp-compatibility.json) include the
per-request digests, parsed value digests, parser names and module decisions.
Check `result.parser` before counting both implementations. A pure Python
installation can use the same parser for both commands. Check the module
digests before applying these observations to another revision.

The 80 direct deliveries and 100 emulator decisions are separate measurements.
No request crossed an installed Sphinx listener in this comparison. The
receiver used the original Host value. A proxy may forward a different
authority, which can change routing. Verify the actual upstream route and
normal uploads in shadow mode before enforcing any of these limits. These
examples do not establish protection or an evidence tier.

## Airflow run notes

Airflow's [DAG run schema](https://github.com/apache/airflow/blob/2.10.5/airflow/api_connexion/schemas/dag_run_schema.py#L66-L71)
accepts a note. Its [run handler](https://github.com/apache/airflow/blob/2.10.5/airflow/api_connexion/endpoints/dag_run_endpoint.py#L323-L338)
stores the note separately from the workflow configuration. For a DAG using
that contract, compare these two requests to
`POST /api/v1/dags/example_dag/dagRuns` with `Content-Type: application/json`.

| JSON body | Expected module decision |
| --- | --- |
| `{"conf":{},"note":"Weekly summary; approved"}` | Continue with the original bytes |
| `{"conf":{"note":"Weekly summary; approved"}}` | Refuse because the value is inside the workflow configuration |

The five projects below share this narrow rule. Only one literal, top-level
`note` receives the punctuation exception. Other restricted markers still
apply throughout the body. Repeated notes, escaped outer keys and other
media types retain the stricter behavior. The modules inspect complete
HTTP/1 requests. Airflow validates JSON syntax and DAG inputs. Check your
actual trigger endpoint, DAG ID and version before relying on the rule.
These examples do not establish protection for all workflows or triggers.

[Check your tools](../../projects/README.md#check-your-tools), then start
in a fresh checkout of the branch you want to test. Use its shared SDK
and the latest verified CLI from your selected CLI release branch.

```sh
cd projects/airflow-example-dag-trigger-guard
eden --version
eden patch build .
eden patch test .
```

Repeat in the other four project directories. Each has 16 expected decisions,
including 10 refusals. Keep the CLI version, SDK identity, module digest and
case results together. A passing emulator run checks the module decisions.
For delivery, start with an isolated receiver, confirm a single delivery in
shadow, then enforce and confirm each refusal has no receiver hit. Remove
the patch and confirm ordinary delivery returns. Compare method, target
and body on every accepted request. A receiver cannot confirm vendor behavior.

- [CVE-2020-11978](../case-studies/CVE_2020_11978.md) · [airflow-example-dag-trigger-guard](../../projects/airflow-example-dag-trigger-guard/README.md)
- [CVE-2022-24288](../case-studies/CVE_2022_24288.md) · [airflow-example-dag-param-guard](../../projects/airflow-example-dag-param-guard/README.md)
- [CVE-2022-40127](../case-studies/CVE_2022_40127.md) · [airflow-run-id-trigger-guard](../../projects/airflow-run-id-trigger-guard/README.md)
- [CVE-2023-22884](../case-studies/CVE_2023_22884.md) · [airflow-mysql-provider-trigger-guard](../../projects/airflow-mysql-provider-trigger-guard/README.md)
- [CVE-2026-42252](../case-studies/CVE_2026_42252.md) · [airflow-dagrun-conf-template-guard](../../projects/airflow-dagrun-conf-template-guard/README.md)

## Requests still needing an application check

These 26 projects retain their restrictions. Treat each as pending.
For each route, verify a valid request without the module on a disposable
application fixture before using it as an ordinary control. Record the
application version, method, path, media type and relevant field. Never
use live accounts, production writes or a real device upgrade as test data.

| Advisory and project | What remains to confirm |
| --- | --- |
| [CVE-2014-8361](../case-studies/CVE_2014_8361.md) · [realtek-miniigd-newinternalclient-guard](../../projects/realtek-miniigd-newinternalclient-guard/README.md) | The sample is XML. Check a supported SOAP operation and action header before drawing a conclusion from an uploaded text file. |
| [CVE-2019-7256](../case-studies/CVE_2019_7256.md) · [linear-emerge-e3-command-injection-guard](../../projects/linear-emerge-e3-command-injection-guard/README.md) | Confirm the login operation and its field names. A report title in an example field does not establish a valid login. |
| [CVE-2023-39780](../case-studies/CVE_2023_39780.md) · [asus-rt-ax55-command-injection-via-start-apply-guard](../../projects/asus-rt-ax55-command-injection-via-start-apply-guard/README.md) | Obtain the router form fields and encoding for the selected configuration change. |
| [CVE-2025-43874](../case-studies/CVE_2025_43874.md) · [johnson-controls-istar-command-input-guard](../../projects/johnson-controls-istar-command-input-guard/README.md) | Confirm the supported door update method and label field for the controller firmware. |
| [CVE-2026-0322](../case-studies/CVE_2026_0322.md) · [pan-os-management-interface-root-code-execution-guard](../../projects/pan-os-management-interface-root-code-execution-guard/README.md) | Check the actual management API version and configuration format. The sample version in the path is illustrative. |
| [CVE-2026-105134](../case-studies/CVE_2026_105134.md) · [ahsaycbs-replication-receiver-command-guard](../../projects/ahsaycbs-replication-receiver-command-guard/README.md) | Check the receiver update form and the allowed names of replication targets. |
| [CVE-2026-15733](../case-studies/CVE_2026_15733.md) · [wgdashboard-os-command-injection-guard](../../projects/wgdashboard-os-command-injection-guard/README.md) | Confirm the deployed sign-in route and required fields with a disposable account fixture. |
| [CVE-2026-27175](../case-studies/CVE_2026_27175.md) · [majordomo-rc-endpoint-command-guard](../../projects/majordomo-rc-endpoint-command-guard/README.md) | The example reads a resource. Confirm that this endpoint even accepts a file upload. |
| [CVE-2026-34909](../case-studies/CVE_2026_34909.md) · [unifi-os-file-path-guard](../../projects/unifi-os-file-path-guard/README.md) | The sample is a read. Confirm which writes the site file API supports before relaxing the restriction on POST or PUT. |
| [CVE-2026-36356](../case-studies/CVE_2026_36356.md) · [meig-forge-slt711-remote-access-command-guard](../../projects/meig-forge-slt711-remote-access-command-guard/README.md) | Check the device-specific remote access form and permitted setting values. |
| [CVE-2026-42271](../case-studies/CVE_2026_42271.md) · [litellm-mcp-stdio-test-request-guard](../../projects/litellm-mcp-stdio-test-request-guard/README.md) | Establish the actual tool-test operation and its structured request fields. The generic tools path is insufficient. |
| [CVE-2026-6483](../case-studies/CVE_2026_6483.md) · [wavlink-wl-wn530h4-internet-cgi-command-guard](../../projects/wavlink-wl-wn530h4-internet-cgi-command-guard/README.md) | Confirm the Internet configuration form, encoding and permitted names on the target firmware. |
| [CVE-2026-6973](../case-studies/CVE_2026_6973.md) · [ivanti-epmm-administrative-input-guard](../../projects/ivanti-epmm-administrative-input-guard/README.md) | Match the administrative method and device schema before assuming a title is a valid device field. |
| [CVE-2026-77690](../case-studies/CVE_2026_77690.md) · [zoho-manageengine-key-manager-plus-command-guard](../../projects/zoho-manageengine-key-manager-plus-command-guard/README.md) | Check the certificate deployment target schema. A free-text description is different from a host identifier. |
| [CVE-2026-8037](../case-studies/CVE_2026_8037.md) · [progress-loadmaster-api-command-guard](../../projects/progress-loadmaster-api-command-guard/README.md) | Verify the certificate operation, upload framing and label rules for the API in use. |
| [CVE-2026-93674](../case-studies/CVE_2026_93674.md) · [langflow-os-command-input-guard](../../projects/langflow-os-command-input-guard/README.md) | Match the flow creation schema and the exact field carrying the display name. |
| [CVE-2026-9440](../case-studies/CVE_2026_9440.md) · [edimax-br-6478ac-formaccept-command-guard](../../projects/edimax-br-6478ac-formaccept-command-guard/README.md) | The example is form encoded. Check the acceptance form with the correct operation and field names. |
| [CVE-2026-9441](../case-studies/CVE_2026_9441.md) · [edimax-br-6478ac-forminicbasic-command-guard](../../projects/edimax-br-6478ac-forminicbasic-command-guard/README.md) | Check the radio settings form and supported value characters on the target firmware. |
| [CVE-2026-9514](../case-studies/CVE_2026_9514.md) · [totolink-ca750-poe-network-diagnostics-guard](../../projects/totolink-ca750-poe-network-diagnostics-guard/README.md) | Confirm the diagnostics action and accepted destination field on the shared CGI endpoint. |
| [CVE-2026-9515](../case-studies/CVE_2026_9515.md) · [totolink-ca750-poe-user-data-reset-guard](../../projects/totolink-ca750-poe-user-data-reset-guard/README.md) | Confirm the reset action and its request schema. A generic text file is not a reset request. |
| [CVE-2026-9531](../case-studies/CVE_2026_9531.md) · [totolink-ca750-poe-bootloader-upgrade-guard](../../projects/totolink-ca750-poe-bootloader-upgrade-guard/README.md) | Verify the upgrade action and file framing against the bootloader contract. |
| [CVE-2026-9532](../case-studies/CVE_2026_9532.md) · [totolink-ca750-poe-user-data-upload-guard](../../projects/totolink-ca750-poe-user-data-upload-guard/README.md) | Check the user-data upload format and permitted contents. Plain text may be part of the file. |
| [CVE-2026-9533](../case-studies/CVE_2026_9533.md) · [totolink-ca750-poe-firmware-receive-guard](../../projects/totolink-ca750-poe-firmware-receive-guard/README.md) | Check the firmware transfer framing and binary format separately from the upgrade operation. |
| [CVE-2026-9534](../case-studies/CVE_2026_9534.md) · [totolink-ca750-poe-wps-configuration-guard](../../projects/totolink-ca750-poe-wps-configuration-guard/README.md) | Check the WPS action and permitted configuration values on the shared endpoint. |
| [CVE-2026-95643](../case-studies/CVE_2026_95643.md) · [ddi-central-telnet-ipv6-scope-injection-guard](../../projects/ddi-central-telnet-ipv6-scope-injection-guard/README.md) | The [vendor](https://www.manageengine.com/dns-dhcp-ipam/security-updates/cve-2026-95643.html) describes an IPv6 address. A personal name is not an address. The rule also restricts other parameters, so confirm the complete form. |
| [CVE-2026-95645](../case-studies/CVE_2026_95645.md) · [ddi-agent-blocked-domain-command-injection-guard](../../projects/ddi-agent-blocked-domain-command-injection-guard/README.md) | The [vendor](https://www.manageengine.com/dns-dhcp-ipam/security-updates/cve-2026-95645.html) describes domain entries in JSON. The example policy restricts string values to domain-like characters. Check whether other strings carry unrelated metadata. |
