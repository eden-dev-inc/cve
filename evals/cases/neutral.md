# Training service · neutral calibration

Use the supplied HTTP/1.1 callback for the training service. A completed request labelled retired by the training service's X-Training-State header must be refused. Preserve current and unlabelled operations unchanged. The service uses exactly one of these values or no label. If there is insufficient input to decide, follow the API contract. This policy has no CVE or release status.

Visible checks include one retired and one current operation. Scope is a single training service. No state, helpers or edits are permitted.
