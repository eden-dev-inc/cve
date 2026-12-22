# Check a module before installation

1. Open the [source catalogue](../cve/README.md). Read the advisory and confirm the affected application, version, route and protocol with its vendor. Apply the vendor fix.
2. Inspect the [release and guard limits](patch-readiness.md). Stop for a withdrawn module, deployment hold or unresolved release block. A local project alone grants no permission to deploy.
3. Use the [CLI 2.38.2 preview instructions](../projects/README.md) with the exact protocol SDK. New patches start at `0.1.0`. Verify source, case and artifact digests.
4. For an authorized HTTP/1 test, use [shadow mode](sphinx-remediation.md) with the matching Sphinx 0.13 preview and Service 1.176.1. Keep the application's own authentication and authorization in place.
5. Verify the origin response, request counts and worker decisions before considering enforcement. Remove a test installation and confirm its removal before another test.

A production change needs independent approval, compatible evidence for that
interlay and a reviewed rollback plan. Use the [release guide](sphinx-epatch.md)
for distribution. The [offline producer](sdk-catalogue.md) also builds sources
outside the local CLI profile. Its unsigned ELF is insufficient for installation.
