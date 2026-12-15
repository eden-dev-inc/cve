"""Version and package identity probes only. No listeners or application traffic."""
import json
import re
import subprocess
from pathlib import Path

import software as sw


def probe(row):
    """Commands are part of the trusted kit. A receipt cannot specify an entry point."""
    name = row["product"]
    version = re.escape(row["version"])
    if name in ("Next.js", "Strapi", "n8n"):
        path = {"Next.js": "/opt/study/node_modules/next",
                "Strapi": "/opt/study/node_modules/@strapi/strapi",
                "n8n": "/usr/local/lib/node_modules/n8n"}[name]
        return ["node", "-p", f"require('{path}/package.json').version"], version
    if name in ("ReviewX", "GetPaid"):
        plugin = "reviewx" if name == "ReviewX" else "invoicing"
        src = f"/usr/src/wordpress/wp-content/plugins/{plugin}/{plugin}.php"
        return ["php", "-r", r"""
            $header = file_get_contents($argv[1], false, null, 0, 8192);
            if (!preg_match('~^[\s/*#]*Version:\s*([0-9.]+)~mi', $header, $match)) exit(1);
            echo $match[1];
        """, src], version
    if name == "Dolibarr":
        return ["php", "-r", r"""
            foreach (['/var/www/html', '/usr/src/dolibarr', '/var/www/dolibarr'] as $base) {
                foreach (['', '/htdocs'] as $dir) {
                    $file = $base.$dir.'/filefunc.inc.php';
                    if (is_readable($file) && preg_match(
                        "~define\s*\(\s*['\"]DOL_VERSION['\"]\s*,\s*['\"]([0-9.]+)~",
                        file_get_contents($file), $match)) { echo $match[1]; exit(0); }
                }
            }
            exit(1);
        """], version
    if name == "Apache NiFi":
        return ["/bin/sh", "-c",
                'for f in /opt/nifi/nifi-current/lib/nifi-*.jar; do '
                'test -f "$f" && printf "%s\\n" "${f##*/}"; done'], rf"^nifi-[a-z-]+-{version}\.jar$"
    if name == "Apache Log4j":
        return ["jar", "--describe-module", "--file", "/opt/log4j/core.jar"], (
            rf"^org\.apache\.logging\.log4j\.core@{version}(?:\s|$)")
    if name == "Grafana":
        return ["/usr/share/grafana/bin/grafana", "server", "-v"], rf"\bVersion {version}(?:\s|$)"
    if name == "hMailServer":
        return ["cat", "/opt/product/VERSION"], version + r"-1~debian13"
    if name == "Tinyproxy":
        return ["/opt/product/usr/bin/tinyproxy", "-v"], "tinyproxy " + re.escape(row["version"].split("-")[0])
    if name == "ExifTool":
        return ["perl", "-I/opt/product/usr/share/perl5", "/opt/product/usr/bin/exiftool",
                "-ver"], re.escape(row["version"].split("+")[0])
    raise ValueError("unknown control")


def measure(receipt, approved, pin, cases):
    image = sw.verify(receipt, approved, pin, cases)
    case = image["case"]
    command, expected = probe(cases[case])
    process = subprocess.run([
        "docker", "run", "--rm", "--pull=never", "--network=none", "--read-only",
        "--user=65534:65534", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--memory=512m", "--cpus=1", "--pids-limit=128", "--tmpfs=/tmp:size=32m,noexec",
        "--entrypoint", command[0], image["image_id"], *command[1:]],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=60, check=True)
    raw = process.stdout
    output = raw.decode().strip()
    if image["product"] in ("Apache NiFi", "Apache Log4j", "Grafana"):
        match = re.search(expected, output, re.MULTILINE)
    else:
        match = re.fullmatch(expected, output)
    sw.require(match and len(raw) <= 65536, "unexpected component version for " + case)
    return dict(image, status="version_checked", prepared_sha256=approved,
                probe_sha256=sw.sha(Path(__file__).read_bytes()), output_sha256=sw.sha(raw),
                observed=match[0].strip(), application_effect=None)


def collect(selected, directory):
    """Prepare each control separately, recording partial coverage on failure."""
    pin, cases, contexts = sw.inputs()
    sw.require(selected and len(selected) == len(set(selected)) and set(selected) <= cases.keys(),
               "select distinct known cases")
    directory.mkdir(parents=True, exist_ok=False)
    failed = []
    for case in selected:
        try:
            image = sw.prepare(case, pin, cases[case], contexts.get(case))
            raw = (json.dumps(image, sort_keys=True, indent=2) + "\n").encode()
            (directory / f"{case}.json").write_bytes(raw)
            result = measure(raw, sw.sha(raw), pin, cases)
            data = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()
            (directory / f"{case}.version.json").write_bytes(data)
            print(json.dumps(result, sort_keys=True), flush=True)
        except (ValueError, OSError, subprocess.SubprocessError) as error:
            print(f"{case} stopped. {error}", flush=True)
            failed.append(case)
    sw.require(not failed, "unmeasured controls " + ", ".join(failed))


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--case", action="append", help="repeat to select a subset, default all twelve")
    args = parser.parse_args()
    collect(args.case or list(sw.inputs()[1]), args.out)
