#!/usr/bin/env python3
"""Export Uroctea's reviewed synthetic demo with repository-relative provenance."""
import argparse
import hashlib
from html import unescape
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path("fixtures/v05")
POLICY = Path("fixtures/deployment/policies.json")
DEMO_FILES = Path("fixtures/deployment/demo-inputs.sha256")
PATH_FIELDS = {"file", "candidate", "baseline", "policy_file"}
WORKSTATION_PATH = re.compile(r"(?:/(?:home|Users|root|media|mnt|tmp)/|[A-Za-z]:[\\/]|file://)")


def check_demo_inputs(root):
    listed = set()
    for row in (root / DEMO_FILES).read_text().splitlines():
        expected, name = row.split("  ", 1)
        relative = Path(name)
        source = root / relative
        if (relative != POLICY and not relative.is_relative_to(FIXTURES)) or (
                source.resolve() != source or not source.is_file()):
            raise ValueError(f"invalid demo asset: {name}")
        actual = hashlib.sha256(source.read_bytes()).hexdigest()
        if actual != expected:
            raise ValueError(f"public demo asset differs from the reviewed fixture: {name}")
        listed.add(relative)
    available = {path.relative_to(root) for path in (root / FIXTURES).rglob("*") if path.is_file()} | {POLICY}
    if listed != available:
        raise ValueError("public demo manifest does not cover the fixture directory")


def check_portable_provenance(value, field=None):
    if isinstance(value, dict):
        for key, child in value.items():
            check_portable_provenance(child, key)
    elif isinstance(value, list):
        for child in value:
            check_portable_provenance(child, field)
    elif isinstance(value, str):
        if WORKSTATION_PATH.search(value):
            raise ValueError("public demo contains workstation path evidence")
        if field in PATH_FIELDS and not Path(value).is_relative_to("fixtures"):
            raise ValueError("public demo provenance must be repository-relative")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new report directory")
    parser.add_argument("--binary", type=Path, default=ROOT / "build/uroct")
    args = parser.parse_args()
    destination = args.output.resolve()
    try:
        check_demo_inputs(ROOT)
        destination.mkdir()
        with tempfile.TemporaryDirectory(dir=destination) as staging:
            stage = Path(staging)
            for name, fixture, expected, counts in (
                    ("accepted", "equivalent.json", 0, {"satisfied": 4, "violated": 0, "unknown": 0}),
                    ("exposed", "exposed.json", 1, {"satisfied": 3, "violated": 1, "unknown": 0})):
                report, html_report = stage / f"{name}.json", stage / f"{name}.html"
                proc = subprocess.run([sys.executable, ROOT / "tools/netproof_verify.py",
                    FIXTURES / fixture, POLICY, "--binary", args.binary.resolve(),
                    "--baseline", FIXTURES / "baseline.json", "--json", report,
                    "--html", html_report], check=False, cwd=ROOT)
                if proc.returncode != expected:
                    raise ValueError(f"{name} produced exit {proc.returncode}, expected {expected}")
                body = json.loads(report.read_bytes())
                check_portable_provenance(body)
                rendered = unescape(html_report.read_text())
                if WORKSTATION_PATH.search(rendered):
                    raise ValueError("public demo HTML contains workstation path evidence")
                evidence = re.search(r'<div id="structured-evidence"><pre>(.*?)</pre></div>', rendered, re.S)
                if not evidence or json.loads(evidence[1]) != body:
                    raise ValueError("HTML does not preserve the complete JSON report")
                if body["summary"] != counts:
                    raise ValueError(f"{name} did not produce the reviewed policy counts")
                if expected == 1:
                    [policy] = [item for item in body["engine"]["policy"]["policies"]
                                if item["status"] == "violated" and item["id"] == "db-must-have-no-published-bindings"]
                    actual = {(row["service"], row["published"], row["target"], row["protocol"])
                              for row in policy["violations"]}
                    if actual != {("db", 15432, 5432, "tcp"), ("db", 15432, 5432, "udp")}:
                        raise ValueError("demo database bindings differ from the reviewed scenario")
                    for binding in policy["violations"]:
                        print(f"Observed database binding {binding['host_ip']}:{binding['published']}"
                              f" → {binding['service']}:{binding['target']}/{binding['protocol']}")
            for artifact in stage.iterdir():
                (destination / artifact.name).hardlink_to(artifact)
        print(f"Uroctea reports saved in {destination}")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Demo failed: {error}\n")


if __name__ == "__main__":
    main()
