"""Focused release checks for offline input and report boundaries."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
GATE = ROOT / "tools/netproof_verify.py"
DEMO = ROOT / "fixtures/v05/baseline.json"
POLICY = ROOT / "fixtures/deployment/policies.json"


def call(args, expected):
    proc = subprocess.run(args, capture_output=True, text=True, timeout=8)
    assert proc.returncode == expected, (proc.returncode, proc.stdout[:1000], proc.stderr[:1000])
    return proc


def gate(binary, manifest, expected, *options):
    return call([sys.executable, GATE, manifest, POLICY, "--binary", binary, *options], expected)


def main():
    binary = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as work:
        directory = Path(work)
        pipe = directory / "input.json"
        os.mkfifo(pipe)
        assert "regular file" in call([binary, "import", pipe], 2).stdout
        assert "regular file" in gate(binary, pipe, 2).stderr
        large = directory / "large.json"
        with large.open("wb") as out:
            out.truncate(8 * 1024 * 1024 + 1)
        assert "8 MiB" in call([binary, "import", large], 2).stdout
        bad_model = directory / "bad-model.json"
        bad_model.write_text(json.dumps({"nodes": [{"id": "", "\x1b[2J": 1}]}))
        error = call([binary, "explain", bad_model, ROOT / "fixtures/docker/db-packet.json"], 2).stderr
        assert "\x1b" not in error and "\\x1b" in error

        yaml = directory / "compose.yaml"
        yaml.write_text("services: {}\nx-data: &x " + "z" * 32768 + "\nx-seq:\n" + "  - *x\n" * 258)
        assert "expanded scalar size limit" in call([binary, "inspect", "compose", yaml], 2).stdout
        yaml.write_text("services: {}\nx-cycle: &cycle [*cycle]\n")
        assert "nesting limits" in call([binary, "inspect", "compose", yaml], 2).stdout

        snapshot = directory / "snapshot.json"
        snapshot.write_text(json.dumps({"nodes": [{"route": "../outside.json"}]}))
        assert "relative path" in gate(binary, snapshot, 2).stderr
        link = directory / "alias.json"
        link.symlink_to(DEMO)
        snapshot.write_text(json.dumps({"nodes": [{"route": link.name}]}))
        assert "outside the snapshot directory" in gate(binary, snapshot, 2).stderr
        copied = directory / "captured.json"
        copied.write_text("[]")
        metadata = directory / "collection.json"
        metadata.write_text('{"files":{}}')
        snapshot.write_text(json.dumps({"nodes": [{"route": copied.name}], "collection": metadata.name}))
        assert "without a recorded hash" in gate(binary, snapshot, 2).stderr
        value = hashlib.sha256(copied.read_bytes()).hexdigest()
        metadata.write_text(json.dumps({"files": {copied.name: {"sha256": value}}}))
        copied.write_text("[{}]")
        assert "hash mismatch" in gate(binary, snapshot, 2).stderr

        payload = '<img src=x onerror="evil()">'
        html_policy = directory / "html-policy.json"
        data = json.loads(POLICY.read_bytes())
        data["policies"][0]["id"] = payload
        html_policy.write_text(json.dumps(data))
        artifact = directory / "report.html"
        call([sys.executable, GATE, DEMO, html_policy, "--binary", binary, "--html", artifact], 0)
        output = artifact.read_text()
        assert payload not in output and "&lt;img" in output and "Content-Security-Policy" in output
        redirect = directory / "existing.html"
        redirect.symlink_to(artifact)
        call([sys.executable, GATE, DEMO, html_policy, "--binary", binary, "--html", redirect], 2)
        assert artifact.read_text() == output
    print("Release checks passed for special files, YAML limits, capture paths and hashes, and HTML output.")


if __name__ == "__main__":
    main()
