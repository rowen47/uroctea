"""Verify renamed CLI, offline dashboards and portable demonstration artifacts."""
from html import unescape
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from demo import DEMO_FILES, FIXTURES, POLICY, check_demo_inputs, check_portable_provenance
from netproof_verify import render


def main():
    binary = Path(sys.argv[1]).resolve()
    assert subprocess.check_output([binary, "--version"], text=True).strip() == "Uroctea v0.6.2-experimental (uroct)"
    help_text = subprocess.check_output([binary, "--help"], text=True)
    assert "Usage: uroct trace" in help_text and "netproof" not in help_text
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        reports = root / "reports"
        subprocess.run([sys.executable, ROOT / "tools/demo.py", reports, "--binary", binary],
                       cwd=root, capture_output=True, check=True)
        for name, counts in (("accepted", (4, 0, 0)), ("exposed", (3, 1, 0))):
            body = json.loads((reports / f"{name}.json").read_bytes())
            html = (reports / f"{name}.html").read_text()
            check_portable_provenance(body)
            assert str(ROOT) not in html and not re.search(r'<script(?:\s|>)', html, re.I)
            assert "Uroctea" in html and "Content-Security-Policy" in html
            evidence = re.search(r'<div id="structured-evidence"><pre>(.*?)</pre></div>', html, re.S)
            assert json.loads(unescape(evidence[1])) == body
            assert tuple(body["summary"][key] for key in ("satisfied", "violated", "unknown")) == counts
            assert "Equivalent in the checked scope" in html and "Publish bindings" in html
            assert "frontend on front to api on front over UDP port 9000" in html
            assert "Checked endpoint pairs" in html
        assert html.index("Policy violations") < html.index("Infrastructure changes") < html.index("Complete structured evidence")
        assert 'class="added"' in html and html.count(">15432<") == 4

        changes = body["engine"]["publications"]
        binding = changes["added"][0]
        changes["removed"] = [{**binding, "published": 25432}]
        changes["changed_host_bindings"] = [
            {**binding, "before": ["192.0.2.1"], "after": ["198.51.100.8", '<script>alert(1)</script>']}]
        changed = render(body)
        assert 'class="removed"' in changed and 'class="changed"' in changed
        assert "198.51.100.8, &lt;script&gt;" in changed and '<script>alert(1)</script>' not in changed

        for path in (POLICY, DEMO_FILES):
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, root / path)
        shutil.copytree(ROOT / FIXTURES, root / FIXTURES)
        check_demo_inputs(root)
        (root / POLICY).write_text("{}")
        try:
            check_demo_inputs(root)
        except ValueError as error:
            assert "differs from the reviewed fixture" in str(error)
        else:
            raise AssertionError("modified demo policy accepted")
    print("Uroctea reports, demo privacy, CLI branding and binding comparison checks passed.")


if __name__ == "__main__":
    main()
