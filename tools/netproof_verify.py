#!/usr/bin/env python3
"""Run offline Uroctea deployment policies and write CI and standalone HTML reports."""

import argparse
from html import escape
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]


def deployment(binary, candidate, policy, baseline=None, reject_changes=False):
    if baseline:
        args = ["diff", "--snapshot", baseline, candidate, policy]
    else:
        args = ["policy", "--snapshot", candidate, policy]
    run = subprocess.run([binary, *args], text=True, capture_output=True, timeout=180)
    if run.returncode not in (0, 1, 2, 3):
        raise ValueError(f"engine process failed with exit {run.returncode}")
    raw = json.loads(run.stdout)
    evaluated = raw.get("policy", raw) if baseline else raw
    rules = evaluated.get("policies", [])
    counts = {status: sum(rule["status"] == status for rule in rules)
              for status in ("satisfied", "violated", "unknown")}
    uncertainty = any(rule.get("issues") or any(case["status"] == "unknown" for case in rule["cases"])
                      for rule in rules)
    diff_unknown = baseline and not raw.get("behavior_complete", False)
    if raw["status"] == "invalid" or evaluated["status"] == "invalid":
        status = "invalid"
    elif counts["violated"] or (reject_changes and raw["status"] == "changed"):
        status = "violated"
    elif not rules or counts["unknown"] or uncertainty or diff_unknown:
        status = "unknown"
    else:
        status = "satisfied"
    return {"schema": 1, "status": status, "summary": counts, "candidate": str(candidate),
            "baseline": str(baseline) if baseline else None, "policy_file": str(policy),
            "require_no_change": reject_changes, "engine": raw}


def json_block(value):
    return "<pre>" + escape(json.dumps(value, ensure_ascii=True, indent=2)) + "</pre>"


def safe(text):
    return escape(str(text))


REPORT_STYLE = """
:root{color-scheme:light;--paper:#f5f7fa;--ink:#16263a;--muted:#43556b;--line:#d6dee8;
--good:#165741;--good-bg:#e4f5ee;--bad:#8e2537;--bad-bg:#fcebee;--warn:#6e4709;--warn-bg:#fff2d6}
*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);
font:1rem/1.5 system-ui,-apple-system,sans-serif}header{background:#10243b;color:#f7fbff}
main,.intro{width:min(75rem,100% - 2rem);margin:auto}.intro{padding:clamp(1.5rem,5vw,3rem) 0}
.brand{font-weight:740;letter-spacing:.04em;color:#a9ddda}.intro h1{font-size:clamp(1.65rem,5vw,3rem);margin:.15rem 0 .85rem}
.hero-result{font-size:clamp(1.15rem,3vw,1.65rem);padding:.3em .65em}main{padding:1.4rem 0 3rem}
h2,h3,p,dl{margin:0}h2{font-size:1.32rem}h3{font-size:1.02rem}p+p{margin-top:.55rem}
.section{margin-top:1.5rem}.section>h2{margin-bottom:.65rem}
.totals,.comparison{display:grid;gap:.75rem;grid-template-columns:repeat(3,minmax(0,1fr))}
.comparison{grid-template-columns:repeat(2,minmax(0,1fr));margin-bottom:.8rem}
.totals>div,.panel,.policy,details.evidence{background:#fff;border:1px solid var(--line);border-radius:.65rem;padding:1rem}
.totals dt{font-weight:620}.totals dd{font-size:1.7rem;font-weight:730;margin:.1rem 0 0}
.totals .good{border-top:.23rem solid var(--good)}.totals .bad{border-top:.23rem solid var(--bad)}.totals .warn{border-top:.23rem solid var(--warn)}
.status{display:inline-block;font-weight:700;border-radius:.35rem;padding:.16em .52em}
.good{--mark:var(--good);--tint:var(--good-bg)}.bad{--mark:var(--bad);--tint:var(--bad-bg)}
.warn{--mark:var(--warn);--tint:var(--warn-bg)}.neutral{--mark:#233c56;--tint:#eaf0f7}
.status{background:var(--tint);color:var(--mark)}.policy{border-left:.25rem solid var(--mark);margin:.55rem 0}
.policy h3{margin:.4rem 0}.muted,figcaption,.policy-id{color:var(--muted)}
.sources{color:#d7e5f5;margin-top:1rem;display:grid;gap:.25rem;overflow-wrap:anywhere}.sources code{color:inherit}
.policy-id{overflow-wrap:anywhere;margin-top:.5rem;font-size:.83rem}code{font-family:ui-monospace,monospace;overflow-wrap:anywhere}
table{width:100%;border-collapse:collapse;text-align:left}caption{text-align:left;font-weight:650;padding:0 0 .5rem}
th,td{padding:.48rem .58rem;border-bottom:1px solid var(--line)}th{background:#eaf0f7;font-size:.87rem}td{vertical-align:top;overflow-wrap:anywhere}
.scroll{overflow-x:auto;margin:.7rem 0}.scroll table{min-width:36rem}tr.added td:first-child{color:var(--good);font-weight:700}
tr.removed td:first-child,tr.violation td:first-child{color:var(--bad);font-weight:700}tr.changed td:first-child{color:var(--warn);font-weight:700}
figure{margin:.75rem 0 0}.endpoints{list-style:none;margin:.45rem 0;padding:0;display:flex;flex-wrap:wrap;gap:.45rem}
.path{display:inline-grid;grid-template-columns:minmax(0,1fr) auto minmax(0,1fr);gap:.4rem;align-items:center;
border:1px solid var(--line);border-radius:.4rem;background:#f6f9fc;padding:.32rem .52rem;overflow-wrap:anywhere}
details{margin-top:.6rem}summary{cursor:pointer;font-weight:640}details[open] summary{margin-bottom:.55rem}
pre{padding:.8rem;background:#eef3f8;border-radius:.35rem;overflow:auto;max-height:30rem;margin:0}
:focus-visible{outline:3px solid #146e92;outline-offset:3px}
@media(max-width:37rem){.comparison{grid-template-columns:1fr}.totals{gap:.4rem}.totals>div{padding:.55rem}.totals dd{font-size:1.4rem}}
"""


STATUS = {"satisfied": ("Passed", "good"), "violated": ("Failed", "bad"),
          "unknown": ("Unknown", "warn"), "invalid": ("Invalid input", "bad")}


def describe(rule, declared):
    def selector(side):
        selection = declared.get(side, {})
        if "service" in selection:
            return f'{selection["service"]} on {selection["on_network"]}' if "on_network" in selection else selection["service"]
        if "network" in selection:
            return f'the {selection["network"]} network'
        return "all services" if selection.get("all_services") else None

    requirement = rule.get("require")
    target = selector("to")
    if requirement == "no_publication" and target:
        return f"{target} must have no published ports."
    if requirement == "allowed_bindings" and target:
        return f'{target} may publish only on {", ".join(declared.get("host_ips", []))}.'
    descriptions = {"all_connections": "Require every selected exchange", "some_connection": "Require a reachable exchange",
                    "no_connection": "Forbid exchanges", "no_new_connections": "Forbid newly reachable exchanges"}
    client = selector("from")
    if client and target and requirement in descriptions:
        endpoint = ""
        if "protocol" in declared:
            endpoint += f' over {declared["protocol"].upper()}'
        if "target_port" in declared:
            endpoint += f' port {declared["target_port"]}'
        return f"{descriptions[requirement]} from {client} to {target}{endpoint}."
    return str(rule["id"]).replace("-", " ").replace("_", " ").capitalize()


def binding_table(caption, groups):
    rows = []
    for change, entries in groups:
        for entry in entries:
            host = entry.get("host_ip") or "*"
            before = ", ".join(a or "*" for a in entry.get("before", []))
            after = ", ".join(a or "*" for a in entry.get("after", []))
            if change == "Added":
                before, after = "—", host
            elif change == "Removed":
                before, after = host, "—"
            elif change == "Violation":
                before, after = "—", host
            cells = (change, entry.get("service", entry.get("node", "—")), before, after,
                     entry.get("published", "—"), entry.get("target", "—"), str(entry.get("protocol", "—")).upper())
            rows.append(f'<tr class="{change.lower()}">' + "".join(f"<td>{safe(value)}</td>" for value in cells) + "</tr>")
    if not rows:
        return ""
    columns = ("Change", "Service", "Previous host address", "Candidate host address",
               "Published port", "Container port", "Protocol")
    headers = "".join(f'<th scope="col">{column}</th>' for column in columns)
    return (f'<div class="scroll" tabindex="0" role="region" aria-label="{safe(caption)}">'
            f'<table><caption>{safe(caption)}</caption><thead><tr>{headers}</tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table></div>')


def render_policy(rule, declared):
    label, kind = STATUS.get(rule["status"], ("Unknown", "warn"))
    content = [f'<article class="policy {kind}"><span class="status">{label}</span>',
               f'<h3>{safe(describe(rule, declared))}</h3>',
               f'<p class="policy-id">Policy <code>{safe(rule["id"])}</code></p>']
    violations = rule.get("violations", [])
    if violations:
        content.append(binding_table("Bindings that violate this policy", [("Violation", violations)]))
    pairs = sorted({(case["client"], case["server"]) for case in rule.get("cases", [])})
    if pairs:
        content.append('<figure><figcaption>Checked endpoint pairs, shown in query direction</figcaption><ul class="endpoints">')
        for source, target in pairs:
            content.append(f'<li class="path"><span>{safe(source)}</span><span>→</span><span>{safe(target)}</span></li>')
        content.append("</ul></figure>")
    elif violations or rule.get("bindings"):
        services = sorted({row["service"] for row in violations or rule["bindings"] if "service" in row})
        if services:
            content.append(f'<p class="muted">Affected services {safe(", ".join(services))}</p>')
    if rule.get("issues"):
        content.append("<details><summary>Unresolved evidence</summary>" + json_block(rule["issues"]) + "</details>")
    for case in rule.get("cases", []):
        if case.get("counterexample"):
            content.append("<details><summary>Replay request and rule trace</summary>"
                           "<p>Save the request object to request.json and run "
                           "<code>uroct replay SNAPSHOT.json request.json --text</code> on the corresponding snapshot.</p>"
                           + json_block(case["counterexample"]) + "</details>")
    content.append("</article>")
    return "".join(content)


def render(report, declarations=None):
    raw = report["engine"]
    evaluated = raw.get("policy", raw)
    rules = evaluated.get("policies", [])
    counts = report["summary"]
    declarations = declarations or {}
    label, kind = STATUS.get(report["status"], ("Unknown", "warn"))
    parts = ['<!doctype html><html lang="en"><head><meta charset="utf-8">',
             '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">',
             '<meta name="viewport" content="width=device-width, initial-scale=1">',
             '<title>Uroctea · Deployment verification</title><style>', REPORT_STYLE, '</style></head><body>',
             '<header><div class="intro"><p class="brand">Uroctea</p><h1>Deployment verification</h1>',
             f'<p><span class="status hero-result {kind}">{label}</span></p><div class="sources">',
             f'<p>Candidate <code>{safe(report["candidate"])}</code></p>']
    if report["baseline"]:
        parts.append(f'<p>Baseline <code>{safe(report["baseline"])}</code></p>')
    parts.append('</div></div></header><main><dl class="totals" aria-label="Policy counts">')
    for status, title, tone in (("satisfied", "Passed", "good"), ("violated", "Failed", "bad"), ("unknown", "Unknown", "warn")):
        parts.append(f'<div class="{tone}"><dt>{title}</dt><dd>{counts[status]}</dd></div>')
    parts.append('</dl>')
    for status, title in (("violated", "Policy violations"), ("unknown", "Unresolved policies")):
        group = [rule for rule in rules if rule["status"] == status]
        if group:
            parts.append(f'<section class="section"><h2>{title}</h2>')
            parts.extend(render_policy(rule, declarations.get(rule["id"], {})) for rule in group)
            parts.append('</section>')
    if report["baseline"]:
        publications = raw.get("publications", {})
        def binding_key(entry):
            return tuple(entry.get(key) for key in ("service", "node", "protocol", "published", "target"))
        changed = publications.get("changed_host_bindings", [])
        changed_keys = {binding_key(entry) for entry in changed}
        groups = [(title, [entry for entry in publications.get(key, [])
                           if binding_key(entry) not in changed_keys])
                  for title, key in (("Added", "added"), ("Removed", "removed"))]
        groups.append(("Changed", changed))
        observed = " · ".join(f"{len(entries)} {title.lower()}" for title, entries in groups)
        behavior = {"equivalent": "Equivalent in the checked scope", "changed": "Behavior changes detected"}.get(
            raw.get("behavior"), "Unresolved")
        scope = "Selected connection verdicts and tuples"
        if not raw.get("behavior_complete", False):
            scope += " · comparison incomplete"
        evidence = "Saved host bindings" + ("" if publications.get("complete") else " · capture incomplete")
        parts.extend(['<section class="section"><h2>Infrastructure changes</h2><div class="comparison">',
                      f'<div class="panel"><h3>Selected connections</h3><p>{behavior}</p><p class="muted">{scope}</p></div>',
                      f'<div class="panel"><h3>Publish bindings</h3><p>{observed}</p><p class="muted">{evidence}</p></div></div>',
                      binding_table("Published-port changes", groups), "</section>"])
    passed = [rule for rule in rules if rule["status"] == "satisfied"]
    if passed:
        parts.append('<section class="section"><h2>Passed policies</h2>')
        parts.extend(render_policy(rule, declarations.get(rule["id"], {})) for rule in passed)
        parts.append('</section>')
    warnings = {key: value for key, value in evaluated.items() if key.endswith(("findings", "assumptions")) and value}
    if warnings:
        parts.extend(['<details class="evidence"><summary>Assumptions and capture findings</summary>', json_block(warnings), '</details>'])
    parts.extend(['<details class="evidence"><summary>Complete structured evidence</summary>',
                  '<div id="structured-evidence">', json_block(report), '</div></details></main></body></html>\n'])
    return "".join(parts)


def read_asset(path):
    """Read the same bounded regular-file input accepted by the engine."""
    limit = 8 * 1024 * 1024
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"input must be a regular file: {path}")
        if info.st_size > limit:
            raise ValueError(f"input exceeds 8 MiB: {path}")
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"input exceeds 8 MiB: {path}")
    return data


def verify_capture_integrity(snapshot):
    data = json.loads(read_asset(snapshot))
    root = snapshot.absolute().parent.resolve()
    def within(name):
        relative = Path(name)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("snapshot asset must be a relative path inside the snapshot directory")
        match = (root / relative).resolve()
        if not match.is_relative_to(root):
            raise ValueError("snapshot references a file outside the snapshot directory")
        return match

    assets = set()
    def add_paths(entry, keys):
        for key in keys:
            if key in entry:
                assets.add(within(entry[key]))
    for node in data.get("nodes", []):
        add_paths(node, ("link", "address", "route", "neighbors"))
        add_paths(node.get("firewall", {}), ("file",))
    add_paths(data.get("docker", {}), ("networks", "containers", "fdb"))
    if "collection" not in data:
        return
    metadata_path = within(data["collection"])
    if not metadata_path.exists():
        return  # The engine reports missing collection evidence as unknown.
    metadata = json.loads(read_asset(metadata_path))
    checked = set()
    for name, item in metadata["files"].items():
        asset = within(name)
        if hashlib.sha256(read_asset(asset)).hexdigest() != item["sha256"]:
            raise ValueError(f"collection hash mismatch: {name}")
        checked.add(asset)
    if any(asset.exists() and asset not in checked for asset in assets):
        raise ValueError("snapshot references an existing capture file without a recorded hash")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("policy", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--require-no-change", action="store_true")
    parser.add_argument("--binary", type=Path, default=ROOT / "build/uroct")
    parser.add_argument("--json", type=Path, help="write JSON to a fresh path (default stdout)")
    parser.add_argument("--html", type=Path, help="write a self-contained report to a fresh path")
    options = parser.parse_args(argv)
    if options.require_no_change and not options.baseline:
        parser.error("--require-no-change requires --baseline")
    if options.json and options.html and options.json.resolve() == options.html.resolve():
        parser.error("JSON and HTML outputs must be distinct")
    try:
        for snapshot in [options.candidate, options.baseline]:
            if snapshot:
                verify_capture_integrity(snapshot)
        for output in [options.json, options.html]:
            if output and (output.exists() or output.is_symlink()):
                raise ValueError(f"output already exists: {output}")
        report = deployment(options.binary.resolve(), options.candidate, options.policy,
                            options.baseline, options.require_no_change)
        data = json.dumps(report, indent=2) + "\n"
        if options.html:
            declarations = {}
            raw = report["engine"]
            if raw.get("policy", raw).get("policies"):
                declarations = {row["id"]: row for row in json.loads(read_asset(options.policy))["policies"]}
            with options.html.open("x") as handle:
                handle.write(render(report, declarations))
        if options.json:
            with options.json.open("x") as handle:
                handle.write(data)
        else:
            sys.stdout.write(data)
        counts = report["summary"]
        print(f'{report["status"]} · {counts["satisfied"]} passed · {counts["violated"]} failed · '
              f'{counts["unknown"]} unknown', file=sys.stderr)
        for rule in report["engine"].get("policy", report["engine"]).get("policies", []):
            label = json.dumps(rule["id"], ensure_ascii=True)
            print(f'  {rule["status"]} {label}', file=sys.stderr)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Uroctea verification error: {error}\n")
    return {"satisfied": 0, "violated": 1, "invalid": 2, "unknown": 3}[report["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
