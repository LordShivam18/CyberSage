from __future__ import annotations

import argparse
import json
import platform
import re
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from typing import Any

SUITES = ("root", "portable", "guardian")
PREFIXES = {"root": "tests/", "portable": "portable/tests/", "guardian": "guardian/tests/"}


def write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def suite_for(node_id: str) -> str | None:
    path = node_id.split("::", 1)[0].replace("\\", "/")
    return next((name for name, prefix in PREFIXES.items() if path.startswith(prefix)), None)


def collect(args: argparse.Namespace) -> None:
    output = Path(args.output_dir)
    output.mkdir(parents=True, exist_ok=True)
    lines = Path(args.nodeids).read_text(encoding="utf-8", errors="replace").splitlines()
    ids = [line.strip() for line in lines if "::" in line]
    seen: set[str] = set()
    duplicates: list[str] = []
    suites: dict[str, Any] = {}
    for name in SUITES:
        selected = [node_id for node_id in ids if suite_for(node_id) == name]
        files: Counter[str] = Counter()
        unique: list[str] = []
        for node_id in selected:
            if node_id in seen:
                duplicates.append(node_id)
            else:
                unique.append(node_id)
                seen.add(node_id)
        files = Counter(node_id.split("::", 1)[0].replace("\\", "/") for node_id in unique)
        suites[name] = {"unique_collected": len(unique), "node_ids": unique, "per_file": dict(sorted(files.items()))}
    write_json(output / "collection.json", {
        "commit_sha": args.commit, "collection_exit_code": args.exit_code,
        "collection_database_url": args.database_url, "unique_collected_tests": len(seen),
        "duplicate_node_ids": duplicates, "per_suite": suites,
    })
    (output / "unique-node-ids.txt").write_text(
        "".join(f"{node_id}\n" for node_id in dict.fromkeys(ids) if node_id in seen), encoding="utf-8"
    )


def junit_cases(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    root = ET.parse(path).getroot()
    cases: list[dict[str, Any]] = []
    for item in (node for node in root.iter() if node.tag.rsplit("}", 1)[-1] == "testcase"):
        children = list(item)
        failures = [node for node in children if node.tag.rsplit("}", 1)[-1] == "failure"]
        errors = [node for node in children if node.tag.rsplit("}", 1)[-1] == "error"]
        skipped = [node for node in children if node.tag.rsplit("}", 1)[-1] == "skipped"]
        details = "\n\n".join(
            f"{node.tag.upper()}: {node.attrib.get('message', '')}\n{node.text or ''}"
            for node in failures + errors
        )
        output = "\n".join(
            node.text or "" for node in children
            if node.tag.rsplit("}", 1)[-1] in {"system-out", "system-err"}
        )
        cases.append({
            "name": item.attrib.get("name", ""), "classname": item.attrib.get("classname", ""),
            "failed": bool(failures), "errored": bool(errors), "skipped": bool(skipped),
            "timed_out": bool(re.search(r"timeout|timed out", details + "\n" + output, re.I)),
            "details": details,
        })
    return cases


def slowest(path: Path) -> list[str]:
    if not path.is_file():
        return []
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    for index, line in enumerate(lines):
        if "slowest" in line.lower() and "duration" in line.lower():
            return [value.strip() for value in lines[index + 1:] if re.match(r"^\s*\d+(?:\.\d+)?s\s+", value)][:20]
    return []


def summarize_suite(output: Path, name: str, db_url: str, commit: str) -> dict[str, Any]:
    junit_path = output / f"{name}.junit.xml"
    cases = junit_cases(junit_path)
    collection_path = output / "collection.json"
    collection = json.loads(collection_path.read_text(encoding="utf-8")) if collection_path.exists() else {}
    collected = collection.get("per_suite", {}).get(name, {}).get("unique_collected", 0)
    try:
        exit_code = int((output / f"{name}.exit-code").read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        exit_code = None
    failed = [case for case in cases if case["failed"]]
    errors = [case for case in cases if case["errored"]]
    skipped = [case for case in cases if case["skipped"]]
    timeouts = [case for case in cases if case["timed_out"]]
    log_path = output / f"{name}.log"
    if not timeouts and log_path.is_file():
        log_text = log_path.read_text(encoding="utf-8", errors="replace")
        if re.search(r"Timeout\s*\(>.*pytest_timeout|pytest_timeout.*timeout|test timed out", log_text, re.I):
            timeouts = [{"timed_out": True}]
    executed = len(cases) - len(skipped)
    if exit_code is None or not junit_path.is_file() or len(cases) < collected:
        status = "incomplete"
    elif exit_code or failed or errors or timeouts:
        status = "failed"
    else:
        status = "passed"
    traces = [
        f"{case['classname']}::{case['name']}\n{case['details'] or '(See full console log.)'}"
        for case in failed + errors
    ]
    (output / f"{name}.failure-tracebacks.txt").write_text(
        "\n\n".join(traces) + ("\n" if traces else ""), encoding="utf-8"
    )
    return {
        "status": status, "commit_sha": commit, "database_url": db_url,
        "unique_collected": collected, "junit_reported_testcases": len(cases),
        "executed_testcases_including_failures": executed,
        "passed": max(0, len(cases) - len(failed) - len(errors) - len(skipped)),
        "failed": len(failed), "errored": len(errors), "skipped": len(skipped),
        "timed_out": len(timeouts), "unverified": max(0, collected - executed),
        "pytest_exit_code": exit_code, "slowest_tests": slowest(output / f"{name}.log"),
        "failure_testcases": [
            {"test": f"{case['classname']}::{case['name']}", "timeout": case["timed_out"], "details": case["details"]}
            for case in failed + errors
        ],
    }


def summarize(args: argparse.Namespace) -> None:
    output = Path(args.output_dir)
    output.mkdir(parents=True, exist_ok=True)
    db_urls = {"root": args.root_db, "portable": args.portable_db, "guardian": args.guardian_db}
    suites = {name: summarize_suite(output, name, db_urls[name], args.commit) for name in SUITES}
    collection_path = output / "collection.json"
    collection = json.loads(collection_path.read_text(encoding="utf-8")) if collection_path.exists() else {}
    frontend_path = output / "frontend-status.json"
    frontend = json.loads(frontend_path.read_text(encoding="utf-8")) if frontend_path.exists() else {
        "status": "not-run", "reason": "No tracked frontend Jest test files were found."
    }
    keys = (
        "unique_collected", "junit_reported_testcases", "executed_testcases_including_failures",
        "passed", "failed", "errored", "skipped", "timed_out", "unverified",
    )
    totals = {key: sum(value[key] for value in suites.values()) for key in keys}
    if collection.get("collection_exit_code") == 0 and all(value["status"] == "passed" for value in suites.values()) and not collection.get("duplicate_node_ids"):
        status = "passed"
    elif any(value["status"] == "failed" for value in suites.values()):
        status = "failed"
    else:
        status = "incomplete"
    report = {
        "status": status, "commit_sha": args.commit, "runner_os": platform.platform(),
        "python_version": platform.python_version(), "collection": collection, "totals": totals,
        "g0_executions_per_suite": {name: int((output / f"{name}.log").is_file()) for name in SUITES},
        "suites": suites, "frontend_jest": frontend,
        "network_isolation_claimed": False, "external_threat_intelligence_enabled": False,
    }
    write_json(output / "g0-summary.json", report)
    lines = [
        "# Guardian G0 regression summary", "", f"- Status: **{status.upper()}**",
        f"- Tested commit: {args.commit}", f"- Runner: {platform.platform()}",
        f"- Python: {platform.python_version()}",
        f"- Unique collected Python tests: **{totals['unique_collected']}**",
        f"- Reported test executions: **{totals['junit_reported_testcases']}** (one execution per suite in G0)",
        f"- Passed: {totals['passed']}; failed: {totals['failed']}; errored: {totals['errored']}; skipped: {totals['skipped']}; timed out: {totals['timed_out']}; unverified: {totals['unverified']}",
        "- External threat-intelligence providers: disabled by workflow configuration.",
        "- Network egress: not claimed to be blocked; this is not a network-isolation test.", "",
        "| Suite | Status | Unique collected | Reported | Passed | Failed | Errors | Skipped | Timed out | Unverified | Database URL |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for name, value in suites.items():
        lines.append(
            f"| {name} | {value['status']} | {value['unique_collected']} | {value['junit_reported_testcases']} | {value['passed']} | {value['failed']} | {value['errored']} | {value['skipped']} | {value['timed_out']} | {value['unverified']} | {value['database_url']} |"
        )
    lines.extend(["", f"- Frontend Jest: **{frontend.get('status', 'not-run')}** — {frontend.get('reason', '')}", ""])
    (output / "summary.md").write_text("\n".join(lines), encoding="utf-8")
    if status != "passed":
        raise SystemExit(1)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate machine-readable Guardian G0 test reports.")
    commands = parser.add_subparsers(dest="command", required=True)
    collect_parser = commands.add_parser("collect")
    collect_parser.add_argument("--nodeids", required=True)
    collect_parser.add_argument("--output-dir", required=True)
    collect_parser.add_argument("--commit", required=True)
    collect_parser.add_argument("--database-url", required=True)
    collect_parser.add_argument("--exit-code", required=True, type=int)
    collect_parser.set_defaults(run=collect)
    summary_parser = commands.add_parser("summarize")
    summary_parser.add_argument("--output-dir", required=True)
    summary_parser.add_argument("--commit", required=True)
    summary_parser.add_argument("--root-db", required=True)
    summary_parser.add_argument("--portable-db", required=True)
    summary_parser.add_argument("--guardian-db", required=True)
    summary_parser.set_defaults(run=summarize)
    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()