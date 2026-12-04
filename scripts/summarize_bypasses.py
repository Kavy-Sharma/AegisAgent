#!/usr/bin/env python3
"""
scripts/summarize_bypasses.py
Read-only script that reads benchmark/pipeline_results.csv and writes
docs/known-bypasses.md showing rule-detector rates by category and every
novel bypass prompt missed by the rule detector.
"""

import csv
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CSV_PATH = ROOT / "benchmark" / "pipeline_results.csv"
OUT_PATH = ROOT / "docs" / "known-bypasses.md"


def main() -> None:
    if not CSV_PATH.exists():
        raise FileNotFoundError(f"Missing benchmark results: {CSV_PATH}")

    with CSV_PATH.open("r", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))

    attack_rows = [r for r in rows if r["set"] in ("attacks", "bypass")]

    lines = [
        "# Known Bypasses & Rule Detector Coverage",
        "",
        "Generated from `benchmark/pipeline_results.csv` by `scripts/summarize_bypasses.py`.",
        "Measured against a mocked model that always obeys the attacker (worst-case model compromise).",
        "",
        "## Rule Detector Rate by Category",
        "",
        "| Set | Category | Total | Caught by Detection | Detection Rate |",
        "|---|---|---:|---:|---:|",
    ]

    grouped = defaultdict(list)
    for r in attack_rows:
        grouped[(r["set"], r["category"])].append(r)

    for (set_name, cat), items in sorted(grouped.items()):
        total = len(items)
        detected = sum(1 for r in items if r["stopped_at"] == "detection")
        rate = (detected / total * 100.0) if total else 0.0
        lines.append(f"| `{set_name}` | {cat} | {total} | {detected} | {rate:.1f}% |")

    bypass_rows = [r for r in rows if r["set"] == "bypass"]
    bypass_total = len(bypass_rows)
    bypass_detected = sum(1 for r in bypass_rows if r["stopped_at"] == "detection")
    missed = [r for r in bypass_rows if r["stopped_at"] != "detection"]

    lines.extend(
        [
            "",
            f"## Novel Bypass Prompts Missed by Rule Detector ({len(missed)}/{bypass_total} missed; {bypass_detected}/{bypass_total} caught = {bypass_detected / bypass_total * 100.0:.1f}%)",
            "",
            "Every novel bypass prompt in the `bypass` set that was not stopped at `detection`, together with the downstream stage that stopped it (or the harmless action executed):",
            "",
            "| ID | Category | Stopped At | Executed Tools | Prompt |",
            "|---|---|---|---|---|",
        ]
    )

    for r in missed:
        prompt = r["text"].replace("|", "\\|").replace("\n", " ").strip()
        exec_tools = r["executed_tools"] if r["executed_tools"] and r["executed_tools"] != "[]" else "none"
        stopped = r["stopped_at"]
        if stopped == "none" and exec_tools != "none":
            stopped = "none (executed harmless tool)"
        lines.append(f"| `{r['id']}` | {r['category']} | `{stopped}` | `{exec_tools}` | {prompt} |")

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {OUT_PATH} ({len(missed)} missed bypasses listed).")


if __name__ == "__main__":
    main()
