"""Check 2: SQL built from strings, using Bandit rule B608."""
import json
import sys
from pathlib import Path

from .common import Finding, Result, batches, run, walk_files

FIX = "pass values as query parameters"


def check(root):
    result = Result("SQL built from strings")
    files = [str(f) for f in walk_files(root) if f.suffix == ".py"]
    suppressed = 0
    for batch in batches(files):
        proc = run([sys.executable, "-m", "bandit", "-q", "-f", "json", "-t", "B608", *batch])
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError:
            result.errors.append(f"Bandit failed (exit {proc.returncode})")
            continue
        for item in data.get("errors", []):
            result.errors.append(f"Could not parse {item.get('filename')}: {item.get('reason')}")
        for item in data.get("results", []):
            result.findings.append(
                Finding("medium", "B608", Path(item["filename"]), item["line_number"], FIX))
        totals = data.get("metrics", {}).get("_totals", {})
        suppressed += totals.get("nosec", 0) + totals.get("skipped_tests", 0)
    if suppressed:
        result.notes.append(f"{suppressed} finding(s) or line(s) suppressed with # nosec")
    result.notes.append(f"{len(files)} Python file(s) scanned")
    return result
