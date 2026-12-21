"""Check 3: TruffleHog on the files on disk and on git history."""
import json
import shutil
import tempfile
from pathlib import Path

from .common import SKIP_DIRS, Finding, Result, git, run

INSTALL = ("TruffleHog 3.x is required. Install it (macOS: brew install trufflehog), "
           "see https://github.com/trufflesecurity/trufflehog")


def locate():
    found = shutil.which("trufflehog")
    if found:
        proc = run([found, "--version", "--no-update"], timeout=60)
        if "trufflehog 3." in proc.stdout + proc.stderr:
            return found
    raise RuntimeError(INSTALL)


def _scan(binary, args, base, result):
    proc = run([binary, *args, "--results=verified", "--json", "--no-update", "--fail"], timeout=3600)
    if proc.returncode not in (0, 183):
        result.errors.append(f"TruffleHog {args[0]} scan failed (exit {proc.returncode})")
    count = 0
    for line in proc.stdout.splitlines():
        try:
            item = json.loads(line)
            data = next(iter(item["SourceMetadata"]["Data"].values()))
        except (json.JSONDecodeError, KeyError, StopIteration, TypeError):
            continue
        # Only location fields are read. The raw secret fields are never touched.
        path = Path(data.get("file", ""))
        result.findings.append(Finding(
            "high", item.get("DetectorName", "secret"), path if path.is_absolute() else base / path,
            data.get("line", 0), note="verified live", commit=data.get("commit", "")[:10]))
        count += 1
    if proc.returncode == 183 and not count:
        result.errors.append("TruffleHog reported results that could not be read")


def check(root, repos, offline):
    result = Result("TruffleHog")
    if offline:
        result.errors.append("Verification needs the network, so TruffleHog cannot run with --offline")
        return result
    binary = locate()
    with tempfile.TemporaryDirectory() as tmp:
        exclude = Path(tmp) / "exclude.txt"
        names = "|".join(n.replace(".", r"\.") for n in sorted(SKIP_DIRS))
        exclude.write_text(rf"[/\\]({names})[/\\]" + "\n", "utf-8")
        _scan(binary, ["filesystem", str(root), "--exclude-paths", str(exclude)], root, result)
    for repo in repos:
        if git(repo, "rev-parse", "--verify", "-q", "HEAD").returncode != 0:
            result.notes.append(f"{repo.name}: no commits, history not scanned")
            continue
        if git(repo, "rev-parse", "--is-shallow-repository").stdout.strip() == "true":
            result.notes.append(f"{repo.name}: shallow clone, older history is missing")
        _scan(binary, ["git", "file://" + repo.as_posix()], repo, result)
    if not repos:
        result.notes.append("No git repo found, so no history was scanned")
    result.notes.append("Only secrets confirmed as live are reported")
    return result
