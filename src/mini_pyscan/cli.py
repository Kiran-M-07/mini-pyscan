"""Command line entry point."""
import argparse
import shutil
import sys
from dataclasses import replace
from pathlib import Path

from . import __version__, ignore_files, precommit, sql, trufflehog
from .common import SEVERITIES, Result, find_repos


def parse(argv):
    p = argparse.ArgumentParser(prog="mpyscan", description="Scan a folder for leaks and unsafe SQL.")
    p.add_argument("--type", choices=["partial", "full"], default="partial")
    p.add_argument("--folder", default=".")
    p.add_argument("--fail-on", choices=SEVERITIES[1:], default="medium")
    p.add_argument("--offline", action="store_true", help="never download anything")
    p.add_argument("--use-repo-hooks", action="store_true",
                   help="also run each repo's own pre-commit hooks (runs their code)")
    p.add_argument("--version", action="version", version=f"mini-pyscan {__version__}")
    return p.parse_args(argv)


def guarded(name, function, *args):
    """A check that crashes is reported as an error, never as a pass."""
    try:
        return function(*args)
    except Exception as exc:
        return Result(name, errors=[f"{type(exc).__name__}: {exc}"])


def printable(text):
    """Stop odd file names from sending control codes to the terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def show(result, root):
    findings = sorted(set(result.findings),
                      key=lambda f: (-SEVERITIES.index(f.severity), str(f.path), f.line, f.rule, f.commit))
    status = "ERROR" if result.errors else "FINDINGS" if findings else "PASSED"
    print(f"\n== {result.name}: {status}")
    for f in findings:
        path = f.path.relative_to(root) if f.path.is_relative_to(root) else f.path
        where = f"{path}:{f.line}" if f.line else str(path)
        extra = (f" (commit {f.commit})" if f.commit else "") + (f" - {f.note}" if f.note else "")
        print(printable(f"  [{f.severity.upper():6}] {f.rule}  {where}{extra}"))
    for message in result.errors:
        print(printable(f"  error: {message}"))
    for message in result.notes:
        print(printable(f"  note: {message}"))
    return findings


def main(argv=None):
    args = parse(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    root = Path(args.folder).resolve()
    if not root.is_dir():
        print(f"error: not a folder: {root}", file=sys.stderr)
        return 2
    if not shutil.which("git"):
        print("error: git is required", file=sys.stderr)
        return 2
    try:
        trufflehog.locate()
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    repos = find_repos(root)
    print(f"mini-pyscan {__version__}: {args.type} scan of {root} ({len(repos)} git repo(s))")

    name = "Secret files and ignore rules"
    outcome = guarded(name, ignore_files.check, root, repos)
    first, safe = outcome if isinstance(outcome, tuple) else (outcome, set())
    results = [first]
    if args.type == "full":
        results.append(guarded("SQL built from strings", sql.check, root))
        results.append(guarded("TruffleHog", trufflehog.check, root, repos, args.offline))
    results.append(guarded("Pre-commit leak hooks", precommit.check, root))
    if args.use_repo_hooks:
        results.append(guarded("Repo hooks", precommit.check_repo_hooks, root, repos, args.offline))

    # A secret in a local file that git ignores and Docker excludes is reported but does not block.
    for result in results[1:]:
        result.findings = [replace(f, severity="info", note="local ignored file")
                           if f.path in safe and not f.commit else f for f in result.findings]

    findings = [f for result in results for f in show(result, root)]
    failed = any(result.errors for result in results)
    blocking = sum(SEVERITIES.index(f.severity) >= SEVERITIES.index(args.fail_on) for f in findings)
    print(f"\n{len(findings)} finding(s), {blocking} at or above '{args.fail_on}'.")
    if failed:
        print("RESULT: INCOMPLETE - at least one check did not finish.")
        return 2
    print("RESULT: FAILED - rotate any exposed secret." if blocking else "RESULT: PASSED")
    return 1 if blocking else 0
