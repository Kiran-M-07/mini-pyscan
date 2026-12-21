"""Check 4: leak hooks run through pre-commit on a temporary copy."""
import json
import re
import shlex
import shutil
import sys
import tempfile
from pathlib import Path

from .common import Finding, Result, clean_env, git, run, walk_files

MAX_BYTES = 5 * 1024 * 1024
HOOKS = {
    "private-key": ("pre_commit_hooks.detect_private_key", [],
                    re.compile(r"^Private key found: (?P<file>.+)$", re.M)),
    "aws-credentials": ("pre_commit_hooks.detect_aws_credentials", ["--allow-missing-credentials"],
                        re.compile(r"^AWS secret found in (?P<file>.+?): ", re.M)),
    "detect-secrets": ("detect_secrets.pre_commit_hook", ["--no-verify"],
                       re.compile(r"Secret Type: (?P<kind>.+)\nLocation:\s+(?P<file>.+):(?P<line>\d+)")),
}


def _copy(files, root, target):
    for path in files:
        destination = target / path.relative_to(root)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, destination)
    for args in (["init", "-q"], ["add", "-A", "-f"]):
        proc = git(target, *args)
        if proc.returncode != 0:
            raise RuntimeError(f"git {args[0]} failed: {proc.stderr.strip()}")


def _precommit(work, config, home, *args):
    env = clean_env(PRE_COMMIT_HOME=str(home), PYTHONIOENCODING="utf-8")
    return run([sys.executable, "-m", "pre_commit", "run", *args, "--all-files", "--color", "never",
                "-c", str(config)], cwd=work, env=env)


def check(root):
    result = Result("Pre-commit leak hooks")
    files = []
    for path in walk_files(root):
        if path.stat().st_size > MAX_BYTES:
            result.notes.append(f"Skipped large file: {path.relative_to(root)}")
        else:
            files.append(path)
    if not files:
        return result
    with tempfile.TemporaryDirectory() as tmp:
        work, config = Path(tmp) / "copy", Path(tmp) / "config.yaml"
        work.mkdir()
        _copy(files, root, work)
        python = shlex.quote(Path(sys.executable).as_posix())
        hooks = [{"id": name, "name": name, "language": "system",
                  "entry": " ".join([python, "-m", module, *args])}
                 for name, (module, args, _) in HOOKS.items()]
        config.write_text(json.dumps({"repos": [{"repo": "local", "hooks": hooks}]}), "utf-8")
        for name, (_, _, pattern) in HOOKS.items():
            proc = _precommit(work, config, Path(tmp) / "home", name)
            matches = list(pattern.finditer(proc.stdout.replace("\r", "")))
            # Raw hook output is never printed, because it can contain parts of a secret.
            if proc.returncode != 0 and not matches:
                result.errors.append(f"Hook {name} could not run (exit {proc.returncode})")
            for match in matches:
                found = match.groupdict()
                result.findings.append(Finding(
                    "high", found.get("kind") or name, root / found["file"], int(found.get("line") or 0)))
    return result


def check_repo_hooks(root, repos, offline):
    """Opt-in: run each repo's own hooks. This executes code chosen by that repo."""
    result = Result("Repo's own pre-commit hooks")
    for repo in repos:
        source = repo / ".pre-commit-config.yaml"
        if not source.is_file():
            continue
        if offline:
            result.errors.append(f"{repo.name}: repo hooks may download, so they cannot run with --offline")
            continue
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "copy"
            work.mkdir()
            _copy([f for f in walk_files(repo)], repo, work)
            proc = _precommit(work, work / ".pre-commit-config.yaml", Path(tmp) / "home")
            failed = re.findall(r"^(.+?)\.{3,}.*Failed$", proc.stdout, re.M)
            for hook in failed:
                result.findings.append(Finding("medium", "repo-hook-failed", source, note=hook))
            if proc.returncode != 0 and not failed:
                result.errors.append(f"{repo.name}: repo hooks could not run (exit {proc.returncode})")
    return result
