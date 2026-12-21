"""Shared types, safe subprocess calls and file discovery."""
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox",
             ".mypy_cache", ".pytest_cache", ".ruff_cache"}
SEVERITIES = ["info", "low", "medium", "high"]


@dataclass(frozen=True)
class Finding:
    severity: str
    rule: str
    path: Path
    line: int = 0
    note: str = ""
    commit: str = ""


@dataclass
class Result:
    name: str
    findings: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    notes: list = field(default_factory=list)


def clean_env(**extra):
    # Git hooks export GIT_DIR, GIT_INDEX_FILE and so on. They must not leak into child git calls.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") and k != "SKIP"}
    return {**env, **extra}


def run(cmd, cwd=None, env=None, stdin=None, timeout=900):
    """Run a command without a shell. Output stays in memory."""
    return subprocess.run(cmd, cwd=cwd, env=env or clean_env(), input=stdin, capture_output=True,
                          encoding="utf-8", errors="replace", timeout=timeout)


def git(repo, *args, stdin=None):
    # core.fsmonitor is disabled because a repo's config could use it to run a program.
    return run(["git", "-c", "core.fsmonitor=false", "-C", str(repo), *args], stdin=stdin)


def walk_files(root):
    for current, dirs, files in os.walk(root):
        here = Path(current)
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not (here / d / "pyvenv.cfg").exists()]
        for name in files:
            path = here / name
            if path.is_file() and not path.is_symlink():
                yield path


def find_repos(root):
    """Repos below root, plus the repo that contains root if there is one."""
    repos = set()
    top = git(root, "rev-parse", "--show-toplevel")
    if top.returncode == 0:
        repos.add(Path(top.stdout.strip()).resolve())
    for current, dirs, files in os.walk(root):
        if ".git" in dirs or ".git" in files:
            repos.add(Path(current))
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
    return sorted(repos)


def owner(path, repos):
    """The deepest repo containing path, or None."""
    matches = [r for r in repos if path.is_relative_to(r)]
    return max(matches, key=lambda r: len(r.parts)) if matches else None


def batches(items, size=50):
    for i in range(0, len(items), size):
        yield items[i:i + size]
