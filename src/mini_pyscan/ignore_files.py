"""Check 1: secret files, .gitignore and .dockerignore."""
import fnmatch
import re

import yaml

from .common import Finding, Result, git, owner, walk_files

RISKY = [".env", ".env.*", "*.env", "*.pem", "*.key", "*.p12", "*.pfx", "id_rsa", "id_ed25519",
         "credentials.json", ".npmrc", ".pypirc", ".netrc", "*.tfstate", "kubeconfig"]
TEMPLATES = (".example", ".sample", ".template", ".dist")
DOCKER_SECRET = re.compile(
    r"^\s*(ARG|ENV)\s+\w*(PASSWORD|SECRET|TOKEN|API_?KEY|PRIVATE_KEY)\w*(\s*=\s*|\s+)(?![\"']?\$)[^\s\"']*[^\s]",
    re.I)
COPY_ALL = re.compile(r"^\s*(COPY|ADD)\s+(--\S+\s+)*\.\s", re.I)


def is_risky(name):
    name = name.lower()
    return not name.endswith(TEMPLATES) and any(fnmatch.fnmatchcase(name, p) for p in RISKY)


def _regex(pattern):
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out, i = out + "(?:.*/)?", i + 3
        elif pattern.startswith("**", i):
            out, i = out + ".*", i + 2
        elif pattern[i] == "*":
            out, i = out + "[^/]*", i + 1
        elif pattern[i] == "?":
            out, i = out + "[^/]", i + 1
        elif pattern[i] == "[" and "]" in pattern[i + 2:]:
            end = pattern.index("]", i + 2)
            out, i = out + pattern[i:end + 1], end + 1
        else:
            out, i = out + re.escape(pattern[i]), i + 1
    return re.compile(out)


def docker_excluded(relpath, lines):
    """Docker matching: patterns start at the context root and the last match wins."""
    parts = relpath.split("/")
    prefixes = ["/".join(parts[:i]) for i in range(1, len(parts) + 1)]
    excluded = False
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        negate = line.startswith("!")
        rx = _regex(line.lstrip("!").strip().strip("/").removeprefix("./"))
        if any(rx.fullmatch(p) for p in prefixes):
            excluded = not negate
    return excluded


def build_targets(files, result):
    """Map each Dockerfile to its build contexts (compose files, else its own folder)."""
    targets = {}
    for path in files:
        if fnmatch.fnmatchcase(path.name, "*compose*.y*ml"):
            try:
                services = (yaml.safe_load(path.read_text("utf-8")) or {}).get("services") or {}
                for service in services.values():
                    build = (service or {}).get("build")
                    if not build:
                        continue
                    if isinstance(build, str):
                        build = {"context": build}
                    context = (path.parent / build.get("context", ".")).resolve()
                    dockerfile = (context / build.get("dockerfile", "Dockerfile")).resolve()
                    targets.setdefault(dockerfile, set()).add(context)
            except (yaml.YAMLError, AttributeError, TypeError, UnicodeDecodeError, OSError):
                result.notes.append(f"Could not read build contexts from {path.name}")
    for path in files:
        name = path.name
        if not name.endswith(".dockerignore") and (
                name == "Dockerfile" or name.startswith("Dockerfile.") or name.endswith(".Dockerfile")):
            targets.setdefault(path, {path.parent})
    return {d: c for d, c in targets.items() if d.is_file()}


def check(root, repos):
    """Return the result and the set of risky files that are safely ignored."""
    result, safe = Result("Secret files and ignore rules"), set()
    files = list(walk_files(root))
    risky = [f for f in files if is_risky(f.name)]
    exposed = set()

    for dockerfile, contexts in build_targets(files, result).items():
        for context in contexts:
            ignore = dockerfile.with_name(dockerfile.name + ".dockerignore")
            if not ignore.is_file():
                ignore = context / ".dockerignore"
            lines = ignore.read_text("utf-8", "replace").splitlines() if ignore.is_file() else []
            if not ignore.is_file():
                result.findings.append(Finding("low", "no-dockerignore", dockerfile))
            elif not docker_excluded(".env", lines):
                result.findings.append(Finding("low", "dockerignore-misses-env", ignore))
            inside = [f for f in risky if f.is_relative_to(context)
                      and not docker_excluded(f.relative_to(context).as_posix(), lines)]
            exposed.update(inside)
            text = dockerfile.read_text("utf-8", "replace").splitlines()
            for number, line in enumerate(text, 1):
                if DOCKER_SECRET.search(line):
                    result.findings.append(Finding("high", "secret-in-ARG-or-ENV", dockerfile, number))
                if inside and COPY_ALL.search(line):
                    result.findings.append(Finding("medium", "copies-secret-files", dockerfile, number))

    for repo in repos:
        if git(repo, "check-ignore", "-q", "--no-index", ".env").returncode == 1:
            result.findings.append(Finding("low", "gitignore-misses-env", repo / ".gitignore"))

    for path in risky:
        repo = owner(path, repos)
        tracked = ignored = False
        if repo:
            rel = path.relative_to(repo).as_posix()
            listed = git(repo, "--literal-pathspecs", "ls-files", "--", rel)
            if listed.returncode != 0:
                result.errors.append(f"git ls-files failed in {repo.name}: {listed.stderr.strip()}")
                continue
            tracked = bool(listed.stdout.strip())
            ignored = git(repo, "check-ignore", "-q", "--", rel).returncode == 0
        if tracked:
            result.findings.append(Finding("high", "secret-file-tracked", path, note="git rm --cached, then rotate"))
        if path in exposed:
            result.findings.append(Finding("high", "secret-file-in-docker-context", path))
        if not tracked and path not in exposed:
            if ignored:
                safe.add(path)
                result.findings.append(Finding("info", "secret-file-ignored", path))
            else:
                result.findings.append(Finding("medium", "secret-file-not-ignored", path))
    return result, safe
