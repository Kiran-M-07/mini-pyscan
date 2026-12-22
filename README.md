# mini-pyscan

Local scanner for Python repos. Results are printed to the terminal; no reports or logs are saved.

## Requirements

- Python 3.10+ and git
- TruffleHog 3.x on your PATH (macOS: `brew install trufflehog`)
- pipx (macOS: `brew install pipx`, then `pipx ensurepath`)

## Install

```bash
pipx install "git+https://github.com/Kiran-M-07/mini-pyscan.git"
```

## Use

```bash
cd /path/to/your/project
mpyscan --type partial --folder .   # ignore files + leak hooks
mpyscan --type full --folder .      # adds SQL-string and TruffleHog checks
```

TruffleHog reports only secrets it has verified as live, by sending them to their provider.

## Options

| Option | Default | Purpose |
| --- | --- | --- |
| `--type partial\|full` | `partial` | Which checks run |
| `--folder PATH` | `.` | What to scan |
| `--fail-on low\|medium\|high` | `medium` | Blocking severity |
| `--offline` | off | No downloads; a `full` scan is then incomplete |
| `--use-repo-hooks` | off | Also run the repo's own hooks. This runs their code |

Exit codes: `0` passed, `1` blocking findings, `2` usage error or a check did not finish.

## As a pre-commit hook

```yaml
repos:
  - repo: https://github.com/Kiran-M-07/mini-pyscan
    rev: v0.1.0
    hooks:
      - id: mpyscan
```

## False positives

Add `# pragma: allowlist secret` (detect-secrets), `# trufflehog:ignore` (TruffleHog)
or `# nosec B608` (SQL) to the line.

## Limits

- A pass means these checks found nothing, not that the code is free of secrets.
- TruffleHog hides secrets it cannot verify, such as revoked keys or ones it cannot reach.
- Docker build contexts come from compose files, else the Dockerfile's folder. CI files are not read.
- Jupyter notebooks are not checked for SQL.
- The hooks check skips files over 5 MB.
- The pre-commit hook scans the whole folder, not only staged changes.
