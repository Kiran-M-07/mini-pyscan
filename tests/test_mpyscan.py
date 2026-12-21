import secrets
import string
import subprocess

from mini_pyscan.cli import main
from mini_pyscan.ignore_files import docker_excluded


def fake_token():
    # Built at run time so that no secret is ever stored in this repo.
    return "ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))


def fake_key():
    head = "-----BEGIN " + "RSA PRIVATE KEY-----"
    return head + "\n" + secrets.token_hex(64) + "\n"


def git(folder, *args):
    subprocess.run(["git", "-C", str(folder), "-c", "user.email=t@example.com",
                    "-c", "user.name=t", *args], check=True, capture_output=True)


def test_docker_matching_differs_from_git():
    assert not docker_excluded("app/.env", [".env"])
    assert docker_excluded("app/.env", ["**/.env"])
    assert not docker_excluded(".env", ["**/.env", "!.env"])
    assert docker_excluded("certs/a.pem", ["certs"])


def test_clean_folder_passes(tmp_path):
    (tmp_path / "app.py").write_text("print('hello')\n")
    assert main(["--folder", str(tmp_path)]) == 0


def test_partial_finds_leaks_and_masks_them(tmp_path, capsys):
    token = fake_token()
    (tmp_path / "settings.py").write_text(f'GITHUB_TOKEN = "{token}"\n')
    (tmp_path / "server.pem").write_text(fake_key())
    assert main(["--folder", str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "settings.py:1" in out and "private-key" in out
    assert token not in out


def test_ignored_env_does_not_block_but_tracked_does(tmp_path):
    git(tmp_path, "init", "-q")
    (tmp_path / ".gitignore").write_text(".env\n")
    (tmp_path / ".env").write_text(f"TOKEN={fake_token()}\n")
    assert main(["--folder", str(tmp_path)]) == 0
    git(tmp_path, "add", "-f", ".env")
    assert main(["--folder", str(tmp_path)]) == 1


def test_full_finds_sql(tmp_path, capsys):
    (tmp_path / "db.py").write_text(
        "def q(cur, uid):\n"
        "    cur.execute(f'SELECT * FROM users WHERE id = {uid}')\n"
        "    cur.execute('SELECT * FROM users WHERE id = {}'.format(uid))\n"
        "    cur.execute('SELECT * FROM users WHERE id = %s' % uid)\n"
        "    cur.execute('SELECT * FROM users WHERE id = ' + uid)\n"
        "    cur.execute('SELECT * FROM users WHERE id = %s', (uid,))\n")
    main(["--type", "full", "--folder", str(tmp_path)])
    out = capsys.readouterr().out
    for line in (2, 3, 4, 5):
        assert f"db.py:{line}" in out
    assert "db.py:6" not in out


def test_trufflehog_reports_only_verified(tmp_path, fake_trufflehog):
    assert main(["--type", "full", "--folder", str(tmp_path)]) == 0
    assert "--results=verified" in fake_trufflehog[0]


def test_offline_full_scan_is_incomplete(tmp_path):
    assert main(["--type", "full", "--offline", "--folder", str(tmp_path)]) == 2


def test_missing_trufflehog_stops_the_scan(tmp_path, monkeypatch):
    import mini_pyscan.trufflehog as th

    def missing():
        raise RuntimeError("missing")

    monkeypatch.setattr(th, "locate", missing)
    assert main(["--folder", str(tmp_path)]) == 2
