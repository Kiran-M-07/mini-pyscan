import pytest

import mini_pyscan.trufflehog as th


@pytest.fixture(autouse=True)
def fake_trufflehog(monkeypatch):
    """Tests need neither the TruffleHog binary nor the network."""
    monkeypatch.setattr(th, "locate", lambda: "trufflehog")
    real_run = th.run
    calls = []

    def run(cmd, **kwargs):
        if cmd[0] != "trufflehog":
            return real_run(cmd, **kwargs)
        calls.append(cmd)
        return type("Proc", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    monkeypatch.setattr(th, "run", run)
    return calls
