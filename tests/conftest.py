"""Keep every test away from the real ~/.hellobp and the real macOS Keychain."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "skills" / "hellobp2" / "scripts"))
import pytest


@pytest.fixture(autouse=True)
def _isolated_state(tmp_path, monkeypatch):
    monkeypatch.setenv("HELLOBP_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("HELLOBP_CF_STORE", "file")
    monkeypatch.setenv("HELLOBP_VERIFIED_DIR", str(tmp_path / "verified-home"))
    monkeypatch.delenv("HELLOBP_CF_PROFILE", raising=False)


@pytest.fixture(autouse=True)
def _not_the_connector(monkeypatch):
    """Each test starts as a plain CLI process; an MCP Server marks itself."""
    from bpctl import guard
    monkeypatch.setattr(guard, "_connector_process", False)
