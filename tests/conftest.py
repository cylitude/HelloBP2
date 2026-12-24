"""Keep every test away from the real ~/.hellobp and the real macOS Keychain."""
import pytest


@pytest.fixture(autouse=True)
def _isolated_state(tmp_path, monkeypatch):
    monkeypatch.setenv("HELLOBP_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("HELLOBP_CF_STORE", "file")
    monkeypatch.setenv("HELLOBP_VERIFIED_DIR", str(tmp_path / "verified-home"))
    monkeypatch.delenv("HELLOBP_CF_PROFILE", raising=False)
