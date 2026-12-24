"""Probe results are kept per account, so probing a second account never
overwrites (or silently stands in for) the first one's."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "skills" / "hellobp2" / "scripts"))

from bpctl import probe  # noqa: E402
from bpctl.config import Credentials  # noqa: E402


def creds(ak):
    return Credentials(access_key=ak, secret_key="s", region="singapore")


def test_each_account_gets_its_own_file():
    a, b = creds("AKLT-account-one"), creds("AKLT-account-two")
    probe.save({"account": probe.account_id(a), "services": {"cdn": {"ok": True}}}, probe.verified_path(a))
    assert probe.verified_path(a) != probe.verified_path(b)
    assert probe.load_for(a)[0]["services"]["cdn"]["ok"] is True
    assert probe.load_for(b)[0] == {}                       # account two is not borrowed from one


def test_file_name_does_not_reveal_the_key():
    a = creds("AKLT-account-one")
    assert "AKLT" not in probe.verified_path(a).name


def test_old_shared_file_is_used_only_as_a_flagged_fallback():
    legacy = probe.legacy_path()
    legacy.parent.mkdir(parents=True, exist_ok=True)
    legacy.write_text(json.dumps({"services": {"waf": {"ok": True}}}))
    report, path, shared = probe.load_for(creds("AKLT-anyone"))
    assert shared and path == legacy and report["services"]["waf"]["ok"]
    a = creds("AKLT-account-one")
    probe.save({"account": probe.account_id(a), "services": {}}, probe.verified_path(a))
    assert probe.load_for(a)[2] is False                    # its own file wins once probed
