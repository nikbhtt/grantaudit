import csv
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from grantaudit.analyze import group, review, revoke_commands
from grantaudit.cli import main
from grantaudit.load import Grant, load
from grantaudit.scopes import rate

NOW = datetime(2026, 12, 29, tzinfo=timezone.utc)
G = "https://www.googleapis.com/auth/"


def run(grants, approved=None, **kw):
    return {a.name: a for a in review(group(grants, approved), NOW, **kw)}


def codes(a):
    return {f["code"] for f in a.findings}


def test_scope_ratings():
    assert rate("https://mail.google.com/")[0] == 4
    assert rate(G + "drive.file")[0] == 1
    assert rate("https://graph.microsoft.com/Mail.ReadWrite")[0] == 3
    assert rate("Files.ReadWrite.All")[0] == 4
    assert rate("openid")[0] == 0 and rate("offline_access")[0] == 0
    assert rate("Widgets.ReadWrite.All")[0] == 3  # unknown tenant-wide write


def test_gam_csv_and_scope_columns(tmp_path):
    p = tmp_path / "t.csv"
    with open(p, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["user", "clientId", "displayText", "anonymous", "nativeApp", "scopes.0", "scopes.1"])
        w.writerow(["a@x.com", "c1", "Tool", "False", "False", G + "drive", "email"])
    g = load(p)[0]
    assert g.platform == "google" and g.scopes == [G + "drive", "email"] and g.user == "a@x.com"


def test_entra_json_delegated_admin_and_app_only(tmp_path):
    doc = {"servicePrincipals": [{"id": "sp1", "appId": "app1", "displayName": "X", "verifiedPublisher": {}}],
           "oauth2PermissionGrants": [{"id": "g1", "clientId": "sp1", "consentType": "AllPrincipals", "scope": "Mail.Read"}],
           "appRoleAssignments": [{"id": "r1", "principalId": "sp1", "appRoleValue": "Files.Read.All"}],
           "servicePrincipalSignInActivities": [{"appId": "app1", "lastSignInActivity": {"lastSignInDateTime": "2026-01-01T00:00:00Z"}}]}
    p = tmp_path / "e.json"
    p.write_text(json.dumps(doc))
    gs = load(p)
    assert [g.consent for g in gs] == ["admin", "application"]
    assert gs[0].verified is False and gs[0].last_used.year == 2026 and gs[1].extra["sp_id"] == "sp1"
    a = run(gs)["X"]
    assert a.tenant_wide and a.app_only and {"GA02", "GA03", "GA04", "GA06"} <= codes(a)


def test_unknown_columns_rejected(tmp_path):
    p = tmp_path / "x.csv"
    p.write_text("foo,bar\n1,2\n")
    with pytest.raises(ValueError):
        load(p)


def test_consent_phishing_lookalike_is_revoked():
    gs = [Grant("microsoft", "id9", "Outlook Security Update", "a@x.org", ["Mail.Read", "offline_access"], "user", "", False)]
    a = run(gs)["Outlook Security Update"]
    assert {"GA01", "GA02", "GA05", "GA08"} <= codes(a) and a.revoke
    assert revoke_commands(a) == ["Remove-MgOauth2PermissionGrant -OAuth2PermissionGrantId <id>"]


def test_first_party_and_approved_apps_not_revoked():
    ms = Grant("microsoft", "gx", "Graph Explorer", "a@x.org", ["Directory.Read.All"], "user", "Microsoft", True,
               extra={"owner_tenant": "f8cdef31-a31e-4b4a-93e4-5f571e91255a"})
    ok = Grant("google", "c1", "Drive Sync Admin", "b@x.com", [G + "drive"], "user")
    apps = run([ms, ok], approved={"c1"})
    assert not apps["Graph Explorer"].revoke and "GA05" not in codes(apps["Graph Explorer"])
    assert not apps["Drive Sync Admin"].revoke and "GA08" not in codes(apps["Drive Sync Admin"])
    assert apps["Drive Sync Admin"].risk > 0  # approval changes the action, not the risk


def test_widely_used_high_risk_app_needs_review_not_revoke():
    gs = [Grant("google", "mm", "Mail Merge", f"u{i}@x.com", [G + "gmail.send"], "user") for i in range(20)]
    a = run(gs)["Mail Merge"]
    assert "GA01" in codes(a) and "GA05" not in codes(a) and not a.revoke


def test_stale_threshold():
    old = Grant("microsoft", "b", "Backup", "*", ["full_access_as_app"], "application", "V", True,
                datetime(2026, 9, 1, tzinfo=timezone.utc))
    assert "GA06" in codes(run([old])["Backup"])
    assert "GA06" not in codes(run([old], stale_days=200)["Backup"])
    assert run([old])["Backup"].revoke


def test_low_risk_apps_quiet():
    gs = [Grant("google", "g", "Grammar", "a@x.com", [G + "drive.file", "email"], "user")]
    a = run(gs)["Grammar"]
    assert not a.findings and not a.revoke


def test_cli_end_to_end_and_exit_codes(tmp_path):
    root = Path(__file__).resolve().parents[1]
    subprocess.run([sys.executable, str(root / "examples" / "make_exports.py"), str(tmp_path)], check=True)
    args = [str(tmp_path / "google_tokens.csv"), str(tmp_path / "entra_grants.json"), "--approved",
            str(root / "examples" / "approved.json"), "--as-of", "2026-12-29"]
    rv = tmp_path / "revoke.csv"
    assert main(args + ["--revoke-csv", str(rv), "--json", str(tmp_path / "r.json"), "--md", str(tmp_path / "r.md")]) == 0
    d = {x["app"]: x for x in json.loads((tmp_path / "r.json").read_text())}
    assert {n for n, x in d.items() if x["revoke"]} == {"Docs Security Update", "Old Backup Tool", "Outlook Mail Assistant", "PDF Converter Free"}
    assert d["Acme CRM Sync"]["approved"] and not d["Acme CRM Sync"]["revoke"]
    rows = list(csv.DictReader(rv.read_text().splitlines()))
    assert len(rows) == 6 and any(r["command"].startswith("gam user") for r in rows)
    assert main(args + ["--fail-on", "critical"]) == 1
    assert main([str(tmp_path / "missing.csv")]) == 2
