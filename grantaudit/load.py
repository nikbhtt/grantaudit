"""Load OAuth grant exports into one record type.

Supported:
- Google Workspace token export from GAM (`gam all users print tokens`), CSV
- Microsoft Entra ID JSON from Microsoft Graph: servicePrincipals, oauth2PermissionGrants,
  appRoleAssignments (with appRoleValue added) and optional servicePrincipalSignInActivities
- a generic CSV: platform, app_id, app_name, user, scopes, consent, publisher, verified, last_used
"""
from __future__ import annotations

import csv
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path


@dataclass
class Grant:
    platform: str          # google | microsoft | other
    app_id: str
    app_name: str
    user: str              # user principal, or "*" for tenant-wide consent / app-only
    scopes: list[str]
    consent: str           # user | admin | application
    publisher: str = ""
    verified: bool | None = None
    last_used: datetime | None = None
    grant_id: str = ""
    extra: dict = field(default_factory=dict)


def _dt(v):
    if not v:
        return None
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _bool(v):
    if v is None or v == "":
        return None
    return str(v).strip().lower() in ("true", "1", "yes", "y", "verified")


def _split(s: str) -> list[str]:
    return [x for x in re.split(r"[\s,]+", s or "") if x]


def load_gam_csv(rows: list[dict]) -> list[Grant]:
    out = []
    for r in rows:
        scopes = _split(r.get("scopes", ""))
        for k, v in r.items():  # some GAM versions write scopes.0, scopes.1, ...
            if k.startswith("scopes.") and v:
                scopes.append(v.strip())
        out.append(Grant("google", r.get("clientId", ""), r.get("displayText") or r.get("clientId", ""),
                         r.get("user", ""), scopes, "user",
                         verified=None, extra={"anonymous": _bool(r.get("anonymous")), "native": _bool(r.get("nativeApp"))}))
    return out


def load_generic_csv(rows: list[dict]) -> list[Grant]:
    out = []
    for r in rows:
        out.append(Grant((r.get("platform") or "other").lower(), r.get("app_id", ""), r.get("app_name") or r.get("app_id", ""),
                         r.get("user") or "*", _split(r.get("scopes", "")), (r.get("consent") or "user").lower(),
                         r.get("publisher", ""), _bool(r.get("verified")), _dt(r.get("last_used")), r.get("grant_id", "")))
    return out


def load_entra(doc: dict) -> list[Grant]:
    sps = {sp["id"]: sp for sp in doc.get("servicePrincipals", [])}
    last = {}
    for a in doc.get("servicePrincipalSignInActivities", []):
        t = (a.get("lastSignInActivity") or {}).get("lastSignInDateTime")
        last[a.get("appId")] = _dt(t)
    users = {u["id"]: u.get("userPrincipalName", u["id"]) for u in doc.get("users", [])}
    out = []

    def meta(sp_id):
        sp = sps.get(sp_id, {})
        vp = (sp.get("verifiedPublisher") or {}).get("displayName") or ""
        return sp, sp.get("appId", sp_id), sp.get("displayName", sp_id), sp.get("publisherName") or vp, bool(vp) if sp else None

    for g in doc.get("oauth2PermissionGrants", []):
        sp, app_id, name, pub, ver = meta(g.get("clientId"))
        admin = g.get("consentType") == "AllPrincipals"
        out.append(Grant("microsoft", app_id, name, "*" if admin else users.get(g.get("principalId"), g.get("principalId", "")),
                         _split(g.get("scope", "")), "admin" if admin else "user", pub, ver, last.get(app_id), g.get("id", ""),
                         {"owner_tenant": sp.get("appOwnerOrganizationId", "")}))
    for a in doc.get("appRoleAssignments", []):
        sp, app_id, name, pub, ver = meta(a.get("principalId"))
        value = a.get("appRoleValue") or a.get("appRoleId", "")
        out.append(Grant("microsoft", app_id, name, "*", [value], "application", pub, ver, last.get(app_id), a.get("id", ""),
                         {"owner_tenant": sp.get("appOwnerOrganizationId", ""), "sp_id": a.get("principalId", "")}))
    return out


def load(path: str | Path) -> list[Grant]:
    p = Path(path)
    text = p.read_text(encoding="utf-8-sig")
    if p.suffix.lower() == ".json":
        doc = json.loads(text)
        if not isinstance(doc, dict):
            raise ValueError(f"{p.name}: expected a JSON object with servicePrincipals / oauth2PermissionGrants")
        return load_entra(doc)
    rows = list(csv.DictReader(text.splitlines()))
    if not rows:
        return []
    head = set(rows[0])
    if {"clientId", "displayText"} <= head:
        return load_gam_csv(rows)
    if {"app_id", "scopes"} <= head or {"app_name", "scopes"} <= head:
        return load_generic_csv(rows)
    raise ValueError(f"{p.name}: unrecognised columns {sorted(head)[:8]}")
