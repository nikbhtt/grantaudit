"""Group grants per app, score risk and build the revoke list."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .load import Grant
from .scopes import LEVEL, rate

MICROSOFT_TENANTS = {"f8cdef31-a31e-4b4a-93e4-5f571e91255a", "72f988bf-86f1-41af-91ab-2d7cd011db47"}
BRAND = re.compile(r"\b(microsoft|office|outlook|onedrive|sharepoint|teams|azure|google|gmail|g ?suite|workspace|"
                   r"drive|docs|security|admin|it ?support|helpdesk|mailbox|update|verify|verification|login)\b", re.I)


@dataclass
class App:
    platform: str
    app_id: str
    name: str
    publisher: str = ""
    verified: bool | None = None
    owner_tenant: str = ""
    users: set = field(default_factory=set)
    tenant_wide: bool = False
    app_only: bool = False
    scopes: dict = field(default_factory=dict)  # scope -> (level, meaning)
    last_used: datetime | None = None
    grants: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    approved: bool = False
    revoke: bool = False

    @property
    def level(self) -> int:
        return max((v[0] for v in self.scopes.values()), default=0)

    @property
    def offline(self) -> bool:
        # Google tokens are refresh tokens by nature; Entra needs offline_access for delegated refresh
        return self.platform == "google" or self.app_only or "offline_access" in {s.lower() for s in self.scopes}

    @property
    def first_party(self) -> bool:
        return self.owner_tenant in MICROSOFT_TENANTS

    @property
    def risk(self) -> int:
        reach = 3 if (self.tenant_wide or self.app_only) else 2 if len(self.users) >= 20 else 1
        score = self.level * 20 + reach * 5
        score += 10 if self.verified is False else 0
        score += 5 if self.offline else 0
        score += sum(15 for f in self.findings if f["code"] in ("GA06", "GA08"))
        return min(score, 100)


def short(scope: str) -> str:
    s = scope.rstrip("/")
    if s == "https://mail.google.com":
        return "mail.google.com"
    return s.rsplit("/", 1)[-1]


def load_allowlist(path) -> set[str]:
    if not path:
        return set()
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    return {str(x).lower() for x in d.get("approved", [])}


def group(grants: list[Grant], approved: set[str] | None = None) -> list[App]:
    approved = approved or set()
    apps: dict[tuple, App] = {}
    for g in grants:
        a = apps.setdefault((g.platform, g.app_id or g.app_name), App(g.platform, g.app_id, g.app_name))
        a.publisher = a.publisher or g.publisher
        if g.verified is not None:
            a.verified = g.verified if a.verified is None else (a.verified or g.verified)
        a.owner_tenant = a.owner_tenant or g.extra.get("owner_tenant", "")
        if g.consent == "admin":
            a.tenant_wide = True
        elif g.consent == "application":
            a.app_only = True
        elif g.user:
            a.users.add(g.user.lower())
        for s in g.scopes:
            a.scopes[s] = rate(s)
        if g.last_used and (a.last_used is None or g.last_used > a.last_used):
            a.last_used = g.last_used
        a.grants.append(g)
        a.approved = (a.app_id or "").lower() in approved or a.name.lower() in approved
    return list(apps.values())


def review(apps: list[App], now: datetime | None = None, stale_days: int = 90, few_users: int = 3) -> list[App]:
    now = now or datetime.now(timezone.utc)
    for a in apps:
        f = a.findings = []
        add = lambda c, s, m: f.append({"code": c, "severity": s, "message": m})
        risky = sorted(((s, v) for s, v in a.scopes.items() if v[0] >= 3), key=lambda x: -x[1][0])
        if risky:
            add("GA01", LEVEL[risky[0][1][0]], "high-risk scopes: " + "; ".join(f"{short(s)} ({m})" for s, (l, m) in risky[:4]))
        if a.verified is False and not a.first_party and a.level >= 2:
            add("GA02", "high" if a.level >= 3 else "medium", f"publisher not verified ({a.publisher or 'no publisher name'})")
        if a.tenant_wide and a.level >= 3:
            add("GA03", "high", "admin consent for every user in the tenant")
        if a.app_only and a.level >= 3:
            add("GA04", "critical" if a.level >= 4 else "high", "application permission: acts with no user signed in, on every mailbox/file it covers")
        n = len(a.users)
        if not a.tenant_wide and not a.app_only and 0 < n <= few_users and a.level >= 3 and not a.approved and not a.first_party:
            add("GA05", "medium", f"only {n} user{'s' if n != 1 else ''} granted this; typical of shadow IT or consent phishing")
        if a.last_used is not None and (now - a.last_used).days > stale_days and a.level >= 2:
            add("GA06", "medium", f"not used for {(now - a.last_used).days} days but still holds its access")
        if a.offline and a.level >= 3:
            add("GA07", "info", "holds a refresh token or app credential, so access continues without the user")
        if BRAND.search(a.name) and not a.first_party and a.verified is not True and a.level >= 2 and not a.approved:
            add("GA08", "high", f"name '{a.name}' looks like a platform or IT tool, but the publisher is not verified")
        a.revoke = not a.approved and (
            any(x["code"] in ("GA06", "GA08") for x in f)
            or (a.level >= 3 and (a.verified is False or any(x["code"] == "GA05" for x in f)) and not a.first_party))
    apps.sort(key=lambda a: (-a.risk, a.name.lower()))
    return apps


def revoke_commands(a: App) -> list[str]:
    cmds = []
    for g in a.grants:
        if a.platform == "google":
            cmds.append(f"gam user {g.user} delete token clientid {g.app_id}")
        elif a.platform == "microsoft" and g.consent == "application":
            cmds.append(f"Remove-MgServicePrincipalAppRoleAssignment -ServicePrincipalId {g.extra.get('sp_id', '<sp-id>')} "
                        f"-AppRoleAssignmentId {g.grant_id or '<id>'}")
        elif a.platform == "microsoft":
            cmds.append(f"Remove-MgOauth2PermissionGrant -OAuth2PermissionGrantId {g.grant_id or '<id>'}")
    return sorted(set(cmds))
