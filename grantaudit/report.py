"""Text, Markdown, JSON and revoke-list CSV output."""
from __future__ import annotations

import csv
import io
import json

from .analyze import App, revoke_commands
from .scopes import LEVEL

SEV = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _reach(a: App) -> str:
    if a.app_only:
        return "app-only"
    if a.tenant_wide:
        return "all users"
    return f"{len(a.users)} user" + ("s" if len(a.users) != 1 else "")


def text(apps: list[App], top: int = 15) -> str:
    rv = [a for a in apps if a.revoke]
    out = [f"grantaudit: {len(apps)} apps, {sum(len(a.grants) for a in apps)} grants, {len(rv)} to revoke", "",
           f"  {'risk':>4}  {'app':<30} {'platform':<9} {'reach':<10} {'top scope':<9} {'verified':<8} action"]
    for a in apps[:top]:
        v = {True: "yes", False: "no", None: "?"}[a.verified]
        out.append(f"  {a.risk:>4}  {a.name[:30]:<30} {a.platform:<9} {_reach(a):<10} {LEVEL[a.level]:<9} {v:<8} "
                   + ("REVOKE" if a.revoke else "approved" if a.approved else "review" if a.level >= 3 else ""))
        for f in sorted(a.findings, key=lambda f: -SEV[f["severity"]]):
            if f["severity"] != "info":
                out.append(f"          {f['code']} [{f['severity']}] {f['message']}")
    if len(apps) > top:
        out.append(f"  ... {len(apps) - top} more apps (see --json)")
    return "\n".join(out) + "\n"


def as_dict(apps):
    return [{"app": a.name, "app_id": a.app_id, "platform": a.platform, "publisher": a.publisher, "verified": a.verified,
             "risk": a.risk, "level": LEVEL[a.level], "reach": _reach(a), "users": sorted(a.users),
             "scopes": {s: {"level": LEVEL[l], "meaning": m} for s, (l, m) in a.scopes.items()},
             "last_used": a.last_used.isoformat() if a.last_used else None, "approved": a.approved,
             "revoke": a.revoke, "findings": a.findings, "revoke_commands": revoke_commands(a) if a.revoke else []}
            for a in apps]


def to_json(apps):
    return json.dumps(as_dict(apps), indent=2)


def markdown(apps):
    out = ["# OAuth app grant review", "", "| Risk | App | Platform | Reach | Top scope | Verified | Action | Findings |",
           "|---:|---|---|---|---|---|---|---|"]
    for a in apps:
        fs = "<br>".join(f"{f['code']}: {f['message']}" for f in a.findings if f["severity"] != "info")
        v = {True: "yes", False: "no", None: "?"}[a.verified]
        out.append(f"| {a.risk} | {a.name} | {a.platform} | {_reach(a)} | {LEVEL[a.level]} | {v} | "
                   f"{'**revoke**' if a.revoke else 'approved' if a.approved else ''} | {fs} |")
    return "\n".join(out) + "\n"


def revoke_csv(apps):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["app", "app_id", "platform", "user", "reason", "command"])
    for a in apps:
        if not a.revoke:
            continue
        reason = "; ".join(f["code"] for f in a.findings if f["severity"] != "info")
        for g in a.grants:
            cmd = revoke_commands(type(a)(a.platform, a.app_id, a.name, grants=[g]))[0] if a.platform in ("google", "microsoft") else ""
            w.writerow([a.name, a.app_id, a.platform, g.user, reason, cmd])
    return buf.getvalue()
