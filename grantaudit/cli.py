"""grantaudit command line."""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import report
from .analyze import group, load_allowlist, review
from .load import load


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="grantaudit", description="Review third-party OAuth app grants (Google Workspace, Entra ID) and build a revoke list.")
    ap.add_argument("exports", nargs="+", help="GAM tokens CSV, Entra Graph JSON, or generic CSV")
    ap.add_argument("--approved", help='JSON allowlist: {"approved": ["client or app id", "app name", ...]}')
    ap.add_argument("--stale-days", type=int, default=90)
    ap.add_argument("--few-users", type=int, default=3, help="user count at or below which a high-risk app is flagged (GA05)")
    ap.add_argument("--as-of", help="evaluate staleness as of this ISO date (default now)")
    ap.add_argument("--top", type=int, default=15)
    ap.add_argument("--md"); ap.add_argument("--json")
    ap.add_argument("--revoke-csv", help="write per-grant revoke list with GAM / Microsoft Graph PowerShell commands (not run)")
    ap.add_argument("--fail-on", choices=["critical", "high", "medium", "never"], default="never")
    a = ap.parse_args(argv)
    try:
        grants = [g for p in a.exports for g in load(p)]
        approved = load_allowlist(a.approved)
    except (OSError, ValueError, KeyError) as e:
        print(f"grantaudit: {e}", file=sys.stderr)
        return 2
    if not grants:
        print("grantaudit: no grants found", file=sys.stderr)
        return 2
    now = datetime.fromisoformat(a.as_of).replace(tzinfo=timezone.utc) if a.as_of else None
    apps = review(group(grants, approved), now, a.stale_days, a.few_users)
    print(report.text(apps, a.top))
    for path, fn in ((a.md, report.markdown), (a.json, report.to_json), (a.revoke_csv, report.revoke_csv)):
        if path:
            Path(path).write_text(fn(apps), encoding="utf-8")
    if a.fail_on != "never":
        lim = report.SEV[a.fail_on]
        if any(report.SEV[f["severity"]] >= lim for x in apps if not x.approved for f in x.findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
