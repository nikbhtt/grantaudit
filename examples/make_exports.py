"""Write synthetic exports: a GAM tokens CSV for example.com and an Entra Graph JSON for example.org.

Usage: python examples/make_exports.py OUTDIR
"""
import csv
import json
import random
import sys
from pathlib import Path

G = "https://www.googleapis.com/auth/"
GOOGLE_APPS = [  # name, client id, scopes, number of users
    ("Slack", "1001-slack.apps.googleusercontent.com", ["openid", "email", G + "calendar.readonly"], 90),
    ("Zoom", "1002-zoom.apps.googleusercontent.com", ["openid", "email", G + "calendar"], 70),
    ("Mail Merge Pro", "1003-mmp.apps.googleusercontent.com", [G + "gmail.send", G + "gmail.readonly", G + "spreadsheets"], 14),
    ("PDF Converter Free", "1004-pdfc.apps.googleusercontent.com", [G + "drive", "email"], 2),
    ("Docs Security Update", "1005-dsu.apps.googleusercontent.com", ["https://mail.google.com/", G + "gmail.settings.sharing"], 1),
    ("Grammar Helper", "1006-gh.apps.googleusercontent.com", [G + "drive.file", "email"], 30),
]


def google(out, rnd):
    users = [f"user{i:03d}@example.com" for i in range(1, 121)]
    with open(out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["user", "clientId", "displayText", "anonymous", "nativeApp", "scopes"])
        for name, cid, scopes, n in GOOGLE_APPS:
            for u in rnd.sample(users, n):
                w.writerow([u, cid, name, "False", "False", " ".join(scopes)])


def entra(out):
    MS = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"
    sp = lambda i, app, name, pub, verified, owner="9b2c0000-0000-4000-8000-0000000000aa": {
        "id": i, "appId": app, "displayName": name, "publisherName": pub,
        "verifiedPublisher": {"displayName": pub} if verified else {}, "appOwnerOrganizationId": owner}
    users = [{"id": f"u{i}", "userPrincipalName": f"person{i}@example.org"} for i in range(1, 41)]
    doc = {
        "users": users,
        "servicePrincipals": [
            sp("sp-crm", "a1111111-0000-4000-8000-000000000001", "Acme CRM Sync", "Acme Software Ltd", True),
            sp("sp-bak", "a2222222-0000-4000-8000-000000000002", "Old Backup Tool", "Backup Vendor Inc", True),
            sp("sp-oma", "a3333333-0000-4000-8000-000000000003", "Outlook Mail Assistant", "", False, "7d1e0000-0000-4000-8000-0000000000bb"),
            sp("sp-svy", "a4444444-0000-4000-8000-000000000004", "Survey Hub", "Survey Hub", False),
            sp("sp-gex", "de8bc8b5-d9f9-48b1-a8ad-b748da725064", "Graph Explorer", "Microsoft", True, MS),
        ],
        "oauth2PermissionGrants": [
            {"id": "g-crm", "clientId": "sp-crm", "consentType": "AllPrincipals", "resourceId": "graph",
             "scope": "openid offline_access Mail.ReadWrite Contacts.ReadWrite"},
            *[{"id": f"g-oma-{u}", "clientId": "sp-oma", "consentType": "Principal", "principalId": u, "resourceId": "graph",
               "scope": "User.Read Mail.Read Mail.Send offline_access"} for u in ("u7", "u19")],
            *[{"id": f"g-svy-{i}", "clientId": "sp-svy", "consentType": "Principal", "principalId": f"u{i}", "resourceId": "graph",
               "scope": "openid User.Read"} for i in range(1, 16)],
            *[{"id": f"g-gex-{i}", "clientId": "sp-gex", "consentType": "Principal", "principalId": f"u{i}", "resourceId": "graph",
               "scope": "User.Read Directory.Read.All"} for i in (2, 3)],
        ],
        "appRoleAssignments": [
            {"id": "ar-bak-1", "principalId": "sp-bak", "resourceDisplayName": "Office 365 Exchange Online", "appRoleValue": "full_access_as_app"},
        ],
        "servicePrincipalSignInActivities": [
            {"appId": "a1111111-0000-4000-8000-000000000001", "lastSignInActivity": {"lastSignInDateTime": "2026-12-27T09:00:00Z"}},
            {"appId": "a2222222-0000-4000-8000-000000000002", "lastSignInActivity": {"lastSignInDateTime": "2026-03-02T02:00:00Z"}},
            {"appId": "a3333333-0000-4000-8000-000000000003", "lastSignInActivity": {"lastSignInDateTime": "2026-12-28T22:14:00Z"}},
        ],
    }
    Path(out).write_text(json.dumps(doc, indent=1))


if __name__ == "__main__":
    d = Path(sys.argv[1] if len(sys.argv) > 1 else "examples/out")
    d.mkdir(parents=True, exist_ok=True)
    google(d / "google_tokens.csv", random.Random(3))
    entra(d / "entra_grants.json")
