# grantaudit

[![CI](https://github.com/nikbhtt/grantaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/nikbhtt/grantaudit/actions/workflows/ci.yml)

Review which third-party apps hold OAuth access to your Google Workspace or Microsoft 365 tenant, find the ones that shouldn't, and get a ready-to-run revoke list.

Every "Sign in with Google/Microsoft" click can leave an app holding a refresh token to someone's mail or files, and it keeps that access long after anyone remembers the app. Consent phishing works the same way: a user approves "Outlook Mail Assistant" from an unknown publisher, and the attacker reads their mail without ever needing a password. Admin consoles list these grants but don't rank them. grantaudit reads the exports and tells you what to remove first.

## What it reads

- **Google Workspace**: the token export from [GAM](https://github.com/GAM-team/GAM), `gam all users print tokens > google_tokens.csv`
- **Microsoft Entra ID**: one JSON file with these Microsoft Graph collections: `servicePrincipals`, `oauth2PermissionGrants`, `appRoleAssignments` (with each role's `appRoleValue` filled in), and optionally `users` and `servicePrincipalSignInActivities`, used to judge staleness
- **Anything else**: a CSV with `platform, app_id, app_name, user, scopes, consent, publisher, verified, last_used`

It works only on exported files: no API calls, no credentials, and nothing is changed in your tenant.

## What it checks

Each app is scored 0-100 from its riskiest scope (rated critical, high, medium or low), how far its access reaches (a few users, all users, or app-only), publisher verification and refresh-token access. Scope ratings live in `grantaudit/scopes.py`. Full Gmail, full Drive, forwarding-rule settings, `full_access_as_app`, `Files.ReadWrite.All`, `Directory.ReadWrite.All` and `RoleManagement.ReadWrite.Directory` are all rated critical.

| Code | Finding |
|---|---|
| GA01 | high-risk scopes held, with what each one allows |
| GA02 | publisher not verified (Entra) |
| GA03 | admin consent for every user in the tenant |
| GA04 | application permission: acts with no user signed in |
| GA05 | a high-risk app granted by only a few users (shadow IT or consent phishing) |
| GA06 | not used for `--stale-days` (default 90) but still holds access |
| GA07 | holds a refresh token or app credential |
| GA08 | the name looks like a platform or IT tool ("Security Update", "Outlook ...") but the publisher isn't verified |

An app is put on the **revoke** list when it is stale, a lookalike, or holds high-risk scopes from an unverified publisher or only a handful of users. Apps in your `--approved` allowlist keep their real risk score but are marked approved instead. Microsoft first-party apps (owned by Microsoft's tenant) are never flagged as lookalikes or shadow IT.

## Usage

```bash
pip install "git+https://github.com/nikbhtt/grantaudit"
grantaudit google_tokens.csv entra_grants.json --approved approved.json \
    --md review.md --json review.json --revoke-csv revoke.csv --fail-on critical
```

`approved.json` is `{"approved": ["<client id or app id>", "<app name>", ...]}`. `--revoke-csv` writes one row per grant along with the command that removes it: `gam user <u> delete token clientid <id>` for Google, and `Remove-MgOauth2PermissionGrant` or `Remove-MgServicePrincipalAppRoleAssignment` (Microsoft Graph PowerShell) for Entra. The commands are written out, never run, so an admin reviews them first. `--fail-on` makes a scheduled job exit 1 when an unapproved app has a finding at that level.

## Sample run

`examples/make_exports.py` writes a synthetic GAM export for `example.com` (120 users, 6 apps) and an Entra export for `example.org`:

```text
$ python examples/make_exports.py examples/out
$ grantaudit examples/out/google_tokens.csv examples/out/entra_grants.json --approved examples/approved.json --as-of 2026-12-29 --top 8
grantaudit: 11 apps, 228 grants, 4 to revoke

  risk  app                            platform  reach      top scope verified action
   100  Docs Security Update           google    1 user     critical  ?        REVOKE
          GA01 [critical] high-risk scopes: mail.google.com (full Gmail access (read, send, delete)); gmail.settings.sharing (create forwarding rules and delegates)
          GA08 [high] name 'Docs Security Update' looks like a platform or IT tool, but the publisher is not verified
          GA05 [medium] only 1 user granted this; typical of shadow IT or consent phishing
   100  Old Backup Tool                microsoft app-only   critical  yes      REVOKE
          GA01 [critical] high-risk scopes: full_access_as_app (EWS full access to every mailbox)
          GA04 [critical] application permission: acts with no user signed in, on every mailbox/file it covers
          GA06 [medium] not used for 301 days but still holds its access
    95  Outlook Mail Assistant         microsoft 2 users    high      no       REVOKE
          GA01 [high] high-risk scopes: Mail.Read (read mail); Mail.Send (send mail as the user)
          GA02 [high] publisher not verified (no publisher name)
          GA08 [high] name 'Outlook Mail Assistant' looks like a platform or IT tool, but the publisher is not verified
          GA05 [medium] only 2 users granted this; typical of shadow IT or consent phishing
    90  PDF Converter Free             google    2 users    critical  ?        REVOKE
          GA01 [critical] high-risk scopes: drive (full access to all Drive files)
          GA05 [medium] only 2 users granted this; typical of shadow IT or consent phishing
    80  Acme CRM Sync                  microsoft all users  high      yes      approved
          GA01 [high] high-risk scopes: Mail.ReadWrite (read and change mail)
          GA03 [high] admin consent for every user in the tenant
    70  Mail Merge Pro                 google    14 users   high      ?        review
          GA01 [high] high-risk scopes: gmail.send (send mail as the user); gmail.readonly (read all mail); spreadsheets (read and change all Sheets)
    65  Graph Explorer                 microsoft 2 users    high      yes      review
          GA01 [high] high-risk scopes: Directory.Read.All (read the whole directory)
    55  Slack                          google    90 users   medium    ?        approved
  ... 3 more apps (see --json)
```

That leaves four apps to remove:
- a lookalike "security update" with full Gmail and forwarding rights;
- an old backup tool that still has app-only access to every mailbox 301 days after it was last used;
- an unverified mail assistant two people consented to;
- a free PDF converter holding full Drive access.

Mail Merge Pro and Graph Explorer are marked **review**: the access is high but there's no strong sign of abuse. The approved CRM still shows its real risk (80), because tenant-wide `Mail.ReadWrite` deserves a periodic look even when approved.

## Limits

- Google's token export doesn't include publisher verification or last use, so those show as `?` and the lookalike check relies on the name and scopes. Add `last_used` through the generic CSV if you have it from audit logs.
- Microsoft application permissions arrive as role IDs. Add `appRoleValue` when exporting (a lookup against the resource's `appRoles`), otherwise the ID is rated as an unknown scope.
- The lookalike check uses keywords. It catches common consent-phishing names, not every one.

## Development

```bash
pip install -e ".[dev]"
pytest -q   # 10 tests
```

MIT licence.
