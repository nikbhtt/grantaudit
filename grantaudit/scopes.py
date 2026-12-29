"""Risk levels for OAuth scopes. Levels: 4 critical, 3 high, 2 medium, 1 low, 0 identity only."""
from __future__ import annotations

GOOGLE = {
    "https://mail.google.com/": (4, "full Gmail access (read, send, delete)"),
    "https://www.googleapis.com/auth/gmail.modify": (3, "read and change all mail"),
    "https://www.googleapis.com/auth/gmail.readonly": (3, "read all mail"),
    "https://www.googleapis.com/auth/gmail.send": (3, "send mail as the user"),
    "https://www.googleapis.com/auth/gmail.compose": (2, "create drafts and send"),
    "https://www.googleapis.com/auth/gmail.settings.sharing": (4, "create forwarding rules and delegates"),
    "https://www.googleapis.com/auth/gmail.settings.basic": (3, "change mail filters"),
    "https://www.googleapis.com/auth/drive": (4, "full access to all Drive files"),
    "https://www.googleapis.com/auth/drive.readonly": (3, "read all Drive files"),
    "https://www.googleapis.com/auth/drive.file": (1, "only files the app created or was given"),
    "https://www.googleapis.com/auth/drive.metadata.readonly": (2, "list all Drive file names"),
    "https://www.googleapis.com/auth/cloud-platform": (4, "full Google Cloud access"),
    "https://www.googleapis.com/auth/admin.directory.user": (4, "manage all users"),
    "https://www.googleapis.com/auth/admin.directory.user.readonly": (3, "read the user directory"),
    "https://www.googleapis.com/auth/admin.directory.group": (3, "manage groups"),
    "https://www.googleapis.com/auth/calendar": (2, "read and change calendars"),
    "https://www.googleapis.com/auth/calendar.readonly": (2, "read calendars"),
    "https://www.googleapis.com/auth/contacts": (2, "read and change contacts"),
    "https://www.googleapis.com/auth/contacts.readonly": (2, "read contacts"),
    "https://www.googleapis.com/auth/spreadsheets": (3, "read and change all Sheets"),
    "https://www.googleapis.com/auth/documents": (3, "read and change all Docs"),
    "https://www.googleapis.com/auth/script.projects": (3, "manage Apps Script projects"),
}
GOOGLE_PREFIX = [  # checked when the exact scope is unknown
    ("https://www.googleapis.com/auth/admin.", (3, "Workspace admin API")),
    ("https://www.googleapis.com/auth/gmail.", (2, "Gmail API")),
    ("https://www.googleapis.com/auth/drive.", (2, "Drive API")),
]
IDENTITY = {"openid", "email", "profile", "https://www.googleapis.com/auth/userinfo.email",
            "https://www.googleapis.com/auth/userinfo.profile", "user.read", "offline_access"}

MICROSOFT = {
    "mail.readwrite": (3, "read and change mail"), "mail.read": (3, "read mail"), "mail.send": (3, "send mail as the user"),
    "mail.readwrite.shared": (4, "read and change shared mailboxes"), "mail.read.shared": (3, "read shared mailboxes"),
    "mailboxsettings.readwrite": (3, "change mailbox rules and forwarding"),
    "files.readwrite.all": (4, "read and change all files the user can reach"), "files.read.all": (3, "read all files the user can reach"),
    "sites.readwrite.all": (4, "read and change all SharePoint sites"), "sites.read.all": (3, "read all SharePoint sites"),
    "sites.fullcontrol.all": (4, "full control of all SharePoint sites"),
    "directory.readwrite.all": (4, "change the whole directory"), "directory.read.all": (3, "read the whole directory"),
    "user.readwrite.all": (4, "change all users"), "user.read.all": (2, "read all user profiles"),
    "group.readwrite.all": (3, "change all groups"), "rolemanagement.readwrite.directory": (4, "assign admin roles"),
    "application.readwrite.all": (4, "create and change apps and their secrets"),
    "approleassignment.readwrite.all": (4, "grant itself any permission"),
    "full_access_as_app": (4, "EWS full access to every mailbox"), "full_access_as_user": (3, "EWS full mailbox access"),
    "ews.accessasuser.all": (3, "EWS full mailbox access"), "imap.accessasuser.all": (3, "IMAP mailbox access"),
    "calendars.readwrite": (2, "read and change calendars"), "calendars.read": (2, "read calendars"),
    "contacts.readwrite": (2, "read and change contacts"), "contacts.read": (2, "read contacts"),
    "chat.read": (3, "read Teams chats"), "chat.readwrite": (3, "read and send Teams chats"),
    "notes.readwrite.all": (3, "read and change OneNote notebooks"), "user.readbasic.all": (1, "basic profile of all users"),
    "files.readwrite": (2, "the user's own files"), "files.read": (2, "read the user's own files"),
}


def rate(scope: str) -> tuple[int, str]:
    s = scope.strip()
    if not s:
        return 0, ""
    low = s.lower()
    if low in IDENTITY:
        return 0, "sign-in / identity"
    if s in GOOGLE:
        return GOOGLE[s]
    for p, v in GOOGLE_PREFIX:
        if s.startswith(p):
            return v
    # Microsoft scopes may come with the resource URL in front
    short = low.rsplit("/", 1)[-1]
    if short in MICROSOFT:
        return MICROSOFT[short]
    if short.endswith(".readwrite.all"):
        return 3, "tenant-wide write"
    if short.endswith(".all"):
        return 2, "tenant-wide read"
    return 1, "unrated scope"


LEVEL = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "identity"}
