"""Workspace capability catalog. Existing analyst and administrator grants are preserved."""

from typing import Literal

WorkspaceRole = Literal["administrator", "analyst", "junior", "auditor", "viewer"]
READ = {"workspace.read"}
TRIAGE = READ | {"alerts.manage", "ai.analyze", "intel.lookup"}
ANALYST = TRIAGE | {
    "captures.import",
    "network.analyze",
    "incidents.manage",
    "reports.export",
    "intel.manage",
    "documents.manage",
}
PERMISSIONS = {
    "viewer": READ,
    "junior": TRIAGE,
    "auditor": READ | {"reports.export", "audit.read"},
    "analyst": ANALYST,
    "administrator": ANALYST
    | {
        "audit.read",
        "members.manage",
        "settings.manage",
        "assets.manage",
        "sensors.manage",
        "integrations.manage",
    },
}
