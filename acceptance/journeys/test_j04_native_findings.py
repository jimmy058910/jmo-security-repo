"""J04: the native checks find the planted issues in the vulnerable project.

Vibeproof's own test lists twelve rule ids, with no line numbers. Four name a
class that JMo's native checks cover. Their six sites are read from the pinned
fixture itself:

  DB-RLS-NOT-ENABLED             lines 1 and 2 of the migration create profiles
                                 and invoices and never enable row level
                                 security. Line 3 creates posts and line 4
                                 enables it, and upstream's test says that table
                                 must not be reported.
  DB-FIREBASE-OPEN-RULE          line 4 of firestore.rules: read, write: if true
  SECRET-SUPABASE-SERVICE-ROLE   line 3 of .env gives a service-role key a
                                 NEXT_PUBLIC_ name, and line 2 of admin.ts reads
                                 that name
  APP-SERVICE-CLIENT-IN-BROWSER  line 2 of admin.ts builds a client with it

Findings at other places are kept in the evidence and are not graded here: this
project has planted issues that JMo has no check for yet, and J05 is the row
that grades false positives.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
from jmo_gate.process import Command
from jmo_gate.record import Finding, RowRecord

MIGRATION = "supabase/migrations/001_init.sql"
NO_RLS = "jmo.supabase.table-without-rls"
PUBLIC_ENV = "jmo.nextjs.public-env-holds-server-secret"
PLANTED = {
    Finding(NO_RLS, MIGRATION, 1),
    Finding(NO_RLS, MIGRATION, 2),
    Finding("jmo.firebase.rules-open", "firestore.rules", 4),
    Finding(PUBLIC_ENV, ".env", 3),
    Finding(PUBLIC_ENV, "src/lib/admin.ts", 2),
    Finding("jmo.supabase.service-role-key-in-client-code", "src/lib/admin.ts", 2),
}
PROTECTED = {Finding(NO_RLS, MIGRATION, 3), Finding(NO_RLS, MIGRATION, 4)}


@pytest.mark.row("J04")
def test_the_planted_issues_are_found(
    row: RowRecord,
    jmo: Callable[..., Command],
    project: Callable[[str], Path],
    findings: Callable[[str, str], set[Finding]],
) -> None:
    project("vulnerable")
    scan = jmo(
        *("scan", "--repo", "vulnerable", "--tools", "jmo-native"),
        *("--results-dir", "results", "--no-store-history"),
    )
    if not row.expect_exit(scan, 0, "scan-exit"):
        return
    found = findings("results", "jmo-native")

    for site in sorted(PLANTED - found):
        row.problem(
            "missing-site",
            f"{site.rule} is not reported at {site.file}:{site.line}",
            detail=list(site),
        )
    for site in sorted(PROTECTED & found):
        row.problem(
            "protected-table",
            f"{site.rule} is reported at {site.file}:{site.line}, where the "
            "table is protected",
            detail=list(site),
        )
