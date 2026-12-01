"""J17: a Kubernetes scan reports what is in the cluster.

README.md says JMo scans Kubernetes clusters with Trivy, and gives the command.
The expected result is what Trivy itself says about the same cluster. It is the
Trivy that JMo installed, run here with the flags JMo gives it, and its own
output is read. JMo's copy of that output is never read. Both runs use one
Trivy cache, so they use one vulnerability database.

The cluster holds a pod and a ConfigMap. The pod is privileged and has an old
image, and both hold a made-up token. If Trivy does not find something of each
class there, nothing can be judged, and the row is `blocked`.

Each id that Trivy reports must be the rule of a finding. That is checked with
every namespace, as in README.md, and with the planted one only. In that one,
each misconfiguration and each secret must also name its resource. Without that,
JMo could report a rule once and lose every other place it applies to. A
finding's `raw` is left out: it is Trivy's record, and not what JMo reports.

The vulnerability database changes every day. So a problem's detail, and with it
the signature, says only whether a class is missing in part or in full.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any, NamedTuple

import pytest
from jmo_gate.cluster import cluster
from jmo_gate.process import Command
from jmo_gate.product import Run
from jmo_gate.record import Blocked, RowRecord

NAMESPACE = "planted"
RESOURCES = ("planted-pod", "planted-config")
WORKLOAD = """\
apiVersion: v1
kind: Namespace
metadata: {name: planted}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: planted-config, namespace: planted}
data: {token: "@TOKEN@"}
---
apiVersion: v1
kind: Pod
metadata: {name: planted-pod, namespace: planted}
spec:
  containers:
    - name: app
      image: docker.io/library/alpine:3.12.0
      command: [sleep, "3600"]
      securityContext: {privileged: true, runAsUser: 0}
      env: [{name: GITHUB_TOKEN, value: "@TOKEN@"}]
"""
# Trivy's list of each class, and what names an entry in it.
CLASSES = {
    "vulnerabilities": ("Vulnerabilities", "VulnerabilityID"),
    "misconfigurations": ("Misconfigurations", "ID"),
    "secrets": ("Secrets", "RuleID"),
}


class Entry(NamedTuple):
    kind: str
    rule: str
    resource: str  # one of RESOURCES, or empty


def token() -> str:
    """Shaped like a GitHub token, and made here so that no file holds one."""
    return "ghp" + "_" + hashlib.sha256(b"made up for J17").hexdigest()[:36]


def entries(report: dict[str, Any]) -> set[Entry]:
    """What Trivy's own output says is in the cluster."""
    found = set()
    for resource in report["Resources"]:
        planted = resource.get("Namespace") == NAMESPACE
        name = resource["Name"] if planted and resource["Name"] in RESOURCES else ""
        for result in resource.get("Results") or ():
            for kind, (listed, rule) in CLASSES.items():
                for item in result.get(listed) or ():
                    # An image's vulnerabilities name the image, not the pod.
                    where = "" if kind == "vulnerabilities" else name
                    found.add(Entry(kind, str(item[rule]), where))
    return found


def missing(expected: set[Entry], findings: list[dict[str, Any]]) -> dict[str, str]:
    """The classes that JMo did not report, or not all of."""
    reported: dict[str, list[str]] = {}
    for finding in findings:
        shown = {key: value for key, value in finding.items() if key != "raw"}
        reported.setdefault(str(finding["ruleId"]), []).append(json.dumps(shown))
    lost: dict[str, str] = {}
    for kind in CLASSES:
        wanted = [entry for entry in expected if entry.kind == kind]
        got = [
            entry
            for entry in wanted
            if any(entry.resource in text for text in reported.get(entry.rule, ()))
        ]
        if len(got) < len(wanted):
            lost[kind] = "some" if got else "all"
    return lost


@pytest.mark.row("J17")
def test_a_cluster_scan_reports_what_trivy_finds(
    run: Run, row: RowRecord, folder: Path, jmo: Callable[..., Command]
) -> None:
    tools = run.cluster_tools
    if tools.versions.get("trivy", "none") == "none":
        raise Blocked(
            "scanner-missing",
            "trivy is not installed",
            detail="trivy",
            commands=[tools.install],
        )
    home = tools.home
    manifest = WORKLOAD.replace("@TOKEN@", token())
    scopes = {
        "all": ((), ("--k8s-all-namespaces",)),
        "one": (("--include-namespaces", NAMESPACE), ("--k8s-namespace", NAMESPACE)),
    }
    with cluster(row, folder, home, manifest) as made:
        for scope, (trivy_flags, jmo_flags) in scopes.items():
            output = folder / f"trivy-{scope}.json"
            alone = row.run(
                [str(home / ".jmo" / "bin" / "trivy"), "k8s", "-q", "-f", "json"]
                + [*trivy_flags, "-o", str(output), made.context],
                cwd=folder,
                env=run.env(home),
                timeout=600,
            )
            try:
                report = json.loads(output.read_text(encoding="utf-8"))
                expected = entries(report)
            except (OSError, ValueError, LookupError, TypeError):
                expected = set()
            row.keep(f"trivy-{scope}-entries.json", json.dumps(sorted(expected)))
            planted = {(e.kind, e.resource) for e in expected if e.resource}
            enough = all(
                (kind, name) in planted
                for kind in ("misconfigurations", "secrets")
                for name in RESOURCES
            ) and any(e.kind == "vulnerabilities" for e in expected)
            if alone.exit_code != 0 or not enough:
                raise Blocked(
                    "no-reference",
                    f"trivy itself did not find what was planted ({scope})",
                    detail=scope,
                    commands=[alone],
                )

            results = folder / f"results-{scope}"
            scan = jmo(
                *("scan", "--k8s-context", made.context, *jmo_flags),
                *("--results-dir", str(results), "--no-store-history"),
                home=home,
            )
            row.expect_exit(scan, 0, f"{scope}-exit")
            summary = results / "summaries" / "findings.json"
            with row.reading(f"results-{scope}/summaries/findings.json"):
                findings = json.loads(summary.read_text(encoding="utf-8"))["findings"]
                lost = missing(expected, findings)
            for kind, part in lost.items():
                row.problem(
                    f"{scope}-{kind}",
                    f"{scope}: `jmo scan` exited {scan.exit_code} with "
                    f"{len(findings)} findings, and reported "
                    f"{'none' if part == 'all' else 'only some'} of the {kind} "
                    "that Trivy finds in the cluster",
                    detail=part,
                    command=scan,
                )
