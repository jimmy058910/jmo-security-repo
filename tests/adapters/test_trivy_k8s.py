"""A `trivy k8s` output's findings reach the report, each naming its resource.

`jmo scan --k8s-context` runs `trivy k8s`, which writes no top-level `Results`:
it lists the cluster's `Resources`, each with its own `Results`. The adapter read
only the top level, so a cluster scan reported 0 findings, whatever trivy found.

The fixture below is the shape trivy 0.74.0 wrote for a kind cluster holding a
privileged pod with an old image and a ConfigMap, both carrying a made-up token,
with placeholder values that a secret scanner would not match.

trivy lists each image of a workload as a resource of its own, with the
workload's `Namespace`, `Kind` and `Name` and a `Metadata` that holds that one
image: its tags (`alpine:3.12.0`, where the result's `Target` reads
`docker.io/library/alpine:3.12.0 (alpine 3.12.0)`), its digests and its
configuration. Measured on 0.74.0 with a pod of two containers, `alpine:3.12.0`
and `python:3.9.0-alpine3.12`: one resource for each image, and the Python
image's language packages under the `Target` `Python`, each with its `PkgPath`.
"""

from __future__ import annotations

import copy
import json
import logging
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts.core import secret_output_redaction
from scripts.core.adapters.trivy_adapter import TrivyAdapter
from scripts.core.normalize_and_report import gather_results
from scripts.core.secret_output_redaction import redact_secret_outputs

IMAGE = "docker.io/library/alpine:3.12.0 (alpine 3.12.0)"
# Values a cluster's manifests or images hold, which no finding may repeat.
ENV_VALUE = "planted-env-value-1705-a1b2"
NEIGHBOUR_VALUE = "planted-neighbour-value-1705-c3d4"
SAME_LINE_VALUE = "planted-same-line-value-1705-g7h8"
BUILD_VALUE = "planted-build-value-1705-e5f6"
VALUES = (ENV_VALUE, NEIGHBOUR_VALUE, SAME_LINE_VALUE, BUILD_VALUE)
APP = "registry.example/app:1"
SIDECAR = "registry.example/sidecar:2"
PIP = "usr/local/lib/python3.9/site-packages/pip-20.3.1.dist-info/METADATA"


def _lines(*contents: str) -> dict:
    """trivy's excerpt of a manifest, each line also in its highlighted form."""
    return {
        "Lines": [
            {"Number": n, "Content": text, "IsCause": True, "Highlighted": text}
            for n, text in enumerate(contents, start=1)
        ]
    }


def _misconfig(rule: str, line: int | None = None, status: str | None = "FAIL"):
    record = {
        "Type": "Kubernetes Security Check",
        "ID": rule,
        "Title": f"{rule} title",
        "Severity": "MEDIUM",
        "CauseMetadata": {"Provider": "Kubernetes", "Service": "general"},
    }
    if status is not None:
        record["Status"] = status
    if line is not None:
        # The container's spec, which holds its env as it is.
        record["CauseMetadata"] |= {
            "StartLine": line,
            "EndLine": line + 4,
            "Code": _lines(
                "- env:", "  - name: DB_PASSWORD", f"    value: {ENV_VALUE}"
            ),
        }
    return record


def _secret(line: int, layer: dict | None = None) -> dict:
    # kubectl's last-applied annotation is one line of JSON: the secret's line
    # holds the manifest's other values too.
    masked = f'"pw":"{SAME_LINE_VALUE}","token":"' + "*" * 40 + '"'
    record = {
        "RuleID": "github-pat",
        "Category": "GitHub",
        "Severity": "CRITICAL",
        "Title": "GitHub Personal Access Token",
        "StartLine": line,
        "EndLine": line,
        # Only the value trivy matched is masked, in its line and the next.
        "Code": _lines(masked, f"other: {NEIGHBOUR_VALUE}"),
        "Match": masked,
    }
    if layer is not None:
        record["Layer"] = layer
    return record


def _resource(namespace: str, kind: str, name: str, *results: dict) -> dict:
    resource = {"Kind": kind, "Name": name, "Metadata": [{}], "Results": list(results)}
    if namespace:  # trivy leaves it out for a cluster-wide resource
        resource = {"Namespace": namespace} | resource
    return resource


def _config(kind: str, name: str, *misconfigs: dict) -> dict:
    return {
        "Target": f"{kind}/{name}",
        "Class": "config",
        "Type": "kubernetes",
        "Misconfigurations": list(misconfigs),
    }


def _copy(namespace: str, kind: str, name: str, digits: str, *secrets: dict):
    """The result of trivy's secret scan of a resource: its `Target` is the copy
    of the manifest that trivy wrote, under a name that ends in new digits on
    each run."""
    return {
        "Target": f"{namespace}-{kind}-{name}-{digits}.yaml",
        "Class": "secret",
        "Secrets": list(secrets),
    }


def _vulnerability() -> dict:
    return {
        "VulnerabilityID": "CVE-2021-36159",
        "PkgName": "apk-tools",
        "InstalledVersion": "2.10.5-r1",
        "Severity": "CRITICAL",
        "Title": "libfetch: an out of boundary read",
        "Layer": {"Digest": "sha256:aa", "DiffID": "sha256:bb"},
    }


def _metadata(
    tags: tuple[str, ...] = (),
    digests: tuple[str, ...] = (),
    image_id: str | None = "sha256:ff",
) -> list:
    """An image's `Metadata`: the image alone, with its build commands."""
    image: dict = {
        "DiffIDs": ["sha256:dd"],
        "ImageConfig": {"history": [{"created_by": f"RUN echo {BUILD_VALUE}"}]},
    }
    if image_id is not None:
        image["ImageID"] = image_id
    if tags:
        image["RepoTags"] = list(tags)
    if digests:
        image["RepoDigests"] = list(digests)
    return [image]


def _in_image(metadata: object, *results: dict, name: str = "web") -> dict:
    """A result found in an image of the pod `shop/Pod/<name>`."""
    resource = _resource("shop", "Pod", name, *results)
    resource["Metadata"] = metadata
    return resource


def _image(
    namespace: str,
    kind: str,
    name: str,
    image: str = IMAGE,
    tag: str = "alpine:3.12.0",
) -> dict:
    """A workload's image, with the image's own configuration as trivy lists it."""
    resource = _resource(
        namespace,
        kind,
        name,
        {
            "Target": image,
            "Class": "os-pkgs",
            "Type": "alpine",
            "Vulnerabilities": [_vulnerability()],
        },
    )
    resource["Metadata"] = [
        {
            "RepoTags": [tag],
            "RepoDigests": [f"{tag.split(':')[0]}@sha256:ee"],
            "ImageConfig": {
                "config": {"Cmd": ["sleep", "3600"], "Labels": {"app": name}}
            },
        }
    ]
    return resource


def _cluster(pod_copy: str = "3464693276", config_copy: str = "792167236") -> dict:
    return {
        "ClusterName": "kind-probe",
        "Resources": [
            _resource(
                "planted",
                "ConfigMap",
                "planted-config",
                _config("ConfigMap", "planted-config", _misconfig("KSV-0109")),
            ),
            _resource(
                "planted",
                "Pod",
                "planted-pod",
                _config(
                    "Pod",
                    "planted-pod",
                    _misconfig("KSV-0001", 15),
                    _misconfig("KSV-0017", 15),
                ),
            ),
            _resource(
                "planted",
                "ConfigMap",
                "planted-config",
                _copy(
                    "planted", "ConfigMap", "planted-config", config_copy, _secret(3)
                ),
            ),
            _resource(
                "planted",
                "Pod",
                "planted-pod",
                _copy("planted", "Pod", "planted-pod", pod_copy, _secret(6)),
            ),
            _image("planted", "Pod", "planted-pod"),
            _resource(
                "",
                "ClusterRole",
                "admin",
                _config("ClusterRole", "admin", _misconfig("KSV-0056", 42)),
            ),
        ],
    }


def _output(folder: Path, document: dict) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    out = folder / "trivy.json"
    out.write_bytes(json.dumps(document, indent=2).encode())
    return out


def _findings(out: Path) -> list[dict]:
    return [f.to_dict() for f in TrivyAdapter().parse(out)]


def _report(tmp_path: Path, document: dict) -> tuple[list[dict], Path]:
    """`gather_results` over one cluster output, as `jmo report` reads it."""
    out = _output(tmp_path / "individual-k8s" / "kind-probe_all", document)
    return gather_results(tmp_path), out


def test_each_class_is_reported_at_its_resource(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A file where the resource's path would point, were it a file: not read.
    monkeypatch.chdir(tmp_path)
    (tmp_path / "planted" / "Pod").mkdir(parents=True)
    (tmp_path / "planted" / "Pod" / "planted-pod").write_bytes(b"line\n" * 20)

    findings = _findings(_output(tmp_path / "out", _cluster()))

    assert sorted((f["ruleId"], f["location"]["path"]) for f in findings) == [
        ("CVE-2021-36159", f"planted/Pod/planted-pod/{IMAGE}"),
        ("KSV-0001", "planted/Pod/planted-pod"),
        ("KSV-0017", "planted/Pod/planted-pod"),
        ("KSV-0056", "ClusterRole/admin"),
        ("KSV-0109", "planted/ConfigMap/planted-config"),
        ("github-pat", "planted/ConfigMap/planted-config"),
        ("github-pat", "planted/Pod/planted-pod"),
    ]
    vulnerability = next(f for f in findings if f["ruleId"] == "CVE-2021-36159")
    assert vulnerability["dependency"]["name"] == "apk-tools"
    misconfig = next(f for f in findings if f["ruleId"] == "KSV-0001")
    assert misconfig["location"]["startLine"] == 15
    assert "context" not in misconfig


def test_one_name_in_two_namespaces_is_two_findings(tmp_path: Path) -> None:
    """One chart installed twice: the same rule, at the same line of a resource
    of the same name. Through `gather_results`, which deduplicates by id."""
    document = {
        "ClusterName": "kind-probe",
        "Resources": [
            _resource(
                namespace,
                "Deployment",
                "app",
                _config("Deployment", "app", _misconfig("KSV-0001", 20)),
            )
            for namespace in ("team-a", "team-b")
        ],
    }

    findings, _ = _report(tmp_path, document)

    assert sorted(f["location"]["path"] for f in findings) == [
        "team-a/Deployment/app",
        "team-b/Deployment/app",
    ]
    assert len({f["id"] for f in findings}) == 2


def test_a_secret_keeps_its_id_from_one_scan_to_the_next(tmp_path: Path) -> None:
    """The manifest copy's digits differ between runs of one cluster."""
    first = _findings(_output(tmp_path / "first", _cluster()))
    second = _findings(_output(tmp_path / "second", _cluster("17", "4021")))

    assert len(first) == 7
    assert sorted(f["id"] for f in first) == sorted(f["id"] for f in second)


def _image_secret() -> dict:
    """An image whose build wrote a value: trivy lists the secret it found with
    the command of the layer that holds it, and the image's configuration
    holds the command too."""
    layer = {
        "Digest": "sha256:cc",
        "DiffID": "sha256:dd",
        "CreatedBy": f'RUN /bin/sh -c echo "TOKEN={BUILD_VALUE}" > /etc/app.env',
    }
    secret = {"Target": "/etc/app.env", "Class": "secret"}
    secret["Secrets"] = [_secret(1, layer)]
    resource = _resource("imgsecret", "Pod", "secret-image-pod", secret)
    resource["Metadata"] = _metadata((APP,))
    return resource


def test_no_finding_repeats_a_value_from_the_cluster(tmp_path: Path) -> None:
    """A misconfiguration's excerpt of the manifest, a secret's line and the
    lines around it, where trivy masked only the secret, and an image secret's
    build command, both text forms of each excerpt line: none reaches the
    report, in any field."""
    document = _cluster()
    document["Resources"].append(_image_secret())
    out = _output(tmp_path / "fixture", document)
    assert [v for v in VALUES if v in out.read_text(encoding="utf-8")] == list(VALUES)

    findings, _ = _report(tmp_path / "report", document)

    assert len(findings) == 8
    text = json.dumps(findings, default=str)
    assert [v for v in VALUES if v in text] == []
    # What locates a finding stays, and so does its id.
    misconfig = next(f for f in findings if f["ruleId"] == "KSV-0001")
    assert misconfig["raw"]["CauseMetadata"]["StartLine"] == 15
    layered = next(f for f in findings if f["location"]["path"].endswith("app.env"))
    assert layered["location"]["path"] == (
        f"imgsecret/Pod/secret-image-pod/{APP}/etc/app.env"
    )
    assert layered["raw"]["Layer"] == {"Digest": "sha256:cc", "DiffID": "sha256:dd"}
    assert layered["raw"]["RuleID"] == "github-pat"
    assert "Match" not in layered["raw"]


def test_a_configmaps_secret_leaves_a_clean_workloads_image_as_trivy_wrote_it(
    tmp_path: Path,
) -> None:
    """A ConfigMap's secret beside a clean workload: the workload's image keeps
    its configuration in `trivy.json`."""
    document = {
        "ClusterName": "kind-probe",
        "Resources": [
            _resource(
                "planted",
                "ConfigMap",
                "planted-config",
                _copy(
                    "planted", "ConfigMap", "planted-config", "792167236", _secret(3)
                ),
            ),
            _image(
                "shop",
                "Deployment",
                "web",
                "docker.io/library/web:1 (alpine 3.20)",
                "web:1",
            ),
        ],
    }
    findings, out = _report(tmp_path, document)
    written = json.dumps(document, indent=2).encode()

    assert sorted(f["ruleId"] for f in findings) == ["CVE-2021-36159", "github-pat"]
    assert out.read_bytes() == written


def test_only_a_failed_check_is_a_finding(tmp_path: Path) -> None:
    """`--include-non-failures` lists the checks a resource passed, and those an
    exception excused, beside those it failed. A record with no `Status` is
    read as a failure, as before trivy wrote one."""
    document = {
        "ClusterName": "kind-probe",
        "Resources": [
            _resource(
                "planted",
                "Pod",
                "planted-pod",
                _config(
                    "Pod",
                    "planted-pod",
                    _misconfig("KSV-0001", 15, status="PASS"),
                    _misconfig("KSV-0003", 15, status="EXCEPTION"),
                    _misconfig("KSV-0011", 15),
                    _misconfig("KSV-0012", 15, status=None),
                ),
            )
        ],
    }

    findings = _findings(_output(tmp_path, document))

    assert sorted(f["ruleId"] for f in findings) == ["KSV-0011", "KSV-0012"]


def _file_secret(layer: dict | None = None, target: str = "/etc/app.env") -> dict:
    """The secret trivy found at line 2 of `/etc/app.env` in an image."""
    return {"Target": target, "Class": "secret", "Secrets": [_secret(2, layer)]}


def _packages(target: str, *package_paths: str | None) -> dict:
    """The same advisory for pip at one version, once for each file trivy read
    it from, in an image's language-package result."""
    records = []
    for path in package_paths:
        record = {
            "VulnerabilityID": "CVE-2021-3572",
            "PkgName": "pip",
            "InstalledVersion": "20.3.1",
            "Severity": "MEDIUM",
            "Title": "python-pip: incorrect handling of unicode separators",
            "Layer": {"Digest": "sha256:a1", "DiffID": "sha256:b1"},
        }
        if path is not None:
            record["PkgPath"] = path
        records.append(record)
    return {
        "Target": target,
        "Class": "lang-pkgs",
        "Type": "python-pkg",
        "Vulnerabilities": records,
    }


def _pod(*resources: dict) -> dict:
    return {"ClusterName": "kind-probe", "Resources": list(resources)}


@pytest.mark.parametrize("target", ["/etc/app.env", "etc/app.env"])
def test_a_secret_in_each_of_two_images_of_a_pod_is_two_findings(
    tmp_path: Path, target: str
) -> None:
    """A pod's app and sidecar images each hold a secret that one rule finds at
    the same line of a file of the same name. Through `gather_results`, which
    deduplicates by id: each stays, and its path names its image. trivy writes
    such a file as `/<path>` (#1624), with the layer that holds it; written
    without the `/`, the file is still no image config, which has no layer."""
    layer = {"Digest": "sha256:c1", "DiffID": "sha256:c2"}
    app = _in_image(_metadata((APP,)), _file_secret(layer, target))
    sidecar = _in_image(_metadata((SIDECAR,)), _file_secret(layer, target))

    findings, _ = _report(tmp_path / "both", _pod(app, sidecar))

    assert sorted(f["location"]["path"] for f in findings) == [
        "shop/Pod/web/registry.example/app:1/etc/app.env",
        "shop/Pod/web/registry.example/sidecar:2/etc/app.env",
    ]
    assert len({f["id"] for f in findings}) == 2
    # An image's finding keeps its id whatever else the cluster holds.
    alone, _ = _report(tmp_path / "alone", _pod(app))
    assert [f["id"] for f in alone] == [
        f["id"]
        for f in findings
        if f["location"]["path"] == "shop/Pod/web/registry.example/app:1/etc/app.env"
    ]


@pytest.mark.parametrize(
    ("target", "package_path", "inside"),
    [
        pytest.param("Python", PIP, PIP, id="python-packages"),
        pytest.param("usr/local/bin/app", None, "usr/local/bin/app", id="binary"),
    ],
)
def test_one_package_in_each_of_two_images_of_a_pod_is_two_findings(
    tmp_path: Path, target: str, package_path: str | None, inside: str
) -> None:
    """The same advisory for the same package at the same version, in a
    language-package result of the same `Target` in two images of one pod. A
    vulnerability's id holds its package and version, and nothing that tells
    the two images apart but the path."""
    app = _in_image(_metadata((APP,)), _packages(target, package_path))
    sidecar = _in_image(_metadata((SIDECAR,)), _packages(target, package_path))

    findings, _ = _report(tmp_path, _pod(app, sidecar))

    assert sorted(f["location"]["path"] for f in findings) == [
        f"shop/Pod/web/{APP}/{inside}",
        f"shop/Pod/web/{SIDECAR}/{inside}",
    ]
    assert len({f["id"] for f in findings}) == 2


def test_one_package_at_two_paths_of_one_image_is_two_findings(
    tmp_path: Path,
) -> None:
    """pip at one version, installed twice in one image. trivy lists an image's
    Python packages under the `Target` `Python`, each with the file it read the
    package from in `PkgPath`. Through `gather_results`."""
    venv = "opt/venv/lib/python3.9/site-packages/pip-20.3.1.dist-info/METADATA"
    image = _in_image(_metadata((APP,)), _packages("Python", PIP, venv))

    findings, _ = _report(tmp_path, _pod(image))

    assert sorted(f["location"]["path"] for f in findings) == [
        f"shop/Pod/web/{APP}/{venv}",
        f"shop/Pod/web/{APP}/{PIP}",
    ]
    assert len({f["id"] for f in findings}) == 2


LAYER = {"Digest": "sha256:a2", "DiffID": "sha256:a3"}


@pytest.mark.parametrize(
    ("tags", "digests", "image_id", "name"),
    [
        pytest.param(
            (APP, "registry.example/app:latest"),
            ("registry.example/a@sha256:a1",),
            "sha256:a0",
            APP,
            id="tag",
        ),
        pytest.param(
            (), ("registry.example/b@sha256:b1",), "sha256:b0", None, id="digest"
        ),
        pytest.param(
            ("", "  "),
            (" ", "registry.example/b@sha256:b1"),
            "sha256:b0",
            "registry.example/b@sha256:b1",
            id="blank-tags",
        ),
        pytest.param(("  ", APP), (), "sha256:b0", APP, id="blank-then-tag"),
        pytest.param((), (), "sha256:c0", "sha256:c0", id="id"),
        pytest.param((" ",), ("",), " sha256:c0 ", "sha256:c0", id="blank-names-id"),
        pytest.param((), (), "registry.example/c", "", id="id-with-slash"),
        pytest.param((), (), None, "", id="no-name"),
    ],
)
def test_an_image_is_named_by_its_tag_else_its_digest_else_its_id(
    tmp_path: Path,
    tags: tuple[str, ...],
    digests: tuple[str, ...],
    image_id: str | None,
    name: str | None,
) -> None:
    """From the image's own `Metadata` only: the smallest tag, else the
    smallest digest, else the image's id; a blank one is passed over. The
    record's layer never names it, since every image built on a layer holds
    it: an image entry whose metadata gives no name, though not empty, is
    placed without one, with no layer in its path. Through `gather_results`."""
    image = _in_image(_metadata(tags, digests, image_id), _file_secret(LAYER))
    name = "registry.example/b@sha256:b1" if name is None else name

    findings, _ = _report(tmp_path, _pod(image))

    assert [f["location"]["path"] for f in findings] == [
        "/".join(part for part in ("shop/Pod/web", name, "etc/app.env") if part)
    ]


def test_an_images_name_does_not_depend_on_the_order_of_its_tags(
    tmp_path: Path,
) -> None:
    """trivy may list an image's tags in either order."""
    tags = (APP, "registry.example/app:latest")
    one, _ = _report(tmp_path / "one", _pod(_in_image(_metadata(tags), _file_secret())))
    other, _ = _report(
        tmp_path / "other", _pod(_in_image(_metadata(tags[::-1]), _file_secret()))
    )

    assert [f["location"]["path"] for f in one] == [f"shop/Pod/web/{APP}/etc/app.env"]
    assert [f["id"] for f in one] == [f["id"] for f in other]


@pytest.mark.parametrize("found", ["secret", "vulnerability"])
def test_two_untagged_images_on_one_layer_are_two_findings(
    tmp_path: Path, found: str
) -> None:
    """Two images of one pod with no tag and no digest, built on one base
    layer that holds the same secret, or the same vulnerable package: each
    is named by its own id. Through `gather_results`, which deduplicates by
    id."""
    shared = {"Digest": "sha256:a2", "DiffID": "sha256:a3"}

    def image(image_id: str) -> dict:
        if found == "secret":
            result = _file_secret(dict(shared))
        else:
            result = _packages("Python", PIP)
            result["Vulnerabilities"][0]["Layer"] = dict(shared)
        return _in_image(_metadata(image_id=image_id), result)

    findings, _ = _report(tmp_path, _pod(image("sha256:01"), image("sha256:02")))

    inside = "etc/app.env" if found == "secret" else PIP
    assert sorted(f["location"]["path"] for f in findings) == [
        f"shop/Pod/web/sha256:01/{inside}",
        f"shop/Pod/web/sha256:02/{inside}",
    ]
    assert len({f["id"] for f in findings}) == 2


def test_a_target_that_names_its_image_names_it_once(tmp_path: Path) -> None:
    """trivy's `Target` names the image for its OS packages, as `<image> (<os>
    <version>)`, and for a secret it found in the image's config, whose `Target`
    is the image (as #1624 measured it for `trivy image`). Two images of one
    pod, each with both: each path holds its image once."""

    def image(name: str, tag: str, os: str) -> dict:
        packages = {
            "Target": f"{name} ({os})",
            "Class": "os-pkgs",
            "Type": "alpine",
            "Vulnerabilities": [_vulnerability()],
        }
        config = {"Target": name, "Class": "secret", "Secrets": [_secret(18)]}
        return _in_image(_metadata((tag,)), packages, config)

    alpine = "docker.io/library/alpine:3.12.0"
    document = _pod(
        image(alpine, "alpine:3.12.0", "alpine 3.12.0"),
        image(APP, APP, "alpine 3.20.3"),
    )

    findings, _ = _report(tmp_path, document)

    assert sorted(f["location"]["path"] for f in findings) == [
        f"shop/Pod/web/{alpine}",
        f"shop/Pod/web/{alpine} (alpine 3.12.0)",
        f"shop/Pod/web/{APP}",
        f"shop/Pod/web/{APP} (alpine 3.20.3)",
    ]


STABLE = "registry.example/app:stable"
DIGEST = "registry.example/app@sha256:d1"
OS = "alpine 3.12.0"


def _os_packages(target: str) -> dict:
    """An image's OS-package result at `target`, with one advisory."""
    return {
        "Target": target,
        "Class": "os-pkgs",
        "Type": "alpine",
        "Vulnerabilities": [_vulnerability()],
    }


@pytest.mark.parametrize(
    ("alone", "more", "target"),
    [
        pytest.param(
            _metadata((STABLE,)),
            _metadata((STABLE, APP)),
            f"{STABLE} ({OS})",
            id="a-second-tag",
        ),
        pytest.param(
            _metadata(digests=(DIGEST,)),
            _metadata((APP,), (DIGEST,)),
            f"{DIGEST} ({OS})",
            id="a-digest",
        ),
    ],
)
def test_a_tag_added_to_an_image_moves_no_finding_whose_target_names_it(
    tmp_path: Path, alone: list, more: list, target: str
) -> None:
    """A pod runs `registry.example/app:stable`, and trivy names the image so in
    its OS packages' `Target`. A second tag listed for the same image sorts
    first and becomes the image's chosen name; the `Target` still names the
    image, by another of its names, so the finding keeps its path and its id.
    The same for a `Target` that names the image by a digest its `RepoDigests`
    holds, where a tag is the chosen name. Through `gather_results`."""
    one, _ = _report(tmp_path / "one", _pod(_in_image(alone, _os_packages(target))))
    two, _ = _report(tmp_path / "two", _pod(_in_image(more, _os_packages(target))))

    assert [f["location"]["path"] for f in one] == [f"shop/Pod/web/{target}"]
    assert [f["location"]["path"] for f in two] == [f"shop/Pod/web/{target}"]
    assert [f["id"] for f in one] == [f["id"] for f in two]


@pytest.mark.parametrize(
    ("metadata", "result"),
    [
        pytest.param(
            _metadata((STABLE, APP)),
            _os_packages(f"{STABLE}@sha256:d2 ({OS})"),
            id="a-tag-and-a-digest",
        ),
        pytest.param(
            _metadata(("alpine:3.12.0", "alpine:3.11.0")),
            _os_packages(IMAGE),
            id="trivys-full-reference",
        ),
        pytest.param(
            _metadata(image_id="sha256:ff"),
            _os_packages(f"sha256:ff ({OS})"),
            id="the-image-id",
        ),
        pytest.param(
            _metadata((STABLE, APP)),
            {"Target": STABLE, "Class": "secret", "Secrets": [_secret(18)]},
            id="an-image-configs-secret",
        ),
        pytest.param(
            _metadata((f" {STABLE} ", APP)),
            _os_packages(f"{STABLE} ({OS})"),
            id="a-tag-with-spaces",
        ),
        pytest.param(
            [
                {
                    "RepoTags": [None, 7, {}, "", " ", STABLE, APP],
                    "RepoDigests": [[], " ", 7],
                    "ImageID": "sha256:ff",
                }
            ],
            _os_packages(f"{STABLE} ({OS})"),
            id="odd-members",
        ),
    ],
)
def test_a_target_that_names_the_image_by_any_of_its_names_is_its_path(
    tmp_path: Path, metadata: list, result: dict
) -> None:
    """Whether a `Target` names the image is decided against every name the
    image has, not the one chosen for it: each tag and digest that is a string
    and not blank, stripped, and its id. The `Target` before `" ("` names it
    when it is one of them or ends in `/` and one, alone or followed by `@` and
    a digest, as a pod that pins its image writes it. Members that are not
    strings, or blank, are passed over, and nothing raises. Through
    `gather_results`."""
    findings, _ = _report(tmp_path, _pod(_in_image(metadata, result)))

    assert [f["location"]["path"] for f in findings] == [
        f"shop/Pod/web/{result['Target']}"
    ]


@pytest.mark.parametrize(
    ("metadata", "reference", "image"),
    [
        pytest.param(
            _metadata(("", " ", STABLE, "app:1")),
            "registry.example/other:1",
            "app:1",
            id="another-image",
        ),
        pytest.param(
            _metadata(("", " ", STABLE, "app:1")),
            "registry.example/myapp:1",
            "app:1",
            id="a-name-at-its-end-with-no-slash",
        ),
        pytest.param(
            _metadata(("", " ", STABLE, "app:1")),
            "mirror.example/app:1/base",
            "app:1",
            id="a-name-in-its-middle",
        ),
        pytest.param(_metadata(("", " ", STABLE, "app:1")), "", "app:1", id="empty"),
        pytest.param(
            _metadata(("", " ", STABLE, "app:1")),
            "registry.example/",
            "app:1",
            id="ending-in-a-slash",
        ),
        pytest.param(
            _metadata((STABLE, APP)),
            "registry.example/app",
            APP,
            id="no-tag-where-each-tag-has-one",
        ),
        pytest.param(
            _metadata((STABLE, APP)),
            f"{STABLE}@latest",
            APP,
            id="an-at-with-no-digest",
        ),
        pytest.param(
            [{"RepoTags": STABLE, "RepoDigests": {STABLE: 1}, "ImageID": "sha256:ff"}],
            STABLE,
            "sha256:ff",
            id="names-not-lists",
        ),
    ],
)
def test_a_target_that_names_none_of_the_images_names_is_a_place_inside(
    tmp_path: Path, metadata: list, reference: str, image: str
) -> None:
    """A `Target` that names none of the image's names is a place inside the
    image, at `<resource>/<image>/<Target>`: one that only ends in a name with
    no `/` before it, holds one in its middle, is empty or ends in `/` (beside
    blank tags), names the image in a form the rule does not know, or follows
    a tag with `@` and no digest. A `RepoTags` or `RepoDigests` that is not a
    list gives no name. Through `gather_results`."""
    target = f"{reference} ({OS})"

    findings, _ = _report(tmp_path, _pod(_in_image(metadata, _os_packages(target))))

    assert [f["location"]["path"] for f in findings] == [
        f"shop/Pod/web/{image}/{target}"
    ]


def test_two_images_each_named_by_a_tag_not_chosen_are_two_findings(
    tmp_path: Path,
) -> None:
    """Two images of one pod, each with two tags, and each named in its own OS
    packages' `Target` by the tag that is not chosen. Through
    `gather_results`, which deduplicates by id."""
    app = f"{STABLE} ({OS})"
    sidecar = "registry.example/sidecar:stable (alpine 3.20.3)"
    document = _pod(
        _in_image(_metadata((STABLE, APP), image_id="sha256:a0"), _os_packages(app)),
        _in_image(
            _metadata(
                ("registry.example/sidecar:stable", SIDECAR), image_id="sha256:b0"
            ),
            _os_packages(sidecar),
        ),
    )

    findings, _ = _report(tmp_path, document)

    assert sorted(f["location"]["path"] for f in findings) == [
        f"shop/Pod/web/{app}",
        f"shop/Pod/web/{sidecar}",
    ]
    assert len({f["id"] for f in findings}) == 2


MISSING = object()


@pytest.mark.parametrize(
    ("metadata", "name"),
    [
        pytest.param(MISSING, "", id="missing"),
        pytest.param(None, "", id="null"),
        pytest.param([], "", id="empty"),
        pytest.param({"RepoTags": [APP]}, "", id="an-object"),
        pytest.param(APP, "", id="a-string"),
        pytest.param([None], "", id="null-in-list"),
        pytest.param([APP], "", id="string-in-list"),
        pytest.param([{"RepoTags": APP, "RepoDigests": {}}], "", id="names-not-lists"),
        pytest.param(
            [{"RepoTags": [None, APP], "RepoDigests": [7]}],
            APP,
            id="names-not-strings",
        ),
        pytest.param(
            [{"RepoTags": [APP]}, {"RepoTags": [SIDECAR]}], "", id="two-objects"
        ),
    ],
)
def test_odd_metadata_raises_nothing_and_loses_no_finding(
    tmp_path: Path, metadata: object, name: str
) -> None:
    """An exception in the adapter loses the whole cluster's report. An odd
    `Metadata` names no image, but for the strings among its names, nor do its
    records' odd `Layer` and `PkgPath`, and the image beside it keeps its
    finding and its name. Through `gather_results`."""
    secret = _file_secret()
    secret["Secrets"][0]["Layer"] = "sha256:odd"
    packages = _packages("Python", PIP)
    packages["Vulnerabilities"][0] |= {"Layer": ["sha256:odd"], "PkgPath": 7}
    odd = _in_image(metadata, secret, packages, name="odd")
    if metadata is MISSING:
        del odd["Metadata"]
    valid = _in_image(_metadata((APP,)), _file_secret())

    findings, _ = _report(tmp_path, _pod(odd, valid))

    odd_place = "/".join(part for part in ("shop/Pod/odd", name) if part)
    assert sorted(f["location"]["path"] for f in findings) == [
        f"{odd_place}/Python",
        f"{odd_place}/etc/app.env",
        f"shop/Pod/web/{APP}/etc/app.env",
    ]


def _binary(target: str) -> dict:
    """A vulnerable binary that trivy lists at an image's `Target`, with no
    `PkgPath`."""
    result = _packages(target, None)
    result["Class"] = "lang-pkgs"
    result["Type"] = "gobinary"
    return result


@pytest.mark.parametrize(
    "target",
    [
        pytest.param("manager", id="the-pod-name"),
        pytest.param("Pod/manager", id="kind-and-name"),
        pytest.param("shop-Pod-manager-3464693276.yaml", id="manifest-copy-shape"),
    ],
)
def test_a_binary_named_like_its_pod_keeps_its_image_and_file(
    tmp_path: Path, target: str
) -> None:
    """A pod `manager` whose two images each hold a vulnerable binary at their
    root, which trivy lists as `Target: manager`. The entry is an image's, so
    the shortcuts for a manifest's own `Target` do not apply. Through
    `gather_results`."""
    app = _in_image(_metadata((APP,)), _binary(target), name="manager")
    sidecar = _in_image(_metadata((SIDECAR,)), _binary(target), name="manager")

    findings, _ = _report(tmp_path, _pod(app, sidecar))

    assert sorted(f["location"]["path"] for f in findings) == [
        f"shop/Pod/manager/{APP}/{target}",
        f"shop/Pod/manager/{SIDECAR}/{target}",
    ]
    assert len({f["id"] for f in findings}) == 2


@pytest.mark.parametrize(
    ("target", "layer"),
    [
        pytest.param("/manager", LAYER, id="file-named-like-the-pod"),
        pytest.param("etc/app.env", None, id="layerless-relative"),
        pytest.param("manager", None, id="layerless-pod-name"),
    ],
)
def test_a_secret_in_each_of_two_images_named_like_its_pod_is_two_findings(
    tmp_path: Path, target: str, layer: dict | None
) -> None:
    """One rule, one line, the same `Target` in two images of the pod
    `manager`. A secret with no `Layer` whose `Target` has no leading `/` is
    an image config's only when that `Target` names this image. Through
    `gather_results`."""

    def image(tag: str) -> dict:
        secret = _file_secret(None if layer is None else dict(layer), target)
        return _in_image(_metadata((tag,)), secret, name="manager")

    findings, _ = _report(tmp_path, _pod(image(APP), image(SIDECAR)))

    inside = target.lstrip("/")
    assert sorted(f["location"]["path"] for f in findings) == [
        f"shop/Pod/manager/{APP}/{inside}",
        f"shop/Pod/manager/{SIDECAR}/{inside}",
    ]
    assert len({f["id"] for f in findings}) == 2


def test_os_packages_whose_target_names_neither_image_are_two_findings(
    tmp_path: Path,
) -> None:
    """An OS-package result whose `Target` names another image than the one
    its entry stands for is placed under that image."""
    base = "registry.example/base:1 (alpine 3.20.3)"

    def image(tag: str) -> dict:
        packages = {
            "Target": base,
            "Class": "os-pkgs",
            "Type": "alpine",
            "Vulnerabilities": [_vulnerability()],
        }
        return _in_image(_metadata((tag,)), packages)

    findings, _ = _report(tmp_path, _pod(image(APP), image(SIDECAR)))

    assert sorted(f["location"]["path"] for f in findings) == [
        f"shop/Pod/web/{APP}/{base}",
        f"shop/Pod/web/{SIDECAR}/{base}",
    ]
    assert len({f["id"] for f in findings}) == 2


@pytest.mark.parametrize("found", ["secret", "vulnerability"])
def test_an_empty_target_in_two_images_is_two_findings(
    tmp_path: Path, found: str
) -> None:
    """A result with no `Target` in an image is placed at the image."""

    def image(tag: str) -> dict:
        result = _file_secret(dict(LAYER), "") if found == "secret" else _binary("")
        return _in_image(_metadata((tag,)), result)

    findings, _ = _report(tmp_path, _pod(image(APP), image(SIDECAR)))

    assert sorted(f["location"]["path"] for f in findings) == [
        f"shop/Pod/web/{APP}",
        f"shop/Pod/web/{SIDECAR}",
    ]
    assert len({f["id"] for f in findings}) == 2


def test_an_image_with_no_name_is_no_manifest(tmp_path: Path) -> None:
    """An image entry whose metadata gives no name, with a secret at a `Target`
    that is the pod's name, beside the manifest's own secret of the same rule
    at the same line: the image's stays at its `Target`, the manifest's at the
    resource."""
    nameless = _in_image(_metadata(image_id=None), _file_secret(dict(LAYER), "web"))
    manifest = _resource(
        "shop", "Pod", "web", _copy("shop", "Pod", "web", "3464693276", _secret(2))
    )

    findings, _ = _report(tmp_path, _pod(nameless, manifest))

    assert sorted(f["location"]["path"] for f in findings) == [
        "shop/Pod/web",
        "shop/Pod/web/web",
    ]
    assert len({f["id"] for f in findings}) == 2


MARK = "marker-1705"


def _ds0013(message: str) -> dict:
    """trivy 0.74.0's Dockerfile check DS-0013, as the golden fixture holds it,
    with its quoted build command in `Message` and `CauseMetadata.Code`."""
    return {
        "Type": "Dockerfile Security Check",
        "ID": "DS-0013",
        "Title": "'RUN cd ...' to change directory",
        "Description": "Use WORKDIR instead of proliferating instructions like "
        "'RUN cd ... && do-something', which are hard to read, troubleshoot, "
        "and maintain.",
        "Message": f"RUN should not be used to change directory: '{message}'. "
        "Use 'WORKDIR' statement instead.",
        "Namespace": "builtin.dockerfile.DS013",
        "Query": "data.builtin.dockerfile.DS013.deny",
        "Resolution": "Use WORKDIR to change directory",
        "Severity": "MEDIUM",
        "PrimaryURL": "https://avd.aquasec.com/misconfig/ds-0013",
        "References": ["https://avd.aquasec.com/misconfig/ds-0013"],
        "Status": "FAIL",
        "CauseMetadata": {
            "Provider": "Dockerfile",
            "Service": "general",
            "StartLine": 34,
            "EndLine": 34,
            "Code": {"Lines": [{"Number": 34, "Content": f"RUN {message}"}]},
        },
    }


@pytest.mark.parametrize("entry", ["image", "manifest"])
def test_a_misconfigurations_message_reaches_no_cluster_finding(
    tmp_path: Path, entry: str
) -> None:
    """DS-0013 quotes the build command it found in `Message`: a value in that
    command would reach `findings.json`. Through `gather_results`, over the
    whole serialised finding."""
    command = f"cd /x && make TOKEN={MARK}"
    result = {
        "Target": "Dockerfile",
        "Class": "config",
        "Type": "dockerfile",
        "Misconfigurations": [_ds0013(command)],
    }
    if entry == "image":
        resource = _in_image(_metadata((APP,)), result)
    else:
        resource = _resource("shop", "Pod", "web", result)

    findings, out = _report(tmp_path, _pod(resource))

    assert MARK in out.read_text(encoding="utf-8")
    assert len(findings) == 1
    assert MARK not in json.dumps(findings, default=str)
    assert findings[0]["raw"]["ID"] == "DS-0013"
    assert findings[0]["raw"]["CauseMetadata"] == {
        "Provider": "Dockerfile",
        "Service": "general",
        "StartLine": 34,
        "EndLine": 34,
    }


def _marked(*names: str) -> dict:
    return {name: f"{MARK}-{name}" for name in names}


def test_no_unnamed_field_of_a_cluster_record_reaches_a_finding(
    tmp_path: Path,
) -> None:
    """A misconfiguration and a secret, each with a marker in every field
    their `raw` leaves out, at the top of the record and under `CauseMetadata`
    and `Layer`, and in a field trivy does not write today. Through
    `gather_results`, over the whole serialised findings."""
    misconfig = _ds0013("cd /x && make")
    misconfig |= _marked("Message", "FutureField")
    misconfig["CauseMetadata"] |= {
        "Code": {"Lines": [{"Number": 34, "Content": f"{MARK}-Code"}]},
        "Occurrences": [{"Resource": f"{MARK}-Occurrences"}],
        "Resource": f"{MARK}-Resource",
        "RenderedCause": {"Raw": f"{MARK}-RenderedCause"},
        "FutureField": f"{MARK}-CauseFuture",
    }
    misconfig["Layer"] = _marked("Digest", "DiffID", "CreatedBy", "FutureLayer")
    secret = _secret(2, {"Digest": "sha256:c1", "DiffID": "sha256:c2"})
    secret |= {
        "Code": _lines(f"{MARK}-SecretCode"),
        "Match": f"{MARK}-Match",
        "Offset": f"{MARK}-Offset",
        "FutureField": f"{MARK}-SecretFuture",
        "CauseMetadata": {"FutureField": f"{MARK}-SecretCause"},
    }
    secret["Layer"] |= {
        "CreatedBy": f"{MARK}-SecretCreatedBy",
        "FutureField": f"{MARK}-SecretFutureLayer",
    }
    config = {
        "Target": "Dockerfile",
        "Class": "config",
        "Misconfigurations": [misconfig],
    }
    image = _in_image(_metadata((APP,)), config, _file_secret(), name="web")
    image["Results"][1]["Secrets"] = [secret]
    document = _pod(image)
    # Counted in the report as trivy wrote it: the report then takes the two
    # `CreatedBy` out of `trivy.json`, which is no finding.
    planted = sorted(set(re.findall(rf"{MARK}-\w+", json.dumps(document))))

    findings, _ = _report(tmp_path, document)

    assert len(planted) == 18
    assert len(findings) == 2
    assert [m for m in planted if m in json.dumps(findings, default=str)] == []
    assert MARK not in json.dumps(findings, default=str)
    raws = {f["tags"][0]: f["raw"] for f in findings}
    assert sorted(raws["misconfig"]) == [
        "CauseMetadata",
        "Description",
        "ID",
        "Namespace",
        "PrimaryURL",
        "Query",
        "References",
        "Resolution",
        "Severity",
        "Status",
        "Title",
        "Type",
    ]
    assert raws["secret"] == {
        "RuleID": "github-pat",
        "Category": "GitHub",
        "Severity": "CRITICAL",
        "Title": "GitHub Personal Access Token",
        "StartLine": 2,
        "EndLine": 2,
        "Layer": {"DiffID": "sha256:c2", "Digest": "sha256:c1"},
    }


@pytest.mark.parametrize(
    ("record", "field", "value"),
    [
        pytest.param("misconfig", "References", {"x": MARK}, id="references-a-dict"),
        pytest.param(
            "misconfig",
            "References",
            ["https://a.example", {"x": MARK}],
            id="references-with-a-dict",
        ),
        pytest.param("misconfig", "CauseMetadata.StartLine", MARK, id="cause-start"),
        pytest.param("misconfig", "CauseMetadata.EndLine", MARK, id="cause-end"),
        pytest.param("misconfig", "CauseMetadata", [MARK], id="cause-a-list"),
        pytest.param("secret", "StartLine", MARK, id="secret-start"),
        pytest.param("secret", "EndLine", MARK, id="secret-end"),
        pytest.param("secret", "Layer", MARK, id="layer-a-string"),
        pytest.param("secret", "Layer", [MARK], id="layer-a-list"),
    ],
)
def test_a_named_field_of_another_type_is_left_out(
    tmp_path: Path, record: str, field: str, value: object
) -> None:
    """A named field is copied into `raw` only when it has its type: a marker in
    one of these fields, of another type, reaches no part of the finding, and
    nothing raises (a `Title` of another type is turned into text for the title
    and message by code that every trivy output shares, which this change
    leaves). Through `gather_results`."""
    item = _ds0013("cd /x && make") if record == "misconfig" else _secret(2)
    if field.startswith("CauseMetadata."):
        item["CauseMetadata"][field.split(".")[1]] = value
    else:
        item[field] = value
    key = "Misconfigurations" if record == "misconfig" else "Secrets"
    kind = "config" if record == "misconfig" else "secret"
    result = {"Target": "Dockerfile", "Class": kind, key: [item]}

    findings, _ = _report(tmp_path, _pod(_in_image(_metadata((APP,)), result)))

    assert len(findings) == 1
    assert MARK not in json.dumps(findings, default=str)
    if field == "References" and isinstance(value, list):
        assert findings[0]["raw"]["References"] == ["https://a.example"]


@pytest.mark.parametrize(
    "layer",
    [
        pytest.param(
            {"Digest": "sha256:a1", "DiffID": "sha256:b1"}
            | _marked("CreatedBy", "FutureLayer"),
            id="layer-with-more",
        ),
        pytest.param(MARK, id="layer-a-string"),
        pytest.param([MARK], id="layer-a-list"),
    ],
)
def test_a_cluster_vulnerability_keeps_its_record_but_its_layer(
    tmp_path: Path, layer: object
) -> None:
    """A vulnerability's `raw` is the record, which the report reads, with its
    `Layer` cut down to its two digests: a layer's build command, a key trivy
    does not write today, or a `Layer` that is no object reaches no finding.
    Through `gather_results`."""
    packages = _packages("Python", PIP)
    packages["Vulnerabilities"][0]["Layer"] = layer

    findings, _ = _report(tmp_path, _pod(_in_image(_metadata((APP,)), packages)))

    assert len(findings) == 1
    assert MARK not in json.dumps(findings, default=str)
    raw = findings[0]["raw"]
    assert (raw["PkgName"], raw["PkgPath"], raw["InstalledVersion"]) == (
        "pip",
        PIP,
        "20.3.1",
    )
    if isinstance(layer, dict):
        assert raw["Layer"] == {"DiffID": "sha256:b1", "Digest": "sha256:a1"}
    else:
        assert "Layer" not in raw


# The saved `trivy.json`. Once it has read a cluster's report, the report takes
# out of it the fields that can repeat a secret trivy found, by three rules that
# decide per entry: an entry holding a secret loses its layers' build commands
# (`CreatedBy`) and its image's configuration (`ImageConfig`); an image holding
# the layer a secret record names loses its configuration; and a secret in an
# entry that is not an image's takes the manifest excerpts
# (`CauseMetadata.Code`) of its resource's misconfigurations. Every entry the
# rules do not reach keeps what trivy wrote.

# The layer a secret was found in, and a base layer images share.
LAYER_ID = "sha256:5ec7e7"
BASE_ID = "sha256:ba5e"
# Where trivy copies a value an image's build wrote: the command that built the
# secret's layer, the image's history and its environment.
CREATED_BY_VALUE = "planted-created-by-value-k8s-a1b2"
HISTORY_VALUE = "planted-history-value-k8s-c3d4"
IMAGE_ENV_VALUE = "planted-image-env-value-k8s-e5f6"
BUILD_VALUES = (CREATED_BY_VALUE, HISTORY_VALUE, IMAGE_ENV_VALUE)


def _built(
    name: str,
    tag: str,
    diff_ids: tuple[str, ...],
    *results: dict,
    namespace: str = "shop",
    kind: str = "Pod",
    planted: bool = True,
) -> dict:
    """An image of `<namespace>/<kind>/<name>` as trivy lists it: its layers
    (`DiffIDs`) and its configuration, whose history and environment hold the
    build's values when `planted`, and other text when not."""
    resource = _resource(namespace, kind, name, *results)
    resource["Metadata"] = [
        {
            "RepoTags": [tag],
            "DiffIDs": list(diff_ids),
            "ImageConfig": {
                "history": [
                    {"created_by": f"RUN echo {HISTORY_VALUE if planted else name}"}
                ],
                "config": {
                    "Env": [f"TOKEN={IMAGE_ENV_VALUE}" if planted else "PATH=/bin"],
                    "Cmd": ["serve"],
                },
            },
        }
    ]
    return resource


def _layered(target: str = "/etc/app.env") -> dict:
    """A secret trivy found in a file of an image, with its layer and the
    command that built that layer, as it was measured for `trivy image`."""
    layer = {
        "Digest": "sha256:c1",
        "DiffID": LAYER_ID,
        "CreatedBy": f'RUN /bin/sh -c echo "TOKEN={CREATED_BY_VALUE}" > {target}',
    }
    return {"Target": target, "Class": "secret", "Secrets": [_secret(2, layer)]}


def _entries(out: Path) -> list:
    return json.loads(out.read_bytes())["Resources"]


def _state(out: Path) -> tuple[bytes, int, int]:
    """The file's bytes, inode and modification time: a rewrite replaces the
    file, so it changes the inode whatever it writes."""
    status = out.stat()
    return out.read_bytes(), status.st_ino, status.st_mtime_ns


def test_an_images_secret_leaves_no_build_value_in_the_saved_report(
    tmp_path: Path,
) -> None:
    """An image's secret, with the command that built its layer, in the entry
    that holds the image's configuration. Through `gather_results`: no value
    of the build command, the history or `Env` stays in `trivy.json`. The
    secret record's own `Code` and `Match`, which trivy masks itself, keep what
    they hold, the rest of the line included."""
    document = _pod(_built("web", APP, (BASE_ID, LAYER_ID), _layered()))
    assert [v for v in BUILD_VALUES if v in json.dumps(document)] == list(BUILD_VALUES)

    _, out = _report(tmp_path, document)

    text = out.read_text(encoding="utf-8")
    assert [v for v in BUILD_VALUES if v in text] == []
    expected = copy.deepcopy(document["Resources"][0])
    del expected["Results"][0]["Secrets"][0]["Layer"]["CreatedBy"]
    expected["Metadata"][0]["ImageConfig"] = {}
    assert _entries(out) == [expected]
    assert SAME_LINE_VALUE in text
    assert NEIGHBOUR_VALUE in text


def test_an_images_secret_leaves_every_other_entry_as_trivy_wrote_it(
    tmp_path: Path,
) -> None:
    """Beside the image with the secret: a clean image of the same pod and one
    of another workload, all on one base layer but neither holding the
    secret's; the image with the secret has a vulnerable package on the base
    layer too, which is no secret. Each other entry parses equal to what trivy
    wrote. The first attempt at this repair emptied every image's
    configuration once one held a secret."""
    packages = _packages("Python", PIP)
    packages["Vulnerabilities"][0]["Layer"] = {"Digest": "sha256:a1", "DiffID": BASE_ID}
    document = _pod(
        _built("web", APP, (BASE_ID, LAYER_ID), _layered(), packages),
        _built(
            "web",
            SIDECAR,
            (BASE_ID, "sha256:51dec4"),
            _os_packages(f"{SIDECAR} ({OS})"),
            planted=False,
        ),
        _built(
            "api",
            "registry.example/api:3",
            (BASE_ID, "sha256:a91"),
            _os_packages(f"registry.example/api:3 ({OS})"),
            kind="Deployment",
            planted=False,
        ),
    )

    _, out = _report(tmp_path, document)

    entries = _entries(out)
    assert entries[0]["Metadata"][0]["ImageConfig"] == {}
    assert entries[1:] == document["Resources"][1:]


def test_an_images_secret_listed_apart_empties_each_image_holding_its_layer(
    tmp_path: Path,
) -> None:
    """Where `trivy k8s` lists an image's secret, in the image's own entry or
    in another, was not measured. With the secret in an entry of its own, each
    image whose `DiffIDs` hold the secret's layer loses its configuration, of
    the same pod or of another workload: every image built on that layer holds
    the line that built it. An image that does not hold the layer keeps its
    own. The entry of the secret is no image's, so it takes the excerpts of
    its pod's misconfigurations too, though its record names a layer."""
    document = _pod(
        _resource("shop", "Pod", "web", _layered()),
        _built("web", APP, (BASE_ID, LAYER_ID), _os_packages(f"{APP} ({OS})")),
        _built(
            "web",
            SIDECAR,
            (BASE_ID,),
            _os_packages(f"{SIDECAR} ({OS})"),
            planted=False,
        ),
        _built("api", "registry.example/api:3", (LAYER_ID,), kind="Deployment"),
        _built(
            "api",
            "registry.example/api-proxy:3",
            (BASE_ID, "sha256:a91"),
            kind="Deployment",
            planted=False,
        ),
        _resource(
            "shop", "Pod", "web", _config("Pod", "web", _misconfig("KSV-0001", 15))
        ),
    )

    _, out = _report(tmp_path, document)

    entries = _entries(out)
    assert "CreatedBy" not in entries[0]["Results"][0]["Secrets"][0]["Layer"]
    for emptied in (1, 3):
        expected = copy.deepcopy(document["Resources"][emptied])
        expected["Metadata"][0]["ImageConfig"] = {}
        assert entries[emptied] == expected
    assert [entries[2], entries[4]] == [document["Resources"][i] for i in (2, 4)]
    text = out.read_text(encoding="utf-8")
    assert [v for v in (*BUILD_VALUES, ENV_VALUE) if v in text] == []


def test_a_manifests_secret_takes_the_excerpts_of_its_own_resource_alone(
    tmp_path: Path,
) -> None:
    """A pod whose manifest holds a secret: trivy masks it in the secret's
    entry and quotes it in clear in the excerpt of the pod's misconfiguration
    entry (measured on 0.74.0: 38 copies, all there). The pod's excerpts go,
    the rest of their `CauseMetadata` stays. The excerpts of a pod of the same
    name in another namespace, of a ConfigMap of the same namespace and name
    and of a cluster-wide resource stay, and so does the pod's image. The
    findings read from the cleaned file are those read from the original."""
    document = _pod(
        _resource(
            "planted",
            "Pod",
            "planted-pod",
            _config(
                "Pod",
                "planted-pod",
                _misconfig("KSV-0001", 15),
                _misconfig("KSV-0017", 15),
            ),
        ),
        _resource(
            "planted",
            "Pod",
            "planted-pod",
            _copy("planted", "Pod", "planted-pod", "3464693276", _secret(6)),
        ),
        _image("planted", "Pod", "planted-pod"),
        _resource(
            "other",
            "Pod",
            "planted-pod",
            _config("Pod", "planted-pod", _misconfig("KSV-0001", 15)),
        ),
        _resource(
            "planted",
            "ConfigMap",
            "planted-pod",
            _config("ConfigMap", "planted-pod", _misconfig("KSV-0109", 3)),
        ),
        _resource(
            "",
            "ClusterRole",
            "admin",
            _config("ClusterRole", "admin", _misconfig("KSV-0056", 42)),
        ),
    )
    original = _findings(_output(tmp_path / "original", document))

    _, out = _report(tmp_path / "report", document)

    entries = _entries(out)
    expected = copy.deepcopy(document["Resources"][0])
    for record in expected["Results"][0]["Misconfigurations"]:
        del record["CauseMetadata"]["Code"]
    assert entries[0] == expected
    assert entries[0]["Results"][0]["Misconfigurations"][0]["CauseMetadata"] == {
        "Provider": "Kubernetes",
        "Service": "general",
        "StartLine": 15,
        "EndLine": 19,
    }
    assert entries[1:] == document["Resources"][1:]
    assert ENV_VALUE not in json.dumps(entries[:3])
    assert _findings(out) == original


@pytest.mark.parametrize(
    "namespace", [MISSING, "", None], ids=["missing", "empty", "null"]
)
def test_a_missing_empty_or_null_namespace_is_one_resource(
    tmp_path: Path, namespace: object
) -> None:
    """A cluster-wide resource has no namespace, and trivy leaves the key out.
    An entry of it whose namespace is empty or null names the same resource,
    as a finding's path reads it, so its excerpt goes with the secret's."""
    secret = _resource(
        "", "ClusterRole", "admin", _copy("", "ClusterRole", "admin", "17", _secret(4))
    )
    config = _resource(
        "",
        "ClusterRole",
        "admin",
        _config("ClusterRole", "admin", _misconfig("KSV-0056", 42)),
    )
    if namespace is not MISSING:
        config = {"Namespace": namespace} | config

    _, out = _report(tmp_path, _pod(secret, config))

    cause = _entries(out)[1]["Results"][0]["Misconfigurations"][0]["CauseMetadata"]
    assert "Code" not in cause
    assert cause["StartLine"] == 42


def test_a_manifests_secret_takes_the_excerpts_in_its_resources_images_too(
    tmp_path: Path,
) -> None:
    """The excerpts go in all of the resource's entries, its images' included;
    the image keeps its configuration, which no secret record ties to it."""
    dockerfile = {
        "Target": "Dockerfile",
        "Class": "config",
        "Type": "dockerfile",
        "Misconfigurations": [_ds0013("cd /x && make")],
    }
    image = _built("web", APP, (BASE_ID,), dockerfile, planted=False)
    secret = _resource(
        "shop", "Pod", "web", _copy("shop", "Pod", "web", "17", _secret(6))
    )

    _, out = _report(tmp_path, _pod(secret, image))

    expected = copy.deepcopy(image)
    del expected["Results"][0]["Misconfigurations"][0]["CauseMetadata"]["Code"]
    assert _entries(out)[1] == expected


def test_an_images_secret_takes_no_excerpt(tmp_path: Path) -> None:
    """The excerpts go for a secret in an entry that is not an image's. With
    the secret in the pod's image, the excerpt of the pod's manifest stays."""
    manifest = _resource(
        "shop", "Pod", "web", _config("Pod", "web", _misconfig("KSV-0001", 15))
    )
    document = _pod(manifest, _built("web", APP, (BASE_ID, LAYER_ID), _layered()))

    _, out = _report(tmp_path, document)

    entries = _entries(out)
    assert entries[0] == manifest
    assert entries[1]["Metadata"][0]["ImageConfig"] == {}


@pytest.mark.parametrize("code", [{}, None], ids=["empty", "null"])
def test_an_empty_excerpt_stays_and_is_not_counted(
    tmp_path: Path, code: object
) -> None:
    """A pod whose manifest holds a secret, with two misconfigurations: one
    excerpt holds lines and goes, the other is empty and holds nothing to take.
    That one stays as trivy wrote it and is not counted."""
    config = _config(
        "Pod", "web", _misconfig("KSV-0001", 15), _misconfig("KSV-0017", 15)
    )
    config["Misconfigurations"][1]["CauseMetadata"]["Code"] = code
    document = _pod(
        _resource("shop", "Pod", "web", _copy("shop", "Pod", "web", "17", _secret(6))),
        _resource("shop", "Pod", "web", config),
    )
    out = _output(tmp_path / "individual-k8s" / "kind-probe_all", document)

    assert redact_secret_outputs([out]) == 1

    records = _entries(out)[1]["Results"][0]["Misconfigurations"]
    assert "Code" not in records[0]["CauseMetadata"]
    assert records[1]["CauseMetadata"]["Code"] == code


@pytest.mark.parametrize(
    ("shape", "emptied"),
    [("one-image", 1), ("two-objects", 2), ("an-object", 1)],
)
def test_an_entry_holding_a_secret_empties_each_image_config_in_its_metadata(
    tmp_path: Path, shape: str, emptied: int
) -> None:
    """An entry holding a secret loses the configuration in its `Metadata`, as
    the list of one image trivy writes, a list of more objects, or one object
    as `trivy image` writes it at the top; the key stays."""
    image = {"ImageConfig": {"history": [{"created_by": f"RUN echo {HISTORY_VALUE}"}]}}
    metadata = {
        "one-image": [image],
        "two-objects": [image, copy.deepcopy(image)],
        "an-object": image,
    }[shape]
    entry = _resource(
        "shop", "Pod", "web", _copy("shop", "Pod", "web", "17", _secret(6))
    )
    out = _output(
        tmp_path / "individual-k8s" / "kind-probe_all",
        _pod(entry | {"Metadata": metadata}),
    )

    assert redact_secret_outputs([out]) == emptied

    assert HISTORY_VALUE not in out.read_text(encoding="utf-8")
    assert '"ImageConfig": {}' in out.read_text(encoding="utf-8")


def test_a_report_with_no_secret_is_not_rewritten(tmp_path: Path) -> None:
    """No secret anywhere, though a secret result with an empty list: the
    excerpts, the image's configuration and a layer's build command (which a
    later trivy could write on a vulnerability) stay, and the file is not
    written again. It is written without the indent a rewrite uses and with a
    trailing newline, so a rewrite would change its bytes."""
    packages = _packages("Python", PIP)
    packages["Vulnerabilities"][0]["Layer"]["CreatedBy"] = f"RUN {CREATED_BY_VALUE}"
    document = _pod(
        _resource(
            "shop", "Pod", "web", _config("Pod", "web", _misconfig("KSV-0001", 15))
        ),
        _built("web", APP, (BASE_ID, LAYER_ID), packages),
        _resource(
            "shop", "Pod", "web", {"Target": "x.yaml", "Class": "secret", "Secrets": []}
        ),
    )
    folder = tmp_path / "individual-k8s" / "kind-probe_all"
    folder.mkdir(parents=True)
    out = folder / "trivy.json"
    out.write_bytes(json.dumps(document).encode() + b"\n")
    before = _state(out)

    assert redact_secret_outputs([out]) == 0
    findings = gather_results(tmp_path)

    assert sorted(f["ruleId"] for f in findings) == ["CVE-2021-3572", "KSV-0001"]
    assert _state(out) == before


def _every_rule() -> dict:
    """A report that each rule reaches once, five fields in all: the image
    with the secret (its `CreatedBy` and `ImageConfig`), another workload's
    image on the secret's layer (its `ImageConfig`), and a pod whose manifest
    holds a secret (the excerpts of its two misconfigurations)."""
    return _pod(
        _built("web", APP, (BASE_ID, LAYER_ID), _layered()),
        _built(
            "api",
            "registry.example/api:3",
            (LAYER_ID,),
            _os_packages(f"registry.example/api:3 ({OS})"),
            namespace="ops",
            kind="Deployment",
        ),
        _resource(
            "planted",
            "Pod",
            "planted-pod",
            _copy("planted", "Pod", "planted-pod", "3464693276", _secret(6)),
        ),
        _resource(
            "planted",
            "Pod",
            "planted-pod",
            _config(
                "Pod",
                "planted-pod",
                _misconfig("KSV-0001", 15),
                _misconfig("KSV-0017", 15),
            ),
        ),
    )


def test_a_second_pass_over_a_cleaned_report_changes_nothing(tmp_path: Path) -> None:
    """The first pass takes five fields and changes no finding; the second
    takes none and does not write the file again."""
    out = _output(tmp_path / "individual-k8s" / "kind-probe_all", _every_rule())
    original = _findings(out)

    assert redact_secret_outputs([out]) == 5
    assert _findings(out) == original
    first = _state(out)

    assert redact_secret_outputs([out]) == 0
    assert _state(out) == first


def test_an_image_config_alone_in_its_metadata_is_emptied_and_moves_no_finding(
    tmp_path: Path,
) -> None:
    """An image whose `Metadata` holds `ImageConfig` alone, with a secret at a
    `Target` that is the pod's own name. Were the key removed, the entry would
    read as the pod's manifest on the next report, and the finding would move
    from `shop/Pod/web/web` to `shop/Pod/web`, with another id. Through two
    reports of one folder: the first reads the file as trivy wrote it and
    cleans it, the second reads the cleaned file."""
    image = _resource("shop", "Pod", "web", _layered("web"))
    image["Metadata"] = [
        {"ImageConfig": {"history": [{"created_by": f"RUN echo {HISTORY_VALUE}"}]}}
    ]

    first, out = _report(tmp_path, _pod(image))
    second = gather_results(tmp_path)

    assert [f["location"]["path"] for f in first] == ["shop/Pod/web/web"]
    assert [(f["location"]["path"], f["id"]) for f in second] == [
        (f["location"]["path"], f["id"]) for f in first
    ]
    assert _entries(out)[0]["Metadata"] == [{"ImageConfig": {}}]


# Values of the types trivy does not write where a list, an object or text
# belongs: each must be passed over, and what can be cleaned beside it cleaned.
ODD = [None, "text", 7, ["a"], {"a": ["b"]}]
ODD_IDS = ["null", "text", "number", "list", "object"]


def _pair(field: str, odd: object) -> list[dict]:
    """A pod's manifest secret and its misconfiguration entry, both with
    `field` of another type: both name one resource, read as text."""
    secret = _resource(
        "pair", "Pod", "pair", _copy("pair", "Pod", "pair", "17", _secret(2))
    )
    config = _resource(
        "pair", "Pod", "pair", _config("Pod", "pair", _misconfig("KSV-0001", 15))
    )
    return [entry | {field: odd} for entry in (secret, config)]


# Where an odd value goes in `_every_rule()`'s report, and how many fields it
# adds to the five that report gives: a member of each list, then a field.
ODD_SITES = {
    "resources-member": lambda r, odd: r["Resources"].insert(0, odd),
    "results-member": lambda r, odd: r["Resources"][0]["Results"].insert(0, odd),
    "secrets-member": lambda r, odd: r["Resources"][0]["Results"][0]["Secrets"].insert(
        0, odd
    ),
    "misconfigurations-member": lambda r, odd: r["Resources"][3]["Results"][0][
        "Misconfigurations"
    ].insert(0, odd),
    "metadata-member": lambda r, odd: r["Resources"][0]["Metadata"].insert(0, odd),
    "diff-ids-member": lambda r, odd: r["Resources"][1]["Metadata"][0][
        "DiffIDs"
    ].insert(0, odd),
    "results": lambda r, odd: r["Resources"].append(
        _resource("odd", "Pod", "odd") | {"Results": odd}
    ),
    "secrets": lambda r, odd: r["Resources"][0]["Results"].append(
        {"Target": "x", "Class": "secret", "Secrets": odd}
    ),
    "misconfigurations": lambda r, odd: r["Resources"][3]["Results"].append(
        {"Target": "x", "Class": "config", "Misconfigurations": odd}
    ),
    "metadata": lambda r, odd: r["Resources"].append(
        _resource("odd", "Pod", "odd", _copy("odd", "Pod", "odd", "1", _secret(1)))
        | {"Metadata": odd}
    ),
    "layer": lambda r, odd: r["Resources"][0]["Results"][0]["Secrets"].append(
        _secret(3) | {"Layer": odd}
    ),
    "diff-id": lambda r, odd: r["Resources"][0]["Results"][0]["Secrets"].append(
        _secret(3) | {"Layer": {"DiffID": odd}}
    ),
    "diff-ids": lambda r, odd: r["Resources"].append(
        _built("odd", "registry.example/odd:1", (), planted=False)
        | {"Metadata": [{"DiffIDs": odd, "ImageConfig": {"config": {}}}]}
    ),
    "cause": lambda r, odd: r["Resources"][3]["Results"][0]["Misconfigurations"].append(
        {"ID": "KSV-0002", "Status": "FAIL", "CauseMetadata": odd}
    ),
    "namespace": lambda r, odd: r["Resources"].extend(_pair("Namespace", odd)) or 1,
    "kind": lambda r, odd: r["Resources"].extend(_pair("Kind", odd)) or 1,
    "name": lambda r, odd: r["Resources"].extend(_pair("Name", odd)) or 1,
}


@pytest.mark.parametrize("odd", ODD, ids=ODD_IDS)
@pytest.mark.parametrize("site", sorted(ODD_SITES))
def test_an_odd_member_raises_nothing_and_what_is_beside_it_is_cleaned(
    tmp_path: Path, site: str, odd: object
) -> None:
    """An exception here would end the report: `gather_results` calls the
    cleaning without a `try`. A value of another type than trivy writes, as a
    member of `Resources`, `Results`, `Secrets`, `Misconfigurations`,
    `Metadata` or `DiffIDs`, or as a `Results`, `Secrets`,
    `Misconfigurations`, `Metadata`, `Layer`, `Layer.DiffID`, `DiffIDs`,
    `CauseMetadata`, `Namespace`, `Kind` or `Name`, is passed over, and the
    five fields beside it still go. A resource named by values of another
    type is the one a finding's path names, read as text."""
    report = _every_rule()
    added = ODD_SITES[site](report, odd) or 0
    out = _output(tmp_path / "individual-k8s" / "kind-probe_all", report)
    assert [v for v in (*BUILD_VALUES, ENV_VALUE) if v in json.dumps(report)] == [
        *BUILD_VALUES,
        ENV_VALUE,
    ]

    assert redact_secret_outputs([out]) == 5 + added

    text = out.read_text(encoding="utf-8")
    assert [v for v in (*BUILD_VALUES, ENV_VALUE) if v in text] == []


@pytest.mark.parametrize("odd", ODD, ids=ODD_IDS)
def test_the_report_runs_over_every_odd_member_at_once(
    tmp_path: Path, odd: object
) -> None:
    """Every odd value of one type in one report, through `gather_results`:
    the report finishes, the five fields and the excerpts of the resources
    named by odd values go, and a second pass finds nothing."""
    report = _every_rule()
    # Last site first: the fields are added before the members are inserted
    # at the front of the lists the fields' sites name by position.
    for place in reversed(list(ODD_SITES.values())):
        place(report, odd)

    findings, out = _report(tmp_path, report)

    assert isinstance(findings, list)
    text = out.read_text(encoding="utf-8")
    assert [v for v in (*BUILD_VALUES, ENV_VALUE) if v in text] == []
    assert redact_secret_outputs([out]) == 0


@pytest.mark.parametrize(
    "document",
    [
        {"Resources": None},
        {"Resources": "text"},
        {"Resources": 7},
        {"Resources": {"Kind": "Pod", "Results": [_layered()]}},
        {"Resources": [["a"], [_layered()]]},
        [{"Resources": [_built("web", APP, (LAYER_ID,), _layered())]}],
        "text",
    ],
    ids=[
        "null",
        "text",
        "number",
        "object",
        "lists",
        "a-list-at-the-top",
        "text-at-the-top",
    ],
)
def test_a_report_whose_resources_are_odd_is_left_as_it_is(
    tmp_path: Path, document: object
) -> None:
    """A report whose `Resources` is no list of entries, or that is no object
    at all, has nothing to clean and is not written again."""
    folder = tmp_path / "individual-k8s" / "kind-probe_all"
    folder.mkdir(parents=True)
    out = folder / "trivy.json"
    out.write_bytes(json.dumps(document).encode())
    before = _state(out)

    assert redact_secret_outputs([out]) == 0
    assert _state(out) == before


def _nested(depth: int) -> str:
    """A JSON array `depth` levels deep, written as text: Python's JSON writer
    would give up before it."""
    return "[" * depth + "1" + "]" * depth


def _writes_again(text: str) -> bool:
    """Whether this Python can write `text`, once read, with an indent."""
    try:
        json.dumps(json.loads(text), indent=2)
    except RecursionError:
        return False
    return True


def _gives_up(*args: object, **kwargs: object) -> str:
    raise RecursionError("maximum recursion depth exceeded")


@pytest.mark.parametrize(
    ("place", "depth"),
    [
        pytest.param("image-results", 500, id="image-results"),
        pytest.param("cluster-results", 500, id="cluster-results"),
        pytest.param("clean-entry-beside-a-secret", 1000, id="clean-entry"),
    ],
)
def test_a_report_nested_too_deep_to_clean_is_named_and_left_as_it_is(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    place: str,
    depth: int,
) -> None:
    """A report this deep parses, and its cleaning goes deeper than Python
    allows: under the `Results` of an image output (`trivy image`) or of a
    cluster's entry holding a secret, or, for an entry the rules never walk
    beside one that holds a secret, when the cleaned report is written again
    with an indent. It is named at WARNING and left as trivy wrote it; the
    report goes on.

    Python 3.12 gives up on that last one by itself. 3.13 and later write it
    (measured on 3.13.5, 3.14.10 and 3.15.2, to 9,000 levels), so there a
    writer that gives up stands in for it."""
    secret = json.dumps(_layered())
    image = json.dumps(_built("web", APP, (BASE_ID, LAYER_ID), _layered()))
    if place == "image-results":
        text = (
            '{"Metadata": {"ImageConfig": {"history": []}}, '
            f'"Results": [{secret}, {_nested(depth)}]}}'
        )
    elif place == "cluster-results":
        entry = image.replace('"Results": [', f'"Results": [{_nested(depth)}, ', 1)
        text = f'{{"ClusterName": "kind-probe", "Resources": [{entry}]}}'
    else:
        deep = f'{{"Kind": "ConfigMap", "Name": "deep", "Results": {_nested(depth)}}}'
        text = f'{{"ClusterName": "kind-probe", "Resources": [{image}, {deep}]}}'
        if _writes_again(text):
            stand_in = SimpleNamespace(loads=json.loads, dumps=_gives_up)
            monkeypatch.setattr(secret_output_redaction, "json", stand_in)
    folder = tmp_path / "individual-k8s" / "kind-probe_all"
    folder.mkdir(parents=True)
    out = folder / "trivy.json"
    out.write_bytes(text.encode())
    assert json.loads(text)
    before = _state(out)

    with caplog.at_level(logging.WARNING):
        assert redact_secret_outputs([out]) == 0

    assert _state(out) == before
    assert [
        r.getMessage()
        for r in caplog.records
        if r.levelno == logging.WARNING and str(out) in r.getMessage()
    ] == [f"{out} is nested too deeply to clean, so it may still hold secrets"]


def test_a_report_with_resources_and_results_is_cleaned_in_both(
    tmp_path: Path,
) -> None:
    """A report with a top-level `Results` and `Resources`: each is cleaned by
    its own rules: the top-level image's metadata as for `trivy image`, which
    removes its `ImageConfig`, and each cluster entry as above."""
    document = _pod(_built("web", APP, (BASE_ID, LAYER_ID), _layered()))
    document["Metadata"] = {
        "OS": {"Family": "alpine"},
        "ImageConfig": {"history": [{"created_by": f"RUN echo {HISTORY_VALUE}"}]},
    }
    document["Results"] = [_layered()]
    out = _output(tmp_path / "individual-k8s" / "kind-probe_all", document)

    assert redact_secret_outputs([out]) == 4

    cleaned = json.loads(out.read_bytes())
    assert [v for v in BUILD_VALUES if v in json.dumps(cleaned)] == []
    assert cleaned["Metadata"] == {"OS": {"Family": "alpine"}}
    assert cleaned["Resources"][0]["Metadata"][0]["ImageConfig"] == {}
    assert "CreatedBy" not in cleaned["Results"][0]["Secrets"][0]["Layer"]
