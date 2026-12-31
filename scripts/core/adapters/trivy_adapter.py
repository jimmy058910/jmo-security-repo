#!/usr/bin/env python3
"""
Trivy adapter - Maps Aqua Trivy vulnerability scanner JSON to CommonFinding schema.

Plugin Architecture (v0.9.0):
- Uses @adapter_plugin decorator for auto-discovery
- Inherits from AdapterPlugin base class
- Returns Finding objects (not dicts)
- Auto-loaded by plugin registry

v1.0.0 Feature #1:
- Comprehensive vulnerability scanner
- Container images, filesystems, git repos, IaC
- Multi-source vulnerability data (NVD, GHSA, etc.)
- OS and language package detection

Tool Version: 0.50.0+
Output Format: JSON with Results array
Exit Codes: 0 (clean), 1 (findings), 2 (error)

Scan Modes:
- trivy image: Container image scanning
- trivy fs: Filesystem scanning
- trivy repo: Git repository scanning
- trivy config: IaC misconfiguration scanning
- trivy sbom: SBOM scanning
- trivy k8s: a cluster's resources, each with its own Results; a finding's
  path names the resource (``<namespace>/<Kind>/<Name>``), then the image
  and the file in it when trivy found it in one of the resource's images

Finding Types:
- Vulnerabilities: CVEs in packages (OS + language)
- Secrets: Hardcoded credentials and API keys
- Misconfigurations: IaC and config issues (Dockerfile, K8s, Terraform)
- Licenses: License compliance (optional)

Supported Package Ecosystems:
- OS: Alpine, Debian, Ubuntu, RHEL, CentOS, Amazon Linux
- Languages: npm, pip, Go, Ruby, Rust, NuGet, Java (JAR/WAR)

Field mapping (measured on trivy 0.74.0's own JSON, #1221):
- ruleId: VulnerabilityID -> ID -> RuleID -> Title -> the finding class.
  0.74.0 names a misconfiguration's rule in ``ID`` (``DS-0001``,
  ``KSV-0017``, ``AWS-0086``) and a secret's in ``RuleID`` (``github-pat``);
  ranking ``Title`` above them made every misconfiguration and secret carry
  its title as its id.
- title: ``Title`` when trivy writes one, else the ruleId.
- startLine/endLine: ``CauseMetadata.StartLine``/``EndLine``, else the
  top-level ``StartLine``/``EndLine`` (secrets; older trivy). 0.74.0 writes a
  misconfiguration's lines only in ``CauseMetadata``, so reading the top level
  alone put every one at line 0, and two findings of one check in one file
  shared an id: juice-shop's 87 became 47.
- tool.version: ``Trivy.Version``, else the top-level ``Version`` (older
  trivy), else ``unknown``.
- A ``Target`` is relative to the directory trivy scanned, so code context is
  read under it rather than under the working directory. That directory is
  ``ArtifactName`` for ``trivy fs <dir>``; for ``trivy config <file>`` (``jmo
  scan --iac <file>``) ``ArtifactName`` is the file and ``Target`` its name,
  so it is the file's directory.
- cvss (vulnerabilities only, #1243, v4.0 added by #1356): a vulnerability's
  ``CVSS`` is keyed by source (``nvd``, ``ghsa``, ``redhat``, ...), each
  holding up to ``V3Score``/``V3Vector``, ``V40Score``/``V40Vector`` and
  ``V2Score``/``V2Vector``. NVD's score wins within a version; else any other
  source's -- across versions, `common_finding.preferred_cvss` ranks v3.x over
  v4.0 over v2.0, whatever the numbers (#1356). Omitted (not even an empty
  ``cvss``) when the block is absent or empty, or holds no numeric score under
  any key.
- raw: the trivy item, without the image build metadata that can repeat a
  secret trivy found (``redact_image_metadata``, #1624). A ``trivy k8s``
  misconfiguration's or secret's ``raw`` holds only fields named in
  ``_cluster_raw``; a ``trivy k8s`` vulnerability's is the item with its
  ``Layer`` cut down to ``DiffID`` and ``Digest``.
- risk: a vulnerability's ``CweIDs``; a secret's CWE-798, in the dict
  gitleaks and trufflehog write (trivy's secret records carry no CWE); none
  for a misconfiguration.
- dependency (vulnerabilities only, #1346): ``PkgName``,
  ``InstalledVersion``, the PURL's type and ``VendorIDs`` as aliases. The id
  is keyed on ``name@version`` too: the message is the advisory title, so two
  installed versions of one package with one advisory used to share an id.

Severity Mapping (Trivy -> CommonFinding):
- CRITICAL: CRITICAL
- HIGH: HIGH
- MEDIUM: MEDIUM
- LOW: LOW
- UNKNOWN: INFO

Integration Notes:
- Syft SBOM can feed into Trivy for vulnerability scanning

Example:
    >>> adapter = TrivyAdapter()
    >>> findings = adapter.parse(Path('trivy.json'))
    >>> # Returns vulnerabilities, secrets, and misconfigs

See Also:
    - https://trivy.dev/
    - https://github.com/aquasecurity/trivy
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from scripts.core.adapters.common import (
    dependency_record,
    is_list_of_objects,
    safe_load_json_file,
    wrong_form,
)
from scripts.core.common_finding import (
    extract_code_snippet,
    normalize_severity,
    preferred_cvss,
)
from scripts.core.plugin_api import (
    AdapterPlugin,
    Finding,
    PluginMetadata,
    adapter_plugin,
)


def _line(value: Any) -> int | None:
    """A 1-based line number, or None (``bool`` is an ``int`` in Python)."""
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return None


def _lines(item: dict[str, Any]) -> tuple[int, int | None]:
    """(startLine, endLine) from ``CauseMetadata`` first, then the top level.

    Both come from the same place, so an end line is never paired with
    another source's start.
    """
    cause = item.get("CauseMetadata")
    for source in (cause if isinstance(cause, dict) else {}, item):
        start = _line(source.get("StartLine"))
        if start is not None:
            return start, _line(source.get("EndLine"))
    return 0, None


def _scanned_root(artifact_name: Any) -> Path | None:
    """The directory a ``Target`` is relative to, from ``ArtifactName``.

    ``trivy fs <dir>`` writes the directory; ``trivy config <file>`` (``jmo
    scan --iac <file>``) writes the file itself, with ``Target`` its name, so
    the root is the file's directory. Measured on 0.74.0.
    """
    if not isinstance(artifact_name, str) or not artifact_name:
        return None
    root = Path(artifact_name)
    try:
        return root.parent if root.is_file() else root
    except OSError:
        return root


def _best_vulnerability_cvss(cvss_block: Any) -> dict[str, Any] | None:
    """Best CVSS for a trivy vulnerability, or ``None``.

    ``cvss_block`` is trivy's per-vulnerability ``CVSS`` object, keyed by
    source (``nvd``, ``ghsa``, ``redhat``, ...), each holding up to
    ``V3Score``/``V3Vector``, ``V40Score``/``V40Vector`` and
    ``V2Score``/``V2Vector``. Within each version NVD's score wins; then any
    other source's -- among the other sources the first in trivy's JSON wins,
    which is alphabetical: trivy's ``CVSS`` block is a Go map, and
    ``encoding/json`` sorts map keys. That gives at most one candidate per
    version, which `preferred_cvss` then ranks v3.x over v4.0 over v2.0
    (#1356) -- the same order the consensus merge uses, both through that
    one function.
    """
    if not isinstance(cvss_block, dict) or not cvss_block:
        return None

    nvd = cvss_block.get("nvd")
    nvd = nvd if isinstance(nvd, dict) else None
    others = [v for k, v in cvss_block.items() if k != "nvd" and isinstance(v, dict)]
    sources = ([nvd] if nvd is not None else []) + others

    candidates = []
    for version, score_key, vector_key in (
        ("3.x", "V3Score", "V3Vector"),
        ("4.0", "V40Score", "V40Vector"),
        ("2.0", "V2Score", "V2Vector"),
    ):
        for source in sources:
            score = source.get(score_key)
            if isinstance(score, (int, float)) and not isinstance(score, bool):
                candidates.append(
                    {
                        "version": version,
                        "score": float(score),
                        "vector": str(source.get(vector_key) or ""),
                    }
                )
                break
    return preferred_cvss(candidates)


def _dependency(item: dict[str, Any]) -> dict[str, Any] | None:
    """A vulnerability's package: ``PkgName``, ``InstalledVersion``, the PURL's
    type, and ``VendorIDs`` as aliases (a CVE's GHSA, and a Go advisory's
    ``GO-`` id, measured on 0.74.0; trivy writes no other alias list)."""
    identifier = item.get("PkgIdentifier")
    vendor_ids = item.get("VendorIDs")
    return dependency_record(
        item.get("PkgName"),
        item.get("InstalledVersion"),
        item.get("VulnerabilityID"),
        vendor_ids if isinstance(vendor_ids, list) else (),
        identifier.get("PURL") if isinstance(identifier, dict) else None,
    )


def _tool_version(data: dict[str, Any]) -> str:
    """``Trivy.Version`` (0.74.0), else the top-level ``Version`` (older)."""
    meta = data.get("Trivy")
    version = meta.get("Version") if isinstance(meta, dict) else None
    return str(version or data.get("Version") or "unknown")


def _is_report(data: Any) -> bool:
    """Whether a document has the form of a trivy report: ``Results``, and
    ``Resources`` of ``trivy k8s``, are lists of objects. One that has neither, or
    null for it, is taken for a report on which trivy found nothing when it has the
    ``SchemaVersion`` of a report or the ``ClusterName`` of a cluster's."""
    if not isinstance(data, dict):
        return False
    lists = [data[key] for key in ("Results", "Resources") if data.get(key) is not None]
    if lists:
        return all(is_list_of_objects(listed) for listed in lists)
    return any(data.get(key) is not None for key in ("SchemaVersion", "ClusterName"))


def _has_secret_result(data: dict[str, Any]) -> bool:
    results = data.get("Results")
    return isinstance(results, list) and any(
        isinstance(r, dict) and isinstance(r.get("Secrets"), list) and r["Secrets"]
        for r in results
    )


def _smallest_name(names: Any) -> str:
    """Of a list of names, the smallest in sorted order of those that are
    strings and not blank, stripped; else ``""``. Sorting makes the choice
    independent of the order trivy lists them in."""
    if not isinstance(names, list):
        return ""
    usable = sorted(n.strip() for n in names if isinstance(n, str) and n.strip())
    return usable[0] if usable else ""


def _image_metadata(resource: dict[str, Any]) -> dict[str, Any] | None:
    """The image a ``trivy k8s`` resource entry stands for, or None.

    trivy lists each image of a workload as a resource entry of its own, with
    the workload's namespace, kind and name and a ``Metadata`` that holds that
    one image, and each manifest as an entry whose ``Metadata`` is ``[{}]``
    (measured on 0.74.0, a pod with two containers). So an entry whose
    ``Metadata`` is a list of exactly one object that is not empty is an
    image's, whether or not that object names the image; any other is a
    manifest's.
    """
    metadata = resource.get("Metadata")
    if (
        isinstance(metadata, list)
        and len(metadata) == 1
        and isinstance(metadata[0], dict)
        and metadata[0]
    ):
        return metadata[0]
    return None


def _image_name(resource: dict[str, Any]) -> str:
    """The name of the image a ``trivy k8s`` resource entry stands for, or
    ``""``, from that image's own ``Metadata`` and nothing else.

    When trivy lists a tag for the image, the name is the smallest of its
    ``RepoTags``. When a tag is moved to another build the name stays. Else
    it is the smallest of its ``RepoDigests``, else its ``ImageID`` (when it
    holds no ``/``): an image with no tag is named by a digest or an id,
    which can change when the image is rebuilt, and stays while the digest
    or id that trivy gives stays. Two different images of one resource for
    which the same name is chosen (the smallest tag of each is the same, or
    with no tag the smallest digest) get one name, and their findings at the
    same place fall together. An image whose metadata gives none of the
    three has no name: its results are placed at ``<resource>/<inside>``, and
    those of two such images of one resource, or of such an image and the
    resource's manifest, at the same place fall together. A record's layer
    never names an image, since every image built on a layer holds it.
    ``ImageConfig``, which holds the image's build commands and environment,
    and every other key are not read.
    """
    image = _image_metadata(resource)
    if image is None:
        return ""
    for key in ("RepoTags", "RepoDigests"):
        name = _smallest_name(image.get(key))
        if name:
            return name
    image_id = image.get("ImageID")
    if isinstance(image_id, str) and image_id.strip() and "/" not in image_id:
        return image_id.strip()
    return ""


def _image_names(resource: dict[str, Any]) -> set[str]:
    """Every name of the image a ``trivy k8s`` resource entry stands for, from
    that image's own ``Metadata`` and nothing else: each of its ``RepoTags``
    and ``RepoDigests`` that is a string and not blank, and its ``ImageID``
    when that is a string, not blank and holds no ``/``, each stripped. A
    ``RepoTags`` or ``RepoDigests`` that is not a list gives none."""
    image = _image_metadata(resource)
    if image is None:
        return set()
    names: set[str] = set()
    for key in ("RepoTags", "RepoDigests"):
        listed = image.get(key)
        if isinstance(listed, list):
            names.update(n.strip() for n in listed if isinstance(n, str) and n.strip())
    image_id = image.get("ImageID")
    if isinstance(image_id, str) and image_id.strip() and "/" not in image_id:
        names.add(image_id.strip())
    return names


# A digest as the OCI image spec writes one: ``<algorithm>:<encoded>``.
_DIGEST = re.compile(r"[a-z0-9]+(?:[+._-][a-z0-9]+)*:[a-zA-Z0-9=_-]+")


def _names_image(result: dict[str, Any], item: dict[str, Any], names: set[str]) -> bool:
    """Whether a result's ``Target`` already names the image whose names
    (`_image_names`) are ``names``.

    trivy names the image in an OS-package result's ``Target``, as ``<image>
    (<os> <version>)``, and in that of a secret found in the image's config,
    which has no leading ``/`` and whose record has no ``Layer`` (#1624's
    measurement of ``trivy image``). It can name the image there by any of
    its names, not only by the one chosen for it (`_image_name`), and it
    writes the image's full reference (``docker.io/library/alpine:3.12.0``)
    where its tags read ``alpine:3.12.0``. So the part before ``" ("`` names
    the image when it is one of its names (a tag, a digest or its id), or
    ends in ``/`` and one of them, alone or followed by ``@`` and a digest,
    as a pod that pins its image writes it: ``app:1@sha256:...``. A name in
    the middle of it, or at its end with no ``/`` before it, is not
    recognised. The class alone does not decide.
    """
    target = str(result.get("Target") or "")
    named_by_class = result.get("Class") == "os-pkgs" or (
        result.get("Class") == "secret"
        and not target.startswith("/")
        and not isinstance(item.get("Layer"), dict)
    )
    if not names or not named_by_class:
        return False
    reference = target.split(" (", 1)[0]
    references = [reference]
    before, at, digest = reference.partition("@")
    if at and _DIGEST.fullmatch(digest):
        references.append(before)
    return any(
        candidate == name or candidate.endswith(f"/{name}")
        for candidate in references
        for name in names
    )


def _resource_key(resource: dict[str, Any]) -> tuple[str, str, str]:
    """The resource a ``trivy k8s`` entry belongs to: its ``Namespace``,
    ``Kind`` and ``Name``, each as text, so a missing, empty or null one is
    ``""`` (a cluster-wide resource has no namespace). trivy lists one
    resource in several entries: its misconfigurations, its secrets and each
    of its images."""
    namespace, kind, name = (
        str(resource.get(key) or "") for key in ("Namespace", "Kind", "Name")
    )
    return namespace, kind, name


def _cluster_location(
    resource: dict[str, Any], result: dict[str, Any], item: dict[str, Any], tag: str
) -> str:
    """Where a ``trivy k8s`` record is: ``<namespace>/<Kind>/<Name>``, then,
    for one found in an image, the image and the place in it.

    The namespace keeps apart a ``ConfigMap/kube-root-ca.crt`` that every
    namespace has. The entry decides whether a record is in an image
    (`_image_metadata`), not its ``Target``. The place inside is a
    vulnerability's ``PkgPath``, the file trivy read the package from, else
    the result's ``Target``.

    In an image's entry the path is ``<resource>/<image>/<inside>``: the
    image left out when it has no name, the place when it is empty, and
    ``<resource>/<Target>`` alone when the ``Target`` already names this
    image by one of its names (`_names_image`). Two images of one resource
    whose results carry one and the same ``Target``, of an OS-package result
    or of a secret with no ``Layer`` whose ``Target`` has no leading ``/``,
    that names each of them by one of its names, are both placed at that
    ``Target``, and their findings there fall together.

    In a manifest's entry a vulnerability is at ``<resource>/<inside>``. For
    a misconfiguration or a secret, a ``Target`` that is empty, the
    resource's own (``<Kind>/<Name>`` or the name alone), or trivy's copy of
    the manifest, ``<namespace>-<Kind>-<Name>-<digits>.yaml``, whose digits
    changed from one run to the next (measured on 0.74.0), adds nothing: the
    path is the resource's.
    """
    namespace, kind, name = _resource_key(resource)
    where = "/".join(part for part in (namespace, kind, name) if part)
    target = str(result.get("Target") or "")
    package_path = item.get("PkgPath") if tag == "vulnerability" else None
    if isinstance(package_path, str) and package_path.strip("/"):
        inside = package_path.lstrip("/")
    else:
        inside = target.lstrip("/")
    if _image_metadata(resource) is not None:
        image = _image_name(resource)
        if inside and _names_image(result, item, _image_names(resource)):
            return f"{where}/{target.lstrip('/')}"
        return "/".join(part for part in (where, image, inside) if part)
    copy = f"{namespace}-{kind}-{name}-"
    if tag != "vulnerability" and (
        not target
        or target in (f"{kind}/{name}", name)
        or (
            target.startswith(copy)
            and target.endswith(".yaml")
            and target[len(copy) : -len(".yaml")].isdigit()
        )
    ):
        return where
    return "/".join(part for part in (where, inside) if part)


# The fields of a ``trivy k8s`` misconfiguration and secret that a finding's
# ``raw`` keeps, and those of their ``CauseMetadata`` and ``Layer``.
_MISCONFIG_RAW = (
    "Type",
    "ID",
    "AVDID",
    "Title",
    "Description",
    "Resolution",
    "Severity",
    "Status",
    "PrimaryURL",
    "References",
    "Namespace",
    "Query",
)
_CAUSE_RAW = ("Provider", "Service", "StartLine", "EndLine")
_SECRET_RAW = ("RuleID", "Category", "Severity", "Title", "StartLine", "EndLine")
_LAYER_RAW = ("DiffID", "Digest")


def _named(record: dict[str, Any], keys: tuple[str, ...]) -> dict[str, Any]:
    """The named ``keys`` of ``record``, each only when it has its type: a
    line a whole number, ``References`` a list (of which its strings are
    kept), any other a string."""
    kept: dict[str, Any] = {}
    for key in keys:
        value = record.get(key)
        if key in ("StartLine", "EndLine"):
            if isinstance(value, int) and not isinstance(value, bool):
                kept[key] = value
        elif key == "References":
            if isinstance(value, list):
                kept[key] = [v for v in value if isinstance(v, str)]
        elif isinstance(value, str):
            kept[key] = value
    return kept


def _cluster_raw(item: dict[str, Any], tag: str) -> dict[str, Any]:
    """A ``trivy k8s`` record as a finding's ``raw``.

    A misconfiguration and a secret can quote what was scanned, so their
    ``raw`` is built from named fields only (`_named`), and a field trivy
    adds later cannot reach it. A misconfiguration's ``Message`` can quote a
    build command or a manifest line, and its ``CauseMetadata.Code`` quotes
    the live manifest; a secret's ``Code.Lines`` holds the line it matched and
    the lines around it, and its ``Match`` holds that line, which can hold
    another value (trivy masks only the value it matched); an image secret's
    ``Layer.CreatedBy`` is the build command that wrote it. None is named.
    A misconfiguration's ``Message`` and ``CauseMetadata.Code`` can each name
    the container a check is about, so a finding does not say which
    container; the line still tells two containers apart.

    A vulnerability's ``raw`` is the record as trivy wrote it, which the
    report reads (``PkgName``, ``PkgPath``, ``InstalledVersion``), with its
    ``Layer`` cut down to ``DiffID`` and ``Digest``. A key of it that trivy
    does not write today would pass, as it does for any trivy output.

    The output file keeps every field as trivy wrote it, but for those the
    report takes out of it where trivy found a secret
    (`redact_cluster_metadata`): a layer's build command, an image's
    configuration, and the misconfigurations' excerpts of a resource whose
    manifest holds the secret.
    """
    if tag == "vulnerability":
        raw: dict[str, Any] = {}
        for key, value in item.items():
            if key != "Layer":
                raw[key] = value
            elif isinstance(value, dict):
                raw[key] = _named(value, _LAYER_RAW)
        return raw
    if tag == "secret":
        raw = _named(item, _SECRET_RAW)
        layer = item.get("Layer")
        if isinstance(layer, dict):
            raw["Layer"] = _named(layer, _LAYER_RAW)
        return raw
    raw = _named(item, _MISCONFIG_RAW)
    cause = item.get("CauseMetadata")
    if isinstance(cause, dict):
        raw["CauseMetadata"] = _named(cause, _CAUSE_RAW)
    return raw


def _drop_created_by(node: Any) -> int:
    """Remove every ``CreatedBy`` under ``node``; return how many."""
    removed = 0
    if isinstance(node, dict):
        if "CreatedBy" in node:
            del node["CreatedBy"]
            removed += 1
        removed += sum(_drop_created_by(value) for value in node.values())
    elif isinstance(node, list):
        removed += sum(_drop_created_by(item) for item in node)
    return removed


def redact_image_metadata(data: Any) -> int:
    """Take an image's build metadata out of a trivy output that found a secret
    (#1624); return how many fields went. Changes ``data`` in place.

    trivy masks the secret it matched in ``Match`` and ``Code.Lines``, but
    copies the image's own build metadata verbatim: each secret's
    ``Layer.CreatedBy`` (the command that built its layer) and
    ``Metadata.ImageConfig`` (the history's ``created_by`` lines, ``Env``,
    ``Cmd``, labels). Measured on trivy 0.74.0: a token planted by a ``RUN``
    line reached ``trivy.json`` three times and, through ``raw``, the
    summaries, the dashboard and history; one set by ``ENV`` reached
    ``trivy.json`` twice.

    The secret is not known here, only its masked form, so the fields that
    can repeat it go whole rather than being searched for it. Nothing in JMo
    reads them. A vulnerability's ``Layer`` carries no ``CreatedBy`` in 0.74.0
    (measured), and any that a later trivy adds goes too. An output with no
    secret result keeps its metadata, so redacting twice changes nothing.
    """
    if not isinstance(data, dict) or not _has_secret_result(data):
        return 0
    removed = _drop_created_by(data.get("Results"))
    metadata = data.get("Metadata")
    if isinstance(metadata, dict) and "ImageConfig" in metadata:
        del metadata["ImageConfig"]
        removed += 1
    return removed


def _empty_image_config(image: Any) -> int:
    """Empty an image's ``ImageConfig``, keeping the key; 1 when it held
    anything, else 0."""
    if isinstance(image, dict) and image.get("ImageConfig"):
        image["ImageConfig"] = {}
        return 1
    return 0


def _secret_layers(resource: dict[str, Any]) -> set[str]:
    """The layers (``Layer.DiffID``) that a ``trivy k8s`` entry's secret
    records name."""
    layers: set[str] = set()
    results = resource.get("Results")
    for result in results if isinstance(results, list) else ():
        records = result.get("Secrets") if isinstance(result, dict) else None
        for record in records if isinstance(records, list) else ():
            layer = record.get("Layer") if isinstance(record, dict) else None
            diff_id = layer.get("DiffID") if isinstance(layer, dict) else None
            if isinstance(diff_id, str) and diff_id:
                layers.add(diff_id)
    return layers


def _drop_excerpts(resource: dict[str, Any]) -> int:
    """Remove the source excerpt (``CauseMetadata.Code``) of each
    misconfiguration of a ``trivy k8s`` entry; return how many went. The rest
    of ``CauseMetadata`` stays, and so does an empty excerpt."""
    removed = 0
    results = resource.get("Results")
    for result in results if isinstance(results, list) else ():
        records = result.get("Misconfigurations") if isinstance(result, dict) else None
        for record in records if isinstance(records, list) else ():
            cause = record.get("CauseMetadata") if isinstance(record, dict) else None
            if isinstance(cause, dict) and cause.get("Code"):
                del cause["Code"]
                removed += 1
    return removed


def redact_cluster_metadata(data: Any) -> int:
    """Take out of a ``trivy k8s`` report the build metadata and manifest
    excerpts that the three rules below tie to a secret trivy found in the
    cluster; return how many fields went. Changes ``data`` in place.

    trivy lists one resource in several entries of ``Resources`` (its
    misconfigurations, its secrets, each of its images) and masks a secret
    only where it reports it as one. Measured on trivy 0.74.0 with a token
    planted in a pod's manifest: 38 copies in clear, all in the manifest
    excerpt of the pod's misconfiguration entry (``CauseMetadata.Code``), none
    in the two entries holding the masked records. A secret built into an
    image is repeated by the image's build metadata, as `redact_image_metadata`
    measured for ``trivy image``; where ``trivy k8s`` lists such a secret and
    the image's configuration, in one entry or in two, was not measured.

    Three rules decide, per entry, never for the whole report:

    - An entry whose results hold a secret (`_has_secret_result`) loses every
      ``CreatedBy`` under its results and the contents of each
      ``ImageConfig`` in its ``Metadata``.
    - An image's entry (`_image_metadata`) whose ``DiffIDs`` hold the layer a
      secret record names (``Layer.DiffID``), in whatever entry the record
      stands, loses the contents of its ``ImageConfig``: the image holds that
      layer and the line that built it. Images of several resources built on
      one layer all lose it.
    - A secret in an entry that is not an image's, with a layer or without,
      takes the excerpt (``CauseMetadata.Code``) of each misconfiguration of
      the same resource (`_resource_key`), in all of the resource's entries.
      The rest of ``CauseMetadata``, ``StartLine`` among it, stays. A secret
      in an image's entry takes no excerpt.

    An ``ImageConfig`` becomes ``{}`` and keeps its key: an image's
    ``Metadata`` object that lost its last key would read as a manifest's
    entry on the next report, and a finding's path and id could move. Every
    other entry and field stays as trivy wrote it: a secret record's own
    masked ``Match`` and ``Code``, a misconfiguration's ``Message``, the
    configuration of an image whose secret trivy lists with no layer in an
    entry other than the image's own, and any value trivy did not report as
    a secret. A member of another type than trivy writes raises nothing,
    and what stands beside it is still cleaned. A report with nothing to take
    out gives 0, and so does a second pass.
    """
    resources = data.get("Resources") if isinstance(data, dict) else None
    if not isinstance(resources, list):
        return 0
    entries = [entry for entry in resources if isinstance(entry, dict)]
    with_secret = [entry for entry in entries if _has_secret_result(entry)]
    if not with_secret:
        return 0
    layers: set[str] = set()
    for entry in with_secret:
        layers |= _secret_layers(entry)
    manifests = {
        _resource_key(entry) for entry in with_secret if _image_metadata(entry) is None
    }

    removed = 0
    for entry in with_secret:
        removed += _drop_created_by(entry.get("Results"))
        metadata = entry.get("Metadata")
        for image in metadata if isinstance(metadata, list) else [metadata]:
            removed += _empty_image_config(image)
    for entry in entries:
        image = _image_metadata(entry)
        diff_ids = image.get("DiffIDs") if image is not None else None
        if isinstance(diff_ids, list) and any(
            isinstance(diff_id, str) and diff_id in layers for diff_id in diff_ids
        ):
            removed += _empty_image_config(image)
        if manifests and _resource_key(entry) in manifests:
            removed += _drop_excerpts(entry)
    return removed


@adapter_plugin(
    PluginMetadata(
        name="trivy",
        version="1.0.0",
        author="JMo Security",
        description="Adapter for Aqua Security Trivy vulnerability scanner",
        tool_name="trivy",
        schema_version="1.2.0",
        output_format="json",
        exit_codes={0: "clean", 1: "findings", 2: "error"},
    )
)
class TrivyAdapter(AdapterPlugin):
    """Trivy vulnerability scanner adapter (plugin architecture)."""

    @property
    def metadata(self) -> PluginMetadata:
        """Return plugin metadata."""
        return self.__class__._plugin_metadata  # type: ignore[attr-defined,no-any-return]  # Dynamically attached by @adapter_plugin decorator

    def parse(self, output_path: Path) -> list[Finding]:
        """Parse Trivy JSON output and return normalized findings.

        Args:
            output_path: Path to trivy.json output file

        Returns:
            List of Finding objects following CommonFinding schema v1.2.0
        """
        data = safe_load_json_file(output_path, default=None)
        if isinstance(data, (dict, list)) and not _is_report(data):
            wrong_form(
                output_path,
                "an object whose `Results` or `Resources` is a list of objects, or "
                "one with a `SchemaVersion` or a `ClusterName` and neither list",
            )
        if not isinstance(data, dict):
            return []
        # Before any item becomes a finding's `raw` (#1624).
        redact_image_metadata(data)

        # Each result, with its resource for `trivy k8s`, which lists the
        # cluster's resources, each with its own results. Any other output's
        # results name their own place.
        results: Iterator[tuple[Any, dict[str, Any] | None]]
        resources = data.get("Resources")
        if data.get("Results") is None and isinstance(resources, list):
            results = (
                (r, resource)
                for resource in resources
                if isinstance(resource, dict)
                and isinstance(resource.get("Results"), list)
                for r in resource["Results"]
            )
        else:
            listed = data.get("Results")
            if not isinstance(listed, list):
                return []
            results = ((r, None) for r in listed)

        findings: list[Finding] = []
        tool_version = _tool_version(data)
        scanned_root = _scanned_root(data.get("ArtifactName"))

        for r, resource in results:
            target = r.get("Target") or ""
            vulns = r.get("Vulnerabilities")
            secrets = r.get("Secrets")
            misconfigs = r.get("Misconfigurations")

            for arr, tag in (
                (vulns, "vulnerability"),
                (secrets, "secret"),
                (misconfigs, "misconfig"),
            ):
                if not isinstance(arr, list):
                    continue

                for item in arr:
                    # Where a cluster's record is; None for any other output.
                    place = (
                        None
                        if resource is None
                        else _cluster_location(resource, r, item, tag)
                    )
                    # `--include-non-failures` adds a cluster's passed and
                    # excepted checks: only a failed one is a finding.
                    if (
                        place is not None
                        and tag == "misconfig"
                        and item.get("Status") not in (None, "FAIL")
                    ):
                        continue
                    rule_id = (
                        item.get("VulnerabilityID")
                        or item.get("ID")
                        or item.get("RuleID")
                        or item.get("Title")
                        or tag
                    )
                    msg = item.get("Title") or item.get("Description") or tag
                    severity = normalize_severity(item.get("Severity"))
                    path_str = place or item.get("Target") or target or ""
                    line, end_line = _lines(item)

                    # Code context (for misconfigurations), read under the
                    # scanned root: jmo runs trivy from another directory. A
                    # cluster's resource is no file.
                    context = None
                    if tag == "misconfig" and place is None and path_str and line:
                        source = (
                            scanned_root / str(path_str)
                            if scanned_root is not None
                            else Path(str(path_str))
                        )
                        context = extract_code_snippet(
                            str(source), line, context_lines=2
                        )

                    location: dict[str, Any] = {
                        "path": str(path_str),
                        "startLine": line,
                    }
                    if end_line is not None:
                        location["endLine"] = end_line

                    # Risk metadata and CVSS for vulnerabilities
                    risk: dict[str, Any] | None = None
                    cvss_field = None
                    dependency = None
                    if tag == "vulnerability":
                        cwe_ids = item.get("CweIDs", [])
                        if cwe_ids and isinstance(cwe_ids, list):
                            risk = {"cwe": cwe_ids}
                        cvss_field = _best_vulnerability_cvss(item.get("CVSS"))
                        dependency = _dependency(item)
                    elif tag == "secret":
                        # trivy writes no CWE on a secret, and compliance
                        # enrichment reads `risk.cwe` only. A trivy secret shares
                        # gitleaks' ruleId (`github-pat`), so the two cluster,
                        # and trivy's CRITICAL leads: the consensus copied an
                        # empty risk and the secret left `owasp-top-10`. The
                        # gitleaks and (unverified) trufflehog dict: CWE-798.
                        risk = {
                            "cwe": ["CWE-798"],
                            "confidence": "MEDIUM",
                            "likelihood": "HIGH",
                            "impact": "HIGH",
                        }

                    # Create Finding object
                    finding = Finding(
                        schemaVersion="1.2.0",
                        id="",  # Will be set by fingerprint
                        ruleId=str(rule_id),
                        title=str(item.get("Title") or rule_id),
                        message=str(msg),
                        description=str(item.get("Description") or msg),
                        severity=severity,
                        tool={"name": "trivy", "version": tool_version},
                        location=location,
                        remediation=str(item.get("PrimaryURL") or "See advisory"),
                        tags=[tag],
                        context=context,
                        risk=risk,
                        cvss=cvss_field,
                        dependency=dependency,
                        raw=item if place is None else _cluster_raw(item, tag),
                    )

                    # Generate fingerprint (keyed on the package when there is one)
                    finding.id = self.get_fingerprint(finding)

                    findings.append(finding)

        return findings
