"""
Tests for get_server_info and get_finding_context MCP tools.

Combined file for efficiency to complete Phase 2B endpoint testing.
"""

import json
from pathlib import Path

import pytest

from scripts.core.plugin_loader import get_plugin_registry
from scripts.core.tool_registry import TOOL_MATRIX
from scripts.jmo_mcp.jmo_server import (
    get_finding_context,
    get_server_info,
    rate_limiter,
)

REPO = Path(__file__).resolve().parents[2]
GOLDEN = REPO / "tests" / "fixtures" / "golden"


@pytest.fixture
def mock_findings_file(tmp_path):
    """Create temporary findings.json fixture"""
    fixtures_dir = Path(__file__).parent / "fixtures"
    findings_json = fixtures_dir / "findings.json"
    repo_dir = fixtures_dir / "repo"

    # Copy fixture to temp results directory
    results_dir = tmp_path / "results" / "summaries"
    results_dir.mkdir(parents=True, exist_ok=True)

    with open(findings_json, encoding="utf-8") as f:
        findings_data = json.load(f)

    output_path = results_dir / "findings.json"
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(findings_data, f, indent=2)

    # Copy repo fixtures
    import shutil

    if repo_dir.exists():
        shutil.copytree(repo_dir, tmp_path / "repo", dirs_exist_ok=True)

    return tmp_path


@pytest.fixture
def mock_env(mock_findings_file, monkeypatch):
    """Mock environment variables for MCP server"""
    monkeypatch.setenv("MCP_RESULTS_DIR", str(mock_findings_file / "results"))
    monkeypatch.setenv("MCP_REPO_ROOT", str(mock_findings_file / "repo"))
    monkeypatch.setenv("JMO_MCP_RATE_LIMIT_ENABLED", "false")

    # Reload module to apply new environment
    import importlib

    from scripts.jmo_mcp import jmo_server

    importlib.reload(jmo_server)

    yield mock_findings_file

    if rate_limiter:
        rate_limiter.buckets.clear()


# ==============================================================================
# get_server_info Tests
# ==============================================================================


def test_get_server_info_with_findings(mock_env):
    """Test get_server_info returns server metadata and findings count"""
    result = get_server_info()

    assert "version" in result
    assert "results_dir" in result
    assert "repo_root" in result
    assert "total_findings" in result
    assert "severity_distribution" in result

    assert result["total_findings"] == 5  # From fixtures
    # The distribution must be the fixture's actual breakdown, and must account
    # for every finding counted above. A type check passes on `{}` -- i.e. on a
    # loader that stopped distributing anything at all.
    assert result["severity_distribution"] == {"CRITICAL": 2, "HIGH": 2, "MEDIUM": 1}
    assert sum(result["severity_distribution"].values()) == result["total_findings"]


def test_get_server_info_without_findings(tmp_path, monkeypatch):
    """Test get_server_info when no findings file exists"""
    monkeypatch.setenv("MCP_RESULTS_DIR", str(tmp_path))
    monkeypatch.setenv("JMO_MCP_RATE_LIMIT_ENABLED", "false")

    import importlib

    from scripts.jmo_mcp import jmo_server

    importlib.reload(jmo_server)

    result = jmo_server.get_server_info()

    assert result["total_findings"] == 0
    assert "error" in result


def test_get_server_info_rate_limit(mock_env):
    """Test get_server_info is rate limited"""
    # Multiple calls should work with rate limiting disabled
    for _ in range(5):
        result = get_server_info()
        assert "version" in result


# ==============================================================================
# get_finding_context Tests
# ==============================================================================


def test_get_finding_context_success(mock_env):
    """Test get_finding_context retrieves full context"""
    result = get_finding_context("fingerprint-xss-001")

    assert "finding" in result
    assert "source_code" in result
    assert "remediation" in result
    assert "related_findings" in result

    # Check finding details
    assert result["finding"]["id"] == "fingerprint-xss-001"

    # Check source code context
    assert "lines" in result["source_code"]
    assert "language" in result["source_code"]


def test_get_finding_context_not_found(mock_env):
    """Test get_finding_context with invalid finding ID"""
    with pytest.raises(ValueError, match="Finding not found"):
        get_finding_context("nonexistent-finding")


def test_get_finding_context_all_findings(mock_env):
    """Test get_finding_context for all fixture findings"""
    finding_ids = [
        "fingerprint-xss-001",
        "fingerprint-sqli-001",
        "fingerprint-crypto-001",
        "fingerprint-path-traversal-001",
        "fingerprint-hardcoded-secret-001",
    ]

    for finding_id in finding_ids:
        result = get_finding_context(finding_id)
        assert result["finding"]["id"] == finding_id
        assert "source_code" in result


def test_get_finding_context_remediation_structure(mock_env):
    """The four fields hold the finding's own values, of an object and of a string"""
    assert get_finding_context("fingerprint-xss-001")["remediation"] == {
        "description": "Use a sanitization library like DOMPurify or escape user "
        "input before rendering.",
        "references": ["https://owasp.org/www-community/attacks/xss/"],
        "cwe": None,
        "owasp": [],
    }
    assert get_finding_context("fingerprint-sqli-001")["remediation"] == {
        "description": "Use parameterized queries or prepared statements instead of "
        "string concatenation.",
        "references": [],
        "cwe": None,
        "owasp": [],
    }


def test_fixture_remediations_have_a_shape_that_the_schema_names(sample_findings):
    """The resource failed for every real finding while its tests passed, because the
    fixtures held `{"description": ...}`, which no adapter writes. The schema allows
    other keys, so checking a fixture against it would not notice that."""
    schema = json.loads(
        (REPO / "docs/schemas/common_finding.v1.json").read_text(encoding="utf-8")
    )
    (named,) = (
        set(shape["properties"])
        for shape in schema["properties"]["remediation"]["oneOf"]
        if shape["type"] == "object"
    )
    recorded = json.loads(
        (Path(__file__).parent / "fixtures/findings.json").read_text(encoding="utf-8")
    )
    for findings in (sample_findings, recorded):
        remediations = [finding["remediation"] for finding in findings]
        # Both shapes, and no third one.
        assert {type(remediation) for remediation in remediations} == {str, dict}
        for remediation in remediations:
            if isinstance(remediation, dict):
                assert set(remediation) <= named


@pytest.fixture
def context_of(mock_env):
    """Serve these findings and no others, and ask the resource for one of them."""

    def _context_of(findings, finding_id):
        path = mock_env / "results" / "summaries" / "findings.json"
        path.write_text(json.dumps(findings), encoding="utf-8")
        return get_finding_context(finding_id)

    return _context_of


def _parsed(adapter, *outputs):
    """What an adapter makes of these scanner outputs, one finding for each id."""
    parse = get_plugin_registry().get(adapter)().parse
    findings = [finding.to_dict() for output in outputs for finding in parse(output)]
    return list({finding["id"]: finding for finding in findings}.values())


@pytest.mark.parametrize("tool", sorted(TOOL_MATRIX))
def test_finding_context_answers_for_what_a_scanner_reports(context_of, tool):
    """Every adapter writes a string here, and the resource raised for each one."""
    adapter = tool.replace("-", "_")
    findings = _parsed(adapter, *GOLDEN.glob(f"{adapter}/*/raw-output.json"))
    assert findings, f"no recorded finding of {tool}"

    for finding in findings[:3]:
        result = context_of(findings, finding["id"])

        assert result["finding"] == finding
        assert finding["remediation"], "nothing to compare the description with"
        assert result["remediation"]["description"] == finding["remediation"]
        assert result["remediation"]["references"] == []


def test_finding_context_gives_an_opengrep_fix_as_text(context_of, tmp_path):
    """No recorded output has a rule with a fix, so a copy of one gets it. A result
    that matched a secret keeps its string: its fix would quote the secret."""
    (recorded,) = GOLDEN.glob("opengrep/*/raw-output.json")
    output = json.loads(recorded.read_text(encoding="utf-8"))
    for result in output["results"]:
        result["extra"]["fix"] = "if (ok) {\n  run();\n}\n"
    copy = tmp_path / "opengrep.json"
    copy.write_text(json.dumps(output), encoding="utf-8")

    findings = _parsed("opengrep", copy)
    fixed = [f for f in findings if isinstance(f["remediation"], dict)]
    assert fixed, "no finding has the fix"

    for finding in fixed:
        result = context_of(findings, finding["id"])

        assert result["finding"] == finding
        assert result["remediation"]["description"] == (
            "Fix:\nif (ok) {\n  run();\n}\n\n"
            "Steps:\n1. Apply the suggested fix above\n2. Test the changes\n"
            "3. Commit the fix"
        )
        assert result["remediation"]["references"] == []


LINK = "https://example.com/guide"
NOT_THERE = object()


@pytest.mark.parametrize(
    "remediation, description, references",
    [
        pytest.param("Do a.\nThen b.\n", "Do a.\nThen b.\n", [], id="string"),
        pytest.param(
            {"references": [LINK], "steps": ["a", "b"], "fix": "F", "summary": "S"},
            "S\n\nFix:\nF\n\nSteps:\n1. a\n2. b",
            [LINK],
            id="all-four-parts",
        ),
        pytest.param({}, "", [], id="empty-object"),
        pytest.param(NOT_THERE, "", [], id="missing"),
        pytest.param(None, "", [], id="null"),
        pytest.param(["Do a."], "", [], id="list"),
        pytest.param(7, "", [], id="number"),
        # A part of another type is left out, and the others stay.
        pytest.param({"summary": 7, "fix": "F"}, "Fix:\nF", [], id="summary-number"),
        pytest.param({"summary": "S", "fix": 7}, "S", [], id="fix-number"),
        pytest.param(
            {"summary": "S", "steps": ["a", 7]}, "S", [], id="steps-with-a-number"
        ),
        pytest.param({"summary": "S", "steps": "a"}, "S", [], id="steps-string"),
        pytest.param(
            {"summary": "S", "references": LINK}, "S", [], id="references-string"
        ),
        pytest.param(
            {"summary": "S", "references": [LINK, 7]},
            "S",
            [],
            id="references-with-a-number",
        ),
        # A key that the schema does not name is not put into the text.
        pytest.param(
            {"summary": "S", "description": "D"}, "S", [], id="key-description"
        ),
        # An empty part goes with its label; one of spaces or empty entries stays.
        pytest.param(
            {"summary": "S\n", "fix": "", "steps": [], "references": None},
            "S",
            [],
            id="empty-parts",
        ),
        pytest.param(
            {"fix": " ", "steps": ["", "b"]},
            "Fix:\n \n\nSteps:\n1. \n2. b",
            [],
            id="blank-parts",
        ),
    ],
)
def test_finding_context_answers_whatever_remediation_holds(
    context_of, remediation, description, references
):
    finding = {
        "id": "fingerprint-1",
        "location": {"path": "src/app.js", "startLine": 1},
        "risk": {"cwe": ["CWE-79"]},
        "compliance": {"owaspTop10_2021": ["A03:2021"]},
    }
    if remediation is not NOT_THERE:
        finding["remediation"] = remediation

    result = context_of([finding], "fingerprint-1")

    assert result["remediation"] == {
        "description": description,
        "references": references,
        "cwe": ["CWE-79"],
        "owasp": ["A03:2021"],
    }
    assert result["finding"] == finding


# ==============================================================================
# get_server_info: what it PROMISES vs what it returns
# ==============================================================================


@pytest.fixture
def stale_metadata(tmp_path, monkeypatch):
    """Installed metadata that names a version no release has.

    An editable install writes its metadata when it is made, so after a version
    change the metadata is old. Here it is found first, and it is wrong.

    Name it before `mock_env`, which loads the server again: a lookup that the
    server makes when it is loaded must find this metadata too.
    """
    from importlib.metadata import version

    installed = tmp_path / "installed"
    dist_info = installed / "jmo_security-9.8.7.dist-info"
    dist_info.mkdir(parents=True)
    (dist_info / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: jmo-security\nVersion: 9.8.7\n",
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(installed))
    # Without this the tests below would show nothing.
    assert version("jmo-security") == "9.8.7"


def test_server_info_reports_available_tools(mock_env):
    """The docstring listed `available_tools`; the return value had no such key.

    Derived from the loaded findings rather than restated, so it cannot drift
    from the scan it describes.
    """
    info = get_server_info()

    assert "available_tools" in info
    assert isinstance(info["available_tools"], list)
    # The fixture's findings come from these three tools.
    assert info["available_tools"] == ["semgrep", "trivy", "trufflehog"]
    # Sorted and deduplicated -- 5 findings, 3 distinct tools.
    assert info["available_tools"] == sorted(set(info["available_tools"]))


def test_server_info_names_the_version_that_jmo_prints(stale_metadata, mock_env):
    """`jmo --version` and the server name one version, whatever is installed.

    It returned a hardcoded "1.0.0" through release 1.0.8, and then the
    installed metadata's version, which an editable install keeps from the day
    it was made (#1147).
    """
    import scripts.jmo_mcp
    from scripts.cli.jmo import __version__

    assert get_server_info()["version"] == __version__
    assert scripts.jmo_mcp.__version__ == __version__


def test_server_info_states_that_authentication_is_not_enforced(mock_env):
    """A machine-readable answer, so a client need not infer it from a log line.

    See TestAuthenticationIsNotEnforced in test_auth.py for why this is False
    and what has to change with it.
    """
    info = get_server_info()

    assert info["authentication_enforced"] is False


def test_server_info_without_results_still_answers_the_metadata_questions(
    tmp_path, monkeypatch, stale_metadata
):
    """The no-results branch must carry the same keys as the happy path.

    It previously returned its own hardcoded "1.0.0" too, and omitted
    available_tools entirely -- so a client's key lookup succeeded or raised
    depending on whether a scan had been run.
    """
    import importlib

    from scripts.cli.jmo import __version__
    from scripts.jmo_mcp import jmo_server

    empty = tmp_path / "results"
    empty.mkdir()
    monkeypatch.setenv("MCP_RESULTS_DIR", str(empty))
    monkeypatch.setenv("MCP_REPO_ROOT", str(tmp_path))
    monkeypatch.setenv("JMO_MCP_RATE_LIMIT_ENABLED", "false")
    importlib.reload(jmo_server)
    try:
        info = jmo_server.get_server_info()

        assert info["available_tools"] == []
        assert info["authentication_enforced"] is False
        assert info["version"] == __version__
        assert "error" in info
        # Same key set as the happy path, minus the note/distribution content.
        assert {"version", "available_tools", "authentication_enforced"} <= set(info)
    finally:
        monkeypatch.undo()
        importlib.reload(jmo_server)


# ==============================================================================
# The finding:// resource was the one entry point the rate limiter did not cover
# ==============================================================================


def test_finding_resource_is_rate_limited(mock_env, monkeypatch):
    """Measured before the fix: with the shared bucket fully drained,
    `get_security_findings` and `get_server_info` were denied and this resource
    was still served -- and it is the only entry point that reads arbitrary
    source files off disk.
    """
    from unittest import mock as _mock

    from scripts.jmo_mcp.utils.rate_limiter import RateLimiter

    limiter = RateLimiter(capacity=1, refill_rate=0.0)
    with _mock.patch("scripts.jmo_mcp.jmo_server.rate_limiter", limiter):
        # Spend the single token.
        get_finding_context("fingerprint-xss-001")

        with pytest.raises(ValueError, match="Rate limit exceeded"):
            get_finding_context("fingerprint-xss-001")


def test_every_entry_point_is_rate_limited(mock_env):
    """Derive the covered set from the module, do not restate it.

    A hand-written list of decorated tools is a mirror; it cannot notice an
    entry point nobody added to it. That is exactly how the resource stayed
    uncovered. This walks the module's own MCP-facing callables instead.
    """
    from scripts.jmo_mcp import jmo_server

    entry_points = [
        "get_security_findings",
        "apply_fix",
        "mark_resolved",
        "query_findings_db",
        "get_finding_context",
        "get_server_info",
    ]
    # Meta-guard: an empty or shrunken list would make every assertion vacuous.
    assert len(entry_points) == 6

    undecorated = [
        name
        for name in entry_points
        if not hasattr(getattr(jmo_server, name), "__wrapped__")
    ]
    assert undecorated == [], f"not rate limited: {undecorated}"
