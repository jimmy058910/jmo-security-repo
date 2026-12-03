#!/usr/bin/env python3
"""Tests for scripts/core/policy_engine.py OPA policy engine."""

from __future__ import annotations

import os
import stat
import subprocess
from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from scripts.cli import policy_commands
from scripts.core.exceptions import OPANotFoundException
from scripts.core.policy_engine import PolicyEngine, PolicyMetadata, PolicyResult


class TestPolicyResult:
    """Tests for PolicyResult dataclass."""

    def test_violation_count(self) -> None:
        """Test violation_count property."""
        result = PolicyResult(
            policy_name="test",
            passed=False,
            violations=[{"msg": "error1"}, {"msg": "error2"}],
        )
        assert result.violation_count == 2

    def test_has_violations_true(self) -> None:
        """Test has_violations when violations exist."""
        result = PolicyResult(
            policy_name="test",
            passed=False,
            violations=[{"msg": "error"}],
        )
        assert result.has_violations is True

    def test_has_violations_false(self) -> None:
        """Test has_violations when no violations."""
        result = PolicyResult(
            policy_name="test",
            passed=True,
            violations=[],
        )
        assert result.has_violations is False

    def test_empty_result(self) -> None:
        """Test empty PolicyResult defaults."""
        result = PolicyResult(policy_name="test", passed=True)
        assert result.violations == []
        assert result.warnings == []
        assert result.message == ""
        assert result.metadata == {}


class TestPolicyMetadata:
    """Tests for PolicyMetadata dataclass."""

    def test_default_values(self) -> None:
        """Test PolicyMetadata default values."""
        meta = PolicyMetadata(
            name="test-policy",
            version="1.0.0",
            description="Test policy",
        )
        assert meta.author == "JMo Security"
        assert meta.tags == []
        assert meta.severity_levels == []
        assert meta.frameworks == []

    def test_with_all_fields(self) -> None:
        """Test PolicyMetadata with all fields."""
        meta = PolicyMetadata(
            name="secrets-policy",
            version="2.0.0",
            description="Detect secrets",
            author="Custom Author",
            tags=["secrets", "credentials"],
            severity_levels=["HIGH", "CRITICAL"],
            frameworks=["OWASP", "PCI DSS"],
        )
        assert meta.name == "secrets-policy"
        assert "secrets" in meta.tags
        assert "OWASP" in meta.frameworks


class TestPolicyEngine:
    """Tests for PolicyEngine class."""

    @pytest.fixture
    def mock_opa_available(self) -> MagicMock:
        """Mock OPA binary availability check."""
        with (
            patch("scripts.core.policy_engine.find_tool", return_value="/usr/bin/opa"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = MagicMock(
                returncode=0,
                stdout="Version: 0.70.0\nBuild Commit: abc123",
                stderr="",
            )
            yield mock_run

    def test_init_verifies_opa(self, mock_opa_available: MagicMock) -> None:
        """Test PolicyEngine verifies OPA on init."""
        engine = PolicyEngine()
        mock_opa_available.assert_called_once()
        assert engine.opa_binary == "opa"

    def test_init_custom_binary(self, mock_opa_available: MagicMock) -> None:
        """Test PolicyEngine with custom binary path."""
        engine = PolicyEngine(opa_binary="/usr/local/bin/opa")
        assert engine.opa_binary == "/usr/local/bin/opa"

    def test_init_opa_not_found(self) -> None:
        """Test PolicyEngine raises OPANotFoundException when OPA not found."""
        with patch("scripts.core.policy_engine.find_tool", return_value=None):
            with pytest.raises(OPANotFoundException):
                PolicyEngine()

    def test_init_opa_timeout(self) -> None:
        """Test PolicyEngine raises on OPA timeout."""
        with (
            patch("scripts.core.policy_engine.find_tool", return_value="/usr/bin/opa"),
            patch("subprocess.run", side_effect=subprocess.TimeoutExpired("opa", 5)),
        ):
            with pytest.raises(RuntimeError, match="timed out"):
                PolicyEngine()

    def test_init_finds_opa_in_jmo_bin(self) -> None:
        """Test PolicyEngine finds OPA installed via jmo tools install."""
        jmo_opa_path = str(Path.home() / ".jmo" / "bin" / "opa")
        with (
            patch("scripts.core.policy_engine.find_tool", return_value=jmo_opa_path),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = MagicMock(
                returncode=0,
                stdout="Version: 0.70.0\nBuild Commit: abc123",
                stderr="",
            )
            engine = PolicyEngine()
            assert engine._opa_path == jmo_opa_path

    def test_validate_policy_valid(
        self, mock_opa_available: MagicMock, tmp_path: Path
    ) -> None:
        """Test validate_policy with valid Rego."""
        engine = PolicyEngine()

        policy = tmp_path / "test.rego"
        policy.write_text("package test\nallow := true")

        # Mock validation call
        mock_opa_available.return_value = MagicMock(returncode=0, stderr="")

        is_valid, error = engine.validate_policy(policy)
        # First call is version check, second is validation
        assert mock_opa_available.call_count >= 1

    def test_validate_policy_invalid(
        self, mock_opa_available: MagicMock, tmp_path: Path
    ) -> None:
        """Test validate_policy with invalid Rego."""
        engine = PolicyEngine()

        policy = tmp_path / "invalid.rego"
        policy.write_text("invalid rego syntax")

        # Mock validation failure
        mock_opa_available.return_value = MagicMock(
            returncode=1,
            stderr="syntax error at line 1",
        )

        is_valid, error = engine.validate_policy(policy)
        assert is_valid is False
        assert "syntax error" in error

    def test_extract_package_name(
        self, mock_opa_available: MagicMock, tmp_path: Path
    ) -> None:
        """Test _extract_package_name from policy file."""
        engine = PolicyEngine()

        policy = tmp_path / "test.rego"
        policy.write_text("package jmo.policy.secrets\n\nallow := true")

        package = engine._extract_package_name(policy)
        assert package == "data.jmo.policy.secrets"

    def test_extract_package_name_not_found(
        self, mock_opa_available: MagicMock, tmp_path: Path
    ) -> None:
        """Test _extract_package_name when no package declaration."""
        engine = PolicyEngine()

        policy = tmp_path / "test.rego"
        policy.write_text("allow := true")

        package = engine._extract_package_name(policy)
        assert package is None

    def test_parse_opa_output_valid(self, mock_opa_available: MagicMock) -> None:
        """Test _parse_opa_output with valid structure."""
        engine = PolicyEngine()

        output = {
            "result": [
                {
                    "expressions": [
                        {
                            "value": {
                                "allow": True,
                                "violations": [],
                                "warnings": ["Consider adding docs"],
                                "message": "All checks passed",
                            }
                        }
                    ]
                }
            ]
        }

        result = engine._parse_opa_output(output, "test-policy")
        assert result.passed is True
        assert result.violations == []
        assert "Consider adding docs" in result.warnings
        assert result.message == "All checks passed"

    def test_parse_opa_output_with_violations(
        self, mock_opa_available: MagicMock
    ) -> None:
        """Test _parse_opa_output with violations."""
        engine = PolicyEngine()

        output = {
            "result": [
                {
                    "expressions": [
                        {
                            "value": {
                                "allow": False,
                                "violations": [
                                    {"finding_id": "123", "reason": "Critical secret"},
                                ],
                            }
                        }
                    ]
                }
            ]
        }

        result = engine._parse_opa_output(output, "test-policy")
        assert result.passed is False
        assert len(result.violations) == 1

    def test_parse_opa_output_missing_allow(
        self, mock_opa_available: MagicMock
    ) -> None:
        """Test _parse_opa_output raises when missing allow field."""
        engine = PolicyEngine()

        output = {"result": [{"expressions": [{"value": {"violations": []}}]}]}

        with pytest.raises(ValueError, match="missing required 'allow' field"):
            engine._parse_opa_output(output, "test-policy")

    @pytest.mark.parametrize(
        ("allow", "kind"),
        [
            ("false", "string"),
            ("true", "string"),
            (0, "number"),
            (1, "number"),
            (0.5, "number"),
            (["a"], "array"),
            ({"a": 1}, "object"),
            (None, "null"),
        ],
    )
    def test_parse_opa_output_refuses_an_allow_that_is_not_boolean(
        self, mock_opa_available: MagicMock, allow: Any, kind: str
    ) -> None:
        """Only true passes and only false fails (#1778). `allow` was read by its
        truthiness, so "false" and 1 passed while 0 and null failed. Any other
        value is no verdict, and the error names the policy and the value's type.
        """
        engine = PolicyEngine()
        output = {"result": [{"expressions": [{"value": {"allow": allow}}]}]}

        with pytest.raises(ValueError, match=rf"test-policy\b.*\btype {kind}\b"):
            engine._parse_opa_output(output, "test-policy")

    def test_parse_opa_output_invalid_structure(
        self, mock_opa_available: MagicMock
    ) -> None:
        """Test _parse_opa_output raises on invalid structure."""
        engine = PolicyEngine()

        output = {"invalid": "structure"}

        with pytest.raises(ValueError, match="Invalid OPA output structure"):
            engine._parse_opa_output(output, "test-policy")

    def test_evaluate_policy_not_found(
        self, mock_opa_available: MagicMock, tmp_path: Path
    ) -> None:
        """Test evaluate raises when policy file not found."""
        engine = PolicyEngine()

        with pytest.raises(FileNotFoundError, match="Policy not found"):
            engine.evaluate([], tmp_path / "nonexistent.rego")

    def test_test_policy_data_not_found(
        self, mock_opa_available: MagicMock, tmp_path: Path
    ) -> None:
        """Test test_policy raises when test data not found."""
        engine = PolicyEngine()

        policy = tmp_path / "test.rego"
        policy.write_text("package test\nallow := true")

        with pytest.raises(FileNotFoundError, match="Test data not found"):
            engine.test_policy(policy, tmp_path / "nonexistent.json")

    def test_test_policy_invalid_data(
        self, mock_opa_available: MagicMock, tmp_path: Path
    ) -> None:
        """Test test_policy raises on invalid test data format."""
        engine = PolicyEngine()

        policy = tmp_path / "test.rego"
        policy.write_text("package test\nallow := true")

        test_data = tmp_path / "test_data.json"
        test_data.write_text('["not", "an", "object"]')

        with pytest.raises(ValueError, match="must be a JSON object"):
            engine.test_policy(policy, test_data)

    def test_get_metadata_file_not_found(
        self, mock_opa_available: MagicMock, tmp_path: Path
    ) -> None:
        """Test get_metadata raises when file not found."""
        engine = PolicyEngine()

        with pytest.raises(FileNotFoundError, match="Policy file not found"):
            engine.get_metadata(tmp_path / "nonexistent.rego")


class TestGetMetadataQueriesTheRightPackage:
    """get_metadata read a package no shipped policy declares (chunk 16).

    The query was the literal ``data.jmo.policy.metadata``. The five builtins
    declare ``jmo.policy.hipaa``, ``.owasp``, ``.pci``, ``.production`` and
    ``.secrets``, so OPA returned ``{}`` every time and the method has ALWAYS
    fallen through to its textual parser -- which then split the object on ","
    and cut through the inside of every list value.
    """

    @pytest.fixture
    def mock_opa_available(self) -> MagicMock:
        """Resolve OPA and satisfy the constructor's version probe."""
        with (
            patch("scripts.core.policy_engine.find_tool", return_value="/usr/bin/opa"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = MagicMock(
                returncode=0, stdout="Version: 1.18.2", stderr=""
            )
            yield mock_run

    POLICY = chr(10).join(
        [
            "package jmo.policy.example",
            "",
            "metadata := {",
            '    "name": "Example",',
            '    "version": "3.1.4",',
            '    "tags": ["alpha", "beta", "gamma"],',
            '    "frameworks": ["NIST CSF", "CIS Controls"],',
            "}",
            "",
        ]
    )

    def test_query_is_built_from_the_policys_own_package(
        self, mock_opa_available: MagicMock, tmp_path: Path
    ) -> None:
        policy = tmp_path / "example.rego"
        policy.write_text(self.POLICY, encoding="utf-8")
        engine = PolicyEngine()

        with patch("subprocess.run") as run:
            run.return_value = MagicMock(returncode=0, stdout="{}", stderr="")
            engine.get_metadata(policy)

        argv = run.call_args[0][0]
        assert argv[-1] == "data.jmo.policy.example.metadata", argv

    def test_textual_fallback_keeps_whole_lists(
        self, mock_opa_available: MagicMock, tmp_path: Path
    ) -> None:
        """The fallback runs whenever OPA cannot evaluate the file at all.

        It used to yield the string '["alpha' for a three-element tag list,
        because it split the object body on "," and discarded every fragment
        without a ":". `jmo policy show hipaa-compliance` printed
        `tags: ["hipaa`, and all 5 builtins were affected.
        """
        policy = tmp_path / "example.rego"
        policy.write_text(self.POLICY, encoding="utf-8")
        engine = PolicyEngine()

        with patch("subprocess.run") as run:
            run.return_value = MagicMock(returncode=1, stdout="", stderr="parse error")
            metadata = engine.get_metadata(policy)

        assert metadata == {
            "name": "Example",
            "version": "3.1.4",
            "tags": ["alpha", "beta", "gamma"],
            "frameworks": ["NIST CSF", "CIS Controls"],
        }, metadata


class TestOpaIsGivenACopyAndNeverAPath:
    """OPA takes `a:b` as the file `b`, so a colon in the home path or in a
    policy's name made it load a file from the current folder, which a scanned
    repository can supply (#1758). No OPA command may be given the policy's
    path, on any system. tests/integration/test_builtin_policy_decisions.py
    has the real OPA, and the colons, which Windows file names cannot hold.
    """

    # CRLF, so a copy that went through text mode would differ.
    SOURCE = b"package jmo.policy.example\r\n\r\ndefault allow := false\r\n"

    CALLS = {
        "evaluate": lambda engine, policy: engine.evaluate([], policy),
        "validate": lambda engine, policy: engine.validate_policy(policy),
        "metadata": lambda engine, policy: engine.get_metadata(policy),
    }

    @pytest.fixture
    def policy(self, tmp_path: Path) -> Path:
        path = tmp_path / "their policies" / "example.rego"
        path.parent.mkdir()
        path.write_bytes(self.SOURCE)
        return path

    @pytest.fixture
    def opa(self, monkeypatch):
        """Stands in for OPA. Records its arguments and what it could read."""
        seen: dict[str, Any] = {"environments": []}

        def run(argv, **kwargs):
            env = kwargs.get("env")  # None: the child gets all of JMo's own
            seen["environments"].append(dict(os.environ if env is None else env))
            if argv[1:] == ["version"]:
                return MagicMock(returncode=0, stdout="Version: 1.21.4", stderr="")
            folder = Path(kwargs.get("cwd") or Path.cwd())
            mode = stat.S_IMODE(folder.stat().st_mode)
            seen.update(argv=argv, folder=folder, mode=mode)
            if "cwd" in kwargs:
                seen["files"] = {f.name: f.read_bytes() for f in folder.iterdir()}
            return MagicMock(
                returncode=seen.get("returncode", 0),
                stdout='{"result": [{"expressions": [{"value": {"allow": true}}]}]}',
                stderr=seen.get("stderr", ""),
            )

        opa_path = str(Path("tools") / "opa")  # relative, as a PATH entry may be
        monkeypatch.setattr(
            "scripts.core.policy_engine.find_tool", lambda name: opa_path
        )
        # The engine's own name for the module. Patching `run` on the shared one
        # reaches croniter, which conftest.py's teardown may import (#1768).
        fake = SimpleNamespace(**{**vars(subprocess), "run": run})
        monkeypatch.setattr("scripts.core.policy_engine.subprocess", fake)
        return seen

    @pytest.mark.parametrize("call", CALLS)
    def test_every_command_reads_an_exact_copy(self, call, policy, opa):
        self.CALLS[call](PolicyEngine(), policy)

        for arg in opa["argv"][1:]:
            assert not {"/", "\\", ":"} & set(arg), f"a path reached OPA: {arg}"
        assert "policy.rego" in opa["argv"]
        assert opa["files"].pop("policy.rego") == self.SOURCE
        # The input is in the same folder, so no path to it is needed either.
        expected = {"input.json"} if call == "evaluate" else set()
        assert set(opa["files"]) == expected

    @pytest.mark.parametrize("call", CALLS)
    def test_the_copy_is_private_and_then_removed(self, call, policy, opa):
        self.CALLS[call](PolicyEngine(), policy)

        assert opa["folder"] not in (policy.parent, Path.cwd())
        if os.name != "nt":  # Windows has no such mode bits
            assert opa["mode"] == 0o700
        assert not opa["folder"].exists()
        assert policy.read_bytes() == self.SOURCE

    @pytest.mark.parametrize("call", CALLS)
    def test_opa_itself_is_found_from_another_folder(self, call, policy, opa):
        self.CALLS[call](PolicyEngine(), policy)

        assert opa["argv"][0] == os.path.abspath(Path("tools") / "opa")

    @pytest.mark.parametrize("call", CALLS)
    def test_no_opa_variable_reaches_any_command(self, call, policy, opa, monkeypatch):
        """OPA takes `OPA_<COMMAND>_<FLAG>` as a flag, so one could pass a
        failing policy (#1779). The last name is no flag OPA has today: a list
        of known ones would let it through."""
        for name in (
            "OPA_EVAL_BUNDLE",
            "OPA_CHECK_SCHEMA",
            "OPA_VERSION_CHECK",
            "OPA_A_LATER_FLAG",
        ):
            monkeypatch.setenv(name, "true")
        # The control: OPA still gets the rest, which Windows cannot run
        # without, and which a policy may read.
        monkeypatch.setenv("NOT_OPA_EVAL_BUNDLE", "kept")

        self.CALLS[call](PolicyEngine(), policy)

        assert len(opa["environments"]) == 2, "`opa version`, then the command"
        for env in opa["environments"]:
            assert [name for name in env if name.startswith("OPA_")] == []
            assert env["NOT_OPA_EVAL_BUNDLE"] == "kept"
            assert env["PATH"] == os.environ["PATH"]

    @pytest.mark.skipif(os.name == "nt", reason="needs a symlink")
    @pytest.mark.parametrize("call", CALLS)
    def test_the_opa_that_was_found_is_the_one_that_runs(
        self, call, policy, opa, tmp_path, monkeypatch
    ):
        """`abspath` turned links/current/../bin into links/bin, where another
        program could be, and that one passed the gate."""
        for folder in ("app/v1", "app/bin", "links/bin"):
            (tmp_path / folder).mkdir(parents=True)
        (tmp_path / "links" / "current").symlink_to(tmp_path / "app" / "v1")
        found = tmp_path / "app" / "bin" / "opa"
        for program in (found, tmp_path / "links" / "bin" / "opa"):
            program.write_text("", encoding="utf-8")
        through_link = tmp_path / "links" / "current" / ".." / "bin" / "opa"
        assert os.path.samefile(through_link, found)  # the control
        monkeypatch.setattr(
            "scripts.core.policy_engine.find_tool", lambda name: str(through_link)
        )

        self.CALLS[call](PolicyEngine(), policy)

        assert os.path.samefile(opa["argv"][0], found)

    @pytest.mark.parametrize(
        "before", ["", "2 errors occurred during loading:\n", "1 error occurred: "]
    )
    def test_check_errors_name_the_policy_and_quote_its_text(self, before, policy, opa):
        quoted = '\tallow := = "see policy.rego, or policy.rego:3"'
        opa["returncode"] = 1
        opa["stderr"] = f"{before}policy.rego:3: rego_parse_error: no\n{quoted}"

        valid, error = PolicyEngine().validate_policy(policy)

        assert not valid
        assert f"{policy}:3: rego_parse_error: no" in error
        assert quoted.strip() in error, "the policy's own text must not change"

    def test_a_policy_that_cannot_be_read_never_reaches_opa(
        self, policy, opa, monkeypatch
    ):
        """`evaluate_policies` turns the error into a policy with no verdict,
        which exits 2 when enforced (#1766)."""
        engine = PolicyEngine()
        read_bytes = Path.read_bytes

        def denied(self):  # for this file alone: conftest.py reads others
            if self == policy:
                raise PermissionError(13, "Permission denied", str(self))
            return read_bytes(self)

        monkeypatch.setattr(Path, "read_bytes", denied)

        for call in ("evaluate", "validate"):
            with pytest.raises(PermissionError, match="example.rego"):
                self.CALLS[call](engine, policy)
        assert "argv" not in opa

    @pytest.fixture
    def no_temp_folder(self, monkeypatch):
        def full(*args, **kwargs):
            raise OSError(28, "No space left on device")

        monkeypatch.setattr("scripts.core.policy_engine.secure_temp_dir", full)

    def test_a_policy_that_could_not_be_checked_is_not_called_invalid(
        self, policy, opa, no_temp_folder, monkeypatch, capsys, caplog
    ):
        """Exit 2, nothing was checked (decided 2026-11-18). It said "is
        invalid" and exited 1, of a policy that is valid."""
        monkeypatch.setattr(policy_commands, "_find_policy", lambda name: policy)

        code = policy_commands.cmd_policy_validate(Namespace(policy="example"))

        assert code == 2
        assert "'example' could not be checked" in caplog.text
        assert "No space left on device" in caplog.text
        assert "invalid" not in capsys.readouterr().out

    def test_metadata_does_not_need_a_temp_folder(self, policy, opa, no_temp_folder):
        policy.write_text(
            'package jmo.policy.example\n\nmetadata := {"name": "Example"}\n',
            encoding="utf-8",
        )

        assert PolicyEngine().get_metadata(policy) == {"name": "Example"}
