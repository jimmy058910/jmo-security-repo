#!/usr/bin/env python3
"""
Policy-as-Code engine using Open Policy Agent (OPA).

Provides:
- Rego policy evaluation
- Custom policy loading
- Built-in policy marketplace
- Policy validation and testing
- Integration with CommonFinding v1.2.0 schema
"""

from __future__ import annotations

import errno
import json
import logging
import os
import re
import stat
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from scripts.core.exceptions import (
    OPANotFoundException,
    PolicyUnreadableException,
)
from scripts.core.secure_temp import secure_temp_dir
from scripts.core.tool_utils import find_tool

# Import packaging for version comparison
try:
    from packaging.version import parse as _parse_packaging

    def parse_version(version: str) -> Any:
        """Parse version using packaging library."""
        return _parse_packaging(version)

except ImportError:
    # Fallback for environments without packaging
    def parse_version(version: str) -> Any:
        """Simple version parser fallback."""
        return tuple(int(x) for x in version.split("."))


logger = logging.getLogger(__name__)


def builtin_policies_dir() -> Path:
    """The built-in Rego policies: beside this module in a wheel, else the repository's.

    The policies are tracked at `policies/builtin/` in the repository root,
    outside the `scripts` package, so an installed wheel has no such directory:
    setup.py copies them in as `scripts/core/policies/builtin/`. A source
    checkout, the editable install and the Docker image (an editable install of
    the source tree) read `policies/builtin/` itself.

    Every reader resolves the directory here. Four separate copies of this
    lookup each walked up from their own `__file__` to a project root a wheel
    does not have, so a pip-installed jmo listed no policy and enforced none.
    """
    packaged = Path(__file__).parent / "policies" / "builtin"
    if packaged.is_dir():
        return packaged
    return Path(__file__).resolve().parents[2] / "policies" / "builtin"


def user_policies_dir() -> Path:
    """The user's own policies, which override a built-in one of the same name."""
    return Path.home() / ".jmo" / "policies"


def _list_policies(directory: Path) -> dict[str, Path]:
    """Policy name -> file for each `*.rego` entry; none if nothing is there.

    Raises:
        OSError: what the directory holds is unknown. `glob()` yields nothing
            then, on every Python.
    """
    try:
        entries = os.listdir(directory)
    except OSError as e:
        if e.errno not in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
            raise
        # Missing, or something in its place? A link to nowhere, such as one
        # to a share that is not mounted, gives these errors too, and they
        # name this directory whatever is in the way. The nearest path that
        # does exist tells.
        nearest = next(
            (p for p in (directory, *directory.parents) if os.path.lexists(p)),
            None,
        )
        if nearest is None or (nearest == directory and os.path.isdir(nearest)):
            # Not even a root (a Windows drive that cannot be reached), or a
            # directory that is there after all.
            raise
        if os.path.isdir(nearest):
            return {}
        if nearest not in (directory, directory.parent) and os.path.exists(nearest):
            return {}  # a home that is not a directory, like /dev/null
        raise NotADirectoryError(
            errno.ENOTDIR, os.strerror(errno.ENOTDIR), str(nearest)
        ) from None
    files = (directory / entry for entry in entries)
    return {file.stem: file for file in files if file.match("*.rego")}


def _linked(path: Path | str) -> str:
    """The path, and where it leads if it is a link."""
    try:
        return f"{path} (a link to {os.readlink(path)})"
    except (OSError, ValueError):  # not a link: ValueError on Windows
        return str(path)


def _cause(error: OSError, path: Path) -> str:
    """What went wrong, and where: an OSError leaves its path out of a failed
    read, and calls a link to nowhere a missing file."""
    return f"{error.strerror or error}: {_linked(error.filename or path)}"


class UserPolicies:
    """The user's own policies, each overriding the built-in one of its name.

    Every lookup goes through here, so a policy that cannot be read is never
    taken for one that does not exist. `exists()` and `glob()` do take it for
    that, and an enforced gate passed on the built-in policy while the user's
    would have failed it.
    """

    def __init__(self, directory: Path):
        self.directory = directory
        # Every policy by name. None if the directory could not be listed, and
        # then why: the cause and the path.
        self.files: dict[str, Path] = {}
        self.unlisted = ""
        # One that can be searched and not listed (mode 0o100) still answers
        # for one name.
        self._answers_for_a_name = False
        try:
            self.files = _list_policies(directory)
        except OSError as e:
            self.unlisted = _cause(e, directory)
            self._answers_for_a_name = isinstance(e, PermissionError)

    def find(self, name: str) -> Path | None:
        """The user's policy of this name, checked readable, or None.

        Raises:
            PolicyUnreadableException: there is one and it cannot be read, or
                whether there is one cannot be told.
        """
        path = self._entry(name)
        if path is None:
            return None
        try:
            if not stat.S_ISREG(path.stat().st_mode):
                raise PolicyUnreadableException(
                    f"the user policy is not a file: {_linked(path)}"
                )
            with path.open("rb") as file:
                file.read(1)
        except OSError as e:
            raise PolicyUnreadableException(
                f"the user policy cannot be read: {_cause(e, path)}"
            ) from e
        return path

    def _entry(self, name: str) -> Path | None:
        """The directory's entry for this name, whatever it leads to, or None."""
        if not self.unlisted:
            return self.files.get(name)
        path = self.directory / f"{name}.rego"
        if path.stem != name:
            return None  # "../x": not the name of any file in this directory
        if self._answers_for_a_name:
            try:
                path.lstat()  # not stat: a link to nowhere is an entry too
                return path
            except (FileNotFoundError, ValueError):
                return None  # ValueError: no file can have this name (a NUL)
            except OSError:
                pass
        raise PolicyUnreadableException(
            f"cannot tell whether there is a user policy of this name: {self.unlisted}"
        )


@dataclass
class PolicyResult:
    """Result of policy evaluation."""

    policy_name: str
    passed: bool
    violations: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    message: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def violation_count(self) -> int:
        """Return total number of violations."""
        return len(self.violations)

    @property
    def has_violations(self) -> bool:
        """Check if any violations exist."""
        return self.violation_count > 0


@dataclass
class PolicyMetadata:
    """Metadata about a policy."""

    name: str
    version: str
    description: str
    author: str = "JMo Security"
    tags: list[str] = field(default_factory=list)
    severity_levels: list[str] = field(default_factory=list)
    frameworks: list[str] = field(default_factory=list)  # e.g., ["OWASP", "PCI DSS"]


#: What OPA is given in place of the policy's and the input's own paths.
_POLICY_COPY = "policy.rego"
_INPUT_COPY = "input.json"
#: Where an OPA error gives the copy as its location. A policy's own text, which
#: OPA quotes below that, may name a `policy.rego` too and is left alone.
_COPY_AS_LOCATION = re.compile(rf"(?m)(^|: ){re.escape(_POLICY_COPY)}(?=:\d+:)")
#: The JSON type of each value `json.loads` gives, by the name OPA and Rego use.
#: A Rego set reaches JMo as a JSON array.
_JSON_TYPES: dict[type, str] = {
    str: "string",
    int: "number",
    float: "number",
    list: "array",
    dict: "object",
    type(None): "null",
}


def _opa_env() -> dict[str, str]:
    """JMo's own environment, without any `OPA_*` variable.

    OPA takes `OPA_<COMMAND>_<FLAG>` as that flag of that command, so one left
    in a shell or a CI job made a failing policy pass, with another policy from
    `OPA_EVAL_BUNDLE`, or stopped OPA from running at all (#1779). Every one is
    dropped, not a list of them: the flags change with the OPA version.

    Every command the engine runs uses this, `opa version` included. Windows
    gives names in upper case here, and OPA reads no others elsewhere.
    """
    return {
        name: value for name, value in os.environ.items() if not name.startswith("OPA_")
    }


class PolicyEngine:
    """OPA-based policy evaluation engine."""

    def __init__(self, opa_binary: str = "opa", timeout: float = 30):
        """Initialize policy engine.

        Args:
            opa_binary: Path to OPA binary (default: "opa" in PATH)
            timeout: Seconds one policy evaluation may take. `jmo report`,
                and so `jmo scan` and `jmo ci`, give `policy.opa.timeout`
                from jmo.yml (#1791); the binary never comes from there.
        """
        self.opa_binary = opa_binary
        self.timeout = timeout
        self._opa_path: str | None = None  # Resolved path, set by _verify_opa_available
        self._verify_opa_available()

    def _run_opa(
        self,
        policy_path: Path,
        *args: str,
        timeout: float,
        input_doc: dict[str, Any] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        """Run OPA in a private folder, on a copy of the policy with a fixed name.

        Every OPA command that reads a policy goes through here, and none is
        given the policy's own path. OPA takes `a:b` as the file `b`, to load
        under `a`, so a colon in the home path or in the policy's name made it
        load a file from the current folder, which a scanned repository can
        supply (#1758). A `file://` URL is no way out: OPA drops its host, so
        a Windows network path (`//server/share`) becomes another local file.

        `args` name the copies: `_POLICY_COPY`, and `_INPUT_COPY` for
        `input_doc`. Locations in OPA's stderr, where `opa check` puts its
        errors, name the policy's own path again.

        Raises:
            OSError: If the policy cannot be read or copied, or OPA cannot be
                started. Nothing was checked.
        """
        with secure_temp_dir(prefix="jmo_policy_") as folder:
            (folder / _POLICY_COPY).write_bytes(policy_path.read_bytes())
            if input_doc is not None:
                (folder / _INPUT_COPY).write_text(
                    json.dumps(input_doc), encoding="utf-8"
                )
            result = subprocess.run(
                # Absolute, because OPA does not start in the caller's folder.
                # Not `os.path.abspath`: it drops `..` without following links,
                # so it can name another program than the one found.
                [str(Path(cast(str, self._opa_path)).absolute()), *args],
                cwd=folder,
                env=_opa_env(),
                capture_output=True,
                # OPA emits UTF-8 JSON (RFC 8259) and echoes matched finding
                # values back, so its output carries scanned-repo bytes. In an
                # evaluation, a locale decode failure would silently corrupt a
                # policy verdict.
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
        # A function, because backslashes in a replacement string are escapes.
        result.stderr = _COPY_AS_LOCATION.sub(
            lambda found: f"{found[1]}{policy_path}", result.stderr
        )
        return result

    def _verify_opa_available(self) -> None:
        """Verify OPA binary is available and version is compatible."""
        # Check if OPA is in PATH or ~/.jmo/bin/ before attempting to run
        # This provides better error messages on Windows where FileNotFoundError
        # may not be raised reliably
        self._opa_path = find_tool(self.opa_binary)
        if self._opa_path is None:
            raise OPANotFoundException()

        try:
            result = subprocess.run(
                [self._opa_path, "version"],
                env=_opa_env(),
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
            )
            if result.returncode != 0:
                raise RuntimeError(f"OPA binary not functional: {result.stderr}")

            # Check version >= 0.70.0 (recommendation from implementation plan)
            version_match = re.search(r"Version:\s+(\d+\.\d+\.\d+)", result.stdout)
            if version_match:
                version = version_match.group(1)
                try:
                    if parse_version(version) < parse_version("0.70.0"):
                        logger.warning(
                            f"OPA version {version} detected. "
                            "Recommend upgrading to >= 0.70.0 for full compatibility."
                        )
                except Exception as e:  # Acceptable: version detection fallback — OPA may output unexpected format
                    logger.debug(f"Could not parse OPA version: {e}")

            logger.debug(f"OPA version: {result.stdout.strip()}")
        except FileNotFoundError as e:
            raise OPANotFoundException() from e
        except subprocess.TimeoutExpired as e:
            raise RuntimeError("OPA binary timed out during verification") from e

    def evaluate(
        self,
        findings: list[dict[str, Any]],
        policy_path: Path,
        input_data: dict[str, Any] | None = None,
    ) -> PolicyResult:
        """Evaluate findings against a Rego policy.

        Args:
            findings: List of CommonFinding dictionaries
            policy_path: Path to .rego policy file
            input_data: Additional input data for policy (optional)

        Returns:
            PolicyResult with evaluation outcome

        Raises:
            FileNotFoundError: If policy file doesn't exist
            RuntimeError: If policy evaluation fails
        """
        if not policy_path.exists():
            raise FileNotFoundError(f"Policy not found: {policy_path}")

        # Prepare input document
        input_doc = {
            "findings": findings,
            "metadata": input_data or {},
        }

        # Extract package name from policy file
        package_name = self._extract_package_name(policy_path)
        if not package_name:
            package_name = "data.jmo.policy"  # Fallback to root namespace

        # Evaluate policy using OPA eval
        result = self._run_opa(
            policy_path,
            "eval",
            "-d",
            _POLICY_COPY,
            "-i",
            _INPUT_COPY,
            "--format",
            "json",
            package_name,  # Use policy-specific package
            timeout=self.timeout,
            input_doc=input_doc,
        )

        if result.returncode != 0:
            logger.error(f"OPA evaluation failed: {result.stderr}")
            raise RuntimeError(f"Policy evaluation error: {result.stderr}")

        # Parse OPA output
        output = json.loads(result.stdout)
        return self._parse_opa_output(output, policy_path.stem)

    def _parse_opa_output(
        self, output: dict[str, Any], policy_name: str
    ) -> PolicyResult:
        """Parse OPA JSON output into PolicyResult with schema validation.

        Expected OPA output structure:
        {
          "result": [{
            "expressions": [{
              "value": {
                "allow": true/false,
                "violations": [...],
                "warnings": [...],
                "message": "..."
              }
            }]
          }]
        }

        Args:
            output: OPA JSON output
            policy_name: Name of the policy (derived from filename)

        Returns:
            PolicyResult object

        Raises:
            ValueError: If OPA output is malformed or missing required fields
        """
        try:
            result_value = output["result"][0]["expressions"][0]["value"]
        except (KeyError, IndexError) as e:
            logger.error(f"Unexpected OPA output format: {output}")
            raise ValueError(f"Invalid OPA output structure: {e}") from e

        # Validate required fields
        if "allow" not in result_value:
            raise ValueError(
                f"Policy {policy_name} missing required 'allow' field in output. "
                "Ensure policy includes: allow := true/false"
            )
        # Only true passes and only false fails. Any other value was read by its
        # truthiness, so `allow := "false"` passed and `allow := 0` failed
        # (#1778). Like a missing `allow`, it is no verdict.
        allow = result_value["allow"]
        if not isinstance(allow, bool):
            kind = _JSON_TYPES.get(type(allow), type(allow).__name__)
            raise ValueError(
                f"Policy {policy_name} returned 'allow' of type {kind}; "
                "it must be true or false"
            )

        # Extract policy decision
        passed = result_value.get("allow", False)
        violations = result_value.get("violations", [])
        warnings = result_value.get("warnings", [])
        message = result_value.get("message", "")

        # Validate violations structure if present
        if violations and not isinstance(violations, list):
            raise ValueError(
                f"Policy {policy_name} violations must be a list, got {type(violations)}"
            )

        return PolicyResult(
            policy_name=policy_name,
            passed=passed,
            violations=violations,
            warnings=warnings,
            message=message,
        )

    def validate_policy(self, policy_path: Path) -> tuple[bool, str]:
        """Validate Rego syntax without executing.

        Args:
            policy_path: Path to .rego policy file

        Returns:
            Tuple of (is_valid, error_message)

        Raises:
            OSError: If it could not be checked, which does not make it invalid
        """
        result = self._run_opa(policy_path, "check", _POLICY_COPY, timeout=10)

        if result.returncode != 0:
            return (False, result.stderr.strip())

        logger.info(f"✅ Policy validation passed: {policy_path.name}")
        return (True, "")

    def test_policy(self, policy_path: Path, test_data_path: Path) -> PolicyResult:
        """Test policy against sample findings.

        Args:
            policy_path: Path to .rego policy file
            test_data_path: Path to JSON file with sample findings

        Returns:
            PolicyResult from test evaluation

        Raises:
            FileNotFoundError: If test data file doesn't exist
            ValueError: If test data is malformed
        """
        if not test_data_path.exists():
            raise FileNotFoundError(f"Test data not found: {test_data_path}")

        with open(test_data_path, encoding="utf-8") as f:
            test_data = json.load(f)

        if not isinstance(test_data, dict):
            raise ValueError("Test data must be a JSON object")

        findings = test_data.get("findings", [])
        input_data = test_data.get("metadata", {})

        return self.evaluate(findings, policy_path, input_data)

    def _extract_package_name(self, policy_path: Path) -> str | None:
        """Extract package declaration from Rego policy file.

        Args:
            policy_path: Path to .rego policy file

        Returns:
            Package name in data.* format (e.g., "data.jmo.policy.secrets"), or None
        """
        try:
            content = policy_path.read_text(encoding="utf-8")
            import re

            # Look for package declaration (e.g., "package jmo.policy.secrets")
            match = re.search(r"^\s*package\s+([\w.]+)", content, re.MULTILINE)
            if match:
                package = match.group(1)
                # Convert to data.* format (package jmo.policy.secrets → data.jmo.policy.secrets)
                return f"data.{package}"
            return None
        except Exception as e:  # Acceptable: policy file parsing is best-effort — skip malformed policies
            logger.warning(f"Failed to extract package name from {policy_path}: {e}")
            return None

    def get_metadata(self, policy_path: Path) -> dict[str, Any]:
        """Extract metadata from Rego policy file.

        Reads the policy file and parses the metadata object using OPA eval.

        The query is built from the policy's OWN package declaration. It used to
        be the literal `data.jmo.policy.metadata`, and no shipped policy lives in
        that package -- the five builtins declare `jmo.policy.hipaa`,
        `.owasp`, `.pci`, `.production` and `.secrets`. So OPA returned `{}`
        every time and this method has ALWAYS fallen through to the textual
        parser below. Measured 2026-08-20: 5 of 5 builtin policies returned
        metadata that disagreed with OPA's own reading of the same file.

        Args:
            policy_path: Path to .rego policy file

        Returns:
            Metadata dictionary (empty if no metadata found)

        Raises:
            FileNotFoundError: If policy file doesn't exist
        """
        if not policy_path.exists():
            raise FileNotFoundError(f"Policy file not found: {policy_path}")

        try:
            package_name = self._extract_package_name(policy_path)
            if not package_name:
                package_name = "data.jmo.policy"
            # Use OPA to evaluate just the metadata
            result = None
            try:
                result = self._run_opa(
                    policy_path,
                    "eval",
                    "-d",
                    _POLICY_COPY,
                    "--format",
                    "json",
                    f"{package_name}.metadata",
                    timeout=10,
                )
            except OSError as e:
                # No temp folder, say. The parser below needs only the policy.
                logger.debug(f"OPA could not read metadata from {policy_path}: {e}")

            if result is not None and result.returncode == 0:
                output = json.loads(result.stdout)
                # OPA eval returns: {"result": [{"expressions": [{"value": {...}}]}]}
                if output.get("result") and len(output["result"]) > 0:
                    expressions = output["result"][0].get("expressions", [])
                    if expressions and len(expressions) > 0:
                        metadata = expressions[0].get("value")
                        if metadata and isinstance(metadata, dict):
                            return cast(dict[str, Any], metadata)

            # Fallback: parse file manually for metadata
            content = policy_path.read_text(encoding="utf-8")
            import re

            # Look for metadata object definition
            match = re.search(
                r"metadata\s*:=\s*\{([^}]+)\}", content, re.DOTALL | re.MULTILINE
            )
            if match:
                # A Rego object literal is JSON once its trailing commas are
                # gone, so parse it as JSON rather than splitting on ",".
                #
                # The previous version did `match.group(1).split(",")`, which
                # cuts through the *inside* of every list value: `"tags":
                # ["hipaa", "healthcare", "compliance", "phi"]` became the
                # string `["hipaa` and the remaining elements were discarded as
                # having no ":". `jmo policy show hipaa-compliance` printed
                # `tags: ["hipaa`, and 5 of 5 builtins were affected.
                block = "{" + match.group(1) + "}"
                # Rego permits a trailing comma before a closing brace
                # or bracket; JSON does not.
                block = re.sub(r",(\s*[}\]])", r"\1", block)
                try:
                    parsed = json.loads(block)
                except json.JSONDecodeError as exc:
                    logger.warning(
                        f"Could not parse metadata block in {policy_path.name}: {exc}"
                    )
                    return {}
                if isinstance(parsed, dict):
                    return cast(dict[str, Any], parsed)
                return {}

            return {}

        except (
            Exception
        ) as e:  # Acceptable: metadata extraction is optional — empty dict on failure
            logger.warning(f"Failed to extract metadata from {policy_path}: {e}")
            return {}
