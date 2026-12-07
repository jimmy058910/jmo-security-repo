"""Every name the wizard imports from the `scripts` package exists.

The trend menu imported `cmd_trends_velocity`, which `scripts/cli/trend_commands.py`
never defined. The import sat inside a function, behind `except ImportError` and a
`# type: ignore[attr-defined]`, so neither the type check nor a test met it: five
menu entries and `jmo wizard --analyze-trends` printed "Trend analysis not available
(missing dependencies)" to every user, and the tests patched the name in with
`create=True`. This walks the wizard's modules with `ast`, at every depth, and asks
the real module for each name, so a lazy import of a missing name fails here.
"""

from __future__ import annotations

import ast
import importlib
import importlib.util
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
WIZARD_FILES = [
    *sorted((REPO_ROOT / "scripts" / "cli" / "wizard_flows").glob("*.py")),
    REPO_ROOT / "scripts" / "cli" / "wizard.py",
]


def _module_name(path: Path) -> str:
    parts = list(path.relative_to(REPO_ROOT).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _scripts_imports(source: str, module: str, is_package: bool):
    """Yield (line, module, name) for each `from <scripts module> import name`.

    Relative imports are resolved against the package of `module`.
    """
    package = module if is_package else module.rpartition(".")[0]
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.ImportFrom):
            continue
        target = node.module or ""
        if node.level:
            target = importlib.util.resolve_name("." * node.level + target, package)
        if target != "scripts" and not target.startswith("scripts."):
            continue
        for alias in node.names:
            if alias.name != "*":
                yield node.lineno, target, alias.name


def _missing(module: str, name: str) -> str | None:
    """Why `from module import name` would fail, or None if it would not."""
    try:
        mod = importlib.import_module(module)
    except ImportError as e:
        return f"module {module} cannot be imported: {e}"
    if hasattr(mod, name):
        return None
    if hasattr(mod, "__path__") and importlib.util.find_spec(f"{module}.{name}"):
        return None
    return f"{module} has no name or submodule {name!r}"


def test_every_name_the_wizard_imports_from_scripts_exists():
    # The walk itself, on a made-up module: relative imports resolve against
    # their package, and a name the module lacks is reported.
    example = (
        "def f():\n"
        "    from ..trend_commands import cmd_trends_analyze\n"
        "    from . import trend_flow\n"
        "    from .trend_flow import cmd_trends_nonexistent\n"
    )
    assert list(
        _scripts_imports(example, "scripts.cli.wizard_flows.example", False)
    ) == [
        (2, "scripts.cli.trend_commands", "cmd_trends_analyze"),
        (3, "scripts.cli.wizard_flows", "trend_flow"),
        (4, "scripts.cli.wizard_flows.trend_flow", "cmd_trends_nonexistent"),
    ]
    assert _missing("scripts.cli.trend_commands", "cmd_trends_analyze") is None
    assert _missing("scripts.cli.wizard_flows", "trend_flow") is None
    assert _missing("scripts.cli.wizard_flows.trend_flow", "cmd_trends_nonexistent")

    found: list[str] = []
    missing: list[str] = []
    for path in WIZARD_FILES:
        source = path.read_text(encoding="utf-8")
        is_package = path.name == "__init__.py"
        for line, module, name in _scripts_imports(
            source, _module_name(path), is_package
        ):
            found.append(name)
            reason = _missing(module, name)
            if reason:
                missing.append(f"{path.relative_to(REPO_ROOT)}:{line}: {reason}")

    # An extractor that silently finds nothing would pass the last assertion.
    assert len(found) >= 100, f"only {len(found)} imported names found"
    assert "cmd_trends_analyze" in found
    assert not missing, "imports of names that do not exist:\n" + "\n".join(missing)
