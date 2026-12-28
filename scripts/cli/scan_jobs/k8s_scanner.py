"""
Kubernetes Cluster Scanner

Scans a cluster with the tool that reads one (`trivy k8s`), through the loop
in `tool_loop`; every other requested tool gets a `skipped` row.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from ...core.config import RetryConfig
from ...core.scan_timings import TargetRows
from ...core.tool_runner import ToolRunner
from .tool_loop import run_tools


def k8s_name_and_folder(context: str, namespace: str) -> tuple[str, str]:
    """The name a cluster target is recorded under, and its results folder.

    `namespace` is "" when the user named none, and "*" for
    `--k8s-all-namespaces`. The name is `<context>:<namespace>`, and `<context>/*`
    when none was named. That scan covers every namespace, and `jmo diff` and
    `--resume` go by the name, so it is not that of a scan of `default`. It is not
    `<context>:` either, since a manifest folder given as `.` is named `k8s:`, nor
    the context alone, which can be a repository's name. Both scans write to
    `<context>_default`: the folder is part of every finding's id, and a finding
    that both report has one.
    """
    name = f"{context}:{namespace}" if namespace else f"{context}/*"
    folder = f"{context}_{namespace or 'default'}"
    return name, folder.replace("/", "_").replace("*", "all")


def scan_k8s_resource(
    k8s_info: dict[str, str],
    results_dir: Path,
    tools: list[str],
    timeout: int,
    retries: int | RetryConfig,
    per_tool_config: dict,
    allow_missing_tools: bool,
    find_tool_func: Callable[[str], str | None] | None = None,
    write_stub_func: Callable[[str, Path], None] | None = None,
) -> tuple[str, TargetRows]:
    """Scan a cluster. `k8s_info` has context, namespace ("" when the user named
    none, "*" for all), and optionally all_namespaces.

    Returns:
        ("<context>:<namespace>", or "<context>/*" when no namespace was named,
        rows by tool)
    """
    name, folder = k8s_name_and_folder(k8s_info["context"], k8s_info["namespace"])
    out_dir = results_dir / folder
    out_dir.mkdir(parents=True, exist_ok=True)

    rows = run_tools(
        tools=tools,
        target_type="k8s",
        target=k8s_info,
        target_label=name,
        out_dir=out_dir,
        timeout=timeout,
        retries=retries,
        per_tool_config=per_tool_config,
        allow_missing_tools=allow_missing_tools,
        runner_cls=ToolRunner,
        find_tool_func=find_tool_func,
        write_stub_func=write_stub_func,
    )
    return name, rows
