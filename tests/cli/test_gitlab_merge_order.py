"""For `<<`, JMo finds the same images in a GitLab repository with each PyYAML tried.

PyYAML 6.0.5 applies only the last of several `<<` in one mapping, so a service
or a container could lose its image, which was then not scanned and not named. A
service could lose its `build:`, and the name of its own build was then pulled.
6.0.4 uses the last mapping of a `<<` list. Compose files and manifests now have
the rule jmo.yml has: each `<<` counts, a later one over an earlier one, in a
list the earlier mapping wins, and a mapping's own key beats both.
"""

from __future__ import annotations

import logging
from pathlib import Path

import pytest
import yaml

from scripts.cli.scan_jobs.gitlab_scanner import _discover_container_images

LOGGER = "scripts.cli.scan_jobs.gitlab_scanner"
ANCHORS = """\
old: &old {image: 'nginx:1.20'}
new: &new {image: 'nginx:1.27'}
run: &run {restart: always}
make: &make {build: .}
"""


def service(*lines: str) -> str:
    return "\n    ".join([f"{ANCHORS}services:\n  web:", *lines]) + "\n"


def pod(*lines: str) -> str:
    head = f"apiVersion: v1\nkind: Pod\n{ANCHORS}spec:\n  containers:\n  - "
    return head + "\n    ".join(lines) + "\n"


def chain(length: int, merge: str) -> str:
    """Mappings that each merge the one before, and `merge` at the top."""
    links = "".join(f"x-{n}: &m{n} {{<<: *m{n - 1}}}\n" for n in range(1, length + 1))
    service = "services: {web: {image: 'nginx:1.27'}}\n"
    return f"{service}x-0: &m0 {{}}\n{links}<<: {merge}\n"


CONTAINER = pod("<<: *new", "<<: *run")
CONTAINER_LIST = pod("<<: [*old, *new]")

# case: (the file, its text, the images)
CASES = {
    "image-first": ("compose.yml", service("<<: *new", "<<: *run"), {"nginx:1.27"}),
    "a-list-each": ("compose.yml", service("<<: [*new]", "<<: [*run]"), {"nginx:1.27"}),
    "build-first": ("compose.yml", service("<<: *make", "<<: *new"), set()),
    "services-first": (
        "compose.yml",
        "x: &x\n  services:\n    web: {image: 'nginx:1.27'}\n"
        "y: &y {other: 1}\n<<: *x\n<<: *y\n",
        {"nginx:1.27"},
    ),
    "the-later-one-wins": (
        "compose.yml",
        service("<<: *old", "<<: *new"),
        {"nginx:1.27"},
    ),
    "list-old-first": ("compose.yml", service("<<: [*old, *new]"), {"nginx:1.20"}),
    "list-new-first": ("compose.yml", service("<<: [*new, *old]"), {"nginx:1.27"}),
    "list-one-key-node": (
        "compose.yml",
        service("<<: [{&k image: 'nginx:1.20'}, {*k : 'nginx:1.27'}]"),
        {"nginx:1.20"},
    ),
    "own-key-in-a-merged-mapping": (
        "compose.yml",
        "k: &k image\nz: &z\n  *k : 'nginx:1.20'\n"
        "x: &x\n  <<: *z\n  *k : 'nginx:1.27'\n"
        "services:\n  web:\n    <<: *x\n",
        {"nginx:1.27"},
    ),
    "own-key": (
        "compose.yml",
        service("image: 'nginx:1.27'", "<<: *old"),
        {"nginx:1.27"},
    ),
    # 6.0.4 compares the key texts' identities, and Python holds one `w` here.
    "own-key-without-an-anchor": (
        "compose.yml",
        "x-a: &a {w: {image: 'app:1'}}\n"
        "services: {<<: {<<: *a, w: {image: 'app:2'}}}\n",
        {"app:2"},
    ),
    "container": ("pod.yml", CONTAINER, {"nginx:1.27"}),
    "container-list": ("pod.yml", CONTAINER_LIST, {"nginx:1.20"}),
    "documents": (
        "pods.yml",
        "---\n".join([pod("image: 'redis:7'"), CONTAINER, CONTAINER_LIST]),
        {"redis:7", "nginx:1.27", "nginx:1.20"},
    ),
}


def discover(path: Path, text: str, caplog) -> tuple[set[str], list[str]]:
    """The images found, and what the module logged, a skipped file's line too."""
    path.write_bytes(text.encode())
    caplog.clear()
    with caplog.at_level(logging.DEBUG, logger=LOGGER):
        images = _discover_container_images(path.parent)
    return images, [r.getMessage() for r in caplog.records if r.name == LOGGER]


def levels(caplog) -> set[str]:
    """The levels of the lines that the module logged in the last reading."""
    return {r.levelname for r in caplog.records if r.name == LOGGER}


@pytest.mark.parametrize("case", CASES)
def test_the_images_do_not_depend_on_the_installed_pyyaml(
    case, tmp_path, monkeypatch, caplog
):
    """CI installs one PyYAML, and it may read a case right by itself. So the
    second reading shows that its merge is not the one used."""
    name, text, images = CASES[case]

    assert discover(tmp_path / name, text, caplog) == (images, [])

    def refuse(self, node):
        raise AssertionError("PyYAML's own merge was used")

    monkeypatch.setattr(yaml.constructor.SafeConstructor, "flatten_mapping", refuse)

    assert discover(tmp_path / name, text, caplog) == (images, [])


def test_a_broken_merge_ends_the_reading_of_its_file(tmp_path, caplog):
    """6.0.5 left the first `<<` out unread, and found all three images."""
    broken = pod("<<: 7", "<<: *new")
    text = "---\n".join([pod("image: 'redis:7'"), broken, pod("image: 'busybox:1'")])

    images, logged = discover(tmp_path / "pods.yml", text, caplog)

    assert images == {"redis:7"}
    (line,) = logged
    assert str(tmp_path / "pods.yml") in line
    assert "ConstructorError" in line
    assert levels(caplog) == {"DEBUG"}


def test_a_chain_too_deep_for_python_ends_the_reading_of_its_file_only(
    tmp_path, caplog
):
    """JMo follows each `<<` into the mapping it names, so Python's recursion limit
    is a limit of the file. The next file is still read."""
    plain = "services: {cache: {image: 'redis:7'}}\n"
    (tmp_path / "docker-compose.yml").write_bytes(plain.encode())
    deep = chain(3000, "[*m3000, *m2000, *m1000]")

    images, logged = discover(tmp_path / "compose.yml", deep, caplog)

    assert images == {"redis:7"}
    (line,) = logged
    assert str(tmp_path / "compose.yml") in line
    assert "RecursionError" in line
    assert levels(caplog) == {"DEBUG"}


def test_a_long_chain_is_read(tmp_path, caplog):
    text = chain(200, "*m200")

    assert discover(tmp_path / "compose.yml", text, caplog) == ({"nginx:1.27"}, [])


@pytest.mark.parametrize(("name", "readings"), [("compose.yml", 2), ("pod.yml", 1)])
def test_a_top_that_is_no_mapping_names_no_image(name, readings, tmp_path, caplog):
    """The compose file is read a second time, as a manifest: it names both keys."""
    path = tmp_path / name

    assert discover(path, "- apiVersion\n- kind\n", caplog) == (set(), [])

    images, logged = discover(path, "!!map [apiVersion, kind]\n", caplog)

    assert images == set()
    assert len(logged) == readings
    for line in logged:
        assert "failed to parse - ConstructorError: expected a mapping node" in line
    assert levels(caplog) == {"DEBUG"}
