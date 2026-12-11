"""Architecture, security, packaging, and license guardrail tests."""

from __future__ import annotations

import ast
import shutil
import subprocess
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src" / "simbox"


def _module_name_for_path(path: Path) -> str:
    rel = path.relative_to(REPO_ROOT / "src").with_suffix("")
    parts = list(rel.parts)
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _top_domain(module_name: str) -> str:
    parts = module_name.split(".")
    if len(parts) <= 1:
        return parts[0]
    return ".".join(parts[:2])


def _find_cycles(graph: dict[str, set[str]]) -> list[list[str]]:
    visited: set[str] = set()
    in_stack: set[str] = set()
    stack: list[str] = []
    cycles: list[list[str]] = []

    def dfs(node: str) -> None:
        visited.add(node)
        in_stack.add(node)
        stack.append(node)
        for nxt in sorted(graph.get(node, ())):
            if nxt == node:
                continue
            if nxt in in_stack:
                idx = stack.index(nxt)
                cycles.append([*stack[idx:], nxt])
            elif nxt not in visited:
                dfs(nxt)
        stack.pop()
        in_stack.remove(node)

    for node in sorted(graph):
        if node not in visited:
            dfs(node)
    return cycles


class TestArchitectureGuardrails:
    def test_no_shell_true_anywhere_in_src(self) -> None:
        violations: list[str] = []
        for py_file in sorted(SRC_ROOT.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if (
                            kw.arg == "shell"
                            and isinstance(kw.value, ast.Constant)
                            and kw.value.value is True
                        ):
                            violations.append(f"{py_file.relative_to(REPO_ROOT)}:{node.lineno}")
        assert violations == [], f"shell=True forbidden in src/simbox: {violations}"

    def test_no_cross_module_private_imports_in_src(self) -> None:
        violations: list[str] = []
        for py_file in sorted(SRC_ROOT.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module:
                    if not node.module.startswith("simbox"):
                        continue
                    for alias in node.names:
                        name = alias.name
                        is_dunder = name.startswith("__") and name.endswith("__")
                        if name.startswith("_") and not is_dunder:
                            violations.append(
                                f"{py_file.relative_to(REPO_ROOT)}:{node.lineno} "
                                f"imports {node.module}.{name}"
                            )
        assert violations == [], f"Cross-module private imports found: {violations}"

    def test_no_circular_package_or_module_imports(self) -> None:
        mod_graph: dict[str, set[str]] = {}
        pkg_graph: dict[str, set[str]] = {}
        all_mods: set[str] = set()
        py_files = sorted(SRC_ROOT.rglob("*.py"))
        for py_file in py_files:
            all_mods.add(_module_name_for_path(py_file))

        for py_file in py_files:
            mod = _module_name_for_path(py_file)
            mod_graph.setdefault(mod, set())
            pkg = _top_domain(mod)
            pkg_graph.setdefault(pkg, set())

            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                targets: list[str] = []
                if isinstance(node, ast.Import):
                    targets.extend(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    targets.append(node.module)
                for target in targets:
                    if not target.startswith("simbox."):
                        continue
                    if target in all_mods:
                        mod_graph[mod].add(target)
                    target_pkg = _top_domain(target)
                    if target_pkg != pkg:
                        pkg_graph[pkg].add(target_pkg)

        assert _find_cycles(mod_graph) == [], f"Module import cycles: {_find_cycles(mod_graph)}"
        assert _find_cycles(pkg_graph) == [], f"Package DAG cycles: {_find_cycles(pkg_graph)}"

    def test_py_typed_marker_and_guest_scripts_compat32(self) -> None:
        assert (SRC_ROOT / "py.typed").is_file()

        guest_dir = SRC_ROOT / "guest"
        scripts = sorted(guest_dir.glob("*.sh"))
        expected = {
            "bootstrap-simulator.sh",
            "debloat-macos.sh",
            "install-driver-overlay.sh",
        }
        assert {p.name for p in scripts} >= expected

        bash = shutil.which("bash") or "/bin/bash"
        compat_probe = subprocess.run(
            [bash, "-O", "compat32", "-c", "true"],
            capture_output=True,
            timeout=10,
            check=False,
        )
        syntax_args = (
            [bash, "-O", "compat32", "-n"] if compat_probe.returncode == 0 else [bash, "-n"]
        )
        for script in scripts:
            proc = subprocess.run(
                [*syntax_args, str(script)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            assert proc.returncode == 0, f"{script.name} failed bash syntax check: {proc.stderr}"

    def test_non_commercial_license_boundary_intact(self) -> None:
        assert (REPO_ROOT / "LICENSE").is_file()
        assert (REPO_ROOT / "NOTICE.md").is_file()
        pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        project = pyproject["project"]
        assert project["license"] == "LicenseRef-NonCommercial"
        assert "Non-commercial" in project["description"]
        assert set(project["license-files"]) >= {"LICENSE", "NOTICE.md"}
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        assert "Non-Commercial" in readme or "Non-commercial" in readme
