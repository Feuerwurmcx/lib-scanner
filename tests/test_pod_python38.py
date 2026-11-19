"""Everything that runs inside the pod must be Python 3.8, stdlib-only."""
import ast
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
POD_DIR = ROOT / "src" / "libscanner" / "pod"
ALLOWED_PACKAGE = "libscanner.pod"
# Deliberate allow-list (independent of the host interpreter); extend when a task needs more.
STDLIB_ALLOWED = {
    "__future__", "argparse", "ast", "collections", "contextlib", "csv", "errno", "functools", "io",
    "itertools", "json", "mmap", "os", "re", "select", "signal", "stat", "struct", "subprocess", "sys",
    "threading", "time", "typing", "zlib",
}
BUILTIN_GENERICS = {"list", "dict", "tuple", "set", "frozenset", "type"}


def pod_files():
    files = sorted(POD_DIR.rglob("*.py"))
    lsrec = ROOT / "kit" / "lsrec.py"
    if lsrec.exists():
        files.append(lsrec)
    return files


def parse(path):
    return ast.parse(path.read_text(), filename=str(path), feature_version=(3, 8))


def annotations(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.arg) and node.annotation is not None:
            yield node.annotation
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.returns is not None:
            yield node.returns
        elif isinstance(node, ast.AnnAssign):
            yield node.annotation


def test_files_found():
    assert (POD_DIR / "straceparse.py") in pod_files()


@pytest.mark.parametrize("path", pod_files(), ids=lambda p: str(p.relative_to(ROOT)))
def test_parses_as_python38(path):
    parse(path)


def package_of(path):
    """Dotted package of a file below src/, or None for files outside the package (kit/)."""
    try:
        rel = path.parent.relative_to(ROOT / "src")
    except ValueError:
        return None
    return ".".join(rel.parts)


def import_violations(source, package):
    """Names of imports that are neither allow-listed stdlib nor inside libscanner.pod."""
    bad = []
    for node in ast.walk(ast.parse(source, feature_version=(3, 8))):
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                if package is None:
                    bad.append("." * node.level + (node.module or ""))
                    continue
                parts = package.split(".")
                base = parts[: len(parts) - (node.level - 1)]
                names = [".".join(base + ([node.module] if node.module else []))]
            else:
                names = [node.module]
        else:
            continue
        for name in names:
            in_pod = name == ALLOWED_PACKAGE or name.startswith(ALLOWED_PACKAGE + ".")
            if not (in_pod or name.split(".")[0] in STDLIB_ALLOWED):
                bad.append(name)
    return bad


@pytest.mark.parametrize("path", pod_files(), ids=lambda p: str(p.relative_to(ROOT)))
def test_imports_only_stdlib_or_pod(path):
    assert import_violations(path.read_text(), package_of(path)) == []


def test_gate_rejects_escaping_relative_import():
    assert import_violations("from .. import cli\n", "libscanner.pod") == ["libscanner"]
    assert import_violations("from ..cli import main\n", "libscanner.pod") == ["libscanner.cli"]


def test_gate_rejects_absolute_non_pod_and_third_party_imports():
    assert import_violations("import libscanner.cli\n", None) == ["libscanner.cli"]
    assert import_violations("from libscanner import cli\n", None) == ["libscanner"]
    assert import_violations("import requests\n", "libscanner.pod") == ["requests"]


def test_gate_rejects_relative_import_outside_package():
    assert import_violations("from . import x\n", None) == ["."]


def test_gate_allows_pod_and_allowlisted_stdlib_imports():
    src = "import re\nfrom typing import List\nfrom . import x\nfrom .y import z\n"
    assert import_violations(src, "libscanner.pod") == []
    assert import_violations("import libscanner.pod.main\nfrom libscanner.pod import m\n", None) == []


@pytest.mark.parametrize("path", pod_files(), ids=lambda p: str(p.relative_to(ROOT)))
def test_no_post38_annotation_syntax(path):
    for ann in annotations(parse(path)):
        for node in ast.walk(ann):
            assert not (isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr)), "X | Y annotation in %s" % path
            assert not (
                isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) and node.value.id in BUILTIN_GENERICS
            ), "builtin generic annotation in %s" % path
