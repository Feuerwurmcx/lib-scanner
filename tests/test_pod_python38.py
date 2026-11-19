"""Everything that runs inside the pod must be Python 3.8, stdlib-only."""
import ast
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
POD_DIR = ROOT / "src" / "libscanner" / "pod"
ALLOWED_PACKAGE = "libscanner.pod"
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


@pytest.mark.parametrize("path", pod_files(), ids=lambda p: str(p.relative_to(ROOT)))
def test_imports_only_stdlib_or_pod(path):
    for node in ast.walk(parse(path)):
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                continue
            names = [node.module]
        else:
            continue
        for name in names:
            top = name.split(".")[0]
            ok = top in sys.stdlib_module_names or name == ALLOWED_PACKAGE or name.startswith(ALLOWED_PACKAGE + ".")
            assert ok, "%s imports %s" % (path, name)


@pytest.mark.parametrize("path", pod_files(), ids=lambda p: str(p.relative_to(ROOT)))
def test_no_post38_annotation_syntax(path):
    for ann in annotations(parse(path)):
        for node in ast.walk(ann):
            assert not (isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr)), "X | Y annotation in %s" % path
            assert not (
                isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) and node.value.id in BUILTIN_GENERICS
            ), "builtin generic annotation in %s" % path
