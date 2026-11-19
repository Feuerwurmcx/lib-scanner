"""Checks of the deployment overlay example, the Jenkins example and the README."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from libscanner.cli import _build_parser

ROOT = Path(__file__).resolve().parent.parent
OVERLAY = ROOT / "deploy" / "overlay-example"
ALLOWED_HOSTS = ("registry.suse.com", "ghcr.io", "github.com")
IMAGE_PREFIXES = ("REGISTRY/",) + tuple(h + "/" for h in ALLOWED_HOSTS)


def _load(name):
    with open(OVERLAY / name, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _container(spec, key, name):
    return next(c for c in spec[key] if c["name"] == name)


def _check_spec(spec):
    app = _container(spec, "containers", "app")
    assert app["command"][:4] == ["python3", "/lsrec/lsrec.py", "run", "--"]
    assert len(app["command"]) > 4
    assert "livenessProbe" in app
    assert spec["serviceAccountName"] not in ("", "default")
    assert any(m["mountPath"] == "/lsrec" for m in app["volumeMounts"])
    init = _container(spec, "initContainers", "lsrec-kit")
    assert "command" not in init
    assert any(m["mountPath"] == "/lsrec" for m in init["volumeMounts"])
    sc = init["securityContext"]
    assert sc["allowPrivilegeEscalation"] is False
    assert sc["readOnlyRootFilesystem"] is True
    assert sc["capabilities"]["drop"] == ["ALL"]
    assert init["resources"]["requests"] and init["resources"]["limits"]
    vol = next(v for v in spec["volumes"] if v["name"] == "lsrec")
    assert "emptyDir" in vol


def test_patch_and_base_parse_and_have_the_measuring_parts():
    base = _load("base-deployment.yaml")
    patch = _load("patch-messung.yaml")
    base_spec = base["spec"]["template"]["spec"]
    patch_spec = patch["spec"]["template"]["spec"]
    assert base["kind"] == patch["kind"] == "Deployment"
    assert base["metadata"]["name"] == patch["metadata"]["name"]
    assert "livenessProbe" in _container(base_spec, "containers", "app")
    assert "httpGet" in _container(base_spec, "containers", "app")["livenessProbe"]
    assert base_spec["serviceAccountName"] not in ("", "default")
    # the patch alone carries the measuring parts; merged view checked below
    merged = dict(base_spec)
    merged.update({k: v for k, v in patch_spec.items() if k != "containers"})
    app = dict(_container(base_spec, "containers", "app"))
    app.update(_container(patch_spec, "containers", "app"))
    merged["containers"] = [app]
    _check_spec(merged)


def test_kustomization_references_both_files():
    kust = _load("kustomization.yaml")
    assert "base-deployment.yaml" in kust["resources"]
    refs = [p.get("path") if isinstance(p, dict) else p for p in kust["patches"]]
    assert "patch-messung.yaml" in refs


@pytest.mark.skipif(shutil.which("kubectl") is None, reason="kubectl is not installed")
def test_overlay_renders_with_kustomize():
    out = subprocess.run(["kubectl", "kustomize", str(OVERLAY)], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    doc = yaml.safe_load(out.stdout)
    _check_spec(doc["spec"]["template"]["spec"])


# --- placeholders only -------------------------------------------------------

_HOST_RE = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[a-z]{2,}\b")  # lower-case TLD: skips Groovy's params.NAME
_FILE_SUFFIXES = {"py", "md", "json", "csv", "yaml", "yml", "txt", "toml", "sh", "pyc", "so", "cfg", "js"}
_IMAGE_RE = re.compile(r"^\s*-?\s*image:\s*(\S+)", re.M)


def _host_ok(host):
    low = host.lower()
    if low.rsplit(".", 1)[-1] in _FILE_SUFFIXES:
        return True  # file name, not a host
    return low in ALLOWED_HOSTS or low.endswith(".example")


# In Python code, dotted names are attribute access. Only look at what is used as
# an address there: host after "://" or host followed by "/" (image references).
_PY_ADDR_RE = re.compile(r"(?://|[\"'\s=])((?:[A-Za-z0-9-]+\.)+[a-z]{2,})(?::\d+)?/")


def foreign_hosts(text, python=False):
    found = _PY_ADDR_RE.findall(text) if python else _HOST_RE.findall(text)
    return sorted({h for h in found if not _host_ok(h)})


def test_host_scan_catches_a_real_looking_host():
    assert foreign_hosts("pull intern-registry.corp.net/team/app:1") == [
        "intern-registry.corp.net"]
    assert foreign_hosts("curl https://dojo.example/api and registry.suse.com/x") == []
    assert foreign_hosts("kit/lsrec.py and bericht.json") == []
    assert foreign_hosts('url = "https://intern.corp.net/x"', python=True) == ["intern.corp.net"]
    assert foreign_hosts("sys.path.insert(0, a.b.c)", python=True) == []


def _scanned_files():
    files = [ROOT / "Jenkinsfile.example", ROOT / "README.md"]
    for sub in ("deploy", "kit"):
        files += [p for p in (ROOT / sub).rglob("*") if p.is_file() and "__pycache__" not in p.parts]
    return files


def test_examples_use_placeholders_only():
    files = _scanned_files()
    assert len(files) >= 6
    for path in files:
        text = path.read_text(encoding="utf-8")
        assert foreign_hosts(text, python=path.suffix == ".py") == [], path
        for image in _IMAGE_RE.findall(text):
            assert image.startswith(IMAGE_PREFIXES), (path, image)


# --- Jenkinsfile -------------------------------------------------------------

def _jenkins():
    return (ROOT / "Jenkinsfile.example").read_text(encoding="utf-8")


def test_jenkinsfile_has_the_steps_and_handles_the_token_safely():
    text = _jenkins()
    for needle in ("withCredentials", "DEFECTDOJO_TOKEN", "lib-scanner collect",
                   "lib-scanner report", "archiveArtifacts", "kubeconfig"):
        assert needle in text, needle
    assert "echo $DEFECTDOJO_TOKEN" not in text and "echo ${DEFECTDOJO_TOKEN}" not in text
    assert not re.search(r"--(token|defectdojo-token)", text)
    # no literal token-like value: long hex or base64-ish strings
    assert not re.search(r"\b[0-9a-fA-F]{32,}\b", text)
    assert not re.search(r"\b[A-Za-z0-9+/]{40,}={0,2}\b", text)
    assert not re.search(r"(?i)token\s*[:=]\s*['\"][^'\"$]{8,}['\"]", text)


# --- option names ------------------------------------------------------------

def _options():
    parser = _build_parser()
    sub = next(a for a in parser._actions if getattr(a, "choices", None))
    return {name: {s for a in p._actions for s in a.option_strings if s.startswith("--")}
            for name, p in sub.choices.items()}


def _used_options(text):
    used = []
    for m in re.finditer(r"lib-scanner (collect|report)\b((?:[^\n]*\\\n)*[^\n]*)", text):
        for opt in re.findall(r"(?<![\w-])(--[a-z][a-z-]*)", m.group(2)):
            used.append((m.group(1), opt))
    return used


@pytest.mark.parametrize("name", ["README.md", "Jenkinsfile.example"])
def test_documented_options_exist_in_the_parsers(name):
    text = (ROOT / name).read_text(encoding="utf-8")
    known = _options()
    used = _used_options(text)
    assert used, "no lib-scanner command lines found in " + name
    for sub, opt in used:
        assert opt in known[sub], "%s: unknown option %s for %s" % (name, opt, sub)


def test_readme_names_the_five_verdicts_and_the_report_files():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    for word in ("geladen", "nur_gelesen", "nicht_zuordenbar", "nie_angefasst",
                 "nicht_im_image", "bericht.json", "bericht.csv", "bericht.md", "Grenzen"):
        assert word in text, word


def test_jenkinsfile_starts_with_clean_run_and_report_dirs():
    text = _jenkins()
    clean = text.find("rm -rf lauf bericht")
    assert clean != -1
    assert clean < text.find("kubectl apply") < text.find("lib-scanner collect")


# --- .dockerignore -----------------------------------------------------------

def test_dockerignore_keeps_secrets_and_bulk_out_of_the_kit_build_context():
    lines = [ln.strip() for ln in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
             if ln.strip() and not ln.startswith("#")]
    # "**/" also matches below the root (src/*.egg-info, src/**/__pycache__)
    assert {".git", ".venv", ".superpowers", "**/__pycache__", "**/*.egg-info",
            "**/.pytest_cache", "spike", "docs", "tests"} <= set(lines)
    # what kit/Dockerfile copies must stay in the context
    dockerfile = (ROOT / "kit" / "Dockerfile").read_text(encoding="utf-8")
    sources = re.findall(r"^COPY (?!--from)(\S+) ", dockerfile, re.M)
    assert sources
    for src in sources:
        top = src.split("/")[0]
        assert top not in [ln.strip("/") for ln in lines], src


def test_readme_matches_the_report_and_names_install_status_and_signals():
    from libscanner.report import GAPS
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    words = {3: "drei", 4: "vier", 5: "fünf"}
    assert "die ersten %s Punkte immer" % words[len(GAPS)] in text
    assert "\npip install .\n" in text
    assert "## Stand" in text and "## Betrieb" in text
    for sig in ("SIGTERM", "SIGINT", "SIGUSR1", "SIGHUP", "SIGQUIT", "SIGUSR2"):
        assert sig in text, sig
    assert "Version abweichend geschrieben" in text
