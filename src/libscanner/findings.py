"""Load DefectDojo findings (export file or API v2) and normalise them."""
import json
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple


@dataclass(frozen=True)
class Finding:
    id: str
    title: str
    severity: str
    vuln_id: str
    epss: Optional[float]
    tags: Tuple[str, ...]
    type: Optional[str]
    name: Optional[str]
    version: Optional[str]


KNOWN_TYPES = ("rpm", "pypi", "cargo")


def _split_title(title: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    last = title.split(" | ")[-1].strip()
    slash = last.find("/")
    if slash <= 0:
        return (None, None, None)
    kind = last[:slash].strip().lower()
    rest = last[slash + 1:]
    colon = rest.find(":", rest.rfind("/") + 1)
    if colon < 0:
        return (None, None, None)
    name, version = rest[:colon], rest[colon + 1:]
    if kind == "rpm":
        name = name.split("/")[-1]
    if not kind or not name or not version:
        return (None, None, None)
    return (kind, name, version)


def _split_field_name(kind: Optional[str], name: str) -> Tuple[Optional[str], str]:
    """Type and bare name from a ``component_name`` that carries a path.

    Some importers repeat the path of the title in the field
    (``rpm/sles/libcurl4``, ``pypi/sqlparse``). Taken literally, such a name
    is in no inventory and every finding would look like "not in the image".
    Only the three known types are touched; in other ecosystems a slash can
    belong to the name (``@scope/pkg``).
    """
    prefix, slash, rest = name.partition("/")
    if kind is None and slash and prefix.strip().lower() in KNOWN_TYPES:
        kind = prefix.strip().lower()
    if kind not in KNOWN_TYPES or not slash:
        return (kind, name)
    if prefix.strip().lower() == kind:
        name = rest
    if kind == "rpm":
        name = name.split("/")[-1]
    return (kind, name.strip() or name)


def parse_component(
    title: str, component_name: Optional[str], component_version: Optional[str]
) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    kind, name, version = _split_title(title)
    field_name = component_name or None
    field_version = component_version or None
    if field_name:
        kind, field_name = _split_field_name(kind, field_name)
    if kind is None:
        if field_name or field_version:
            return (None, field_name, field_version)
        return (None, None, None)
    return (kind, field_name or name, field_version or version)


def _epss(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return None
    return None


def _vuln_id(raw: Dict[str, Any]) -> str:
    ids = raw.get("vulnerability_ids")
    if isinstance(ids, list) and ids:
        first = ids[0]
        if isinstance(first, dict) and first.get("vulnerability_id"):
            return str(first["vulnerability_id"])
    return ""


def _to_finding(raw: Any) -> Finding:
    if not isinstance(raw, dict):
        raise ValueError("finding is not an object: %r" % (raw,))
    if raw.get("id") is None or not raw.get("title"):
        raise ValueError("finding without id or title: %r" % (raw.get("id"),))
    title = str(raw["title"])
    kind, name, version = parse_component(
        title, raw.get("component_name"), raw.get("component_version"))
    tags = raw.get("tags") or []
    return Finding(
        id=str(raw["id"]),
        title=title,
        severity=str(raw.get("severity") or ""),
        vuln_id=_vuln_id(raw),
        epss=_epss(raw.get("epss_score")),
        tags=tuple(str(t) for t in tags),
        type=kind,
        name=name,
        version=version,
    )


def _items(data: Any) -> List[Any]:
    if isinstance(data, list):
        return data
    if isinstance(data, dict) and isinstance(data.get("results"), list):
        return data["results"]
    raise ValueError("expected a list or an object with a 'results' list")


def load_findings_file(path: str) -> List[Finding]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except ValueError as exc:
        raise ValueError("%s: invalid JSON (%s)" % (path, exc))
    try:
        return [_to_finding(raw) for raw in _items(data)]
    except ValueError as exc:
        raise ValueError("%s: %s" % (path, exc))


_TIMEOUT = 60


def _next_url(base: str, next_url: str) -> str:
    """Path and query of ``next`` on the scheme and host of ``base``.

    A DefectDojo behind a TLS proxy often announces ``next`` with ``http://``;
    the token must still only ever go to ``base``. Another host is refused.
    """
    b = urllib.parse.urlsplit(base)
    n = urllib.parse.urlsplit(next_url)
    if n.netloc and (n.hostname or "").lower() != (b.hostname or "").lower():
        raise ValueError("refusing to follow a URL on another host: %s" % next_url)
    return urllib.parse.urlunsplit((b.scheme, b.netloc, n.path, n.query, ""))


def fetch_findings(
    base_url: str, token: str, product_id: int,
    opener: Callable = urllib.request.urlopen,
) -> List[Finding]:
    base = base_url.rstrip("/")
    url = "%s/api/v2/findings/?active=true&test__engagement__product=%d&limit=200" % (
        base, int(product_id))
    seen = set()  # type: Set[str]
    findings = []  # type: List[Finding]
    while url:
        if url in seen:
            raise ValueError("pagination loop at %s" % url)
        seen.add(url)
        request = urllib.request.Request(url)
        # Unredirected: urllib must not copy the token onto a redirected request.
        request.add_unredirected_header("Authorization", "Token " + token)
        response = opener(request, timeout=_TIMEOUT)
        try:
            body = response.read()
        finally:
            close = getattr(response, "close", None)
            if close:
                close()
        try:
            data = json.loads(body.decode("utf-8"))
        except ValueError:
            raise ValueError("response from %s is not valid JSON" % url)
        if not isinstance(data, dict):
            raise ValueError("response from %s has an unexpected shape" % url)
        findings.extend(_to_finding(raw) for raw in _items(data))
        nxt = data.get("next") or ""
        if nxt and not isinstance(nxt, str):
            raise ValueError("'next' is not a string")
        url = _next_url(base, nxt) if nxt else ""
    return findings


def filter_by_tags(
    findings: List[Finding], tags: Sequence[str]
) -> Tuple[List[Finding], int]:
    wanted = set(tags)
    kept = [f for f in findings if wanted <= set(f.tags)]
    return kept, len(findings) - len(kept)
