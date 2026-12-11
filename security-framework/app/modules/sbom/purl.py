from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import unquote

@dataclass(frozen=True)
class PackageURL:
    type: str
    name: str
    namespace: str | None = None
    version: str | None = None
    qualifiers: dict[str, str] = field(default_factory=dict)
    subpath: str | None = None

    @property
    def coordinates(self) -> str:
        head = f"pkg:{self.type}/"
        if self.namespace:
            head += f"{self.namespace}/"
        head += self.name
        if self.version:
            head += f"@{self.version}"
        return head

    @property
    def coordinates_no_version(self) -> str:
        head = f"pkg:{self.type}/"
        if self.namespace:
            head += f"{self.namespace}/"
        return head + self.name

def parse_purl(purl: str) -> PackageURL:
    if not purl or not isinstance(purl, str):
        raise ValueError("PURL vide ou non textuel")
    s = purl.strip()
    if not s.startswith("pkg:"):
        raise ValueError(f"PURL invalide (préfixe 'pkg:' manquant) : {purl!r}")
    s = s[len("pkg:"):]

    subpath = None
    if "#" in s:
        s, subpath = s.split("#", 1)
        subpath = unquote(subpath).strip("/") or None

    qualifiers: dict[str, str] = {}
    if "?" in s:
        s, qs = s.split("?", 1)
        for pair in qs.split("&"):
            if not pair:
                continue
            k, _, v = pair.partition("=")
            if k:
                qualifiers[k.lower()] = unquote(v)

    version = None
    if "@" in s:
        s, version = s.rsplit("@", 1)
        version = unquote(version) or None

    parts = [p for p in s.split("/") if p != ""]
    if len(parts) < 2:
        raise ValueError(f"PURL sans type ou nom exploitable : {purl!r}")
    ptype = parts[0].lower()
    name = unquote(parts[-1])
    namespace = "/".join(unquote(p) for p in parts[1:-1]) or None

    return PackageURL(
        type=ptype,
        namespace=namespace,
        name=name,
        version=version,
        qualifiers=qualifiers,
        subpath=subpath,
    )

def safe_parse_purl(purl: str | None) -> PackageURL | None:
    if not purl:
        return None
    try:
        return parse_purl(purl)
    except ValueError:
        return None
