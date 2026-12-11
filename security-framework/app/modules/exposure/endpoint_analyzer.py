from __future__ import annotations

import re
from pathlib import Path

from .schemas import Endpoint
from .security_analyzer import classify_access_control, detect_controller_guard

_PKG_RE = re.compile(r"^\s*package\s+([\w.]+)\s*;")
_CLASS_RE = re.compile(r"\bclass\s+(\w+)")
_CLASS_MAPPING_RE = re.compile(r'@RequestMapping\s*\(\s*(?:value\s*=\s*)?[{]?\s*"([^"]*)"')
_MAPPING_RE = re.compile(r"@(Get|Post|Put|Delete|Patch|Request)Mapping\b")
_FIRST_STR_RE = re.compile(r'"([^"]*)"')
_REQ_METHOD_RE = re.compile(r"RequestMethod\.(\w+)")
_METHOD_DECL_RE = re.compile(r"\b(?:public|protected|private)\s+[\w<>,\[\].?\s]+\s+(\w+)\s*\(")

_HTTP = {"Get": "GET", "Post": "POST", "Put": "PUT", "Delete": "DELETE", "Patch": "PATCH"}

def _join(prefix: str, path: str) -> str:
    if not prefix:
        return path or "/"
    if not path:
        return prefix
    return prefix.rstrip("/") + "/" + path.lstrip("/")

def parse_controller_source(text: str, fallback_class: str | None = None) -> list[Endpoint]:
    lines = text.splitlines()
    package = None
    class_name = None
    class_prefix = ""
    guard = detect_controller_guard(text)

    for i, line in enumerate(lines):
        if package is None:
            pm = _PKG_RE.match(line)
            if pm:
                package = pm.group(1)
        if class_name is None and "class " in line:
            cm = _CLASS_RE.search(line)
            if cm:
                class_name = cm.group(1)

                for j in range(max(0, i - 6), i):
                    pm = _CLASS_MAPPING_RE.search(lines[j])
                    if pm:
                        class_prefix = pm.group(1)
                break

    fqcn = f"{package}.{class_name}" if package and class_name else (fallback_class or class_name or "?")

    endpoints: list[Endpoint] = []
    idx = 0
    n = len(lines)
    while idx < n:
        line = lines[idx]
        mm = _MAPPING_RE.search(line)
        if not mm:
            idx += 1
            continue
        kind = mm.group(1)

        block = line
        look = idx + 1
        while look < n and ")" not in block:
            block += " " + lines[look]
            look += 1

        paths = _FIRST_STR_RE.findall(block)
        path = paths[0] if paths else ""

        if kind == "Request":
            rm = _REQ_METHOD_RE.search(block)
            http = rm.group(1) if rm else "ANY"
        else:
            http = _HTTP[kind]

        handler_method = None
        scan = look - 1
        while scan < n:
            dm = _METHOD_DECL_RE.search(lines[scan])
            if dm and not _MAPPING_RE.search(lines[scan]):
                handler_method = dm.group(1)
                break
            scan += 1
        if handler_method is None:
            idx = look
            continue
        full_path = _join(class_prefix, path)
        ep = Endpoint(
            http_method=http, path=full_path, handler_class=fqcn, handler_method=handler_method,
            admin_path=full_path.startswith("/admin"),
        )
        ep.access_control, ep.note = classify_access_control(ep, guard)
        endpoints.append(ep)
        idx = look
    return endpoints

def analyze_sources(controllers_dir: str | Path) -> list[Endpoint]:
    controllers_dir = Path(controllers_dir)
    endpoints: list[Endpoint] = []
    for f in sorted(controllers_dir.rglob("*.java")):
        text = f.read_text(encoding="utf-8", errors="replace")
        if "Controller" not in text and "Mapping" not in text:
            continue
        endpoints.extend(parse_controller_source(text, fallback_class=f.stem))
    return endpoints
