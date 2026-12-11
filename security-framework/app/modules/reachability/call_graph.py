from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

def _javap_executable() -> str:
    exe = "javap.exe" if os.name == "nt" else "javap"
    found = shutil.which("javap")
    if found:
        return found
    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        cand = Path(java_home) / "bin" / exe
        if cand.exists():
            return str(cand)
    java = shutil.which("java")
    if java:
        cand = Path(java).resolve().parent / exe
        if cand.exists():
            return str(cand)

    if os.name == "nt":
        roots = [
            Path(r"C:\Program Files\Java"),
            Path(r"C:\Program Files\Eclipse Adoptium"),
            Path(r"C:\Program Files\Microsoft"),
            Path(r"C:\Program Files\Amazon Corretto"),
            Path(r"C:\Program Files\Zulu"),
            Path(os.environ.get("USERPROFILE", "")) / ".jdks",
        ]
        candidates: list[Path] = []
        for root in roots:
            if root.exists():
                candidates.extend(root.glob(f"*/bin/{exe}"))
        if candidates:

            return str(sorted(candidates, key=lambda p: p.parts)[-1])
    raise FileNotFoundError(
        "javap introuvable. Ajoute le dossier bin du JDK au PATH, ou définis JAVA_HOME "
        "(ex. $env:JAVA_HOME = 'C:\\Program Files\\Java\\jdk-17'). Vérifie avec : javap -version"
    )

_CLASS_RE = re.compile(r"\b(?:class|interface)\s+([\w.$]+)")

_METHOD_RE = re.compile(r"^  (?:[\w<>\[\].,$?\s]+\s)?([\w$<>\"]+)\(")

_INVOKE_RE = re.compile(
    r"^\s*\d+:\s+invoke\w+\s+#\d+(?:,\s*\d+)?\s+//\s+(?:Method|InterfaceMethod)\s+([\w/$]+)\.([\w$<>]+):"
)

@dataclass
class CallGraph:

    edges: dict[str, set[str]] = field(default_factory=dict)

    app_methods: set[str] = field(default_factory=set)

    external_classes: set[str] = field(default_factory=set)

    def add_edge(self, caller: str, callee: str) -> None:
        self.edges.setdefault(caller, set()).add(callee)

    def callees(self, node: str) -> set[str]:
        return self.edges.get(node, set())

def _node(owner_dotted: str, method: str) -> str:
    return f"{owner_dotted}.{method}"

def parse_javap_output(text: str) -> list[tuple[str, str, str]]:
    edges: list[tuple[str, str, str]] = []
    current_class: str | None = None
    current_method: str | None = None

    for line in text.splitlines():
        m = _INVOKE_RE.match(line)
        if m and current_class and current_method:
            owner = m.group(1).replace("/", ".")
            callee = _node(owner, m.group(2))
            edges.append((current_class, current_method, callee))
            continue

        if ("class " in line or "interface " in line) and line.rstrip().endswith("{"):
            cm = _CLASS_RE.search(line)
            if cm:
                current_class = cm.group(1)
                current_method = None
            continue

        if line.startswith("  ") and not line.lstrip()[:1].isdigit():
            mm = _METHOD_RE.match(line)
            if mm:
                name = mm.group(1).strip('"')
                current_method = name
    return edges

def build_call_graph_from_classes(classes_dir: str | Path, package_prefix: str = "com.vulnshop") -> CallGraph:
    classes_dir = Path(classes_dir)
    class_files = sorted(classes_dir.rglob("*.class"))
    pkg_path = package_prefix.replace(".", "/")
    fqcns = []
    for f in class_files:
        rel = f.relative_to(classes_dir).as_posix()
        if pkg_path in rel:

            start = rel.index(pkg_path)
            fqcns.append(rel[start:-len(".class")].replace("/", "."))

    graph = CallGraph()
    if not fqcns:
        return graph

    out = subprocess.run(
        [_javap_executable(), "-p", "-c", "-classpath", str(classes_dir), *fqcns],
        capture_output=True, text=True, check=False,
    )
    for caller_class, caller_method, callee in parse_javap_output(out.stdout):
        caller = _node(caller_class, caller_method)
        graph.app_methods.add(caller)
        graph.add_edge(caller, callee)
        owner = callee.rpartition(".")[0]

        if owner and not owner.startswith(package_prefix):
            graph.external_classes.add(owner)
    return graph

def component_usage_from_jar(jar_path: str | Path, external_classes: set[str]) -> dict[str, bool]:
    import io
    jar_path = Path(jar_path)
    usage: dict[str, bool] = {}
    with zipfile.ZipFile(jar_path) as zf:
        lib_entries = [n for n in zf.namelist()
                       if n.startswith("BOOT-INF/lib/") and n.endswith(".jar")]
        for entry in lib_entries:
            basename = entry.split("/")[-1]
            try:
                data = zf.read(entry)
                with zipfile.ZipFile(io.BytesIO(data)) as inner:
                    classes = {e[:-6].replace("/", ".")
                               for e in inner.namelist() if e.endswith(".class")}
                usage[basename] = bool(classes & external_classes)
            except Exception:
                usage[basename] = False
    return usage

class FatJarWorld:

    def __init__(self, jar_path: str | Path, package_prefix: str = "com.vulnshop"):
        self.jar_path = Path(jar_path)
        self.package_prefix = package_prefix
        self._tmp: tempfile.TemporaryDirectory | None = None
        self.app_root: Path | None = None
        self.classpath: str = ""
        self.lib_classes: set[str] = set()

    def __enter__(self) -> "FatJarWorld":
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name)
        app_dir = base / "app"
        libs_dir = base / "libs"
        app_dir.mkdir()
        libs_dir.mkdir()
        pkg_path = self.package_prefix.replace(".", "/")
        lib_jars: list[Path] = []
        with zipfile.ZipFile(self.jar_path) as zf:
            for n in zf.namelist():
                if n.endswith(".class") and ("BOOT-INF/classes/" in n or pkg_path in n):
                    zf.extract(n, app_dir)
                elif n.startswith("BOOT-INF/lib/") and n.endswith(".jar"):
                    out = libs_dir / Path(n).name
                    out.write_bytes(zf.read(n))
                    lib_jars.append(out)
        root = app_dir / "BOOT-INF" / "classes"
        self.app_root = root if root.exists() else app_dir
        for lp in lib_jars:
            try:
                with zipfile.ZipFile(lp) as inner:
                    for e in inner.namelist():
                        if e.endswith(".class"):
                            self.lib_classes.add(e[:-len(".class")].replace("/", "."))
            except Exception:
                continue
        self.classpath = os.pathsep.join([str(self.app_root), *(str(p) for p in lib_jars)])
        return self

    def __exit__(self, *exc) -> None:
        if self._tmp is not None:
            self._tmp.cleanup()

    def disassemble(self, classes: list[str]) -> list[tuple[str, str, str]]:
        if not classes:
            return []
        out = subprocess.run(
            [_javap_executable(), "-p", "-c", "-classpath", self.classpath, *classes],
            capture_output=True, text=True, check=False,
        )
        return parse_javap_output(out.stdout)

def build_call_graph_from_jar(jar_path: str | Path, package_prefix: str = "com.vulnshop") -> CallGraph:
    jar_path = Path(jar_path)
    pkg_path = package_prefix.replace(".", "/")
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        with zipfile.ZipFile(jar_path) as zf:
            members = [n for n in zf.namelist() if n.endswith(".class") and pkg_path in n]
            for n in members:
                zf.extract(n, tmp_dir)

        root = tmp_dir / "BOOT-INF" / "classes"
        if not root.exists():
            root = tmp_dir
        return build_call_graph_from_classes(root, package_prefix=package_prefix)
