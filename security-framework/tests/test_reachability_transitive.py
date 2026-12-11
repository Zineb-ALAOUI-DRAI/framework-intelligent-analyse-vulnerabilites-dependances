from app.modules.reachability.analyzer import analyze, search_transitive
from app.modules.reachability.call_graph import CallGraph
from app.modules.reachability.schemas import NOT_REACHED, REACHABLE

CTRL = "com.vulnshop.controller.MathController.compute"
SVC = "com.vulnshop.service.MathService.compute"
SINK = "org.apache.commons.text.StringSubstitutor.replace"
COMMONS_TEXT = "pkg:maven/org.apache.commons/commons-text@1.9"

def _app_graph() -> CallGraph:
    g = CallGraph()
    g.app_methods.update({CTRL, SVC})
    g.add_edge(CTRL, SVC)
    g.add_edge(SVC, "libA.A.foo")
    return g

def _lib_classes() -> set[str]:
    return {"libA.A", "libB.B", "org.apache.commons.text.StringSubstitutor"}

def test_transitive_chain_is_reachable():
    edges = {
        "libA.A": [("libA.A", "foo", "libB.B.bar")],
        "libB.B": [("libB.B", "bar", SINK)],
    }

    def disassemble(classes):
        out = []
        for c in classes:
            out.extend(edges.get(c, []))
        return out

    results, _ = search_transitive(
        _app_graph(), _lib_classes(), disassemble,
        present_coordinates={COMMONS_TEXT},
    )
    by_cve = {r.cve: r for r in results}
    assert "CVE-2022-42889" in by_cve
    r = by_cve["CVE-2022-42889"]
    assert r.state == REACHABLE
    assert r.call_path == [CTRL, SVC, "libA.A.foo", "libB.B.bar", SINK]
    assert r.entry_point == CTRL

def test_app_only_misses_the_transitive_sink():
    results = analyze(_app_graph(), present_coordinates={COMMONS_TEXT})
    by_cve = {r.cve: r for r in results}
    assert by_cve["CVE-2022-42889"].state == NOT_REACHED

def test_transitive_not_reached_when_no_path_to_sink():
    edges = {"libA.A": [("libA.A", "foo", "libB.B.harmless")],
             "libB.B": [("libB.B", "harmless", "java.lang.String.valueOf")]}

    def disassemble(classes):
        out = []
        for c in classes:
            out.extend(edges.get(c, []))
        return out

    results, _ = search_transitive(
        _app_graph(), _lib_classes(), disassemble,
        present_coordinates={COMMONS_TEXT},
    )
    by_cve = {r.cve: r for r in results}
    assert by_cve["CVE-2022-42889"].state == NOT_REACHED
