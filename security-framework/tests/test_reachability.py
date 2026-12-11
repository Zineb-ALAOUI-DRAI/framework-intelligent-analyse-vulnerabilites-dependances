from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.modules.reachability.analyzer import analyze
from app.modules.reachability.call_graph import CallGraph, parse_javap_output
from app.modules.reachability.schemas import NOT_REACHED, REACHABLE

JAVAP = """\
public class com.vulnshop.controller.FooController {
  public java.util.Map foo(java.lang.String);
       0: invokevirtual #1                  // Method com/vulnshop/service/Bar.doWork:(Ljava/lang/String;)V
  public void unused();
       0: return
}
public class com.vulnshop.service.Bar {
  public void doWork(java.lang.String);
       0: invokevirtual #2                  // Method org/apache/commons/text/StringSubstitutor.replace:(Ljava/lang/String;)Ljava/lang/String;
}
"""

def _graph_from(text: str) -> CallGraph:
    g = CallGraph()
    for cls, meth, callee in parse_javap_output(text):
        caller = f"{cls}.{meth}"
        g.app_methods.add(caller)
        g.add_edge(caller, callee)
    return g

def test_parse_edges():
    edges = parse_javap_output(JAVAP)
    callers = {(c, m) for c, m, _ in edges}
    assert ("com.vulnshop.controller.FooController", "foo") in callers
    assert ("com.vulnshop.service.Bar", "doWork") in callers
    assert any(callee.endswith("StringSubstitutor.replace") for _, _, callee in edges)

def test_reachable_path():
    g = _graph_from(JAVAP)
    results = analyze(g, present_coordinates=None)
    text4shell = [r for r in results if r.cve == "CVE-2022-42889"]
    assert len(text4shell) == 1
    r = text4shell[0]
    assert r.state == REACHABLE

    assert r.call_path[0] == "com.vulnshop.controller.FooController.foo"
    assert r.call_path[-1].endswith("StringSubstitutor.replace")
    assert "com.vulnshop.service.Bar.doWork" in r.call_path

def test_not_reached_when_present_but_no_path():

    g = _graph_from(JAVAP)
    present = {"pkg:maven/org.yaml/snakeyaml@1.30"}
    results = analyze(g, present_coordinates=present)
    snake = [r for r in results if r.cve == "CVE-2022-1471"]
    assert len(snake) == 1
    assert snake[0].state == NOT_REACHED
