from __future__ import annotations

from dataclasses import dataclass

@dataclass(frozen=True)
class VulnerableMethod:
    cve: str
    purl_coordinates: str
    sink_class: str
    sink_methods: tuple[str, ...]
    confidence: str = "medium"
    note: str | None = None

CATALOG: list[VulnerableMethod] = [
    VulnerableMethod(
        "CVE-2022-42889", "pkg:maven/org.apache.commons/commons-text@1.9",
        "org.apache.commons.text.StringSubstitutor", ("replace", "createInterpolator", "replaceIn"),
        "high", "Text4Shell : interpolation d'expressions (script/dns/url).",
    ),
    VulnerableMethod(
        "CVE-2022-1471", "pkg:maven/org.yaml/snakeyaml@1.30",
        "org.yaml.snakeyaml.Yaml", ("load", "loadAs", "loadAll"),
        "high", "Désérialisation YAML non sûre.",
    ),
    VulnerableMethod(
        "CVE-2013-7285", "pkg:maven/com.thoughtworks.xstream/xstream@1.4.5",
        "com.thoughtworks.xstream.XStream", ("fromXML",),
        "high", "Désérialisation XML non sûre (RCE).",
    ),
    VulnerableMethod(
        "CVE-2014-0114", "pkg:maven/commons-beanutils/commons-beanutils@1.9.3",
        "org.apache.commons.beanutils.BeanUtils", ("populate",),
        "high", "Mass-assignment / accès class loader.",
    ),
    VulnerableMethod(
        "CVE-2022-41852", "pkg:maven/commons-jxpath/commons-jxpath@1.3",
        "org.apache.commons.jxpath.JXPathContext", ("getValue", "selectNodes", "selectSingleNode"),
        "medium", "Évaluation d'expression JXPath (RCE).",
    ),
    VulnerableMethod(
        "CVE-2021-44228", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
        "org.apache.logging.log4j.Logger", ("error", "warn", "info", "debug", "fatal", "log"),
        "low", "Log4Shell : déclenché via JNDI lookup lors du logging d'une entrée "
               "contrôlée. L'appel de logging est un proxy approximatif du sink réel "
               "(JndiLookup.lookup), atteint dynamiquement -> état plutôt INCOMPLETE.",
    ),
    VulnerableMethod(
        "SINK-SpEL", "pkg:maven/org.springframework/spring-expression@5.3.23",
        "org.springframework.expression.spel.standard.SpelExpressionParser", ("parseExpression", "parseRaw"),
        "high", "Injection SpEL (évaluation d'expression).",
    ),
]

DYNAMIC_SINKS = {"CVE-2021-44228"}

def sink_index() -> dict[tuple[str, str], VulnerableMethod]:
    idx: dict[tuple[str, str], VulnerableMethod] = {}
    for vm in CATALOG:
        for m in vm.sink_methods:
            idx[(vm.sink_class, m)] = vm
    return idx
