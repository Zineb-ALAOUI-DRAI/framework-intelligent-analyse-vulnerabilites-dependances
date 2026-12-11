from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.modules.exposure.endpoint_analyzer import parse_controller_source
from app.modules.exposure.exposure_service import _exposure_level
from app.modules.exposure.schemas import (
    EXPO_HIGH,
    EXPO_LOW,
    PUBLIC_UNAUTHENTICATED,
    SESSION_GUARDED,
)
from app.modules.exposure.security_analyzer import access_for_path, parse_spring_security

CONTROLLER = '''
package com.vulnshop.controller;
import org.springframework.web.bind.annotation.*;

@RestController
public class SupplyChainVulnController {

    @PostMapping("/admin/reports/compute")
    public Map<String, Object> report(@RequestParam String metric) {
        return parser.parseExpression(metric);
    }

    @GetMapping("/search/advanced")
    public Map<String, Object> advanced(@RequestParam String filter) {
        return ctx.getValue(filter);
    }
}
'''

GUARDED_CONTROLLER = '''
package com.vulnshop.controller;
@Controller
public class AdminController {
    @GetMapping("/admin/customers")
    public String customers(HttpSession session) {
        if (session.getAttribute("role") == null) return "login";
        return "admin";
    }
}
'''

def test_parse_endpoints():
    eps = parse_controller_source(CONTROLLER)
    paths = {(e.http_method, e.path, e.handler_method) for e in eps}
    assert ("POST", "/admin/reports/compute", "report") in paths
    assert ("GET", "/search/advanced", "advanced") in paths
    report = next(e for e in eps if e.handler_method == "report")
    assert report.handler == "com.vulnshop.controller.SupplyChainVulnController.report"
    assert report.admin_path is True
    assert report.access_control == PUBLIC_UNAUTHENTICATED

def test_session_guard_detected():
    eps = parse_controller_source(GUARDED_CONTROLLER)
    assert eps[0].access_control == SESSION_GUARDED

def test_exposure_levels():
    assert _exposure_level("REACHABLE", PUBLIC_UNAUTHENTICATED)[0] == EXPO_HIGH
    assert _exposure_level("NOT_REACHED", PUBLIC_UNAUTHENTICATED)[0] == EXPO_LOW

def test_spring_security_rules():
    cfg = '''
        http.authorizeHttpRequests(a -> a
            .requestMatchers("/api/public/**").permitAll()
            .requestMatchers("/api/admin/**").hasRole("ADMIN")
            .anyRequest().authenticated());
    '''
    rules = parse_spring_security(cfg)
    assert ("/api/public/**", "permitAll") in rules
    assert access_for_path("/api/public/x", rules) == PUBLIC_UNAUTHENTICATED
    assert access_for_path("/api/admin/x", rules) == "ROLE_RESTRICTED"
