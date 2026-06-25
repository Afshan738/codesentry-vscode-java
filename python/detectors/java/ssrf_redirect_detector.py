"""
ssrf_redirect_detector.py
═══════════════════════════════════════════════════════════════════════════════
Java SSRF + Open Redirect Chain Detector (CWE-918 + CWE-601)

Detects the attack chain:
  HTTP param → domain validation (bypassable) → HTTP client (redirects ON) → SSRF

Supports both single-file and cross-file taint analysis.
===============================================================================
"""

import re
import os
from typing import List, Dict, Optional, Set, Tuple
from dataclasses import dataclass, field
from pathlib import Path




@dataclass
class RedirectGadget:
    """A function/method that forwards user input to a redirect without validation."""
    file: str
    function_name: str
    line: int
    language: str
    redirect_target_var: str
    confidence: float = 0.85


@dataclass
class ValidationSite:
    """A domain/URL validation check found in code."""
    line: int
    validation_type: str
    bypassable: bool
    allowed_domains: List[str] = field(default_factory=list)


@dataclass
class ProjectContext:
    """Shared context across all files in a project for cross-file analysis."""
    redirect_gadgets: List[RedirectGadget] = field(default_factory=list)
    gadgets_by_domain: Dict[str, List[RedirectGadget]] = field(default_factory=dict)
    all_findings: Dict[str, List[Dict]] = field(default_factory=dict)


# Cloud metadata / internal endpoints
INTERNAL_ENDPOINT_RE = re.compile(
    r'169\.254\.169\.254|'
    r'metadata\.google\.internal|'
    r'fd00:|fc00:|'
    r'localhost|127\.0\.0\.|'
    r'0\.0\.0\.0|'
    r'10\.\d+\.\d+\.\d+|'
    r'192\.168\.\d+\.\d+|'
    r'172\.(1[6-9]|2\d|3[01])\.\d+\.\d+'
)



class JavaSSRFRedirectDetector:

    JAVA_TAINT_RE = re.compile(
        r'request\.getParameter\s*\(|'
        r'request\.getHeader\s*\(|'
        r'@RequestParam|@PathVariable|@RequestBody|@RequestHeader|'
        r'@QueryParam|@PathParam|@FormParam'
    )

    JAVA_HTTP_SINKS = [
        (re.compile(r'new\s+URL\s*\(([^)]+)\)'), "new URL()", True),
        (re.compile(r'HttpURLConnection'), "HttpURLConnection", True),
        (re.compile(r'restTemplate\.\w+\s*\(([^)]+)\)'), "RestTemplate", True),
        (re.compile(r'webClient\.\w+.*uri\s*\(([^)]+)\)'), "WebClient", True),
        (re.compile(r'HttpClient\.newBuilder\s*\(\s*\)'), "Java HttpClient", True),
        (re.compile(r'HttpClients\.(custom|createDefault)\s*\(\s*\)'), "Apache HttpClient", True),
        (re.compile(r'okHttpClient\.newCall\s*\('), "OkHttp", True),
        (re.compile(r'\.send\s*\([^,]+,\s*HttpResponse'), "HttpClient.send()", True),
    ]

    JAVA_REDIRECT_DISABLED_RE = re.compile(
        r'setInstanceFollowRedirects\s*\(\s*false\s*\)|'
        r'followRedirects\s*\(\s*Redirect\.NEVER\s*\)|'
        r'disableRedirectHandling\s*\(\s*\)|'
        r'setRedirectStrategy\s*\(\s*new\s+NoRedirectStrategy'
    )

    JAVA_REDIRECT_ENABLED_RE = re.compile(
        r'setInstanceFollowRedirects\s*\(\s*true\s*\)|'
        r'followRedirects\s*\(\s*Redirect\.NORMAL\s*\)|'
        r'followRedirects\s*\(\s*Redirect\.ALWAYS\s*\)|'
        r'new\s+DefaultRedirectStrategy\s*\(\s*\)'
    )

    JAVA_REDIRECT_GADGETS = [
        re.compile(r'response\.sendRedirect\s*\(([^)]+)\)'),
        re.compile(r'"redirect:\s*"\s*\+\s*(\w+)'),
        re.compile(r'new\s+ModelAndView\s*\(\s*"redirect:'),
        re.compile(r'new\s+RedirectView\s*\(([^)]+)\)'),
        re.compile(r'return\s+"redirect:\s*"\s*\+\s*(\w+)'),
    ]

    JAVA_VALIDATION_PATTERNS = [
        (re.compile(r'\.contains\s*\(\s*\w*[Hh]ostname\w*\s*\)|allowedDomains\.contains'), "contains", True),
        (re.compile(r'\.endsWith\s*\(\s*["\']\.?[\w.]+["\']\s*\)'), "endsWith", True),
        (re.compile(r'\.startsWith\s*\(\s*"https?://[\w.]+"\s*\)'), "startsWith", True),
        (re.compile(r'\.equals\s*\(\s*["\'][\w.]+["\']\s*\)'), "exact-equals", False),
        (re.compile(r'\.matches\s*\(\s*".*url'), "regex", True),
        (re.compile(r'in\s+ALLOWED_DOMAINS|in\s+allowedHosts'), "in-list", True),
    ]

    def detect(self, code: str, filename: str = "<buffer>",
               project_ctx: Optional[ProjectContext] = None) -> List[Dict]:
        findings = []
        lines = code.splitlines()

        tainted_vars: Set[str] = set()
        assign_re = re.compile(r'(?:String|Object|var|int|long)\s+(\w+)\s*=\s*(.+?);')
        param_re = re.compile(r'(?:@\w+\s+)?(?:String|int|long|Object)\s+(\w+)\s*(?:[,)])')

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if self.JAVA_TAINT_RE.search(stripped):
                m = assign_re.search(stripped)
                if m:
                    tainted_vars.add(m.group(1))
                for pm in param_re.finditer(stripped):
                    tainted_vars.add(pm.group(1))

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            m = assign_re.search(stripped)
            if m:
                name, expr = m.group(1), m.group(2)
                tokens = set(re.findall(r'\b\w+\b', expr))
                if tokens & tainted_vars or self.JAVA_TAINT_RE.search(expr):
                    tainted_vars.add(name)

        # Detect redirect gadgets
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            for gadget_re in self.JAVA_REDIRECT_GADGETS:
                m = gadget_re.search(stripped)
                if m:
                    try:
                        arg = m.group(1).strip()
                    except IndexError:
                        arg = stripped
                    tokens = set(re.findall(r'\b\w+\b', arg))
                    if tokens & tainted_vars or self.JAVA_TAINT_RE.search(arg):
                        if project_ctx is not None:
                            project_ctx.redirect_gadgets.append(RedirectGadget(
                                file=filename, function_name="",
                                line=i, language="java",
                                redirect_target_var=arg,
                            ))
                        findings.append({
                            "type": "Open Redirect Gadget (CWE-601)",
                            "status": "VULNERABLE",
                            "severity": "High",
                            "confidence": 0.85,
                            "detector": f"SSRF+Redirect Detector (java)",
                            "description": "Java code redirects user-controlled input without validation. "
                                           "Can be used as a redirect gadget in SSRF bypass chains.",
                            "recommendation": "Validate redirect targets against an explicit domain allowlist before redirecting.",
                            "line_number": i,
                            "code_snippet": stripped[:200],
                            "match_context": "redirect(userInput)",
                            "cwe_link": "https://cwe.mitre.org/data/definitions/601.html",
                            "owasp_link": "https://owasp.org/www-project-top-ten/2021/A01_2021-Broken_Access_Control/",
                        })
                        break

        validation = self._find_validation(lines)
        findings += self._detect_ssrf_sinks(lines, tainted_vars, validation, project_ctx)
        return findings

    def _find_validation(self, lines: List[str]) -> Optional[ValidationSite]:
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            for pat, vtype, bypassable in self.JAVA_VALIDATION_PATTERNS:
                if pat.search(stripped):
                    domains = re.findall(r'["\']([a-zA-Z0-9._-]+\.[a-zA-Z]{2,})["\']', stripped)
                    return ValidationSite(i, vtype, bypassable, domains)
        return None

    def _detect_ssrf_sinks(
        self, lines: List[str], tainted_vars: Set[str],
        validation: Optional[ValidationSite],
        project_ctx: Optional[ProjectContext],
    ) -> List[Dict]:
        findings = []
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            for sink_re, client, default_redirects in self.JAVA_HTTP_SINKS:
                m = sink_re.search(stripped)
                if not m:
                    continue
                try:
                    arg = m.group(1)
                except IndexError:
                    arg = stripped

                tokens = set(re.findall(r'\b\w+\b', arg))
                window_lines = lines[max(0, i-1):min(len(lines), i+8)]
                window_text = '\n'.join(window_lines)
                window_tokens = set(re.findall(r'\b\w+\b', window_text))
                if not (tokens & tainted_vars) and not (window_tokens & tainted_vars) and not self.JAVA_TAINT_RE.search(window_text):
                    continue

                nearby = '\n'.join(lines[max(0, i-5):min(len(lines), i+10)])
                redirects_disabled = bool(self.JAVA_REDIRECT_DISABLED_RE.search(nearby))
                redirects_on = bool(self.JAVA_REDIRECT_ENABLED_RE.search(nearby))

                confidence = 0.82
                if redirects_disabled:
                    confidence -= 0.25
                if redirects_on:
                    confidence += 0.10
                if validation and validation.bypassable:
                    confidence -= 0.10
                elif validation and not validation.bypassable:
                    confidence -= 0.30
                if INTERNAL_ENDPOINT_RE.search(arg):
                    confidence += 0.20

                has_gadget = False
                if project_ctx and validation:
                    for d in validation.allowed_domains:
                        if d in project_ctx.gadgets_by_domain:
                            has_gadget = True
                            confidence += 0.15
                            break

                confidence = max(0.60, min(0.98, confidence))
                if redirects_disabled and not has_gadget:
                    continue

                val_desc = f"{validation.validation_type} ({'bypassable' if validation.bypassable else 'safe'})" \
                    if validation else "none"
                redirect_state = "DISABLED" if redirects_disabled else ("EXPLICIT ON" if redirects_on else "DEFAULT ON")

                findings.append({
                    "type": "SSRF + Open Redirect Chain (CWE-918 + CWE-601)",
                    "status": "VULNERABLE",
                    "severity": "Critical",
                    "confidence": round(confidence, 2),
                    "detector": "SSRF+Redirect Chain Detector",
                    "description": (
                        f"Tainted URL passed to {client}. Redirects: {redirect_state}. "
                        f"Domain validation: {val_desc}."
                        + ("\n⚠ Validated domain has open redirect gadget (cross-file)!" if has_gadget else "")
                    ),
                    "recommendation": (
                        "Disable redirect following: conn.setInstanceFollowRedirects(false). "
                        "If redirects needed, re-validate each Location header URL. "
                        "Parse hostname with new URL(url).getHost() and compare with == "
                        "against an explicit allowlist."
                    ),
                    "line_number": i,
                    "code_snippet": stripped[:200],
                    "match_context": f"{client} | redirects {redirect_state}",
                    "cwe_link": "https://cwe.mitre.org/data/definitions/918.html",
                    "owasp_link": "https://owasp.org/www-project-top-ten/2021/A10_2021-Server-Side_Request_Forgery/",
                    "extra": {
                        "redirects_enabled": not redirects_disabled,
                        "validation_type": val_desc,
                        "has_redirect_gadget": has_gadget,
                        "client": client,
                    }
                })
                break
        return findings




class ProjectSSRFAnalyzer:
    """Multi-file SSRF + redirect chain analyzer for Java projects."""

    def __init__(self):
        self.detector = JavaSSRFRedirectDetector()

    def analyze_project(self, root_dir: str) -> Dict[str, List[Dict]]:
        ctx = ProjectContext()

        files = []
        for root, _, fnames in os.walk(root_dir):
            for fname in fnames:
                if fname.endswith('.java'):
                    files.append((os.path.join(root, fname), "java"))

        # Pass 1 — collect gadgets
        for fpath, lang in files:
            try:
                code = Path(fpath).read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            self.detector.detect(code, fpath, ctx)

        # Build gadgets_by_domain index
        for gadget in ctx.redirect_gadgets:
            domain_hints = re.findall(r'([a-zA-Z0-9-]+(?:\.[a-zA-Z]{2,})+)', gadget.file)
            for d in domain_hints:
                ctx.gadgets_by_domain.setdefault(d, []).append(gadget)

        # Pass 2 — full analysis with cross-file context
        all_findings: Dict[str, List[Dict]] = {}
        for fpath, lang in files:
            try:
                code = Path(fpath).read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            findings = self.detector.detect(code, fpath, ctx)
            if findings:
                all_findings[fpath] = findings

        return all_findings



class DomainValidationAnalyzer:
    """Detects weak/bypassable domain validation patterns."""

    BYPASS_PATTERNS = [
        (re.compile(r'\.endsWith\s*\(\s*["\'][^"\']+["\']\s*\)', re.IGNORECASE), "endsWith",
         "Bypassable: 'trusted.com.evil.com'.endsWith('.trusted.com'). Use exact hostname ==."),
        (re.compile(r'\.startsWith\s*\(\s*["\']https?://[\w.-]+["\']\s*\)', re.IGNORECASE), "startsWith-url",
         "Bypassable via https://trusted.com@evil.com — always parse hostname first."),
        (re.compile(r'\.contains\s*\('), "contains-check",
         "contains() is bypassable with subdomains. Use exact hostname equality."),
        (re.compile(r'"[^"]+"\s+in\s+\w+|\'[^\']+\'\s+in\s+\w+|\b(?:hostname|host)\s+in\s+\w+'), "in-list",
         "Domain 'in' check bypassable via open-redirect chains. Also disable allow_redirects."),
        (re.compile(r'\.matches\s*\(.*url', re.IGNORECASE), "regex-url",
         "Regex URL validation is error-prone. Use urlparse().hostname == exact value."),
    ]

    def detect(self, code: str) -> List[Dict]:
        findings = []
        lines = code.splitlines()

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith(('#', '//', '*')):
                continue
            for pat, vtype, advice in self.BYPASS_PATTERNS:
                if pat.search(stripped):
                    findings.append({
                        "type": f"Bypassable Domain Validation ({vtype})",
                        "status": "VULNERABLE",
                        "severity": "High",
                        "confidence": 0.78,
                        "detector": "Domain Validation Bypass Analyzer",
                        "description": f"Weak URL/domain validation using {vtype} pattern. {advice}",
                        "recommendation": (
                            "Parse hostname with new URL(url).getHost(), then compare "
                            "with == (exact equality) against a fixed allowlist. "
                            "Also disable HTTP redirects to prevent redirect-bypass chains."
                        ),
                        "line_number": i,
                        "code_snippet": stripped[:200],
                        "match_context": vtype,
                        "cwe_link": "https://cwe.mitre.org/data/definitions/918.html",
                        "owasp_link": "https://owasp.org/www-project-top-ten/2021/A10_2021-Server-Side_Request_Forgery/",
                    })
                    break

        return findings




def detect_ssrf_redirect_java(code: str) -> List[Dict]:
    findings = JavaSSRFRedirectDetector().detect(code)
    findings += DomainValidationAnalyzer().detect(code)
    return findings



if __name__ == "__main__":
    print("=== Java SSRF + Redirect Chain Detector Test ===\n")

    test_code = """
@RestController
public class ProxyController {
    @GetMapping("/fetch")
    public String fetch(@RequestParam String url) throws Exception {
        URL targetUrl = new URL(url);
        HttpURLConnection conn = (HttpURLConnection) targetUrl.openConnection();
        return new String(conn.getInputStream().readAllBytes());
    }
}
"""
    results = detect_ssrf_redirect_java(test_code)
    for r in results:
        print(f"  [{r['severity']}] {r['type']} (conf={r['confidence']})")
    print("\n✓ Java SSRF detector test complete")