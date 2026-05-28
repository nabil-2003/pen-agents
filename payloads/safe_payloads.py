"""Non-destructive verification payloads for authorized security testing only."""

from typing import Dict, List

# SQLi — error/boolean indicators only, no DROP/DELETE
SQLI_PROBE: List[str] = [
    "'",
    "\"",
    "' OR '1'='1",
    "1' AND '1'='2",
    "1 AND 1=2",
]

# SSTI — math/render checks
SSTI_PROBE: List[str] = [
    "{{7*7}}",
    "${7*7}",
    "#{7*7}",
]

# SSRF — loopback/metadata indicators (lab networks only)
SSRF_PROBE: List[str] = [
    "http://127.0.0.1/",
    "http://localhost/",
    "http://[::1]/",
]

# Command injection — benign echo markers
CMD_PROBE: List[str] = [
    ";echo websec_marker",
    "|echo websec_marker",
    "`echo websec_marker`",
]

# Path / debug probes
DEBUG_PATHS: List[str] = [
    "/api/internal/health/debug",
    "/debug",
    "/.env",
    "/assets/releases/",
    "/swagger",
    "/api-docs",
    "/docs/api",
    "/admin",
    "/actuator/health",
]

ADMIN_PATHS: List[str] = [
    "/admin",
    "/admin/login",
    "/dashboard",
    "/seller",
    "/wp-admin",
    "/manager",
]

SQL_ERROR_INDICATORS: List[str] = [
    "sql syntax",
    "mysql",
    "sqlite",
    "postgresql",
    "ora-",
    "syntax error",
    "unclosed quotation",
]

VERBOSE_ERROR_INDICATORS: List[str] = [
    "stack trace",
    "traceback",
    "exception",
    "at line",
    "node_modules",
    "fatal error",
]


def get_payloads(category: str) -> List[str]:
    mapping: Dict[str, List[str]] = {
        "sqli": SQLI_PROBE,
        "ssti": SSTI_PROBE,
        "ssrf": SSRF_PROBE,
        "cmd": CMD_PROBE,
    }
    return mapping.get(category, [])
