from __future__ import annotations

from crewai import Task

from agents.definitions import build_agents


def build_scan_tasks(target: str) -> list:
    agents = build_agents()

    t_recon = Task(
        description=f"Run passive recon on authorized target {target}. Store endpoints and technologies.",
        expected_output="JSON summary of technologies and discovered routes.",
        agent=agents["recon"],
    )

    t_crawl = Task(
        description=f"Crawl {target} to map forms and parameters. Max depth per config.",
        expected_output="Crawl statistics and new endpoints in memory.",
        agent=agents["crawler"],
    )

    t_auth = Task(
        description=f"Analyze authentication flows at {target} including JWT and cookies.",
        expected_output="List of auth weaknesses with evidence.",
        agent=agents["auth"],
    )

    t_bac = Task(
        description=f"Test access control and IDOR patterns on {target}.",
        expected_output="Authorization findings with endpoints.",
        agent=agents["bac"],
    )

    t_injection = Task(
        description=f"Run safe injection probes against {target}. No destructive payloads.",
        expected_output="Injection findings with confidence scores.",
        agent=agents["injection"],
    )

    t_logic = Task(
        description=f"Analyze business logic at {target} (coupons, checkout, workflows).",
        expected_output="Logic flaw findings.",
        agent=agents["logic"],
    )

    t_monitor = Task(
        description=f"Check {target} for misconfigurations, debug endpoints, verbose errors.",
        expected_output="Monitoring/misconfig findings.",
        agent=agents["monitoring"],
    )

    t_report = Task(
        description=(
            f"Read shared memory for {target}. For each finding list: title, severity, OWASP, "
            f"full URL (target + endpoint), and lab-safe exploitation steps (curl + expected result). "
            "Then executive summary with remediation priorities."
        ),
        expected_output="Per-finding exploitation paths plus executive summary.",
        agent=agents["reporter"],
        context=[t_recon, t_crawl, t_auth, t_bac, t_injection, t_logic, t_monitor],
    )

    return [
        t_recon,
        t_crawl,
        t_auth,
        t_bac,
        t_injection,
        t_logic,
        t_monitor,
        t_report,
    ]
