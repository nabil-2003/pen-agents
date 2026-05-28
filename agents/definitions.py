from __future__ import annotations

from crewai import Agent

from agents.crew_tools import (
    AuthTool,
    BacTool,
    CrawlTool,
    InjectionTool,
    LogicTool,
    MemoryReadTool,
    MonitorTool,
    ReconTool,
)
from config import get_settings


def _llm_config():
    import os

    s = get_settings()
    if not s.llm_api_key:
        return None
    if s.llm_base_url:
        os.environ.setdefault("OPENAI_API_BASE", s.llm_base_url)
    os.environ.setdefault("OPENAI_API_KEY", s.llm_api_key)
    return s.crewai_llm_id


def build_agents() -> dict:
    llm = _llm_config()

    recon = Agent(
        role="Reconnaissance Specialist",
        goal="Passively fingerprint the target and build an endpoint graph without destructive actions.",
        backstory="Expert in mapping modern web stacks (Express, Django, Laravel, Spring, Next.js).",
        tools=[ReconTool(), MemoryReadTool()],
        verbose=True,
        llm=llm,
        allow_delegation=False,
    )

    crawler = Agent(
        role="Web Crawler",
        goal="Discover forms, parameters, and navigation paths recursively.",
        backstory="Specializes in async crawling and JS-heavy SPAs using hybrid HTTP/Playwright strategies.",
        tools=[CrawlTool(), MemoryReadTool()],
        verbose=True,
        llm=llm,
        allow_delegation=False,
    )

    auth = Agent(
        role="Authentication Analyst",
        goal="Evaluate login, JWT, session cookies, and password reset flows.",
        backstory="Focuses on OWASP A07/A02 patterns in REST and cookie-based auth.",
        tools=[AuthTool(), MemoryReadTool()],
        verbose=True,
        llm=llm,
        allow_delegation=False,
    )

    bac = Agent(
        role="Access Control Analyst",
        goal="Identify IDOR and privilege escalation indicators across roles.",
        backstory="Compares object access patterns and API authorization consistency.",
        tools=[BacTool(), MemoryReadTool()],
        verbose=True,
        llm=llm,
        allow_delegation=False,
    )

    injection = Agent(
        role="Injection Specialist",
        goal="Safely verify SQLi, SSTI, SSRF, and command injection indicators with non-destructive payloads.",
        backstory="Stops after confirmation markers; never exfiltrates or destroys data.",
        tools=[InjectionTool(), MemoryReadTool()],
        verbose=True,
        llm=llm,
        allow_delegation=False,
    )

    logic = Agent(
        role="Business Logic Analyst",
        goal="Detect coupon abuse, checkout flaws, and workflow inconsistencies.",
        backstory="Simulates realistic shopper flows against e-commerce and SaaS apps.",
        tools=[LogicTool(), MemoryReadTool()],
        verbose=True,
        llm=llm,
        allow_delegation=False,
    )

    monitoring = Agent(
        role="Security Monitoring Analyst",
        goal="Find verbose errors, debug routes, backups, and secret leaks.",
        backstory="Maps findings to OWASP A05 and logging failures (A09).",
        tools=[MonitorTool(), MemoryReadTool()],
        verbose=True,
        llm=llm,
        allow_delegation=False,
    )

    reporter = Agent(
        role="Principal Security Report Author",
        goal="Aggregate findings and write lab exploitation guides with full URLs, curl steps, and expected results.",
        backstory="HTB-style writeups: every finding gets Location, numbered lab reproduction, and remediation.",
        tools=[MemoryReadTool()],
        verbose=True,
        llm=llm,
        allow_delegation=False,
    )

    return {
        "recon": recon,
        "crawler": crawler,
        "auth": auth,
        "bac": bac,
        "injection": injection,
        "logic": logic,
        "monitoring": monitoring,
        "reporter": reporter,
    }
