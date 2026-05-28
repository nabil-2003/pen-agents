from __future__ import annotations

import asyncio
import logging
from typing import Optional

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn

from config import get_settings
from memory.store import get_memory
from reports.generator import generate_reports
logger = logging.getLogger(__name__)
console = Console()


async def run_tool_pipeline(target: str) -> None:
    """Deterministic async scanners populate shared memory before CrewAI synthesis."""
    from browser.playwright_crawler import run_playwright_crawl
    from tools import (
        run_access_control_tests,
        run_auth_analysis,
        run_business_logic_tests,
        run_crawl,
        run_injection_tests,
        run_monitoring_checks,
        run_recon,
    )

    memory = get_memory()
    memory.start_session(target)
    settings = get_settings()

    steps = [
        ("Recon", run_recon),
        ("Crawl", run_crawl),
        ("Auth", run_auth_analysis),
        ("Access Control", run_access_control_tests),
        ("Injection", run_injection_tests),
        ("Business Logic", run_business_logic_tests),
        ("Monitoring", run_monitoring_checks),
    ]

    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), console=console) as progress:
        for name, fn in steps:
            task = progress.add_task(f"{name}...", total=None)
            try:
                result = await fn(target, memory)
                logger.info("%s: %s", name, result)
            except Exception as e:
                logger.warning("%s failed: %s", name, e)
            progress.remove_task(task)

    try:
        await run_playwright_crawl(target, memory, settings.output_path / "screenshots")
    except Exception as e:
        logger.info("Playwright crawl skipped: %s", e)


def run_crew_ai(target: str, use_llm: bool = True) -> Optional[str]:
    """Optional CrewAI orchestration when OPENAI_API_KEY is set."""
    settings = get_settings()
    if not use_llm or not settings.llm_api_key:
        console.print("[yellow]CrewAI LLM pass skipped (no API key). Tool pipeline results only.[/yellow]")
        return None

    import os
    if settings.llm_base_url:
        os.environ["OPENAI_API_BASE"] = settings.llm_base_url
    os.environ["OPENAI_API_KEY"] = settings.llm_api_key

    from crewai import Crew, Process
    from tasks.scan_tasks import build_scan_tasks

    tasks = build_scan_tasks(target)
    agents = list({t.agent for t in tasks})
    crew = Crew(
        agents=agents,
        tasks=tasks,
        process=Process.sequential,
        verbose=True,
    )
    result = crew.kickoff(inputs={"target": target})
    return str(result)


async def full_scan(
    target: str,
    crew: bool = False,
    ai_exploit: bool = True,
    use_crew_exploit_author: bool = False,
) -> dict:
    if not target.startswith("http"):
        target = f"http://{target}"

    await run_tool_pipeline(target)

    memory = get_memory()
    session = memory.get_session()

    if ai_exploit:
        from reports.ai_exploit_writer import enrich_session_exploitation

        model = get_settings().effective_model_name
        console.print(
            f"[cyan]AI Exploit Author[/cyan] writing lab reproduction steps "
            f"(model: [bold]{model}[/bold])..."
        )
        await enrich_session_exploitation(session, use_crew=use_crew_exploit_author)
    else:
        from reports.exploit_templates import apply_template_guides

        apply_template_guides(session)

    if crew:
        console.print("[cyan]CrewAI agents[/cyan] running full orchestration...")
        run_crew_ai(target)

    session = memory.finish_session()
    paths = generate_reports(session, get_settings().output_path)
    console.print(f"[green]Scan complete.[/green] Findings: {len(session.findings)}")
    if paths.get("pdf"):
        console.print(f"[bold]PDF:[/bold] {paths['pdf']}")
    return paths
