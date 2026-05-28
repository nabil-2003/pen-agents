#!/usr/bin/env python3
"""Run each WebSec agent tool sequentially against an authorized lab target."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

load_dotenv(ROOT / ".env")

console = Console()
TARGET = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:3000"
if not TARGET.startswith("http"):
    TARGET = f"http://{TARGET}"


AGENT_TESTS = [
    ("Recon Agent", "tools.recon", "run_recon"),
    ("Crawler Agent", "tools.crawler", "run_crawl"),
    ("Authentication Agent", "tools.auth_analyzer", "run_auth_analysis"),
    ("Access Control Agent", "tools.access_control", "run_access_control_tests"),
    ("Injection Agent", "tools.injection", "run_injection_tests"),
    ("Business Logic Agent", "tools.business_logic", "run_business_logic_tests"),
    ("Monitoring Agent", "tools.monitoring", "run_monitoring_checks"),
]


async def run_tool_tests():
    from importlib import import_module
    from memory.store import get_memory

    memory = get_memory()
    memory.start_session(TARGET)
    results = []

    for name, mod_path, fn_name in AGENT_TESTS:
        console.print(Panel(f"[bold cyan]{name}[/bold cyan]", subtitle=fn_name))
        mod = import_module(mod_path)
        fn = getattr(mod, fn_name)
        try:
            before = len(memory.get_session().findings)
            stats = await fn(TARGET, memory)
            added = len(memory.get_session().findings) - before
            results.append((name, "OK", stats, added))
            console.print(f"  [green]✓[/green] {json.dumps(stats)}")
        except Exception as e:
            results.append((name, "FAIL", str(e), 0))
            console.print(f"  [red]✗[/red] {e}")

    # Playwright / browser
    console.print(Panel("[bold cyan]Crawler Agent (Playwright)[/bold cyan]", subtitle="browser"))
    try:
        from browser.playwright_crawler import run_playwright_crawl
        from config import get_settings

        pw = await run_playwright_crawl(TARGET, memory, get_settings().output_path / "screenshots")
        results.append(("Playwright Crawler", "OK", pw, 0))
        console.print(f"  [green]✓[/green] {json.dumps(pw)}")
    except Exception as e:
        results.append(("Playwright Crawler", "SKIP", str(e), 0))
        console.print(f"  [yellow]○[/yellow] {e}")

    # Report agent
    console.print(Panel("[bold cyan]Report Agent[/bold cyan]", subtitle="generate_reports"))
    from reports.generator import generate_reports

    session = memory.finish_session()
    paths = generate_reports(session, ROOT / "output")
    results.append(("Report Agent", "OK", paths, len(session.findings)))
    console.print(f"  [green]✓[/green] Reports written")

    table = Table(title=f"Agent Test Summary — {TARGET}")
    table.add_column("Agent")
    table.add_column("Status")
    table.add_column("Stats")
    table.add_column("Findings (approx)")
    for name, status, stats, fc in results:
        style = "green" if status == "OK" else ("yellow" if status == "SKIP" else "red")
        table.add_row(name, f"[{style}]{status}[/{style}]", str(stats)[:60], str(fc))
    console.print(table)
    console.print(f"\n[bold]Total findings:[/bold] {len(session.findings)}")
    console.print(f"[bold]Endpoints:[/bold] {len(session.endpoints)}")
    return session


def run_crew_test():
    from config import get_settings

    s = get_settings()
    if not s.llm_api_key:
        console.print("[yellow]CrewAI skipped — set OPENAI_API_KEY or OPENROUTER_API_KEY in .env[/yellow]")
        return

    console.print(Panel("[bold magenta]CrewAI Multi-Agent Orchestration[/bold magenta]"))
    try:
        from crew.orchestrator import run_crew_ai
        from memory.store import get_memory

        get_memory().start_session(TARGET)
        result = run_crew_ai(TARGET, use_llm=True)
        console.print("[green]Crew finished.[/green]")
        if result:
            console.print(result[:2000])
    except ImportError:
        console.print("[red]crewai not installed. pip install -r requirements.txt[/red]")
    except Exception as e:
        console.print(f"[red]Crew error:[/red] {e}")


if __name__ == "__main__":
    console.print(f"[bold]WebSec Framework — Agent Test Suite[/bold]\nTarget: {TARGET}\n")
    session = asyncio.run(run_tool_tests())
    if "--crew" in sys.argv:
        run_crew_test()
