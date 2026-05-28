#!/usr/bin/env python3
"""
WebSec Framework — OWASP-focused autonomous assessment for authorized labs only.
"""

from __future__ import annotations

import asyncio
import json
import logging
import sys
from pathlib import Path

import typer
from dotenv import load_dotenv
from rich.console import Console
from rich.table import Table

load_dotenv()

# Ensure project root on path
ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from config import get_settings
from memory.store import get_memory
from reports.generator import generate_reports

app = typer.Typer(
    name="websec",
    help="Modular AI-powered web security assessment (authorized labs only).",
    add_completion=False,
)
console = Console()


def _setup_logging(verbose: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(level=level, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")


@app.command()
def scan(
    url: str = typer.Option(..., "-u", "--url", help="Target base URL"),
    crew: bool = typer.Option(False, "--crew", help="Run full CrewAI crew after tools"),
    no_ai: bool = typer.Option(False, "--no-ai", help="Template exploitation guides only (no LLM)"),
    verbose: bool = typer.Option(False, "-v", "--verbose"),
):
    """Full OWASP-oriented scan: all agents + MD/HTML/JSON/PDF reports."""
    import subprocess

    args = [sys.executable, str(ROOT / "scan.py"), "-u", url]
    if crew:
        args.append("--crew")
    if no_ai:
        args.append("--no-ai")
    if verbose:
        args.append("-v")
    raise typer.Exit(subprocess.call(args))


@app.command()
def crawl(url: str = typer.Argument(..., help="Target URL")):
    """Crawl only."""
    _setup_logging()

    async def _run():
        if not url.startswith("http"):
            u = f"http://{url}"
        else:
            u = url
        mem = get_memory()
        mem.start_session(u)
        from tools.crawler import run_crawl

        r = await run_crawl(u, mem)
        mem.finish_session()
        console.print(json.dumps(r, indent=2))

    asyncio.run(_run())


@app.command("auth-test")
def auth_test(url: str = typer.Argument(..., help="Target URL")):
    """Authentication / JWT analysis only."""
    _setup_logging()

    async def _run():
        u = url if url.startswith("http") else f"http://{url}"
        mem = get_memory()
        mem.start_session(u)
        from tools.auth_analyzer import run_auth_analysis

        r = await run_auth_analysis(u, mem)
        paths = generate_reports(mem.finish_session(), get_settings().output_path)
        console.print(json.dumps(r, indent=2))
        console.print(paths)

    asyncio.run(_run())


@app.command()
def report(
    which: str = typer.Argument("latest", help="'latest' or path to scan JSON"),
):
    """Regenerate or display latest report paths."""
    settings = get_settings()
    latest_file = settings.output_path / "latest_report.json"
    if which == "latest" and latest_file.exists():
        data = json.loads(latest_file.read_text())
        for k, v in data.items():
            console.print(f"{k}: {v}")
        return
    p = Path(which)
    if p.exists():
        session = __import__("memory.models", fromlist=["ScanSession"]).ScanSession.model_validate_json(
            p.read_text()
        )
        paths = generate_reports(session, settings.output_path)
        console.print(paths)
    else:
        console.print("[red]No report found.[/red]")


@app.command()
def status():
    """Show live summary from memory / latest scan."""
    mem = get_memory()
    s = mem.session or mem.load_latest_scan()
    if not s:
        console.print("No scan data.")
        raise typer.Exit(0)

    table = Table(title=f"Scan {s.id[:8]}… — {s.target}")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")
    table.add_row("Status", s.status)
    table.add_row("Endpoints", str(len(s.endpoints)))
    table.add_row("Findings", str(len(s.findings)))
    table.add_row("Technologies", ", ".join(t.name for t in s.technologies) or "—")
    console.print(table)

    sev = {}
    for f in s.findings:
        sev[f.severity.value] = sev.get(f.severity.value, 0) + 1
    if sev:
        console.print("Severity breakdown:", sev)


@app.command("test-agents")
def test_agents(
    url: str = typer.Argument("http://localhost:3000", help="Authorized lab target URL"),
    crew: bool = typer.Option(False, "--crew", help="Also run CrewAI orchestration after tools"),
):
    """Run all 8 agents (tool pipeline) and print per-agent results."""
    import subprocess
    import sys as _sys

    args = [_sys.executable, str(ROOT / "scripts" / "test_all_agents.py"), url]
    if crew:
        args.append("--crew")
    raise typer.Exit(subprocess.call(args))


@app.command()
def recon(url: str = typer.Argument(...)):
    """Reconnaissance only."""
    _setup_logging()

    async def _run():
        u = url if url.startswith("http") else f"http://{url}"
        mem = get_memory()
        mem.start_session(u)
        from tools.recon import run_recon

        console.print(await run_recon(u, mem))
        generate_reports(mem.finish_session(), get_settings().output_path)

    asyncio.run(_run())


if __name__ == "__main__":
    app()
