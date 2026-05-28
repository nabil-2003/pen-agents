#!/usr/bin/env python3
"""
One-command full security scan.

  python scan.py -u http://localhost:3000
  python scan.py -u https://lab.local --no-crew -v

Runs all agents (recon, crawl, auth, BAC, injection, logic, monitoring),
optional CrewAI synthesis, then writes Markdown, HTML, JSON, and PDF reports.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import typer
from dotenv import load_dotenv
from rich.console import Console
from rich.panel import Panel

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
load_dotenv(ROOT / ".env")

app = typer.Typer(
    name="scan",
    help="Full OWASP web security scan (authorized labs only).",
    invoke_without_command=True,
    no_args_is_help=False,
)
console = Console()


def _normalize_url(url: str) -> str:
    u = url.strip()
    if not u.startswith("http://") and not u.startswith("https://"):
        u = f"http://{u}"
    return u


@app.callback()
def main(
    url: str = typer.Option(..., "-u", "--url", help="Target URL (authorized lab only)"),
    crew: bool = typer.Option(False, "--crew", help="Run full CrewAI agent crew after tools (slow)"),
    no_ai: bool = typer.Option(False, "--no-ai", help="Skip AI Exploit Author (template guides only)"),
    crew_exploit: bool = typer.Option(
        False, "--crew-exploit", help="Also run CrewAI Exploit Author agent (requires crewai)"
    ),
    no_pdf: bool = typer.Option(False, "--no-pdf", help="Skip PDF report"),
    output: str = typer.Option("", "-o", "--output", help="Output directory"),
    verbose: bool = typer.Option(False, "-v", "--verbose", help="Verbose logging"),
):
    """Run complete assessment pipeline and generate reports including PDF."""
    import logging

    from config import get_settings
    from crew.orchestrator import full_scan

    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(level=level, format="%(asctime)s [%(levelname)s] %(message)s")

    target = _normalize_url(url)
    if output:
        import os

        os.environ["OUTPUT_DIR"] = output
        get_settings.cache_clear()

    console.print(
        Panel(
            f"[bold]Target:[/bold] {target}\n"
            f"[dim]Pipeline: Recon → Crawl → Auth → BAC → Injection → Logic → Monitoring → "
            f"AI Exploit Author → Reports[/dim]",
            title="WebSec Framework Scan",
            border_style="cyan",
        )
    )

    try:
        paths = asyncio.run(
            full_scan(
                target,
                crew=crew,
                ai_exploit=not no_ai,
                use_crew_exploit_author=crew_exploit,
            )
        )
    except ValueError as e:
        console.print(f"[red]Scan blocked:[/red] {e}")
        raise typer.Exit(1) from e
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted.[/yellow]")
        raise typer.Exit(130)

    if no_pdf and "pdf" in paths:
        pass

    console.print("\n[bold green]Done.[/bold green] Reports:")
    for fmt, path in paths.items():
        console.print(f"  [cyan]{fmt:10}[/cyan] {path}")

    pdf = paths.get("pdf")
    if pdf:
        console.print(f"\n[bold]PDF report:[/bold] file://{pdf}")
    elif not no_pdf:
        console.print("[yellow]PDF not generated — run: pip install fpdf2[/yellow]")


if __name__ == "__main__":
    app()
