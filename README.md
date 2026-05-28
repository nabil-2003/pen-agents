# WebSec Framework

Modular **AI-powered web security assessment** platform for **authorized** local labs, CTFs, and intentionally vulnerable applications (e.g. [velora-store](./velora-store)).

> **Legal:** Only scan targets you own or have written permission to test. The framework uses **safe, non-destructive** probes — no malware, persistence, credential theft, or internet-wide scanning.

## Features

- **8 cooperating agents** (CrewAI): Recon, Crawler, Auth, Access Control, Injection, Business Logic, Monitoring, Report
- **Shared memory** (SQLite + in-memory): endpoints, technologies, findings
- **OWASP Top 10** mapping with CWE, severity, confidence, remediation
- **Reports:** Markdown, HTML, JSON + endpoint inventory
- **CLI:** Typer + Rich dashboard
- **Targets:** Express, Django, Laravel, Spring Boot, Next.js, generic REST APIs

## Project layout

```
agents/          # CrewAI agent definitions + tools
tasks/           # CrewAI task graph
tools/           # Async scanners (recon, crawl, auth, BAC, injection, …)
memory/          # Pydantic models + SQLite store
reports/         # MD / HTML / JSON generators
payloads/        # Safe lab-only probe sets
browser/         # Playwright crawler + screenshots
crew/            # Orchestrator (tool pipeline + CrewAI)
config/          # Settings (pydantic-settings)
output/          # Scan artifacts (gitignored)
main.py          # CLI entrypoint
velora-store/    # Optional vulnerable lab target
_legacy_agents_backup/  # Old scripts (archived)
```

## Quick start

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
playwright install chromium   # optional, for JS crawl/screenshots
cp .env.example .env
# Set OPENAI_API_KEY for CrewAI synthesis (optional — tools work without it)

# Start lab target (Velora store)
cd velora-store && docker compose up -d && cd ..

# Full scan
python main.py scan http://localhost:3000

# Crawl only
python main.py crawl http://localhost:3000

# Auth / JWT checks only
python main.py auth-test http://localhost:3000

# View latest report paths
python main.py report latest

# Scan status table
python main.py status
```

## CLI commands

### One-shot scan (recommended)

```bash
python scan.py -u http://localhost:3000
```

Runs **all tool agents**, then the **AI Exploit Author** (lab reproduction steps + full URLs), then writes **Markdown, HTML, JSON, and PDF** to `output/`.

| Flag | Description |
|------|-------------|
| `-u`, `--url` | Target URL (required) |
| `--no-ai` | Skip LLM; use built-in Velora/lab templates only |
| `--crew` | Also run full CrewAI crew (slow; optional) |
| `--crew-exploit` | Run CrewAI Exploit Author agent (needs `crewai`) |
| `-o`, `--output` | Custom output directory |
| `-v`, `--verbose` | Debug logging |

### Other commands

| Command | Description |
|---------|-------------|
| `python main.py scan -u <url>` | Same as `scan.py` |
| `python main.py scan -u <url> --no-ai` | Tools + template exploit guides only |
| `python main.py scan -u <url> --crew` | Full CrewAI crew after tools |
| `python main.py crawl <url>` | Recursive crawl |
| `python main.py recon <url>` | Passive recon |
| `python main.py auth-test <url>` | Authentication analysis |
| `python main.py report latest` | Show latest report files |
| `python main.py status` | Findings summary |

## Configuration

| Variable | Default | Purpose |
|----------|---------|---------|
| `ALLOWED_HOSTS` | `localhost,127.0.0.1` | Host allowlist |
| `OPENAI_API_KEY` | — | LLM for exploit guides / CrewAI |
| `OPENROUTER_API_KEY` | — | OpenRouter (auto base URL if no OpenAI key) |
| `OPENAI_API_BASE` | OpenRouter when using OR key | Chat completions endpoint |
| `OPENROUTER_MODEL` | `qwen/qwen3-coder:free` | Free model when using OpenRouter only |
| `OPENAI_MODEL_NAME` | (auto) | Override model; use `:free` suffix on OpenRouter |
| `MAX_CRAWL_DEPTH` | `3` | Crawl depth |
| `MAX_PAGES` | `150` | Max pages |
| `SAFE_MODE` | `true` | Non-destructive probes |
| `OUTPUT_DIR` | `./output` | Reports & DB |

## Agents

1. **Recon** — fingerprint, robots.txt, API/admin paths  
2. **Crawler** — forms, parameters, link graph  
3. **Authentication** — JWT, cookies, reset flows  
4. **Access Control** — IDOR, role APIs, order tampering  
5. **Injection** — SQLi, SSTI, SSRF, cmd indicators (safe)  
6. **Business Logic** — coupons, checkout, logic flaws  
7. **Monitoring** — verbose errors, debug endpoints  
8. **Report** — aggregate, OWASP map, executive summary  

## Docker

```bash
docker build -t websec-framework .
docker run --rm --network host -v $(pwd)/output:/app/output \
  -e ALLOWED_HOSTS=localhost,127.0.0.1 \
  websec-framework scan http://localhost:3000
```

## Scanning Velora Store

The included `velora-store` app is designed for OWASP training. Example:

```bash
python main.py scan http://localhost:3000 --no-crew
python main.py report latest
# open output/scan_*.html
```

## Extending

- Add probes in `payloads/safe_payloads.py`
- Add scanners in `tools/` and register in `crew/orchestrator.py`
- Wrap tools in `agents/crew_tools.py` for CrewAI
- New agent: `agents/definitions.py` + task in `tasks/scan_tasks.py`

## License

Authorized security education and internal testing only.
