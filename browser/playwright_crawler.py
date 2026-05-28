from __future__ import annotations

from pathlib import Path
from typing import Optional

from memory.store import SharedMemory


async def run_playwright_crawl(target: str, memory: SharedMemory, screenshot_dir: Optional[Path] = None) -> dict:
    """Optional JS-heavy crawl with screenshots."""
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        return {"skipped": True, "reason": "playwright not installed"}

    out = screenshot_dir or Path("./output/screenshots")
    out.mkdir(parents=True, exist_ok=True)
    pages = 0

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        context = await browser.new_context()
        page = await context.new_page()
        await page.goto(target, wait_until="networkidle", timeout=30000)
        shot = out / "home.png"
        await page.screenshot(path=str(shot), full_page=True)
        memory.get_session().screenshots.append(str(shot))
        pages += 1

        links = await page.eval_on_selector_all("a[href]", "els => els.map(e => e.href)")
        from memory.models import Endpoint

        for href in links[:30]:
            if href.startswith(target):
                memory.add_endpoint(Endpoint(url=href.split("#")[0], source="playwright"))
        await browser.close()

    return {"pages": pages, "screenshots": len(memory.get_session().screenshots)}
