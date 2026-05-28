"""CrewAI tool wrappers around async scanners."""

from __future__ import annotations

import asyncio
import json
from typing import Type

from crewai.tools import BaseTool
from pydantic import BaseModel, Field

from memory.store import get_memory


def _run_async(coro):
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            import concurrent.futures

            with concurrent.futures.ThreadPoolExecutor() as pool:
                return pool.submit(asyncio.run, coro).result()
        return loop.run_until_complete(coro)
    except RuntimeError:
        return asyncio.run(coro)


class ReconInput(BaseModel):
    target: str = Field(..., description="Base URL of authorized lab target")


class ReconTool(BaseTool):
    name: str = "passive_recon_scan"
    description: str = "Fingerprint technologies, enumerate routes, robots.txt, admin paths on authorized target."
    args_schema: Type[BaseModel] = ReconInput

    def _run(self, target: str) -> str:
        from tools.recon import run_recon

        mem = get_memory()
        if not mem.session:
            mem.start_session(target)
        result = _run_async(run_recon(target, mem))
        return json.dumps(result)


class CrawlInput(BaseModel):
    target: str = Field(..., description="Base URL")


class CrawlTool(BaseTool):
    name: str = "recursive_crawl"
    description: str = "Crawl application, discover forms and parameters."
    args_schema: Type[BaseModel] = CrawlInput

    def _run(self, target: str) -> str:
        from tools.crawler import run_crawl

        mem = get_memory()
        if not mem.session:
            mem.start_session(target)
        return json.dumps(_run_async(run_crawl(target, mem)))


class AuthInput(BaseModel):
    target: str = Field(..., description="Base URL")


class AuthTool(BaseTool):
    name: str = "auth_flow_analyzer"
    description: str = "Analyze JWT, cookies, login/reset flows for weaknesses."
    args_schema: Type[BaseModel] = AuthInput

    def _run(self, target: str) -> str:
        from tools.auth_analyzer import run_auth_analysis

        mem = get_memory()
        if not mem.session:
            mem.start_session(target)
        return json.dumps(_run_async(run_auth_analysis(target, mem)))


class BacInput(BaseModel):
    target: str = Field(..., description="Base URL")


class BacTool(BaseTool):
    name: str = "access_control_tester"
    description: str = "Test IDOR and authorization boundaries safely."
    args_schema: Type[BaseModel] = BacInput

    def _run(self, target: str) -> str:
        from tools.access_control import run_access_control_tests

        mem = get_memory()
        return json.dumps(_run_async(run_access_control_tests(target, mem)))


class InjectionInput(BaseModel):
    target: str = Field(..., description="Base URL")


class InjectionTool(BaseTool):
    name: str = "injection_scanner"
    description: str = "Safe SQLi/SSTI/SSRF/cmd probes with confidence scoring."
    args_schema: Type[BaseModel] = InjectionInput

    def _run(self, target: str) -> str:
        from tools.injection import run_injection_tests

        mem = get_memory()
        return json.dumps(_run_async(run_injection_tests(target, mem)))


class LogicInput(BaseModel):
    target: str = Field(..., description="Base URL")


class LogicTool(BaseTool):
    name: str = "business_logic_analyzer"
    description: str = "Detect coupon/checkout/logic flaws."
    args_schema: Type[BaseModel] = LogicInput

    def _run(self, target: str) -> str:
        from tools.business_logic import run_business_logic_tests

        mem = get_memory()
        return json.dumps(_run_async(run_business_logic_tests(target, mem)))


class MonitorInput(BaseModel):
    target: str = Field(..., description="Base URL")


class MonitorTool(BaseTool):
    name: str = "misconfiguration_scanner"
    description: str = "Find verbose errors, debug endpoints, leaked metadata."
    args_schema: Type[BaseModel] = MonitorInput

    def _run(self, target: str) -> str:
        from tools.monitoring import run_monitoring_checks

        mem = get_memory()
        return json.dumps(_run_async(run_monitoring_checks(target, mem)))


class MemoryReadTool(BaseTool):
    name: str = "read_scan_memory"
    description: str = "Read aggregated findings and endpoints from shared memory."

    def _run(self) -> str:
        mem = get_memory()
        s = mem.session or mem.load_latest_scan()
        if not s:
            return json.dumps({"error": "no session"})
        return json.dumps(
            {
                "target": s.target,
                "endpoints": len(s.endpoints),
                "findings": [f.model_dump(mode="json") for f in s.findings],
                "technologies": [t.model_dump() for t in s.technologies],
            },
            default=str,
        )


def get_all_tools():
    return [
        ReconTool(),
        CrawlTool(),
        AuthTool(),
        BacTool(),
        InjectionTool(),
        LogicTool(),
        MonitorTool(),
        MemoryReadTool(),
    ]
