from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    allowed_hosts: str = Field(default="localhost,127.0.0.1", alias="ALLOWED_HOSTS")
    openai_api_key: str = Field(default="", alias="OPENAI_API_KEY")
    openrouter_api_key: str = Field(default="", alias="OPENROUTER_API_KEY")
    openai_api_base: str = Field(default="", alias="OPENAI_API_BASE")
    openai_model_name: str = Field(default="", alias="OPENAI_MODEL_NAME")
    openrouter_model: str = Field(
        default="qwen/qwen3-coder:free",
        alias="OPENROUTER_MODEL",
        description="Default free model when only OPENROUTER_API_KEY is set",
    )

    # Paid OpenAI defaults — not used when routing via OpenRouter free tier
    _PAID_OPENAI_DEFAULTS = frozenset(
        {"gpt-4o-mini", "gpt-4o", "gpt-4", "gpt-3.5-turbo", "gpt-3.5-turbo-16k"}
    )

    @property
    def llm_api_key(self) -> str:
        return self.openai_api_key or self.openrouter_api_key

    @property
    def uses_openrouter(self) -> bool:
        return bool(self.openrouter_api_key and not self.openai_api_key)

    @property
    def llm_base_url(self) -> str:
        if self.openai_api_base:
            return self.openai_api_base
        if self.uses_openrouter:
            return "https://openrouter.ai/api/v1"
        return ""

    @property
    def effective_model_name(self) -> str:
        """Model id for chat/completions (OpenRouter provider/model:free when applicable)."""
        explicit = (self.openai_model_name or "").strip()
        if self.openai_api_key:
            return explicit or "gpt-4o-mini"
        if self.uses_openrouter:
            if explicit and (
                explicit.endswith(":free")
                or explicit == "openrouter/free"
                or "/" in explicit
            ):
                return explicit
            if explicit and explicit not in self._PAID_OPENAI_DEFAULTS:
                return explicit
            return (self.openrouter_model or "qwen/qwen3-coder:free").strip()
        return explicit or "gpt-4o-mini"

    @property
    def openrouter_model_candidates(self) -> List[str]:
        """Free models to try in order (rate limits / availability)."""
        ordered = [
            self.effective_model_name,
            self.openrouter_model,
            "qwen/qwen3-coder:free",
            "meta-llama/llama-3.3-70b-instruct:free",
            "google/gemma-3-12b-it:free",
            "deepseek/deepseek-chat-v3-0324:free",
            "openrouter/free",
        ]
        seen: set[str] = set()
        out: List[str] = []
        for m in ordered:
            m = (m or "").strip()
            if m and m not in seen:
                seen.add(m)
                out.append(m)
        return out

    @property
    def crewai_llm_id(self) -> str:
        """CrewAI / LiteLLM model string for OpenRouter."""
        model = self.effective_model_name
        if self.uses_openrouter and not model.startswith("openrouter/"):
            return f"openrouter/{model}"
        return model

    max_crawl_depth: int = Field(default=3, alias="MAX_CRAWL_DEPTH")
    max_pages: int = Field(default=150, alias="MAX_PAGES")
    request_timeout: float = Field(default=15.0, alias="REQUEST_TIMEOUT")
    rate_limit_delay: float = Field(default=0.3, alias="RATE_LIMIT_DELAY")
    safe_mode: bool = Field(default=True, alias="SAFE_MODE")

    database_url: str = Field(default="sqlite:///./output/findings.db", alias="DATABASE_URL")
    output_dir: str = Field(default="./output", alias="OUTPUT_DIR")

    sqlmap_api_url: str = Field(default="", alias="SQLMAP_API_URL")
    sqlmap_enabled: bool = Field(default=False, alias="SQLMAP_ENABLED")

    @property
    def allowed_host_list(self) -> List[str]:
        return [h.strip().lower() for h in self.allowed_hosts.split(",") if h.strip()]

    @property
    def output_path(self) -> Path:
        p = Path(self.output_dir)
        p.mkdir(parents=True, exist_ok=True)
        return p


@lru_cache
def get_settings() -> Settings:
    return Settings()
