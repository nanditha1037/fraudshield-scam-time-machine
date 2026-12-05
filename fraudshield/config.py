"""Configuration loading for FraudShield without storing user messages."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - fallback when python-dotenv is not installed
    load_dotenv = None


BASE_DIR = Path(__file__).resolve().parent.parent


DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"


def _load_env_file(env_path: Path) -> None:
    """Load .env via python-dotenv if installed, or a minimal safe parser."""
    if load_dotenv is not None:
        if env_path.is_file():
            load_dotenv(dotenv_path=env_path, override=True)
        return

    if not env_path.is_file():
        return

    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            os.environ[key] = value


@dataclass(frozen=True)
class Settings:
    gemini_api_key: str
    gemini_model: str
    gemini_timeout_seconds: int
    max_message_chars: int


def get_settings() -> Settings:
    """Return runtime settings from environment variables and .env."""
    _load_env_file(BASE_DIR / ".env")
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if api_key == "your_gemini_api_key_here":
        api_key = ""
    model = os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL).strip() or DEFAULT_GEMINI_MODEL
    if model == "gemini-2.5-flash":
        model = DEFAULT_GEMINI_MODEL
    return Settings(
        gemini_api_key=api_key,
        gemini_model=model,
        gemini_timeout_seconds=25,
        max_message_chars=2500,
    )
