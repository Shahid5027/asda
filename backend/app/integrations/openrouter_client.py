"""Dedicated OpenRouter API client for sanitized AI explanations and patch proposals."""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from typing import Any

import httpx

from app.core.config import Settings

logger = logging.getLogger(__name__)

_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)


class AiServiceError(RuntimeError):
    """Structured error raised when OpenRouter is unconfigured, rate-limited, or invalid."""

    def __init__(self, message: str, *, code: str = "ai_error", status_code: int = 502) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code


@dataclass(frozen=True)
class OpenRouterCompletion:
    model: str
    content: str
    parsed_json: dict[str, Any]
    usage: dict[str, Any]


def extract_json_object(raw_content: str) -> dict[str, Any]:
    """Parse strict JSON object from model output, stripping optional code fences."""
    cleaned = raw_content.strip()
    if cleaned.startswith("```"):
        cleaned = _CODE_FENCE_RE.sub("", cleaned).strip()
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        # Attempt bounded extraction of first {...} object
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start == -1 or end <= start:
            raise AiServiceError("AI response did not contain valid JSON.", code="invalid_ai_response")
        try:
            parsed = json.loads(cleaned[start : end + 1])
        except json.JSONDecodeError as exc:
            raise AiServiceError("AI response contained malformed JSON.", code="invalid_ai_response") from exc

    if not isinstance(parsed, dict):
        raise AiServiceError("AI JSON payload must be an object.", code="invalid_ai_response")
    return parsed


class OpenRouterClient:
    """Thin, resilient OpenRouter chat-completions client driven solely by environment settings."""

    def __init__(self, settings: Settings, *, timeout_seconds: float = 30.0) -> None:
        self._settings = settings
        self._timeout = timeout_seconds

    def _post_json(
        self,
        endpoint: str,
        headers: dict[str, str],
        body: dict[str, Any],
    ) -> httpx.Response:
        with httpx.Client(timeout=self._timeout) as client:
            return client.post(endpoint, headers=headers, json=body)

    def complete_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        max_tokens: int = 900,
    ) -> OpenRouterCompletion:
        if not self._settings.ai_configured:
            raise AiServiceError(
                "OPENROUTER_API_KEY is not configured. Core deterministic scanning remains available.",
                code="ai_not_configured",
                status_code=503,
            )

        model = (self._settings.openrouter_model or "").strip()
        if not model:
            raise AiServiceError(
                "OPENROUTER_MODEL is not configured.",
                code="ai_not_configured",
                status_code=503,
            )

        base_url = self._settings.openrouter_base_url.rstrip("/")
        endpoint = f"{base_url}/chat/completions"

        headers = {
            "Authorization": f"Bearer {self._settings.openrouter_api_key.strip()}",
            "Content-Type": "application/json",
            "HTTP-Referer": "https://cybershield.local",
            "X-Title": "CyberShield",
        }
        body: dict[str, Any] = {
            "model": model,
            "temperature": 0.1,
            "max_tokens": max_tokens,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }

        try:
            resp = self._post_json(endpoint, headers, body)
        except httpx.TimeoutException as exc:
            raise AiServiceError("OpenRouter request timed out.", code="ai_timeout", status_code=504) from exc
        except httpx.RequestError as exc:
            raise AiServiceError(
                f"OpenRouter network error: {type(exc).__name__}",
                code="ai_network_error",
                status_code=502,
            ) from exc

        if resp.status_code == 429:
            raise AiServiceError(
                "OpenRouter API rate limit exceeded. Try again shortly.",
                code="ai_rate_limited",
                status_code=429,
            )
        if resp.status_code in (401, 403):
            raise AiServiceError(
                "OpenRouter rejected authentication credentials.",
                code="ai_auth_failed",
                status_code=502,
            )
        if resp.status_code >= 400:
            raise AiServiceError(
                f"OpenRouter returned HTTP {resp.status_code}.",
                code="ai_upstream_error",
                status_code=502,
            )

        try:
            data = resp.json()
        except ValueError as exc:
            raise AiServiceError("OpenRouter returned non-JSON body.", code="invalid_ai_response") from exc

        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            raise AiServiceError("OpenRouter response contained no choices.", code="invalid_ai_response")

        msg = choices[0].get("message") if isinstance(choices[0], dict) else None
        raw_content = msg.get("content") if isinstance(msg, dict) else None
        if not isinstance(raw_content, str) or not raw_content.strip():
            raise AiServiceError("OpenRouter returned empty message content.", code="invalid_ai_response")

        parsed = extract_json_object(raw_content)
        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        return OpenRouterCompletion(
            model=str(data.get("model") or model),
            content=raw_content,
            parsed_json=parsed,
            usage=usage,
        )
