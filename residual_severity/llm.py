"""Local MiST-8B JSON client and attack-side artifact inference validation."""

import json
import os
import re
from typing import Any, Protocol
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

DEFAULT_MIST_BASE_URL = "http://localhost:11434"
DEFAULT_MIST_MODEL = "mist-8b"
DEFAULT_MIST_TIMEOUT = 180.0


class JsonCompletionClient(Protocol):
    def complete_json(
        self,
        system_prompt: str,
        payload: dict[str, Any],
        response_schema: dict[str, Any],
    ) -> Any: ...


def _strip_markdown_fences(text: str) -> str:
    stripped = text.strip()
    match = re.match(r"^```(?:json)?\s*(.*?)\s*```$", stripped, flags=re.DOTALL | re.IGNORECASE)
    if match:
        return match.group(1).strip()
    return stripped


def _is_openai_endpoint(base_url: str) -> bool:
    normalized = base_url.rstrip("/").casefold()
    return normalized.endswith("/v1") or normalized.endswith("/v1/chat/completions")


def _to_json_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Convert uppercase schema type names (e.g. OBJECT/ARRAY) to standard JSON Schema."""
    type_map = {
        "OBJECT": "object",
        "ARRAY": "array",
        "STRING": "string",
        "INTEGER": "integer",
        "NUMBER": "number",
        "BOOLEAN": "boolean",
    }
    converted: dict[str, Any] = {}
    for key, value in schema.items():
        if key == "type" and isinstance(value, str):
            converted[key] = type_map.get(value.upper(), value.lower())
        elif key == "properties" and isinstance(value, dict):
            converted[key] = {k: _to_json_schema(v) for k, v in value.items()}
        elif key == "items" and isinstance(value, dict):
            converted[key] = _to_json_schema(value)
        else:
            converted[key] = value
    return converted


class MistJsonClient:
    """Local MiST-8B client supporting Ollama and OpenAI-compatible HTTP endpoints."""

    def __init__(
        self,
        base_url: str | None = None,
        model: str | None = None,
        model_path: str | None = None,
        api_key: str | None = None,
        timeout: float | None = None,
    ) -> None:
        self.base_url = (base_url or os.getenv("MIST_BASE_URL") or DEFAULT_MIST_BASE_URL).strip().rstrip("/")
        self.model = (model or os.getenv("MIST_MODEL") or DEFAULT_MIST_MODEL).strip()
        raw_path = model_path if model_path is not None else os.getenv("MIST_MODEL_PATH")
        self.model_path = raw_path.strip() if raw_path and raw_path.strip() else None
        self.api_key = (api_key or os.getenv("MIST_API_KEY") or "").strip() or None
        try:
            self.timeout = (
                float(timeout)
                if timeout is not None
                else float(os.getenv("MIST_REQUEST_TIMEOUT", str(DEFAULT_MIST_TIMEOUT)))
            )
        except ValueError as error:
            raise ValueError("MIST_REQUEST_TIMEOUT must be a positive number of seconds") from error
        if self.timeout <= 0:
            raise ValueError("MIST_REQUEST_TIMEOUT must be a positive number of seconds")
        if not self.base_url:
            raise ValueError("MIST_BASE_URL must not be empty")
        if not self.model:
            raise ValueError("MIST_MODEL must not be empty")

    def _build_request(
        self,
        system_prompt: str,
        user_content: str,
        response_schema: dict[str, Any],
    ) -> tuple[str, bytes, dict[str, str], bool]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        openai_mode = _is_openai_endpoint(self.base_url)
        if openai_mode:
            url = (
                self.base_url
                if self.base_url.casefold().endswith("/chat/completions")
                else f"{self.base_url}/chat/completions"
            )
            body = {
                "model": self.model_path or self.model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": f"Input evidence (JSON):\n{user_content}"},
                ],
                "temperature": 0,
                "response_format": {"type": "json_object"},
            }
        else:
            url = (
                self.base_url
                if self.base_url.casefold().endswith("/api/chat")
                else f"{self.base_url}/api/chat"
            )
            body = {
                "model": self.model_path or self.model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": f"Input evidence (JSON):\n{user_content}"},
                ],
                "stream": False,
                "format": _to_json_schema(response_schema),
                "options": {
                    "temperature": 0,
                    "seed": int(os.getenv("MIST_SEED", "42")),
                    "num_ctx": int(os.getenv("MIST_NUM_CTX", "16384")),
                },
            }
        return url, json.dumps(body).encode("utf-8"), headers, openai_mode

    def complete_json(
        self,
        system_prompt: str,
        payload: dict[str, Any],
        response_schema: dict[str, Any],
    ) -> Any:
        user_content = json.dumps(payload, ensure_ascii=True, separators=(",", ":"))
        url, request_body, headers, openai_mode = self._build_request(
            system_prompt, user_content, response_schema
        )
        request = Request(url, data=request_body, headers=headers, method="POST")
        try:
            with urlopen(request, timeout=self.timeout) as response:
                response_data = json.loads(response.read().decode("utf-8"))
        except HTTPError as error:
            detail = error.read().decode("utf-8", errors="replace")[:1000]
            raise RuntimeError(f"Local MiST-8B endpoint returned HTTP {error.code}: {detail}") from error
        except (TimeoutError, URLError, OSError) as error:
            raise RuntimeError(
                f"Could not reach local MiST-8B endpoint at {url}: {error}"
            ) from error
        except json.JSONDecodeError as error:
            raise ValueError("Local MiST-8B endpoint returned invalid HTTP JSON") from error

        try:
            if openai_mode:
                content = response_data["choices"][0]["message"]["content"]
            else:
                content = response_data["message"]["content"]
            if not isinstance(content, str) or not content.strip():
                raise ValueError("Empty model response")
            result = json.loads(_strip_markdown_fences(content))
        except (KeyError, IndexError, TypeError, json.JSONDecodeError, ValueError) as error:
            raise ValueError("MiST-8B response did not contain valid JSON text") from error
        if not isinstance(result, dict):
            raise ValueError("MiST-8B response JSON must be an object")
        return result
