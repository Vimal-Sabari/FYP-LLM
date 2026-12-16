import json

import pytest

from residual_severity import llm
from residual_severity.llm import DEFAULT_MIST_BASE_URL, DEFAULT_MIST_MODEL, MistJsonClient


def test_mist_client_sends_ollama_structured_json_request(monkeypatch):
    requests = []

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return json.dumps(
                {"message": {"content": '{"attack_artifacts":["Process Memory"]}'}}
            ).encode("utf-8")

    def fake_urlopen(request, timeout):
        requests.append(request)
        assert timeout == 180.0
        return Response()

    monkeypatch.setattr(llm, "urlopen", fake_urlopen)
    client = MistJsonClient()
    schema = {"type": "OBJECT", "properties": {"attack_artifacts": {"type": "ARRAY"}}}

    result = client.complete_json("return JSON", {"evidence": "test"}, schema)

    assert result == {"attack_artifacts": ["Process Memory"]}
    request = requests[0]
    assert request.full_url == f"{DEFAULT_MIST_BASE_URL}/api/chat"
    body = json.loads(request.data)
    assert body["model"] == DEFAULT_MIST_MODEL
    assert body["stream"] is False
    assert body["options"]["temperature"] == 0
    assert body["options"]["seed"] == 42
    assert body["format"]["type"] == "object"


def test_mist_client_supports_openai_endpoint_and_fenced_json(monkeypatch):
    requests = []

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return json.dumps(
                {
                    "choices": [
                        {
                            "message": {
                                "content": '```json\n{"residual_severity": 1}\n```'
                            }
                        }
                    ]
                }
            ).encode("utf-8")

    def fake_urlopen(request, timeout):
        requests.append(request)
        assert timeout == 45.0
        return Response()

    monkeypatch.setattr(llm, "urlopen", fake_urlopen)
    monkeypatch.setenv("MIST_REQUEST_TIMEOUT", "45")
    client = MistJsonClient(
        base_url="http://localhost:8000/v1",
        model="mist-8b",
        model_path="/models/mist-8b-gguf",
        api_key="local-token",
    )

    result = client.complete_json("return JSON", {"evidence": "test"}, {"type": "OBJECT"})

    assert result == {"residual_severity": 1}
    request = requests[0]
    assert request.full_url == "http://localhost:8000/v1/chat/completions"
    assert request.get_header("Authorization") == "Bearer local-token"
    body = json.loads(request.data)
    assert body["model"] == "/models/mist-8b-gguf"
    assert body["response_format"] == {"type": "json_object"}


def test_mist_client_rejects_invalid_timeout(monkeypatch):
    monkeypatch.setenv("MIST_REQUEST_TIMEOUT", "not-a-number")
    with pytest.raises(ValueError, match="MIST_REQUEST_TIMEOUT"):
        MistJsonClient()


def test_mist_client_preserves_schema_key_order_and_custom_seed(monkeypatch):
    from residual_severity.reasoning import _bounded_reasoning_schema

    requests = []

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return json.dumps({"message": {"content": '{"residual_severity": 1}'}}).encode("utf-8")

    monkeypatch.setattr(llm, "urlopen", lambda req, timeout: (requests.append(req), Response())[1])
    monkeypatch.setenv("MIST_SEED", "123")

    client = MistJsonClient()
    schema = _bounded_reasoning_schema(2)
    client.complete_json("system", {"a": 1}, schema)

    body = json.loads(requests[0].data.decode("utf-8"))
    assert body["options"]["seed"] == 123
    expected_order = [
        "attack_behavior",
        "defense_effect_type",
        "coverage_reasoning",
        "remaining_attack_capability",
        "mitigation_level",
        "residual_severity",
        "uncertainty_factors",
        "uncertainty",
    ]
    assert body["format"]["required"] == expected_order
    assert list(body["format"]["properties"].keys()) == expected_order

