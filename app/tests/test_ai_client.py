import os

import pytest

from sast_yaml_rules.ai.ai_client import AIClient, AIConfig


class DummyResponse:
	def __init__(self, status_code=200, json_data=None):
		self.status_code = status_code
		self._json_data = json_data or {}

	def json(self):
		return self._json_data

	def raise_for_status(self):
		if self.status_code >= 400:
			raise RuntimeError(f"HTTP {self.status_code}")


def test_google_ai_client_complete(monkeypatch, tmp_path):
	import requests

	calls = {}

	def fake_get(url, timeout=10):
		calls["get_url"] = url
		return DummyResponse(200, {"models": []})

	def fake_post(url, json=None, timeout=600):
		calls["post_url"] = url
		calls["payload"] = json
		return DummyResponse(
			200,
			{"candidates": [{"content": {"parts": [{"text": "ok"}]}}]},
		)

	monkeypatch.setattr(requests, "get", fake_get)
	monkeypatch.setattr(requests, "post", fake_post)

	client = AIClient(
		AIConfig(
			provider="google",
			api_key="test-key",
			model="gemini-1.5-flash",
			cache_dir=str(tmp_path),
		)
	)
	response = client.complete("hello", max_tokens=12)
	assert response == "ok"
	assert "models/gemini-1.5-flash:generateContent" in calls["post_url"]
	assert calls["payload"]["generationConfig"]["maxOutputTokens"] == 12


def test_google_ai_client_missing_key(monkeypatch):
	monkeypatch.delenv("SAST_AI_API_KEY", raising=False)
	monkeypatch.delenv("GOOGLE_AI_STUDIO_API_KEY", raising=False)
	monkeypatch.delenv("GOOGLE_API_KEY", raising=False)

	client = AIClient(AIConfig(provider="google", api_key=None))
	assert client.available() is False


def test_ollama_ai_client_supports_disabled_timeout(monkeypatch, tmp_path):
	import requests

	calls = {}

	def fake_get(url, timeout=5):
		return DummyResponse(200, {"models": []})

	def fake_post(url, json=None, timeout=30):
		calls["timeout"] = timeout
		return DummyResponse(200, {"response": "ok", "done": True})

	monkeypatch.setattr(requests, "get", fake_get)
	monkeypatch.setattr(requests, "post", fake_post)
	monkeypatch.setenv("SAST_AI_OLLAMA_REQUEST_TIMEOUT", "0")
	monkeypatch.setenv("OLLAMA_MODEL", "qwen3.5:9b")

	client = AIClient(
		AIConfig(
			provider="ollama",
			model="qwen3.5:9b",
			cache_dir=str(tmp_path),
		)
	)
	response = client.complete("hello", max_tokens=12)
	assert response == "ok"
	assert calls["timeout"] is None


def test_ollama_ai_client_disables_thinking_by_default(monkeypatch, tmp_path):
	import requests

	calls = {}

	def fake_get(url, timeout=5):
		return DummyResponse(200, {"models": []})

	def fake_post(url, json=None, timeout=30):
		calls["payload"] = json
		return DummyResponse(200, {"response": "ok", "done": True, "done_reason": "stop"})

	monkeypatch.setattr(requests, "get", fake_get)
	monkeypatch.setattr(requests, "post", fake_post)
	monkeypatch.delenv("SAST_AI_OLLAMA_THINK", raising=False)

	client = AIClient(
		AIConfig(
			provider="ollama",
			model="qwen3.5:9b",
			cache_dir=str(tmp_path),
		)
	)
	response = client.complete("hello", max_tokens=12)
	assert response == "ok"
	assert calls["payload"]["think"] is False


def test_ollama_ai_client_fallbacks_to_thinking_text(monkeypatch, tmp_path):
	import requests

	def fake_get(url, timeout=5):
		return DummyResponse(200, {"models": []})

	def fake_post(url, json=None, timeout=30):
		return DummyResponse(200, {"response": "", "thinking": "Reasoned result", "done": True, "done_reason": "length"})

	monkeypatch.setattr(requests, "get", fake_get)
	monkeypatch.setattr(requests, "post", fake_post)

	client = AIClient(
		AIConfig(
			provider="ollama",
			model="qwen3.5:9b",
			cache_dir=str(tmp_path),
		)
	)
	response = client.complete("hello", max_tokens=12)
	assert response == "Reasoned result"
