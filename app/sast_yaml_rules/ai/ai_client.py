import os
import time
import json
import hashlib
import threading
from typing import Optional, Dict, Any
import logging
from dataclasses import dataclass


@dataclass
class AIConfig:
	provider: str = "ollama"  # ollama | google
	api_key: Optional[str] = None
	model: Optional[str] = None
	base_url: Optional[str] = None  # Provider base URL override
	cache_dir: str = "/tmp/sast-ai-cache"


class AIClient:
	def __init__(self, config: Optional[AIConfig] = None) -> None:
		self.config = config or AIConfig()
		self.config.provider = self._normalize_provider(self.config.provider)
		if not self.config.api_key:
			self.config.api_key = (
				os.environ.get("SAST_AI_API_KEY")
				or os.environ.get("GOOGLE_AI_STUDIO_API_KEY")
				or os.environ.get("GOOGLE_API_KEY")
			)
		self.cache_dir = self.config.cache_dir
		os.makedirs(self.cache_dir, exist_ok=True)
		self._logger = logging.getLogger("uvicorn.error")
		self._availability_cache_ts = 0.0
		self._availability_cache_val = False
		self._google_semaphore = threading.Semaphore(
			int(os.environ.get("SAST_AI_MAX_CONCURRENCY", "1"))
		)
		self._rate_limit_until = 0.0

	def available(self) -> bool:
		"""Check if AI client is available."""
		cache_ttl = int(os.environ.get("SAST_AI_AVAILABILITY_TTL_SECONDS", "60"))
		if time.time() - self._availability_cache_ts < cache_ttl:
			return self._availability_cache_val
		if self.config.provider == "ollama":
			import requests
			base_url = self._ollama_base_url()
			try:
				response = requests.get(f"{base_url}/api/tags", timeout=5)
				self._availability_cache_val = response.status_code == 200
			except:
				self._availability_cache_val = False
			self._availability_cache_ts = time.time()
			return self._availability_cache_val
		if self.config.provider == "google":
			api_key = self.config.api_key
			if not api_key:
				self._availability_cache_val = False
			else:
				# Avoid extra network calls; rely on API key presence.
				self._availability_cache_val = True
			self._availability_cache_ts = time.time()
			return self._availability_cache_val
		return False

	def complete(self, prompt: str, max_tokens: Optional[int] = None) -> Optional[str]:
		"""Complete a prompt using AI.
		
		Args:
			prompt: The prompt to complete
			max_tokens: Maximum tokens to generate (default: 2000 for normal, 300 for concise)
		"""
		if not self.available():
			return None
		
		# Check cache first
		cached_response = self._cache_get(prompt)
		if cached_response:
			return cached_response
		
		# Make API call
		response = self._make_api_call(prompt, max_tokens=max_tokens)
		
		if response:
			# Cache the response
			self._cache_set(prompt, response)
		
		return response

	def _make_api_call(self, prompt: str, max_tokens: Optional[int] = None) -> Optional[str]:
		"""Make API call to Ollama.
		
		Args:
			prompt: The prompt to send
			max_tokens: Maximum tokens to generate (default: 2000)
		"""
		if self.config.provider == "ollama":
			import requests
			
			base_url = self._ollama_base_url()
			model = self.config.model or os.environ.get("OLLAMA_MODEL") or "qwen3.5:9b"
			
			# Use shorter max_tokens for concise prompts
			num_predict = max_tokens if max_tokens is not None else 2000
			think_mode = self._ollama_think_mode()
			
			data = {
				"model": model,
				"prompt": prompt,
				"stream": False,
				"think": think_mode,
				"options": {"temperature": 0.0, "num_predict": num_predict, "top_p": 0.9, "repeat_penalty": 1.1}
			}
			try:
				_timeout = self._request_timeout()
				timeout_label = "disabled" if _timeout is None else f"{_timeout}s"
				self._logger.info(
					f"[AI] Ollama request → {base_url}/api/generate, model={model}, prompt_chars={len(prompt)}, timeout={timeout_label}"
				)
				response = requests.post(
					f"{base_url}/api/generate",
					json=data,
					timeout=_timeout,
				)
				response.raise_for_status()
				
				result = response.json()
				text = self._extract_ollama_text(result)
				self._logger.info(
					f"[AI] Ollama response ← chars={len(text)}, done={result.get('done')}, done_reason={result.get('done_reason')}, prompt_eval_count={result.get('prompt_eval_count')}, eval_count={result.get('eval_count')}, think={think_mode}"
				)
				if not text and result.get("thinking"):
					self._logger.warning("[AI] Ollama returned empty `response` with non-empty `thinking`; consider keeping SAST_AI_OLLAMA_THINK=false")
				return text
			except requests.RequestException as exc:
				self._logger.warning(f"[AI] Ollama request failed: {exc}")
				return None

		if self.config.provider == "google":
			import requests

			api_key = self.config.api_key
			if not api_key:
				return None
			cooldown_seconds = float(os.environ.get("SAST_AI_RATE_LIMIT_COOLDOWN_SECONDS", "60"))
			if time.time() < self._rate_limit_until:
				self._logger.warning("[AI] Google AI Studio in cooldown after rate limit; skipping request")
				return None
			base_url = self._google_base_url()
			model = self._normalize_google_model(
				self.config.model or os.environ.get("SAST_AI_MODEL") or "gemini-1.5-flash"
			)
			max_output_tokens = max_tokens if max_tokens is not None else 2000
			payload = {
				"contents": [{"role": "user", "parts": [{"text": prompt}]}],
				"generationConfig": {
					"temperature": 0.0,
					"topP": 0.9,
					"maxOutputTokens": max_output_tokens,
				},
			}
			url = f"{base_url}/v1beta/models/{model}:generateContent?key={api_key}"
			max_retries = int(os.environ.get("SAST_AI_MAX_RETRIES", "3"))
			backoff_base = float(os.environ.get("SAST_AI_RETRY_BACKOFF_SECONDS", "1.0"))
			self._logger.info(f"[AI] Google AI Studio request → {base_url}/v1beta/models/{model}:generateContent, prompt_chars={len(prompt)}")
			with self._google_semaphore:
					for attempt in range(max_retries + 1):
						try:
							_timeout = self._request_timeout()
							response = requests.post(url, json=payload, timeout=_timeout)
							if response.status_code == 429:
								retry_after = response.headers.get("Retry-After")
								body_snippet = response.text.strip().replace("\n", " ")
								if body_snippet:
									body_snippet = body_snippet[:500]
								try:
									sleep_seconds = float(retry_after) if retry_after else backoff_base * (2 ** attempt)
								except ValueError:
									sleep_seconds = backoff_base * (2 ** attempt)
								sleep_seconds = min(sleep_seconds, 30.0)
								self._rate_limit_until = time.time() + cooldown_seconds
								self._logger.warning(
									f"[AI] Google AI Studio rate limited (429). Retry in {sleep_seconds:.1f}s (attempt {attempt + 1}/{max_retries + 1})"
								)
								if body_snippet:
									self._logger.warning(f"[AI] Google AI Studio 429 response: {body_snippet}")
								time.sleep(sleep_seconds)
								continue
							response.raise_for_status()
							result = response.json()
							text = self._extract_google_text(result)
							self._logger.info(f"[AI] Google AI Studio response ← chars={len(text)}")
							return text
						except requests.RequestException as exc:
							if attempt >= max_retries:
								self._logger.warning(f"[AI] Google AI Studio request failed: {exc}")
								return None
							sleep_seconds = min(backoff_base * (2 ** attempt), 30.0)
							self._logger.warning(
								f"[AI] Google AI Studio error: {exc}. Retry in {sleep_seconds:.1f}s (attempt {attempt + 1}/{max_retries + 1})"
							)
							time.sleep(sleep_seconds)
			return None
		
		return None

	def _normalize_provider(self, provider: Optional[str]) -> str:
		if not provider:
			return "none"
		normalized = provider.strip().lower()
		if normalized in {"google", "gemini", "google_ai_studio", "google-ai-studio", "googleaistudio"}:
			return "google"
		if normalized in {"ollama"}:
			return "ollama"
		return normalized

	def _ollama_base_url(self) -> str:
		return self.config.base_url or os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")

	def _request_timeout(self) -> Optional[float]:
		if self.config.provider == "ollama":
			raw_timeout = os.environ.get("SAST_AI_OLLAMA_REQUEST_TIMEOUT", "").strip()
			if not raw_timeout:
				raw_timeout = os.environ.get("SAST_AI_REQUEST_TIMEOUT", "30").strip()
		else:
			raw_timeout = os.environ.get("SAST_AI_REQUEST_TIMEOUT", "30").strip()
		if raw_timeout.lower() in {"0", "none", "off", "false", "disabled", "infinite", "inf"}:
			return None
		return float(raw_timeout)

	def _google_base_url(self) -> str:
		base_url = (
			self.config.base_url
			or os.environ.get("SAST_AI_BASE_URL")
			or os.environ.get("GOOGLE_AI_STUDIO_BASE_URL")
			or "https://generativelanguage.googleapis.com"
		)
		return base_url.rstrip("/")

	def _normalize_google_model(self, model: str) -> str:
		model = model.strip()
		if model.startswith("models/"):
			return model[len("models/") :]
		return model

	def _ollama_think_mode(self) -> bool:
		raw_value = os.environ.get("SAST_AI_OLLAMA_THINK", "false").strip().lower()
		return raw_value in {"1", "true", "yes", "on"}

	def _extract_ollama_text(self, result: Dict[str, Any]) -> str:
		# Standard /api/generate output
		text = result.get("response")
		if isinstance(text, str) and text.strip():
			return text
		# Some reasoning-capable models may emit content in `thinking`.
		thinking = result.get("thinking")
		if isinstance(thinking, str) and thinking.strip():
			return thinking
		return ""

	def _extract_google_text(self, result: Dict[str, Any]) -> str:
		candidates = result.get("candidates", [])
		for candidate in candidates:
			content = candidate.get("content", {})
			parts = content.get("parts", [])
			text_parts = []
			for part in parts:
				if isinstance(part, dict):
					text = part.get("text")
					if text:
						text_parts.append(text)
			if text_parts:
				return "".join(text_parts).strip()
		return ""

	def _hash(self, text: str) -> str:
		"""Generate hash for caching."""
		return hashlib.sha256(text.encode()).hexdigest()

	def _cache_get(self, prompt: str) -> Optional[str]:
		"""Get cached response."""
		cache_key = self._hash(prompt)
		cache_file = os.path.join(self.cache_dir, f"{cache_key}.json")
		
		if os.path.exists(cache_file):
			try:
				with open(cache_file, "r", encoding="utf-8") as f:
					data = json.load(f)
					return data.get("response")
			except:
				pass
		return None

	def _cache_set(self, prompt: str, response: str) -> None:
		"""Cache response."""
		cache_key = self._hash(prompt)
		cache_file = os.path.join(self.cache_dir, f"{cache_key}.json")
		
		data = {
			"prompt": prompt,
			"response": response,
			"timestamp": time.time(),
			"provider": self.config.provider,
			"model": self.config.model
		}
		
		try:
			with open(cache_file, "w", encoding="utf-8") as f:
				json.dump(data, f, ensure_ascii=False, indent=2)
		except:
			pass

	def get_cache_stats(self) -> Dict[str, Any]:
		"""Get cache statistics."""
		total_files = 0
		total_size = 0
		
		if os.path.exists(self.cache_dir):
			for filename in os.listdir(self.cache_dir):
				if filename.endswith(".json"):
					total_files += 1
					filepath = os.path.join(self.cache_dir, filename)
					total_size += os.path.getsize(filepath)
		
		return {
			"total_entries": total_files,
			"total_size_bytes": total_size,
			"cache_dir": self.cache_dir
		}

	def clear_cache(self) -> None:
		"""Clear all cached responses."""
		if os.path.exists(self.cache_dir):
			for filename in os.listdir(self.cache_dir):
				if filename.endswith(".json"):
					filepath = os.path.join(self.cache_dir, filename)
					try:
						os.remove(filepath)
					except:
						pass

	def cleanup_old_cache(self, days: int = 30) -> int:
		"""Clean up old cache entries."""
		cutoff_time = time.time() - (days * 24 * 60 * 60)
		removed_count = 0
		
		if os.path.exists(self.cache_dir):
			for filename in os.listdir(self.cache_dir):
				if filename.endswith(".json"):
					filepath = os.path.join(self.cache_dir, filename)
					try:
						with open(filepath, "r", encoding="utf-8") as f:
							data = json.load(f)
							if data.get("timestamp", 0) < cutoff_time:
								os.remove(filepath)
								removed_count += 1
					except:
						pass
		
		return removed_count
