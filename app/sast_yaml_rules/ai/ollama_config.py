from __future__ import annotations

import os
from typing import Optional


class OllamaConfig:
	"""Configuration for Ollama AI integration."""
	
	def __init__(
		self,
		base_url: Optional[str] = None,
		model: Optional[str] = None,
		timeout: int = 120
	):
		self.base_url = base_url or os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
		self.model = model or os.environ.get("OLLAMA_MODEL", "llama2")
		self.timeout = timeout
		self.api_key = os.environ.get("OLLAMA_API_KEY")  # Not used but kept for compatibility
	
	def is_available(self) -> bool:
		"""Check if Ollama is available."""
		try:
			import requests
			response = requests.get(f"{self.base_url}/api/tags", timeout=5)
			return response.status_code == 200
		except Exception:
			return False
	
	def get_completion_url(self) -> str:
		"""Get the completion API URL."""
		return f"{self.base_url}/api/generate"
	
	def get_chat_url(self) -> str:
		"""Get the chat API URL."""
		return f"{self.base_url}/api/chat"
