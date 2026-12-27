"""A local model served by Ollama. No paid API, nothing leaves the machine."""
import httpx2 as httpx

from ..config import settings


class OllamaModel:
    def chat(self, messages: list[dict], tools: list[dict]) -> dict:
        if not settings.ollama_model:
            raise RuntimeError("Set OLLAMA_MODEL to the name of a model you pulled")
        specs = [{"type": "function", "function": {
            "name": t["name"], "description": t["description"], "parameters": t["parameters"]}}
            for t in tools]
        payload = {"model": settings.ollama_model, "messages": messages, "stream": False,
                   "options": {"temperature": 0, "seed": 7}}
        if specs:
            payload["tools"] = specs
        response = httpx.post(f"{settings.ollama_url}/api/chat", json=payload, timeout=120)
        response.raise_for_status()
        message = response.json()["message"]
        calls = [{"name": c["function"]["name"], "args": c["function"].get("arguments") or {}}
                 for c in message.get("tool_calls") or []]
        return {"content": message.get("content", ""), "tool_calls": calls}
