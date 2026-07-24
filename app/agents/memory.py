import time
from typing import List, Dict, Any

class ConversationMemory:
    """In-memory store for session conversation context."""
    def __init__(self, ttl_seconds: int = 1800, max_history: int = 10):
        self.memory: Dict[str, Dict[str, Any]] = {}
        self.ttl_seconds = ttl_seconds
        self.max_history = max_history

    def _cleanup(self):
        """Remove expired conversations."""
        now = time.time()
        expired = [k for k, v in self.memory.items() if now - v["last_accessed"] > self.ttl_seconds]
        for k in expired:
            del self.memory[k]

    def add_exchange(self, conversation_id: str, query: str, intent: str, summary: str, parameters: Dict[str, Any] = None):
        self._cleanup()
        if not conversation_id:
            return
            
        if conversation_id not in self.memory:
            self.memory[conversation_id] = {
                "history": [],
                "last_accessed": time.time()
            }
            
        self.memory[conversation_id]["last_accessed"] = time.time()
        self.memory[conversation_id]["history"].append({
            "query": query,
            "intent": intent,
            "summary": summary,
            "parameters": parameters or {}
        })
        
        # Trim to max history
        if len(self.memory[conversation_id]["history"]) > self.max_history:
            self.memory[conversation_id]["history"] = self.memory[conversation_id]["history"][-self.max_history:]

    def get_context(self, conversation_id: str) -> List[Dict[str, str]]:
        self._cleanup()
        if not conversation_id or conversation_id not in self.memory:
            return []
            
        self.memory[conversation_id]["last_accessed"] = time.time()
        return self.memory[conversation_id]["history"]

# Global instance
memory_store = ConversationMemory()
