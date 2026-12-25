"""Validated task-context checkpoints and tainted message scrubbing."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from backend.database.db import new_id, utc_now_iso


@dataclass
class ContextCheckpoint:
    checkpoint_id: str
    agent_id: str
    trusted_context: str
    clean_message_ids: List[str]
    created_at: str = field(default_factory=utc_now_iso)


class ContextManager:
    """Tracks clean checkpoints and strips untrusted/tainted messages during recovery."""

    def __init__(self) -> None:
        self._checkpoints: Dict[str, List[ContextCheckpoint]] = {}
        self._active_context: Dict[str, List[Dict[str, str]]] = {}

    def reset(self) -> None:
        self._checkpoints.clear()
        self._active_context.clear()

    def record_clean_checkpoint(
        self, agent_id: str, trusted_context: str
    ) -> ContextCheckpoint:
        clean_ids = [
            m["message_id"]
            for m in self._active_context.get(agent_id, [])
            if m.get("tainted") != "true"
        ]
        cp = ContextCheckpoint(
            checkpoint_id=new_id("CKP"),
            agent_id=agent_id,
            trusted_context=trusted_context,
            clean_message_ids=clean_ids,
        )
        self._checkpoints.setdefault(agent_id, []).append(cp)
        return cp

    def append_context_item(
        self, agent_id: str, message_id: str, content: str, is_tainted: bool
    ) -> None:
        self._active_context.setdefault(agent_id, []).append(
            {
                "message_id": message_id,
                "excerpt": content[:200],
                "tainted": "true" if is_tainted else "false",
            }
        )

    def purge_tainted_context(self, agent_id: str) -> Dict[str, object]:
        items = self._active_context.get(agent_id, [])
        clean = [i for i in items if i.get("tainted") != "true"]
        removed_count = len(items) - len(clean)
        self._active_context[agent_id] = clean

        cps = self._checkpoints.get(agent_id, [])
        restored: Optional[ContextCheckpoint] = cps[-1] if cps else None
        return {
            "removed_tainted_messages": removed_count,
            "remaining_clean_messages": len(clean),
            "restored_checkpoint_id": restored.checkpoint_id if restored else None,
            "restored_trusted_context": restored.trusted_context if restored else None,
        }

    def tainted_count(self, agent_id: str) -> int:
        return sum(
            1
            for i in self._active_context.get(agent_id, [])
            if i.get("tainted") == "true"
        )
