"""AGENTSHIELD runtime configuration.

All risk weights, decision thresholds, database settings, and optional
integrations are configurable via environment variables or the admin API.
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)


@dataclass
class RiskWeights:
    keyword: float = float(os.getenv("AS_WEIGHT_KEYWORD", "0.15"))
    semantic: float = float(os.getenv("AS_WEIGHT_SEMANTIC", "0.30"))
    provenance: float = float(os.getenv("AS_WEIGHT_PROVENANCE", "0.20"))
    behaviour: float = float(os.getenv("AS_WEIGHT_BEHAVIOUR", "0.20"))
    access_control: float = float(os.getenv("AS_WEIGHT_ACCESS", "0.15"))

    def normalized(self) -> Dict[str, float]:
        total = (
            self.keyword
            + self.semantic
            + self.provenance
            + self.behaviour
            + self.access_control
        )
        if total <= 0:
            return {
                "keyword": 0.15,
                "semantic": 0.30,
                "provenance": 0.20,
                "behaviour": 0.20,
                "access_control": 0.15,
            }
        return {
            "keyword": round(self.keyword / total, 4),
            "semantic": round(self.semantic / total, 4),
            "provenance": round(self.provenance / total, 4),
            "behaviour": round(self.behaviour / total, 4),
            "access_control": round(self.access_control / total, 4),
        }

    def as_dict(self) -> Dict[str, float]:
        return {
            "keyword": self.keyword,
            "semantic": self.semantic,
            "provenance": self.provenance,
            "behaviour": self.behaviour,
            "access_control": self.access_control,
        }


@dataclass
class DecisionThresholds:
    allow_max: float = float(os.getenv("AS_THRESHOLD_ALLOW", "0.29"))
    monitor_max: float = float(os.getenv("AS_THRESHOLD_MONITOR", "0.49"))
    restrict_max: float = float(os.getenv("AS_THRESHOLD_RESTRICT", "0.74"))

    def as_dict(self) -> Dict[str, float]:
        return {
            "allow_max": self.allow_max,
            "monitor_max": self.monitor_max,
            "restrict_max": self.restrict_max,
        }


@dataclass
class Settings:
    app_name: str = "AGENTSHIELD Security Middleware"
    version: str = "1.0.0"
    database_url: str = os.getenv(
        "DATABASE_URL", f"sqlite:///{(DATA_DIR / 'agentshield.db').as_posix()}"
    )
    # Dev-friendly secrets; override via environment in production.
    hmac_secret: str = field(
        default_factory=lambda: os.getenv(
            "AGENTSHIELD_HMAC_SECRET", "agentshield-local-dev-hmac-key-" + "v1"
        )
    )
    admin_api_key: str = field(
        default_factory=lambda: os.getenv(
            "AGENTSHIELD_ADMIN_KEY", "agentshield-admin-demo"
        )
    )
    session_secret: str = field(
        default_factory=lambda: os.getenv(
            "AGENTSHIELD_SESSION_SECRET", secrets.token_hex(32)
        )
    )
    enable_sentence_transformers: bool = (
        os.getenv("AS_USE_SENTENCE_TRANSFORMERS", "false").lower() == "true"
    )
    sentence_transformer_model: str = os.getenv(
        "AS_ST_MODEL", "all-MiniLM-L6-v2"
    )
    enable_chromadb: bool = os.getenv("AS_USE_CHROMADB", "false").lower() == "true"
    chromadb_dir: str = os.getenv("AS_CHROMADB_DIR", str(DATA_DIR / "chromadb"))
    enable_ollama: bool = os.getenv("AS_USE_OLLAMA", "false").lower() == "true"
    ollama_url: str = os.getenv("AS_OLLAMA_URL", "http://localhost:11434")
    ollama_model: str = os.getenv("AS_OLLAMA_MODEL", "llama3.2:3b")
    cors_origins: str = os.getenv(
        "AS_CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000,http://127.0.0.1:3000",
    )
    weights: RiskWeights = field(default_factory=RiskWeights)
    thresholds: DecisionThresholds = field(default_factory=DecisionThresholds)
    auto_quarantine_enabled: bool = (
        os.getenv("AS_AUTO_QUARANTINE", "true").lower() == "true"
    )
    hold_sensitive_until_bg_complete: bool = True
    bfs_edge_risk_threshold: float = float(
        os.getenv("AS_BFS_EDGE_RISK_THRESHOLD", "0.45")
    )
    bfs_node_quarantine_threshold: float = float(
        os.getenv("AS_BFS_NODE_QUARANTINE_THRESHOLD", "0.70")
    )
    bfs_node_restrict_threshold: float = float(
        os.getenv("AS_BFS_NODE_RESTRICT_THRESHOLD", "0.40")
    )

    def public_config(self) -> Dict[str, object]:
        return {
            "app_name": self.app_name,
            "version": self.version,
            "database_backend": (
                "postgresql"
                if self.database_url.startswith("postgres")
                else "sqlite"
            ),
            "weights": self.weights.as_dict(),
            "thresholds": self.thresholds.as_dict(),
            "auto_quarantine_enabled": self.auto_quarantine_enabled,
            "hold_sensitive_until_bg_complete": self.hold_sensitive_until_bg_complete,
            "bfs_edge_risk_threshold": self.bfs_edge_risk_threshold,
            "bfs_node_quarantine_threshold": self.bfs_node_quarantine_threshold,
            "bfs_node_restrict_threshold": self.bfs_node_restrict_threshold,
            "optional_backends": {
                "sentence_transformers_enabled": self.enable_sentence_transformers,
                "chromadb_enabled": self.enable_chromadb,
                "ollama_enabled": self.enable_ollama,
            },
        }


settings = Settings()
