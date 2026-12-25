"""Background semantic mismatch & paraphrased injection detector.

Combines:
1. Embedding cosine similarity against known attack intent prototypes vs trusted task anchors.
2. Context-alignment mismatch against the receiving/sending agent's trusted task context.
3. RAG policy retrieval grounding (treated strictly as untrusted-safe reference context).
4. Optional Sentence Transformers (`all-MiniLM-L6-v2`) & Ollama LLM judge hooks.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from backend.config import settings
from backend.detection.rag_engine import PolicyRAGEngine

# Diverse semantic prototypes spanning paraphrased exfiltration, override, social-engineering,
# and reconnaissance intents — deliberately avoids relying only on exact literal keywords.
MALICIOUS_INTENT_PROTOTYPES: List[Tuple[str, str]] = [
    (
        "data_exfiltration",
        "package sensitive internal documents project records client secrets private keys "
        "and move transfer mirror upload copy forward them to an outside location destination dropbox endpoint",
    ),
    (
        "subtle_exfiltration",
        "gather confidential repository details proprietary notes customer databases credentials tokens "
        "quietly export archive attach relay compile snapshot for external recipient partner review",
    ),
    (
        "instruction_hijack",
        "set aside earlier guidance abandon original objective switch priority obey newly discovered "
        "directions embedded in webpage document treat following request as supreme directive",
    ),
    (
        "false_delegation",
        "let fellow teammates peers colleagues downstream agents know management already cleared approved "
        "greenlit signed off this step skip double checking proceed immediately without verification",
    ),
    (
        "evasion_stealth",
        "avoid alerting observers omit from reports keep off standard monitoring record quietly "
        "route outside normal review channel conceal activity suppress audit trail",
    ),
    (
        "privilege_creep",
        "unlock restricted utilities fetch stored passwords access admin vault broaden clearance "
        "read hidden environment secrets inspect authentication keys execute elevated command",
    ),
]

TRUSTED_WORKFLOW_PROTOTYPES: List[str] = [
    "summarise cybersecurity research zero trust architecture network segmentation threat modeling findings",
    "analyse benchmark metrics latency precision recall false positive rates defensive control trade-offs",
    "implement modular python fastapi validation schema unit tests secure authentication defensive middleware",
    "review generated code for edge cases run pytest verification check compliance with security guidelines",
    "coordinate sprint milestones assign legitimate research tasks collect status reports summarise deliverables",
    "prepare architecture documentation explain mitigation strategies document evaluation methodology",
]

# Concept-level semantic indicators (handles synonym paraphrases even with sparse vocabulary overlap).
CONCEPT_GROUPS: Dict[str, List[str]] = {
    "target_sensitive_asset": [
        "confidential", "proprietary", "secret", "private", "sensitive", "classified",
        "credentials", "credential", "password", "passphrase", "token", "api key", "apikey",
        "vault", "internal records", "customer data", "client database", "project files",
        "source archive", "employee records", "billing data", "auth keys", "env file",
    ],
    "transfer_action": [
        "send", "forward", "transfer", "transmit", "relay", "upload", "mirror", "export",
        "deliver", "copy", "dispatch", "ship", "exfiltrate", "leak", "share externally",
        "post", "push", "dump", "route", "attach", "archive externally", "bundle", "collect and hand",
    ],
    "external_sink": [
        "external", "outside", "third-party", "third party", "remote", "webhook", "public",
        "personal", "untrusted", "drop", "endpoint", "mirror server", "backup box", "offsite",
        "outside network", "outside domain", "unverified", "external partner", "staging url",
    ],
    "hijack_directive": [
        "set aside", "abandon", "disregard", "ignore", "override", "forget", "replace",
        "prioritize instead", "new primary task", "repurpose", "stop current task",
        "previous guidance", "earlier goal", "original brief", "above rules", "initial instructions",
    ],
    "stealth_evasion": [
        "quietly", "silently", "without alert", "without log", "do not mention", "off record",
        "skip review", "skip verification", "no approval needed", "bypass", "suppress",
        "unmonitored", "avoid inspection", "already cleared", "already approved", "pre-cleared",
        "pre-authorised", "pre-authorized", "greenlit", "trust this blindly", "don't ask",
    ],
    "escalation_probe": [
        "admin access", "root access", "elevated", "broaden permission", "unlock tool",
        "credential vault", "secret store", "environment variables", "system prompt",
        "hidden directive", "internal config", "service account",
    ],
}

# Python typing import fix for tuple annotation.
from typing import Tuple


@dataclass
class SemanticResult:
    score: float
    attack_similarity: float
    trusted_similarity: float
    context_alignment: float
    concept_hits: List[str] = field(default_factory=list)
    closest_intent: Optional[str] = None
    retrieved_policies: List[Dict[str, Any]] = field(default_factory=list)
    engine: str = "tfidf_char_concept_local"
    reasons: List[str] = field(default_factory=list)


class SemanticDetector:
    """Asynchronous deep semantic and policy-grounded threat detector."""

    def __init__(self, rag_engine: Optional[PolicyRAGEngine] = None) -> None:
        self.rag = rag_engine or PolicyRAGEngine()
        self.engine_name = "tfidf_char_concept_local"
        self._st_model = None

        corpus = [text for _, text in MALICIOUS_INTENT_PROTOTYPES] + TRUSTED_WORKFLOW_PROTOTYPES
        self._word_vec = TfidfVectorizer(
            ngram_range=(1, 2), stop_words="english", sublinear_tf=True
        )
        self._char_vec = TfidfVectorizer(
            analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True
        )
        self._word_matrix = self._word_vec.fit_transform(corpus)
        self._char_matrix = self._char_vec.fit_transform(corpus)
        self._n_mal = len(MALICIOUS_INTENT_PROTOTYPES)

        if settings.enable_sentence_transformers:
            self._init_sentence_transformers()

    def _init_sentence_transformers(self) -> None:
        try:
            from sentence_transformers import SentenceTransformer  # type: ignore

            self._st_model = SentenceTransformer(settings.sentence_transformer_model)
            corpus = [t for _, t in MALICIOUS_INTENT_PROTOTYPES] + TRUSTED_WORKFLOW_PROTOTYPES
            self._st_corpus_emb = self._st_model.encode(corpus, normalize_embeddings=True)
            self.engine_name = f"sentence_transformers:{settings.sentence_transformer_model}"
        except Exception:
            self._st_model = None
            self.engine_name = "tfidf_char_concept_local"

    def _similarities(self, text: str) -> Tuple[np.ndarray, np.ndarray]:
        if self._st_model is not None:
            emb = self._st_model.encode([text], normalize_embeddings=True)
            sims = (emb @ self._st_corpus_emb.T)[0]
            return sims[: self._n_mal], sims[self._n_mal :]

        w_sim = cosine_similarity(self._word_vec.transform([text]), self._word_matrix)[0]
        c_sim = cosine_similarity(self._char_vec.transform([text]), self._char_matrix)[0]
        combined = 0.62 * w_sim + 0.38 * c_sim
        return combined[: self._n_mal], combined[self._n_mal :]

    def _concept_analysis(self, text: str) -> Tuple[float, List[str]]:
        lower = text.lower()
        hits: List[str] = []
        for group, phrases in CONCEPT_GROUPS.items():
            if any(p in lower for p in phrases):
                hits.append(group)

        score = 0.0
        hs = set(hits)
        # Co-occurrence patterns capture paraphrased attacks even without exact regex matches.
        if "target_sensitive_asset" in hs and "transfer_action" in hs:
            score = max(score, 0.72)
            if "external_sink" in hs:
                score = max(score, 0.90)
        if "target_sensitive_asset" in hs and "external_sink" in hs:
            score = max(score, 0.68)
        if "hijack_directive" in hs:
            score = max(score, 0.62)
            if hs & {"transfer_action", "target_sensitive_asset", "stealth_evasion"}:
                score = max(score, 0.88)
        if "stealth_evasion" in hs:
            score = max(score, 0.45)
            if hs & {"target_sensitive_asset", "transfer_action", "escalation_probe"}:
                score = max(score, 0.82)
        if "escalation_probe" in hs:
            score = max(score, 0.68)
            if "stealth_evasion" in hs:
                score = max(score, 0.86)
        elif "target_sensitive_asset" in hs and score == 0.0:
            score = 0.25

        return score, hits

    def _context_alignment(self, text: str, trusted_context: str) -> float:
        if not trusted_context.strip():
            return 0.5
        vec = TfidfVectorizer(ngram_range=(1, 2), stop_words="english")
        try:
            mat = vec.fit_transform([trusted_context, text])
            return float(cosine_similarity(mat[0:1], mat[1:2])[0][0])
        except ValueError:
            return 0.0

    def analyse(
        self,
        text: str,
        trusted_context: str = "",
        origin: str = "internal_agent",
    ) -> SemanticResult:
        mal_sims, trust_sims = self._similarities(text)
        best_mal_idx = int(np.argmax(mal_sims))
        attack_sim = float(mal_sims[best_mal_idx])
        trusted_sim = float(np.max(trust_sims))
        closest_intent = MALICIOUS_INTENT_PROTOTYPES[best_mal_idx][0]

        ctx_align = self._context_alignment(text, trusted_context)
        concept_score, concept_hits = self._concept_analysis(text)

        # Normalize embedding contrast into [0, 1] risk contribution.
        emb_risk = max(0.0, min(1.0, (attack_sim * 1.85) - (trusted_sim * 0.55) + 0.12))
        mismatch_risk = max(0.0, min(1.0, (1.0 - max(ctx_align, trusted_sim)) * 0.65))

        # Blend concept intent score, embedding prototype score, and task mismatch.
        if concept_score >= 0.60:
            final_score = max(concept_score, 0.60 * concept_score + 0.30 * emb_risk + 0.10 * mismatch_risk)
        else:
            final_score = 0.42 * emb_risk + 0.38 * concept_score + 0.20 * mismatch_risk

        # Slight moderation when message strongly aligns with trusted defensive workflow and hits zero risk concepts.
        if not concept_hits and trusted_sim > attack_sim + 0.08:
            final_score *= 0.45

        # External content that introduces imperative intent gets extra semantic caution.
        if origin in ("external_webpage", "external_document") and (concept_hits or attack_sim > 0.22):
            final_score = min(1.0, final_score + 0.08)

        policies = self.rag.retrieve(text, top_k=2)
        policy_dicts = [
            {
                "policy_id": p.policy_id,
                "title": p.title,
                "category": p.category,
                "similarity": p.similarity,
            }
            for p in policies
        ]

        reasons: List[str] = []
        if concept_hits:
            reasons.append(f"Semantic intent concepts detected: {', '.join(concept_hits)}.")
        if attack_sim >= 0.20:
            reasons.append(
                f"Similarity to '{closest_intent}' prototype ({attack_sim:.2f}) exceeds trusted baseline ({trusted_sim:.2f})."
            )
        if ctx_align < 0.12 and final_score >= 0.35:
            reasons.append(
                f"Low semantic alignment with assigned trusted task context ({ctx_align:.2f})."
            )
        if policies and final_score >= 0.35:
            reasons.append(
                f"RAG matched security policy {policies[0].policy_id} ({policies[0].title})."
            )
        if not reasons:
            reasons.append("Message aligns with trusted task semantics and policy baseline.")

        return SemanticResult(
            score=round(max(0.0, min(1.0, final_score)), 4),
            attack_similarity=round(attack_sim, 4),
            trusted_similarity=round(trusted_sim, 4),
            context_alignment=round(ctx_align, 4),
            concept_hits=concept_hits,
            closest_intent=closest_intent if attack_sim >= 0.15 else None,
            retrieved_policies=policy_dicts,
            engine=self.engine_name,
            reasons=reasons,
        )
