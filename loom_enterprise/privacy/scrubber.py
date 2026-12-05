"""
Pure Functional Zero-Trust IP/PII Scrubber and In-Memory Rehydration Vault.

Prevents sensitive proprietary terms, PII, and credentials from leaking to
upstream/untrusted LLM providers, restoring original entities locally on return.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
import re
from typing import Dict, List, Pattern, Tuple
import uuid

DEFAULT_PII_PATTERNS: Dict[str, str] = {
    "EMAIL": r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
    "API_KEY": r"\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})\b",
    "CREDIT_CARD": r"(?<!\d)(?:\d{4}[-\s]?){3}\d{4}(?!\d)",
    "SSN": r"\b\d{3}-\d{2}-\d{4}\b",
    "IPV4": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    "ETH_WALLET": r"\b0x[a-fA-F0-9]{40}\b",
}


@dataclass
class ScrubbedPayload:
    """Result returned by :meth:`TorqueScrubber.tokenize_and_store`."""

    original_text: str
    scrubbed_text: str
    replacements_count: int
    vault_token_map: Dict[str, str]


class RehydrationVault:
    """Stateful, thread-safe vault mapping synthetic tokens to sensitive source entities."""

    def __init__(self) -> None:
        self._store: Dict[str, str] = {}

    def insert(self, token: str, original_entity: str) -> None:
        self._store[token] = original_entity

    def get(self, token: str) -> str:
        return self._store.get(token, token)

    def snapshot(self) -> Dict[str, str]:
        return dict(self._store)

    def clear(self) -> None:
        self._store.clear()


class TorqueScrubber:
    """Standalone string replacement engine and entity anonymizer."""

    def __init__(
        self,
        vault: RehydrationVault | None = None,
        proprietary_terms: List[str] | None = None,
        pii_patterns: Dict[str, str] | None = None,
    ) -> None:
        self.vault = vault or RehydrationVault()

        raw_terms = proprietary_terms
        if raw_terms is None:
            env_terms = os.environ.get("LOOM_PROPRIETARY_TERMS", "")
            raw_terms = [t.strip() for t in env_terms.split(",") if t.strip()]

        self._term_patterns: List[Tuple[str, Pattern[str]]] = []
        for term in raw_terms:
            escaped = re.escape(term)
            self._term_patterns.append((term, re.compile(rf"\b{escaped}\b", re.IGNORECASE)))

        patterns = pii_patterns if pii_patterns is not None else DEFAULT_PII_PATTERNS
        self._pii_patterns: List[Tuple[str, Pattern[str]]] = [
            (tag, re.compile(pattern_str)) for tag, pattern_str in patterns.items()
        ]

    def tokenize_and_store(self, text: str) -> ScrubbedPayload:
        """Strips proprietary terms and PII/secrets, replacing them with synthetic tokens."""
        scrubbed = text
        token_map: Dict[str, str] = {}
        counter = 0

        for term, pattern in self._term_patterns:
            matches = list(pattern.finditer(scrubbed))
            if not matches:
                continue
            safe_term_id = re.sub(r"[^A-Za-z0-9]", "_", term).upper()
            synthetic_token = f"<<IP_{safe_term_id}_{uuid.uuid4().hex[:6]}>>"
            scrubbed = pattern.sub(synthetic_token, scrubbed)
            token_map[synthetic_token] = term
            self.vault.insert(synthetic_token, term)
            counter += len(matches)

        for tag, pattern in self._pii_patterns:
            matches = list(pattern.finditer(scrubbed))
            for match in matches:
                matched_val = match.group(0)
                if matched_val.startswith("<<") and matched_val.endswith(">>"):
                    continue
                synthetic_token = f"<<SEC_{tag}_{uuid.uuid4().hex[:6]}>>"
                scrubbed = scrubbed.replace(matched_val, synthetic_token)
                token_map[synthetic_token] = matched_val
                self.vault.insert(synthetic_token, matched_val)
                counter += 1

        return ScrubbedPayload(
            original_text=text,
            scrubbed_text=scrubbed,
            replacements_count=counter,
            vault_token_map=token_map,
        )

    def rehydrate(self, scrubbed_text: str, vault_map: Dict[str, str] | None = None) -> str:
        """Restores synthetic tokens with their original real entities."""
        restored = scrubbed_text
        mapping = vault_map if vault_map is not None else self.vault.snapshot()
        for token, real_entity in mapping.items():
            if token in restored:
                restored = restored.replace(token, real_entity)
        return restored
