"""
Pure Functional Zero-Trust IP/PII Scrubber and In-Memory Rehydration Vault.

Prevents sensitive proprietary terms, PII, and credentials from leaking to
upstream/untrusted LLM providers, restoring original entities locally on return.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import os
import re
from typing import Dict, List, Pattern, Tuple
import uuid

STANDARD_PII_PATTERNS: Dict[str, str] = {
    "PEM_KEY": r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    "API_KEY": r"\b(?:sk[-_](?:proj-|ant-|live_|test_)?[A-Za-z0-9_-]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})\b",
    "JWT": r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
    "EMAIL": r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
    "SSN": r"\b\d{3}-\d{2}-\d{4}\b",
    "CREDIT_CARD": r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)",
    "IPV4": r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b",
    "ETH_WALLET": r"\b0x[a-fA-F0-9]{40}\b",
}

HIPAA_EXTRA_PATTERNS: Dict[str, str] = {
    "MRN": r"\b(?:MRN|Medical Record(?:\s*No\.?|#)?)\s*[:#-]?\s*[A-Z0-9-]{5,14}\b",
    "DOB": r"\b(?:DOB|Date of Birth)\s*[:#-]?\s*(?:\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/\d{2,4})\b",
    "PHONE": r"(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)",
}

PCI_EXTRA_PATTERNS: Dict[str, str] = {
    "IBAN": r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b",
    "CVV": r"\b(?:CVV|CVC|Security Code)\s*[:#-]?\s*\d{3,4}\b",
}

_CASE_INSENSITIVE_TAGS = frozenset({"MRN", "DOB", "CVV"})


def _luhn_valid(digits: str) -> bool:
    """Validate a string of digits using the Luhn checksum algorithm."""
    clean = "".join(ch for ch in digits if ch.isdigit())
    if not (13 <= len(clean) <= 19):
        return False
    total = 0
    reverse_digits = clean[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


@dataclass
class ScrubbedPayload:
    """Result returned by :meth:`TorqueScrubber.tokenize_and_store`."""

    original_text: str
    scrubbed_text: str
    replacements_count: int
    vault_token_map: Dict[str, str]
    categories: Dict[str, int] = field(default_factory=dict)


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

        patterns = pii_patterns if pii_patterns is not None else STANDARD_PII_PATTERNS
        self._pii_patterns: List[Tuple[str, Pattern[str]]] = []
        for tag, pattern_str in patterns.items():
            flags = re.IGNORECASE if tag in _CASE_INSENSITIVE_TAGS else 0
            self._pii_patterns.append((tag, re.compile(pattern_str, flags)))

    def tokenize_and_store(self, text: str) -> ScrubbedPayload:
        """Strips proprietary terms and PII/secrets, replacing them with synthetic tokens."""
        scrubbed = text
        token_map: Dict[str, str] = {}
        categories: Dict[str, int] = {}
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
            categories["PROPRIETARY_TERM"] = categories.get("PROPRIETARY_TERM", 0) + len(matches)
            counter += len(matches)

        for tag, pattern in self._pii_patterns:
            matches = list(pattern.finditer(scrubbed))
            for match in matches:
                matched_val = match.group(0)
                if matched_val.startswith("<<") and matched_val.endswith(">>"):
                    continue
                if tag == "CREDIT_CARD" and not _luhn_valid(matched_val):
                    continue
                synthetic_token = f"<<SEC_{tag}_{uuid.uuid4().hex[:6]}>>"
                scrubbed = scrubbed.replace(matched_val, synthetic_token, 1)
                token_map[synthetic_token] = matched_val
                self.vault.insert(synthetic_token, matched_val)
                categories[tag] = categories.get(tag, 0) + 1
                counter += 1

        return ScrubbedPayload(
            original_text=text,
            scrubbed_text=scrubbed,
            replacements_count=counter,
            vault_token_map=token_map,
            categories=categories,
        )

    @classmethod
    def scrub_ephemeral(
        cls,
        text: str,
        *,
        proprietary_terms: List[str] | None = None,
        pii_patterns: Dict[str, str] | None = None,
    ) -> ScrubbedPayload:
        """Runs a single-shot scrub with an ephemeral vault that is cleared before returning."""
        vault = RehydrationVault()
        try:
            scrubber = cls(vault=vault, proprietary_terms=proprietary_terms, pii_patterns=pii_patterns)
            return scrubber.tokenize_and_store(text)
        finally:
            vault.clear()

    def rehydrate(self, scrubbed_text: str, vault_map: Dict[str, str] | None = None) -> str:
        """Restores synthetic tokens with their original real entities."""
        restored = scrubbed_text
        mapping = vault_map if vault_map is not None else self.vault.snapshot()
        for token, real_entity in mapping.items():
            if token in restored:
                restored = restored.replace(token, real_entity)
        return restored
