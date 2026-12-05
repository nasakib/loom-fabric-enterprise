"""
Compliance Policy Engine (`loom_enterprise/policy/engine.py`).

Resolves active scrubbing rule packs (`standard`, `hipaa`, `pci`, `strict`)
and enforces Ed25519 licensing for regulated enterprise profiles.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from loom_enterprise.licensing.license_gate import LicenseError, verify_license_file
from loom_enterprise.privacy.scrubber import (
    HIPAA_EXTRA_PATTERNS,
    PCI_EXTRA_PATTERNS,
    STANDARD_PII_PATTERNS,
)

POLICY_DEFINITIONS: Dict[str, Dict[str, Any]] = {
    "standard": {
        "tier": "free",
        "required_feature": None,
        "description": "Default PII & credential scrubbing (PEM, API keys, JWT, email, SSN, Luhn card, IPv4, ETH wallet).",
        "patterns": dict(STANDARD_PII_PATTERNS),
        "strict_fail_closed": False,
    },
    "hipaa": {
        "tier": "enterprise",
        "required_feature": "enterprise_compliance",
        "description": "Healthcare PHI compliance pack (standard + MRN, DOB, phone numbers).",
        "patterns": {**STANDARD_PII_PATTERNS, **HIPAA_EXTRA_PATTERNS},
        "strict_fail_closed": False,
    },
    "pci": {
        "tier": "enterprise",
        "required_feature": "enterprise_compliance",
        "description": "Payment card compliance pack (standard + IBAN, CVV/CVC).",
        "patterns": {**STANDARD_PII_PATTERNS, **PCI_EXTRA_PATTERNS},
        "strict_fail_closed": False,
    },
    "strict": {
        "tier": "enterprise",
        "required_feature": "enterprise_compliance",
        "description": "Full regulated pack (standard + HIPAA + PCI) with fail-closed outbound guard on residual secrets.",
        "patterns": {**STANDARD_PII_PATTERNS, **HIPAA_EXTRA_PATTERNS, **PCI_EXTRA_PATTERNS},
        "strict_fail_closed": True,
    },
}


class PolicyLicenseRequiredError(PermissionError):
    """Raised when an enterprise compliance profile is requested without a valid commercial license."""

    def __init__(self, profile: str, required_feature: str, detail: str):
        self.profile = profile
        self.required_feature = required_feature
        self.detail = detail
        super().__init__(detail)


@dataclass
class PolicyContext:
    """Resolved runtime scrubbing policy and license provenance."""

    profile: str
    tier: str
    patterns: Dict[str, str]
    license_org: str
    licensed: bool
    mode: str
    strict_fail_closed: bool = False


def resolve_policy(profile_name: Optional[str] = None, license_path: Optional[str] = None) -> PolicyContext:
    """Validates and resolves a compliance profile, enforcing Ed25519 licensing for paid packs."""
    name = (profile_name or "standard").strip().lower()
    if name not in POLICY_DEFINITIONS:
        raise ValueError(f"Unknown policy profile '{name}'. Allowed: {', '.join(sorted(POLICY_DEFINITIONS))}.")

    spec = POLICY_DEFINITIONS[name]
    required_feature = spec["required_feature"]

    if required_feature is None:
        license_org = "evaluation"
        licensed = False
        mode = "EVALUATION_FREE"
        try:
            payload = verify_license_file(license_path, expected_product="torque-gateway-pro")
            license_org = str(payload.get("org", "commercial"))
            licensed = True
            mode = "COMMERCIAL_ENTERPRISE"
        except LicenseError:
            pass
        return PolicyContext(
            profile=name,
            tier=spec["tier"],
            patterns=dict(spec["patterns"]),
            license_org=license_org,
            licensed=licensed,
            mode=mode,
            strict_fail_closed=bool(spec["strict_fail_closed"]),
        )

    try:
        payload = verify_license_file(
            license_path,
            expected_product="torque-gateway-pro",
            required_feature=required_feature,
        )
    except LicenseError as exc:
        raise PolicyLicenseRequiredError(name, required_feature, str(exc)) from exc

    return PolicyContext(
        profile=name,
        tier=spec["tier"],
        patterns=dict(spec["patterns"]),
        license_org=str(payload.get("org", "commercial")),
        licensed=True,
        mode="COMMERCIAL_ENTERPRISE",
        strict_fail_closed=bool(spec["strict_fail_closed"]),
    )


def list_profiles(license_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Lists all available policy profiles along with live unlock status."""
    profiles: List[Dict[str, Any]] = []
    for name, spec in POLICY_DEFINITIONS.items():
        req_feat = spec["required_feature"]
        if req_feat is None:
            unlocked = True
        else:
            try:
                verify_license_file(
                    license_path,
                    expected_product="torque-gateway-pro",
                    required_feature=req_feat,
                )
                unlocked = True
            except LicenseError:
                unlocked = False
        profiles.append({
            "profile": name,
            "tier": spec["tier"],
            "required_feature": req_feat,
            "unlocked": unlocked,
            "description": spec["description"],
            "pattern_tags": list(spec["patterns"].keys()),
        })
    return profiles
