"""Typed, deterministic foundations for the AEGIS threat-intelligence workspace.

This module handles technical and incident indicators, not private-person identity
resolution. The analyst API is local-prototype-only and protected by the AEGIS API key;
case records use the existing SQLCipher database boundary. Production use remains blocked
until the security gates in docs/SCAM_THREAT_INTELLIGENCE.md are satisfied.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from datetime import datetime, timezone
from enum import Enum
from typing import Optional
from urllib.parse import urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator


class CaseStatus(str, Enum):
    NEW = "new"
    TRIAGE = "triage"
    EVIDENCE_REVIEW = "evidence_review"
    ANALYSIS = "analysis"
    REPORT_DRAFT = "report_draft"
    REFERRED = "referred"
    CLOSED = "closed"


class Confidence(str, Enum):
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"
    CONFIRMED_TECHNICAL_FACT = "confirmed_technical_fact"


class IndicatorType(str, Enum):
    URL = "url"
    DOMAIN = "domain"
    IP = "ip"
    EMAIL = "email"
    PHONE = "phone"
    FILE_HASH = "file_hash"
    CERTIFICATE_FINGERPRINT = "certificate_fingerprint"
    CAMPAIGN_SIGNATURE = "campaign_signature"


class ThreatCase(BaseModel):
    model_config = ConfigDict(extra="forbid")
    case_id: str = Field(pattern=r"^TTD-[A-Z0-9]{8}$")
    title: str = Field(min_length=3, max_length=140)
    category: str = Field(min_length=2, max_length=60)
    summary: str = Field(default="", max_length=3000)
    status: CaseStatus = CaseStatus.NEW
    created_at: datetime
    confidence: Optional[Confidence] = None
    confidence_rationale: str = Field(default="", max_length=1200)

    @field_validator("created_at")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("created_at must include a timezone")
        return value.astimezone(timezone.utc)


class EvidenceRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")
    evidence_id: str = Field(pattern=r"^EVD-[A-Z0-9]{8}$")
    case_id: str = Field(pattern=r"^TTD-[A-Z0-9]{8}$")
    filename: str = Field(min_length=1, max_length=180)
    media_type: str = Field(min_length=3, max_length=120)
    byte_size: int = Field(ge=0, le=5 * 1024 * 1024)
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    collected_at: datetime
    source_description: str = Field(min_length=3, max_length=500)
    original_immutable: bool = True

    @field_validator("collected_at")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("collected_at must include a timezone")
        return value.astimezone(timezone.utc)


class ThreatIndicator(BaseModel):
    model_config = ConfigDict(extra="forbid")
    indicator_id: str = Field(pattern=r"^IOC-[A-Z0-9]{8}$")
    case_id: str = Field(pattern=r"^TTD-[A-Z0-9]{8}$")
    indicator_type: IndicatorType
    value: str = Field(min_length=3, max_length=2048)
    source_description: str = Field(min_length=3, max_length=500)
    observed_at: Optional[datetime] = None
    confidence: Confidence = Confidence.LOW
    analyst_reviewed: bool = False
    handling_note: str = Field(default="", max_length=500)

    @field_validator("observed_at")
    @classmethod
    def normalise_observed_at(cls, value: Optional[datetime]) -> Optional[datetime]:
        if value is None:
            return value
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("observed_at must include a timezone")
        return value.astimezone(timezone.utc)


class TimelineEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_id: str = Field(pattern=r"^EVT-[A-Z0-9]{8}$")
    case_id: str = Field(pattern=r"^TTD-[A-Z0-9]{8}$")
    occurred_at: datetime
    recorded_at: datetime
    description: str = Field(min_length=3, max_length=1200)
    evidence_ids: list[str] = Field(default_factory=list, max_length=50)
    source_status: str = Field(pattern=r"^(reported|observed|corroborated|unverified)$")

    @field_validator("occurred_at", "recorded_at")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timeline timestamps must include a timezone")
        return value.astimezone(timezone.utc)


def sha256_bytes(data: bytes) -> str:
    """Return the SHA-256 digest of the exact bytes supplied."""
    return hashlib.sha256(data).hexdigest()


def normalize_indicator(indicator_type: IndicatorType, value: str) -> str:
    """Conservative canonicalisation for exact technical matching only."""
    raw = value.strip()
    if not raw:
        raise ValueError("indicator value cannot be empty")

    if indicator_type == IndicatorType.IP:
        return str(ipaddress.ip_address(raw))

    if indicator_type == IndicatorType.URL:
        parsed = urlsplit(raw)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ValueError("URL must be an absolute HTTP(S) URL")
        if parsed.username or parsed.password:
            raise ValueError("URLs containing embedded credentials are not accepted")
        host = parsed.hostname.encode("idna").decode("ascii").lower()
        port = parsed.port
        netloc = host if port is None else f"{host}:{port}"
        path = parsed.path or "/"
        return urlunsplit((parsed.scheme.lower(), netloc, path, parsed.query, ""))

    if indicator_type == IndicatorType.DOMAIN:
        candidate = raw.rstrip(".").encode("idna").decode("ascii").lower()
        if len(candidate) > 253 or not re.fullmatch(
            r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))+",
            candidate,
        ):
            raise ValueError("domain must be a fully-qualified hostname")
        return candidate

    if indicator_type == IndicatorType.EMAIL:
        if raw.count("@") != 1:
            raise ValueError("email indicator must contain one @")
        local, domain = raw.rsplit("@", 1)
        if not local or not domain:
            raise ValueError("email indicator is incomplete")
        return f"{local}@{domain.rstrip('.').encode('idna').decode('ascii').lower()}"

    if indicator_type == IndicatorType.FILE_HASH:
        digest = raw.lower()
        if not re.fullmatch(r"(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128})", digest):
            raise ValueError("file hash must be a valid MD5, SHA-1, SHA-256 or SHA-512 hex digest")
        return digest

    if indicator_type == IndicatorType.CERTIFICATE_FINGERPRINT:
        fingerprint = re.sub(r"[^a-fA-F0-9]", "", raw).lower()
        if len(fingerprint) not in {40, 64, 96, 128}:
            raise ValueError("certificate fingerprint length is invalid")
        return fingerprint

    if indicator_type == IndicatorType.PHONE:
        # Keep country-code digits only; this is a reported indicator, not a person lookup.
        digits = re.sub(r"\D", "", raw)
        if len(digits) < 7 or len(digits) > 15:
            raise ValueError("phone indicator must contain 7 to 15 digits")
        return digits

    # Campaign signatures are case-folded exact-match tokens, not fuzzy identities.
    return " ".join(raw.casefold().split())


def exact_indicator_match(left: ThreatIndicator, right: ThreatIndicator) -> bool:
    """Return a candidate technical match; this is not attribution or proof."""
    if left.indicator_type != right.indicator_type:
        return False
    return normalize_indicator(left.indicator_type, left.value) == normalize_indicator(
        right.indicator_type, right.value
    )
