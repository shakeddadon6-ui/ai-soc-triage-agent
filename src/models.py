"""Pydantic data models shared across ingestion, threat intel, and triage."""

from typing import Literal

from pydantic import BaseModel, Field


class RawSecurityLog(BaseModel):
    """Normalized security event passed into enrichment and triage."""

    event_id: str
    timestamp: str
    source_ip: str
    destination_host: str
    user: str
    event_type: str
    raw_message: str
    failed_attempts: int = Field(default=0, ge=0)


class ThreatIntelReport(BaseModel):
    """IP reputation summary returned by AbuseIPDB or offline demo data."""

    ip_address: str
    abuse_confidence_score: int = Field(ge=0, le=100)
    country_code: str
    isp: str
    total_reports: int = Field(ge=0)


class TriageResult(BaseModel):
    """Structured triage verdict produced by Gemini or the demo heuristic."""

    event_id: str
    severity: Literal["Low", "Medium", "High", "Critical"]
    verdict: Literal["True Positive", "False Positive", "Suspicious"]
    mitre_tactic: str = Field(description="e.g., Credential Access, Execution")
    mitre_technique_id: str = Field(description="e.g., T1110, T1059.001")
    mitre_technique_name: str
    summary: str = Field(description="Concise analyst explanation of what happened")
    recommended_action: str = Field(description="Actionable containment step")
    confidence_score: int = Field(ge=0, le=100)
