from pydantic import BaseModel, Field
from typing import Literal

class RawSecurityLog(BaseModel):
    event_id: str
    timestamp: str
    source_ip: str
    destination_host: str
    user: str
    event_type: str
    raw_message: str
    failed_attempts: int = 0

class ThreatIntelReport(BaseModel):
    ip_address: str
    abuse_confidence_score: int = Field(ge=0, le=100)
    country_code: str
    isp: str
    total_reports: int

class TriageResult(BaseModel):
    event_id: str
    severity: Literal["Low", "Medium", "High", "Critical"]
    verdict: Literal["True Positive", "False Positive", "Suspicious"]
    mitre_tactic: str = Field(description="e.g., Credential Access, Execution")
    mitre_technique_id: str = Field(description="e.g., T1110, T1059.001")
    mitre_technique_name: str
    summary: str = Field(description="Concise analyst explanation of what happened")
    recommended_action: str = Field(description="Actionable containment step")
    confidence_score: int = Field(ge=0, le=100)