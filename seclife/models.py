"""Domain models for seclife."""

from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional

from pydantic import BaseModel, Field

SCHEMA_VERSION = "1.0.0"


class Severity(str, Enum):
    """Severity levels for findings."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SecretType(str, Enum):
    """Classification of secret types."""

    API_KEY = "api_key"
    PASSWORD = "password"
    CERTIFICATE = "certificate"
    TOKEN = "token"
    SSH_KEY = "ssh_key"
    OTHER = "other"


class Evidence(BaseModel):
    """A piece of evidence supporting a finding."""

    schema_version: str = Field(default=SCHEMA_VERSION, alias="schemaVersion")
    source: str = Field(..., description="Where the evidence was collected from.")
    collected_at: datetime = Field(
        default_factory=datetime.utcnow,
        description="Timestamp when the evidence was collected.",
    )
    detail: str = Field(..., description="Human-readable description of the evidence.")

    class Config:
        populate_by_name = True


class Recommendation(BaseModel):
    """An actionable recommendation tied to a finding."""

    schema_version: str = Field(default=SCHEMA_VERSION, alias="schemaVersion")
    title: str = Field(..., description="Short title of the recommendation.")
    description: str = Field(
        ..., description="Detailed description of the recommended action."
    )
    priority: Severity = Field(
        default=Severity.MEDIUM, description="Priority of the recommendation."
    )

    class Config:
        populate_by_name = True


class Finding(BaseModel):
    """A security finding related to a secret."""

    schema_version: str = Field(default=SCHEMA_VERSION, alias="schemaVersion")
    rule_id: Optional[str] = None
    title: str = Field(..., description="Short title of the finding.")
    description: str = Field(..., description="Detailed description of the finding.")
    severity: Severity = Field(
        default=Severity.MEDIUM, description="Severity of the finding."
    )
    confidence: int = Field(
        default=50, ge=0, le=100, description="Confidence score 0-100."
    )
    reasoning: Optional[str] = Field(
        default=None, description="Short explanation of why this finding was raised."
    )
    secret_name: Optional[str] = None
    secret_location: Optional[str] = None
    evidence: List[Evidence] = Field(
        default_factory=list, description="Supporting evidence."
    )
    recommendations: List[Recommendation] = Field(
        default_factory=list, description="Recommendations to remediate the finding."
    )

    class Config:
        populate_by_name = True


class AwsMetadata(BaseModel):
    schema_version: str = Field(default=SCHEMA_VERSION, alias="schemaVersion")
    arn: str
    service: str
    kms_key_id: Optional[str] = None
    rotation_enabled: bool = False
    resource_policy: Optional[str] = None

    class Config:
        populate_by_name = True


class GitHubMetadata(BaseModel):
    schema_version: str = Field(default=SCHEMA_VERSION, alias="schemaVersion")
    org: str
    repo: Optional[str] = None
    environment: Optional[str] = None
    secret_name: str
    visibility: Optional[str] = None
    selected_repos_count: Optional[int] = None
    updated_at: Optional[datetime] = None

    class Config:
        populate_by_name = True


class InventoryItem(BaseModel):
    """Represents a single secret in the inventory."""

    schema_version: str = Field(default=SCHEMA_VERSION, alias="schemaVersion")
    name: str = Field(..., description="Logical name of the secret.")
    secret_type: SecretType = Field(
        default=SecretType.OTHER, description="Classification of the secret."
    )
    location: str = Field(..., description="Where the secret is stored or referenced.")
    owner: Optional[str] = Field(
        default=None, description="Team or individual owning the secret."
    )
    created_at: Optional[datetime] = Field(
        default=None, description="When the secret was created."
    )
    expires_at: Optional[datetime] = Field(
        default=None, description="When the secret expires."
    )
    findings: List[Finding] = Field(
        default_factory=list, description="Findings associated with this secret."
    )
    provider: Optional[str] = None
    region: Optional[str] = None
    description: Optional[str] = None
    tags: Dict[str, str] = Field(default_factory=dict)
    last_changed_at: Optional[datetime] = None
    last_accessed: Optional[datetime] = None
    access_principals: List[str] = Field(default_factory=list)
    referenced_in_workflows: bool = False
    workflow_files: List[str] = Field(default_factory=list)
    aws_metadata: Optional[AwsMetadata] = None
    github_metadata: Optional[GitHubMetadata] = None

    class Config:
        populate_by_name = True
