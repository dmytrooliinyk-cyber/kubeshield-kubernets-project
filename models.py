from typing import Literal
from pydantic import BaseModel, Field

Severity = Literal[
    "low",
    "medium",
    "high",
    "critical"
]

IncidentStatus = Literal[
    "open",
    "investigating",
    "resolved"
]

class IncidentCreate(BaseModel):

    title: str = Field(
        min_length=1,
        max_length=200
    )
    description: str = Field(
        min_length=1,
        max_length=5000
    )

    severity: Severity
    source: str = Field(
        min_length=1,
        max_length=100
    )

class IncidentUpdate(BaseModel):

    status: IncidentStatus