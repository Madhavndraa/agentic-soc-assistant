import re
from typing import Any, List, Optional, Dict
from pydantic import BaseModel, Field, field_validator

# PRIORITY 5: IP validation regex
IPV4_PATTERN = re.compile(
    r'^((25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(25[0-5]|2[0-4]\d|[01]?\d\d?)$'
)
IPV6_PATTERN = re.compile(r'^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$')
USERNAME_PATTERN = re.compile(r'^[a-zA-Z0-9._-]{1,64}$')

class ChatRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=1000)
    conversation_id: Optional[str] = None
    export_format: Optional[str] = None

class ChatResponse(BaseModel):
    status: str
    intent: Optional[str] = None
    tools_used: List[str] = []
    data: Optional[Dict[str, Any] | List[Any]] = None
    summary: str = ""
    limitations: List[str] = []
    mitre_mapping: Optional[Dict[str, Any]] = None

class LoginRequest(BaseModel):
    username: str
    password: str

    @field_validator("username")
    @classmethod
    def validate_username(cls, v: str) -> str:
        if not USERNAME_PATTERN.match(v):
            raise ValueError("Username must be alphanumeric/underscore/dot/hyphen, max 64 chars")
        return v

class TokenResponse(BaseModel):
    access_token: str
    token_type: str

class UserCreate(BaseModel):
    username: str
    password: str = Field(..., min_length=8)

    @field_validator("username")
    @classmethod
    def validate_username(cls, v: str) -> str:
        if not USERNAME_PATTERN.match(v):
            raise ValueError("Invalid username format. Must be alphanumeric/underscore/dot/hyphen, max 64 chars")
        return v

class ToolParameters(BaseModel):
    ip_address: Optional[str] = None
    limit: int = Field(default=5, ge=1, le=100)
    protocol: Optional[str] = None
    username: Optional[str] = None
    dataset: Optional[str] = None
    time_start: Optional[str] = None
    time_end: Optional[str] = None
    event_type: Optional[str] = None
    hash_value: Optional[str] = None
    filename: Optional[str] = None
    domain: Optional[str] = None

    @field_validator("ip_address")
    @classmethod
    def validate_ip(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        if not (IPV4_PATTERN.match(v) or IPV6_PATTERN.match(v)):
            raise ValueError(f"Invalid IP address format: {v}")
        return v
