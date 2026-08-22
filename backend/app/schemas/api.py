from pydantic import BaseModel, ConfigDict
from typing import List, Optional
from datetime import datetime

class HealthResponse(BaseModel):
    status: str
    service: str

class ScanRequest(BaseModel):
    target: str
    scan_profile: str
    authorize: bool

class ServiceResponse(BaseModel):
    name: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    extrainfo: Optional[str] = None
    model_config = ConfigDict(from_attributes=True)

class PortResponse(BaseModel):
    port: int
    protocol: str
    state: str
    service: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    extrainfo: Optional[str] = None
    model_config = ConfigDict(from_attributes=True)

class HostResponse(BaseModel):
    address: str
    hostname: Optional[str] = None
    ports: List[PortResponse] = []
    model_config = ConfigDict(from_attributes=True)

class ScanResponse(BaseModel):
    id: str
    target: str
    scan_profile: str
    status: str
    started_at: datetime
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None
    hosts: List[HostResponse] = []
    model_config = ConfigDict(from_attributes=True)

class ScanSummaryResponse(BaseModel):
    id: str
    target: str
    scan_profile: str
    status: str
    started_at: datetime
    completed_at: Optional[datetime] = None
    model_config = ConfigDict(from_attributes=True)

class FindingResponse(BaseModel):
    id: int
    title: str
    description: str
    severity: str
    evidence: str
    recommendation: str
    model_config = ConfigDict(from_attributes=True)

