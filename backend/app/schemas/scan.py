from typing import List, Optional
from pydantic import BaseModel

class ServiceModel(BaseModel):
    name: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    extrainfo: Optional[str] = None

class PortModel(BaseModel):
    port: int
    protocol: str
    state: str
    service: Optional[ServiceModel] = None

class HostModel(BaseModel):
    address: str
    hostname: Optional[str] = None
    ports: List[PortModel] = []

class ScanResult(BaseModel):
    hosts: List[HostModel] = []



