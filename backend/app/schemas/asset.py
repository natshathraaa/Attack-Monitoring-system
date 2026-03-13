from pydantic import BaseModel
from datetime import datetime


class AssetBase(BaseModel):
    name: str
    type: str
    ip: str
    risk: float = 0.0
    status: str = "Active"
    discovery_source: str = "manual"


class AssetCreate(AssetBase):
    pass


class AssetUpdate(BaseModel):
    risk: float | None = None
    status: str | None = None
    discovery_source: str | None = None


class AssetResponse(AssetBase):
    id: int
    discovered_at: datetime | None = None
    last_scanned: datetime | None = None
    last_seen_at: datetime | None = None

    model_config = {"from_attributes": True}
