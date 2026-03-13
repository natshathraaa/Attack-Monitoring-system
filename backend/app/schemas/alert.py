from pydantic import BaseModel
from datetime import datetime


class AlertBase(BaseModel):
    message: str
    type: str  # critical, warning, info


class AlertCreate(AlertBase):
    pass


class AlertResponse(AlertBase):
    id: int
    acknowledged: bool
    created_at: datetime | None = None

    model_config = {"from_attributes": True}
