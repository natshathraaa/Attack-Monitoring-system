from pydantic import BaseModel


class MitreTechniqueResponse(BaseModel):
    id: str
    name: str
    tactic: str
    assets: list[str]
    severity: str


class MitreFrameworkResponse(BaseModel):
    tactics: list[str]
    techniques: list[MitreTechniqueResponse]
