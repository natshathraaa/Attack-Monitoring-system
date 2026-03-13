from pydantic import BaseModel


class StatsResponse(BaseModel):
    totalAssets: int
    highRisk: int
    mediumRisk: int
    lowRisk: int


class RiskDistributionResponse(BaseModel):
    labels: list[str]
    data: list[int]
    colors: list[str]


class VulnerabilityTrendsResponse(BaseModel):
    labels: list[str]
    critical: list[int]
    high: list[int]
    medium: list[int]
    low: list[int]
