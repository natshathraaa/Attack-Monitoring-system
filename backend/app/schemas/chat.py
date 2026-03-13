from pydantic import BaseModel


class ChatRequest(BaseModel):
    message: str


class ChatResponse(BaseModel):
    response: str
    source: str = "keyword"  # "keyword" or "ai" (Phase 3)
