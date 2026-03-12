from pydantic_settings import BaseSettings
from functools import lru_cache


class Settings(BaseSettings):
    DATABASE_URL: str = "sqlite+aiosqlite:///./attacklens.db"
    JWT_SECRET: str = "change-me-to-a-random-secret-key"
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRY_MINUTES: int = 60

    # Phase 3 - AI Chat
    OPENAI_API_KEY: str = ""
    GROQ_API_KEY: str = ""

    # Phase 3 - Scanning
    SHODAN_API_KEY: str = ""
    DEMO_VISIBLE: bool = False
    ENFORCE_SCAN_ALLOWLIST: bool = False
    SCAN_ALLOWED_TARGETS: str = ""

    # OWASP ZAP
    ZAP_ENABLED: bool = False
    ZAP_API_URL: str = "http://localhost:8091"
    ZAP_API_KEY: str = ""

    # Threat stream source
    THREAT_STREAM_SOURCE: str = "simulated"  # simulated | falco
    THREAT_STREAM_FALLBACK_TO_SIMULATED: bool = True

    # Falco ingest settings
    FALCO_USE_DOCKER_LOGS: bool = True
    FALCO_DOCKER_CONTAINER: str = "attacklens-falco"
    FALCO_LOG_FILE: str = ""
    FALCO_NETWORK_ONLY: bool = True
    FALCO_MIN_PRIORITY: str = "warning"  # emergency|alert|critical|error|warning|notice|informational|debug

    model_config = {"env_file": ".env", "env_file_encoding": "utf-8"}


@lru_cache
def get_settings() -> Settings:
    return Settings()
