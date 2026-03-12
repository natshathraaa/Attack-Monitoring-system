from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy import text
from sqlalchemy.orm import DeclarativeBase
from .config import get_settings

settings = get_settings()

engine = create_async_engine(settings.DATABASE_URL, echo=False)
async_session = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


async def _ensure_sqlite_schema() -> None:
    """Backfill/add columns without destroying seeded data."""
    if not settings.DATABASE_URL.startswith("sqlite"):
        return

    async with engine.begin() as conn:
        # Ensure scan session table exists for background scan tracking.
        await conn.execute(text(
            """
            CREATE TABLE IF NOT EXISTS scan_sessions (
                id INTEGER PRIMARY KEY,
                target VARCHAR(255) NOT NULL,
                status VARCHAR(20) DEFAULT 'running',
                discovery_source VARCHAR(20) DEFAULT 'nmap',
                started_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                completed_at DATETIME,
                hosts_scanned INTEGER DEFAULT 0,
                new_assets INTEGER DEFAULT 0,
                new_vulnerabilities INTEGER DEFAULT 0,
                error_message VARCHAR(500)
            )
            """
        ))

        assets_cols = {row[1] for row in (await conn.execute(text("PRAGMA table_info(assets)"))).fetchall()}
        if "discovery_source" not in assets_cols:
            await conn.execute(text("ALTER TABLE assets ADD COLUMN discovery_source VARCHAR(20) DEFAULT 'manual'"))
        if "last_seen_at" not in assets_cols:
            await conn.execute(text("ALTER TABLE assets ADD COLUMN last_seen_at DATETIME"))

        vuln_cols = {row[1] for row in (await conn.execute(text("PRAGMA table_info(vulnerabilities)"))).fetchall()}
        if "zap_alert_ref" not in vuln_cols:
            await conn.execute(text("ALTER TABLE vulnerabilities ADD COLUMN zap_alert_ref VARCHAR(100)"))
        if "cvss_score" not in vuln_cols:
            await conn.execute(text("ALTER TABLE vulnerabilities ADD COLUMN cvss_score FLOAT"))
        if "discovery_source" not in vuln_cols:
            await conn.execute(text("ALTER TABLE vulnerabilities ADD COLUMN discovery_source VARCHAR(20) DEFAULT 'manual'"))
        if "scan_session_id" not in vuln_cols:
            await conn.execute(text("ALTER TABLE vulnerabilities ADD COLUMN scan_session_id INTEGER"))

        session_cols = {row[1] for row in (await conn.execute(text("PRAGMA table_info(scan_sessions)"))).fetchall()}
        if "scan_type" not in session_cols:
            await conn.execute(text("ALTER TABLE scan_sessions ADD COLUMN scan_type VARCHAR(20) DEFAULT 'nmap'"))
        if "approval_id" not in session_cols:
            await conn.execute(text("ALTER TABLE scan_sessions ADD COLUMN approval_id VARCHAR(100)"))

        # Mark existing seeded demo rows as demo source.
        await conn.execute(text(
            "UPDATE assets SET discovery_source='demo' WHERE name LIKE '%.demo.local'"
        ))
        await conn.execute(text(
            "UPDATE vulnerabilities SET discovery_source='demo' WHERE asset_name LIKE '%.demo.local'"
        ))


async def get_db():
    async with async_session() as session:
        try:
            yield session
        finally:
            await session.close()


async def init_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    await _ensure_sqlite_schema()
