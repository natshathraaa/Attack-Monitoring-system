from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from .routers import threat_heatmap


app = FastAPI(
    title="Attack Lens API",
    description="Attack Lens Real-Time Threat Stream API",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:5174", "http://localhost:5175"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(threat_heatmap.router, prefix="/api/threat-heatmap", tags=["Threat Heatmap"])


@app.get("/", tags=["Health"])
async def health_check():
    return {"status": "online", "service": "Attack Lens Threat Stream", "version": "2.0.0"}


# Backward-compatible alias for existing run command styles.
socket_app = app
