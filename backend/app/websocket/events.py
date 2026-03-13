import socketio

# Shared Socket.IO server instance — imported by main.py
sio = socketio.AsyncServer(async_mode="asgi", cors_allowed_origins="*")


@sio.event
async def connect(sid, environ):
    print(f"[WS] Client connected: {sid}")


@sio.event
async def disconnect(sid):
    print(f"[WS] Client disconnected: {sid}")


async def emit_new_alert(alert_data: dict):
    """Called when a new alert is created — broadcasts to all connected clients."""
    await sio.emit("new_alert", alert_data)


async def emit_scan_started(scan_data: dict):
    """Called when a scan starts."""
    await sio.emit("scan_started", scan_data)


async def emit_asset_discovered(asset_data: dict):
    """Called when scanner discovers or updates an asset."""
    await sio.emit("asset_discovered", asset_data)


async def emit_scan_complete(scan_results: dict):
    """Called when a scan finishes — tells frontend to refresh assets + vulns."""
    await sio.emit("scan_complete", scan_results)


async def emit_risk_update(asset_data: dict):
    """Called when an asset's risk score changes."""
    await sio.emit("risk_update", asset_data)
#     await sio.emit("scan_complete", scan_results)
