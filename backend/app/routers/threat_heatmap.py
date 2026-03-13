from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from ..services.ebpf_collector import eBPFCollector
import asyncio

router = APIRouter()


class HeatmapConnectionManager:
    """Manages WebSocket subscribers for the unified threat event stream."""
    
    def __init__(self):
        self.active_connections: list[WebSocket] = []
        self.collector = None
        self.stream_task = None
    
    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        print(f"✅ Client connected. Total clients: {len(self.active_connections)}")
    
    async def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
        print(f"❌ Client disconnected. Total clients: {len(self.active_connections)}")
    
    async def broadcast(self, message: dict):
        """Send threat data to all connected clients"""
        disconnected = []
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception as e:
                print(f"Send error: {e}")
                disconnected.append(connection)
        
        # Remove disconnected clients
        for conn in disconnected:
            await self.disconnect(conn)
    
    async def start_stream(self):
        """Start a single shared event stream for all clients"""
        if self.stream_task is not None:
            return  # Already streaming
        
        async def stream_worker():
            collector = eBPFCollector()
            print("🚀 Starting threat event stream...")
            try:
                async for threat_event in collector.stream_events():
                    if self.active_connections:
                        await self.broadcast(threat_event)
                    await asyncio.sleep(0.01)  # Small delay to prevent CPU spinning
            except Exception as e:
                print(f"Stream error: {e}")
        
        self.stream_task = asyncio.create_task(stream_worker())


# Global connection manager
heatmap_manager = HeatmapConnectionManager()


@router.get("/health", tags=["Threat Heatmap"])
async def heatmap_health():
    """Minimal health endpoint for threat stream service."""
    return {
        "status": "online",
        "service": "threat-heatmap",
        "connected_clients": len(heatmap_manager.active_connections),
        "streaming": heatmap_manager.stream_task is not None
    }


@router.websocket("/ws/heatmap")
async def websocket_heatmap(websocket: WebSocket):
    """Unified real-time threat event stream endpoint."""
    await heatmap_manager.connect(websocket)
    
    # Start shared stream if not already started
    if heatmap_manager.stream_task is None:
        await heatmap_manager.start_stream()
    
    try:
        # Keep connection alive by listening for disconnect signal
        # Each receive_text() has a timeout to prevent hanging
        while True:
            try:
                # Try to receive with timeout, but don't block forever
                data = await asyncio.wait_for(websocket.receive_text(), timeout=30.0)
                # Just ignore any data from client, streaming happens in stream_worker
            except asyncio.TimeoutError:
                # Timeout is normal - connection still alive, keep going
                continue
    except WebSocketDisconnect:
        await heatmap_manager.disconnect(websocket)
    except Exception as e:
        print(f"WebSocket error: {e}")
        await heatmap_manager.disconnect(websocket)
