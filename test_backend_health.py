import httpx
import asyncio

async def test_backend():
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            # Test backend API
            response = await client.get("http://localhost:8000/health")
            print(f"✓ Backend /health: Status {response.status_code}")
            return response.status_code == 200
    except Exception as e:
        print(f"✗ Backend error: {type(e).__name__}: {str(e)[:80]}")
        return False

asyncio.run(test_backend())
