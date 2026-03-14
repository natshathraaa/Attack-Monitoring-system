import httpx
import asyncio

async def test_zap():
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            response = await client.get("http://localhost:8091/JSON/core/view/version")
            print(f"✓ Status: {response.status_code}")
            print(f"✓ ZAP API Response: {response.text}")
            return True
    except Exception as e:
        print(f"✗ Error: {type(e).__name__}: {e}")
        return False

if __name__ == "__main__":
    result = asyncio.run(test_zap())
    exit(0 if result else 1)
