import httpx
import asyncio

async def test_zap_by_ip():
    ips_to_try = [
        "http://172.18.0.2:8090/JSON/core/view/version",
        "http://127.0.0.1:8091/JSON/core/view/version",
        "http://host.docker.internal:8091/JSON/core/view/version",
        "http://docker.host.internal:8091/JSON/core/view/version",
    ]
    
    async with httpx.AsyncClient(timeout=5, verify=False) as client:
        for url in ips_to_try:
            try:
                response = await client.get(url, follow_redirects=True)
                print(f"✓ {url}: Status {response.status_code}")
                if response.status_code == 200:
                    print(f"  Response: {response.text[:200]}")
                    break
            except Exception as e:
                print(f"✗ {url}: {type(e).__name__}: {str(e)[:60]}")

asyncio.run(test_zap_by_ip())
