import random
import requests
import config

def _mock_alienvault_response(ip: str) -> dict:
    """Генерирует имитацию ответа от API AlienVault OTX"""
    random.seed(ip)
    return {
        "pulse_info": {
            "count": random.randint(0, 10),
            "pulses": [{"name": "Malware C2 Campaign", "tags": ["malware", "c2"]}] if random.random() > 0.5 else []
        }
    }

def check_ip_alienvault(ip: str) -> dict:
    """Проверяет репутацию IP через AlienVault OTX"""
    if config.MOCK_MODE or not config.ALIENVAULT_API_KEY:
        return _mock_alienvault_response(ip)

    url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
    headers = {"X-OTX-API-KEY": config.ALIENVAULT_API_KEY}
    
    try:
        r = requests.get(url, headers=headers, timeout=10)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        return {"error": str(e)}