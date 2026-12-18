import random
import requests
import config
import time

def _mock_abuseipdb_response(ip: str) -> dict:
    """Генерирует имитацию ответа от API AbuseIPDB"""
    random.seed(ip)
    return {
        "data": {
            "ipAddress": ip,
            "abuseConfidenceScore": random.randint(0, 100),
            "countryCode": random.choice(["US", "RU", "CN", "DE", "NL"]),
            "totalReports": random.randint(0, 50),
            "isWhitelisted": False
        }
    }

def check_ip_abuseipdb(ip: str) -> dict:
    """Проверяет репутацию IP через AbuseIPDB"""
    if config.MOCK_MODE or not config.ABUSEIPDB_API_KEY:
        return _mock_abuseipdb_response(ip)

    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {
        "Accept": "application/json",
        "Key": config.ABUSEIPDB_API_KEY
    }
    try:
        r = requests.get(url, headers=headers, timeout=10)
        if r.status_code == 429:
            print("[!] Превышен лимит запросов (429). Ждём 60 секунд...")
            time.sleep(60)
            r = requests.get(url, headers=headers, timeout=10)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        return {"error": str(e)}