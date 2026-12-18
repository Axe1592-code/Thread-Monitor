import random
import requests
import config
import time

def _mock_virustotal_response(ip: str) -> dict:
    """Генерирует имитацию ответа от API VirusTotal для указанного IP"""
    random.seed(ip)
    malicious = random.randint(0, 15)
    suspicious = random.randint(0, 5)
    harmless = random.randint(50, 80)
    return {
        "data": {
            "id": ip,
            "type": "ip_address",
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": harmless,
                    "undetected": 10,
                },
                "country": random.choice(["US", "RU", "CN", "DE", "NL"]),
                "as_owner": random.choice(["DigitalOcean", "Hetzner", "OVH", "AWS"]),
            },
        }
    }

def check_ip_virustotal(ip: str) -> dict:
    """Проверяет репутацию IP через API VirusTotal или возвращает имитацию"""
    if config.MOCK_MODE or not config.VIRUSTOTAL_API_KEY:
        return _mock_virustotal_response(ip)

    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": config.VIRUSTOTAL_API_KEY}
    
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