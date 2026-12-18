import random
import requests
import config
import time

def _mock_vulners_response(query: str) -> dict:
    """Генерирует имитацию ответа от API Vulners с реалистичными данными"""
    random.seed(query)
    vulns = []
    for i in range(random.randint(3, 8)):
        cvss = round(random.uniform(4.0, 9.8), 1)
        vulns.append({
            "id": f"CVE-2024-{random.randint(1000, 9999)}",
            "title": f"Vulnerability in {random.choice(['Apache', 'Nginx', 'OpenSSL', 'Log4j', 'Spring'])}",
            "cvss": {"score": cvss},
            "description": "Remote code execution vulnerability",
            "published": "2024-01-15",
        })
    return {"data": {"search": vulns}}

def search_vulners(query: str) -> dict:
    """Выполняет поиск уязвимостей через API Vulners или возвращает имитацию"""
    if config.MOCK_MODE or not config.VULNERS_API_KEY:
        return _mock_vulners_response(query)

    url = "https://vulners.com/api/v3/search/lucene/"
    headers = {"X-Api-Key": config.VULNERS_API_KEY}
    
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