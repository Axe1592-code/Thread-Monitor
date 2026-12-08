import requests
import config

def _send_telegram(message: str) -> bool:
    """Отправляет уведомление в Telegram или имитирует отправку"""
    if config.MOCK_MODE or not config.TELEGRAM_BOT_TOKEN or not config.TELEGRAM_CHAT_ID:
        print(f"[MOCK TELEGRAM] {message}")
        return True
    try:
        url = f"https://api.telegram.org/bot{config.TELEGRAM_BOT_TOKEN}/sendMessage"
        r = requests.post(url, json={"chat_id": config.TELEGRAM_CHAT_ID, "text": message}, timeout=10)
        return r.status_code == 200
    except Exception:
        return False

def respond(suricata_result: dict, virustotal_result: dict) -> list[dict]:
    """Имитирует блокировку опасных IP и отправляет уведомления"""
    actions = []

    for ip in suricata_result.get("suspicious_ips", []):
        action = {
            "action": "block_ip",
            "ip": ip,
            "reason": "suspicious activity in Suricata logs",
            "status": "simulated",
        }
        actions.append(action)
        print(f"[BLOCK] имитация блокировки IP: {ip}")

    for entry in virustotal_result.get("malicious_ips", []):
        ip = entry["ip"]
        if not any(a["ip"] == ip for a in actions):
            action = {
                "action": "block_ip",
                "ip": ip,
                "reason": f"VirusTotal: {entry['malicious']} detections",
                "status": "simulated",
            }
            actions.append(action)
            print(f"[BLOCK] имитация блокировки IP: {ip} (VT: {entry['malicious']})")

    if actions:
        message = f"Threat Monitor: обнаружено {len(actions)} угроз\n"
        for a in actions[:5]:
            message += f"• {a['ip']} — {a['reason']}\n"
        _send_telegram(message)

    return actions