import requests
import config

def _send_telegram(message: str) -> bool:
    if config.MOCK_MODE or not config.TELEGRAM_BOT_TOKEN or not config.TELEGRAM_CHAT_ID:
        print(f"[MOCK TELEGRAM] {message}")
        return True
    try:
        url = f"https://api.telegram.org/bot{config.TELEGRAM_BOT_TOKEN}/sendMessage"
        r = requests.post(url, json={"chat_id": config.TELEGRAM_CHAT_ID, "text": message}, timeout=10)
        return r.status_code == 200
    except Exception:
        return False

def respond_risk_based(risk_data: dict) -> list[dict]:
    """Реагирование в зависимости от уровня риска"""
    actions = []
    
    for threat in risk_data.get("threats", []):
        ip = threat["ip"]
        level = threat["level"]
        score = threat["score"]
        
        if level == "Критический":
            action = {"action": "block_and_notify", "ip": ip, "reason": f"Критический риск ({score})", "status": "simulated"}
            print(f"[BLOCK] КРИТИЧЕСКИЙ РИСК: {ip} (блокировка + уведомление)")
            _send_telegram(f"КРИТИЧЕСКАЯ УГРОЗА: {ip} заблокирован! Риск: {score}")
        elif level == "Высокий":
            action = {"action": "notify", "ip": ip, "reason": f"Высокий риск ({score})", "status": "notified"}
            print(f"[WARN] ВЫСОКИЙ РИСК: {ip} (только уведомление)")
            _send_telegram(f"ВНИМАНИЕ: Высокий риск для {ip}. Риск: {score}")
        elif level == "Средний":
            action = {"action": "log", "ip": ip, "reason": f"Средний риск ({score})", "status": "logged"}
            print(f"[LOG] СРЕДНИЙ РИСК: {ip} (записан в журнал)")
        else:
            action = {"action": "log", "ip": ip, "reason": f"Низкий риск ({score})", "status": "logged"}
            print(f"[LOG] Низкий риск: {ip} (записан в журнал)")
            
        actions.append(action)
        
    return actions