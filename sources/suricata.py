import json
import config

def load_suricata_logs() -> list[dict]:
    """Загружает логи Suricata в зависимости от режима (тест или бой)"""
    if config.MOCK_MODE:
        log_path = "data/suricata_test.log"
    else:
        log_path = "data/suricata.log"
        
    events = []
    try:
        with open(log_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        events.append(json.loads(line))
                    except json.JSONDecodeError:
                        print(f"[!] Пропущена битая строка: {line[:60]}...")
    except FileNotFoundError:
        print(f"[!] файл логов не найден: {log_path}")
    return events