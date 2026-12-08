import json
import config

def load_suricata_logs() -> list[dict]:
    """Загружает логи Suricata из файла построчно в формате JSON"""
    events = []
    try:
        with open(config.SURICATA_LOG, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    events.append(json.loads(line))
    except FileNotFoundError:
        print(f"[!] файл логов не найден: {config.SURICATA_LOG}")
    return events