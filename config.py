import os
from dotenv import load_dotenv

ENV_FILE = ".env"
load_dotenv(ENV_FILE, override=True)

def get_config(key, default=""):
    """Возвращает значение переменной окружения по ключу"""
    return os.getenv(key, default)

def set_config(key, value):
    """Обновляет или создает переменную в файле env и в текущей сессии"""
    if not os.path.exists(ENV_FILE):
        open(ENV_FILE, 'w').close()
    
    lines = []
    with open(ENV_FILE, 'r', encoding='utf-8') as f:
        lines = f.readlines()
    
    found = False
    new_lines = []
    for line in lines:
        if line.strip().startswith(key + "="):
            new_lines.append(f"{key}={value}\n")
            found = True
        else:
            new_lines.append(line)
            
    if not found:
        new_lines.append(f"{key}={value}\n")
        
    with open(ENV_FILE, 'w', encoding='utf-8') as f:
        f.writelines(new_lines)
    
    os.environ[key] = str(value)

MOCK_MODE = get_config("MOCK_MODE", "true").lower() == "true"
VIRUSTOTAL_API_KEY = get_config("VIRUSTOTAL_API_KEY", "")
VULNERS_API_KEY = get_config("VULNERS_API_KEY", "")
TELEGRAM_BOT_TOKEN = get_config("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = get_config("TELEGRAM_CHAT_ID", "")
ABUSEIPDB_API_KEY = get_config("ABUSEIPDB_API_KEY", "")
ALIENVAULT_API_KEY = get_config("ALIENVAULT_API_KEY", "")
OUTPUT_DIR = "output"
DATA_DIR = "data"
SURICATA_LOG = os.path.join(DATA_DIR, "suricata.log")
CVSS_THRESHOLD = 7.0
DNS_THRESHOLD = 50
REPORT_FORMAT = "all"