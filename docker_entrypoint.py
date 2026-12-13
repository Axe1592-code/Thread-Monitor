import threading
import uvicorn
from web_dashboard import app
import main
import config
import time

def start_web_server():
    """Запускает веб-сервер в фоновом потоке (daemon)"""
    uvicorn.run(app, host="0.0.0.0", port=9000, log_level="critical")

if __name__ == "__main__":
    print("THREAT MONITOR DOCKER LAUNCHER")

    config.MOCK_MODE = True
    import os
    os.environ["MOCK_MODE"] = "true"

    web_thread = threading.Thread(target=start_web_server, daemon=True)
    web_thread.start()
    time.sleep(1) 

    try:
        main.main_menu()
    except KeyboardInterrupt:
        print("\n[!] Завершение работы...")