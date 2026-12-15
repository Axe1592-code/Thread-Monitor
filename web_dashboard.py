from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
import uvicorn
import os
import json
import config
import threading
from pathlib import Path
from ai_analyst import generate_custom_ip_summary
from database import search_ip_history

app = FastAPI(title="Threat Monitor Dashboard")
BASE_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=BASE_DIR / "templates")

@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    """Отображает главную страницу дашборда"""
    latest_report = None
    latest_filename = ""
    reports = [f for f in os.listdir(config.OUTPUT_DIR) if f.endswith(".json")]
    if reports:
        reports.sort(reverse=True)
        latest_filename = reports[0]
        latest_file = os.path.join(config.OUTPUT_DIR, latest_filename)
        with open(latest_file, "r", encoding="utf-8") as f:
            latest_report = json.load(f)
            
    return templates.TemplateResponse(
        request=request, name="dashboard.html", 
        context={"data": latest_report, "data_file": latest_filename}
    )

@app.get("/history", response_class=HTMLResponse)
async def history_page(request: Request, risk: str = "", page: int = 1):
    """Страница истории инцидентов с фильтром и пагинацией"""
    from database import get_history_paginated
    limit = 50
    offset = (page - 1) * limit
    
    history, total = get_history_paginated(limit=limit, offset=offset, risk_filter=risk)
    total_pages = (total + limit - 1) // limit
    
    return templates.TemplateResponse(
        request=request, name="history.html", 
        context={
            "history": history, 
            "total": total, 
            "selected_risk": risk,
            "current_page": page,
            "total_pages": total_pages
        }
    )

@app.get("/api/latest")
async def get_latest_report_timestamp():
    """Возвращает имя последнего файла отчета для авто-обновления"""
    reports = [f for f in os.listdir(config.OUTPUT_DIR) if f.endswith(".json")]
    if not reports:
        return {"latest": None}
    reports.sort(reverse=True)
    return {"latest": reports[0]}

@app.get("/agent", response_class=HTMLResponse)
async def agent_page(request: Request):
    """Страница AI-агента для ручного анализа"""
    return templates.TemplateResponse(
        request=request, name="agent.html", context={"result": None, "ip": ""}
    )

@app.post("/run_analysis")
async def run_analysis_web():
    """Запускает анализ из веб-интерфейса"""
    def run_in_thread():
        from main import perform_analysis
        perform_analysis()
    threading.Thread(target=run_in_thread).start()
    return RedirectResponse(url="/", status_code=303)

@app.post("/agent", response_class=HTMLResponse)
async def agent_analyze(request: Request, ip: str = Form(...)):
    """Обработка запроса к AI-агенту"""
    ip_events = search_ip_history(ip) 
    result = generate_custom_ip_summary(ip, ip_events)
    
    return templates.TemplateResponse(
        request=request, name="agent.html", context={"result": result, "ip": ip}
    )

def run_dashboard(port=9090):
    print(f"\n[+] Веб-дашборд доступен по адресу: http://localhost:{port}")
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="info")

def run_dashboard_in_background(port=9090):
    """Заглушка для обратной совместимости с main.py"""
    print(f"\n[+] Веб-сервер уже работает в фоне на порту {port}")
    print("[+] Откройте http://localhost:9090 в браузере")