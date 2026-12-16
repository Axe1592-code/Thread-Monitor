import sqlite3
import os
from datetime import datetime, timezone, timedelta
import config

DB_FILE = os.path.join(config.DATA_DIR, "history.db")

def init_db():
    """Создает таблицу для хранения истории инцидентов, если ее нет"""
    os.makedirs(config.DATA_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            ip TEXT,
            threat_type TEXT,
            details TEXT
        )
    """)
    conn.commit()
    conn.close()

def save_incidents(actions: list[dict], findings: list[dict], risk_data: dict = None):
    """Сохраняет найденные угрозы и действия в базу данных"""
    init_db()
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    samara_tz = timezone(timedelta(hours=4))
    now = datetime.now(samara_tz).strftime("%Y-%m-%d %H:%M:%S")
    
    for action in actions:
        cursor.execute(
            "INSERT INTO incidents (timestamp, ip, threat_type, details) VALUES (?, ?, ?, ?)",
            (now, action.get("ip"), "IP Block", action.get("reason"))
        )
        
    for finding in findings:
        obj_id = finding.get("id", finding.get("path", "N/A"))
        threat_type = f"{finding.get('title', 'CVE')} ({finding.get('level', '—')})"
        cursor.execute(
            "INSERT INTO incidents (timestamp, ip, threat_type, details) VALUES (?, ?, ?, ?)",
            (now, obj_id, threat_type, f"CVSS: {finding.get('cvss', 'N/A')}")
        )
        
    if risk_data:
        for threat in risk_data.get("threats", []):
            cursor.execute(
                "INSERT INTO incidents (timestamp, ip, threat_type, details) VALUES (?, ?, ?, ?)",
                (now, threat["ip"], f"Риск: {threat['level']}", f"Баллы: {threat['score']}")
            )
        
    conn.commit()
    conn.close()

def get_history(limit=10, offset=0):
    """Возвращает историю инцидентов с поддержкой пагинации"""
    init_db()
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM incidents")
    total = cursor.fetchone()[0]

    cursor.execute(
        "SELECT timestamp, ip, threat_type, details FROM incidents ORDER BY id DESC LIMIT ? OFFSET ?", 
        (limit, offset)
    )
    rows = cursor.fetchall()
    conn.close()
    return rows, total

def search_ip_history(ip: str):
    """Ищет все инциденты по конкретному IP в базе данных"""
    init_db()
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute(
        "SELECT timestamp, ip, threat_type, details FROM incidents WHERE ip = ? ORDER BY id DESC", 
        (ip.strip(),)
    )
    rows = cursor.fetchall()
    conn.close()
    return rows

def get_history_paginated(limit=50, offset=0, risk_filter=""):
    """Возвращает историю с пагинацией и фильтром по риску"""
    init_db()
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    query = "SELECT timestamp, ip, threat_type, details FROM incidents"
    params = []

    if risk_filter:
        query += " WHERE threat_type LIKE ?"
        params.append(f"%{risk_filter}%")

    query += """
        ORDER BY 
            CASE 
                WHEN threat_type LIKE '%Критический%' THEN 1
                WHEN threat_type LIKE '%Высокий%' THEN 2
                WHEN threat_type LIKE '%Средний%' THEN 3
                WHEN threat_type LIKE '%Низкий%' THEN 4
                ELSE 5
            END,
            timestamp DESC
        LIMIT ? OFFSET ?
    """
    params.extend([limit, offset])
    
    cursor.execute(query, params)
    rows = cursor.fetchall()

    count_query = "SELECT COUNT(*) FROM incidents"
    if risk_filter:
        count_query += " WHERE threat_type LIKE ?"
        cursor.execute(count_query, [f"%{risk_filter}%"])
    else:
        cursor.execute(count_query)
    total = cursor.fetchone()[0]
    
    conn.close()
    return rows, total