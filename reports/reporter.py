import json
import os
import csv
from datetime import datetime
import config

def _ensure_output():
    """Проверяет наличие директории для сохранения отчетов и создает ее при отсутствии"""
    os.makedirs(config.OUTPUT_DIR, exist_ok=True)

def save_json_report(data: dict) -> str:
    """Сохраняет полный отчет в формате JSON"""
    _ensure_output()
    path = os.path.join(config.OUTPUT_DIR, f"report_{int(datetime.now().timestamp())}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False, default=str)
    return path

def save_csv_report(actions: list[dict]) -> str:
    """Сохраняет список выполненных действий в формате CSV"""
    _ensure_output()
    path = os.path.join(config.OUTPUT_DIR, f"actions_{int(datetime.now().timestamp())}.csv")

    if not actions:
        with open(path, "w", encoding="utf-8-sig", newline="") as f:
            f.write("action,ip,reason,status\n")
        return path
        
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=actions[0].keys())
        writer.writeheader()
        writer.writerows(actions)
    return path

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<title>Threat Monitor Report</title>
<style>
  body {{ background:#0d1117; color:#c9d1d9; font-family:'Courier New',monospace; padding:20px; }}
  h1 {{ color:#58a6ff; }}
  h2 {{ color:#f0883e; border-bottom:1px solid #30363d; }}
  .stat {{ display:inline-block; background:#161b22; padding:12px 20px; margin:6px; border:1px solid #30363d; border-radius:6px; }}
  .stat-num {{ font-size:28px; color:#f85149; display:block; }}
  table {{ width:100%; border-collapse:collapse; margin-top:10px; }}
  th,td {{ border:1px solid #30363d; padding:6px; text-align:left; }}
  th {{ background:#161b22; color:#58a6ff; }}
  .hit {{ color:#f85149; font-weight:bold; }}
</style>
</head>
<body>
<h1>Threat Monitor Report</h1>
<p>Дата: {date}</p>
<div>
  <div class="stat"><span class="stat-num">{n_alerts}</span>алертов Suricata</div>
  <div class="stat"><span class="stat-num">{n_vulns}</span>опасных CVE</div>
  <div class="stat"><span class="stat-num">{n_malicious}</span>malicious IP</div>
  <div class="stat"><span class="stat-num">{n_actions}</span>действий</div>
</div>
<h2>Опасные уязвимости (CVSS >= 7.0)</h2>
<table><tr><th>CVE</th><th>CVSS</th><th>Уровень</th><th>Описание</th></tr>
{vuln_rows}
</table>
<h2>Подозрительные IP</h2>
<table><tr><th>IP</th><th>Причина</th></tr>
{suspicious_rows}
</table>
<h2>Выполненные действия</h2>
<table><tr><th>Действие</th><th>IP</th><th>Причина</th></tr>
{action_rows}
</table>
<h2>Оценка уровня риска IP</h2>
<table><tr><th>IP</th><th>Уровень</th><th>Баллы</th><th>Факторы</th></tr>
{risk_rows}
</table>
<h2>AbuseIPDB / AlienVault</h2>
<table><tr><th>IP</th><th>Источник</th><th>Уровень угрозы</th></tr>
{new_sources_rows}
</table>
</body>
</html>
"""

def save_html_report(data: dict) -> str:
    """Сохраняет результаты анализа в визуальном HTML-отчете"""
    _ensure_output()

    vuln_rows = "".join(
        f"<tr><td>{v['id']}</td><td class='hit'>{v['cvss']}</td><td>{v.get('level', '—')}</td><td>{v['title']}</td></tr>"
        for v in data.get("vulners", {}).get("dangerous", [])
    ) or "<tr><td colspan='4'>—</td></tr>"

    suspicious_rows = "".join(
        f"<tr><td>{ip}</td><td>suspicious activity</td></tr>"
        for ip in data.get("suricata", {}).get("suspicious_ips", [])
    ) or "<tr><td colspan='2'>—</td></tr>"

    action_rows = "".join(
        f"<tr><td>{a['action']}</td><td class='hit'>{a['ip']}</td><td>{a['reason']}</td></tr>"
        for a in data.get("actions", [])
    ) or "<tr><td colspan='3'>—</td></tr>"

    new_sources_data = data.get("new_sources", {}).get("malicious_ips", [])
    new_sources_rows = "".join(
        f"<tr><td class='hit'>{item['ip']}</td><td>{item['source']}</td><td>{item['score']}</td></tr>"
        for item in new_sources_data
    ) or "<tr><td colspan='3'>—</td></tr>"

    risk_data = data.get("risk_data", {}).get("threats", [])
    risk_rows = "".join(
        f"<tr><td class='hit'>{r['ip']}</td><td>{r['level']}</td><td>{r['score']}</td><td>{r['factors']}</td></tr>"
        for r in risk_data
    ) or "<tr><td colspan='4'>—</td></tr>"

    html = HTML_TEMPLATE.format(
        date=datetime.now().strftime("%d.%m.%Y %H:%M:%S"),
        n_alerts=len(data.get("suricata", {}).get("alerts", [])),
        n_vulns=data.get("vulners", {}).get("dangerous_count", 0),
        n_malicious=data.get("virustotal", {}).get("malicious_count", 0),
        n_actions=len(data.get("actions", [])),
        vuln_rows=vuln_rows,
        suspicious_rows=suspicious_rows,
        action_rows=action_rows,
        new_sources_rows=new_sources_rows,
        risk_rows=risk_rows
    )

    path = os.path.join(config.OUTPUT_DIR, f"report_{int(datetime.now().timestamp())}.html")
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
    return path