import os
import sys
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt, Confirm
from rich.table import Table
from rich import box

import config
from config import CVSS_THRESHOLD
from sources import check_ip_virustotal, search_vulners, check_ip_abuseipdb, check_ip_alienvault, load_suricata_logs
from analysis import analyze_suricata, analyze_vulners, analyze_virustotal, analyze_new_sources, calculate_risk_scores, respond_risk_based, detect_anomalies_ml
from reports import save_json_report, save_csv_report, save_html_report, build_charts, build_risk_chart

from logger import log
from database import save_incidents, get_history
from web_dashboard import run_dashboard

import argparse
from ai_analyst import generate_ai_summary

console = Console()

def show_settings():
    """Отображение текущих настроек API."""
    import os
    table = Table(title="Текущие настройки", box=box.ROUNDED)
    table.add_column("Параметр", style="cyan")
    table.add_column("Значение", style="green")
    table.add_column("Статус", style="yellow")

    def mask(val):
        if not val: return "—"
        if "your_" in val and "_here" in val:
            return "[red]заглушка[/red]"
        if len(val) > 10: return val[:5] + "..." + val[-5:]
        return "***"

    mock_val = os.getenv("MOCK_MODE", "true").lower() == "true"
    vt_val = os.getenv("VIRUSTOTAL_API_KEY", "")
    vulners_val = os.getenv("VULNERS_API_KEY", "")
    abuse_val = os.getenv("ABUSEIPDB_API_KEY", "")
    otx_val = os.getenv("ALIENVAULT_API_KEY", "")
    groq_val = os.getenv("GROQ_API_KEY", "")
    tg_token = os.getenv("TELEGRAM_BOT_TOKEN", "")
    tg_chat = os.getenv("TELEGRAM_CHAT_ID", "")

    table.add_row("MOCK_MODE", str(mock_val), "активен" if mock_val else "выключен")
    table.add_row("VirusTotal API", mask(vt_val), "задан" if vt_val and "your_" not in vt_val else "нет")
    table.add_row("Vulners API", mask(vulners_val), "задан" if vulners_val and "your_" not in vulners_val else "нет")
    table.add_row("AbuseIPDB API", mask(abuse_val), "задан" if abuse_val and "your_" not in abuse_val else "нет")
    table.add_row("AlienVault API", mask(otx_val), "задан" if otx_val and "your_" not in otx_val else "нет")
    table.add_row("Groq API (AI)", mask(groq_val), "задан" if groq_val and "your_" not in groq_val else "нет")
    table.add_row("Telegram Bot Token", mask(tg_token), "задан" if tg_token and "your_" not in tg_token else "нет")
    table.add_row("Telegram Chat ID", mask(tg_chat), "задан" if tg_chat and "your_" not in tg_chat else "нет")

    console.print(table)

def settings_menu():
    """Интерактивное меню управления ключами и режимом имитации"""
    while True:
        console.clear()
        console.print(Panel.fit("[bold cyan]НАСТРОЙКИ API И MOCK-РЕЖИМА[/bold cyan]"))
        show_settings()
        
        console.print("1. Включить/выключить MOCK-режим")
        console.print("2. Изменить ключ VirusTotal")
        console.print("3. Изменить ключ Vulners")
        console.print("4. Изменить ключ AbuseIPDB")    
        console.print("5. Изменить ключ AlienVault")  
        console.print("6. Изменить ключ Groq (AI)")  
        console.print("7. Изменить Telegram Bot Token")
        console.print("8. Изменить Telegram Chat ID")
        console.print("9. Удалить все ключи")
        console.print("0. Назад в главное меню")
        
        choice = Prompt.ask("\nВыберите действие", choices=["0","1","2","3","4","5","6","7","8","9"])
        
        if choice == "0":
            break
        elif choice == "1":
            current = os.getenv("MOCK_MODE", "true").lower()
            new_mode = "false" if current == "true" else "true"
            config.set_config("MOCK_MODE", new_mode)
            console.print(f"[green]MOCK_MODE переключен на: {new_mode}[/green]")
            Prompt.ask("Нажмите Enter, чтобы продолжить")
        elif choice == "2":
            val = Prompt.ask("Введите новый ключ VirusTotal (или оставьте пустым для отмены)")
            if val:
                config.set_config("VIRUSTOTAL_API_KEY", val)
                console.print("[green]Ключ VirusTotal сохранен[/green]")
        elif choice == "3":
            val = Prompt.ask("Введите новый ключ Vulners")
            if val:
                config.set_config("VULNERS_API_KEY", val)
                console.print("[green]Ключ Vulners сохранен[/green]")
        elif choice == "4":  
            val = Prompt.ask("Введите новый ключ AbuseIPDB")
            if val:
                config.set_config("ABUSEIPDB_API_KEY", val)
                console.print("[green]Ключ AbuseIPDB сохранен[/green]")
        elif choice == "5":  
            val = Prompt.ask("Введите новый ключ AlienVault")
            if val:
                config.set_config("ALIENVAULT_API_KEY", val)
                console.print("[green]Ключ AlienVault сохранен[/green]")
        elif choice == "6":
            val = Prompt.ask("Введите новый ключ Groq (AI)")
            if val:
                config.set_config("GROQ_API_KEY", val)
                console.print("[green]Ключ Groq сохранен[/green]")
        elif choice == "7":
            val = Prompt.ask("Введите новый Telegram Bot Token")
            if val:
                config.set_config("TELEGRAM_BOT_TOKEN", val)
                console.print("[green]Токен Telegram сохранен[/green]")
        elif choice == "8":
            val = Prompt.ask("Введите новый Telegram Chat ID")
            if val:
                config.set_config("TELEGRAM_CHAT_ID", val)
                console.print("[green]Chat ID сохранен[/green]")
        elif choice == "9":
            if Confirm.ask("[red]Вы уверены, что хотите удалить все ключи?[/red]"):
                with open(".env", "r", encoding="utf-8") as f:
                    lines = f.readlines()
                with open(".env", "w", encoding="utf-8") as f:
                    for line in lines:
                        if line.startswith("VIRUSTOTAL_API_KEY="):
                            f.write("VIRUSTOTAL_API_KEY=your_VIRUSTOTAL_key_here\n")
                        elif line.startswith("VULNERS_API_KEY="):
                            f.write("VULNERS_API_KEY=your_vulners_key_here\n")
                        elif line.startswith("ABUSEIPDB_API_KEY="):
                            f.write("ABUSEIPDB_API_KEY=your_abuseipdb_key_here\n")
                        elif line.startswith("ALIENVAULT_API_KEY="):
                            f.write("ALIENVAULT_API_KEY=your_alienvault_key_here\n")
                        elif line.startswith("GROQ_API_KEY="):
                            f.write("GROQ_API_KEY=your_groq_api_key_here\n")
                        elif line.startswith("TELEGRAM_BOT_TOKEN="):
                            f.write("TELEGRAM_BOT_TOKEN=your_telegram_bot_token_here\n")
                        elif line.startswith("TELEGRAM_CHAT_ID="):
                            f.write("TELEGRAM_CHAT_ID=your_chat_id_here\n")
                        else:
                            f.write(line)

                os.environ["VIRUSTOTAL_API_KEY"] = "your_VIRUSTOTAL_key_here"
                os.environ["VULNERS_API_KEY"] = "your_vulners_key_here"
                os.environ["ABUSEIPDB_API_KEY"] = "your_abuseipdb_key_here"
                os.environ["ALIENVAULT_API_KEY"] = "your_alienvault_key_here"
                os.environ["GROQ_API_KEY"] = "your_groq_api_key_here"
                os.environ["TELEGRAM_BOT_TOKEN"] = "your_telegram_bot_token_here"
                os.environ["TELEGRAM_CHAT_ID"] = "your_chat_id_here"
                console.print("[green]Все ключи удалены![/green]")

        if choice != "0":
            Prompt.ask("Нажмите Enter, чтобы продолжить")
def perform_analysis():
    """Запускает полный цикл сбора данных, анализа, реагирования и отчетности"""
    console.print(Panel.fit(
        "[bold red]THREAT MONITOR[/bold red]\n"
        "[dim]Автоматизированный мониторинг и реагирование на угрозы[/dim]",
        border_style="red"
    ))

    if not config.MOCK_MODE:
        vt_key = config.VIRUSTOTAL_API_KEY
        vulners_key = config.VULNERS_API_KEY
        
        if not vt_key or "your_" in vt_key or not vulners_key or "your_" in vulners_key:
            log.warning("Попытка запуска в боевом режиме без валидных ключей")
            console.print("\n[bold red]ОШИБКА ЗАПУСКА![/bold red]")
            console.print("[yellow]Вы находитесь в боевом режиме (MOCK_MODE=False), но API-ключи не заданы или являются заглушками.[/yellow]")
            console.print("\n[cyan]Что делать:[/cyan]")
            console.print("1. Зайдите в 'Настройки API и режимов' и введите реальные ключи.")
            console.print("2. Или включите MOCK_MODE (пункт 1 в настройках), чтобы использовать имитацию без ключей.")
            console.print()
            Prompt.ask("[green]Нажмите Enter, чтобы вернуться в меню[/green]")
            return

    if config.MOCK_MODE:
        console.print("[yellow][!] MOCK-режим: API-ключи не нужны[/yellow]\n")
        log.info("Запуск анализа в MOCK-режиме")
    else:
        console.print("[green][+] Боевой режим: используются реальные ключи[/green]\n")
        log.info("Запуск анализа в БОЕВОМ режиме")

    console.print("[cyan][*][/cyan] этап 1: сбор данных")
    events = load_suricata_logs()
    console.print(f"  [+] загружено {len(events)} событий Suricata")
    log.info(f"Загружено {len(events)} событий Suricata")

    ips_to_check = set()
    for e in events:
        if e.get("event_type") == "alert":
            if e.get("src_ip"): ips_to_check.add(e["src_ip"])
            if e.get("dest_ip"): ips_to_check.add(e["dest_ip"])

    vt_results = {}
    abuse_results = {}
    otx_results = {}
    
    try:
        for ip in ips_to_check:
            vt_results[ip] = check_ip_virustotal(ip)
            abuse_results[ip] = check_ip_abuseipdb(ip)
            otx_results[ip] = check_ip_alienvault(ip)
            
        console.print(f"  [+] проверено {len(vt_results)} IP через VirusTotal")
        console.print(f"  [+] проверено {len(abuse_results)} IP через AbuseIPDB")
        console.print(f"  [+] проверено {len(otx_results)} IP через AlienVault")
        log.info("Проверка IP через новые источники завершена")
    except Exception as err:
        log.error(f"Ошибка при запросе к VirusTotal: {err}")
        console.print(f"\n[bold red]Ошибка при запросе к VirusTotal: {err}[/bold red]")
        console.print("[yellow]Проверьте интернет-соединение или правильность API-ключа.[/yellow]")
        Prompt.ask("Нажмите Enter для возврата в меню")
        return

    try:
        vulners_data = search_vulners("apache nginx openssl")
        count_vulns = len(vulners_data.get('data', {}).get('search', []))
        console.print(f"  [+] получено уязвимостей от Vulners: {count_vulns}")
        log.info(f"Получено {count_vulns} уязвимостей от Vulners")
    except Exception as err:
        log.error(f"Ошибка при запросе к Vulners: {err}")
        console.print(f"\n[bold red]Ошибка при запросе к Vulners: {err}[/bold red]")
        console.print("[yellow]Проверьте интернет-соединение или правильность API-ключа.[/yellow]")
        Prompt.ask("Нажмите Enter для возврата в меню")
        return

    console.print("\n[cyan][*][/cyan] этап 2: анализ")
    suricata_result = analyze_suricata(events)
    vulners_result = analyze_vulners(vulners_data)
    virustotal_result = analyze_virustotal(vt_results)
    new_sources_result = analyze_new_sources(abuse_results, otx_results)
    risk_data = calculate_risk_scores(suricata_result, virustotal_result, vulners_result)

    console.print(f"  [+] рассчитан риск для {len(risk_data['threats'])} IP (Критических: {risk_data['critical_count']}, Высоких: {risk_data['high_count']})")
    console.print(f"  [+] алертов Suricata: {len(suricata_result['alerts'])}")
    console.print(f"  [+] опасных CVE (CVSS >= {config.CVSS_THRESHOLD}): {vulners_result['dangerous_count']}")
    console.print(f"  [+] malicious IP: {virustotal_result['malicious_count']}")
    console.print(f"  [+] подозрительных IP: {len(suricata_result['suspicious_ips'])}")
    console.print(f"  [+] новых угроз (AbuseIPDB/AlienVault): {new_sources_result['malicious_count']}")

    log.info(f"Анализ завершен. Алертов: {len(suricata_result['alerts'])}, Опасных CVE: {vulners_result['dangerous_count']}, Malicious IP: {virustotal_result['malicious_count']}")

    console.print("\n[cyan][*][/cyan] этап 3: реагирование")
    actions = respond_risk_based(risk_data)
    console.print(f"  [+] выполнено действий: {len(actions)}")
    log.info(f"Выполнено действий реагирования: {len(actions)}")

    console.print("\n[cyan][*][/cyan] этап 4: отчет и визуализация")
    full_data = {
        "suricata": suricata_result,
        "vulners": vulners_result,
        "virustotal": virustotal_result,
        "new_sources": new_sources_result,
        "risk_data": risk_data,
        "actions": actions,
    }
    
    all_findings = vulners_result.get("dangerous", [])
    save_incidents(actions, all_findings, risk_data)
    log.info("История инцидентов сохранена в локальную БД SQLite")
    
    if config.REPORT_FORMAT in ("json", "all"):
        json_path = save_json_report(full_data)
        console.print(f"  [+] JSON: {json_path}")
    if config.REPORT_FORMAT in ("csv", "all"):
        csv_path = save_csv_report(actions)
        console.print(f"  [+] CSV: {csv_path}")
    if config.REPORT_FORMAT in ("html", "all"):
        html_path = save_html_report(full_data)
        console.print(f"  [+] HTML: {html_path}")
    charts = build_charts(suricata_result, vulners_result)

    risk_chart = build_risk_chart(risk_data) 
    if risk_chart:
        charts.append(risk_chart)
    for c in charts:
        console.print(f"  [+] график: {c}")
    
    log.info(f"Отчеты успешно сохранены в директорию {config.OUTPUT_DIR}")

    console.print()
    table = Table(title="ИТОГИ", box=box.ROUNDED)
    table.add_column("Показатель", style="cyan")
    table.add_column("Значение", justify="right", style="red")
    table.add_row("Событий Suricata", str(len(events)))
    table.add_row("Алертов", str(len(suricata_result["alerts"])))
    table.add_row("Опасных CVE", str(vulners_result["dangerous_count"]))
    table.add_row("Malicious IP", str(virustotal_result["malicious_count"]))
    table.add_row("Подозрительных IP", str(len(suricata_result["suspicious_ips"])))
    table.add_row("Действий реагирования", str(len(actions)))
    table.add_row("Отчетов создано", "3 (JSON, CSV, HTML)")
    table.add_row("Графиков создано", str(len(charts)))
    
    console.print("\n[cyan][*][/cyan] этап 5: AI-анализ инцидентов")
    ai_verdict = generate_ai_summary(risk_data)
    console.print(Panel(ai_verdict, border_style="magenta", title="Заключение AI"))

    with open(os.path.join(config.OUTPUT_DIR, "ai_verdict.txt"), "w", encoding="utf-8") as f:
        f.write(ai_verdict)
    
    ml_anomalies = detect_anomalies_ml(suricata_result)
    if ml_anomalies:
        console.print(f"  [+] ML-детектор нашел {len(ml_anomalies)} аномалий (KMeans)")
        full_data["ml_anomalies"] = ml_anomalies

    console.print(table)

def run_analysis():
    """Запускает полный цикл сбора данных, анализа, реагирования и отчетности"""
    perform_analysis()

    Prompt.ask("\n[green]Нажмите Enter, чтобы вернуться в меню[/green]")

def main_menu():
    """Главное меню программы с выбором запуска анализа или настроек"""
    parser = argparse.ArgumentParser(description="Threat Monitor CLI")
    parser.add_argument("--cvss", type=float, default=7.0, help="Порог CVSS (по умолчанию 7.0)")
    parser.add_argument("--log", type=str, default="data/suricata.log", help="Путь к файлу логов")
    parser.add_argument("--format", choices=["json", "csv", "html", "all"], default="all", help="Формат отчёта (json, csv, html, all)")
    args = parser.parse_args()
    config.REPORT_FORMAT = args.format
    report_format = args.format
    
    config.CVSS_THRESHOLD = args.cvss
    config.SURICATA_LOG = args.log
    while True:
        console.clear()
        console.print(Panel.fit(
            "[bold red]THREAT MONITOR[/bold red]\n"
            "[dim]Автоматизированный мониторинг и реагирование на угрозы[/dim]",
            border_style="red"
        ))
        
        console.print("1. Запустить анализ")
        console.print("2. Настройки API и режимов")
        console.print("3. Посмотреть историю инцидентов (БД)") 
        console.print("4. Открыть Web-дашборд")
        console.print("0. Выход")
        
        choice = Prompt.ask("\nВыберите действие", choices=["0", "1", "2", "3", "4"])
        
        if choice == "0":
            import os
            if os.path.exists('/.dockerenv'):
                console.print("\n[yellow]⚠️ Вы находитесь внутри Docker-контейнера.[/yellow]")
                console.print("[yellow]Контейнер продолжает работать в фоне. Чтобы остановить его, выполните в терминале:[/yellow]")
                console.print("[bold cyan]docker compose down[/bold cyan]")
            console.print("[cyan]До встречи![/cyan]")
            sys.exit(0)
        elif choice == "1":
            run_analysis()
        elif choice == "2":
            settings_menu()
        elif choice == "3":
            page = 0
            limit = 10
            while True:
                console.clear()
                console.print(Panel.fit("[bold cyan]ИСТОРИЯ ИНЦИДЕНТОВ (SQLite)[/bold cyan]"))
                history, total = get_history(limit=limit, offset=page * limit)
                
                if not history:
                    console.print("[yellow]История пуста. Запустите анализ.[/yellow]")
                    Prompt.ask("\n[green]Нажмите Enter, чтобы вернуться в меню[/green]")
                    break
                else:
                    table = Table(box=box.ROUNDED)
                    table.add_column("Дата", style="cyan")
                    table.add_column("IP / Объект", style="yellow")
                    table.add_column("Тип угрозы", style="red")
                    table.add_column("Детали", style="green")
                    for row in history:
                        table.add_row(str(row[0]), str(row[1]), str(row[2]), str(row[3]))
                    console.print(table)
                    
                    pages = (total + limit - 1) // limit
                    console.print(f"[bold]Страница {page + 1} из {pages} (Всего записей: {total})[/bold]")
                    
                    console.print("\n[cyan]< - Назад | > - Вперед | 0 - Выход в меню[/cyan]")
                    nav = Prompt.ask("Выберите действие", choices=["<", ">", "0"])
                    
                    if nav == "0":
                        break
                    elif nav == "<" and page > 0:
                        page -= 1
                    elif nav == ">" and page < pages - 1:
                        page += 1
        elif choice == "4":
            console.print("\n[cyan]Запуск веб-сервера...[/cyan]")
            console.print("[yellow]Нажмите Ctrl+C, чтобы остановить сервер[/yellow]")
            try:
                from web_dashboard import run_dashboard
                run_dashboard()
            except KeyboardInterrupt:
                console.print("\n[yellow]Веб-сервер остановлен[/yellow]")
                Prompt.ask("Нажмите Enter, чтобы вернуться в меню")

if __name__ == "__main__":
    main_menu()