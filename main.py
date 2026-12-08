import os
import sys
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt, Confirm
from rich.table import Table
from rich import box

import config
from config import CVSS_THRESHOLD
from sources import check_ip_virustotal, search_vulners, load_suricata_logs
from analysis import analyze_suricata, analyze_vulners, analyze_virustotal, respond
from reports import save_json_report, save_csv_report, save_html_report, build_charts

console = Console()

def show_settings():
    """Отображает таблицу с текущими настройками API и режимов"""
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
    tg_token = os.getenv("TELEGRAM_BOT_TOKEN", "")
    tg_chat = os.getenv("TELEGRAM_CHAT_ID", "")

    table.add_row("MOCK_MODE", str(mock_val), "активен" if mock_val else "выключен")
    table.add_row("VirusTotal API", mask(vt_val), "задан" if vt_val and "your_" not in vt_val else "нет")
    table.add_row("Vulners API", mask(vulners_val), "задан" if vulners_val and "your_" not in vulners_val else "нет")
    table.add_row("Telegram Bot Token", mask(tg_token), "задан" if tg_token and "your_" not in tg_token else "нет")
    table.add_row("Telegram Chat ID", mask(tg_chat), "задан" if tg_chat and "your_" not in tg_chat else "нет")
    
    console.print(table)

def settings_menu():
    """Интерактивное меню управления ключами и режимом имитации"""
    while True:
        console.clear()
        console.print(Panel.fit("[bold cyan]НАСТРОЙКИ API И MOCK-РЕЖИМА[/bold cyan]"))
        show_settings()
        
        console.print("\n[bold yellow]Действия:[/bold yellow]")
        console.print("1. Включить/выключить MOCK-режим")
        console.print("2. Изменить ключ VirusTotal")
        console.print("3. Изменить ключ Vulners")
        console.print("4. Изменить Telegram Bot Token")
        console.print("5. Изменить Telegram Chat ID")
        console.print("6. Удалить все ключи")
        console.print("0. Назад в главное меню")
        
        choice = Prompt.ask("\nВыберите действие", choices=["0","1","2","3","4","5","6"])
        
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
            val = Prompt.ask("Введите новый Telegram Bot Token")
            if val:
                config.set_config("TELEGRAM_BOT_TOKEN", val)
                console.print("[green]Токен Telegram сохранен[/green]")
        elif choice == "5":
            val = Prompt.ask("Введите новый Telegram Chat ID")
            if val:
                config.set_config("TELEGRAM_CHAT_ID", val)
                console.print("[green]Chat ID сохранен[/green]")
        elif choice == "6":
            if Confirm.ask("[red]Вы уверены, что хотите удалить все ключи?[/red]"):
                with open(".env", "r", encoding="utf-8") as f:
                    lines = f.readlines()
                with open(".env", "w", encoding="utf-8") as f:
                    for line in lines:
                        if line.startswith("VIRUSTOTAL_API_KEY="):
                            f.write("VIRUSTOTAL_API_KEY=your_VIRUSTOTAL_key_here\n")
                        elif line.startswith("VULNERS_API_KEY="):
                            f.write("VULNERS_API_KEY=your_vulners_key_here\n")
                        elif line.startswith("TELEGRAM_BOT_TOKEN="):
                            f.write("TELEGRAM_BOT_TOKEN=your_telegram_bot_token_here\n")
                        elif line.startswith("TELEGRAM_CHAT_ID="):
                            f.write("TELEGRAM_CHAT_ID=your_chat_id_here\n")
                        else:
                            f.write(line)
                
                os.environ["VIRUSTOTAL_API_KEY"] = ""
                os.environ["VULNERS_API_KEY"] = ""
                os.environ["TELEGRAM_BOT_TOKEN"] = ""
                os.environ["TELEGRAM_CHAT_ID"] = ""
                console.print("[green]Все ключи удалены![/green]")

        if choice != "0":
            Prompt.ask("Нажмите Enter, чтобы продолжить")

def run_analysis():
    """Запускает полный цикл сбора данных, анализа, реагирования и отчетности"""
    console.print(Panel.fit(
        "[bold red]THREAT MONITOR[/bold red]\n"
        "[dim]Автоматизированный мониторинг и реагирование на угрозы[/dim]",
        border_style="red"
    ))

    import importlib
    importlib.reload(config)

    if not config.MOCK_MODE:
        vt_key = config.VIRUSTOTAL_API_KEY
        vulners_key = config.VULNERS_API_KEY
        
        if not vt_key or "your_" in vt_key or not vulners_key or "your_" in vulners_key:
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
    else:
        console.print("[green][+] Боевой режим: используются реальные ключи[/green]\n")

    console.print("[cyan][*][/cyan] этап 1: сбор данных")
    events = load_suricata_logs()
    console.print(f"  [+] загружено {len(events)} событий Suricata")

    ips_to_check = set()
    for e in events:
        if e.get("event_type") == "alert":
            if e.get("src_ip"): ips_to_check.add(e["src_ip"])
            if e.get("dest_ip"): ips_to_check.add(e["dest_ip"])

    vt_results = {}
    try:
        for ip in ips_to_check:
            vt_results[ip] = check_ip_virustotal(ip)
        console.print(f"  [+] проверено {len(vt_results)} IP через VirusTotal")
    except Exception as err:
        console.print(f"\n[bold red]Ошибка при запросе к VirusTotal: {err}[/bold red]")
        console.print("[yellow]Проверьте интернет-соединение или правильность API-ключа.[/yellow]")
        Prompt.ask("Нажмите Enter для возврата в меню")
        return

    try:
        vulners_data = search_vulners("apache nginx openssl")
        console.print(f"  [+] получено уязвимостей от Vulners: {len(vulners_data.get('data', {}).get('search', []))}")
    except Exception as err:
        console.print(f"\n[bold red]Ошибка при запросе к Vulners: {err}[/bold red]")
        console.print("[yellow]Проверьте интернет-соединение или правильность API-ключа.[/yellow]")
        Prompt.ask("Нажмите Enter для возврата в меню")
        return

    console.print("\n[cyan][*][/cyan] этап 2: анализ")
    suricata_result = analyze_suricata(events)
    vulners_result = analyze_vulners(vulners_data)
    virustotal_result = analyze_virustotal(vt_results)

    console.print(f"  [+] алертов Suricata: {len(suricata_result['alerts'])}")
    console.print(f"  [+] опасных CVE (CVSS >= {config.CVSS_THRESHOLD}): {vulners_result['dangerous_count']}")
    console.print(f"  [+] malicious IP: {virustotal_result['malicious_count']}")
    console.print(f"  [+] подозрительных IP: {len(suricata_result['suspicious_ips'])}")

    console.print("\n[cyan][*][/cyan] этап 3: реагирование")
    actions = respond(suricata_result, virustotal_result)
    console.print(f"  [+] выполнено действий: {len(actions)}")

    console.print("\n[cyan][*][/cyan] этап 4: отчет и визуализация")
    full_data = {
        "suricata": suricata_result,
        "vulners": vulners_result,
        "virustotal": virustotal_result,
        "actions": actions,
    }
    json_path = save_json_report(full_data)
    csv_path = save_csv_report(actions)
    html_path = save_html_report(full_data)
    charts = build_charts(suricata_result, vulners_result)

    console.print(f"  [+] JSON: {json_path}")
    console.print(f"  [+] CSV: {csv_path}")
    console.print(f"  [+] HTML: {html_path}")
    for c in charts:
        console.print(f"  [+] график: {c}")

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
    console.print(table)
    
    Prompt.ask("\n[green]Нажмите Enter, чтобы вернуться в меню[/green]")

def main_menu():
    """Главное меню программы с выбором запуска анализа или настроек"""
    while True:
        console.clear()
        console.print(Panel.fit(
            "[bold red]THREAT MONITOR[/bold red]\n"
            "[dim]Автоматизированный мониторинг и реагирование на угрозы[/dim]",
            border_style="red"
        ))
        
        console.print("\n[bold yellow]Главное меню:[/bold yellow]")
        console.print("1. Запустить анализ")
        console.print("2. Настройки API и режимов")
        console.print("0. Выход")
        
        choice = Prompt.ask("\nВыберите действие", choices=["0", "1", "2"])
        
        if choice == "0":
            console.print("[cyan]До встречи![/cyan]")
            sys.exit(0)
        elif choice == "1":
            run_analysis()
        elif choice == "2":
            settings_menu()

if __name__ == "__main__":
    main_menu()