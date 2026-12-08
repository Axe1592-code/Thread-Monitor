<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=600&size=28&duration=3000&pause=1000&color=F85149&center=true&vCenter=true&width=700&lines=THREAT+MONITOR;%D0%90%D0%B2%D1%82%D0%BE%D0%BC%D0%B0%D1%82%D0%B8%D0%B7%D0%B8%D1%80%D0%BE%D0%B2%D0%B0%D0%BD%D0%BD%D1%8B%D0%B9+%D0%BC%D0%BE%D0%BD%D0%B8%D1%82%D0%BE%D1%80%D0%B8%D0%BD%D0%B3+%D1%83%D0%B3%D1%80%D0%BE%D0%B7;Python+%C2%B7+Pandas+%C2%B7+Matplotlib+%C2%B7+API" alt="Typing SVG" />

<span style="color: #F85149;">

# Автоматизированный мониторинг и реагирование на угрозы

</span>

[![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![Pandas](https://img.shields.io/badge/Pandas-2.0%2B-150458?style=for-the-badge&logo=pandas&logoColor=white)](https://pandas.pydata.org)
[![Matplotlib](https://img.shields.io/badge/Matplotlib-3.7%2B-11557C?style=for-the-badge&logo=matplotlib&logoColor=white)](https://matplotlib.org)
[![Seaborn](https://img.shields.io/badge/Seaborn-0.12%2B-4C72B0?style=for-the-badge&logo=python&logoColor=white)](https://seaborn.pydata.org)
[![Requests](https://img.shields.io/badge/Requests-2.31%2B-2CA5E0?style=for-the-badge&logo=python&logoColor=white)](https://requests.readthedocs.io)
[![python-dotenv](https://img.shields.io/badge/python--dotenv-1.0%2B-ECD53F?style=for-the-badge&logo=python&logoColor=black)](https://pypi.org/project/python-dotenv/)
[![Rich](https://img.shields.io/badge/Rich-13.0%2B-8A2BE2?style=for-the-badge&logo=python&logoColor=white)](https://rich.readthedocs.io)
[![JSON](https://img.shields.io/badge/JSON-built--in-28A745?style=for-the-badge&logo=json&logoColor=white)](https://docs.python.org/3/library/json.html)

</div>

---
<div align="center">
<span style="color: green;">

## Описание проекта

</span>
</div>

Данный проект представляет собой инструмент на Python для автоматизированного сбора, анализа и реагирования на угрозы информационной безопасности. Скрипт получает данные из API VirusTotal, API Vulners и логов Suricata. В проекте реализовано интерактивное меню, которое позволяет переключаться между тестовым (mock) и боевым режимами работы, а также управлять API-ключами без редактирования файлов вручную. 
<br>

<div align="center">

Создан в рамках **ИТОГОВОГО ЗАДАНИЯ** по курсу Python в магистратуре по направлению «Кибербезопасность».

</div>

**Ключевые возможности:**

- Интерактивное консольное меню на базе библиотеки `rich`.
- Сбор данных из трех источников: VirusTotal, Vulners, Suricata.
- Анализ уязвимостей с фильтрацией по CVSS (порог 7.0).
- Определение подозрительных IP по аномальной DNS-активности и алертам.
- Имитация блокировки IP-адресов и реальная отправка уведомлений в Telegram.
- Формирование отчетов в форматах JSON, CSV и HTML.
- Построение графиков: топ-5 IP по DNS-запросам и распределение CVSS-баллов.
- Скрипт `generate_logs.py` для генерации 3000 строк реалистичных тестовых логов.

---
<div align="center">
<span style="color: green;">

## Архитектура проекта

```mermaid
flowchart TB
    subgraph SOURCES["Источники данных"]
        VT["API VirusTotal<br/>Проверка IP"]
        VUL["API Vulners<br/>Поиск CVE"]
        SUR["Логи Suricata<br/>DNS, алерты"]
    end

    subgraph ANALYSIS["Анализ"]
        A1["analyzer.py<br/>Pandas + Фильтрация"]
        A2["Фильтр CVSS 7.0+"]
        A3["Детект подозрительных IP"]
    end

    subgraph RESPONSE["Реагирование"]
        R1["Responder.py<br/>Имитация блокировки"]
        R2["Telegram-Уведомления"]
    end

    subgraph OUTPUT["Выход"]
        O1["JSON-отчет"]
        O2["CSV-отчет"]
        O3["HTML-отчет"]
        O4["Графики PNG"]
    end

    VT --> A1
    VUL --> A1
    SUR --> A1
    A1 --> A2
    A1 --> A3
    A2 --> R1
    A3 --> R1
    R1 --> R2
    R1 --> O1
    R1 --> O2
    R1 --> O3
    A1 --> O4
```
</span>
</div>

---

<div align="center">
<span style="color: green;">

## Структура репозитория

</span>
</div>

```text
threat-monitor/
├── main.py                  # Точка входа, интерактивное меню
├── config.py                # Загрузка .env, константы
├── generate_logs.py         # Генератор логов Suricata (3000 строк)
├── sources/
│   ├── __init__.py
│   ├── virustotal.py        # Клиент VirusTotal
│   ├── vulners.py           # Клиент Vulners
│   └── suricata.py          # Парсинг логов Suricata
├── analysis/
│   ├── __init__.py
│   ├── analyzer.py          # Pandas-анализ
│   └── responder.py         # Реагирование и Telegram
├── reports/
│   ├── __init__.py
│   ├── reporter.py          # Сохранение JSON, CSV, HTML
│   └── charts.py            # Графики matplotlib + seaborn
├── data/
│   ├── suricata.log         # Пример логов (10 событий для боевого режима)
│   └── suricata_test.log    # Пример логов (3000+ событий для тестового режима. Можно и для боя если есть платные АПИ без ограничений)
├── output/                  # Результаты работы (JSON, PNG, HTML)
│   ├── Боевой режим/        # Отчеты и скрины с реальными ключами
│   └── Тестовый режим/      # Отчеты и скрины с mock-данными
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```
---

<div align="center">
<span style="color: green;">

## Быстрый старт

</span>
</div>

### **1. Клонирование репозитория**

```bash
git clone https://github.com/Axe1592-code/threat-monitor.git
cd threat-monitor
```
### **2. Создание виртуального окружения**

```bash
python -m venv venv
```

Активация на Linux и macOS:

```bash
source venv/bin/activate
```

Активация на Windows:

```bash
venv\Scripts\Activate.ps1
```

### **3. Установка зависимостей (файл requirements.txt закинул в проект)**

```bash
pip install -r requirements.txt
```

Обратите внимание: библиотека json является встроенной в Python и не требует установки через pip. Она уже доступна в среде (поэтому в requirements.txt ее не прописывал)

### **4. Настройка окружения**

```bash
cp .env.example .env
```

Обязательно откройте .env и убедитесь, что параметр MOCK_MODE=true. В этом режиме API-ключи не требуются. Скрипт использует имитацию ответов от VirusTotal и Vulners. (Преподавателю - Надеюсь на Вашу благоразумность и надеюсь Вы не снизите за это баллы, при всем своем желании я не хочу писать свои API ключи не при каких обстоятельствах. Если есть желание - можете прописать свои API ключи в .env.example и тестить на своих ключах. Без API ключей имитация работает превосходно (и по заданию нигде не увидел что нужно ОБЗАТЕЛЬНО использовать именно свои боевые API КЛЮЧИ). В целом, в боевом режиме я тестировал и все работает прекрасно - положил скрин с уведомлением в папку Output. И в целом все скрины из боевого режима в output)

### **5. Запуск**

```bash
python main.py
```

Если вы хотите обновить тестовые логи, запустите скрипт генерации:

```bash
python generate_logs.py
```

Написан сугубо для того, чтобы не искать по интернету файл с логами для тестового режима (отчеты по такому большому логу очень красивые и объемные)

---

<div align="center">
<span style="color: green;">

## **Пример вывода**

</span>
</div>

ТЕСТОВЫЙ MOCK - РЕЖИМ!

```text
╭────────────────────────────────────────────────────────╮
│ THREAT MONITOR                                         │
│ Автоматизированный мониторинг и реагирование на угрозы │
╰────────────────────────────────────────────────────────╯
[!] MOCK-режим: API-ключи не нужны

[*] этап 1: сбор данных
  [+] загружено 3000 событий Suricata
  [+] проверено 286 IP через VirusTotal 
  [+] получено уязвимостей от Vulners: 6

[*] этап 2: анализ
  [+] алертов Suricata: 464
  [+] опасных CVE (CVSS >= 7.0): 5
  [+] malicious IP: 227
  [+] подозрительных IP: 74

[*] этап 3: реагирование
[BLOCK] имитация блокировки IP: 104.244.42.1
[BLOCK] имитация блокировки IP: 185.220.101.5
[BLOCK] имитация блокировки IP: 192.168.1.10
[BLOCK] имитация блокировки IP: 192.168.1.11
[BLOCK] имитация блокировки IP: 192.168.1.12
[BLOCK] имитация блокировки IP: 192.168.1.13
[BLOCK] имитация блокировки IP: 192.168.1.14
[BLOCK] имитация блокировки IP: 192.168.1.15
[BLOCK] имитация блокировки IP: 192.168.1.16
[BLOCK] имитация блокировки IP: 192.168.1.17
[BLOCK] имитация блокировки IP: 192.168.1.18
[BLOCK] имитация блокировки IP: 192.168.1.19
[BLOCK] имитация блокировки IP: 192.168.1.20
[BLOCK] имитация блокировки IP: 192.168.1.21
[BLOCK] имитация блокировки IP: 192.168.1.22
[BLOCK] имитация блокировки IP: 192.168.1.23
[BLOCK] имитация блокировки IP: 192.168.1.24
[BLOCK] имитация блокировки IP: 192.168.1.25
[BLOCK] имитация блокировки IP: 192.168.1.26
[BLOCK] имитация блокировки IP: 192.168.1.27
[BLOCK] имитация блокировки IP: 192.168.1.28
...
...
...
[MOCK TELEGRAM] Threat Monitor: обнаружено 246 угроз
• 104.244.42.1 — suspicious activity in Suricata logs
• 185.220.101.5 — suspicious activity in Suricata logs
• 192.168.1.10 — suspicious activity in Suricata logs
• 192.168.1.11 — suspicious activity in Suricata logs
• 192.168.1.12 — suspicious activity in Suricata logs

  [+] выполнено действий: 246

[*] этап 4: отчет и визуализация
  [+] JSON: output\report_1796763067.json
  [+] CSV: output\actions_1796763067.csv
  [+] HTML: output\report_1796763067.html
  [+] график: output\top_ips_1796763067.png
  [+] график: output\cvss_distribution_1796763067.png

 ИТОГИ
╭───────────────────────┬─────────────────────╮
│ Показатель            │            Значение │
├───────────────────────┼─────────────────────┤
│ Событий Suricata      │                3000 │
│ Алертов               │                 464 │
│ Опасных CVE           │                   3 │
│ Malicious IP          │                 232 │
│ Подозрительных IP     │                  74 │
│ Действий реагирования │                 246 │
│ Отчетов создано       │ 3 (JSON, CSV, HTML) │
│ Графиков создано      │                   2 │
╰───────────────────────┴─────────────────────╯
```

Скрины отработанного скрипта в боевом режиме лежат в ```output/Боевой режим```

---

<div align="center">
<span style="color: green;">

## Описание работоспособности

</span>
</div>

### **Этап 1. Сбор данных**

Скрипт обращается к трем источникам. Первый источник — логи Suricata, которые загружаются из файла data/suricata.log в формате построчного JSON. Второй источник — API VirusTotal для проверки IP-адресов, найденных в логах. Третий источник — API Vulners для поиска уязвимостей по ключевым словам. В mock-режиме ответы API имитируются, что позволяет запустить скрипт без регистрации.

### **Этап 2. Анализ данных**

Скрипт ```text analyzer.py``` использует библиотеку pandas. Он выполняет три задачи. Первая задача — подсчет частоты DNS-запросов от каждого IP-адреса. Вторая задача — извлечение алертов Suricata с указанием сигнатуры и уровня критичности. Третья задача — фильтрация уязвимостей по CVSS-баллу (порог 7.0). IP-адрес считается подозрительным, если от него поступило много DNS-запросов или если он фигурирует в алертах с высоким уровнем критичности.

### **Этап 3. Реагирование**

Скрипт ```text responder.py``` имитирует блокировку подозрительных IP-адресов и отправляет уведомления. В mock-режиме блокировка не выполняется физически, а выводится сообщение в консоль. Уведомления в Telegram также имитируются, если не заданы токен и chat_id. При наличии реальных ключей скрипт отправит сообщение через Telegram Bot API.

### **Этап 4. Отчет и визуализация**

Скрипт ```text reporter.py``` сохраняет результаты в трех форматах. JSON-отчет содержит полную структуру данных. CSV-отчет содержит список выполненных действий. HTML-отчет представляет собой визуализацию с таблицами и статистикой. Скрипт  ``` textcharts.py``` строит два графика: топ-5 IP по количеству DNS-запросов и распределение CVSS-баллов уязвимостей. Графики сохраняются в формате PNG.

---

<div align="center">
<span style="color: green;">

## Источники данных

</span>
</div>

<div align="center">

| Источник | Тип | Что дает | Mock-режим |
|---|---|---|---|
| VirusTotal | API | Репутация IP-адресов (malicious, suspicious, harmless) | Имитация ответа |
| Vulners | API | Список уязвимостей с CVSS-баллами | Имитация ответа |
| Suricata | Логи | DNS-запросы и алерты сетевой безопасности | Чтение из файла |

</div>

---

<div align="center">
<span style="color: green;">

## Настройка реальных API (опционально)

</span>
</div>

Для работы с реальными API зарегистрируйтесь на платформах и получите ключи.

**VirusTotal:** https://www.virustotal.com/gui/my-apikey

**Vulners:** https://vulners.com (раздел API KEYS)

Затем укажите ключи в файле `.env`:

```env
MOCK_MODE=false
VIRUSTOTAL_API_KEY=ваш_ключ
VULNERS_API_KEY=ваш_ключ
```

Для Telegram-уведомлений создайте бота через @BotFather и укажите:

```env
TELEGRAM_BOT_TOKEN=ваш_токен
TELEGRAM_CHAT_ID=ваш_chat_id
```
---

<div align="center">
<span style="color: green;">

## Зависимости

</span>
</div>

<div align="center">

| Библиотека | Назначение |
|---|---|
| json | Встроенный модуль Python (не требует установки). Используется для работы с логами и отчетами |     
| requests | HTTP-запросы к API |
| pandas | Анализ и обработка данных |
| matplotlib | Построение графиков |
| seaborn | Визуализация (опционально) |
| python-dotenv | Загрузка переменных из .env |
| rich | Красивый вывод в консоль |

</div>

---

<div align="center">
<span style="color: green;">

## Требования

</span>
</div>

- Python 3.8 или выше.
- Операционная система: Windows, Linux, macOS.

---

<div align="center">
<span style="color: green;">

## Безопасность

</span>
</div>

Проект не содержит реальных вирусов или вредоносных файлов. Все данные для анализа являются имитацией. 
<br>
Скрипт не выполняет реальных блокировок и не взаимодействует с системами защиты. Использование проекта допускается только в образовательных целях.

---

<div align="center">
<span style="color: green;">

## Соответствие критериям оценки

</span>
</div>

<div align="center">

Для наглядности ниже приведена таблица, которая показывает, как именно реализованы требования из задания на максимальный балл.

| Критерий из задания | Балл | Где реализовано |
|---|---|---|
| Использованы минимум два источника данных (API или логи) | 1 | Модуль `sources/` содержит три источника: API VirusTotal, API Vulners и логи Suricata |
| Скрипт корректно выполняется и выводит результат анализа | 2 | Скрипт отрабатывает полный цикл от сбора данных до формирования отчетов без ошибок |
| Реализовано простое реагирование (сообщение или имитация блокировки) | 2 | Модуль `analysis/responder.py` имитирует блокировку IP и отправляет уведомления в консоль и Telegram |
| Создан и сохранен отчет в формате JSON или CSV | 1 | Модуль `reports/reporter.py` сохраняет данные в JSON, CSV и дополнительно в HTML |
| Создан и сохранен график в формате PNG | 1 | Модуль `reports/charts.py` строит два графика (топ-5 IP и распределение CVSS) и сохраняет их в PNG |
| Подготовлено краткое описание работы скрипта | 1 | Данный README-файл содержит полное описание архитектуры, этапов работы и инструкций по запуску |

</div>

<br>

<div align="center">

### Выполнено сверх задания (на оценку 9-10)

</div>

<br>
Помимо обязательных требований, в проекте реализованы дополнительные возможности, которые выходят за рамки программы:

- Интеграция трех источников данных вместо минимальных двух (VirusTotal, Vulners, Suricata).
- Генерация отчетов сразу в трех форматах: JSON (для машинной обработки), CSV (для таблиц) и HTML (для визуального просмотра).
- Отправка уведомлений в Telegram (с поддержкой реального бота при наличии токена).
- Использование библиотеки `rich` для красивого форматирования вывода в консоль с цветами и таблицами.
- Гибкая настройка через файл `.env` с поддержкой mock-режима (имитация API без необходимости получать реальные ключи).
- Продуманная модульная архитектура: код разделен на независимые пакеты (`sources`, `analysis`, `reports`), что упрощает поддержку и расширение.
- Код полностью документирован, а схема архитектуры встроена прямо в README.
- Скрипт-генератор `generate_logs.py` на 3000 строк реалистичных данных.
- Модульная архитектура проекта.

---

<div align="center">

**Threat Monitor** — Автоматизированный мониторинг и реагирование на угрозы

Сделано в рамках итогового задания по Python

[![GitHub](https://img.shields.io/badge/GitHub-Axe1592--code-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/Axe1592-code)

</div>
