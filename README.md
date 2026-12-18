<div align="center">

<img src="https://capsule-render.vercel.app/api?type=rect&color=F85149&height=2&width=100%" />

<img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=600&size=28&duration=3000&pause=1000&color=F85149&center=true&vCenter=true&width=700&lines=THREAT+MONITOR;%D0%90%D0%B2%D1%82%D0%BE%D0%BC%D0%B0%D1%82%D0%B8%D0%B7%D0%B8%D1%80%D0%BE%D0%B2%D0%B0%D0%BD%D0%BD%D1%8B%D0%B9+%D0%BC%D0%BE%D0%BD%D0%B8%D1%82%D0%BE%D1%80%D0%B8%D0%BD%D0%B3+%D1%83%D0%B3%D1%80%D0%BE%D0%B7;Python+%C2%B7+FastAPI+%C2%B7+AI+%C2%B7+ML+%C2%B7+Docker" alt="Typing SVG" />

<img src="https://capsule-render.vercel.app/api?type=rect&color=F85149&height=2&width=100%" />

# 🛡️ THREAT MONITOR
**Автоматизированный мониторинг и реагирование на угрозы**
<br>
*Полноценный SOC-инструмент с AI-аналитиком, машинным обучением, базой данных и веб-дашбордом.*

<br>

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![Docker](https://img.shields.io/badge/Docker-24.0%2B-2496ED?style=for-the-badge&logo=docker&logoColor=white)](https://docker.com)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.165%2B-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![Pandas](https://img.shields.io/badge/Pandas-3.1%2B-150458?style=for-the-badge&logo=pandas&logoColor=white)](https://pandas.pydata.org)
[![Matplotlib](https://img.shields.io/badge/Matplotlib-3.7%2B-11557C?style=for-the-badge&logo=matplotlib&logoColor=white)](https://matplotlib.org)
[![Seaborn](https://img.shields.io/badge/Seaborn-0.12%2B-4C72B0?style=for-the-badge&logo=python&logoColor=white)](https://seaborn.pydata.org)
[![python-multipart](https://img.shields.io/badge/python--multipart-0.0.9%2B-F39C12?style=for-the-badge&logo=python&logoColor=white)](https://pypi.org/project/python-multipart/)
[![Uvicorn](https://img.shields.io/badge/Uvicorn-0.55%2B-499848?style=for-the-badge&logo=uvicorn&logoColor=white)](https://www.uvicorn.org/)
[![Jinja2](https://img.shields.io/badge/Jinja2-3.1%2B-B41717?style=for-the-badge&logo=jinja&logoColor=white)](https://jinja.palletsprojects.com/)
[![Pytest](https://img.shields.io/badge/Pytest-8.0%2B-0A9EDC?style=for-the-badge&logo=pytest&logoColor=white)](https://pytest.org/)
[![Requests](https://img.shields.io/badge/Requests-2.31%2B-2CA5E0?style=for-the-badge&logo=python&logoColor=white)](https://requests.readthedocs.io)
[![python-dotenv](https://img.shields.io/badge/python--dotenv-1.0%2B-ECD53F?style=for-the-badge&logo=python&logoColor=black)](https://pypi.org/project/python-dotenv/)
[![Rich](https://img.shields.io/badge/Rich-13.0%2B-8A2BE2?style=for-the-badge&logo=python&logoColor=white)](https://rich.readthedocs.io)
[![Scikit-Learn](https://img.shields.io/badge/Scikit--Learn-1.8%2B-F7931E?style=for-the-badge&logo=scikitlearn&logoColor=white)](https://scikit-learn.org)
[![JSON](https://img.shields.io/badge/JSON-built--in-28A745?style=for-the-badge&logo=json&logoColor=white)](https://docs.python.org/3/library/json.html)
[![Groq AI](https://img.shields.io/badge/Groq_AI-0.4%2B-FF6B6B?style=for-the-badge&logo=openai&logoColor=white)](https://groq.com)

</div>

---

<div align="center">
<span style="color: green;">

## 📖 Описание проекта

</span>
</div>

**Threat Monitor** — это платформа для мониторинга безопасности, которая собирает данные из 5 источников, анализирует их с помощью машинного обучения (KMeans) и искусственного интеллекта (Groq LLM), а затем автоматически реагирует на угрозы. 

Проект создан в рамках **итогового задания по курсу Python** в магистратуре по направлению «Кибербезопасность». В ходе работы были выполнены как базовые требования, так и **задания повышенной сложности (Блок А и Блок Б)**.
<br>

<div align="center">

> ⚠️ **Внимание:** Проект создан в образовательных целях. Использование против чужих систем без разрешения незаконно.

</div>

![Демо работы](docs/demo.gif)

<br>

**Ключевые возможности:**

- **5 источников данных:** VirusTotal, Vulners, AbuseIPDB, AlienVault OTX, логи Suricata.
- **Собственный Risk Score:** расчет риска на основе 3 факторов.
- **AI-Аналитик (LLM):** генерация подробных заключений и рекомендаций через Groq (модель GPT-OSS-120B).
- **ML-детектор:** поиск аномалий в логах с помощью KMeans (scikit-learn).
- **Умное реагирование:** Критический риск — блокировка + Telegram, Высокий — Telegram, низкий — лог.
- **База данных SQLite:** история инцидентов с пагинацией.
- **Веб-дашборд (FastAPI):** кнопки запуска анализа и встроенный AI-Агент.
- **Авто-обновление:** JS каждые 3 секунды проверяет новый отчет и обновляет страницу.
- **Отчеты:** JSON, CSV (с корректной кодировкой для Excel) и HTML.
- **Графики:** топ-5 IP, распределение CVSS, распределение уровней риска.
- **Docker:** полная контейнеризация.
- **Тесты:** покрытие pytest для модуля анализа.

---
<div align="center">
<span style="color: green;">

## Архитектура проекта

![Архитектура проекта](docs/architecture_.png) 

</span>
</div>

---

<div align="center">
<span style="color: green;">

## Структура репозитория

</span>
</div>

```text
thread_monitor/
├── analysis/               # Модули анализа и реагирования
│   ├── __init__.py         # Инициализация пакета (экспорт функций)
│   ├── analyzer.py         # Пандас-анализ, риск-скоринг, ML (KMeans)
│   └── responder.py        # Логика реагирования (блокировки, TG)
├── data/                   # Логи Suricata (тест и бой)
│   ├── suricata_test.log   # Логи для MOCK-режима (маленькие)
│   └── suricata.log        # Логи для боевого режима (3000 строк)
├── docs/                   # Содержит документацию
│   ├── architecture.png    # Архитектура проекта (отрисовка более менее приемлемая)
│   ├── demo.git            # Короткая демонстрация на главной странице
│   ├── index.html          # Стартовая страничка проекта
│   └── intro.mp3           # Музыкальное сопровождение проекта
├── output/                 # Сгенерированные отчеты, графики, скриншоты
│   ├── Боевой режим/       # Результаты с реальными ключами API
│   └── Тестовый режим/     # Результаты с MOCK-данными
├── reports/                # Генерация отчетов и графиков
│   ├── __init__.py         # Инициализация пакета
│   ├── charts.py           # Построение графиков (matplotlib, seaborn)
│   └── reporter.py         # Сохранение в JSON, CSV, HTML
├── sources/                # Клиенты API
│   ├── __init__.py         # Инициализация пакета
│   ├── abuseipdb.py        # Клиент AbuseIPDB
│   ├── alienvault.py       # Клиент AlienVault OTX
│   ├── suricata.py         # Парсер логов Suricata
│   ├── virustotal.py       # Клиент VirusTotal
│   └── vulners.py          # Клиент Vulners
├── templates/              # HTML-шаблоны для FastAPI
│   ├── dashboard.html      # Главная страница веб-дашборда
│   ├── history.html        # Страница хранения историчности
│   └── agent.html          # Страница AI-агента
├── tests/                  # Автотесты
│   └── test_analyzer.py    # Тесты для модуля анализа (pytest)
├── .dockerignore           # Исключения для сборки Docker
├── .env.example            # Шаблон переменных окружения
├── .gitattributes.         # Правило для исклбчения HTML из статистики (визуал, все таки проект Python)
├── .gitignore              # Исключения для Git
├── ai_analyst.py           # Модуль интеграции с LLM (Groq)
├── config.py               # Загрузка .env и константы
├── database.py             # Работа с SQLite (история)
├── docker_entrypoint.py    # Точка входа для Docker (авто-запуск)
├── docker-compose.yml      # Конфигурация для запуска контейнера
├── Dockerfile              # Инструкция для сборки Docker-образа
├── generate_logs.py        # Генератор логов Suricata
├── logger.py               # Настройка логирования в файл
├── main.py                 # Точка входа (CLI + меню)
├── pytest.ini              # Конфигурация для pytest
├── requirements.txt        # Список зависимостей
├── web_dashboard.py        # Логика веб-сервера (FastAPI)
└── README.md               # Документация проекта
```
---

<div align="center">
<span style="color: green;">

## Быстрый старт

</span>
</div>

Проект можно запустить двумя способами: через **Docker** (самый простой, ничего не нужно устанавливать) или **локально** (если хотите запустить на чистом Python)

Начните с клонирования:

   ```bash
   git clone https://github.com/Axe1592-code/Thread-Monitor.git
   cd Thread-Monitor
   ```

Далее, перед началом работы в любом из вариантов нужно подготовить файл с настройками

<div align="center">

### Подготовка окружения (обязательно для всех)

</div>

<br>

1. Скопируйте шаблон настроек в рабочий файл:
   ```bash
   cp .env.example .env
   ```
   
2. Откройте созданный файл ```.env.```
   
3. Убедитесь, что там написано ```MOCK_MODE=true```
   (В этом режиме API-ключи не нужны, скрипт использует имитацию. Если вы хотите протестировать с реальными API, впишите свои ключи и поменяйте на MOCK_MODE=false)

<div align="center">

### Вариант 1. Запуск через Docker (Рекомендуется)

</div>

<br>

Этот способ не требует установки Python и библиотек. Все уже упаковано в контейнер.

1. Установите и запустите Docker Desktop.
Скачать можно с официального сайта (https://www.docker.com/products/docker-desktop/). После установки запустите его и дождитесь, пока иконка в трее станет зеленой. 

2. Откройте терминал в папке с проектом и выполните команду для сборки и запуска:

   ```bash
   docker compose up -d --build
   ```
(Флаг -d означает, что контейнер запустится в фоне. Первая сборка может занять пару минут).

3. Откройте веб-дашборд:
   
Перейдите в браузере по адресу: ```http://localhost:9090```

4. Вход в консольное меню внутри Docker:

   ```bash
   docker exec -it threat_monitor_app python main.py
   ```

5. Остановить проект можно командой:

   ```bash
   docker compose down
   ```

<div align="center">

### Вариант 2. Локальный запуск (Без Docker)

</div>

1. Проверьте наличие Python.
В терминале введите ```python --version``` (должна быть версия 3.8 или выше).

Если работаете в Linux и Python не установлен:

   ```bash
   sudo apt update
   sudo apt install python3 python3-pip python3-venv -y 
   ```

2. Создайте виртуальное окружение и активируйте его:
   
На Windows:

   ```bash
   python -m venv venv
   venv\Scripts\activate
   ```

На macOS/Linux:

   ```bash
   python3 -m venv venv
   source venv/bin/activate
   ```

1. Установите все зависимости:

   ```bash
   pip install -r requirements.txt
   ```

2. Запустите главное меню:

   ```bash
   python main.py
   ```


<div align="center">

### Что делать дальше? (Проверка работы)

</div>

1. В консольном меню выберите пункт 1 (Запустить анализ). Скрипт соберёт данные, прогонит через AI и создаст отчёты в папке output/.

2. Если вы запускали через Docker, просто обновите страницу в браузере (http://localhost:9090), чтобы увидеть свежие данные.

3. В веб-дашборде нажмите кнопку «AI Агент», введите любой IP-адрес (например, 185.220.101.5) и получите подробное заключение от нейросети.

<br>

ВАЖНО: РАБОТА AI-АГЕНТА ЗАВИСИТ ОТ КЛЮЧА API. Если ключ прописан - будет просто космос (подробное описание) но в таком случае включайте VPN!!! Без VPN даже с введенным ключом будет падать в ошибку. Если ключ отсутствует значит AI-агент предоставит ответ по заранее написанному шаблону.

---

<div align="center">
<span style="color: green;">

## **Пример вывода**

</span>
</div>

ТЕСТОВЫЙ MOCK - РЕЖИМ!

![Отработанный скрипт](output/Тестовый%20режим/Отработанный_скрипт_тестовый_режим.png)

Боевой режим!

![Настройка API](output/Боевой%20режим/Настройка_API_боевой_режим.jpg)

![Отработанный скрипт](output/Боевой%20режим/Отработанный_скрипт_боевой_режим.png)

![Уведомление в боте](output/Боевой%20режим/Скрин_уведомление_в_боте_боевой_режим.jpg)

Все скрины работы скрипта обоих режимов лежат в ```output/```

---

<div align="center">
<span style="color: green;">

## Описание работоспособности

</span>
</div>

Проект представляет собой полноценный конвейер обработки данных безопасности. Работа системы разбита на 5 логических этапов.

### **Этап 1. Сбор данных**
Скрипт обращается к пяти источникам. Первый и главный — логи Suricata, которые загружаются из файла `data/suricata.log` (или `suricata_test.log`) в формате построчного JSON. Остальные четыре — это API для проверки репутации: **VirusTotal**, **AbuseIPDB** и **AlienVault OTX** (проверка IP-адресов), а также **Vulners** (поиск уязвимостей по ключевым словам). В `MOCK_MODE` ответы API имитируются, что позволяет запустить скрипт без регистрации и ключей.

### **Этап 2. Анализ данных**
Модуль `analysis/analyzer.py` использует библиотеку `pandas`. Он выполняет три задачи:
1. Подсчет частоты DNS-запросов от каждого IP.
2. Извлечение алертов Suricata с указанием сигнатуры и уровня критичности.
3. Фильтрация уязвимостей по CVSS-баллу (порог 7.0).
IP-адрес считается подозрительным, если от него поступило много DNS-запросов или если он фигурирует в алертах. Дополнительно здесь работает **ML-детектор (KMeans)**, который ищет аномалии в поведении IP.

### **Этап 3. Риск-скоринг и Реагирование**
Модуль `analysis/analyzer.py` рассчитывает **Risk Score** для каждого IP по формуле (детекты VT + DNS-активность + алерты). В зависимости от уровня риска, модуль `responder.py` применяет разные действия:
- **Критический** — имитация блокировки + уведомление в Telegram.
- **Высокий** — только уведомление в Telegram.
- **Средний / Низкий** — запись события в журнал.
Уведомления в Telegram отправляются реально, если в `.env` заданы токен и `chat_id`.

### **Этап 4. Отчет и визуализация**
Модуль `reports/reporter.py` сохраняет результаты в трех форматах: **JSON** (полная структура), **CSV** (список действий с поддержкой Excel) и **HTML** (визуализация с таблицами). Модуль `charts.py` строит три графика: топ-5 IP по DNS, распределение CVSS-баллов и распределение по уровням риска. Графики сохраняются в PNG.

### **Этап 5. AI-анализ инцидентов**
Модуль `ai_analyst.py` отправляет данные о самой опасной угрозе в большую языковую модель (LLM) через **Groq API**. Нейросеть (модель `openai/gpt-oss-120b`) анализирует контекст и генерирует подробный отчет на русском языке с оценкой опасности и конкретными рекомендациями для администратора.

---

<div align="center">
<span style="color: green;">

## Источники данных

</span>
</div>

<div align="center">

| Источник | Тип | Что дает | Mock-режим |
|---|---|---|---|
| VirusTotal | API | Репутация IP-адресов (детекты антивирусов) | Имитация ответа |
| AbuseIPDB | API | База жалоб на IP-адреса (abuse score) | Имитация ответа |
| AlienVault OTX | API | Открытый обмен индикаторами (pulses) | Имитация ответа |
| Vulners | API | Список уязвимостей с CVSS-баллами | Имитация ответа |
| Suricata | Логи | DNS-запросы и алерты сетевой безопасности | Чтение из файла |

</div>

---

<div align="center">
<span style="color: green;">

## Настройка реальных API (опционально)

</span>
</div>

По умолчанию проект работает в `MOCK_MODE=true` (имитация). Для работы с реальными данными зарегистрируйтесь на платформах и получите бесплатные ключи.

1. **VirusTotal:** https://www.virustotal.com/gui/my-apikey
2. **Vulners:** https://vulners.com (раздел API KEYS)
3. **AbuseIPDB:** https://www.abuseipdb.com/ (раздел API)
4. **AlienVault OTX:** https://otx.alienvault.com/ (раздел Settings -> API Key)
5. **Groq (AI):** https://console.groq.com/ (раздел API Keys)

Затем укажите ключи в файле `.env`:

```env
MOCK_MODE=false
VIRUSTOTAL_API_KEY=ваш_ключ
VULNERS_API_KEY=ваш_ключ
ABUSEIPDB_API_KEY=ваш_ключ
ALIENVAULT_API_KEY=ваш_ключ
GROQ_API_KEY=ваш_ключ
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
| fastapi | Веб-фреймворк для дашборда |
| uvicorn | ASGI-сервер для запуска FastAPI |
| jinja2 | Шаблонизатор для HTML-страниц |
| python-multipart | Обработка форм в FastAPI |
| pytest | Фреймворк для автотестов |
| groq | Клиент для работы с LLM (AI) |
| scikit-learn | Машинное обучение (KMeans) |

</div>

---

<div align="center">
<span style="color: green;">

## Требования

</span>
</div>

- Python 3.8 или выше.
- Операционная система: Windows, Linux, macOS.
- (Опционально) Docker Desktop для запуска в контейнере.

---

<div align="center">
<span style="color: green;">

## Безопасность

</span>
</div>

Проект не содержит реальных вирусов или вредоносных файлов. Все данные для анализа являются имитацией. 
<br>
Скрипт не выполняет реальных блокировок сетевого оборудования и не взаимодействует с системами защиты. Использование проекта допускается только в образовательных целях.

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
| Использованы минимум два источника данных (API или логи) | 1 | Модуль `sources/` содержит 5 источников: API VirusTotal, API Vulners, API Alienvault, API Abuseipdb и логи Suricata |
| Скрипт корректно выполняется и выводит результат анализа | 2 | Скрипт отрабатывает полный цикл от сбора данных до формирования отчетов без ошибок |
| Реализовано простое реагирование (сообщение или имитация блокировки) | 2 | Модуль `analysis/responder.py` имитирует блокировку IP и отправляет уведомления в консоль и Telegram |
| Создан и сохранен отчет в формате JSON или CSV | 1 | Модуль `reports/reporter.py` сохраняет данные в JSON, CSV и дополнительно в HTML, а также создает файл txt с ответом AI агента |
| Создан и сохранен график в формате PNG | 1 | Модуль `reports/charts.py` строит 3 графика (топ-5 IP,  распределение CVSS и график распределения угроз по уровням риска) и сохраняет их в PNG |
| Подготовлено краткое описание работы скрипта | 1 | Данный README-файл содержит полное описание архитектуры, этапов работы и инструкций по запуску |

</div>

<br>

<div align="center">

### Выполнено сверх задания (на оценку 9-10)

</div>

<br>
Помимо обязательных требований, в проекте реализованы дополнительные возможности, которые выходят за рамки программы:

- Интеграция 5 источников данных вместо минимальных двух (VirusTotal, Vulners, Suricata).
- Генерация отчетов сразу в трех форматах: JSON (для машинной обработки), CSV (для таблиц) и HTML (для визуального просмотра), а также сохранения заключения AI агента в txt формате.
- Построение трех графиков (включая распределение по уровням риска).
- Отправка уведомлений в Telegram (с поддержкой реального бота при наличии токена).
- Использование библиотеки rich для красивого форматирования вывода в консоль.
- Продуманная модульная архитектура: код разделен на независимые пакеты (sources, analysis, reports).
- Добавлен веб-дашборд на FastAPI с кнопками управления и встроенным AI-Агентом.
- Использование машинного обучения (KMeans) для поиска аномалий.
- Интеграция LLM (Groq) для генерации заключений по инцидентам.
- Скрипт-генератор generate_logs.py на 3000 строк реалистичных данных.

<div align="center">

## 🎓 Задание повышенной сложности

</div>

В проекте выполнены **оба блока** задания повышенной сложности, что претендует на оценку 10/10.

<div align="center">

### Блок А (Корреляция данных и оценка риска)

</div>

Скрипт не просто собирает данные, но и сопоставляет их по IP-адресу, вычисляя итоговый уровень опасности.

**Формула оценки риска (Risk Score):**
Для каждого подозрительного IP-адреса рассчитывается сумма баллов на основе трёх факторов:
1. **Детекты VirusTotal:** `min(количество детектов * 5, 50)` — максимум 50 баллов.
2. **DNS-активность Suricata:** `min(количество DNS-запросов * 2, 30)` — максимум 30 баллов.
3. **Алерты Suricata:** `min(количество алертов * 10, 20)` — максимум 20 баллов.

**Уровни риска и реагирование:**
- **Критический (80-100):** Имитация блокировки IP + уведомление в Telegram.
- **Высокий (50-79):** Только уведомление в Telegram.
- **Средний (20-49):** Запись события в журнал (лог).
- **Низкий (1-19):** Запись события в журнал (лог).

**Дополнительный функционал:**
- В отчет (HTML/JSON) добавлена таблица с оценкой риска.
- Строится график `risk_levels_*.png` с распределением угроз по уровням.
- Внедрен ML-детектор (KMeans) для поиска аномалий.
- Внедрен AI-аналитик (Groq LLM) для генерации текстовых заключений.

<div align="center">

### Блок Б (Надёжность и качество кода)

</div>

- **Изоляция секретов:** Все ключи API и настройки хранятся в `.env`. В репозитории выложен только `.env.example` с заглушками
- **Параметры командной строки (argparse):** Скрипт поддерживает запуск с параметрами:
  ```bash
  python main.py --cvss 8.0 --log data/suricata_test.log --format json
  ```
Где ```--cvss``` задает порог опасности уязвимостей, ```--log``` - путь к файлу логов, а ```--format``` - указание формата отчетности
- **Обработка ошибок:** Все API-запросы обернуты в ```try-except```, при 429 — ```time.sleep(60)``` и повторный запрос; битые строки JSON пропускаются; отсутствие файла логов обрабатывается.
- **Логирование:** Все события (запуск, ошибки, сохранение отчетов) записываются в файл ```threat_monitor.log``` через модуль ```logging```.
- **Автотесты:** Для функций анализа написаны 3 теста ```(tests/test_analyzer.py)``` (Проверка анализа логов Suricata, проверка фильтрации уязвимостей по CVSS, проверка поиска malicious IP).

Как запустить автотесты:
  ```bash
  python -m pytest tests/
  ```
**Ожидаемый результат: 3 passed.**

![Запуск тестов и результат](docs/tests.png) 

---

<div align="center">
<span style="color: green;">

## 🔥 Итоговые доработки, а также исправление багов

</span>
</div>

#### Страница истории инцидентов

Веб-дашборд имеет отдельную страницу `http://localhost:9090/history`, где отображаются все записи из базы данных SQLite. Реализованы:
- Фильтрация по уровню риска (критический, высокий, средний, низкий)
- Сортировка: критические инциденты всегда сверху
- Пагинация по 50 записей на страницу
  
#### Авто-обновление дашборда

Страница дашборда автоматически обновляется каждые 3 секунды, если появляется новый отчет (через API эндпоинт `/api/latest`). Это позволяет запускать анализ в фоне и сразу видеть результат без ручной перезагрузки.

#### Дизайн и визуализация

- Белая матрица на фоне (Canvas + JavaScript)
- Неоновые свечения заголовков, карточек и кнопок (CSS)
- Непрозрачный контейнер для читаемости текста
- Единый стиль для дашборда, истории и AI-агента

---

<div align="center">

## 🏁 Проект завершен

**Дата:** 16.12.2026  
**Автор:** Александр Юсов (Axe1592-code)  
**Статус:** Production-ready!

</div>

---

<div align="center">

**Threat Monitor** — Автоматизированный мониторинг и реагирование на угрозы

Сделано в рамках итогового задания по Python.

[![GitHub](https://img.shields.io/badge/GitHub-Axe1592--code-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/Axe1592-code)

</div>
