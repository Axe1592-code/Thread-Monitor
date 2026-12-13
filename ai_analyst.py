import os
import config

try:
    from groq import Groq
except ImportError:
    Groq = None

def generate_ai_summary(risk_data: dict) -> str:
    """Генерирует текстовое заключение по самым опасным IP через LLM"""
    threats = risk_data.get("threats", [])
    if not threats:
        return "AI-аналитик: критических угроз не обнаружено. Система в безопасности"

    top_threat = threats[0]
    ip = top_threat['ip']
    score = top_threat['score']
    level = top_threat['level']
    factors = top_threat['factors']

    api_key = os.getenv("GROQ_API_KEY", "")

    if not api_key or "your_" in api_key or Groq is None:
        return (
            f"Аналитик SOC (MOCK): Обнаружена угроза {level} уровня для IP {ip}.\n"
            f"Суммарный риск составляет {score} баллов. Факторы: {factors}.\n"
            f"Рекомендация: заблокировать IP на межсетевом экране и изолировать хост."
        )

    client = Groq(api_key=api_key)
    prompt = (
        f"Ты — senior-аналитик SOC. Напиши краткое заключение по угрозе.\n"
        f"IP: {ip}\nУровень риска: {level}\nБаллы: {score}\nФакторы: {factors}\n"
        f"Опиши, в чем опасность и что нужно сделать. ВАЖНО: НЕ используй звездочки (**) и Markdown."
    )

    try:
        chat_completion = client.chat.completions.create(
            messages=[{"role": "user", "content": prompt}],
            model="openai/gpt-oss-120b",
            temperature=0.3,
            max_tokens=4096,
        )
        return chat_completion.choices[0].message.content.strip()
    except Exception as e:
        return f"AI-аналитик: Ошибка генерации ответа ({e})"

def generate_custom_ip_summary(ip: str, history_events: list) -> str:
    """Анализирует конкретный IP через LLM на основе истории инцидентов"""
    api_key = os.getenv("GROQ_API_KEY", "")

    context = f"IP-адрес: {ip}\n"
    if history_events:
        context += f"Найдено {len(history_events)} исторических инцидентов:\n"
        for ev in history_events[:10]:
            context += f"- {ev[0]}: {ev[2]} (Детали: {ev[3]})\n"
    else:
        context += "В базе данных нет записей об этом IP.\n"

    if not api_key or "your_" in api_key or Groq is None:
        if history_events:
            return (
                f"[MOCK AI Агент]\n"
                f"IP {ip} проанализирован.\n"
                f"Исторических инцидентов в базе: {len(history_events)}.\n"
                f"Рекомендация: На основе доступных данных IP выглядит подозрительным. "
                f"Рекомендуется проверить его через VirusTotal и добавить в черный список."
            )
        else:
            return (
                f"[MOCK AI Агент]\n"
                f"IP {ip} не найден в нашей базе инцидентов.\n"
                f"Рекомендация: IP выглядит чистым. Рекомендуется добавить его в белый список или проигнорировать."
            )

    client = Groq(api_key=api_key)
    prompt = (
        f"Ты — senior-аналитик SOC. Проведи глубокий анализ IP-адреса.\n"
        f"Данные:\n{context}\n"
        f"Напиши отчет: 1. Оценка угрозы. 2. Анализ рисков. 3. Рекомендации.\n"
        f"ВАЖНО: НЕ используй звездочки (**) и Markdown. Пиши обычным текстом с абзацами."
    )

    try:
        chat_completion = client.chat.completions.create(
            messages=[{"role": "user", "content": prompt}],
            model="openai/gpt-oss-120b",
            temperature=0.4,
            max_tokens=4096,
        )
        return chat_completion.choices[0].message.content.strip()
    except Exception as e:
        return f"Ошибка при обращении к AI: {e}"