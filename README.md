# 🛡️ AiThreatModel

**AI-powered STRIDE threat modeling for GitHub repositories.**

AiThreatModel reads your source code, understands the architecture, and generates a comprehensive threat model with interactive data flow diagrams — all powered by Claude AI.

![Python](https://img.shields.io/badge/Python-3.11-blue?logo=python)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?logo=fastapi)
![Claude](https://img.shields.io/badge/Claude-Sonnet_4-orange?logo=anthropic)
![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker)
![License](https://img.shields.io/badge/License-MIT-green)

---

## ✨ Что делает

1. **Клонирует** 1–2 GitHub-репозитория (фронтенд + бэкенд)
2. **Читает исходный код** — файловую структуру и все ключевые файлы
3. **Claude AI анализирует архитектуру** и строит модель угроз по STRIDE
4. **Генерирует Mermaid-диаграмму** потоков данных с маркерами угроз
5. **Показывает результат** в красивом cyber-UI с разбивкой по категориям

## 🎯 Ключевые отличия

| Обычные SAST-сканеры | AiThreatModel |
|---|---|
| Ищут известные паттерны уязвимостей | **Понимает архитектуру** и моделирует угрозы |
| Выдают сотни false positives | Выдает **реальные сценарии атак** с доказательствами из кода |
| Не видят "общую картину" | Строит **диаграмму потоков данных** с trust boundaries |
| Один репозиторий | **1–2 репозитория** (фронт + бэк → единая модель) |

## 🚀 Быстрый старт

### Docker (рекомендуется)

```bash
git clone https://github.com/timderbak/AiThreatModel.git
cd AiThreatModel

cp .env.example .env
# Добавьте ваш ANTHROPIC_API_KEY в .env

docker-compose up -d --build
# Откройте http://localhost:8081
```

### Локально

```bash
git clone https://github.com/timderbak/AiThreatModel.git
cd AiThreatModel

python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# Добавьте ваш ANTHROPIC_API_KEY в .env

uvicorn app.main:app --reload --port 8081
# Откройте http://localhost:8081
```

## ⚙️ Конфигурация

| Переменная | Описание | По умолчанию |
|---|---|---|
| `ANTHROPIC_API_KEY` | API-ключ Anthropic Claude | *обязательно* |
| `MAX_SCANS_PER_HOUR` | Лимит сканирований в час | `10` |

## 🏗️ Архитектура

```
Browser (index.html)
    │
    │  POST /api/scan  { github_urls[], app_description, language }
    ▼
FastAPI (app/main.py)
    │
    ├── 📥 clone_repo()          — клонирование через git
    ├── 📖 read_all_source_code() — чтение всех исходников  
    ├── 🧠 generate_threat_model() — Claude API → STRIDE-анализ
    │
    ├── GET /api/scan/{id}       — SSE stream (прогресс)
    └── GET /api/scan/{id}/report — JSON ThreatModelReport
```

### Структура проекта

```
aithreatmodel/
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── .env.example
└── app/
    ├── main.py                     # FastAPI, SSE, фоновые задачи
    ├── config.py                   # Pydantic Settings
    ├── models.py                   # STRIDE-модели, DataFlowDiagram
    ├── services/
    │   ├── git_service.py          # clone_repo(), cleanup_repo()
    │   ├── scanner_service.py      # collect_file_tree(), read_all_source_code()
    │   └── threat_service.py       # generate_threat_model() → Claude API
    ├── prompts/
    │   └── threat_model_prompt.py  # STRIDE system prompt
    └── static/
        └── index.html              # Cyber-themed SPA с Mermaid
```

## 📊 STRIDE-категории

Каждая угроза классифицируется по одной из 6 категорий STRIDE:

| Категория | Что проверяет |
|---|---|
| 🎭 **Spoofing** | Подделка идентификации (auth bypass, session hijacking) |
| ✏️ **Tampering** | Модификация данных (SQL injection, parameter tampering) |
| 🔇 **Repudiation** | Отсутствие аудита (missing logs, no audit trail) |
| 👁️ **Information Disclosure** | Утечка данных (exposed secrets, verbose errors) |
| 💣 **Denial of Service** | Отказ в обслуживании (no rate limits, resource exhaustion) |
| ⬆️ **Elevation of Privilege** | Повышение привилегий (IDOR, missing role checks) |

## 🖥️ UI

- **Тёмная кибер-тема** — deep navy + cyan/electric blue акцент
- **Интерактивная Mermaid-диаграмма** — потоки данных с маркерами угроз
- **Раскрывающиеся карточки угроз** — сценарий атаки, последствия, меры защиты
- **Двуязычный интерфейс** — RU / EN переключатель
- **STRIDE-разбивка** — цветовое кодирование по категориям

## 📡 API

### POST `/api/scan`

```json
{
  "github_urls": ["https://github.com/owner/backend", "https://github.com/owner/frontend"],
  "app_description": "E-commerce платформа с микросервисной архитектурой",
  "language": "ru"
}
```

**Ответ:**
```json
{ "scan_id": "uuid-here" }
```

### GET `/api/scan/{scan_id}` — SSE stream

Возвращает поток событий с прогрессом и финальным результатом.

### GET `/api/scan/{scan_id}/report` — полный отчёт

Возвращает `ThreatModelReport` в JSON.

## 🔒 Безопасность

- Поддерживаются **только публичные** GitHub-репозитории
- Репозитории клонируются во временную директорию и **удаляются после анализа**
- Размер репозитория ограничен **100 MB**
- Таймаут клонирования **60 секунд**
- Rate limiting: **10 сканирований/час** (настраивается)

---

**Built by [SWAGA SECURITY](https://github.com/timderbak)**
