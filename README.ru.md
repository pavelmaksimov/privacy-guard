# privacy-guard

Локальный fail-closed шлюз обезличивания ПДн и секретов, тонкий CLI без внешних зависимостей, хуки контроля путей (`PreToolUse` / `.guarded`) и read-only red-team аудитор для ИИ-агентов (Claude Code, Cursor, Google Antigravity, OpenCode, Codex CLI).

[English version](README.md)

`privacy-guard` закрывает границу между личными данными (PDF, DOCX, XLSX, сканы, почта, личные кабинеты в браузере, защищённые папки) и облачными LLM. Проверка документов, OCR, NER, поиск секретов и верификация локальной нейросетью идут **полностью на вашей машине или домашнем сервере**. Во внешнюю модель уходит только очищенный текст с обратимыми плейсхолдерами (`[PERSON_1]`, `[PASSPORT_1]`, `[SECRET_1]`).

## Что входит в пакет

- **Двухскоростной локальный шлюз (`FastAPI`):**
  - **Быстрый контур (`fast`, 40–150 мс):** детерминированные правила (алгоритм Луна, СНИЛС, российские и загранпаспорта, разорванные 6-значные номера в таблицах, OCR-гомоглифы, приватные URL, пароли и токены) + параллельный запуск `redmadrobot-rnd/rubert-base-pii-ner` и `CobuildX-AI/cbx-secrets-detector-32M`.
  - **Глубокий и строгий контур (`deep` / `strict`):** локальный `llama.cpp` (`Qwen3-4B-Instruct-2507` или `gemma-4-E4B-it` на CPU или Vulkan iGPU) с остаточным премаскированием, одноразовыми nonce-границами `<UNTRUSTED_DOC_...>` против prompt injection и строгой JSON-схемой.
  - **Автоэскалация по триггерам:** при упоминании паспорта, УФМС/МВД, СНИЛС/2-НДФЛ, ЕГРН/кадастра, кредитов, ипотеки, медицинских анализов, ЗАГС или оклада шлюз принудительно переводит даже `mode=fast` в `deep + strict` (fail-closed `503`, если локальная LLM недоступна).
- **Инспектор документов и офлайн-OCR (`OCRia-nano-1.5`):** удаляет метаданные, комментарии, скрытые ссылки и удалённый текст из `.docx` и `.xlsx`, блокирует XXE, zip-бомбы, неподдерживаемые медиа (`.emf`), превышение лимитов и битый/повёрнутый OCR (`BLOCKED_GARBLED_OCR`, код выхода `3`).
- **Тонкий CLI без зависимостей (`privacy-guard`):** только стандартная библиотека Python 3.11+. Никогда не печатает таблицу замен (`vault`) в `stdout` — сохраняет её в файл с правами `0600` и умеет восстанавливать плейсхолдеры локально через `demask --out`.
- **Хуки путей (`hooks/privacy-path-guard.mjs`):** делят файловую систему на зоны `allow`, `guard` и `deny`, поддерживают маркеры `.guarded` в любой папке, перехватывают обходы через симлинки и работают в Claude Code, Cursor, Antigravity, ZCode, OpenCode, pi и omp.
- **Read-only red-team аудитор (`privacy-guard-audit`) и синтетический бенчмарк:** проверяют реальный обезличенный вывод сильной открытой моделью-судьёй. Сырые находки и реестр лежат только в зоне `deny` (`0700`/`0600`), а безопасный отчёт проходит через детерминированный **Anti-Leak Guard**.

## Быстрый старт через вашего ИИ-агента

Вставьте этот запрос в Claude Code, Cursor или Antigravity:

```text
Установи и настрой https://github.com/pavelmaksimov/privacy-guard на этой машине:
1. Поставь CLI без зависимостей: `uv tool install git+https://github.com/pavelmaksimov/privacy-guard`.
2. Подними локальный шлюз в Docker (`docker/docker-compose.yml`, на AMD/Intel iGPU добавь `docker/docker-compose.vulkan.yml`) и проверь `privacy-guard health --json`.
3. Скопируй `hooks/privacy-paths.example.json` в `~/.config/privacy-guard/privacy-paths.json`, установи `skills/privacy-guard/SKILL.md` и подключи `hooks/privacy-path-guard.mjs` в PreToolUse-хук харнесса.
```

## Установка и запуск

### 1. CLI (без сторонних пакетов)

```bash
uv tool install git+https://github.com/pavelmaksimov/privacy-guard
export PRIVACY_GUARD_URL="http://127.0.0.1:18090"
```

### 2. Локальный сервер в Docker

Положите веса моделей в `./models/` (`llm/Qwen3-4B-Instruct-2507-Q4_K_M.gguf`, `hf/`, `cbx-32m/`, `liteparse/models/`) и запустите стек:

```bash
# На CPU
docker compose -f docker/docker-compose.yml up -d --build

# На встроенной GPU AMD / Intel через Vulkan (/dev/dri)
docker compose -f docker/docker-compose.yml -f docker/docker-compose.vulkan.yml up -d --build

privacy-guard health --json
```

### 3. Основные команды CLI

```bash
# Проверить зону приватности пути (коды выхода: 0=allow, 10=guard, 20=deny)
privacy-guard check-path ~/Documents/contract.pdf --json

# Обезличить текст (vault уходит только в файл 0600, не в stdout)
privacy-guard redact --mode auto --file ~/Documents/note.txt --vault-out /tmp/pg-vault.json --json

# Проверить, распознать OCR и обезличить документ или скан (код 3 при BLOCKED_*)
privacy-guard redact-doc ~/Documents/scan.pdf --mode auto --vault-out /tmp/pg-vault.json --json

# Прочитать страницу личного кабинета в Chrome CDP (по умолчанию fast, автоэскалация на триггерах)
privacy-guard read-cdp-page --cdp 9222 --mode fast --json

# Прочитать письмо из разрешённого ящика по Chrome CDP
privacy-guard read-gmail --cdp 9222 --allowed-mailbox you@gmail.com --mode auto --json
privacy-guard read-yandex-mail --cdp 9222 --allowed-mailbox you@yandex.ru --mode auto --json

# Локально восстановить плейсхолдеры прямо в файл (в stdout не печатает)
privacy-guard demask --vault /tmp/pg-vault.json --file /tmp/reply-masked.txt --out /tmp/reply-final.txt --json
```

### 4. Хуки контроля путей и маркер `.guarded`

Скопируйте [`hooks/privacy-paths.example.json`](hooks/privacy-paths.example.json) в `~/.config/privacy-guard/privacy-paths.json` и подключите [`hooks/privacy-path-guard.mjs`](hooks/privacy-path-guard.mjs) к `PreToolUse` (поддерживаются `--harness claude|cursor|antigravity|zcode` и импорт `evaluateToolCall` для OpenCode / pi / omp).

Положите пустой файл `.guarded` в любую папку, чтобы перевести её и все подпапки в режим `guard` (`auto`). Если написать в первой строке `fast`, `auto` или `deep`, режим зафиксируется явно.

## Сравнение локальных моделей (AMD Radeon Vega 8, Vulkan)

Замеры на 16 синтетических RU/EN кейсах ([`benchmarks/run_benchmark.py`](benchmarks/run_benchmark.py), подробности в [`benchmarks/results/SUMMARY.md`](benchmarks/results/SUMMARY.md)):

| Модель (`Q4_K_M`) | Recall LLM | FP LLM | E2E Recall (весь конвейер) | E2E FP | Среднее время E2E |
| --- | ---: | ---: | ---: | ---: | ---: |
| **`Qwen3-4B-Instruct-2507`** | **93,44%** | 14,29% | **98,36%** (60/61) | 11,43% | 8,83 с |
| **`gemma-4-E4B-it`** | 86,89% | **0,0%** | 93,44% (57/61) | **0,0%** | **4,38 с (в 2× быстрее)** |
| **`Qwen3.5-4B`** (`--reasoning off`) | 85,25% | **0,0%** | — | — | — |
| **`RusMind-Sokol-4.7`** (8,9B, `--reasoning off`) | 72,13% | **0,0%** | — | — | — |

**Выбор модели:** для максимальной защиты от утечек остаётся `Qwen3-4B-Instruct-2507-Q4_K_M` (лучший recall и 2,4 ГиБ памяти). Если важнее скорость и нулевые ложные срабатывания — `gemma-4-E4B-it-Q4_K_M` (`LLM_DISABLE_THINKING=1`) работает вдвое быстрее в полном конвейере.

В многораундовом red-team аудите через `privacy-guard-audit` (более 530 реальных писем, сканов и гибридных OCR-PDF, личных кабинетов маркетплейсов в режиме `fast` и экранов веб-мессенджеров под проверкой `Qwen4-35B-A3B` через изолированный E2E SSH-туннель) контур вышел на **0 `HIGH`-утечек**, а битые сканы и OCR-галлюцинации стабильно отсекаются fail-closed гейтом `BLOCKED_GARBLED_OCR`.

## Проверка и тесты

```bash
uv run --with pytest --with openpyxl pytest -v
node --test tests/test_path_guard.mjs
```

Для безопасной работы агентов с API-токенами и `.env` без чтения значений используйте в связке с [`secret-broker`](https://github.com/pavelmaksimov/secret-broker).

## Лицензия

MIT ([`LICENSE`](LICENSE), сторонние компоненты — [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)).
