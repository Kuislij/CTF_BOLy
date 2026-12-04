# Meridian Clearing Network — актуальное состояние

**Обновлено:** 2026-12-04 (UTC; точные времена отдельных запросов в дампах)  
**Категория:** Web CTF  
**CTF-цель:** `http://89.108.127.99:8097`  
**Флаг:** `CTF365{...}` — **НЕ НАЙДЕН**  
**Статус:** **BLOCKED** — не найден источник `Historic authorization reference`  
**Последний проведённый тест:** `E-016`, каталог XML (`meridian_catalog_structure_dump.zip`)  
**Следующий подготовленный, но НЕ запущенный тест:** `H-001`, `meridian_stage12_paths.py`

## Что подтверждено

- **XXE:** через `POST /api/imports/preview` внешняя XML-сущность в `m:Narrative` читаeт текстовые файлы сервера. Подтверждено `/etc/hostname`, `/app/private/integration-catalog.xml`, `/app/private/ledger-mapping.txt` и `/app/requirements.txt` (см. `EVIDENCE.md`).
- **Формат:** `MCL-XML/3.1` с обратной совместимостью `2.4`, `<!DOCTYPE m:ClearingEnvelope SYSTEM "file:///app/private/clearing.dtd">`. В оригинальном документе `ds:Reference URI="#INST-071-A"`, подписанная операция `reconcile` на `OPS-DAILY-01`.
- **Внутренний каталог:** указывает на архивную ветку `ESCROW-AUDIT-71 / release`, пакет `CLR-2610-071`, профиль `MCL-31`. Каталог читается как **текст**, не как активная XML-инструкция.
- **Проверка подписи:** на `reconcile` повреждение SignatureValue или DigestValue даёт отдельные ошибки (`Signature verification failed` / `Reference digest mismatch`).
- **Главный блокер:** даже неизменённый официальный XML на `POST /api/imports/reconcile` получает `422 Historic authorization reference missing`.
- **Commit:** при отсутствии действительного reconciliation proof сервер возвращает `422 Reconciliation proof expired or invalid`. Настоящий proof не получен.

## Куда НЕ ходить по кругу

- Подбирать те же 38 вариантов расположения `HistoricAuthorization*`, ссылок и XML-атрибутов (E-004, E-005).
- Повторять контейнеры `m:Archive`, `m:Extensions`, `ds:Object` и вложенные `Operations` без нового основания (E-004, E-010, E-012).
- Перебирать уже проверенные HTTP-заголовки, query-параметры, JSON-формы, cookies (E-007, E-009, E-014).
- Повторять XXE-пути `/flag`, `/flag.txt` и те же 14 архивных имён (E-002, E-011, E-013), не получив новых данных.
- Выдавать статус `preview: ok` за доказательство валидной XML-подписи или успешной авторизации.

## Активная задача

Получить **фактический источник или формат `Historic authorization reference`**. Данные не опубликованы в имеющихся журналах. Не предлагать новый эксплойт без конкретной непроверенной гипотезы и ожидаемого наблюдаемого сигнала.

См. [полную историю](ATTEMPTS.md), [первичные подтверждения](EVIDENCE.md) и [следующие гипотезы](NEXT.md).
