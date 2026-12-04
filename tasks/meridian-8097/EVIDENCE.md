# Meridian — доказательства и точные ограничения

**Верификация:** факты ниже основаны на ранее полученных ZIP-дампах целевого CTF-сервера; локальные mock-тесты явно помечены отдельно. Сами дампы не включены, поскольку репозиторий **публичный**, а некоторые могут содержать данные, публикацию которых нужно сверить с правилами CTF.

| ID | Утверждение | Где подтверждено | Что НЕ доказано |
|---|---|---|---|
| F-001 | `GET /api/status` описывает `Meridian Settlement Gateway` build `3.1.7`, `MCL-XML/3.1` и `2.4` | `meridian_probe_dump.zip` (trace) | Не доказано, что 2.4 имеет тот же механизм авторизации |
| F-002 | Публичный XML `CLR-2610-071` содержит `ds:Reference URI="#INST-071-A"` и активную операцию `reconcile` | `meridian_probe_dump.zip`, `payloads/official_original.xml` | Не доказано, что старый архивный ref можно применить к другой операции |
| F-003 | XXE в `preview` читает локальные текстовые файлы | `meridian_probe_dump.zip`, `preview_xxe_hostname`; контрольные файлы Stage 2/9 | Не все файлы могут корректно включаться как XML-текст |
| F-004 | Каталог содержит архивную ветку `ESCROW-AUDIT-71 / release`, профиль `MCL-31` | `meridian_stage2_dump.zip`, `symbol_integrationCatalog` или `xxe_file_*` | Это описание маршрута, а не успешное проведение операции |
| F-005 | `ledger-mapping.txt` говорит, что historic authorizations сохраняются для audit replay, а current posting хранится отдельно | `meridian_stage2_dump.zip` | Ни путь реестра, ни конкретный ID авторизации не раскрыты |
| F-006 | `route-review.txt`: после миграции подпись и текущая проводка выбираются отдельно | `meridian_stage2_dump.zip`, `compat_2` | Не доказана успешная XML Signature Wrapping эксплуатация |
| F-007 | Reconcile оригинального XML возвращает `422 Historic authorization reference missing` | `meridian_probe_dump.zip`, `meridian_stage8_dump.zip` | Не доказано, что причина в отсутствии XML-тега, а не во внешней исторической записи |
| F-008 | Повреждённая подпись и digest дают разные ошибки | `meridian_stage8_dump.zip` | Не доказывает, что изменение операции с оригинальной подписью прошло всю валидацию |
| F-009 | Без подтверждённого reconciliation proof commit отклоняется | `meridian_stage6_dump.zip` | Успешный commit на целевом сервисе не наблюдался |
| F-010 | `/app/app.py` существует/доступен для попытки XML-разбора и даёт синтаксическую ошибку; `/app/requirements.txt` читается | `meridian_stage5_dump.zip` | Исходный код app.py не извлечён |
| F-011 | `/proc/self/mountinfo` доступен через XXE и показывает OverlayFS/контейнер | `meridian_runtime_dump.zip` | Нет доказательства отсутствия логических архивных данных внутри приложения |
| F-012 | Параметрическая DTD-сущность различает «существующий не-DTD текст» и «отсутствующий путь» в проверенных контролях | `meridian_pe_oracle_dump.zip` | Ответ HTTP 200 не доказывает отсутствие файла; возможны пустые или валидные DTD |
| F-013 | `integration-catalog.xml` не превращается в рабочий XML-блок Operations | `meridian_catalog_structure_dump.zip` | Не исключены все возможные форматы исторической записи |

## Ошибки, важные для сравнения

```text
422 Historic authorization reference missing
422 One active instruction is required
422 Signature verification failed
422 Reference digest mismatch
422 Reconciliation proof expired or invalid
```

## Повторное использование источников

Для проверки доказательств открывайте **соответствующие ZIP**, а не предполагайте данные только по таблице. Если ZIP недоступен, отмечайте подтверждение как `NEEDS_RAW_EVIDENCE`, не создавая вымышленные ответы.
