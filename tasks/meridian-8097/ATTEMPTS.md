# Meridian — журнал всех проверок

Все даты: 2026-12-04 по времени переписки; конкретные HTTP-времена и реальные результаты — в соответствующих локальных ZIP. **Пустое поле `narrative` не доказывает отсутствия файла.**

| ID | Этап / инструмент | Проверяли | Результат на реальном Meridian | Статус | Локальный дамп |
|---|---|---|---|---|---|
| E-001 | Recon `meridian_recon.py` | Главная страница, JS, публичные API и документы | Найдены маршруты `status`, `batches`, документы и `preview/reconcile/commit`, часть HTTP 429 | CONFIRMED | `meridian_dump.zip` |
| E-002 | XML `meridian_probe.py` | Оригинальный XML; 2.4; XXE `/etc/hostname`; вторая инструкция | XXE читает hostname; две активные инструкции дают `422 One active instruction is required`; оригинал на reconcile — `422 Historic authorization reference missing` | CONFIRMED / FAILED | `meridian_probe_dump.zip` |
| E-003 | XXE `meridian_xxe_stage2.py` | Compatibility DTD diff, каталог, ledger | Прочитаны локальные каталог и ledger; архивная операция `ESCROW-AUDIT-71 / release` | CONFIRMED | `meridian_stage2_dump.zip` |
| E-004 | XSW `meridian_stage3.py` | 21 вариант архивных контейнеров/ссылок + release | Все 21 раза `422 Historic authorization reference missing` | FAILED | `meridian_stage3_dump.zip` |
| E-005 | Authorization `meridian_stage4.py` | 17 групп вариантов элементов, атрибутов, вложенных ссылок | Те же `422 Historic authorization reference missing` | FAILED | `meridian_stage4_dump.zip` |
| E-006 | Source XXE `meridian_stage5.py` | app.py, типовые модули, XInclude | `/app/app.py` даёт XML-синтаксическую ошибку, код не получен; `/app/requirements.txt` прочитан; XInclude не расширен | INCONCLUSIVE | `meridian_stage5_dump.zip` |
| E-007 | HTTP auth `meridian_stage6.py` | Заголовки для historic ref, `.env`, `/proc/self/environ`, commit без proof | Заголовки не изменили ошибку; environ ломает XML из-за NUL; commit без proof — 422 invalid/expired | FAILED | `meridian_stage6_dump.zip` |
| E-008 | Session/signature `meridian_stage7.py` | Cookies, удаление подписи, некорректные ссылки, HTTP-чтение app.py | Cookies не помогли; сигнатура обрабатывается отдельно; app.py по HTTP не раскрыт | FAILED / CONFIRMED | `meridian_stage7_dump.zip` |
| E-009 | Local DTD `meridian_dtd_probe.py` | 3 известных DocBook/Yelp локальных DTD-гаджета | Обычный HTTP 200 preview, исходник не получен | FAILED | `meridian_dtd_dump.zip` |
| E-010 | `meridian_stage8.py` | OPTIONS других auth/archive API, другие документы, Signature/Digest и архивные Operations | Не найдены отдельные API/документы; SignatureValue → `Signature verification failed`, Digest → `Reference digest mismatch`; архивные варианты → прежняя ошибка | CONFIRMED / FAILED | `meridian_stage8_dump.zip` |
| E-011 | `meridian_stage9.py` | XXE по `/flag` и др.; XInclude 2.4 | В проверенных местах пустой narrative; XInclude не сработал; контрольный файл прочитан | INCONCLUSIVE | `meridian_stage9_dump.zip` |
| E-012 | `meridian_stage11.py` | 8 вариантов сохранённой подписи внутри `ds:Object` | Все 8 — 422 Historic authorization reference missing | FAILED | `meridian_stage11_dump.zip` |
| E-013 | `meridian_archive_hunt.py` | 14 вероятных файлов архивов/исторической авторизации через XXE | Все пустые; референс не найден, reconcile не выполнялся | INCONCLUSIVE | `meridian_archive_dump.zip` |
| E-014 | `meridian_stage10.py` | 5 URL-параметров + JSON/form/text/plain | URL не повлияли; JSON/form ошибочно распознаны как XML; text/plain всё равно XML; 422 | FAILED | `meridian_stage10_dump.zip` |
| E-015 | `meridian_pe_oracle.py` + `meridian_runtime_map.py` | DTD PE-оракул на 14 архивных путях; /proc mountinfo/mounts/status/cgroup | Отличены существующий текстовый файл и отсутствующий; ни одного положительного архивного совпадения. Процесс gunicorn UID 10001, OverlayFS, специальный архивный том не найден | CONFIRMED / INCONCLUSIVE | `meridian_pe_oracle_dump.zip`, `meridian_runtime_dump.zip` |
| E-016 | `meridian_catalog_structure.py` | Вставка содержимого integration-catalog.xml в Narrative/Extensions/Operations | Каталог прочитан как текст; не даёт инструкции; замена единственной Operations/Instruction на каталог → `422 One active instruction is required` | FAILED | `meridian_catalog_structure_dump.zip` |

## Отдельно: локальный mock

`meridian_stage8_smoketest.zip` и другие локальные smoke-тесты **не относятся к реальному IP**. `CTF365{LOCAL_TEST_ONLY}` — фальшивый тестовый флаг, не доказательство решения.

## Не проверено (НЕ записывать как проведённый эксперимент)

- **H-001:** `meridian_stage12_paths.py` — диагностика каноникализации HTTP-маршрута публикации документов (у скрипта есть локальный smoke-тест, но **нет дампа от целевого Meridian**).
