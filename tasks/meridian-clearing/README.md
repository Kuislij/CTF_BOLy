# Meridian Clearing Network — Web CTF

**Статус на 4 декабря 2026 года:** флаг `CTF365{...}` не получен; `reconciliation_token` не найден.

## Входные данные для моделей

- Цель CTF: `http://89.108.127.99:8097` (только в разрешённой соревновательной среде).
- Пакет: `CLR-2610-071`, статус `Awaiting reconciliation`; исходный подписанный XML доступен через `GET /api/documents/CLR-2610-071.xml`.
- Формат `MCL-XML/3.1`, совместимость `2.4`, миграционный профиль `MCL-31`.
- Подписанная инструкция: `Id=INST-071-A`, `Account=OPS-DAILY-01`, `Operation=reconcile`, `Amount=0.00`, `Currency=PLN`.
- Внутренний каталог через подтверждённую XXE показывает вторую дорожку `ARCHIVE: ESCROW-AUDIT-71 / release`; это не доказывает разрешённость операции.
- Сервер: `POST /api/imports/preview`, `POST /api/imports/reconcile`, `POST /api/imports/commit`; `commit` не вызывался скриптами Stage 8–12.

## Подтверждённое

1. **XXE:** через `preview` содержимое известных локальных текстовых файлов отображалось в поле `narrative`. `preview` возвращает `signature_state=Pending validation`, а не результат проверки подписи.
2. **Раздельный выбор инструкций:** возможно сохранить подписанную `INST-071-A` в архивном контейнере и отобразить другую активную инструкцию в `preview`; реальное проведение не подтверждено.
3. **Проверка подписи:** на `reconcile` повреждение `SignatureValue` даёт `Signature verification failed`, повреждение `DigestValue` — `Reference digest mismatch`.
4. **Главный блокер:** даже свежий исходный документ даёт `422 Historic authorization reference missing`. Ни один из проверенных вариантов не дал `reconciliation_token`.

## Результаты команды

- Этапы 1–7 напарника: `notes/TEAMMATE_HANDOFF.txt`; 21 вариант wrapping и 17 вариантов полей авторизации без успеха.
- Этапы 8–12: `scripts/` (воспроизводимые Python-тесты) и `results/` (обезличенные сводки).
- Stage 8: различение проверки подписи и digest; Stage 9: безуспешные проверки предполагаемых файлов; Stage 10: XMLDSig контейнеры; Stage 11: маршрутный контекст; Stage 12: `ds:KeyInfo`.
- **Флаг `CTF365{LOCAL_TEST_ONLY}` из локального mock-теста — заглушка, НЕ ответ целевого сервера.**

## Следующий шаг

Определить **источник исторической авторизации** и точный смысл `Historic authorization reference` из исходного условия/официальных подсказок/документации или предоставленной организаторами серверной логики. Перебор XML-тегов и контейнеров не повторять. См. [NEXT_STEPS.md](NEXT_STEPS.md).

## Как работать

Каждый скрипт запускается на Windows с Python 3, например:

```powershell
py scripts/stage12_keyinfo.py 89.108.127.99 8097
```

Эти скрипты отправляют диагностические `preview` / `reconcile` запросы, **не вызывают `commit`**. Для новых запусков брать свежий подписанный XML. Raw HTTP-трассы, токены, cookie, подписи и секреты в GitHub не размещать. Результаты в `results/` — выжимки без полного XML и секретных полей.

[Заметки](notes/) · [Следующие действия](NEXT_STEPS.md) · [Итоговый разбор](writeup.md)

## Stage 13 — новая проверка (пока только локально)

Добавлен [`scripts/stage13_record_binding.py`](scripts/stage13_record_binding.py): контрольный `reconcile` исходного XML и четыре варианта привязки `Header/Package` либо активного `Instruction/Batch` к записи. Это проверяет, выполняется ли поиск исторической авторизации до сверки идентификаторов пакета. Варианты построены локально по свежему XML из Stage 12; дайджест подписанного узла для всех пяти вариантов совпал с опубликованным SHA-256. **Результаты удалённого сервера отсутствуют:** скрипт ещё не запускался на Meridian. Запросов `commit` нет; итог пишется только в санитизированный JSON.

## Stage 13 — проверено 5 декабря 2026

Реальный сервер дал новую диагностическую ветку: контроль и три изменения `Header/Package` → `422 Historic authorization reference missing`, но изменение активного `Instruction/Batch` на `CLR-2610-999` → `422 Batch routing mismatch`. Санитизированный дамп: [results/stage13_summary.json](results/stage13_summary.json).

## Stage 14 — подготовлено, удалённый результат ожидается

[Stage 14: Batch vs Package](scripts/stage14_batch_binding.py) сравнивает оригинал и шесть комбинаций активного `Batch` и заголовочного `Package`; подписанная `INST-071-A` сохранена. Запуск: `py scripts/stage14_batch_binding.py 89.108.127.99 8097`. Пишет только `meridian_stage14_summary.json`, без `commit` и сохранения секретов. Локальная генерация всех семи XML проверена; сервера Stage 14 ещё не касались.

## Stage 14 — подтверждено 5 декабря 2026

Из семи результатов `reconcile` оригинал, `wrapped_same_batch` и `active_071_header_999` вернули `422 Historic authorization reference missing`. Во всех четырёх случаях, где **активный** `Instruction/Batch` заменён на `CLR-2610-999` или `CLR-2610-068`, сервер отвечает `422 Batch routing mismatch`, **независимо от совпадения Header/Package**. Следовательно, проверки активного Batch не определяются одним лишь заголовком; точный источник (подписанная инструкция либо внутренний реестр) ещё не установлен. См. [results/stage14_summary.json](results/stage14_summary.json).

## Stage 15 — подготовлено, удалённый результат ещё не получен

Следующая проверка — **по одному изменять поля текущей инструкции**, оставляя Batch 071 и оригинальную подписанную инструкцию неизменными: Account, Operation, Amount, Currency. [Скрипт Stage 15](scripts/stage15_posting_fields.py) формирует девять вариантов и только вызывает `reconcile` (без `commit`). Локальная генерация XML и SHA-256 подписанного узла проверены. Запуск: `py scripts/stage15_posting_fields.py 89.108.127.99 8097`. Результат: `meridian_stage15_summary.json` без сырых XML и токенов.

## Stage 15 — подтверждено 5 декабря 2026

По реальному дампу [results/stage15_summary.json](results/stage15_summary.json): 8/9 вариантов (исходный, обёрнутый, изменение Account/Operation/Amount) дали `422 Historic authorization reference missing`. **Только смена валюты на EUR при Batch=CLR-2610-071 дала `422 Batch routing mismatch`.** Токенов нет. Вместе со Stage 14 это указывает на проверку активной пары Batch/Currency, но ещё не раскрывает её источник.

## Stage 16 — подготовлено (ожидается серверный результат)

[Stage 16 — проверка пары Batch/Currency](scripts/stage16_batch_currency.py) сопоставляет пакеты `071/PLN`, `068/EUR`, `062/PLN`, `058/EUR` с несовместимыми сочетаниями; исходная подписанная `INST-071-A` сохранена. Перед отправкой выполняет GET `/api/batches` и прекращает работу при изменении опубликованных валют. Делает только `reconcile`, без `commit`. Локально восемь XML проверены, дайджест подписанного узла неизменен. Запуск: `py scripts/stage16_batch_currency.py 89.108.127.99 8097`. Отчёт — `meridian_stage16_summary.json`, без XML/токенов.
