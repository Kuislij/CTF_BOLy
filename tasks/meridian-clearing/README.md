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

## Stage 16 — результаты 5 декабря 2026

[Stage 16 summary](results/stage16_summary.json): только `CLR-2610-071 / PLN` перешёл к проверке исторической авторизации; другие комбинации, включая зарегистрированные `068/EUR`, `062/PLN` и `058/EUR`, вернули `422 Batch routing mismatch`. Это согласуется с зависимостью от конкретного подписанного пакета или контекста реестра, а не только пары Batch/Currency. Флаг и токен не получены.

## Stage 17 — 29 диагностических проверок, готов к запуску

[Stage 17 Python](scripts/stage17_validation_matrix.py) проверяет 29 XML-вариантов в шести группах: оригинал, обёрнутый контроль, 8 вариантов нормализации Batch/Currency, 9 структурных вариантов (отсутствие/повторение/порядок полей), 5 вариантов активного Id и 5 вариантов метаданных заголовка. Везде, кроме оригинала, исходная подписанная инструкция сохранена в `m:Extensions/m:Archive`. Локально 29 XML разобраны успешно и исходный подписанный дайджест сохранён. Скрипт автоматически прекращает работу при HTTP 429 или получении токена, не вызывает `commit`. Отчёт `meridian_stage17_summary.json`, без сырого XML и секретов. Результатов удалённого сервера ещё нет.

## Stage 17 — подтверждено 5 декабря 2026

[Результат 29 проверок](results/stage17_summary.json): 20 × `Historic authorization reference missing`, 4 × `Batch routing mismatch`, 4 × `Incomplete active instruction`, 1 × `Signature reference is ambiguous`. Маршрутизация чувствительна к регистру Batch/Currency, обрезает граничные пробелы, при повторе одноимённых полей использует **первое** значение. Дубликат Id подписанного элемента приводит к неоднозначной подписи. Это валидаторные наблюдения, а не обход авторизации.

## Stage 18 — 36 сравнительных тестов (удалённый результат ожидается)

[Stage 18: XML error-precedence matrix](scripts/stage18_error_precedence.py) использует [Stage 17 Python-модуль](scripts/stage17_validation_matrix.py) из той же папки. Направления: 2 baseline, 12 сочетаний ошибок подписи/дайджеста/маршрута, 14 эквивалентных или пограничных XML-представлений Batch/Currency, 8 тестов пространства имён/вложенных полей. Файлы сформированы и проверены локально, исходный подписанный узел сохранён и его дайджест `yx5cba6hpweVUq2T0JnHBPW8RB7c5B8EoL65fz352AQ=` совпадает.

Запуск: `py scripts/stage18_error_precedence.py 89.108.127.99 8097` — `reconcile` only, без `commit`. Результат `meridian_stage18_summary.json`, без XML, cookie и токенов. Серверный результат Stage 18 ещё не получен.

## Stage 18 — подтверждено 5 декабря 2026

[Stage 18: 36 реальных ответов](results/stage18_summary.json): 20 × `Historic authorization reference missing`, 5 × `Incomplete active instruction`, 4 × `Batch routing mismatch`, 3 × `Signature verification failed`, 3 × `Reference digest mismatch`, 1 × `Signature reference is ambiguous`. Это подтверждает порядок проверок: полнота активных полей → разрешение ссылки подписи → дайджест / RSA → Batch/Currency → историческая авторизация. CDATA/NCR/XML-комментарии не обходят маршрутизацию. Токенов нет.

## Stage 19 — исследование происхождения подписи (пока не выполнено на сервере)

**Новый факт по старым ZIP:** два оригинальных подписанных XML из Stage 8 и Stage 10 байт-в-байт совпадают во всём, кроме `ds:SignatureValue`. Хеши подписи: `76ae3f66f93161d545d7` и `a658195578d229ff7f6d`. Нельзя автоматически считать это ротацией ключа; см. [notes/SIGNATURE_PROVENANCE.md](notes/SIGNATURE_PROVENANCE.md).

[Stage 19](scripts/stage19_signature_lifecycle.py): 10 циклов GET свежего оригинала и POST неизменённого XML в `reconcile`; 4 служебных GET, всего **24 запроса** (или 25 при указании `--baseline-zip`). Сравниваются только SHA-256-хеши `SignatureValue` и `SignedInfo`, а также результат проверки старого исходного XML. Запуск из каталога scripts (нужны Stage 17/18 рядом): `py stage19_signature_lifecycle.py 89.108.127.99 8097`. Отчёт `meridian_stage19_summary.json`, без `commit` и сохранения подлинного XML/токенов.

## Stage 19 — проверено 5 декабря 2026

[Stage 19 summary](results/stage19_summary.json): десять свежих выдач подписанного XML идентичны по SignatureValue (`f4c490cd67092ed32312`, префикс SHA-256). Все десять `reconcile` → `422 Historic authorization reference missing`. Сохранённая ранее подпись из Stage 8 (`76ae3f66f93161d545d7`) при тех же подписанных данных возвращает `422 Signature verification failed`. **Ротация ключей — гипотеза, а не установленный факт.** По архивам также обнаружена промежуточная подпись Stage 10 с третьим хешем `a658195578d229ff7f6d`.

## Stage 20 — подготовлено (удалённый результат ожидается)

[Stage 20 multi-epoch](scripts/stage20_signature_epochs.py): сравнить исходный XML трёх подписных эпох (Stage 8 / Stage 10 / текущий) в версии 3.1 и режиме совместимости 2.4, как исходный документ и с архивной подписанной инструкцией. С двумя ZIP запланировано 15 `reconcile`, три `preview`, служебные GET; **никаких `commit`**. Запуск из папки `scripts/`:
```powershell
py stage20_signature_epochs.py 89.108.127.99 8097 --stage8 "meridian_stage8_real_dump(1).zip" --stage10 meridian_stage10_dump.zip
```
Два архива должны находиться рядом или пути указываются явно. При отсутствии архивов выполняются только проверки текущей подписи. На сервере Stage 20 ещё не выполнялся.

## Stage 20 — подтверждено 5 декабря 2026

[Stage 20 JSON](results/stage20_summary.json): три подписных эпохи (current, Stage 8, Stage 10) сравнили в версии 3.1 и режиме совместимости 2.4. Текущая подпись: 5/5 × `Historic authorization reference missing`; архивные: 10/10 × `Signature verification failed`. Все 3 вызова `preview` → `Pending validation`, что не является успешной проверкой. Попытки обойти блокировку старой подписью прекращены.

## Stage 21 — инвентаризация источника исторической авторизации

[Stage 21 (GET+OPTIONS only)](scripts/stage21_authorization_discovery.py): публичные документы, манифест совместимости, ссылки на другие документы, ограниченный набор имён API архивов/исторических авторизаций и отрицательный контроль несуществующего маршрута. Результат `meridian_stage21_summary.json`, без `commit`, `reconcile` и XXE. Локальный учебный сервер подтвердил работоспособность алгоритма обнаружения; **на Meridian Stage 21 пока не запускался**. См. [план и интерпретацию](notes/STAGE20_TO_STAGE21.md).

## Stage 21 — подтверждено 5 декабря 2026: 429 после 10 GET

[Stage 21 summary](results/stage21_summary.json): 11 запросов, 10 × HTTP 200 и один HTTP 429 на `/robots.txt`. Сканер **не успел протестировать** API исторических авторизаций и OPTIONS. Пустой `promising_candidates` не является доказательством отсутствия маршрутов. Подтверждены только уже известные документы/клиентский JavaScript. См. [анализ](notes/STAGE21_22_FINDINGS.md).

## Stage 22 — 48 запросов, с продолжением после 429

[Stage 22 script](scripts/stage22_resumable_discovery.py) — read-only GET/OPTIONS по недостигнутым адресам: API авторизаций, истории пакета, документации, совместимости, поддерживаемых методов. Сохраняет прогресс в `meridian_stage22_state.json`, итог — `meridian_stage22_summary.json`, после HTTP 429 прекращает работу и задаёт паузу. По умолчанию блоки по 5 запросов с паузой, без повторного обращения к 10 ресурсам Stage 21. **Удалённый результат ещё не получен.** Команда: `py scripts/stage22_resumable_discovery.py 89.108.127.99 8097`. Повтор той же команды продолжает обработку очереди. Никаких `preview`, `reconcile`, `commit`, XXE.

## Stage 22 — подтверждено 5 декабря 2026

[Stage 22 findings](notes/STAGE22_FINDINGS.md): 48/48 GET+OPTIONS, **45 × HTTP 404**, **3 × HTTP 200** (все — OPTIONS на уже известных import-маршрутах). 429 не было, очередь пуста. Большинство 404 — одинаковый стандартный HTML 207 байт. **Исключение:** `GET /api/receipts/CLR-2610-071` → `404 application/json`, 30 байт, что согласуется с наличием динамического маршрута поиска квитанции по **receipt ID**, а не по Batch ID. Действительная квитанция или авторизация не получены. Санитизированная сводка: [results/stage22_summary.json](results/stage22_summary.json).

**Новая стратегия:** прекратить подбор вероятных путей. Katana уже запущена пользователем. Следующий анализ — дедупликация реально обнаруженных ссылок из краулера, сравнение с известными маршрутами/отрицательным контролем и проверка только содержательных находок. Не запускать новые параллельные сканы, пока работает Katana.

## Stage 24 — локальное исследование XXE/XInclude, завершено

Повторно изучен реальный Stage 5 trace: `/app/app.py` вызвал `StartTag: invalid element name`, а `XInclude parse=text` в `preview` вернул пустой narrative. Локально на lxml 6.1.1/libxml2 2.14.6 выполнены **9/9** воспроизводимых проверок внешних сущностей, CDATA, параметрических сущностей и XInclude. `XInclude parse=text` может читать Python-код только при **явном** вызове `.xinclude()` — его работа на Meridian не подтверждена. Исходник не получен; новых запросов к серверу не было. См. [notes/STAGE24_XXE_SOURCE_FEASIBILITY.md](notes/STAGE24_XXE_SOURCE_FEASIBILITY.md), [скрипт](scripts/stage24_lxml_local_lab.py) и [результаты](results/stage24_lxml_local_results.json).


## Stage 30 — расширенный офлайн-аудит, без поиска флага

[Полный технический отчёт](notes/STAGE30_OFFLINE_ANALYSIS.md) · [Обезличенные итоги](results/stage30_offline_summary.json) · [Пересчёт 120 ответов](scripts/stage30_recount.py).

В ранних архивных трассах найдено 83 вызова `reconcile` (все HTTP 422), в Stage 13–20 ещё 120 (все HTTP 422). Итого **203 зарегистрированных вызова**, часть сценариев повторялась. Локально построена синтетическая модель RSA-SHA256/XSW из **28 тестов**, в **13** случаях нестрогое связывание подписанной и проводимой инструкции даёт иной результат, чем строгая проверка. Это **не подтверждённая уязвимость Meridian** и не решение задания. Новых HTTP-запросов не было. Полный код и JSON сценариев переданы отдельным архивом в ChatGPT; в репозитории лежат отчёт, краткая сводка и скрипт пересчёта.
