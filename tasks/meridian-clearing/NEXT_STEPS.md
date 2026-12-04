# План следующего этапа

## Главное неизвестное

`POST /api/imports/reconcile` возвращает `422 Historic authorization reference missing` даже для исходного подписанного XML. Не доказано, что ожидаемая ссылка — XML-тег: это может быть отдельная запись реестра, API или серверный контекст.

## Что уже исключено

- 21 вариант архива/wrapping и 17 вариантов полей из исследований напарника.
- Дополнительные контейнеры `ds:Object`, `ds:SignatureProperty` и порядок инструкций (Stage 10).
- Разные `Origin`/`Destination` и маршруты `ARCHIVE`/`RECONCILIATION` (Stage 11).
- `ds:KeyName` и `ds:RetrievalMethod` внутри `ds:KeyInfo` (Stage 12).
- Подбор предполагаемых локальных имён файлов в Stage 9 (HTTP 200 с пустым narrative **не доказывает существование файла**).

## Приоритеты

1. Получить исходное описание задания, подсказки организаторов или спецификацию авторизаций, если доступны.
2. Выяснить документированный механизм создания/получения historic authorization reference. Для этого допустим анализ официально доступных документов и endpoint-описаний.
3. При наличии подтверждённой схемы — один контрольный `reconcile` исходного XML и один тест, отличающийся только обоснованным полем/ссылкой.
4. Не вызывать `commit` без отдельно проверенной авторизации. Не считать `Pending validation` успехом.
5. Сохранять статус HTTP, тип запроса, короткую диагностическую ошибку и дату; не коммитить необработанные дампы с подписями/секретами.

## Контрольные наблюдения

- Исходный документ: `422 Historic authorization reference missing`.
- Повреждён `SignatureValue`: `Signature verification failed`.
- Повреждён `DigestValue`: `Reference digest mismatch`.
- Stage 12 (original, KeyName, RetrievalMethod): во всех трёх `422 Historic authorization reference missing`.
- Ни один этап 8–12 не выдал подтверждённый флаг или reconciliation token.
