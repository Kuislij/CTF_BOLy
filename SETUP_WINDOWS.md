# Установка в GitHub — Windows PowerShell

Требуется установленный **Git for Windows** и доступ к репозиторию `Kuislij/CTF_BOLy`.

1. Скачайте `CTF_BOLy_collab_starter.zip` в `Загрузки` / `Downloads`.
2. Откройте PowerShell и выполните (если папка `CTF_BOLy` уже есть, пропустите `git clone` и используйте её):

```powershell
cd "$HOME\Downloads"
git clone https://github.com/Kuislij/CTF_BOLy.git
Expand-Archive -Path ".\CTF_BOLy_collab_starter.zip" -DestinationPath ".\CTF_BOLy" -Force
cd ".\CTF_BOLy"
git add README.md AGENTS.md TASKS.md PROMPT_FOR_NEW_CHAT.md SETUP_WINDOWS.md .gitignore .github templates tasks
git commit -m "docs: bootstrap collaborative CTF knowledge base"
git push origin main
```

3. Откройте `https://github.com/Kuislij/CTF_BOLy` и убедитесь, что появились `AGENTS.md`, `TASKS.md` и папка `tasks/meridian-8097/`.
4. Каждый участник/ChatGPT берёт отдельную гипотезу через GitHub Issue и редактирует ветку, а не файл `main` одновременно с другим участником.

**Если возникла ошибка `git push`:** проверьте, что у вас есть права записи и настроена GitHub-аутентификация в Git for Windows. Не присылайте личные ключи или токены в чат.

**Если активное соревнование запрещает публикацию:** до загрузки материалов переведите репозиторий в **Private**: GitHub → Settings → General → Danger Zone → Change repository visibility. Проверьте, что организаторы разрешают совместную работу и хранение материалов.

## Перед каждым новым сеансом ChatGPT

Откройте `PROMPT_FOR_NEW_CHAT.md` и отправьте его новому помощнику. Для обновлений добавляйте записи в журнал вместо пересказа всего чата. Чат сам по себе не синхронизируется с GitHub.
