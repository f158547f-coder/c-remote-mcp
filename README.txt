c-remote local MCP proxy 3.1.31

RU
1. Установите Node.js 22+, распакуйте архив в C:\c-remote-mcp и выполните npm install.
2. Оставьте активированный c-remote 3.1.31 открытым и запустите одну команду: npm run mcp -- setup --server https://c-remote.ru
3. Всё остальное автоматически: активные ПК аккаунта и сохранённые клиенты, публичный ключ, credentials и настройка Claude Code, Codex и Antigravity. На сохранённом клиенте откройте обычное подключение по PIN или разрешите его вручную: это же P2P-подключение подтверждает агента и терминал; PIN на сервер не передаётся.
4. Сайт, копирование ключей, configure, pairing.json и второе подтверждение агента не нужны. Старый init --server ... также запускает автоматическую настройку.
5. Для Kimi и других MCP-клиентов используйте: node C:/c-remote-mcp/mcp-proxy/c-remote-mcp.mjs run
6. Диагностика: npm run mcp -- doctor. deviceId принимает имя ПК, 9-значный ID или UUID. Для долгих команд используйте wait=false и terminal_status.

EN
1. Install Node.js 22+, extract to C:\c-remote-mcp and run npm install.
2. Keep activated c-remote 3.1.31 open and run one command: npm run mcp -- setup --server https://c-remote.com
3. Everything else is automatic: active account computers and saved clients, public-key delivery, local credentials and Claude Code, Codex and Antigravity setup. On a saved client, open its ordinary PIN-authenticated connection or approve it manually: the same encrypted P2P session authorizes the agent and terminal; the PIN is never sent to the server.
4. No website, key copying, configure, pairing.json or second agent confirmation is needed. Legacy init --server ... runs the same automatic setup.
5. For Kimi and other MCP clients use: node C:/c-remote-mcp/mcp-proxy/c-remote-mcp.mjs run
6. Diagnostics: npm run mcp -- doctor. deviceId accepts a name, 9-digit ID or UUID. For long commands use wait=false and terminal_status.

The private key and enrollment token stay on the operator computer. Browser fallback requires explicit --browser-fallback. Manual pairing import is only an emergency recovery path.
