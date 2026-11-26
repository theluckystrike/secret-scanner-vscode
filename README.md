# Offline Secret & .env Auditor for VS Code

Inspect `.env` files in the editor with values masked by default so credentials never flash on screen during pair programming or screen sharing. Local regex and Shannon-entropy scanning flags cloud keys, API tokens, database connection URIs, duplicate keys and unquoted spaces in plain JavaScript with zero network calls and zero cloud upload.

![Offline Secret & .env Auditor showing masked key/value table, detected secrets and lint findings](images/screenshot.png)

## What it opens

- Environment files (`.env`, `.env.local`, `.env.example`, `.env.production`, `.env.staging`, `*.env`).
- Any open environment file via the Command Palette or Explorer context menu (Open in Offline Secret & .env Auditor).
- Nothing to install, no values uploaded, nothing leaves your computer.

## The free part

- Masked-by-default key/value table: hides every value by default with a local Reveal / Mask toggle for safe screen sharing.
- Regex and entropy secret detector: flags AWS `AKIA` keys, Stripe `sk_live_` keys, GitHub `ghp_` / `github_pat_` tokens, OpenAI `sk-` keys, Anthropic `sk-ant-` keys, Slack `xox` tokens, database connection URIs with embedded passwords and high-entropy secrets.
- Duplicate-key and syntax linting: flags duplicate key definitions, unquoted values containing spaces, invalid key names and empty secret placeholders.
- Search and filter: filter variables by key name, secret type or lint status offline.

## The Pro tools, with 1 free try

Pro adds workspace auditing, drift comparison and safe redaction: run an offline workspace secret-leak Markdown audit across a folder, compare two `.env` files (such as `.env` vs `.env.example` or `.env.production`) in a masked drift matrix, or export a safe `.env.example` with values replaced by placeholders plus a redacted CSV inventory locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Opening a raw `.env` file exposes production passwords on screen and hides duplicate overrides or live API keys in long lists. A local auditor masks values by default, surfaces secret patterns and entropy scores immediately, and exports safe templates without touching the network.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-secret-scanner/](https://vscode.zovo.one/extensions/zovo-secret-scanner/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
