---
name: session-export
description: Hot-export the active Antigravity conversation (SQLite online backup + brain artifacts + annotations + summary row) into a v2 streaming AES-256-GCM encrypted bundle on the configured LAN shared directory.
---

# Session Export (`/session-export`)

When the user invokes `/session-export` or asks to export the current conversation to the LAN shared directory:

1. Determine the active conversation ID (`$env:ANTIGRAVITY_CONVERSATION_ID`, or the Conversation ID from `<user_information>`) and the target `<slug>` (the active workspace folder basename, e.g. `my_project`, or the default project configured in `local-config.json`).
2. Execute the hot-safe export CLI via PowerShell (uses read-only SQLite Online Backup API; never modifies live DBs):

```powershell
$convId = if ($env:ANTIGRAVITY_CONVERSATION_ID) { $env:ANTIGRAVITY_CONVERSATION_ID } else { "<CONVERSATION_UUID>" }
python "$env:USERPROFILE\.gemini\config\plugins\agy-session-transfer\scripts\transfer.py" export --conv-id $convId --project "<slug>"
```

- Pass `--include-media` only if the user explicitly requests oversized (`>10 MiB`) `.mp4`/`.wav`/`.exe` files.
- Pass `--include-subagents` only if the user explicitly requests exporting child subagent trajectories too.

3. Report to the user from the JSON output:
   - Session title, step count, and conversation ID (`title`, `stepCount`, `conversationId`)
   - Encrypted bundle path and byte size (`encryptedBundle`, `sizeBytes`)
   - Any skipped oversized media (`skippedMedia`)
   - Machine B cold-import options:
     - **One-click handoff wrapper** (lists bundles, closes Antigravity/tray cleanly, imports, and relaunches):

```powershell
powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\.gemini\config\plugins\agy-session-transfer\scripts\handoff-import.ps1" -Project "<slug>" -AutoClose -Relaunch
```

     - **Manual CLI import** (must be run **after exiting Antigravity completely**, including the system tray):

```powershell
python "$env:USERPROFILE\.gemini\config\plugins\agy-session-transfer\scripts\transfer.py" import --project "<slug>"
```
