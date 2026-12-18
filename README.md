# agy-session-transfer (Route X: Encrypted Single-Session Migrator)

Zero-external-dependency Antigravity plugin for handing off individual conversations between machines over a shared LAN / SMB / synced drive (e.g. `Z:\_agy_lan_sync`).

- **Hot-safe export** via Python's built-in SQLite Online Backup API (`sqlite3.Connection.backup`) + `PRAGMA integrity_check` — never blocks or modifies live Antigravity databases.
- **v2 binary streaming encryption (`AGYS2`)** via Node.js built-in `node:crypto` (`HKDF-SHA256 + AES-256-GCM`, 64 KiB chunked streaming, full-header AAD authentication, encrypted metadata header for fast O(1) header-only SMB listing, opaque filenames with zero UUID/title plaintext leak, and backward-compatible v1 decrypt).
- **Single-pass boundary-safe Protobuf wire remapper** (`pb_remap.py`) remapping `project_id`, percent-encoded / decoded / CJK workspace URIs, `trajectory_metadata_blob`, `conversations_fts`, and `agyhub_summaries_proto.pb`, plus automatic `RUNNING` -> `IDLE` status normalization.
- **Safety-first cold import & scoped rollback**: double-checked process interlock (path-filtered for Antigravity's `language_server`), downgrade/stale-overwrite guard, no accidental self-bundle fallback, clean `brain/<uuid>` replacement preserving local `skippedMedia`, and scoped rollback that preserves unrelated conversations created after import.

## Prerequisites (Both Machines)

- Windows (PowerShell 5.1+) with **Python 3.10+** (`sqlite3` built-in) and **Node.js 16+** (`node:crypto` built-in) on `PATH`
- **Zero external `pip` or `npm` packages** required
- A shared folder reachable by both machines (e.g. mapped LAN SMB drive `Z:\_agy_lan_sync`)

## Installation & Setup

### 1. Install the Plugin on Both Machines

Clone directly into Antigravity's user plugins directory:

```powershell
git clone https://github.com/XIAOANNB123/agy-session-transfer.git "$env:USERPROFILE\.gemini\config\plugins\agy-session-transfer"
```

Later updates on either machine are a single command:

```powershell
git -C "$env:USERPROFILE\.gemini\config\plugins\agy-session-transfer" pull
```

### 2. Initialize Machine A (Desktop)

Generates a 32-byte (64-hex-char) secret key stored **only locally** under `%USERPROFILE%\.gemini\antigravity\plugin_data\agy-session-transfer\secret.key` (restricted to your current Windows user SID; never stored on `Z:\`):

```powershell
python "$env:USERPROFILE\.gemini\config\plugins\agy-session-transfer\scripts\transfer.py" init --device desktop --shared-dir Z:\_agy_lan_sync --project my_project
```

Copy the generated `keyHex` printed on first initialization (keep it private; never commit or save it in plaintext on `Z:\`).

Verify readiness:

```powershell
python "$env:USERPROFILE\.gemini\config\plugins\agy-session-transfer\scripts\transfer.py" doctor
```

### 3. Initialize Machine B (Laptop, Same or Different Account)

Pass the shared key via `--key-prompt` (interactive, no echo) or `--key-stdin` so it is **not** saved into PowerShell command history:

```powershell
python "$env:USERPROFILE\.gemini\config\plugins\agy-session-transfer\scripts\transfer.py" init --device laptop --shared-dir Z:\_agy_lan_sync --project my_project --key-prompt
```

Open your target project folder (e.g. `my_project`) **once** in Antigravity on Machine B so `%USERPROFILE%\.gemini\config\projects\<uuid>.json` is registered, then exit Antigravity completely (including the system tray icon) and verify:

```powershell
python "$env:USERPROFILE\.gemini\config\plugins\agy-session-transfer\scripts\transfer.py" doctor
```

## Daily Usage

### Export from Machine A (Hot-Safe — No Need to Close Antigravity)

Inside Antigravity, run `/session-export`, or invoke the CLI manually:

```powershell
python "$env:USERPROFILE\.gemini\config\plugins\agy-session-transfer\scripts\transfer.py" export --conv-id <CONVERSATION_UUID> --project my_project
```

Optional flags:
- `--include-media`: include `>10 MiB` `.mp4`/`.wav`/`.exe` files under `brain/<UUID>/`
- `--include-subagents`: recursively package child/descendant subagent trajectories

### List Encrypted Bundles (Fast Header-Only SMB Scan)

Read only the tiny unencrypted framing header (`< 4 KiB` per file):

```powershell
python "$env:USERPROFILE\.gemini\config\plugins\agy-session-transfer\scripts\transfer.py" list --project my_project
```

Decrypt the compact encrypted metadata header locally to see conversation titles, UUIDs, and step counts without downloading ZIP payloads:

```powershell
python "$env:USERPROFILE\.gemini\config\plugins\agy-session-transfer\scripts\transfer.py" list --project my_project --decrypt-meta
```

### Import into Machine B

#### Option A: One-Click Handoff Script (Recommended)

Displays decrypted session titles/steps, cleanly closes Antigravity (including tray/background processes), imports, and relaunches Antigravity:

```powershell
powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\.gemini\config\plugins\agy-session-transfer\scripts\handoff-import.ps1" -Project "my_project" -AutoClose -Relaunch
```

Preview only without closing Antigravity:

```powershell
powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\.gemini\config\plugins\agy-session-transfer\scripts\handoff-import.ps1" -Project "my_project" -ListOnly
```

#### Option B: Direct CLI Import (Exit Antigravity Completely First)

```powershell
python "$env:USERPROFILE\.gemini\config\plugins\agy-session-transfer\scripts\transfer.py" import --project my_project
```

Useful import flags:
- `--conv-id <UUID>`: pick the latest peer bundle for a specific conversation in a multi-conversation project
- `--file <path>`: import a specific `.session.enc` bundle
- `--project-id <UUID>` / `--workspace <file:///...>`: disambiguate when multiple local projects share the same folder basename or use different folder names across machines
- `--force`: override downgrade/stale protection when intentionally rolling back a conversation
- `--allow-self`: allow auto-selecting a bundle exported by the current device

### Safe Scoped Rollback (Exit Antigravity First)

Every `import` creates a pre-import backup under `%USERPROFILE%\.gemini\antigravity\plugin_data\agy-session-transfer\backups\`.
- If you run `rollback` immediately before opening Antigravity, the backup restores exact pre-import files byte-for-byte.
- If you already opened Antigravity and created/edited **other unrelated conversations** after import, `rollback` automatically switches to **scoped rollback** — reverting only the imported conversation's rows, hub entry, and files while preserving all unrelated conversations (and saving a safety snapshot under `backups/_pre_rollback/`).

```powershell
python "$env:USERPROFILE\.gemini\config\plugins\agy-session-transfer\scripts\transfer.py" rollback --latest
```

### Prune Old Backups & Remote Bundles

Keep local disk and shared drive tidy (local backups auto-prune to the latest 10 on each import):

```powershell
python "$env:USERPROFILE\.gemini\config\plugins\agy-session-transfer\scripts\transfer.py" prune --project my_project --keep-backups 10 --keep-remote 20
```

## Security Model

- `secret.key` stays strictly local (`plugin_data/agy-session-transfer/secret.key`) with Windows SID ACL hardening (`icacls /inheritance:r /grant:r *<SID>:(F)`).
- Every v2 bundle (`AGYS2`) derives unique per-bundle payload and metadata keys via `HKDF-SHA256` with a fresh 16-byte random salt and 12-byte random IVs.
- The entire v2 JSON header (`v`, `alg`, `kdf`, `project`, `deviceId`, `createdAt`, `salt`, `iv`, `meta`) is passed verbatim as AES-256-GCM AAD — tampering with `createdAt` or any envelope field fails authentication before touching local files.
- Filenames on the shared drive use random opaque tags (`<device>__<timestamp>__<8hex>.session.enc`) with no conversation UUID or title plaintext.

## Development & Tests

Run the full unit test suite (28 tests):

```powershell
python -m unittest discover -s tests -v
```

## License

MIT
