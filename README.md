# clearc

A safe, dependency-free Windows `C:` drive storage cleaner written in modern Rust (2024 edition).

- **Zero external crates** — pure Rust standard library only
- **Zero `unsafe` code** — enforced with `#![forbid(unsafe_code)]`
- **No legacy wrappers** — no Batch, VBScript, PowerShell scripts, registry cleaners, or `cleanmgr` hacks
- **Dry-run by default** — never deletes anything unless you explicitly pass `--apply` (and prompts `[y/N]` unless `--yes` is added)

---

## Quick Start (How to Download & Use)

> **Note:** `clearc.exe` is a **command-line tool**. Run it inside **PowerShell** or **Windows Terminal** (double-clicking the `.exe` in File Explorer will flash open and close right away).

### 1. Download `clearc`

**Option A — Download ZIP (easiest, no Git required):**
1. Open **https://github.com/coderthamil/CLEAR-C-**
2. Click the green **`<> Code`** button → **Download ZIP**
3. Right-click the downloaded `.zip` file → **Extract All...**
4. Open the extracted `CLEAR-C-main` folder, right-click empty space → **Open in Terminal** (or **Open PowerShell window here**)

**Option B — Clone with Git (for developers):**
```powershell
git clone https://github.com/coderthamil/CLEAR-C-.git
cd CLEAR-C-
```

### 2. Install Rust & Build (one-time setup)

If Rust is not installed yet, run:
```powershell
winget install --id Rustlang.Rustup -e
```

If you do **not** have Visual Studio C++ Build Tools installed, install the self-contained GNU toolchain (includes its own linker):
```powershell
rustup toolchain install stable-x86_64-pc-windows-gnu --profile default
rustup default stable-x86_64-pc-windows-gnu
```

Close and reopen Terminal inside the `CLEAR-C-` folder, then build:
```powershell
cargo build --release
```

Your ready-to-use executable is created at **`.\target\release\clearc.exe`**.

### 3. Use `clearc`

```powershell
# 1. Safe preview (default — scans C:\ for 7+ day old junk, deletes nothing)
.\target\release\clearc.exe

# 2. Preview including developer caches (npm, pip, uv, NuGet, Cargo, Gradle)
.\target\release\clearc.exe --include-dev

# 3. Preview recent browser & temp caches too (no 7-day wait)
.\target\release\clearc.exe --include-dev --min-age-days 0

# 4. Delete eligible files (always shows a preview and asks [y/N] first!)
.\target\release\clearc.exe --apply

# Or clean only a specific category:
.\target\release\clearc.exe --category user-temp --apply
```

### 4. (Optional) Run `clearc` From Any Folder

Copy `clearc.exe` into a folder on your `PATH`:
```powershell
New-Item -ItemType Directory -Path "$env:USERPROFILE\.local\bin" -Force | Out-Null
Copy-Item .\target\release\clearc.exe "$env:USERPROFILE\.local\bin\clearc.exe" -Force
```

After reopening Terminal, just type `clearc` from anywhere.

---

## Table of Contents

1. [Quick Start (How to Download & Use)](#quick-start-how-to-download--use)
2. [What It Cleans (and What It Never Touches)](#what-it-cleans-and-what-it-never-touches)
3. [Safety Guardrails](#safety-guardrails)
4. [Detailed Tutorial](#detailed-tutorial)
   - [Step 1: Install Rust on Windows](#step-1-install-rust-on-windows)
   - [Step 2: Clone and Build](#step-2-clone-and-build)
   - [Step 3: Inspect What `clearc` Will Scan](#step-3-inspect-what-clearc-will-scan)
   - [Step 4: Run Your First Safe Dry-Run](#step-4-run-your-first-safe-dry-run)
   - [Step 5: Clean Specific Categories](#step-5-clean-specific-categories)
   - [Step 6: Reclaim Developer & Recent Browser Caches](#step-6-reclaim-developer--recent-browser-caches)
   - [Step 7 (Optional): Add `clearc` to Your `PATH`](#step-7-optional-add-clearc-to-your-path)
5. [CLI Options Reference](#cli-options-reference)
6. [Categories Reference](#categories-reference)
7. [JSON Output & Scripting](#json-output--scripting)
8. [Running Tests & Lints](#running-tests--lints)
9. [Troubleshooting](#troubleshooting)
10. [Project Structure](#project-structure)
11. [License](#license)

---

## What It Cleans (and What It Never Touches)

### Cleans (rebuildable caches & temporary files only)
- **Default categories:** `user-temp`, `windows-temp`, `thumbnails`, `browser-cache`, `crash-dumps`, `shader-cache`, `delivery-opt`
- **Opt-in categories:**
  - `dev-cache` (`--include-dev`): npm, pip, uv, NuGet HTTP, Cargo registry `.crate` archives, and Gradle caches
  - `windows-update` (`--include-system`): `C:\Windows\SoftwareDistribution\Download`

### Intentionally NEVER touched
- Personal folders: `Documents`, `Desktop`, `Downloads`, `Pictures`, `Music`, `Videos`, `OneDrive`, `Contacts`, `Favorites`, `Saved Games`
- Browser cookies, history, bookmarks, saved passwords, sessions, extensions, and `IndexedDB` / `Local Storage`
- Windows system directories: `System32`, `SysWOW64`, `WinSxS`, `Boot`, `Fonts`, `Installer`, `Prefetch`, `SystemApps`, `servicing`
- `Program Files` and `Program Files (x86)`
- Windows Registry
- Recycle Bin contents *(reported read-only as a note so you can empty it from the Desktop icon if you want)*

---

## Safety Guardrails

1. **Drive `C:` only** — refuses targets on other drives or UNC network paths (`\\server\share`) even if environment variables like `%TEMP%` are misconfigured.
2. **Allowlist + protected-path deny-list** — only scans known safe cache subdirectories, and additionally blocks system/personal roots before scanning or deleting.
3. **Never follows symlinks or NTFS junctions** — checks `FILE_ATTRIBUTE_REPARSE_POINT` on every target root, subdirectory, and file.
4. **Canonical containment checks (TOCTOU guard)** — immediately before every deletion, re-verifies the candidate's canonical parent directory is strictly inside the validated target root and contains no `..` traversal.
5. **Minimum file age (default: 7 days)** — avoids deleting active temporary files; fails closed if a file's modification timestamp is unreadable or in the future.
6. **Skips read-only and locked files by default** — files in use by running apps or requiring Administrator permissions are cleanly skipped and counted (pass `--include-readonly` only if you want read-only cache files removed).
7. **Safe empty-directory cleanup** — uses `remove_dir` (never `remove_dir_all`) bottom-up and never removes a target root directory.

---

## Detailed Tutorial

### Step 1: Install Rust on Windows

Requires **Rust 1.85+** (edition 2024).

```powershell
winget install --id Rustlang.Rustup -e
```

If you do **not** have Visual Studio C++ Build Tools installed, switch to the self-contained GNU toolchain (includes its own MinGW linker and works out of the box with zero extra downloads):

```powershell
rustup toolchain install stable-x86_64-pc-windows-gnu --profile default
rustup default stable-x86_64-pc-windows-gnu
```

Verify the install in a new PowerShell window:

```powershell
rustc --version
cargo --version
```

### Step 2: Clone and Build

```powershell
git clone https://github.com/coderthamil/CLEAR-C-.git
cd CLEAR-C-

# Run unit & integration tests (uses isolated temp directories only)
cargo test

# Build optimized release binary at .\target\release\clearc.exe
cargo build --release
```

Because `clearc` has **zero external crates**, compiling takes only a few seconds and works completely offline.

### Step 3: Inspect What `clearc` Will Scan

Print every resolved, allowlisted target directory on your machine (read-only — touches nothing):

```powershell
.\target\release\clearc.exe --list-targets
```

To also inspect opt-in developer and Windows Update cache paths:

```powershell
.\target\release\clearc.exe --all --list-targets
```

### Step 4: Run Your First Safe Dry-Run

By default, `clearc` runs in **dry-run** mode and never deletes a single file:

```powershell
.\target\release\clearc.exe
```

Example output:

```text
clearc - C: Drive Safe Cleanup (DRY RUN)
Minimum age: 7 day(s) | Targets scanned: 37 | Drive guard: C:\ only

Category                     Files  Reclaimable    Skipped
-----------------------------------------------------------
User Temp                       66       157 MB        146
Windows Temp                     0          0 B          7
Thumbnail & Icon Cache           0          0 B         30
Browser Caches                   0          0 B      12863
...
Total                           66       157 MB      13080

No files were deleted. Re-run with --apply to remove eligible items.
```

Add `--verbose` to inspect every individual candidate file before deleting anything:

```powershell
.\target\release\clearc.exe --category user-temp --verbose
```

### Step 5: Clean Specific Categories

Add `--apply` to delete eligible files. Without `--yes`, `clearc` always prints a preview and asks `[y/N]` before removing anything:

```powershell
# Clean only User Temp files unmodified for 7+ days (prompts [y/N])
.\target\release\clearc.exe --category user-temp --apply

# Clean multiple categories at once
.\target\release\clearc.exe --category user-temp,crash-dumps,thumbnails --apply
```

### Step 6: Reclaim Developer & Recent Browser Caches

Browser caches are often newer than 7 days, and developer caches (`npm`, `pip`, `uv`, `NuGet`, `Cargo`, `Gradle`) are opt-in so you are never surprised by a re-download:

```powershell
# Preview dev caches + recent browser/temp caches (no age filter)
.\target\release\clearc.exe --include-dev --min-age-days 0

# Apply after reviewing the preview (prompts [y/N])
.\target\release\clearc.exe --include-dev --min-age-days 0 --apply
```

For `C:\Windows\Temp`, `Delivery Optimization`, or `SoftwareDistribution\Download`, run PowerShell **as Administrator** so Windows allows inspecting/removing protected system cache files.

> **Tip:** Close browsers (Chrome, Edge, Brave, Firefox) before cleaning `browser-cache` so fewer files are locked and skipped.

### Step 7 (Optional): Add `clearc` to Your `PATH`

Copy `.\target\release\clearc.exe` into a folder on your `PATH` (for example, `C:\Users\<You>\.local\bin`):

```powershell
New-Item -ItemType Directory -Path "$env:USERPROFILE\.local\bin" -Force | Out-Null
Copy-Item .\target\release\clearc.exe "$env:USERPROFILE\.local\bin\clearc.exe" -Force
```

Then you can run `clearc` from any terminal window.

---

## CLI Options Reference

| Flag | Description |
|---|---|
| `--apply` | Actually delete eligible files (prompts `[y/N]` unless `--yes` is passed) |
| `--dry-run` | Preview only without deleting *(default; cannot be combined with `--apply`)* |
| `-y`, `--yes` | Skip confirmation prompt *(requires `--apply`)* |
| `--min-age-days <N>` | Only remove items unmodified for at least `N` days (`0..=3650`, default: `7`) |
| `--include-dev` | Include opt-in `dev-cache` category |
| `--include-system` | Include opt-in `windows-update` category |
| `--all` | Enable both `--include-dev` and `--include-system` |
| `--category <NAMES>` | Comma-separated categories to run *(repeatable)* |
| `--include-readonly` | Allow removing read-only files inside safe cache folders |
| `--list-targets` | Print resolved safe target paths on this machine and exit |
| `-v`, `--verbose` | Print individual inspected file paths and actions |
| `--json` | Emit structured JSON output *(requires `--yes` when combined with `--apply`)* |
| `--no-color` | Disable ANSI colors *(also honors `NO_COLOR`)* |
| `-h`, `--help` | Show help text |
| `-V`, `--version` | Show version |

---

## Categories Reference

| ID | Default | Locations Cleaned |
|---|---|---|
| `user-temp` | Yes | `%LOCALAPPDATA%\Temp`, `%TEMP%`, `%TMP%`, `INetCache` |
| `windows-temp` | Yes | `C:\Windows\Temp` *(often requires Admin)* |
| `thumbnails` | Yes | Explorer `thumbcache_*.db` and `iconcache_*.db` only |
| `browser-cache` | Yes | Chrome, Edge, Brave (`Cache\Cache_Data`, `Code Cache`, `GPUCache`, `ShaderCache`, `GrShaderCache`) and Firefox (`cache2\entries`, `startupCache`) |
| `crash-dumps` | Yes | `%LOCALAPPDATA%\CrashDumps` and `WER\ReportArchive` + `WER\ReportQueue` |
| `shader-cache` | Yes | `D3DSCache`, `NVIDIA\DXCache`, `NVIDIA\GLCache`, `AMD\DxCache`, `AMD\GLCache` |
| `delivery-opt` | Yes | Windows Delivery Optimization download cache *(requires Admin)* |
| `dev-cache` | Opt-in | `npm-cache`, `pip\Cache`, `uv\cache`, `NuGet\v3-cache`, `.cargo\registry\cache`, `.gradle\caches` |
| `windows-update` | Opt-in | `C:\Windows\SoftwareDistribution\Download` *(requires Admin)* |

---

## JSON Output & Scripting

```powershell
# Parse dry-run reclaimable bytes in PowerShell
$report = .\target\release\clearc.exe --include-dev --json | ConvertFrom-Json
$report.totals.eligible_files
$report.totals.eligible_bytes
```

For unattended runs (e.g., Windows Task Scheduler), pass `--apply --yes --json`:

```powershell
clearc.exe --category user-temp,crash-dumps --min-age-days 7 --apply --yes --json
```

Exit codes: `0` = success (including safely skipped locked files and user abort), `1` = runtime I/O error, `2` = invalid CLI arguments.

---

## Running Tests & Lints

All tests run in isolated temporary directories and never touch your real user files or caches:

```powershell
cargo test
cargo clippy --all-targets
```

---

## Troubleshooting

- **`Access is denied` on `Delivery Optimization Cache` or `Windows Temp`:** Normal when running as a standard user. Re-run PowerShell as Administrator if you want those included.
- **`linker 'link.exe' not found` when building:** You don't have Visual Studio C++ Build Tools installed. Switch to the GNU toolchain from [Step 1](#step-1-install-rust-on-windows).
- **`0` bytes in `browser-cache`:** Most browser cache files are modified within the last week. Use `--min-age-days 0` to include recent cache files, and close your browser first.
- **`skipped: N symlink/junction`:** Expected — `clearc` intentionally refuses to follow symlinks or NTFS junctions for safety.

---

## Project Structure

```text
clearc/
├── Cargo.toml
├── LICENSE
├── README.md
├── src/
│   ├── main.rs        # CLI entry point & confirmation prompt
│   ├── lib.rs         # Library module exports
│   ├── cli.rs         # Zero-dependency CLI parser & help text
│   ├── targets.rs     # Allowlisted Windows C: cache targets
│   ├── safety.rs      # Drive guard, deny-list, reparse & containment checks
│   ├── scanner.rs     # Iterative scanner, safe delete engine & Recycle Bin note
│   ├── report.rs      # Text table & JSON report renderers
│   └── format.rs      # Byte formatting, JSON escaping & ANSI styling
└── tests/
    └── clearc_tests.rs
```

---

## License

MIT — see [LICENSE](LICENSE).
