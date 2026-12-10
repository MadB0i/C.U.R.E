# C.U.R.E — Portable Windows Security & Storage Rescue

> **Evidence-first Windows security console and storage rescue toolkit.**  
> Catches the stealth malware, script droppers, and LOLBins that slip past standard antivirus.  
> **100% Offline · Zero Telemetry · Local Heuristic Engine · Portable EXE.**

<p align="center">
  <a href="https://github.com/MadB0i/C.U.R.E"><img src="https://img.shields.io/badge/Platform-Windows_10_%7C_11-0078D6?style=for-the-badge&logo=windows&logoColor=white" alt="Platform: Windows 10/11"></a>
  <a href="https://github.com/MadB0i/C.U.R.E"><img src="https://img.shields.io/badge/Rust-2021_Edition-DEA584?style=for-the-badge&logo=rust&logoColor=white" alt="Rust 2021"></a>
  <a href="https://github.com/MadB0i/C.U.R.E"><img src="https://img.shields.io/badge/Tauri-v2_Desktop-24C8D8?style=for-the-badge&logo=tauri&logoColor=white" alt="Tauri v2"></a>
  <a href="https://github.com/MadB0i/C.U.R.E"><img src="https://img.shields.io/badge/Privacy-Zero_Telemetry-10B981?style=for-the-badge" alt="Zero Telemetry"></a>
  <a href="https://github.com/MadB0i/C.U.R.E"><img src="https://img.shields.io/badge/Tests-680+_Passing-success?style=for-the-badge" alt="680+ Tests Passing"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue?style=for-the-badge" alt="MIT License"></a>
</p>

---

### 🎥 Watch C.U.R.E in Action

<p align="center">
  <img src="docs/media/cure-showcase.gif" alt="C.U.R.E Showcase Demo" width="960" style="border-radius: 12px; box-shadow: 0 8px 32px rgba(0,0,0,0.5);">
</p>

> **All-In-One Rescue Console:** Watch real-time heuristic scanning uncover hidden script droppers, live AI agent radar monitoring, and the Sentinel Oculus moving 23.5 GB of dev cache between drives with verified zero data loss.

---

## 🛡️ The Real Threat: Why Windows Defender Misses Modern Malware

Most modern viruses and trojans don't look like `.exe` files anymore. Modern attackers exploit legitimate Windows tools and obscure startup locations:

1. **Obfuscated Script Droppers:** Attackers hide payloads inside uncompiled `.bat`, `.vbs`, or `.ps1` scripts using Base64 encoding (`-EncodedCommand`) or download cradles (`IEX`, `Net.WebClient`). Standard antivirus often skips them until cloud telemetry runs.
2. **Living-off-the-Land Binaries (LOLBins):** Attackers abuse trusted, Microsoft-signed Windows executables (`certutil.exe`, `bitsadmin.exe`, `msiexec.exe`) to silently download and execute malware from remote servers.
3. **Deep Persistence Hooks:** Malware anchors itself into obscure Windows corners—IFEO debuggers, AppInit DLLs, COM hijacking, WMI event consumers, and hidden Scheduled Tasks.
4. **Destructive Antivirus Cleanup:** Many antivirus tools blindly delete files, corrupting system references or breaking legitimate tools.

### How C.U.R.E Protects You:

- **Instant Local Heuristics:** Evaluates command line flags, entropy, and drop zones in real-time. No cloud required.
- **10-Surface Deep Inspection:** Scans Registry Run/RunOnce, IFEO, AppInit DLLs, COM Hijacks, Active Setup, WMI, Services, Tasks, and Startup Folders.
- **Move, Never Delete:** Every flagged threat is safely isolated into an ACL-preserved, SHA-256 indexed quarantine vault. If needed, you can restore any file with **1-click undo**.
- **100% Offline & Zero Telemetry:** No data ever leaves your computer. No accounts, no background tracking, no internet connection required.

---

## ⚡ The 3 Core Rescue Workstations

### 1. 🛡️ Virus Rescue (`#scan-view`)
- **Cyber-Cat & Neural Heuristic Scanner:** Inspects persistence hooks, running processes, hidden dot-folders, PE anomalies/entropy, obfuscated scripts, and NTFS Alternate Data Streams (`Quick Sweep`, `Deep + Hidden`, and `Custom Folder`).
- **Safe Test Threat Button:** Test detection capabilities anytime with a single click—spawns a harmless test dropper in `%TEMP%` to verify the scanner.
- **Quarantine Vault (`Restore (Undo)` + Typed-`DELETE` Purge):** Safe-moved files and isolated NTFS ADS payloads (leaving host files intact) land in an ACL-snapshotted, SHA-256 verified vault with 1-click **Restore (Undo)** and explicit typed-`DELETE` permanent purge confirmation.
- **Custom Rules Engine & SARIF Export:** Add local rules (`%LOCALAPPDATA%\CURE\rules\*.rule`) and export sanitized **SARIF v2.1.0** or JSON forensic dossiers.

### 2. 🤖 AI Agents Radar (`#view-agents`)
- **Coding Bot Discovery:** Automatically identifies running AI coding agents and local LLM engines (Antigravity, Claude Code, Cursor, OpenCode, Codex, Ollama, LM Studio).
- **Process & Memory Telemetry:** Groups multi-process instances (e.g., 7 child PIDs) into a unified telemetry card with Authenticode verification and real-time RAM telemetry.
- **Credential Protection:** Automatically masks sensitive API keys, session tokens, and secrets from reports and displays.

### 3. 💾 Storage & Move Rescue (`#cleanup-view`)
- **Quick & Deep + Duplicates Discovery:** Uncovers the largest space consumers (`.codex`, `.android`, `.gradle`, `.cargo`, large hidden/system caches) plus byte-identical **SHA-256 duplicate groups** with bounded, reparse-safe walks. Quick scan is time-budgeted — folders it could not finish are marked **PARTIAL** (their size is a lower bound) and locations it never reached are listed in the coverage strip; run **Deep** (or a row's **Deep scan** button) for exact totals.
- **Uninstalled App Leftovers:** Detects and flags orphaned folders left behind by uninstalled applications.
- **Sentinel Oculus Bit-for-Bit Relocation:** Safely moves heavy directories between drives with bit-for-bit SHA-256 verification before anything is removed. After verified cleanup an NTFS junction is left at the original path so existing shortcuts and hardcoded paths keep working (Windows Known Folder and environment-variable redirects are also applied/reverted where the platform uses them). **Zero data loss guaranteed** by the parity gates.

---

## 💻 CLI Companion (`cure.exe`)

For terminal lovers, DevOps engineers, and CI/CD automation:

```powershell
# Persistence & process scan
cure scan

# Include quick file heuristic sweep (Temp, Downloads, AppData)
cure scan --files

# Deep hidden dot-folder, NTFS ADS, PE entropy & script cradle sweep (optional filters: --no-hidden, --no-ads)
cure scan --deep

# Inspect a custom directory or rescue drive recursively
cure scan --path D:\SuspectDrop --no-ads

# Export results in SARIF v2.1.0 for GitHub Actions / CI/CD (paths sanitized by default; add --full-paths to include raw user paths)
cure scan --format sarif --output results.sarif

# Discover running AI agents and LLM processes
cure agents

# Inspect storage health, deep hidden caches, and verified SHA-256 duplicates
cure storage scan --depth deep --abandoned
cure storage duplicates --root C:\Users

# Quarantine a detected threat (including --files / --deep / --path / ADS findings; reversible via 1-step undo)
cure quarantine <id>
cure undo <id>
```

---

## 🚀 Quick Start

### Option 1: Run the Standalone Binary (Fastest)
Download the latest portable release **`CURE.exe`** and launch it directly. No installation required.

### Option 2: Build From Source

**Prerequisites:**
- Windows 10 or 11 (64-bit)
- [Rust toolchain](https://rustup.rs/) (edition 2021)
- WebView2 Runtime (pre-installed on Windows 10/11)

```powershell
# 1. Clone the repository
git clone https://github.com/MadB0i/C.U.R.E.git
cd CURE

# 2. Run Desktop GUI (Tauri v2)
cargo run --release --manifest-path gui/src-tauri/Cargo.toml

# 3. Or run the CLI Companion
cargo run --release -p cure_cli -- scan

# 4. Build the portable desktop exe (single file, frontend embedded)
cargo build --release --manifest-path gui/src-tauri/Cargo.toml
# -> gui/src-tauri/target/release/cure-gui.exe

# 5. Full release bundle (all binaries, private paths remapped)
./tools/build-release.ps1
```

---

## 🧪 Comprehensive Verification Suite

C.U.R.E is backed by **680+ automated unit, integration, and sealed-sandbox tests** (`692` listed across workspace + Tauri GUI crate, with `4` live/interactive desktop probes opt-in/ignored by default):

```powershell
# Run all workspace & GUI tests
cargo test --workspace
cargo test --manifest-path gui/src-tauri/Cargo.toml

# Zero-warning clippy linter check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --manifest-path gui/src-tauri/Cargo.toml --all-targets -- -D warnings

# Sealed-sandbox malware detection validation
python testing/native/sandbox-malware-test.py
```

---

## 📜 Core Guarantees

1. **100% Offline:** Never makes outbound network calls.
2. **Explicit Consent:** Never starts a scan or alters files without an explicit user click.
3. **Move, Never Delete:** Threats go to quarantine with full 1-click restore.
4. **Honesty Over Comfort:** Inaccessible files show as `INCOMPLETE`, never fake "Clean".
5. **Mask Secrets:** API keys and credentials are never stored, logged, or displayed unmasked.

---

## ⚠️ Honest limitations

- **Quick storage scan is a lower bound.** It runs on a time budget: folders it
  could not finish are marked `PARTIAL` (real size is larger) and locations it
  never reached are named in the coverage strip. Use **Deep** for exact totals.
- **Deep virus sweep is bounded** (500,000 files / 180 s). When a profile is
  bigger than that, coverage says `Partial — file/time limit reached`; it
  never dresses a truncated sweep up as clean.
- **Standard-user scans are incomplete by design.** Some surfaces (e.g. the
  machine-wide Scheduled Tasks directory) need elevation; without it they
  report Access Denied / INCOMPLETE rather than a fake zero. Re-run elevated
  for complete visibility.
- **Move rollback reverts configuration, not files.** Undoing a relocation
  points Known Folders / environment variables back at the original path;
  the moved files themselves stay at the destination (move them back from
  Storage & Move if you want the bytes back on C:).
- **Not an antivirus replacement.** C.U.R.E is a local inspection and rescue
  tool: it surfaces evidence for review and quarantines only on your explicit
  click. Keep real-time AV enabled.
- **Unsigned binaries.** Windows SmartScreen says "Windows protected your PC"
  on first run — click **More info → Run anyway** (verify the SHA-256 from the
  release page first).

---

## 📄 License

Distributed under the **MIT License**. See [`LICENSE`](LICENSE) for details.
