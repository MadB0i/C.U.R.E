use std::error::Error;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::SystemTime;

use clap::{Parser, Subcommand};

use cure_core::baseline;
use cure_core::cleanup as disk_cleanup;
use cure_core::model::{PersistenceEntry, PersistenceSource, RiskLevel, ScoredEntry};
use cure_core::quarantine;
use cure_core::risk;
use cure_core::scanners;

#[derive(Parser)]
#[command(
    name = "cure",
    version,
    about = "C.U.R.E - Clean USB Rescue Engine",
    long_about = "Portable persistence-malware scanner and safe remediation tool.\n\
                  Detects how Windows malware survives a reboot (Run keys, Startup folder,\n\
                  scheduled tasks), risk-scores each finding, and lets you quarantine\n\
                  (never delete) malicious entries. User data is never touched."
)]
struct Cli {
    #[arg(
        long,
        global = true,
        value_name = "DIR",
        help = "Directory for baseline.json and quarantine/ (default: folder holding cure.exe)"
    )]
    data_dir: Option<PathBuf>,

    #[arg(
        long,
        global = true,
        value_name = "DIR",
        help = "Override the Startup folder root"
    )]
    startup_root: Option<PathBuf>,

    #[arg(
        long,
        global = true,
        value_name = "DIR",
        help = "Override the scheduled-tasks XML root"
    )]
    tasks_root: Option<PathBuf>,

    #[arg(
        long,
        global = true,
        help = "allow Authenticode revocation checks to fetch CRL/OCSP online (default: cache-only, no network)"
    )]
    online_revocation: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan persistence hooks and processes for threats with Cyber-Cat heuristics.
    Scan {
        #[arg(long, help = "output format: text (default), sarif, or json")]
        format: Option<String>,
        #[arg(long, help = "save output to file instead of stdout")]
        output: Option<PathBuf>,
        #[arg(
            long,
            help = "also run quick file heuristic sweep (Temp, Downloads, AppData)"
        )]
        files: bool,
        #[arg(
            long,
            help = "run deep file heuristic sweep across user, ProgramData, hidden & ADS"
        )]
        deep: bool,
        #[arg(
            long = "path",
            value_name = "DIR",
            help = "scan custom folder or drive recursively (repeatable)"
        )]
        paths: Vec<PathBuf>,
        #[arg(long, help = "skip dot-prefixed hidden directories during file sweep")]
        no_hidden: bool,
        #[arg(long, help = "skip NTFS Alternate Data Stream (ADS) inspection")]
        no_ads: bool,
        #[arg(
            long,
            help = "include full unredacted paths in json/sarif export (explicit opt-in)"
        )]
        full_paths: bool,
    },
    Diff,
    Quarantine {
        id: String,
        #[arg(
            long,
            help = "skip the interactive confirmation (required in non-TTY sessions)"
        )]
        yes: bool,
        #[arg(long, help = "show what would be quarantined without moving anything")]
        dry_run: bool,
        #[arg(long, help = "also search quick file heuristic sweep roots")]
        files: bool,
        #[arg(long, help = "also search deep file heuristic sweep roots")]
        deep: bool,
        #[arg(
            long = "path",
            value_name = "DIR",
            help = "custom folder or drive to inspect when resolving file/ADS findings"
        )]
        paths: Vec<PathBuf>,
    },
    Undo {
        id: String,
        #[arg(
            long = "path",
            value_name = "DIR",
            help = "allow restoring quarantined file back into this custom scanned root"
        )]
        paths: Vec<PathBuf>,
    },
    /// Write a JSON/SARIF/TXT security report (explicit export; nothing is remediated).
    Report {
        #[arg(long, default_value = "txt", help = "sarif, json or txt")]
        format: String,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set, help = "redact home directory and username (default: on)")]
        redact: bool,
        #[arg(long, help = "include full unredacted paths (explicit opt-in)")]
        full_paths: bool,
    },
    /// Observe process/window activity, correlate with startup findings.
    Incident {
        #[arg(
            long,
            default_value_t = 30,
            help = "observation seconds: 15, 30, 60, or 120"
        )]
        duration: u64,
        #[arg(long, default_value = "txt", help = "json or txt")]
        format: String,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set, help = "redact home directory and username (default: on)")]
        redact: bool,
        #[arg(long, help = "include full unredacted paths (explicit opt-in)")]
        full_paths: bool,
    },
    Cleanup {
        #[command(subcommand)]
        action: CleanupAction,
    },
    /// Read-only storage intelligence: measure, verify duplicates, benchmark.
    ///
    /// Nothing under `storage` removes a file. Deletion lives in the desktop
    /// app, where every target is previewed and individually confirmed.
    Storage {
        #[command(subcommand)]
        action: StorageAction,
    },
    /// Discover AI coding agents, installed homes, MCP servers, masked secret exposure & persistence (read-only).
    Agents {
        #[arg(long, help = "output JSON instead of human-readable text")]
        json: bool,
        #[arg(
            long,
            value_name = "DIR",
            help = "optional workspace folder to inspect for .mcp.json and .env secret exposures"
        )]
        folder: Option<PathBuf>,
    },
    /// Snapshot and compare filesystem workspace state (Change Radar).
    Change {
        #[command(subcommand)]
        action: ChangeAction,
    },
    /// Opt-in activity recorder for workspace modifications (Flight Recorder).
    Recorder {
        #[command(subcommand)]
        action: RecorderAction,
    },
    /// Export evidence and session investigation dossier (Case File).
    Casefile {
        #[command(subcommand)]
        action: CasefileAction,
    },
}

#[derive(Subcommand)]
enum ChangeAction {
    /// Take a metadata snapshot of a folder (max 50,000 files).
    Snapshot {
        /// Target folder to snapshot
        folder: PathBuf,
        #[arg(long, help = "optional snapshot label/name")]
        name: Option<String>,
    },
    /// List recorded snapshots under --data-dir.
    List,
    /// Diff two snapshots or folders (added, modified, removed, renamed).
    Diff {
        /// First snapshot JSON or folder path
        a: PathBuf,
        /// Second snapshot JSON or folder path
        b: PathBuf,
        #[arg(long, help = "output JSON instead of human-readable text")]
        json: bool,
    },
}

#[derive(Subcommand)]
enum RecorderAction {
    /// Start recording filesystem changes under target folder.
    Start {
        /// Folder to monitor
        folder: PathBuf,
    },
    /// Stop active recording session and finalize flight events.
    Stop,
    /// Report status of current or most recent recording session.
    Status {
        #[arg(long, help = "output JSON instead of human-readable text")]
        json: bool,
    },
    /// Clear all session logs under --data-dir/agent-sessions.
    Clear,
}

#[derive(Subcommand)]
enum CasefileAction {
    /// Export evidence dossier to HTML or JSON.
    Export {
        #[arg(
            long,
            value_name = "PATH",
            help = "output file path (e.g. dossier.html or dossier.json)"
        )]
        out: PathBuf,
        #[arg(long, help = "output JSON format regardless of extension")]
        json: bool,
        #[arg(
            long,
            help = "output self-contained HTML format regardless of extension"
        )]
        html: bool,
    },
}

#[derive(Subcommand)]
enum StorageAction {
    /// Measure the catalogue roots and print what was found.
    Scan {
        #[arg(long, default_value = "quick", help = "quick or deep")]
        depth: String,
        /// Extra drive or folder to measure. May be repeated.
        #[arg(long = "root", value_name = "PATH")]
        roots: Vec<PathBuf>,
        /// Report abandoned-looking application data (deep scan only).
        #[arg(long)]
        abandoned: bool,
        #[arg(long, help = "print the full scan as JSON")]
        json: bool,
    },
    /// Verified duplicate groups under one or more roots.
    Duplicates {
        #[arg(long = "root", value_name = "PATH", required = true)]
        roots: Vec<PathBuf>,
        #[arg(long, default_value_t = 25, help = "rows to print")]
        limit: usize,
    },
    /// Reproducible throughput benchmark on a synthetic tree.
    ///
    /// Builds its own fixture, so the number does not depend on whatever else
    /// the machine happens to be doing.
    Bench {
        #[arg(long, default_value_t = 20_000, help = "files to synthesise")]
        files: usize,
        #[arg(long, default_value_t = 4096, help = "bytes per file")]
        size: usize,
        #[arg(long, default_value_t = 4, help = "identical copies per group")]
        copies: usize,
    },
}

#[derive(Subcommand)]
enum CleanupAction {
    /// Report reclaimable junk (temp, caches, recycle bin, Windows.old,
    /// old installers in Downloads). Deletes nothing.
    Scan,
    /// Delete scanned candidates after showing a breakdown you confirm.
    Run {
        #[arg(
            long,
            help = "also offer old .exe/.msi files in Downloads (extra explicit confirmation)"
        )]
        include_downloads: bool,
        #[arg(
            long,
            value_name = "DAYS",
            default_value_t = 30,
            help = "Downloads installers older than this many days"
        )]
        downloads_age_days: u32,
        #[arg(
            long,
            help = "run DISM component-store cleanup afterwards (elevated shell required)"
        )]
        dism: bool,
    },
}

struct ResolvedPaths {
    data_dir: PathBuf,
    startup_root: PathBuf,
    tasks_root: PathBuf,
}

fn resolve(cli: &Cli) -> ResolvedPaths {
    ResolvedPaths {
        data_dir: cli.data_dir.clone().unwrap_or_else(default_data_dir),
        startup_root: cli
            .startup_root
            .clone()
            .unwrap_or_else(scanners::startup::default_startup_root),
        tasks_root: cli
            .tasks_root
            .clone()
            .unwrap_or_else(scanners::scheduled_tasks::default_tasks_root),
    }
}

fn default_data_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(&cli) {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

fn run(cli: &Cli) -> Result<(), Box<dyn Error>> {
    let paths = resolve(cli);
    // Explicit opt-in only: without this flag every signature check in this
    // process is cache-only and no revocation fetch may leave the machine.
    cure_core::signature::set_online_revocation_allowed(cli.online_revocation);
    if cli.online_revocation {
        println!("note: online revocation fetching enabled (CRL/OCSP may be fetched)");
    }
    fs::create_dir_all(&paths.data_dir)?;
    match &cli.command {
        Command::Scan {
            format,
            output,
            files,
            deep,
            paths: scan_paths,
            no_hidden,
            no_ads,
            full_paths,
        } => cmd_scan(
            &paths,
            format.as_deref(),
            output.as_deref(),
            CliSweepArgs {
                include_files: *files,
                deep: *deep,
                custom_paths: scan_paths,
                include_hidden_dirs: !*no_hidden,
                scan_ads: !*no_ads,
                redact: !*full_paths,
            },
        ),
        Command::Diff => cmd_diff(&paths),
        Command::Quarantine {
            id,
            yes,
            dry_run,
            files,
            deep,
            paths: scan_paths,
        } => cmd_quarantine(&paths, id, *yes, *dry_run, *files, *deep, scan_paths),
        Command::Undo {
            id,
            paths: extra_paths,
        } => cmd_undo(&paths, id, extra_paths),
        Command::Report {
            format,
            redact,
            full_paths,
        } => cmd_report(&paths, format, *redact && !*full_paths),
        Command::Incident {
            duration,
            format,
            redact,
            full_paths,
        } => cmd_incident(&paths, *duration, format, *redact && !*full_paths),
        Command::Cleanup { action } => match action {
            CleanupAction::Scan => cmd_cleanup_scan(),
            CleanupAction::Run {
                include_downloads,
                downloads_age_days,
                dism,
            } => cmd_cleanup_run(*include_downloads, *downloads_age_days, *dism),
        },
        Command::Storage { action } => match action {
            StorageAction::Scan {
                depth,
                roots,
                abandoned,
                json,
            } => cmd_storage_scan(depth, roots.clone(), *abandoned, *json),
            StorageAction::Duplicates { roots, limit } => {
                cmd_storage_duplicates(roots.clone(), *limit)
            }
            StorageAction::Bench {
                files,
                size,
                copies,
            } => cmd_storage_bench(*files, *size, *copies),
        },
        Command::Agents { json, folder } => {
            let collected = collect(&paths);
            let mut persistence = collected.entries;
            persistence.extend(collected.services.into_iter().map(|s| s.entry));
            let cfg = cure_core::agent::AgentScanConfig::from_env(folder.clone());
            let procs = cure_core::agent::enumerate_agent_processes();
            let inventory = cure_core::agent::scan_agent_inventory(&cfg, &persistence);
            render_agents_report(*json, &procs, &inventory)
        }
        Command::Change { action } => cmd_change(&paths, action),
        Command::Recorder { action } => cmd_recorder(&paths, action),
        Command::Casefile { action } => cmd_casefile(&paths, action),
    }
}

/// Collection with access accounting. The failure-prone scanners run
/// through their `*_report` variants once, so skipped locations are
/// counted instead of silently dropped.
struct CollectOutput {
    entries: Vec<PersistenceEntry>,
    services: Vec<ServiceRecord>,
    tasks_skipped: usize,
    reg_skipped: usize,
    svc_skipped: usize,
    source_states: Vec<cure_core::report::CoverageRow>,
}

fn collect(paths: &ResolvedPaths) -> CollectOutput {
    use cure_core::report::source_state_row;
    let mut entries = scanners::startup::scan(&paths.startup_root);
    // Machine-wide Startup folder: ambient on Windows (see collect_all).
    entries.extend(scanners::startup::scan_common());
    let mut source_states = Vec::new();
    let task_report = scanners::scheduled_tasks::scan_report(&paths.tasks_root);
    let tasks_skipped = task_report.skipped;
    source_states.push(source_state_row(
        "Scheduled tasks",
        &task_report.status(),
        format!("{} files", task_report.files_seen),
    ));
    entries.extend(task_report.entries);
    #[cfg(windows)]
    let (reg_entries, reg_skipped, reg_row) = {
        let rep = scanners::registry::scan_report();
        let row = source_state_row(
            "Registry autoruns",
            &rep.status(),
            format!("{} values", rep.values_read),
        );
        (rep.entries, rep.skipped_keys, row)
    };
    #[cfg(not(windows))]
    let (reg_entries, reg_skipped, reg_row) = (
        Vec::new(),
        0,
        cure_core::report::CoverageRow::unavailable("Registry autoruns", "Windows-only source"),
    );
    entries.extend(reg_entries);
    source_states.push(reg_row);
    #[cfg(windows)]
    let boot_row = {
        // Detection Engine v2: Winlogon session-start values and Active
        // Setup StubPaths — persistence spots Defender never surfaces.
        let wl = scanners::bootlogon::scan_winlogon_report();
        let aset = scanners::bootlogon::scan_active_setup_report();
        let mut report = scanners::bootlogon::BootLogonReport {
            entries: Vec::new(),
            values_read: wl.values_read + aset.values_read,
            skipped_keys: wl.skipped_keys + aset.skipped_keys,
        };
        report.entries.extend(wl.entries);
        report.entries.extend(aset.entries);
        let row = source_state_row(
            "Winlogon & Active Setup",
            &report.status(),
            format!("{} values", report.values_read),
        );
        entries.extend(report.entries);
        row
    };
    #[cfg(windows)]
    source_states.push(boot_row);
    #[cfg(not(windows))]
    source_states.push(cure_core::report::CoverageRow::unavailable(
        "Winlogon & Active Setup",
        "Windows-only source",
    ));
    let svc_report = scanners::services::scan_report();
    let svc_skipped = svc_report.skipped_config;
    source_states.push(source_state_row(
        "Services (auto-start)",
        &svc_report.status,
        format!("{} services", svc_report.records.len()),
    ));
    let services = svc_report.records;
    entries.extend(services.iter().map(|r| r.entry.clone()));
    #[cfg(windows)]
    {
        let wmi_report = scanners::wmi::scan_report();
        source_states.push(source_state_row(
            "WMI subscriptions",
            &wmi_report.status,
            format!("{} entries", wmi_report.entries.len()),
        ));
        entries.extend(wmi_report.entries);
        entries.extend(scanners::ifeo::scan());
        entries.extend(scanners::appinit::scan());
        entries.extend(scanners::com::scan());
    }
    #[cfg(not(windows))]
    source_states.push(cure_core::report::CoverageRow::unavailable(
        "WMI subscriptions",
        "Windows-only source",
    ));
    CollectOutput {
        entries,
        services,
        tasks_skipped,
        reg_skipped,
        svc_skipped,
        source_states,
    }
}

fn skipped_note(output: &CollectOutput) -> Option<String> {
    let mut parts = Vec::new();
    if output.tasks_skipped > 0 {
        parts.push(format!("{} task files", output.tasks_skipped));
    }
    if output.reg_skipped > 0 {
        parts.push(format!("{} registry keys", output.reg_skipped));
    }
    if output.svc_skipped > 0 {
        parts.push(format!("{} service configs", output.svc_skipped));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

use cure_core::scanners::services::{ImageStatus, ServiceRecord};

fn score_services(services: &[ServiceRecord]) -> Vec<ScoredEntry> {
    services
        .iter()
        .map(|record| {
            let status = scanners::services::image_status(&record.image_path);
            let exe = match &status {
                ImageStatus::Found(path) => Some(path.as_path()),
                _ => None,
            };
            let missing = status == ImageStatus::Missing;
            let signature = match exe {
                Some(path) => cure_core::signature::check_signature(path),
                None => cure_core::signature::SignatureStatus::Unknown,
            };
            let hash = if risk::service_needs_hash(&record.image_path, exe) {
                exe.and_then(cure_core::hash_intel::check_hash)
            } else {
                None
            };
            risk::score_service(record, missing, signature, hash.as_deref())
        })
        .collect()
}

fn score_all(entries: &[PersistenceEntry], services: &[ServiceRecord]) -> Vec<ScoredEntry> {
    let mut scored: Vec<ScoredEntry> = entries
        .iter()
        // Service entries are scored by score_services below (they need
        // start-type/account evidence); skipping them here avoids doubles.
        .filter(|e| e.source != PersistenceSource::WindowsService)
        .map(|e| {
            let exe_path = cure_core::signature::resolve_executable_path(&e.command);
            risk::score_entry(e, exe_path.as_deref())
        })
        .collect();
    scored.extend(score_services(services));
    scored.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.entry.name.cmp(&b.entry.name))
    });
    scored
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let cut: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{cut}…")
}

fn print_cyber_cat_banner() {
    println!("\x1b[36m   /\\_/\\  \x1b[1;37m C.U.R.E v{} \x1b[0;32m[100% Offline · Zero Telemetry]\x1b[0m", cure_core::report::CURE_VERSION);
    println!(
        "\x1b[36m  ( o.o ) \x1b[0;90m Evidence-First Windows Security & Fast Storage Rescue\x1b[0m"
    );
    println!("\x1b[36m   > ^ <  \x1b[0;34m https://github.com/rupjy/CURE\x1b[0m\n");
}

fn print_report(scored: &[ScoredEntry], data_dir: &Path) {
    for s in scored {
        println!(
            "{}  {:>3}  {:<30} ({})  id={}",
            s.risk,
            s.score,
            truncate(&s.entry.name, 30),
            s.entry.source.tag(),
            s.entry.id
        );
        println!("             cmd: {}", s.entry.command);
        if let Some(args) = &s.entry.arguments {
            println!("             arg: {}", args);
        }
        if s.entry.location != s.entry.command {
            println!("             loc: {}", s.entry.location);
        }
        if !s.attack.id.is_empty() {
            println!("             att&ck: {} ({})", s.attack.id, s.attack.name);
        }
        // Shortcut targets: resolve without executing (popup forensics).
        // (Boundary-safe helper: Startup filenames are attacker-controlled
        // and may end in multi-byte characters.)
        if s.entry.source == PersistenceSource::StartupFolder
            && cure_core::entry_details::is_shortcut_name(&s.entry.name)
        {
            match cure_core::lnk::analyze(Path::new(&s.entry.location)) {
                Some(info) => {
                    let target = info.target.as_deref().unwrap_or("(unresolvable)");
                    let exists = info
                        .target
                        .as_deref()
                        .map(|t| Path::new(t).is_file())
                        .unwrap_or(false);
                    println!(
                        "             lnk→: {target} [{}]",
                        if exists { "exists" } else { "MISSING" }
                    );
                    if let Some(args) = info.arguments.as_deref().filter(|a| !a.is_empty()) {
                        println!("             args : {args}");
                    }
                }
                None => println!("             lnk→: (unparseable shortcut)"),
            }
        }
        for ev in &s.evidence {
            println!(
                "             why [{}]: {}",
                ev.level().label().to_lowercase(),
                ev.detail()
            );
        }
        if quarantine::is_quarantined(data_dir, &s.entry.id) {
            println!(
                "             status: ALREADY IN QUARANTINE (cure undo {})",
                s.entry.id
            );
        }
    }
}

fn summarize(scored: &[ScoredEntry]) -> (usize, usize, usize) {
    let high = scored
        .iter()
        .filter(|s| s.risk == RiskLevel::HighRisk)
        .count();
    let susp = scored
        .iter()
        .filter(|s| s.risk == RiskLevel::Suspicious)
        .count();
    let safe = scored.len() - high - susp;
    (high, susp, safe)
}

struct CliSweepArgs<'a> {
    include_files: bool,
    deep: bool,
    custom_paths: &'a [PathBuf],
    include_hidden_dirs: bool,
    scan_ads: bool,
    redact: bool,
}

fn save_last_sweep_roots(data_dir: &Path, roots: &[PathBuf]) {
    if roots.is_empty() {
        return;
    }
    if let Ok(json) = serde_json::to_string(roots) {
        let _ = fs::write(data_dir.join("last-sweep-roots.json"), json);
    }
}

fn load_last_sweep_roots(data_dir: &Path) -> Vec<PathBuf> {
    let Ok(raw) = fs::read_to_string(data_dir.join("last-sweep-roots.json")) else {
        return Vec::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn cmd_scan(
    paths: &ResolvedPaths,
    format: Option<&str>,
    output: Option<&Path>,
    sweep_args: CliSweepArgs<'_>,
) -> Result<(), Box<dyn Error>> {
    let CliSweepArgs {
        include_files,
        deep,
        custom_paths,
        include_hidden_dirs,
        scan_ads,
        redact,
    } = sweep_args;
    use std::time::Instant;

    let format_clean = format.map(|s| s.to_ascii_lowercase());
    let is_structured = matches!(format_clean.as_deref(), Some("sarif") | Some("json"));

    if !is_structured {
        print_cyber_cat_banner();
        println!("startup root : {}", paths.startup_root.display());
        match scanners::startup::default_common_startup_root() {
            Some(common) => println!("common startup: {}", common.display()),
            None => println!("common startup: n/a on this OS"),
        }
        println!("tasks root   : {}", paths.tasks_root.display());
        if cfg!(windows) {
            println!("registry     : HKCU + HKLM Run / RunOnce + IFEO + AppInit + COM (HKCU) + WMI + services");
        } else {
            println!("registry     : unavailable on this OS (Windows-only source)");
        }
    }

    let sig_cache_path = paths.data_dir.join("sig-cache.json");
    let _ = cure_core::signature::load_signature_cache(&sig_cache_path);

    let custom_rules = cure_core::custom_rules::load_rules_from_dir(&paths.data_dir.join("rules"));
    if !custom_rules.is_empty() && !is_structured {
        println!(
            "custom rules : {} active rules loaded from {}",
            custom_rules.len(),
            paths.data_dir.join("rules").display()
        );
    }
    if !is_structured {
        println!();
    }

    let t_collect = Instant::now();
    let collected = collect(paths);
    let collect_ms = t_collect.elapsed().as_millis();
    let t_score = Instant::now();
    let mut scored = score_all(&collected.entries, &collected.services);

    if !custom_rules.is_empty() {
        for s in &mut scored {
            if let Some(rule) =
                cure_core::custom_rules::evaluate_custom_rules(&s.entry.command, &custom_rules)
                    .or_else(|| {
                        cure_core::custom_rules::evaluate_custom_rules(
                            &s.entry.location,
                            &custom_rules,
                        )
                    })
            {
                s.score = s.score.max(85);
                s.risk = rule.risk;
                s.attack.id = "CUSTOM".to_string();
                s.attack.name = rule.name.clone();
                s.evidence
                    .push(cure_core::evidence::Evidence::observed(format!(
                        "Custom Rule Match [{}]: {}",
                        rule.name, rule.description
                    )));
            }
        }
    }

    let mut sweep_summary: Option<scanners::file_sweep::SweepReport> = None;
    if include_files || deep || !custom_paths.is_empty() {
        let mode = if !custom_paths.is_empty() {
            scanners::file_sweep::SweepMode::Custom
        } else if deep {
            scanners::file_sweep::SweepMode::Deep
        } else {
            scanners::file_sweep::SweepMode::Quick
        };
        let mut sweep_opts = scanners::file_sweep::SweepOptions::for_mode(mode);
        sweep_opts.custom_roots = custom_paths.to_vec();
        sweep_opts.include_hidden_dirs = include_hidden_dirs;
        sweep_opts.scan_ads = scan_ads;
        sweep_opts.rules_dir = Some(paths.data_dir.join("rules"));
        let cancel = Arc::new(AtomicBool::new(false));
        let report = scanners::file_sweep::run_sweep(&sweep_opts, &cancel, |_| {});
        save_last_sweep_roots(&paths.data_dir, &report.scanned_roots);
        scored.extend(report.findings.clone());
        sweep_summary = Some(report);
    }

    let score_ms = t_score.elapsed().as_millis();
    let _ = cure_core::signature::save_signature_cache(&sig_cache_path);

    if let Some(ref fmt) = format_clean {
        if fmt == "sarif" || fmt == "json" {
            let mut coverage = collected.source_states.clone();
            if let Some(ref sw) = sweep_summary {
                if sw.permission_denied_dirs > 0 {
                    coverage.push(cure_core::report::CoverageRow::not_checked(
                        "File & ADS Heuristic Sweep",
                        format!(
                            "INCOMPLETE: {} files scanned ({} hidden, {} ADS streams), {} directories denied access",
                            sw.files_scanned,
                            sw.hidden_files_seen,
                            sw.ads_streams_seen,
                            sw.permission_denied_dirs
                        ),
                    ));
                } else {
                    coverage.push(cure_core::report::CoverageRow::checked(
                        "File & ADS Heuristic Sweep",
                        format!(
                            "{} files scanned ({} hidden, {} ADS streams)",
                            sw.files_scanned, sw.hidden_files_seen, sw.ads_streams_seen
                        ),
                    ));
                }
            }
            let report = cure_core::report::assemble(
                cure_core::report::ScanInput {
                    persistence: scored,
                    processes: Vec::new(),
                    ransom: Vec::new(),
                    canary_note: "CLI scan".to_string(),
                },
                coverage,
                &cure_core::report::ReportOptions { redact },
            );
            let rendered = if fmt == "sarif" {
                cure_core::report::render_sarif(&report)
            } else {
                cure_core::report::render_json(&report)
            };
            if let Some(out_file) = output {
                fs::write(out_file, rendered)?;
                println!("Report exported to: {}", out_file.display());
            } else {
                println!("{rendered}");
            }
            return Ok(());
        }
    }

    if scored.is_empty() {
        println!("no persistence entries found in the scanned locations.");
    } else {
        print_report(&scored, &paths.data_dir);
    }

    let (high, susp, safe) = summarize(&scored);
    let quarantined = quarantine::list_records(&paths.data_dir).len();
    println!();
    println!(
        "summary: {} entr{} | {high} high-risk, {susp} suspicious, {safe} safe | {quarantined} in quarantine",
        scored.len(),
        if scored.len() == 1 { "y" } else { "ies" }
    );
    if let Some(skipped) = skipped_note(&collected) {
        println!("skipped: {skipped} (inaccessible — elevate to compare)");
    }
    if let Some(ref sw) = sweep_summary {
        println!(
            "file sweep   : {} files ({} hidden, {} ADS streams) across {} dirs in {} ms{}",
            sw.files_scanned,
            sw.hidden_files_seen,
            sw.ads_streams_seen,
            sw.dirs_scanned,
            sw.duration_ms,
            if sw.permission_denied_dirs > 0 {
                format!(" [INCOMPLETE: {} denied dirs]", sw.permission_denied_dirs)
            } else {
                String::new()
            }
        );
    }
    println!("timing: collect {collect_ms} ms, score {score_ms} ms");

    let baseline_path = paths.data_dir.join("baseline.json");
    baseline::save(&baseline_path, &collected.entries)?;
    println!("baseline saved: {}", baseline_path.display());
    println!("next: `cure diff`, then `cure quarantine <id>` / `cure undo <id>`");
    Ok(())
}

fn cmd_diff(paths: &ResolvedPaths) -> Result<(), Box<dyn Error>> {
    let baseline_path = paths.data_dir.join("baseline.json");
    let baseline = match baseline::load(&baseline_path) {
        Ok(baseline) => baseline,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            println!(
                "no baseline at {} - run `cure scan` first.",
                baseline_path.display()
            );
            return Ok(());
        }
        Err(err) => return Err(err.into()),
    };

    let collected = collect(paths);
    let scored = score_all(&collected.entries, &collected.services);
    let new_entries = baseline::diff(&scored, &baseline);

    if new_entries.is_empty() {
        println!(
            "no NEW persistence entries since {}.",
            baseline.saved_at.format("%Y-%m-%d %H:%M:%S UTC")
        );
        return Ok(());
    }

    println!(
        "{} NEW persistence entr{} since {}:",
        new_entries.len(),
        if new_entries.len() == 1 { "y" } else { "ies" },
        baseline.saved_at.format("%Y-%m-%d %H:%M:%S UTC")
    );
    println!();
    print_report(&new_entries, &paths.data_dir);
    let (high, _, _) = summarize(&new_entries);
    if high > 0 {
        println!();
        println!("review carefully - new high-risk items appeared since the last scan.");
    }
    Ok(())
}

/// How `cure quarantine` should proceed before touching anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuarantinePlan {
    /// Show the item and ask `[y/N]` on the terminal.
    Ask,
    /// `--yes`: proceed without asking.
    Proceed,
    /// `--dry-run`: report only, never move.
    DryRun,
    /// No terminal and no `--yes`: refuse rather than guess.
    Refuse,
}

/// Pure plan selection. Precedence is deliberate: `--dry-run` always wins
/// (it can never mutate, so it is safe even piped), then `--yes`, then the
/// TTY check. Pure so all four paths are unit-testable without a terminal.
fn plan_quarantine(yes: bool, dry_run: bool, stdin_is_tty: bool) -> QuarantinePlan {
    if dry_run {
        QuarantinePlan::DryRun
    } else if yes {
        QuarantinePlan::Proceed
    } else if stdin_is_tty {
        QuarantinePlan::Ask
    } else {
        QuarantinePlan::Refuse
    }
}

/// Pure confirmation parser: only an explicit `y`/`yes` (any case,
/// surrounding whitespace tolerated) counts as consent.
fn parse_confirmation(input: &str) -> bool {
    matches!(input.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn cmd_quarantine(
    paths: &ResolvedPaths,
    id: &str,
    yes: bool,
    dry_run: bool,
    include_files: bool,
    deep: bool,
    custom_paths: &[PathBuf],
) -> Result<(), Box<dyn Error>> {
    let collected = collect(paths);
    let mut scored = score_all(&collected.entries, &collected.services);

    if !scored.iter().any(|s| s.entry.id == id) {
        let mut sweep_roots = custom_paths.to_vec();
        if sweep_roots.is_empty() {
            let saved = load_last_sweep_roots(&paths.data_dir);
            sweep_roots.extend(saved);
            if include_files || deep || sweep_roots.is_empty() {
                let mode = if deep {
                    scanners::file_sweep::SweepMode::Deep
                } else {
                    scanners::file_sweep::SweepMode::Quick
                };
                for r in scanners::file_sweep::default_roots(mode) {
                    if !sweep_roots.contains(&r) {
                        sweep_roots.push(r);
                    }
                }
            }
        }
        if !sweep_roots.is_empty() {
            let mut opts = scanners::file_sweep::SweepOptions::for_mode(if deep {
                scanners::file_sweep::SweepMode::Deep
            } else {
                scanners::file_sweep::SweepMode::Custom
            });
            opts.custom_roots = sweep_roots;
            opts.include_hidden_dirs = true;
            opts.scan_ads = true;
            opts.rules_dir = Some(paths.data_dir.join("rules"));
            let cancel = Arc::new(AtomicBool::new(false));
            let sweep = scanners::file_sweep::run_sweep(&opts, &cancel, |_| {});
            scored.extend(sweep.findings);
        }
    }

    let Some(found) = scored.iter().find(|s| s.entry.id == id) else {
        if quarantine::is_quarantined(&paths.data_dir, id) {
            println!("id {id} is already in quarantine (restore with `cure undo {id}`).");
            return Ok(());
        }
        return Err(
            format!("unknown id {id}: run `cure scan` and pick an id from the report").into(),
        );
    };

    // Only file-backed findings are relocated; everything else is manual
    // guidance (C.U.R.E implements NO automatic service/registry/WMI/COM
    // remediation — detection first, reversible file moves only).
    if !found.entry.source.is_file_backed() {
        print_manual_guidance(found);
        return Ok(());
    }
    // Show exactly what is about to move, then require explicit consent.
    println!("quarantine candidate:");
    println!("  id     : {}", found.entry.id);
    println!("  name   : {}", found.entry.name);
    println!("  source : {}", found.entry.source.tag());
    println!("  file   : {}", found.entry.location);
    println!(
        "  action : move to quarantine/ under the data dir (undo with `cure undo {}`)",
        found.entry.id
    );
    match plan_quarantine(yes, dry_run, stdin_is_tty()) {
        QuarantinePlan::DryRun => {
            println!("dry run: nothing was moved.");
            return Ok(());
        }
        QuarantinePlan::Refuse => {
            return Err(
                "refusing to quarantine without confirmation in a non-interactive \
session (re-run with --yes, or use --dry-run to preview)"
                    .into(),
            );
        }
        QuarantinePlan::Proceed => {}
        QuarantinePlan::Ask => {
            if !confirm("Quarantine this file?") {
                println!("cancelled: nothing was moved.");
                return Ok(());
            }
        }
    }
    match found.entry.source {
        PersistenceSource::StartupFolder | PersistenceSource::FileHeuristic => {
            let record = quarantine::quarantine_entry(&paths.data_dir, &found.entry)?;
            println!("moved: {}", record.original_path.display());
            println!("to   : {}", record.quarantine_path.display());
            println!("restore anytime with: cure undo {}", record.id);
        }
        PersistenceSource::ScheduledTask => {
            let record = quarantine::quarantine_entry(&paths.data_dir, &found.entry)?;
            println!("moved task definition: {}", record.original_path.display());
            println!(
                "to                   : {}",
                record.quarantine_path.display()
            );
            println!("note: an already-running instance keeps running until reboot;");
            println!("      the task disappears from Task Scheduler after refresh.");
            println!("restore anytime with: cure undo {}", record.id);
        }
        _ => unreachable!("non-file-backed sources handled above"),
    }
    report_orphans(paths);
    Ok(())
}

/// Quarantine-dir files with no record (interrupted runs, operator copies).
/// They are surfaced here and left untouched — nothing auto-deletes them.
fn report_orphans(paths: &ResolvedPaths) {
    let orphans = quarantine::list_orphans(&paths.data_dir);
    if orphans.is_empty() {
        return;
    }
    println!(
        "note: {} file(s) in quarantine/ have no record and were left untouched:",
        orphans.len()
    );
    for orphan in &orphans {
        println!("  orphan: {}", orphan.display());
    }
}

/// Manual, reversible remediation guidance for findings C.U.R.E will never
/// touch automatically. Every path starts with a backup step.
fn print_manual_guidance(found: &ScoredEntry) {
    println!(
        "{} findings are detected and scored but NEVER auto-disabled.",
        found.entry.source
    );
    println!("investigate first, back up, then remove manually:");
    match found.entry.source {
        PersistenceSource::RegistryRun => {
            println!("  key   : {}", found.entry.location);
            println!("  value : {}", found.entry.name);
            println!(
                "  1. backup: reg export \"{}\" backup.reg",
                found.entry.location
            );
            println!(
                "  2. remove: reg delete \"{}\" /v \"{}\" /f",
                found.entry.location, found.entry.name
            );
        }
        PersistenceSource::WindowsService => {
            println!(
                "  service : {} ({})",
                found.entry.name, found.entry.location
            );
            println!("  image   : {}", found.entry.command);
            println!("  1. inspect: sc.exe qc \"{}\"", found.entry.name);
            println!(
                "  2. backup : reg export \"{}\" backup-{}.reg",
                found.entry.location, found.entry.name
            );
            println!(
                "  3. disable (reversible): sc.exe config \"{}\" start= demand",
                found.entry.name
            );
            println!(
                "  4. delete only if malicious AND backed up: sc.exe delete \"{}\"",
                found.entry.name
            );
        }
        PersistenceSource::WmiSubscription => {
            println!("  object  : {}", found.entry.location);
            println!("  payload : {}", found.entry.command);
            println!("  1. inspect: Get-CimInstance -Namespace root/subscription -ClassName __EventFilter | Format-List Name,Query");
            println!("  2. backup : Get-CimInstance -Namespace root/subscription -Query \"SELECT * FROM __EventFilter WHERE Name='{}'\" > backup.txt", found.entry.name);
            println!("  3. remove (filter, consumer, binding): Remove-CimInstance (same query) — only after backup");
        }
        PersistenceSource::IfeoDebugger
        | PersistenceSource::AppInitDlls
        | PersistenceSource::ComHijack => {
            println!("  key     : {}", found.entry.location);
            println!("  value   : {}", found.entry.command);
            println!(
                "  1. backup: reg export \"{}\" backup.reg",
                found.entry.location
            );
            println!("  2. remove the value in regedit (or reg delete) only after backup");
        }
        PersistenceSource::StartupFolder
        | PersistenceSource::ScheduledTask
        | PersistenceSource::FileHeuristic => {
            println!(
                "  unexpected file-backed source reached manual guidance; use `cure quarantine {}`",
                found.entry.id
            );
        }
    }
}

fn cmd_undo(
    paths: &ResolvedPaths,
    id: &str,
    extra_paths: &[PathBuf],
) -> Result<(), Box<dyn Error>> {
    // Scoped restore: the file may only go back under scanned startup/task
    // roots, known file-sweep drop-zone roots, or explicit --path roots
    // supplied by the operator.
    let mut roots = vec![paths.startup_root.clone(), paths.tasks_root.clone()];
    roots.extend(cure_core::scanners::startup::default_common_startup_root());
    roots.extend(cure_core::scanners::file_sweep::default_roots(
        scanners::file_sweep::SweepMode::Deep,
    ));
    roots.extend(extra_paths.iter().cloned());
    match quarantine::undo_scoped(&paths.data_dir, id, Some(&roots)) {
        Ok(record) => {
            println!("restored: {}", record.quarantine_path.display());
            println!("      to: {}", record.original_path.display());
            for note in &record.security_notes {
                println!("      note: {note}");
            }
            report_orphans(paths);
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            Err(format!("unknown id {id}: nothing was ever quarantined under that id").into())
        }
        Err(err) => Err(err.into()),
    }
}

// ---------------------------------------------------------------------------
// security report export (explicit; remediates nothing)
// ---------------------------------------------------------------------------

fn user_profile_folders() -> Vec<PathBuf> {
    let mut folders = Vec::new();
    if let Ok(home) = std::env::var("USERPROFILE") {
        let home = PathBuf::from(home);
        for sub in ["Desktop", "Documents", "Downloads"] {
            let candidate = home.join(sub);
            if candidate.is_dir() {
                folders.push(candidate);
            }
        }
    }
    folders
}

fn count_source(entries: &[PersistenceEntry], source: PersistenceSource) -> usize {
    entries.iter().filter(|e| e.source == source).count()
}

use cure_core::process_scan::{ProcessInfo, ProcessScore};
use cure_core::ransom_detect::RansomFinding;

/// Fresh evidence snapshot shared by `report` and `incident`.
/// Read-only throughout: scans score, snapshots describe, nothing executes.
struct EvidenceBundle {
    entries: Vec<PersistenceEntry>,
    services: Vec<ServiceRecord>,
    scored: Vec<ScoredEntry>,
    processes: Vec<(ProcessInfo, ProcessScore)>,
    ransom: Vec<RansomFinding>,
    profile_folders: Vec<PathBuf>,
    /// Access states for the failure-prone scanners (tasks/services/WMI/
    /// registry), so coverage rows stay truthful. Single-key scanners
    /// (startup/IFEO/AppInit/COM) report counts; see AUDIT.md for the
    /// per-scanner privilege analysis.
    source_states: Vec<cure_core::report::CoverageRow>,
}

fn collect_evidence(paths: &ResolvedPaths) -> EvidenceBundle {
    let collected = collect(paths);
    let scored = score_all(&collected.entries, &collected.services);

    let mut processes = Vec::new();
    #[cfg(windows)]
    {
        for info in cure_core::process_scan::enumerate_processes() {
            let sig = cure_core::signature::check_signature(Path::new(&info.exe_path));
            let hash = cure_core::hash_intel::check_hash(Path::new(&info.exe_path));
            let ps = cure_core::process_scan::score_process(&info, &sig, hash.as_deref());
            processes.push((info, ps));
        }
    }

    let profile_folders = user_profile_folders();
    let folder_entries: Vec<(PathBuf, Vec<cure_core::ransom_detect::DirEntry>)> = profile_folders
        .clone()
        .into_iter()
        .map(|f| (f.clone(), cure_core::ransom_detect::read_dir_entries(&f)))
        .collect();
    let ransom = if folder_entries.is_empty() {
        Vec::new()
    } else {
        cure_core::ransom_detect::scan_folders(&folder_entries)
    };

    EvidenceBundle {
        entries: collected.entries,
        services: collected.services,
        scored,
        processes,
        ransom,
        profile_folders,
        source_states: collected.source_states,
    }
}

fn cmd_report(paths: &ResolvedPaths, format: &str, redact: bool) -> Result<(), Box<dyn Error>> {
    use cure_core::hash_intel::ThreatIntelProvider;
    use cure_core::report::{CoverageRow, ReportOptions, ScanInput};

    let format = format.to_ascii_lowercase();
    if format != "json" && format != "txt" && format != "sarif" {
        return Err(format!("unknown format {format}: use json, sarif or txt").into());
    }
    println!("C.U.R.E security report — collecting evidence (nothing is remediated)…");

    let bundle = collect_evidence(paths);
    let EvidenceBundle {
        entries,
        services: _,
        scored,
        processes,
        ransom,
        profile_folders: folders,
        mut source_states,
    } = bundle;

    let on_windows = cfg!(windows);
    // State rows (registry/tasks/services/WMI) come from the evidence
    // bundle; the single-key scanners report counts below.
    let mut coverage = std::mem::take(&mut source_states);
    coverage.push(CoverageRow::checked(
        "Startup folder",
        format!(
            "{} entries",
            count_source(&entries, PersistenceSource::StartupFolder)
        ),
    ));
    coverage.push(CoverageRow::checked(
        "IFEO debuggers",
        format!(
            "{} entries",
            count_source(&entries, PersistenceSource::IfeoDebugger)
        ),
    ));
    coverage.push(CoverageRow::checked(
        "AppInit DLLs",
        format!(
            "{} entries",
            count_source(&entries, PersistenceSource::AppInitDlls)
        ),
    ));
    coverage.push(CoverageRow::checked(
        "COM hijacks (HKCU)",
        format!(
            "{} entries",
            count_source(&entries, PersistenceSource::ComHijack)
        ),
    ));
    if on_windows {
        coverage.push(CoverageRow::checked(
            "Running processes",
            format!("{} enumerated", processes.len()),
        ));
    } else {
        coverage.push(CoverageRow::unavailable(
            "Running processes",
            "Windows-only source",
        ));
    }
    if folders.is_empty() {
        coverage.push(CoverageRow::not_checked(
            "Ransom indicators",
            "no user profile folders found",
        ));
    } else {
        coverage.push(CoverageRow::checked(
            "Ransom indicators",
            format!("{} folders, {} findings", folders.len(), ransom.len()),
        ));
    }
    coverage.push(CoverageRow::not_checked(
        "Canary guard",
        "session feature — enable in the GUI or watcher",
    ));
    coverage.push(CoverageRow::checked(
        "Threat intel",
        cure_core::hash_intel::fixture_provider().provider_label(),
    ));

    let report = cure_core::report::assemble(
        ScanInput {
            persistence: scored,
            processes,
            ransom,
            canary_note: "session feature — enable in the GUI or watcher".to_string(),
        },
        coverage,
        &ReportOptions { redact },
    );
    let body = match format.as_str() {
        "json" => cure_core::report::render_json(&report),
        "sarif" => cure_core::report::render_sarif(&report),
        _ => cure_core::report::render_txt(&report),
    };
    let stamp = cure_core::report::utc_stamp();
    let filename = format!("cure-report-{stamp}.{format}");
    let out_path = paths.data_dir.join(&filename);
    fs::write(&out_path, body)?;
    println!(
        "report written: {} ({} findings, {} coverage areas)",
        out_path.display(),
        report.findings.len(),
        report.coverage.len()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// post-login incident investigation (observation only)
// ---------------------------------------------------------------------------

fn cmd_incident(
    paths: &ResolvedPaths,
    duration_secs: u64,
    format: &str,
    redact: bool,
) -> Result<(), Box<dyn Error>> {
    use cure_core::incident;
    use cure_core::report::{CoverageRow, ReportOptions, ScanInput};

    let duration_secs = incident::validate_duration(duration_secs).map_err(|e| e.to_string())?;
    let format = format.to_ascii_lowercase();
    if format != "json" && format != "txt" && format != "sarif" {
        return Err(format!("unknown format {format}: use json, sarif or txt").into());
    }

    println!("C.U.R.E post-login incident investigation");
    println!("observation installs nothing and modifies nothing;");
    println!("it watches process/window activity for {duration_secs} s, then correlates.");
    println!("for true post-login capture, run this within a minute of logging in.");
    println!();

    println!("collecting current persistence findings (nothing is remediated)…");
    let bundle = collect_evidence(paths);
    let EvidenceBundle {
        entries,
        services,
        scored,
        mut source_states,
        ..
    } = bundle;
    let mut findings: Vec<incident::StartupRef> =
        entries.iter().map(incident::StartupRef::from).collect();
    // Attach hosting PIDs so shared service images (svchost) correlate by
    // pid equality instead of matching every instance with every service.
    for record in &services {
        if let Some(pid) = record.pid {
            if let Some(f) = findings.iter_mut().find(|f| f.id == record.entry.id) {
                f.aux_pid = Some(pid);
            }
        }
    }
    println!("{} startup findings loaded.", findings.len());

    println!("observing for {duration_secs} s — leave the machine alone (popups welcome)…");
    let started_at = std::time::SystemTime::now();
    let live = incident::observe_blocking(
        std::time::Duration::from_secs(duration_secs),
        |polls, procs, wins| {
            if polls % 10 == 1 {
                println!("  …{polls} polls, {procs} processes, {wins} windows tracked");
            }
        },
    );
    println!(
        "observed {} processes, {} windows{}.",
        live.processes.len(),
        live.windows.len(),
        if live.truncated {
            " (tracking caps hit — oldest dropped)"
        } else {
            ""
        }
    );

    let mut correlations = incident::correlate(&findings, &live.processes);
    let mut need_cmdline: Vec<(u32, String)> = correlations
        .iter()
        .filter(|c| {
            c.level == incident::CorrelationLevel::Direct
                || c.level == incident::CorrelationLevel::Strong
        })
        .map(|c| (c.process_pid, c.process_name.clone()))
        .collect();
    need_cmdline.sort_unstable();
    need_cmdline.dedup();
    let mut processes = live.processes;
    if !need_cmdline.is_empty() {
        println!(
            "reading command lines for {} correlated processes…",
            need_cmdline.len()
        );
        for (pid, cmd) in incident::fetch_command_lines(&need_cmdline) {
            if let Some(p) = processes.iter_mut().find(|p| p.pid == pid) {
                p.command_line = Some(cmd);
            }
        }
        correlations = incident::correlate(&findings, &processes);
    }

    let timeline = incident::build_timeline(
        started_at,
        duration_secs,
        &processes,
        &live.windows,
        &correlations,
    );
    let verdict = incident::decide_verdict(&correlations, &live.windows, &live.process_observation);

    println!();
    println!("TIMELINE");
    for event in &timeline {
        println!("  {} {}", event.wall_time, event.text);
    }
    println!();
    if correlations.is_empty() {
        println!("no process relates to a startup finding.");
    } else {
        println!("CORRELATIONS");
        for c in &correlations {
            println!(
                "  [{}] {} (pid {}) ↔ {} ({})",
                c.level.label(),
                c.process_name,
                c.process_pid,
                c.finding_name,
                c.finding_source
            );
            for e in &c.evidence {
                println!("    · {e}");
            }
        }
    }
    println!();
    println!("verdict: {}", verdict.label());
    println!("{}", verdict.explanation());
    println!("Correlation does not by itself establish malicious intent.");

    let result = incident::ObservationResult {
        investigation_id: incident::new_investigation_id(),
        started_at: incident::rfc3339(started_at),
        duration_secs,
        elevated: cure_core::elevation::is_elevated(),
        process_observation: live.process_observation,
        window_observation: live.window_observation,
        processes,
        windows: live.windows,
        correlations,
        timeline,
        verdict,
        truncated: live.truncated,
    };
    let mut report = cure_core::report::assemble(
        ScanInput {
            persistence: scored,
            processes: Vec::new(),
            ransom: Vec::new(),
            canary_note: "not assessed in this incident run".to_string(),
        },
        {
            let mut coverage = std::mem::take(&mut source_states);
            coverage.push(CoverageRow::checked(
                "Incident observation",
                format!(
                    "{} processes, {} windows in {duration_secs} s",
                    result.processes.len(),
                    result.windows.len()
                ),
            ));
            coverage.push(CoverageRow::not_checked(
                "Canary guard",
                "session feature — enable in the GUI or watcher".to_string(),
            ));
            coverage
        },
        &ReportOptions { redact },
    );
    report.incident = Some(cure_core::report::incident_section(&result, redact));
    let body = match format.as_str() {
        "json" => cure_core::report::render_json(&report),
        "sarif" => cure_core::report::render_sarif(&report),
        _ => cure_core::report::render_txt(&report),
    };
    let stamp = cure_core::report::utc_stamp();
    let filename = format!("cure-incident-{stamp}.{format}");
    let out_path = paths.data_dir.join(&filename);
    fs::write(&out_path, body)?;
    println!();
    println!("incident report written: {}", out_path.display());
    Ok(())
}

// ---------------------------------------------------------------------------
// disk cleanup
// ---------------------------------------------------------------------------

fn print_cleanup_row(label: &str, item_count: usize, bytes: u64) {
    println!(
        "{:<24} {:>4} item{} | {:>9}",
        label,
        item_count,
        if item_count == 1 { "" } else { "s" },
        disk_cleanup::format_size(bytes)
    );
}

fn cmd_cleanup_scan() -> Result<(), Box<dyn Error>> {
    println!("C.U.R.E disk cleanup - scan only, nothing is deleted");
    println!();

    let candidates = disk_cleanup::scan_all();
    let downloads = disk_cleanup::scan_old_downloads(30);
    let summary = disk_cleanup::summarize(&candidates);

    for row in &summary {
        match row.category {
            disk_cleanup::CleanupCategory::DownloadsInstaller => {}
            cat => print_cleanup_row(cat.label(), row.item_count, row.total_bytes),
        }
    }
    print_cleanup_row(
        "old installers (>30d)",
        downloads.len(),
        downloads.iter().map(|c| c.size_bytes).sum(),
    );

    let total: u64 = candidates.iter().map(|c| c.size_bytes).sum::<u64>()
        + downloads.iter().map(|c| c.size_bytes).sum::<u64>();
    println!("{:-<44}", "");
    println!(
        "{:<24} {:>4} item{} | {:>9}",
        "TOTAL reclaimable",
        candidates.len() + downloads.len(),
        if candidates.len() + downloads.len() == 1 {
            ""
        } else {
            "s"
        },
        disk_cleanup::format_size(total)
    );
    println!();
    println!("next: `cure cleanup run` (add --include-downloads / --dism for extras)");
    Ok(())
}

fn confirm(prompt: &str) -> bool {
    use std::io::Write as _;
    print!("{prompt} [y/N] ");
    let _ = io::stdout().flush();
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .is_ok_and(|_| parse_confirmation(&line))
}

/// True when stdin is an interactive terminal. Uses std only (no extra
/// dependency): in pipes, CI, and `cmd /c` chains this is false, which is
/// exactly when we must refuse a destructive default.
fn stdin_is_tty() -> bool {
    use std::io::IsTerminal as _;
    std::io::stdin().is_terminal()
}

fn file_age_days(path: &Path) -> u64 {
    let Ok(md) = fs::metadata(path) else {
        return 0;
    };
    let age = md
        .modified()
        .ok()
        .and_then(|m| SystemTime::now().duration_since(m).ok())
        .unwrap_or_default();
    age.as_secs() / 86_400
}

fn cmd_cleanup_run(
    include_downloads: bool,
    downloads_age_days: u32,
    dism: bool,
) -> Result<(), Box<dyn Error>> {
    let mut candidates = disk_cleanup::scan_all();

    println!("C.U.R.E disk cleanup - deletion plan");
    println!();
    for row in disk_cleanup::summarize(&candidates) {
        if row.item_count > 0 {
            print_cleanup_row(row.category.label(), row.item_count, row.total_bytes);
        }
    }
    let safe_total: u64 = candidates.iter().map(|c| c.size_bytes).sum();
    if candidates.is_empty() {
        println!("nothing reclaimable found.");
    } else if !confirm(&format!(
        "\nDelete {} item{} ({})? These are direct deletes - no quarantine.",
        candidates.len(),
        if candidates.len() == 1 { "" } else { "s" },
        disk_cleanup::format_size(safe_total)
    )) {
        println!("aborted - nothing was deleted.");
        return Ok(());
    }

    if include_downloads {
        let downloads = disk_cleanup::scan_old_downloads(downloads_age_days);
        if !downloads.is_empty() {
            println!();
            println!(
                "{} installer{} older than {downloads_age_days} day{} in Downloads:",
                downloads.len(),
                if downloads.len() == 1 { "" } else { "s" },
                if downloads_age_days == 1 { "" } else { "s" },
            );
            for candidate in &downloads {
                println!(
                    "  {:>9}  {:>4}d old  {}",
                    disk_cleanup::format_size(candidate.size_bytes),
                    file_age_days(&candidate.path),
                    candidate
                        .path
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy(),
                );
            }
            if !confirm("\nAlso delete these installers? They may still be needed.") {
                println!("skipping Downloads installers.");
            } else {
                candidates.extend(downloads);
            }
        } else {
            println!("\nno installers older than {downloads_age_days} days in Downloads.");
        }
    }

    if candidates.is_empty() {
        println!("\nnothing selected - no deletions performed.");
        return Ok(());
    }

    println!();
    let result = disk_cleanup::delete_candidates(&candidates);
    println!(
        "deleted {} of {} item{}, freed {}.",
        result.deleted,
        result.attempted,
        if result.attempted == 1 { "" } else { "s" },
        disk_cleanup::format_size(result.bytes_freed)
    );
    if result.failed > 0 {
        println!("{} item(s) could not be deleted:", result.failed);
        for failure in &result.failures {
            println!("  {}: {}", failure.path.display(), failure.reason);
        }
    }

    if dism {
        // DISM is a different kind of mutation (elevated, minutes-long
        // system servicing) from the file deletes confirmed above: it gets
        // its own explicit prompt that names it. A piped/non-interactive
        // stdin answers "no" via confirm()'s strict y/yes parse.
        println!();
        if !confirm("Run DISM component-store cleanup now? (needs elevation, takes minutes)") {
            println!("skipped DISM component-store cleanup.");
            return Ok(());
        }
        println!("running DISM component-store cleanup (can take several minutes)…");
        match disk_cleanup::run_dism_cleanup() {
            Ok(output) => {
                let tail: String = output
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .collect::<Vec<_>>()
                    .join("\n");
                println!("{}", truncate_tail(&tail, 400));
            }
            Err(err) => {
                eprintln!("DISM failed: {err}");
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// storage intelligence (read-only)
//
// This surface exists so the engine can be verified and benchmarked without a
// window. It measures and it reports; it never removes anything. Every
// destructive path in this project requires the desktop preview flow.
// ---------------------------------------------------------------------------

use cure_core::storage::{self, catalog::ScanDepth};

fn cmd_storage_scan(
    depth: &str,
    roots: Vec<PathBuf>,
    abandoned: bool,
    json: bool,
) -> Result<(), Box<dyn Error>> {
    let depth = ScanDepth::parse(depth);
    let options = storage::ScanOptions {
        walk_limits: storage::catalog::limits_for(depth),
        depth,
        extra_roots: roots,
        find_duplicates: true,
        find_abandoned: abandoned,
        ..storage::ScanOptions::default()
    };
    let scan_id = storage::new_scan_id();
    let cancel = Arc::new(AtomicBool::new(false));

    let result = storage::scan(&options, &cancel, &scan_id, |_| {});

    if json {
        println!("{}", serde_json::to_string_pretty(&result)?);
        return Ok(());
    }

    let headline = result.headline();
    println!("C.U.R.E storage intelligence — {}", result.scan_id);
    println!("{}", "=".repeat(60));
    println!("completeness : {}", result.coverage.completeness());
    println!(
        "measured     : {} files, {} folders",
        result.coverage.files_seen, result.coverage.dirs_seen
    );
    println!("duration     : {} ms", result.coverage.duration_ms);
    if let (Some(total), Some(free)) = (
        result.coverage.volume_total_bytes,
        result.coverage.volume_free_bytes,
    ) {
        println!(
            "volume       : {} — {} free of {}",
            result.coverage.volume_label.as_deref().unwrap_or("unknown"),
            storage::human_bytes(free),
            storage::human_bytes(total)
        );
    }
    println!();
    println!(
        "at least {} reclaimable ({})",
        storage::human_bytes(headline.safe_bytes),
        headline.certainty.label()
    );
    if headline.duplicate_bytes > 0 {
        // Reported as a *subset*, never added to the headline: the same
        // bytes are already inside it.
        println!(
            "of which     {} are byte-identical duplicate copies",
            storage::human_bytes(headline.duplicate_bytes)
        );
    }
    if headline.careful_bytes > 0 {
        println!(
            "plus         {} that needs individual review",
            storage::human_bytes(headline.careful_bytes)
        );
    }
    println!(
        "never touched {} (protected or uncertain)",
        storage::human_bytes(result.protected_bytes)
    );
    println!();

    println!("categories");
    println!("{}", "-".repeat(60));
    for row in result.summaries.iter().filter(|s| s.item_count > 0) {
        println!(
            "  {:<26} {:>10}  {:>6} files  [{}]",
            row.class.label(),
            storage::human_bytes(row.bytes_allocated),
            row.item_count,
            row.tier.key()
        );
    }

    if !result.large_folders.is_empty() {
        println!();
        println!("biggest folders");
        println!("{}", "-".repeat(60));
        for f in result.large_folders.iter().take(10) {
            println!(
                "  {:>10}  {:>6} files  {}",
                storage::human_bytes(f.size_allocated),
                f.file_count,
                f.path.display()
            );
        }
    }

    println!();
    println!("duplicates");
    println!("{}", "-".repeat(60));
    println!("  {}", result.duplicate_coverage.summary);
    for set in result.duplicates.iter().take(10) {
        println!(
            "  {} copies of {}  -> {} reclaimable ({} bulk-eligible)  sha256 {}",
            set.copies.len(),
            storage::human_bytes(set.size_logical),
            storage::human_bytes(set.reclaimable_bytes),
            storage::human_bytes(set.bulk_reclaimable_bytes),
            &set.sha256[..16]
        );
        for copy in &set.copies {
            println!(
                "      {:<18} {:<6} {}",
                if copy.is_kept_candidate {
                    "KEEP"
                } else {
                    copy.tier.key()
                },
                if copy.reclaim_is_certain {
                    "exact"
                } else {
                    "uncertain"
                },
                copy.path.display()
            );
        }
    }

    if !result.abandoned.is_empty() {
        println!();
        println!("possibly unused application data — never a deletion recommendation");
        println!("{}", "-".repeat(60));
        for record in &result.abandoned {
            println!(
                "  {:<28} {:>10}  last change {} days ago",
                record.app_name,
                storage::human_bytes(record.size_allocated),
                record.days_since_change.unwrap_or(0)
            );
        }
    }

    if !result.coverage.failures.is_empty() {
        println!();
        println!(
            "locations that could not be read ({} shown)",
            result.coverage.failures.len().min(20)
        );
        println!("{}", "-".repeat(60));
        for failure in result.coverage.failures.iter().take(20) {
            println!("  {}  —  {}", failure.path.display(), failure.reason);
        }
    }

    println!();
    println!("nothing was removed. Deletion happens only in the desktop app,");
    println!("after a preview and an explicit confirmation.");
    Ok(())
}

fn cmd_storage_duplicates(roots: Vec<PathBuf>, limit: usize) -> Result<(), Box<dyn Error>> {
    let options = storage::ScanOptions {
        extra_roots: roots,
        large_file_threshold: u64::MAX,
        ..storage::ScanOptions::default()
    };
    let scan_id = storage::new_scan_id();
    let cancel = Arc::new(AtomicBool::new(false));
    let result = storage::scan(&options, &cancel, &scan_id, |_| {});

    println!("{}", result.duplicate_coverage.summary);
    println!("{}", "=".repeat(60));
    if result.duplicates.is_empty() {
        println!("no byte-identical files were verified under those roots.");
        return Ok(());
    }
    let mut shown = 0;
    for set in result.duplicates.iter().take(limit) {
        shown += 1;
        println!(
            "{} copies · {} each · {} reclaimable",
            set.copies.len(),
            storage::human_bytes(set.size_logical),
            storage::human_bytes(set.reclaimable_bytes)
        );
        println!("  sha256 {}", set.sha256);
        for copy in &set.copies {
            let tag = if copy.is_kept_candidate {
                "keep"
            } else {
                copy.tier.key()
            };
            println!("  [{tag}] {}", copy.path.display());
        }
        println!();
    }
    println!(
        "{} of {} verified group(s) shown.",
        shown,
        result.duplicates.len()
    );
    Ok(())
}

/// Build a deterministic synthetic tree, measure it, and report throughput.
///
/// The fixture is generated rather than reused, so the figure does not
/// depend on disk cache state or on whatever else the machine is doing.
fn cmd_storage_bench(files: usize, size: usize, copies: usize) -> Result<(), Box<dyn Error>> {
    use std::io::Write;

    // Deliberately NOT under %TEMP%: the catalogue already walks temp, so a
    // fixture there would be measured inside an existing root and the
    // throughput figure would describe two walks, not one.
    let root = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(std::env::temp_dir)
        .join(format!("cure-bench-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root)?;

    println!("C.U.R.E storage benchmark");
    println!("{}", "=".repeat(60));
    println!("building fixture: {} files x {} bytes", files, size);

    // `copies` identical files per group, so the duplicate stage has real
    // work to do rather than trivially finding nothing.
    let per_group = copies.max(1);
    let groups = (files / per_group).max(1);
    let build_start = std::time::Instant::now();
    let mut written = 0usize;
    let mut total_bytes = 0u64;
    for g in 0..groups {
        // The first eight bytes carry the group index, so no two groups can
        // collide by accident. A purely positional pattern would alias every
        // 251st group together and the benchmark would quietly measure the
        // wrong thing.
        let mut body: Vec<u8> = (0..size).map(|i| ((i * 31 + g) % 251) as u8).collect();
        if size >= 8 {
            body[..8].copy_from_slice(&(g as u64).to_le_bytes());
        }
        for c in 0..per_group {
            if written >= files {
                break;
            }
            let dir = root.join(format!("g{}", g % 64));
            std::fs::create_dir_all(&dir)?;
            let path = dir.join(format!("g{g}-c{c}.bin"));
            let mut f = std::fs::File::create(&path)?;
            f.write_all(&body)?;
            written += 1;
            total_bytes += body.len() as u64;
        }
    }
    println!(
        "fixture built in {:?} ({} files, {})",
        build_start.elapsed(),
        written,
        storage::human_bytes(total_bytes)
    );

    let rss_before = peak_working_set_bytes();
    let options = storage::ScanOptions {
        extra_roots: vec![root.clone()],
        // Only the fixture: the catalogue would add whatever else this
        // machine happens to have, and the number would stop meaning
        // anything.
        use_catalogue: false,
        large_file_threshold: 64 * 1024 * 1024,
        ..storage::ScanOptions::default()
    };
    let scan_id = storage::new_scan_id();
    let cancel = Arc::new(AtomicBool::new(false));

    let started = std::time::Instant::now();
    let result = storage::scan(&options, &cancel, &scan_id, |_| {});
    let elapsed = started.elapsed();
    let rss_after = peak_working_set_bytes();

    let files_seen = result.coverage.files_seen.max(1);
    let secs = elapsed.as_secs_f64().max(f64::MIN_POSITIVE);
    println!();
    println!("results");
    println!("{}", "-".repeat(60));
    println!("elapsed            : {elapsed:?}");
    println!("files seen         : {}", result.coverage.files_seen);
    println!("folders walked     : {}", result.coverage.dirs_seen);
    println!(
        "throughput         : {:.0} files/s   ({:.1} MB/s)",
        files_seen as f64 / secs,
        total_bytes as f64 / secs / (1024.0 * 1024.0)
    );
    println!(
        "duplicates         : {} verified groups from {} files considered",
        result.duplicates.len(),
        result.duplicate_coverage.files_considered
    );
    println!(
        "bytes hashed       : {}",
        storage::human_bytes(result.duplicate_coverage.bytes_hashed)
    );
    println!("engine duration    : {} ms", result.coverage.duration_ms);
    if let (Some(a), Some(b)) = (rss_before, rss_after) {
        println!(
            "peak working set   : {} -> {} (delta {})",
            storage::human_bytes(a),
            storage::human_bytes(b),
            storage::human_bytes(b.saturating_sub(a))
        );
    }

    let _ = std::fs::remove_dir_all(&root);
    Ok(())
}

/// Peak working set of this process, from the OS.
///
/// Returns `None` where the platform will not say. A missing number is
/// reported as missing rather than guessed.
#[cfg(windows)]
fn peak_working_set_bytes() -> Option<u64> {
    use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    use windows::Win32::System::Threading::GetCurrentProcess;
    let mut counters = PROCESS_MEMORY_COUNTERS {
        cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    // SAFETY: `counters` is correctly sized and the handle is always valid.
    let ok = unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) };
    if ok.is_err() {
        return None;
    }
    Some(counters.PeakWorkingSetSize as u64)
}

#[cfg(not(windows))]
fn peak_working_set_bytes() -> Option<u64> {
    None
}
fn truncate_tail(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let cut: String = text
        .chars()
        .skip(text.chars().count() - max_chars)
        .collect();
    format!("…{cut}")
}

fn build_agents_json_payload(
    procs: &[cure_core::agent::DetectedAgentProcess],
    inventory: &cure_core::agent::AgentInventoryReport,
) -> serde_json::Value {
    serde_json::json!({
        "generated_unix": inventory.last_checked_unix,
        "running_processes": procs,
        "inventory": inventory,
    })
}

fn render_agents_report(
    json: bool,
    procs: &[cure_core::agent::DetectedAgentProcess],
    inventory: &cure_core::agent::AgentInventoryReport,
) -> Result<(), Box<dyn Error>> {
    if json {
        let payload = build_agents_json_payload(procs, inventory);
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    println!("=== C.U.R.E · AI Agent Radar (Read-Only) ===");
    println!(
        "Running processes: {} · Installed folders: {} · MCP servers: {} · Masked secret findings: {} · Editor AI extensions: {} · Persistence hooks: {}",
        procs.len(),
        inventory.installed_folders.len(),
        inventory.mcp_servers.len(),
        inventory.secret_exposures.len(),
        inventory.editor_extensions.len(),
        inventory.persistence_hooks.len(),
    );
    println!();

    println!("-- Running Processes ({}) --", procs.len());
    if procs.is_empty() {
        println!("  (none)");
    } else {
        for p in procs {
            println!(
                "  [{}] PID {} · {:?} · {:?}",
                p.kind.id(),
                p.pid,
                p.category,
                p.identity
            );
            if !p.exe_path.is_empty() {
                println!("    Executable: {}", p.exe_path);
            }
            if let Some(cmd) = &p.command_line {
                if !cmd.is_empty() {
                    println!("    Command line: {}", cmd);
                }
            }
        }
    }
    println!();

    println!(
        "-- Installed Agent Config Folders ({}) --",
        inventory.installed_folders.len()
    );
    for f in &inventory.installed_folders {
        println!(
            "  [{}] {} · {} · {} ({})",
            f.evidence.level().label(),
            f.label,
            f.path,
            f.size_class,
            f.entry_count
        );
    }
    println!();

    println!(
        "-- MCP Server Inventory ({}) --",
        inventory.mcp_servers.len()
    );
    for s in &inventory.mcp_servers {
        println!(
            "  [{}] {} [{}] · {}",
            s.evidence.level().label(),
            s.name,
            s.transport,
            s.source_file
        );
        if !s.command.is_empty() {
            println!("    Command/URL: {} {}", s.command, s.args.join(" "));
        }
        if !s.env_var_names.is_empty() {
            println!("    Env Keys Only: {}", s.env_var_names.join(", "));
        }
        for fact in &s.observed_facts {
            println!("    Fact: {fact}");
        }
    }
    println!();

    println!(
        "-- Secret Exposure Audit ({}) --",
        inventory.secret_exposures.len()
    );
    for sec in &inventory.secret_exposures {
        println!(
            "  [{}] {} ({}) at {}{} — {}",
            sec.evidence.level().label(),
            sec.key_type,
            sec.variable_name.as_deref().unwrap_or("inline token"),
            sec.file_path,
            sec.line_number
                .map(|l| format!(":line {l}"))
                .unwrap_or_default(),
            sec.status
        );
    }
    println!();

    println!(
        "-- Editor AI Extensions ({}) --",
        inventory.editor_extensions.len()
    );
    for ext in &inventory.editor_extensions {
        println!(
            "  [{}] [{}] {} ({}) v{}",
            ext.evidence.level().label(),
            ext.editor,
            ext.display_name,
            ext.extension_id,
            ext.version
        );
    }
    println!();

    println!(
        "-- Agent Persistence Hooks ({}) --",
        inventory.persistence_hooks.len()
    );
    for hook in &inventory.persistence_hooks {
        println!(
            "  [{}] {} [{}] -> {}",
            hook.evidence.level().label(),
            hook.name,
            hook.source,
            hook.command
        );
    }

    if !inventory.incomplete_items.is_empty() {
        println!();
        println!("-- INCOMPLETE / Skipped Locations --");
        for item in &inventory.incomplete_items {
            println!("  [{}] {}: {}", item.area, item.path, item.reason);
        }
    }
    Ok(())
}

#[cfg_attr(not(test), allow(dead_code))]
fn cmd_agents(json: bool) -> Result<(), Box<dyn Error>> {
    let cfg = cure_core::agent::AgentScanConfig::from_env(None);
    let procs = cure_core::agent::enumerate_agent_processes();
    let inventory = cure_core::agent::scan_agent_inventory(&cfg, &[]);
    render_agents_report(json, &procs, &inventory)
}

fn load_or_capture_snapshot(
    path: &Path,
) -> Result<cure_core::agent::WorkspaceSnapshot, Box<dyn Error>> {
    if path.is_file() {
        let raw = fs::read_to_string(path)?;
        let snap: cure_core::agent::WorkspaceSnapshot = serde_json::from_str(&raw)?;
        Ok(snap)
    } else if path.is_dir() {
        Ok(cure_core::agent::capture_workspace(
            path,
            cure_core::agent::recorder::MAX_BASELINE_FILES,
        )?)
    } else {
        Err(format!(
            "Path not found or not a valid snapshot file or directory: {}",
            path.display()
        )
        .into())
    }
}

fn cmd_change(paths: &ResolvedPaths, action: &ChangeAction) -> Result<(), Box<dyn Error>> {
    let snaps_dir = paths.data_dir.join("snapshots");
    match action {
        ChangeAction::Snapshot { folder, name } => {
            if !folder.is_dir() {
                return Err(format!("Not a directory: {}", folder.display()).into());
            }
            let snap = cure_core::agent::capture_workspace(
                folder,
                cure_core::agent::recorder::MAX_BASELINE_FILES,
            )?;
            fs::create_dir_all(&snaps_dir)?;
            let filename = match name {
                Some(n) => {
                    if n.ends_with(".json") {
                        n.clone()
                    } else {
                        format!("{n}.json")
                    }
                }
                None => format!("snapshot-{}.json", snap.captured_unix),
            };
            let out_path = snaps_dir.join(&filename);
            let json = serde_json::to_string_pretty(&snap)?;
            fs::write(&out_path, json)?;
            println!("Snapshot captured for: {}", folder.display());
            println!(
                "Files: {}, Unreadable dirs: {}, Skipped symlinks: {}, Truncated: {}",
                snap.files.len(),
                snap.unreadable_dirs,
                snap.skipped_links,
                snap.truncated
            );
            println!("Saved to: {}", out_path.display());
            Ok(())
        }
        ChangeAction::List => {
            if !snaps_dir.exists() {
                println!(
                    "No snapshots found (directory does not exist: {}).",
                    snaps_dir.display()
                );
                return Ok(());
            }
            let mut found = 0;
            println!(
                "=== Recorded Workspace Snapshots ({}) ===",
                snaps_dir.display()
            );
            if let Ok(entries) = fs::read_dir(&snaps_dir) {
                let mut list: Vec<_> = entries.flatten().collect();
                list.sort_by_key(|e| e.file_name());
                for entry in list {
                    let p = entry.path();
                    if p.extension().and_then(|s| s.to_str()) == Some("json") {
                        if let Ok(raw) = fs::read_to_string(&p) {
                            if let Ok(snap) =
                                serde_json::from_str::<cure_core::agent::WorkspaceSnapshot>(&raw)
                            {
                                found += 1;
                                println!(
                                    "  {} · Files: {} · Captured unix: {}{}",
                                    p.file_name().unwrap_or_default().to_string_lossy(),
                                    snap.files.len(),
                                    snap.captured_unix,
                                    if snap.truncated { " (TRUNCATED)" } else { "" }
                                );
                            }
                        }
                    }
                }
            }
            if found == 0 {
                println!("No valid snapshot files recorded.");
            }
            Ok(())
        }
        ChangeAction::Diff { a, b, json } => {
            let path_a = if a.exists() {
                a.clone()
            } else {
                snaps_dir.join(a)
            };
            let path_b = if b.exists() {
                b.clone()
            } else {
                snaps_dir.join(b)
            };

            let snap_a = load_or_capture_snapshot(&path_a)?;
            let snap_b = load_or_capture_snapshot(&path_b)?;

            let events = cure_core::agent::recorder::diff_snapshots(
                &snap_a,
                &snap_b,
                cure_core::agent::now_unix(),
                cure_core::agent::ObservationSource::SnapshotReconciliation,
                &[],
                false,
            );

            if *json {
                let json_out = serde_json::to_string_pretty(&events)?;
                println!("{json_out}");
                return Ok(());
            }

            println!("=== Workspace Change Diff ===");
            println!(
                "Baseline (A): {} files ({})",
                snap_a.files.len(),
                path_a.display()
            );
            println!(
                "Target   (B): {} files ({})",
                snap_b.files.len(),
                path_b.display()
            );
            println!("Observed differences: {}", events.len());
            println!();

            if events.is_empty() {
                println!("No changes observed between the two snapshots.");
                return Ok(());
            }

            for ev in &events {
                println!(
                    "[{}] {} ({} bytes, confidence: {:?})",
                    ev.kind.label(),
                    ev.path,
                    ev.size_after.unwrap_or(0),
                    ev.confidence
                );
            }
            Ok(())
        }
    }
}

fn cmd_recorder(paths: &ResolvedPaths, action: &RecorderAction) -> Result<(), Box<dyn Error>> {
    let sdir = cure_core::agent::recorder::session_dir(&paths.data_dir);
    fs::create_dir_all(&sdir)?;

    match action {
        RecorderAction::Start { folder } => {
            if !folder.is_dir() {
                return Err(format!("Not a directory: {}", folder.display()).into());
            }

            if let Ok(entries) = fs::read_dir(&sdir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.extension().and_then(|s| s.to_str()) == Some("json")
                        && !p
                            .file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .contains("-baseline")
                    {
                        if let Ok(s) = cure_core::agent::recorder::load_session(&p) {
                            if s.active {
                                return Err(format!(
                                    "A recording session '{}' is already active for '{}'. Run 'cure recorder stop' first.",
                                    s.id, s.workspace
                                ).into());
                            }
                        }
                    }
                }
            }

            let id = format!("session-{}", cure_core::agent::now_unix());
            let base = cure_core::agent::capture_workspace(
                folder,
                cure_core::agent::recorder::MAX_BASELINE_FILES,
            )?;
            let running_agents: Vec<_> = cure_core::agent::enumerate_agent_processes()
                .into_iter()
                .map(|p| p.kind)
                .collect();
            let session = cure_core::agent::FlightSession::new(
                &id,
                folder.display().to_string(),
                &base,
                running_agents,
                false,
            );

            cure_core::agent::recorder::save_session(&paths.data_dir, &session)?;
            let base_path = sdir.join(format!("{}-baseline.json", id));
            let base_json = serde_json::to_string_pretty(&base)?;
            fs::write(&base_path, base_json)?;

            println!("Flight recorder session started: {}", id);
            println!("Monitoring workspace: {}", folder.display());
            println!("Baseline captured: {} files", base.files.len());
            Ok(())
        }
        RecorderAction::Stop => {
            let mut target_session: Option<(PathBuf, cure_core::agent::FlightSession)> = None;
            if let Ok(entries) = fs::read_dir(&sdir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.extension().and_then(|s| s.to_str()) == Some("json")
                        && !p
                            .file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .contains("-baseline")
                    {
                        if let Ok(s) = cure_core::agent::recorder::load_session(&p) {
                            if s.active {
                                target_session = Some((p, s));
                                break;
                            }
                        }
                    }
                }
            }

            let (_session_path, mut session) = match target_session {
                Some(pair) => pair,
                None => {
                    println!("No active recording session found.");
                    return Ok(());
                }
            };

            let base_path = sdir.join(format!("{}-baseline.json", session.id));
            if base_path.exists() {
                if let Ok(raw_base) = fs::read_to_string(&base_path) {
                    if let Ok(base) =
                        serde_json::from_str::<cure_core::agent::WorkspaceSnapshot>(&raw_base)
                    {
                        let ws_dir = PathBuf::from(&session.workspace);
                        if ws_dir.is_dir() {
                            let current = cure_core::agent::capture_workspace(
                                &ws_dir,
                                cure_core::agent::recorder::MAX_BASELINE_FILES,
                            )?;
                            let running_agents: Vec<_> =
                                cure_core::agent::enumerate_agent_processes()
                                    .into_iter()
                                    .map(|p| p.kind)
                                    .collect();
                            let events = cure_core::agent::recorder::diff_snapshots(
                                &base,
                                &current,
                                cure_core::agent::now_unix(),
                                cure_core::agent::ObservationSource::SnapshotReconciliation,
                                &running_agents,
                                false,
                            );
                            for ev in events {
                                session.record_event(ev);
                            }
                        }
                    }
                }
            }

            let now = cure_core::agent::now_unix();
            session.active = false;
            session.ended_unix = Some(now);
            cure_core::agent::recorder::save_session(&paths.data_dir, &session)?;

            let duration = now.saturating_sub(session.started_unix);
            println!("Flight recorder session stopped: {}", session.id);
            println!("Duration: {} seconds", duration);
            println!("Events recorded: {}", session.events.len());
            Ok(())
        }
        RecorderAction::Status { json } => {
            let mut newest: Option<cure_core::agent::FlightSession> = None;
            if let Ok(entries) = fs::read_dir(&sdir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.extension().and_then(|s| s.to_str()) == Some("json")
                        && !p
                            .file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .contains("-baseline")
                    {
                        if let Ok(s) = cure_core::agent::recorder::load_session(&p) {
                            if s.active
                                || newest
                                    .as_ref()
                                    .is_none_or(|n| s.started_unix > n.started_unix)
                            {
                                newest = Some(s);
                            }
                        }
                    }
                }
            }

            let session = match newest {
                Some(s) => s,
                None => {
                    println!("No flight recorder sessions found.");
                    return Ok(());
                }
            };

            if *json {
                let json_out = serde_json::to_string_pretty(&session)?;
                println!("{json_out}");
                return Ok(());
            }

            println!("=== Flight Recorder Status ===");
            println!("Session ID: {}", session.id);
            println!("Workspace: {}", session.workspace);
            println!(
                "Status: {}",
                if session.active {
                    "ACTIVE (recording)"
                } else {
                    "STOPPED"
                }
            );
            println!("Started: {} (Unix)", session.started_unix);
            if let Some(ended) = session.ended_unix {
                println!(
                    "Ended: {} (Unix, duration: {}s)",
                    ended,
                    ended.saturating_sub(session.started_unix)
                );
            }
            println!("Events recorded: {}", session.events.len());
            Ok(())
        }
        RecorderAction::Clear => {
            let mut removed = 0;
            if let Ok(entries) = fs::read_dir(&sdir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.extension().and_then(|s| s.to_str()) == Some("json")
                        && fs::remove_file(&p).is_ok()
                    {
                        removed += 1;
                    }
                }
            }
            println!("Cleared {} flight recorder session file(s).", removed);
            Ok(())
        }
    }
}

fn cmd_casefile(paths: &ResolvedPaths, action: &CasefileAction) -> Result<(), Box<dyn Error>> {
    match action {
        CasefileAction::Export { out, json, html } => {
            let sdir = cure_core::agent::recorder::session_dir(&paths.data_dir);
            let mut newest: Option<cure_core::agent::FlightSession> = None;
            if let Ok(entries) = fs::read_dir(&sdir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.extension().and_then(|s| s.to_str()) == Some("json")
                        && !p
                            .file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .contains("-baseline")
                    {
                        if let Ok(s) = cure_core::agent::recorder::load_session(&p) {
                            if newest
                                .as_ref()
                                .is_none_or(|n| s.started_unix > n.started_unix)
                            {
                                newest = Some(s);
                            }
                        }
                    }
                }
            }

            let session = match newest {
                Some(s) => s,
                None => {
                    let id = format!("adhoc-{}", cure_core::agent::now_unix());
                    let empty_snap = cure_core::agent::WorkspaceSnapshot {
                        captured_unix: cure_core::agent::now_unix(),
                        files: Vec::new(),
                        truncated: false,
                        unreadable_dirs: 0,
                        skipped_links: 0,
                        max_entries: 100,
                    };
                    let mut s = cure_core::agent::FlightSession::new(
                        &id,
                        paths.data_dir.display().to_string(),
                        &empty_snap,
                        Vec::new(),
                        false,
                    );
                    s.active = false;
                    s.ended_unix = Some(cure_core::agent::now_unix());
                    s
                }
            };

            let case = cure_core::agent::casefile::build(&session, None, None, false, false);
            let out_str = out.to_string_lossy().to_lowercase();
            let is_json = *json || (!*html && out_str.ends_with(".json"));

            if let Some(parent) = out.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }

            if is_json {
                let content = case.to_json()?;
                fs::write(out, &content)?;
                println!(
                    "Case file exported to: {} (JSON, {} bytes)",
                    out.display(),
                    content.len()
                );
            } else {
                let content = case.to_html();
                fs::write(out, &content)?;
                println!(
                    "Case file exported to: {} (HTML, {} bytes)",
                    out.display(),
                    content.len()
                );
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dry_run_wins_over_everything() {
        // --dry-run never mutates, so it is safe even piped with --yes.
        assert_eq!(plan_quarantine(false, true, true), QuarantinePlan::DryRun);
        assert_eq!(plan_quarantine(true, true, true), QuarantinePlan::DryRun);
        assert_eq!(plan_quarantine(true, true, false), QuarantinePlan::DryRun);
        assert_eq!(plan_quarantine(false, true, false), QuarantinePlan::DryRun);
    }

    #[test]
    fn yes_proceeds_without_prompt() {
        assert_eq!(plan_quarantine(true, false, true), QuarantinePlan::Proceed);
        assert_eq!(plan_quarantine(true, false, false), QuarantinePlan::Proceed);
    }

    #[test]
    fn interactive_without_flags_asks() {
        assert_eq!(plan_quarantine(false, false, true), QuarantinePlan::Ask);
    }

    #[test]
    fn non_tty_without_yes_refuses() {
        // Piped / CI / scheduled sessions must fail closed, not guess.
        assert_eq!(plan_quarantine(false, false, false), QuarantinePlan::Refuse);
    }

    #[test]
    fn only_explicit_yes_confirms() {
        for yes in ["y", "Y", "yes", "YES", "  yes  ", "y\n"] {
            assert!(parse_confirmation(yes), "rejected: {yes:?}");
        }
        for no in ["", "n", "no", "ye", "yess", "abort", "1", "ok"] {
            assert!(!parse_confirmation(no), "accepted: {no:?}");
        }
    }

    #[test]
    fn test_cli_agents_command() {
        assert!(cmd_agents(true).is_ok());
        assert!(cmd_agents(false).is_ok());
    }

    #[test]
    fn test_cli_agents_render_and_json_mask_secrets() {
        let fixtures_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root")
            .join("testing")
            .join("formats")
            .join("agent-inventory-fixtures");
        let cfg = cure_core::agent::AgentScanConfig {
            home_dir: Some(fixtures_root.join("synthetic-home")),
            appdata_dir: None,
            localappdata_dir: None,
            workspace_dir: Some(fixtures_root.join("synthetic-ws")),
            extension_roots: vec![fixtures_root.join("synthetic-extensions")],
            persistence_checked: false,
        };
        let inventory = cure_core::agent::scan_agent_inventory(&cfg, &[]);
        let json_payload = build_agents_json_payload(&[], &inventory);
        let serialized = serde_json::to_string_pretty(&json_payload).unwrap();

        assert!(!serialized.contains("fixture_nonreal_token_value_alpha_001"));
        assert!(serialized.contains("found, masked"));
        assert!(serialized.contains("synthetic-mcp-fs"));
        assert!(render_agents_report(true, &[], &inventory).is_ok());
        assert!(render_agents_report(false, &[], &inventory).is_ok());
    }

    #[test]
    fn test_cli_change_snapshot_list_diff() {
        let temp =
            std::env::temp_dir().join(format!("cure_test_change_{}", cure_core::agent::now_unix()));
        fs::create_dir_all(&temp).unwrap();
        let paths = ResolvedPaths {
            data_dir: temp.join("data"),
            startup_root: temp.join("startup"),
            tasks_root: temp.join("tasks"),
        };
        fs::create_dir_all(&paths.data_dir).unwrap();

        let ws = temp.join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("file1.txt"), "hello").unwrap();

        // 1. Snapshot
        let snap_res = cmd_change(
            &paths,
            &ChangeAction::Snapshot {
                folder: ws.clone(),
                name: Some("test-snap-1".into()),
            },
        );
        assert!(snap_res.is_ok());

        // 2. List
        let list_res = cmd_change(&paths, &ChangeAction::List);
        assert!(list_res.is_ok());

        // 3. Modify and Snapshot 2
        fs::write(ws.join("file2.txt"), "world").unwrap();
        let snap2_res = cmd_change(
            &paths,
            &ChangeAction::Snapshot {
                folder: ws.clone(),
                name: Some("test-snap-2".into()),
            },
        );
        assert!(snap2_res.is_ok());

        // 4. Diff
        let diff_res = cmd_change(
            &paths,
            &ChangeAction::Diff {
                a: paths.data_dir.join("snapshots").join("test-snap-1.json"),
                b: paths.data_dir.join("snapshots").join("test-snap-2.json"),
                json: false,
            },
        );
        assert!(diff_res.is_ok());

        let _ = fs::remove_dir_all(&temp);
    }

    #[test]
    fn test_cli_recorder_lifecycle() {
        let temp =
            std::env::temp_dir().join(format!("cure_test_rec_{}", cure_core::agent::now_unix()));
        fs::create_dir_all(&temp).unwrap();
        let paths = ResolvedPaths {
            data_dir: temp.join("data"),
            startup_root: temp.join("startup"),
            tasks_root: temp.join("tasks"),
        };
        fs::create_dir_all(&paths.data_dir).unwrap();

        let ws = temp.join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("tracked.txt"), "initial").unwrap();

        // Start
        assert!(cmd_recorder(&paths, &RecorderAction::Start { folder: ws.clone() }).is_ok());

        // Status active
        assert!(cmd_recorder(&paths, &RecorderAction::Status { json: false }).is_ok());

        // Make change
        fs::write(ws.join("tracked.txt"), "modified content").unwrap();

        // Stop
        assert!(cmd_recorder(&paths, &RecorderAction::Stop).is_ok());

        // Clear
        assert!(cmd_recorder(&paths, &RecorderAction::Clear).is_ok());

        let _ = fs::remove_dir_all(&temp);
    }

    #[test]
    fn test_cli_casefile_export() {
        let temp =
            std::env::temp_dir().join(format!("cure_test_case_{}", cure_core::agent::now_unix()));
        fs::create_dir_all(&temp).unwrap();
        let paths = ResolvedPaths {
            data_dir: temp.join("data"),
            startup_root: temp.join("startup"),
            tasks_root: temp.join("tasks"),
        };
        fs::create_dir_all(&paths.data_dir).unwrap();

        let out_html = temp.join("report.html");
        let out_json = temp.join("report.json");

        assert!(cmd_casefile(
            &paths,
            &CasefileAction::Export {
                out: out_html.clone(),
                json: false,
                html: true,
            }
        )
        .is_ok());
        assert!(out_html.exists());

        assert!(cmd_casefile(
            &paths,
            &CasefileAction::Export {
                out: out_json.clone(),
                json: true,
                html: false,
            }
        )
        .is_ok());
        assert!(out_json.exists());

        let _ = fs::remove_dir_all(&temp);
    }

    #[test]
    fn test_cli_scan_custom_path_detects_dot_dir_dropper() {
        let temp = std::env::temp_dir().join(format!(
            "cure_cli_sweep_{}_{}",
            std::process::id(),
            cure_core::agent::now_unix()
        ));
        let target_dot_dir = temp.join("dropzone").join(".hidden_stage");
        fs::create_dir_all(&target_dot_dir).unwrap();
        let dropper = target_dot_dir.join("evil_loader.ps1");
        fs::write(
            &dropper,
            "powershell -NoProfile -WindowStyle Hidden -EncodedCommand SGVsbG8gV29ybGQ=\n",
        )
        .unwrap();

        let paths = ResolvedPaths {
            data_dir: temp.join("data"),
            startup_root: temp.join("startup"),
            tasks_root: temp.join("tasks"),
        };
        fs::create_dir_all(&paths.data_dir).unwrap();
        fs::create_dir_all(&paths.startup_root).unwrap();
        fs::create_dir_all(&paths.tasks_root).unwrap();

        let out_json = temp.join("scan_out.json");
        let custom = [temp.join("dropzone")];
        let res = cmd_scan(
            &paths,
            Some("json"),
            Some(&out_json),
            CliSweepArgs {
                include_files: true,
                deep: false,
                custom_paths: &custom,
                include_hidden_dirs: true,
                scan_ads: true,
                redact: true,
            },
        );
        assert!(res.is_ok(), "cmd_scan failed: {res:?}");
        let body = fs::read_to_string(&out_json).unwrap();
        assert!(
            body.contains("evil_loader.ps1"),
            "expected dot-dir script dropper in JSON report, got: {body}"
        );
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["redacted"], serde_json::Value::Bool(true));

        let _ = fs::remove_dir_all(&temp);
    }

    #[cfg(windows)]
    #[test]
    fn test_cli_scan_quarantine_and_undo_ads_roundtrip() {
        let temp = std::env::temp_dir().join(format!(
            "cure_cli_ads_rt_{}_{}",
            std::process::id(),
            cure_core::agent::now_unix()
        ));
        let dropzone = temp.join("dropzone");
        fs::create_dir_all(&dropzone).unwrap();
        let host = dropzone.join("host_note.txt");
        let host_body = b"SAFE_CLI_HOST_CONTENT";
        fs::write(&host, host_body).unwrap();
        let ads_path = format!("{}:evil_cli.ps1", host.to_string_lossy());
        let ads_body = b"powershell -NoProfile -WindowStyle Hidden -EncodedCommand SGVsbG8=";
        if fs::write(&ads_path, ads_body).is_err() {
            let _ = fs::remove_dir_all(&temp);
            return;
        }

        let paths = ResolvedPaths {
            data_dir: temp.join("data"),
            startup_root: temp.join("startup"),
            tasks_root: temp.join("tasks"),
        };
        fs::create_dir_all(&paths.data_dir).unwrap();
        fs::create_dir_all(&paths.startup_root).unwrap();
        fs::create_dir_all(&paths.tasks_root).unwrap();

        let out_json = temp.join("ads_scan.json");
        let custom = [dropzone.clone()];
        cmd_scan(
            &paths,
            Some("json"),
            Some(&out_json),
            CliSweepArgs {
                include_files: true,
                deep: false,
                custom_paths: &custom,
                include_hidden_dirs: true,
                scan_ads: true,
                redact: true,
            },
        )
        .unwrap();

        let report: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&out_json).unwrap()).unwrap();
        assert_eq!(report["redacted"], serde_json::Value::Bool(true));
        assert!(
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["name"]
                    .as_str()
                    .is_some_and(|n| n.contains("evil_cli.ps1"))),
            "expected ADS finding in structured JSON report"
        );

        let ads_id = cure_core::model::PersistenceEntry::new(
            PersistenceSource::FileHeuristic,
            "host_note.txt:evil_cli.ps1",
            ads_path.clone(),
            host.to_string_lossy().into_owned(),
        )
        .id;

        cmd_quarantine(&paths, &ads_id, true, false, false, false, &[]).unwrap();
        assert_eq!(fs::read(&host).unwrap(), host_body);
        assert!(fs::File::open(&ads_path).is_err());

        cmd_undo(&paths, &ads_id, &[]).unwrap();
        assert_eq!(fs::read(&ads_path).unwrap(), ads_body);
        assert_eq!(fs::read(&host).unwrap(), host_body);

        let _ = fs::remove_dir_all(&temp);
    }
}
