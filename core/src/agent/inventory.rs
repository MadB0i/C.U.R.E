//! Read-only AI coding agent inventory: installed agent homes, MCP servers,
//! masked secret exposure, editor AI extensions, and agent persistence hooks.
//!
//! Strict safety & honesty guarantees:
//! - Never executes any agent binary or MCP server command.
//! - Never reads chat/conversation history contents (folder inspection is
//!   bounded metadata-only via `symlink_metadata`).
//! - Never follows symlinks or NTFS reparse points.
//! - Secret values are never stored, serialized, logged, or displayed anywhere:
//!   only key type, variable/key name (if any), file location, line, and
//!   literally `"found, masked"`.
//! - Every unreadable/malformed/oversized target surfaces honestly in
//!   [`AgentInventoryReport::incomplete_items`] and [`AgentInventoryReport::coverage`].

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::agent::detection::mask_command_line;
use crate::agent::recorder::now_unix;
use crate::evidence::Evidence;
use crate::model::PersistenceEntry;
use crate::report::CoverageRow;
use crate::storage::fsx;

pub const MAX_CONFIG_BYTES: u64 = 512 * 1024;
const MAX_FOLDER_MEASURE_ENTRIES: usize = 2_000;
const MAX_EXTENSIONS_PER_ROOT: usize = 500;
const MAX_WORKSPACE_FILES: usize = 2_000;

#[derive(Debug, Clone, Default)]
pub struct AgentScanConfig {
    pub home_dir: Option<PathBuf>,
    pub appdata_dir: Option<PathBuf>,
    pub localappdata_dir: Option<PathBuf>,
    pub workspace_dir: Option<PathBuf>,
    pub extension_roots: Vec<PathBuf>,
    pub persistence_checked: bool,
}

impl AgentScanConfig {
    /// Discover standard user-profile locations from the live environment.
    /// Does not read any files yet; callers can swap in temp fixtures for tests.
    pub fn from_env(workspace_dir: Option<PathBuf>) -> Self {
        let home_dir = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from);
        let appdata_dir = std::env::var_os("APPDATA").map(PathBuf::from);
        let localappdata_dir = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let mut extension_roots = Vec::new();
        if let Some(ref home) = home_dir {
            for rel in [
                ".vscode/extensions",
                ".cursor/extensions",
                ".antigravity/extensions",
                ".windsurf/extensions",
            ] {
                extension_roots.push(home.join(rel));
            }
        }
        Self {
            home_dir,
            appdata_dir,
            localappdata_dir,
            workspace_dir,
            extension_roots,
            persistence_checked: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledAgentFolder {
    pub agent_id: String,
    pub label: String,
    pub path: String,
    pub last_modified_unix: Option<u64>,
    pub size_bytes: u64,
    pub size_class: String,
    pub entry_count: usize,
    pub metadata_truncated: bool,
    pub evidence: Evidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerEntry {
    pub name: String,
    pub source_file: String,
    pub transport: String,
    pub command: String,
    pub args: Vec<String>,
    pub env_var_names: Vec<String>,
    pub observed_facts: Vec<String>,
    pub evidence: Evidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretExposureFinding {
    pub key_type: String,
    pub variable_name: Option<String>,
    pub file_path: String,
    pub line_number: Option<usize>,
    /// Always literally `"found, masked"`. Never holds any character of a secret value.
    pub status: String,
    pub evidence: Evidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditorExtensionEntry {
    pub editor: String,
    pub extension_id: String,
    pub display_name: String,
    pub publisher: String,
    pub version: String,
    pub manifest_path: String,
    pub evidence: Evidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPersistenceHook {
    pub name: String,
    pub source: String,
    pub location: String,
    pub command: String,
    pub matched_agent: String,
    pub evidence: Evidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncompleteItem {
    pub area: String,
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentInventoryReport {
    pub last_checked_unix: u64,
    pub workspace_dir: Option<String>,
    pub installed_folders: Vec<InstalledAgentFolder>,
    pub mcp_servers: Vec<McpServerEntry>,
    pub secret_exposures: Vec<SecretExposureFinding>,
    pub editor_extensions: Vec<EditorExtensionEntry>,
    pub persistence_hooks: Vec<AgentPersistenceHook>,
    pub coverage: Vec<CoverageRow>,
    pub incomplete_items: Vec<IncompleteItem>,
}

/// Perform a bounded, strictly read-only metadata/config inventory across
/// installed agent folders, MCP configs, secret exposures (masked only),
/// editor extensions, and matching persistence hooks.
pub fn scan_agent_inventory(
    config: &AgentScanConfig,
    persistence_entries: &[PersistenceEntry],
) -> AgentInventoryReport {
    let mut incomplete_items = Vec::new();
    let mut coverage = Vec::new();

    // 1. Installed agent folders (metadata only, never reading history contents)
    let installed_folders = collect_installed_folders(config, &mut incomplete_items, &mut coverage);

    // 2. MCP server configs & secret exposure audit targets
    let config_targets = discover_config_targets(config, &mut incomplete_items);
    let mcp_servers = collect_mcp_servers(&config_targets, &mut incomplete_items, &mut coverage);

    let secret_exposures = collect_secret_exposures(
        config,
        &config_targets,
        &mut incomplete_items,
        &mut coverage,
    );

    // 3. Editor AI extension manifests
    let editor_extensions = collect_editor_extensions(config, &mut incomplete_items, &mut coverage);

    // 4. Agent-related persistence entries
    let persistence_hooks = collect_agent_persistence(
        config.persistence_checked,
        persistence_entries,
        &mut coverage,
    );

    AgentInventoryReport {
        last_checked_unix: now_unix(),
        workspace_dir: config
            .workspace_dir
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        installed_folders,
        mcp_servers,
        secret_exposures,
        editor_extensions,
        persistence_hooks,
        coverage,
        incomplete_items,
    }
}

fn norm_key(path: &Path) -> String {
    path.to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase()
}

fn mtime_unix(md: &fs::Metadata) -> Option<u64> {
    md.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
}

fn classify_size(bytes: u64, truncated: bool) -> String {
    let base = if bytes < 1024 {
        "Empty (< 1 KB)"
    } else if bytes < 1024 * 1024 {
        "Small (< 1 MB)"
    } else if bytes < 100 * 1024 * 1024 {
        "Medium (1–100 MB)"
    } else {
        "Large (> 100 MB)"
    };
    if truncated {
        format!("{base}, partial sample")
    } else {
        base.to_string()
    }
}

fn read_bounded_utf8(
    area: &str,
    path: &Path,
    incomplete: &mut Vec<IncompleteItem>,
) -> Option<String> {
    let md = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                incomplete.push(IncompleteItem {
                    area: area.to_string(),
                    path: path.to_string_lossy().into_owned(),
                    reason: format!("Cannot inspect file metadata: {e}"),
                });
            }
            return None;
        }
    };
    if fsx::is_reparse_point(&md) {
        incomplete.push(IncompleteItem {
            area: area.to_string(),
            path: path.to_string_lossy().into_owned(),
            reason: "Skipped symbolic link / reparse point".to_string(),
        });
        return None;
    }
    if !md.is_file() {
        return None;
    }
    if md.len() > MAX_CONFIG_BYTES {
        incomplete.push(IncompleteItem {
            area: area.to_string(),
            path: path.to_string_lossy().into_owned(),
            reason: format!(
                "Skipped oversized file ({} bytes > {} byte cap)",
                md.len(),
                MAX_CONFIG_BYTES
            ),
        });
        return None;
    }
    let mut file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            incomplete.push(IncompleteItem {
                area: area.to_string(),
                path: path.to_string_lossy().into_owned(),
                reason: format!("Unreadable file: {e}"),
            });
            return None;
        }
    };
    let mut buf = Vec::with_capacity((md.len() as usize).min(MAX_CONFIG_BYTES as usize));
    if let Err(e) = file
        .by_ref()
        .take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut buf)
    {
        incomplete.push(IncompleteItem {
            area: area.to_string(),
            path: path.to_string_lossy().into_owned(),
            reason: format!("Read error: {e}"),
        });
        return None;
    }
    if buf.len() as u64 > MAX_CONFIG_BYTES {
        incomplete.push(IncompleteItem {
            area: area.to_string(),
            path: path.to_string_lossy().into_owned(),
            reason: "File exceeded size limit during read".to_string(),
        });
        return None;
    }
    // Skip obvious binary files
    if buf.iter().take(512).any(|&b| b == 0) {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

// ---------------------------------------------------------------------------
// 1. Installed Agent Home / Config Folders (metadata-only)
// ---------------------------------------------------------------------------

fn collect_installed_folders(
    config: &AgentScanConfig,
    incomplete: &mut Vec<IncompleteItem>,
    coverage: &mut Vec<CoverageRow>,
) -> Vec<InstalledAgentFolder> {
    let mut candidates: Vec<(&str, &str, PathBuf)> = Vec::new();
    if let Some(ref home) = config.home_dir {
        for (rel, id, label) in [
            (".codex", "codex", "Codex CLI"),
            (".claude", "claude", "Claude Code"),
            (".cursor", "cursor", "Cursor"),
            (".gemini", "gemini_cli", "Gemini CLI / Antigravity"),
            (".continue", "continue", "Continue"),
            (".opencode", "opencode", "OpenCode"),
            (".config/opencode", "opencode", "OpenCode"),
            (".windsurf", "windsurf", "Windsurf"),
            (".cline", "cline", "Cline"),
        ] {
            candidates.push((id, label, home.join(rel)));
        }
    }
    if let Some(ref appdata) = config.appdata_dir {
        for (rel, id, label) in [
            ("Claude", "claude", "Claude Desktop"),
            ("Cursor", "cursor", "Cursor Desktop"),
            ("Antigravity", "antigravity", "Antigravity Desktop"),
            ("Windsurf", "windsurf", "Windsurf Desktop"),
            ("opencode", "opencode", "OpenCode"),
        ] {
            candidates.push((id, label, appdata.join(rel)));
        }
    }
    if let Some(ref local) = config.localappdata_dir {
        for (rel, id, label) in [
            ("opencode", "opencode", "OpenCode Local"),
            ("claude-cli-nodejs", "claude", "Claude CLI"),
        ] {
            candidates.push((id, label, local.join(rel)));
        }
    }

    if candidates.is_empty() {
        coverage.push(CoverageRow::not_checked(
            "Installed agent folders",
            "User profile environment directories not configured",
        ));
        return Vec::new();
    }

    let mut seen = HashSet::new();
    let mut found = Vec::new();
    let start_incomplete = incomplete.len();

    for (agent_id, label, path) in candidates {
        if !seen.insert(norm_key(&path)) {
            continue;
        }
        let Ok(md) = fs::symlink_metadata(&path) else {
            continue;
        };
        if fsx::is_reparse_point(&md) {
            incomplete.push(IncompleteItem {
                area: "Installed agent folders".to_string(),
                path: path.to_string_lossy().into_owned(),
                reason: "Skipped junction / symbolic link".to_string(),
            });
            continue;
        }
        if !md.is_dir() {
            continue;
        }

        let mut total_bytes = 0u64;
        let mut entry_count = 0usize;
        let mut latest_mtime = mtime_unix(&md);
        let mut truncated = false;
        let mut stack = vec![(path.clone(), 0usize)];

        while let Some((dir, depth)) = stack.pop() {
            if entry_count >= MAX_FOLDER_MEASURE_ENTRIES {
                truncated = true;
                break;
            }
            let Ok(rd) = fs::read_dir(&dir) else {
                incomplete.push(IncompleteItem {
                    area: "Installed agent folders".to_string(),
                    path: dir.to_string_lossy().into_owned(),
                    reason: "Directory unreadable during metadata walk".to_string(),
                });
                truncated = true;
                continue;
            };
            for ent in rd.flatten() {
                if entry_count >= MAX_FOLDER_MEASURE_ENTRIES {
                    truncated = true;
                    break;
                }
                let p = ent.path();
                let Ok(emd) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if fsx::is_reparse_point(&emd) {
                    continue;
                }
                entry_count += 1;
                if let Some(m) = mtime_unix(&emd) {
                    latest_mtime = Some(latest_mtime.map_or(m, |cur| cur.max(m)));
                }
                if emd.is_dir() {
                    if depth < 4 {
                        stack.push((p, depth + 1));
                    } else {
                        truncated = true;
                    }
                } else if emd.is_file() {
                    total_bytes = total_bytes.saturating_add(emd.len());
                }
            }
        }

        if truncated {
            incomplete.push(IncompleteItem {
                area: "Installed agent folders".to_string(),
                path: path.to_string_lossy().into_owned(),
                reason: "Folder size metadata walk capped at depth/entry limit".to_string(),
            });
        }

        let size_class = classify_size(total_bytes, truncated);
        let evidence = Evidence::observed(format!(
            "Observed directory metadata at {} ({}, {} entries; conversation contents not read)",
            path.display(),
            size_class,
            entry_count
        ));

        found.push(InstalledAgentFolder {
            agent_id: agent_id.to_string(),
            label: label.to_string(),
            path: path.to_string_lossy().into_owned(),
            last_modified_unix: latest_mtime,
            size_bytes: total_bytes,
            size_class,
            entry_count,
            metadata_truncated: truncated,
            evidence,
        });
    }

    let added_incomplete = incomplete.len().saturating_sub(start_incomplete);
    if added_incomplete > 0 {
        coverage.push(CoverageRow {
            area: "Installed agent folders".to_string(),
            state: crate::report::CoverageState::Partial {
                skipped: added_incomplete,
            },
            detail: format!(
                "{} folder(s) inventoried, {} skipped/unreadable",
                found.len(),
                added_incomplete
            ),
        });
    } else {
        coverage.push(CoverageRow::checked(
            "Installed agent folders",
            format!("{} agent config folder(s) inventoried", found.len()),
        ));
    }

    found
}

// ---------------------------------------------------------------------------
// 2. Config Target Discovery + MCP Server Inventory (read-only)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum ConfigKind {
    McpJson,
    CodexToml,
    EnvOrSecretOnly,
}

#[derive(Debug, Clone)]
struct ConfigTarget {
    path: PathBuf,
    kind: ConfigKind,
}

fn discover_config_targets(
    config: &AgentScanConfig,
    incomplete: &mut Vec<IncompleteItem>,
) -> Vec<ConfigTarget> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut push_unique = |path: PathBuf, kind: ConfigKind| {
        if seen.insert(norm_key(&path)) {
            out.push(ConfigTarget { path, kind });
        }
    };

    if let Some(ref home) = config.home_dir {
        for rel in [
            ".claude.json",
            ".claude/.mcp.json",
            ".claude/settings.json",
            ".cursor/mcp.json",
            ".gemini/antigravity/mcp_config.json",
            ".continue/config.json",
            ".opencode/opencode.json",
            ".config/opencode/opencode.json",
            ".config/opencode/config.json",
        ] {
            push_unique(home.join(rel), ConfigKind::McpJson);
        }
        push_unique(home.join(".codex/config.toml"), ConfigKind::CodexToml);
        for rel in [
            ".codex/auth.json",
            ".gemini/settings.json",
            ".continue/.env",
            ".env",
        ] {
            push_unique(home.join(rel), ConfigKind::EnvOrSecretOnly);
        }
    }

    if let Some(ref appdata) = config.appdata_dir {
        for rel in [
            "Claude/claude_desktop_config.json",
            "Cursor/User/mcp.json",
            "Cursor/User/globalStorage/mcp.json",
            "Antigravity/User/mcp.json",
            "Code/User/mcp.json",
        ] {
            push_unique(appdata.join(rel), ConfigKind::McpJson);
        }
    }

    if let Some(ref ws) = config.workspace_dir {
        let ws_md = fs::symlink_metadata(ws);
        match ws_md {
            Ok(md) if md.is_dir() && !fsx::is_reparse_point(&md) => {
                for rel in [".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json"] {
                    push_unique(ws.join(rel), ConfigKind::McpJson);
                }
                push_unique(ws.join(".codex/config.toml"), ConfigKind::CodexToml);
                walk_workspace_env_files(ws, &mut push_unique, incomplete);
            }
            Ok(md) if fsx::is_reparse_point(&md) => {
                incomplete.push(IncompleteItem {
                    area: "Workspace configs".to_string(),
                    path: ws.to_string_lossy().into_owned(),
                    reason: "Workspace root is a symlink/reparse point — skipped".to_string(),
                });
            }
            Ok(_) | Err(_) => {
                incomplete.push(IncompleteItem {
                    area: "Workspace configs".to_string(),
                    path: ws.to_string_lossy().into_owned(),
                    reason: "Selected workspace folder does not exist or is inaccessible"
                        .to_string(),
                });
            }
        }
    }

    out
}

fn walk_workspace_env_files<F>(ws: &Path, mut push_fn: F, incomplete: &mut Vec<IncompleteItem>)
where
    F: FnMut(PathBuf, ConfigKind),
{
    let mut stack = vec![(ws.to_path_buf(), 0usize)];
    let mut visited = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        if visited >= MAX_WORKSPACE_FILES {
            incomplete.push(IncompleteItem {
                area: "Secret exposure audit".to_string(),
                path: ws.to_string_lossy().into_owned(),
                reason: format!("Workspace file cap ({MAX_WORKSPACE_FILES}) reached"),
            });
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            incomplete.push(IncompleteItem {
                area: "Secret exposure audit".to_string(),
                path: dir.to_string_lossy().into_owned(),
                reason: "Directory unreadable during .env check".to_string(),
            });
            continue;
        };
        for ent in rd.flatten() {
            if visited >= MAX_WORKSPACE_FILES {
                break;
            }
            visited += 1;
            let p = ent.path();
            let Ok(md) = fs::symlink_metadata(&p) else {
                continue;
            };
            if fsx::is_reparse_point(&md) {
                incomplete.push(IncompleteItem {
                    area: "Secret exposure audit".to_string(),
                    path: p.to_string_lossy().into_owned(),
                    reason: "Reparse point / symlink skipped".to_string(),
                });
                continue;
            }
            let name = ent.file_name().to_string_lossy().to_ascii_lowercase();
            if md.is_dir() {
                if depth < 3
                    && !matches!(
                        name.as_str(),
                        "node_modules" | "target" | ".git" | ".venv" | "__pycache__" | "dist"
                    )
                {
                    stack.push((p, depth + 1));
                }
            } else if md.is_file() {
                if name == ".mcp.json" {
                    push_fn(p, ConfigKind::McpJson);
                } else if name == ".env" || name.starts_with(".env.") || name.ends_with(".env") {
                    push_fn(p, ConfigKind::EnvOrSecretOnly);
                }
            }
        }
    }
}

fn sanitize_url_summary(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(scheme_pos) = trimmed.find("://") {
        let scheme = &trimmed[..scheme_pos];
        let rest = &trimmed[scheme_pos + 3..];
        let after_userinfo = rest.rsplit('@').next().unwrap_or(rest);
        let host_part = after_userinfo
            .split(['/', '?', '#'])
            .next()
            .unwrap_or(after_userinfo);
        return format!("{scheme}://{host_part}");
    }
    trimmed
        .split(['?', '#'])
        .next()
        .unwrap_or(trimmed)
        .to_string()
}

fn collect_mcp_facts(
    transport: &str,
    command: &str,
    args: &[String],
    url: Option<&str>,
    env_var_names: &[String],
) -> Vec<String> {
    let mut facts = Vec::new();
    let exe_stem = command
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(command)
        .trim_end_matches(".exe")
        .trim_end_matches(".cmd")
        .to_ascii_lowercase();

    if matches!(
        exe_stem.as_str(),
        "npx"
            | "uvx"
            | "docker"
            | "powershell"
            | "pwsh"
            | "cmd"
            | "node"
            | "python"
            | "python3"
            | "deno"
            | "bun"
    ) {
        facts.push(format!("Launcher: {exe_stem}"));
    }

    for arg in std::iter::once(command).chain(args.iter().map(String::as_str)) {
        let cleaned = arg.trim_matches(['"', '\'']);
        if cleaned.len() >= 3
            && cleaned.as_bytes()[0].is_ascii_alphabetic()
            && cleaned.as_bytes()[1] == b':'
            && (cleaned.as_bytes()[2] == b'\\' || cleaned.as_bytes()[2] == b'/')
        {
            let root = format!(
                "{}:\\",
                cleaned.chars().next().unwrap_or('C').to_ascii_uppercase()
            );
            let fact = format!("Args contain filesystem path on drive {root}");
            if !facts.contains(&fact) {
                facts.push(fact);
            }
        } else if cleaned == "/" {
            let fact = "Args contain root directory '/'".to_string();
            if !facts.contains(&fact) {
                facts.push(fact);
            }
        }
        if cleaned.starts_with("http://") || cleaned.starts_with("https://") {
            let summary = sanitize_url_summary(cleaned);
            let fact = format!("Remote URL present ({summary})");
            if !facts.contains(&fact) {
                facts.push(fact);
            }
        }
    }

    if let Some(u) = url {
        if !u.trim().is_empty() {
            let summary = sanitize_url_summary(u);
            let fact = format!("Remote URL present ({summary})");
            if !facts.contains(&fact) {
                facts.push(fact);
            }
        }
    }

    if !env_var_names.is_empty() {
        facts.push(format!(
            "Env var names configured ({}): {} (values omitted)",
            env_var_names.len(),
            env_var_names.join(", ")
        ));
    }

    if facts.is_empty() {
        facts.push(format!("Configured {transport} MCP endpoint"));
    }
    facts
}

fn build_mcp_entry(
    name: String,
    source_file: &Path,
    transport_hint: Option<&str>,
    raw_cmd: Option<&str>,
    raw_url: Option<&str>,
    raw_args: Vec<String>,
    env_names: BTreeSet<String>,
) -> McpServerEntry {
    let url_clean = raw_url.map(sanitize_url_summary);
    let mut masked_args = Vec::with_capacity(raw_args.len());
    let mut mask_next_arg = false;
    for arg in &raw_args {
        let trimmed = arg.trim();
        let lower = trimmed.to_ascii_lowercase();
        let is_secret_flag = matches!(
            lower.as_str(),
            "--api-key"
                | "--apikey"
                | "--token"
                | "--secret"
                | "--password"
                | "--passwd"
                | "-p"
                | "--auth"
                | "--bearer"
                | "--access-token"
        );
        if mask_next_arg && !trimmed.is_empty() && !trimmed.starts_with('-') {
            masked_args.push("<masked>".to_string());
            mask_next_arg = false;
        } else {
            masked_args.push(mask_command_line(arg));
            mask_next_arg = is_secret_flag;
        }
    }
    let masked_cmd = match (raw_cmd, url_clean.as_deref()) {
        (Some(c), _) if !c.trim().is_empty() => mask_command_line(c),
        (_, Some(u)) if !u.trim().is_empty() => u.to_string(),
        _ => String::new(),
    };

    let transport = match transport_hint.map(|t| t.trim().to_ascii_lowercase()) {
        Some(ref t) if t == "http" || t == "streamable-http" || t == "streamablehttp" => {
            "http".to_string()
        }
        Some(ref t) if t == "sse" => "sse".to_string(),
        Some(ref t) if t == "stdio" => "stdio".to_string(),
        _ => {
            if raw_url.is_some_and(|u| !u.trim().is_empty()) {
                "http".to_string()
            } else if raw_cmd.is_some_and(|c| !c.trim().is_empty()) {
                "stdio".to_string()
            } else {
                "unknown".to_string()
            }
        }
    };

    let env_var_names: Vec<String> = env_names.into_iter().collect();
    let observed_facts = collect_mcp_facts(
        &transport,
        &masked_cmd,
        &masked_args,
        raw_url,
        &env_var_names,
    );

    let evidence = Evidence::observed(format!(
        "Parsed read-only MCP config '{}' from {} (transport: {}, command never executed)",
        name,
        source_file.display(),
        transport
    ));

    McpServerEntry {
        name,
        source_file: source_file.to_string_lossy().into_owned(),
        transport,
        command: masked_cmd,
        args: masked_args,
        env_var_names,
        observed_facts,
        evidence,
    }
}

fn parse_mcp_json(path: &Path, raw: &str, out: &mut Vec<McpServerEntry>) -> Result<usize, String> {
    let val: Value = serde_json::from_str(raw).map_err(|e| format!("Malformed JSON: {e}"))?;
    let mut parsed_count = 0usize;

    for section_key in ["mcpServers", "servers", "mcp"] {
        if let Some(obj) = val.get(section_key).and_then(Value::as_object) {
            for (srv_name, spec) in obj {
                let Some(spec_obj) = spec.as_object() else {
                    continue;
                };
                // OpenCode style puts command as an array `[cmd, arg1, ...]` or string `command`
                let (raw_cmd, mut raw_args) =
                    if let Some(arr) = spec_obj.get("command").and_then(Value::as_array) {
                        let strings: Vec<String> = arr
                            .iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect();
                        let first = strings.first().cloned();
                        let rest = if strings.len() > 1 {
                            strings[1..].to_vec()
                        } else {
                            Vec::new()
                        };
                        (first, rest)
                    } else {
                        let c = spec_obj
                            .get("command")
                            .and_then(Value::as_str)
                            .map(String::from);
                        (c, Vec::new())
                    };

                if let Some(args_arr) = spec_obj.get("args").and_then(Value::as_array) {
                    for a in args_arr {
                        if let Some(s) = a.as_str() {
                            raw_args.push(s.to_string());
                        }
                    }
                }

                let raw_url = spec_obj
                    .get("url")
                    .or_else(|| spec_obj.get("serverUrl"))
                    .and_then(Value::as_str);

                let transport_hint = spec_obj
                    .get("transport")
                    .or_else(|| spec_obj.get("type"))
                    .and_then(Value::as_str);

                let mut env_names = BTreeSet::new();
                for env_key in ["env", "environment"] {
                    if let Some(env_obj) = spec_obj.get(env_key).and_then(Value::as_object) {
                        for k in env_obj.keys() {
                            env_names.insert(k.clone());
                        }
                    }
                }

                out.push(build_mcp_entry(
                    srv_name.clone(),
                    path,
                    transport_hint,
                    raw_cmd.as_deref(),
                    raw_url,
                    raw_args,
                    env_names,
                ));
                parsed_count += 1;
            }
        }
    }
    Ok(parsed_count)
}

#[derive(Default)]
struct TomlMcpDraft {
    command: Option<String>,
    args: Vec<String>,
    url: Option<String>,
    transport: Option<String>,
    env_names: BTreeSet<String>,
}

fn unquote_toml_str(s: &str) -> String {
    let t = s.trim();
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        return t[1..t.len() - 1].to_string();
    }
    t.to_string()
}

fn parse_toml_string_array(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or("");
    inner
        .split(',')
        .map(unquote_toml_str)
        .filter(|s| !s.is_empty())
        .collect()
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '"' && !in_single {
            in_double = !in_double;
        } else if ch == '#' && !in_single && !in_double {
            return &line[..idx];
        }
    }
    line
}

fn parse_toml_section_name(rest: &str) -> Option<(String, bool)> {
    let trimmed = rest.trim();
    if trimmed.ends_with(".env") && !trimmed.ends_with("\".env\"") && !trimmed.ends_with("'.env'") {
        let srv = trimmed[..trimmed.len() - 4].trim();
        return Some((unquote_toml_str(srv), true));
    }
    // Single quoted key (`"my.dotted.srv"` / `'srv'`) or bare key without unquoted dots
    let is_quoted = (trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2)
        || (trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2);
    if is_quoted || !trimmed.contains('.') {
        Some((unquote_toml_str(trimmed), false))
    } else {
        None
    }
}

fn parse_codex_toml(path: &Path, raw: &str, out: &mut Vec<McpServerEntry>) {
    let mut drafts: std::collections::BTreeMap<String, TomlMcpDraft> =
        std::collections::BTreeMap::new();
    let mut current_server: Option<(String, bool)> = None; // (server_name, is_env_table)
    let mut multiline_args: Option<(String, String)> = None; // (server_name, accumulated_rhs)

    for line in raw.lines() {
        let code = strip_toml_comment(line).trim();
        if code.is_empty() {
            continue;
        }
        if let Some((srv_name, mut acc)) = multiline_args.take() {
            acc.push(' ');
            acc.push_str(code);
            if acc.contains(']') {
                let entry = drafts.entry(srv_name).or_default();
                entry.args = parse_toml_string_array(&acc);
            } else {
                multiline_args = Some((srv_name, acc));
            }
            continue;
        }
        if code.starts_with('[') && code.ends_with(']') {
            let header = &code[1..code.len() - 1].trim();
            if let Some(rest) = header.strip_prefix("mcp_servers.") {
                current_server = parse_toml_section_name(rest);
            } else {
                current_server = None;
            }
            continue;
        }

        let Some((ref srv_name, is_env)) = current_server else {
            continue;
        };
        let Some((lhs, rhs)) = code.split_once('=') else {
            continue;
        };
        let key = unquote_toml_str(lhs);
        let val = rhs.trim();
        let entry = drafts.entry(srv_name.clone()).or_default();

        if is_env {
            entry.env_names.insert(key);
            continue;
        }
        match key.as_str() {
            "command" => entry.command = Some(unquote_toml_str(val)),
            "args" => {
                if val.starts_with('[') && !val.contains(']') {
                    multiline_args = Some((srv_name.clone(), val.to_string()));
                } else {
                    entry.args = parse_toml_string_array(val);
                }
            }
            "url" => entry.url = Some(unquote_toml_str(val)),
            "type" | "transport" => entry.transport = Some(unquote_toml_str(val)),
            "env" if val.starts_with('{') && val.ends_with('}') => {
                let inner = &val[1..val.len() - 1];
                for pair in inner.split(',') {
                    if let Some((ek, _)) = pair.split_once('=') {
                        let k = unquote_toml_str(ek);
                        if !k.is_empty() {
                            entry.env_names.insert(k);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    for (name, draft) in drafts {
        out.push(build_mcp_entry(
            name,
            path,
            draft.transport.as_deref(),
            draft.command.as_deref(),
            draft.url.as_deref(),
            draft.args,
            draft.env_names,
        ));
    }
}

fn collect_mcp_servers(
    targets: &[ConfigTarget],
    incomplete: &mut Vec<IncompleteItem>,
    coverage: &mut Vec<CoverageRow>,
) -> Vec<McpServerEntry> {
    let mut servers = Vec::new();
    let mut files_parsed = 0usize;
    let start_incomplete = incomplete.len();

    for t in targets {
        match t.kind {
            ConfigKind::McpJson => {
                if let Some(raw) = read_bounded_utf8("MCP configs", &t.path, incomplete) {
                    files_parsed += 1;
                    if let Err(err) = parse_mcp_json(&t.path, &raw, &mut servers) {
                        incomplete.push(IncompleteItem {
                            area: "MCP configs".to_string(),
                            path: t.path.to_string_lossy().into_owned(),
                            reason: err,
                        });
                    }
                }
            }
            ConfigKind::CodexToml => {
                if let Some(raw) = read_bounded_utf8("MCP configs", &t.path, incomplete) {
                    files_parsed += 1;
                    parse_codex_toml(&t.path, &raw, &mut servers);
                }
            }
            ConfigKind::EnvOrSecretOnly => {}
        }
    }

    let skipped = incomplete.len().saturating_sub(start_incomplete);
    if skipped > 0 {
        coverage.push(CoverageRow {
            area: "MCP server configs".to_string(),
            state: crate::report::CoverageState::Partial { skipped },
            detail: format!(
                "{} server(s) across {} config(s); {} issue(s)",
                servers.len(),
                files_parsed,
                skipped
            ),
        });
    } else {
        coverage.push(CoverageRow::checked(
            "MCP server configs",
            format!(
                "{} server(s) read across {} config(s)",
                servers.len(),
                files_parsed
            ),
        ));
    }

    servers
}

// ---------------------------------------------------------------------------
// 3. Secret Exposure Audit (strictly masked: ZERO raw characters kept)
// ---------------------------------------------------------------------------

fn detect_known_prefix(token: &str) -> Option<&'static str> {
    if token.starts_with("sk-ant-") && token.len() >= 16 {
        return Some("Anthropic API Key");
    }
    if (token.starts_with("sk-proj-") || token.starts_with("sk-svcacct-")) && token.len() >= 20 {
        return Some("OpenAI Project/Service API Key");
    }
    if token.starts_with("sk-") && token.len() >= 20 {
        return Some("OpenAI-style API Key");
    }
    if token.starts_with("AIza") && token.len() >= 30 {
        return Some("Google / Gemini API Key");
    }
    if (token.starts_with("ghp_")
        || token.starts_with("gho_")
        || token.starts_with("ghu_")
        || token.starts_with("ghs_")
        || token.starts_with("ghr_")
        || token.starts_with("github_pat_"))
        && token.len() >= 20
    {
        return Some("GitHub Access Token");
    }
    if (token.starts_with("xoxb-") || token.starts_with("xoxp-") || token.starts_with("xoxa-"))
        && token.len() >= 20
    {
        return Some("Slack Token");
    }
    if token.starts_with("gsk_") && token.len() >= 20 {
        return Some("Groq API Key");
    }
    if token.starts_with("AKIA")
        && token.len() == 20
        && token.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return Some("AWS Access Key ID");
    }
    None
}

fn is_placeholder_value(val: &str) -> bool {
    let t = val.trim();
    if t.is_empty() || t.len() < 12 {
        return true;
    }
    let lower = t.to_ascii_lowercase();
    if lower.starts_with("${")
        || lower.starts_with('$')
        || lower.starts_with('<')
        || lower.contains("your_")
        || lower.contains("example")
        || lower.contains("placeholder")
        || lower.contains("changeme")
        || t.chars().all(|c| c == '*')
        || t.chars().all(|c| c == 'x' || c == 'X')
    {
        return true;
    }
    false
}

fn is_secret_key_identifier(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    [
        "API_KEY",
        "APIKEY",
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "AUTH_KEY",
        "ACCESS_KEY",
    ]
    .iter()
    .any(|pat| upper.contains(pat))
        && !upper.ends_with("_URL")
        && !upper.ends_with("_PATH")
        && !upper.ends_with("_FILE")
        && !upper.ends_with("_NAME")
        && !upper.ends_with("_HOST")
}

fn extract_kv_on_line(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
        return None;
    }
    let trimmed = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();

    // `.env` or TOML assignment: KEY = "value" or KEY=value
    if let Some((lhs, rhs)) = trimmed.split_once('=') {
        let key = lhs.trim().trim_matches(['"', '\'']).to_string();
        let val = rhs
            .split(" #")
            .next()
            .unwrap_or(rhs)
            .trim()
            .trim_end_matches(',')
            .trim()
            .trim_matches(['"', '\''])
            .to_string();
        if !key.is_empty() {
            return Some((key, val));
        }
    }

    // JSON property: "KEY": "VALUE"
    if trimmed.starts_with('"') {
        if let Some((lhs, rhs)) = trimmed.split_once(':') {
            let key = lhs.trim().trim_matches('"').to_string();
            let val = rhs
                .trim()
                .trim_end_matches(',')
                .trim()
                .trim_matches(['"', '\''])
                .to_string();
            if !key.is_empty() {
                return Some((key, val));
            }
        }
    }
    None
}

fn shannon_entropy_ascii(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 256];
    for &b in s.as_bytes() {
        freq[b as usize] += 1;
    }
    let len = s.len() as f64;
    let mut ent = 0.0;
    for &c in &freq {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    ent
}

fn looks_like_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() == 36
        && bytes[8] == b'-'
        && bytes[13] == b'-'
        && bytes[18] == b'-'
        && bytes[23] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, &b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit())
}

fn is_generic_high_entropy_secret(tok: &str) -> bool {
    let t = tok.trim_matches(['"', '\'', ',', ';']);
    if t.len() < 24 || t.len() > 128 {
        return false;
    }
    if t.contains("://")
        || t.contains('\\')
        || t.contains('/')
        || t.contains('.')
        || looks_like_uuid(t)
        || is_placeholder_value(t)
        || !t.bytes().all(|b| b.is_ascii_graphic())
    {
        return false;
    }
    let classes = [
        t.bytes().any(|b| b.is_ascii_uppercase()),
        t.bytes().any(|b| b.is_ascii_lowercase()),
        t.bytes().any(|b| b.is_ascii_digit()),
        t.bytes().any(|b| !b.is_ascii_alphanumeric()),
    ]
    .into_iter()
    .filter(|&b| b)
    .count();
    classes >= 3 && shannon_entropy_ascii(t) >= 3.85
}

fn scan_text_for_secrets(path: &Path, text: &str, out: &mut Vec<SecretExposureFinding>) {
    let path_str = path.to_string_lossy().into_owned();
    let mut recorded_lines: HashSet<usize> = HashSet::new();

    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let kv = extract_kv_on_line(line);

        // 1. Token prefix scan (safe: only token class name is ever recorded)
        for raw_tok in line.split(|c: char| {
            c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '=' | '(' | ')' | '{' | '}')
        }) {
            if let Some(key_type) = detect_known_prefix(raw_tok) {
                if recorded_lines.insert(line_no) {
                    let var_name = kv.as_ref().map(|(k, _)| k.clone());
                    let var_desc = var_name
                        .as_deref()
                        .map(|k| format!(" in variable '{k}'"))
                        .unwrap_or_default();
                    out.push(SecretExposureFinding {
                        key_type: key_type.to_string(),
                        variable_name: var_name,
                        file_path: path_str.clone(),
                        line_number: Some(line_no),
                        status: "found, masked".to_string(),
                        evidence: Evidence::observed(format!(
                            "Observed {key_type}{var_desc} in {} line {} (value masked)",
                            path.display(),
                            line_no
                        )),
                    });
                }
                break;
            }
        }

        if recorded_lines.contains(&line_no) {
            continue;
        }

        // 2. Named secret key assignment with non-placeholder value
        if let Some((var_name, val)) = kv {
            if is_secret_key_identifier(&var_name) && !is_placeholder_value(&val) {
                recorded_lines.insert(line_no);
                let key_type = "Credential / Secret Env Assignment".to_string();
                out.push(SecretExposureFinding {
                    key_type: key_type.clone(),
                    variable_name: Some(var_name.clone()),
                    file_path: path_str.clone(),
                    line_number: Some(line_no),
                    status: "found, masked".to_string(),
                    evidence: Evidence::observed(format!(
                        "Observed secret-like variable '{var_name}' in {} line {} (found, masked)",
                        path.display(),
                        line_no
                    )),
                });
            } else if is_generic_high_entropy_secret(&val) {
                recorded_lines.insert(line_no);
                out.push(SecretExposureFinding {
                    key_type: "High-entropy credential / token".to_string(),
                    variable_name: Some(var_name.clone()),
                    file_path: path_str.clone(),
                    line_number: Some(line_no),
                    status: "found, masked".to_string(),
                    evidence: Evidence::observed(format!(
                        "Observed high-entropy credential in '{var_name}' at {} line {} (found, masked)",
                        path.display(),
                        line_no
                    )),
                });
            }
        }
    }
}

fn collect_secret_exposures(
    config: &AgentScanConfig,
    targets: &[ConfigTarget],
    incomplete: &mut Vec<IncompleteItem>,
    coverage: &mut Vec<CoverageRow>,
) -> Vec<SecretExposureFinding> {
    let mut findings = Vec::new();
    let mut checked_files = 0usize;
    let start_incomplete = incomplete.len();

    for t in targets {
        if let Some(raw) = read_bounded_utf8("Secret exposure audit", &t.path, incomplete) {
            checked_files += 1;
            scan_text_for_secrets(&t.path, &raw, &mut findings);
        }
    }

    let skipped = incomplete.len().saturating_sub(start_incomplete);
    if config.workspace_dir.is_none() {
        coverage.push(CoverageRow {
            area: "Secret exposure audit".to_string(),
            state: crate::report::CoverageState::Partial { skipped },
            detail: format!(
                "{} file(s) checked, {} finding(s) masked; workspace .env not checked (no folder chosen)",
                checked_files,
                findings.len()
            ),
        });
    } else if skipped > 0 {
        coverage.push(CoverageRow {
            area: "Secret exposure audit".to_string(),
            state: crate::report::CoverageState::Partial { skipped },
            detail: format!(
                "{} file(s) checked, {} masked exposure(s); {} skipped/unreadable",
                checked_files,
                findings.len(),
                skipped
            ),
        });
    } else {
        coverage.push(CoverageRow::checked(
            "Secret exposure audit",
            format!(
                "{} file(s) audited; {} masked exposure(s)",
                checked_files,
                findings.len()
            ),
        ));
    }

    findings
}

// ---------------------------------------------------------------------------
// 4. Editor AI Extension Manifests (read-only package.json metadata)
// ---------------------------------------------------------------------------

fn editor_label_from_root(root: &Path) -> &'static str {
    let s = norm_key(root);
    if s.contains(".cursor") {
        "Cursor"
    } else if s.contains(".antigravity") {
        "Antigravity"
    } else if s.contains(".windsurf") {
        "Windsurf"
    } else {
        "VS Code"
    }
}

fn is_known_ai_extension(ext_id: &str) -> bool {
    let lower = ext_id.to_ascii_lowercase();
    [
        "github.copilot",
        "continue.continue",
        "saoudrizwan.claude-dev",
        "rooveterinaryinc.roo-cline",
        "kilocode.kilo-code",
        "anthropic.claude-code",
        "codeium.",
        "tabnine.",
        "amazonwebservices.amazon-q",
        "sourcegraph.cody",
        "supermaven.",
        "openai.chatgpt",
        "cline.",
    ]
    .iter()
    .any(|prefix| lower.starts_with(prefix))
}

fn collect_editor_extensions(
    config: &AgentScanConfig,
    incomplete: &mut Vec<IncompleteItem>,
    coverage: &mut Vec<CoverageRow>,
) -> Vec<EditorExtensionEntry> {
    if config.extension_roots.is_empty() {
        coverage.push(CoverageRow::not_checked(
            "Editor AI extensions",
            "No extension directories configured",
        ));
        return Vec::new();
    }

    let mut entries = Vec::new();
    let mut roots_present = 0usize;
    let start_incomplete = incomplete.len();

    for root in &config.extension_roots {
        let Ok(root_md) = fs::symlink_metadata(root) else {
            continue;
        };
        if fsx::is_reparse_point(&root_md) || !root_md.is_dir() {
            continue;
        }
        roots_present += 1;
        let editor = editor_label_from_root(root);

        let Ok(rd) = fs::read_dir(root) else {
            incomplete.push(IncompleteItem {
                area: "Editor AI extensions".to_string(),
                path: root.to_string_lossy().into_owned(),
                reason: "Extension directory unreadable".to_string(),
            });
            continue;
        };

        for (seen_in_root, ent) in rd.flatten().enumerate() {
            if seen_in_root >= MAX_EXTENSIONS_PER_ROOT {
                incomplete.push(IncompleteItem {
                    area: "Editor AI extensions".to_string(),
                    path: root.to_string_lossy().into_owned(),
                    reason: format!(
                        "Extension enumeration capped at {MAX_EXTENSIONS_PER_ROOT} entries"
                    ),
                });
                break;
            }
            let ext_dir = ent.path();
            let Ok(emd) = fs::symlink_metadata(&ext_dir) else {
                continue;
            };
            if fsx::is_reparse_point(&emd) || !emd.is_dir() {
                continue;
            }
            let manifest = ext_dir.join("package.json");
            let Some(raw) = read_bounded_utf8("Editor AI extensions", &manifest, incomplete) else {
                continue;
            };
            let Ok(val) = serde_json::from_str::<Value>(&raw) else {
                incomplete.push(IncompleteItem {
                    area: "Editor AI extensions".to_string(),
                    path: manifest.to_string_lossy().into_owned(),
                    reason: "Malformed extension manifest JSON".to_string(),
                });
                continue;
            };

            let publisher = val
                .get("publisher")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let name = val.get("name").and_then(Value::as_str).unwrap_or("").trim();
            let full_id = if !publisher.is_empty() && !name.is_empty() {
                format!("{publisher}.{name}")
            } else {
                ent.file_name().to_string_lossy().into_owned()
            };

            if !is_known_ai_extension(&full_id) {
                continue;
            }

            let display_name = val
                .get("displayName")
                .and_then(Value::as_str)
                .filter(|s| !s.starts_with('%') && !s.trim().is_empty())
                .unwrap_or(if name.is_empty() { &full_id } else { name })
                .to_string();
            let version = val
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();

            entries.push(EditorExtensionEntry {
                editor: editor.to_string(),
                extension_id: full_id.clone(),
                display_name,
                publisher: publisher.to_string(),
                version: version.clone(),
                manifest_path: manifest.to_string_lossy().into_owned(),
                evidence: Evidence::observed(format!(
                    "Observed {editor} extension manifest {full_id} v{version} at {}",
                    manifest.display()
                )),
            });
        }
    }

    let skipped = incomplete.len().saturating_sub(start_incomplete);
    if skipped > 0 {
        coverage.push(CoverageRow {
            area: "Editor AI extensions".to_string(),
            state: crate::report::CoverageState::Partial { skipped },
            detail: format!(
                "{} AI extension(s) across {} editor root(s); {} issue(s)",
                entries.len(),
                roots_present,
                skipped
            ),
        });
    } else {
        coverage.push(CoverageRow::checked(
            "Editor AI extensions",
            format!(
                "{} AI extension(s) found across {} editor root(s)",
                entries.len(),
                roots_present
            ),
        ));
    }

    entries
}

// ---------------------------------------------------------------------------
// 5. Agent-Related Persistence Hooks
// ---------------------------------------------------------------------------

const AGENT_PERSISTENCE_TOKENS: [(&str, &str); 13] = [
    ("opencode", "OpenCode"),
    ("codex", "Codex CLI"),
    ("claude", "Claude Code"),
    ("aider", "Aider"),
    ("ollama", "Ollama"),
    ("cursor", "Cursor"),
    ("cline", "Cline"),
    ("continue", "Continue"),
    ("gemini", "Gemini CLI"),
    ("copilot", "GitHub Copilot"),
    ("antigravity", "Antigravity"),
    ("windsurf", "Windsurf"),
    ("mcp", "MCP Server"),
];

fn match_agent_persistence_token(entry: &PersistenceEntry) -> Option<&'static str> {
    let hay = format!("{} {} {}", entry.name, entry.command, entry.location).to_ascii_lowercase();
    for (token, label) in AGENT_PERSISTENCE_TOKENS {
        if hay.contains(token) {
            return Some(label);
        }
    }
    None
}

fn collect_agent_persistence(
    persistence_checked: bool,
    entries: &[PersistenceEntry],
    coverage: &mut Vec<CoverageRow>,
) -> Vec<AgentPersistenceHook> {
    if !persistence_checked {
        coverage.push(CoverageRow::not_checked(
            "Agent persistence hooks",
            "Persistence scan was not executed for this inventory",
        ));
        return Vec::new();
    }

    let mut out = Vec::new();
    for e in entries {
        if let Some(matched) = match_agent_persistence_token(e) {
            let masked_cmd = mask_command_line(&e.command);
            out.push(AgentPersistenceHook {
                name: e.name.clone(),
                source: e.source.tag().to_string(),
                location: e.location.clone(),
                command: masked_cmd.clone(),
                matched_agent: matched.to_string(),
                evidence: Evidence::observed(format!(
                    "Observed {} entry '{}' at {} referencing '{}' ({})",
                    e.source, e.name, e.location, matched, masked_cmd
                )),
            });
        }
    }

    coverage.push(CoverageRow::checked(
        "Agent persistence hooks",
        format!(
            "{} agent-related entry/entries among {} persistence item(s)",
            out.len(),
            entries.len()
        ),
    ));

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::EvidenceLevel;
    use crate::model::PersistenceSource;
    use tempfile::tempdir;

    #[test]
    fn empty_machine_returns_complete_zero_findings() {
        let root = tempdir().unwrap();
        let cfg = AgentScanConfig {
            home_dir: Some(root.path().join("home")),
            appdata_dir: Some(root.path().join("appdata")),
            localappdata_dir: Some(root.path().join("local")),
            workspace_dir: Some(root.path().join("empty_ws")),
            extension_roots: vec![root.path().join("ext")],
            persistence_checked: true,
        };
        fs::create_dir_all(cfg.workspace_dir.as_ref().unwrap()).unwrap();

        let report = scan_agent_inventory(&cfg, &[]);
        assert!(report.installed_folders.is_empty());
        assert!(report.mcp_servers.is_empty());
        assert!(report.secret_exposures.is_empty());
        assert!(report.editor_extensions.is_empty());
        assert!(report.persistence_hooks.is_empty());
        assert!(report.incomplete_items.is_empty());
        assert_eq!(report.coverage.len(), 5);
    }

    #[test]
    fn fixtures_cover_mcp_formats_secrets_extensions_malformed_and_oversized() {
        let root = tempdir().unwrap();
        let home = root.path().join("home");
        let appdata = root.path().join("appdata");
        let ws = root.path().join("ws");
        let ext_root = home.join(".vscode").join("extensions");

        fs::create_dir_all(home.join(".codex").join("sessions")).unwrap();
        fs::create_dir_all(home.join(".cursor")).unwrap();
        fs::create_dir_all(appdata.join("Claude")).unwrap();
        fs::create_dir_all(ws.join(".vscode")).unwrap();
        fs::create_dir_all(ext_root.join("github.copilot-1.2.3")).unwrap();

        // History file MUST NOT be leaked or read into secrets/findings
        let history_secret = "sk-ant-api03-HIST0RY_NEVER_READ_THIS_VALUE_123456";
        fs::write(
            home.join(".codex/sessions/chat.jsonl"),
            format!("{{\"msg\":\"{history_secret}\"}}\n"),
        )
        .unwrap();

        // Claude desktop valid JSON + secret env + args filesystem root + remote URL
        let raw_claude_key = "sk-proj-TestRealLookingOpenAiSecretValueABCDEF123456";
        fs::write(
            appdata.join("Claude/claude_desktop_config.json"),
            format!(
                r#"{{
  "mcpServers": {{
    "filesystem": {{
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "C:\\Users\\demo\\src", "--api-key", "short_unprefixed_secret_99"],
      "env": {{
        "OPENAI_API_KEY": "{raw_claude_key}"
      }}
    }}
  }}
}}"#
            ),
        )
        .unwrap();

        // Codex TOML valid MCP
        fs::write(
            home.join(".codex/config.toml"),
            r#"
[mcp_servers.remote_docs]
url = "https://mcp.example.com/sse?token=super_secret_query_tok_987654"
type = "sse"

[mcp_servers.remote_docs.env]
DOC_TOKEN = "ghp_ExampleGitHubPatTokenValue1234567890"
"#,
        )
        .unwrap();

        // Malformed JSON -> must surface in incomplete_items
        fs::write(home.join(".cursor/mcp.json"), "{ broken json !!!").unwrap();

        // Workspace .env with multiple provider tokens & generic var
        let raw_anthropic = "sk-ant-api03-TestAnthropicValueXYZ1234567890";
        let raw_aws = "AKIAIOSFODNN7EXAMPLE";
        fs::write(
            ws.join(".env"),
            format!(
                "ANTHROPIC_API_KEY={raw_anthropic}\nAWS_KEY={raw_aws}\nCUSTOM_AGENT_SECRET=\"very_secret_custom_value_999\"\n"
            ),
        )
        .unwrap();

        // Oversized workspace .env.large -> must be skipped & recorded INCOMPLETE
        let oversized = vec![b'A'; (MAX_CONFIG_BYTES as usize) + 64];
        fs::write(ws.join("big.env"), oversized).unwrap();

        // Editor AI extension manifest
        fs::write(
            ext_root.join("github.copilot-1.2.3/package.json"),
            r#"{"name":"copilot","publisher":"github","displayName":"GitHub Copilot","version":"1.2.3"}"#,
        )
        .unwrap();

        let persistence = vec![PersistenceEntry::new(
            PersistenceSource::StartupFolder,
            "OpenCodeDaemon".to_string(),
            r#"C:\Users\demo\AppData\Local\opencode\opencode.exe --api-key sk-secret1234567890"#,
            r"C:\Startup\opencode.lnk",
        )];

        let cfg = AgentScanConfig {
            home_dir: Some(home.clone()),
            appdata_dir: Some(appdata),
            localappdata_dir: None,
            workspace_dir: Some(ws),
            extension_roots: vec![ext_root],
            persistence_checked: true,
        };

        let report = scan_agent_inventory(&cfg, &persistence);
        let serialized = serde_json::to_string(&report).unwrap();

        // Strict zero-secret-leak assertion across the ENTIRE serialized report!
        assert!(!serialized.contains(raw_claude_key));
        assert!(!serialized.contains(raw_anthropic));
        assert!(!serialized.contains(raw_aws));
        assert!(!serialized.contains("very_secret_custom_value_999"));
        assert!(!serialized.contains("super_secret_query_tok_987654"));
        assert!(!serialized.contains("ghp_ExampleGitHubPatTokenValue1234567890"));
        assert!(!serialized.contains(history_secret));
        assert!(!serialized.contains("short_unprefixed_secret_99"));

        // Installed folders detected
        assert!(report
            .installed_folders
            .iter()
            .any(|f| f.agent_id == "codex"));

        // MCP servers parsed (both JSON + TOML) with env var KEYS only and factual traits
        let fs_srv = report
            .mcp_servers
            .iter()
            .find(|s| s.name == "filesystem")
            .unwrap();
        assert_eq!(fs_srv.transport, "stdio");
        assert_eq!(fs_srv.env_var_names, vec!["OPENAI_API_KEY".to_string()]);
        assert!(fs_srv
            .observed_facts
            .iter()
            .any(|f| f.contains("Launcher: npx")));
        assert!(fs_srv
            .observed_facts
            .iter()
            .any(|f| f.contains("filesystem path on drive C:\\")));
        assert_eq!(fs_srv.evidence.level(), EvidenceLevel::Observed);

        let remote_srv = report
            .mcp_servers
            .iter()
            .find(|s| s.name == "remote_docs")
            .unwrap();
        assert_eq!(remote_srv.transport, "sse");
        assert_eq!(remote_srv.command, "https://mcp.example.com");

        // Secret exposures marked "found, masked"
        assert!(report.secret_exposures.len() >= 4);
        assert!(report
            .secret_exposures
            .iter()
            .all(|s| s.status == "found, masked"));

        // Malformed JSON and oversized .env both reported honestly as incomplete
        assert!(report
            .incomplete_items
            .iter()
            .any(|i| i.path.ends_with("mcp.json") && i.reason.contains("Malformed")));
        assert!(report
            .incomplete_items
            .iter()
            .any(|i| i.path.ends_with("big.env") && i.reason.contains("oversized")));

        // Editor extension captured
        assert_eq!(report.editor_extensions.len(), 1);
        assert_eq!(report.editor_extensions[0].extension_id, "github.copilot");

        // Persistence hook captured and masked
        assert_eq!(report.persistence_hooks.len(), 1);
        assert!(!report.persistence_hooks[0]
            .command
            .contains("sk-secret1234567890"));
        assert!(report.persistence_hooks[0].command.contains("***"));
    }

    #[test]
    fn checked_in_testing_fixtures_audit_cleanly_without_secret_leaks() {
        let fixtures_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root")
            .join("testing")
            .join("formats")
            .join("agent-inventory-fixtures");
        assert!(
            fixtures_root.is_dir(),
            "missing fixture root: {}",
            fixtures_root.display()
        );

        // 1. Clean workspace fixture yields zero findings and zero incomplete items
        let clean_cfg = AgentScanConfig {
            home_dir: None,
            appdata_dir: None,
            localappdata_dir: None,
            workspace_dir: Some(fixtures_root.join("clean-workspace")),
            extension_roots: Vec::new(),
            persistence_checked: false,
        };
        let clean_report = scan_agent_inventory(&clean_cfg, &[]);
        assert!(clean_report.mcp_servers.is_empty());
        assert!(clean_report.secret_exposures.is_empty());
        assert!(clean_report.incomplete_items.is_empty());

        // 2. Populated synthetic workspace + home + extensions fixture
        let pop_cfg = AgentScanConfig {
            home_dir: Some(fixtures_root.join("synthetic-home")),
            appdata_dir: None,
            localappdata_dir: None,
            workspace_dir: Some(fixtures_root.join("synthetic-ws")),
            extension_roots: vec![fixtures_root.join("synthetic-extensions")],
            persistence_checked: true,
        };
        let report = scan_agent_inventory(&pop_cfg, &[]);
        let json = serde_json::to_string(&report).unwrap();

        // Synthetic secret value MUST NEVER appear anywhere in serialized output
        assert!(!json.contains("fixture_nonreal_token_value_alpha_001"));

        // Placeholder value skipped; real synthetic token marked "found, masked"
        assert!(report
            .secret_exposures
            .iter()
            .all(|s| s.status == "found, masked"));
        assert!(report
            .secret_exposures
            .iter()
            .any(|s| s.variable_name.as_deref() == Some("SYNTHETIC_AGENT_TOKEN")));
        assert!(!report
            .secret_exposures
            .iter()
            .any(|s| s.variable_name.as_deref() == Some("PLACEHOLDER_KEY")));

        // OpenCode array command, Claude/Cursor JSON, and Codex TOML all parsed
        assert!(report
            .mcp_servers
            .iter()
            .any(|s| s.name == "opencode-local" && s.command.contains("node")));
        assert!(report
            .mcp_servers
            .iter()
            .any(|s| s.name == "synthetic-mcp-fs"
                && s.env_var_names.contains(&"MCP_TOKEN".to_string())));
        assert!(report
            .mcp_servers
            .iter()
            .any(|s| s.name == "synthetic-sse" && s.transport == "sse"));
        assert!(
            report
                .mcp_servers
                .iter()
                .any(|s| s.name == "codex_helper"
                    && s.env_var_names == vec!["CODEX_MODE".to_string()])
        );

        // Malformed .vscode/mcp.json surfaced honestly as INCOMPLETE
        assert!(report
            .incomplete_items
            .iter()
            .any(|i| i.path.contains(".vscode") && i.reason.contains("Malformed")));

        // Only AI extensions included; benign.theme skipped
        assert_eq!(report.editor_extensions.len(), 1);
        assert_eq!(
            report.editor_extensions[0].extension_id,
            "anthropic.claude-code"
        );
    }

    #[test]
    fn multiline_toml_quoted_hash_and_high_entropy_secrets_handled_cleanly() {
        let dir = tempdir().unwrap();
        let toml_path = dir.path().join("config.toml");
        let toml_raw = r#"
[mcp_servers."my.dotted.server"]
command = "npx"
args = [
  "-y",
  "@acme/mcp-tool"
]
url = "https://mcp.example.com/sse#v2"

[mcp_servers."my.dotted.server".env]
ACME_MODE = "strict"
"#;
        let mut servers = Vec::new();
        parse_codex_toml(&toml_path, toml_raw, &mut servers);
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].name, "my.dotted.server");
        assert_eq!(servers[0].args, vec!["-y", "@acme/mcp-tool"]);
        assert!(servers[0]
            .observed_facts
            .iter()
            .any(|f| f.contains("https://mcp.example.com")));
        assert_eq!(servers[0].env_var_names, vec!["ACME_MODE"]);

        let env_path = dir.path().join(".env");
        let high_ent = "mK9pQ2vR8zL4tW7nB5xY3cF1jD6hG0aS";
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        let path_val = r"C:\Users\demo\Workspace\some_really_long_folder_name\project";
        let mut findings = Vec::new();
        let text =
            format!("APP_CONFIG_VALUE={high_ent}\nREQUEST_ID={uuid}\nWORKSPACE_DIR={path_val}\n");
        scan_text_for_secrets(&env_path, &text, &mut findings);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].variable_name.as_deref(),
            Some("APP_CONFIG_VALUE")
        );
        assert_eq!(findings[0].status, "found, masked");
        let serialized = serde_json::to_string(&findings).unwrap();
        assert!(!serialized.contains(high_ent));
    }
}
