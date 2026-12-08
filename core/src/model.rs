use std::fmt;

use serde::{Deserialize, Serialize};

use crate::evidence::Evidence;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PersistenceSource {
    RegistryRun,
    StartupFolder,
    ScheduledTask,
    WindowsService,
    WmiSubscription,
    IfeoDebugger,
    AppInitDlls,
    ComHijack,
    FileHeuristic,
}

impl PersistenceSource {
    pub fn tag(&self) -> &'static str {
        match self {
            Self::RegistryRun => "registry-run",
            Self::StartupFolder => "startup-folder",
            Self::ScheduledTask => "scheduled-task",
            Self::WindowsService => "windows-service",
            Self::WmiSubscription => "wmi-subscription",
            Self::IfeoDebugger => "ifeo-debugger",
            Self::AppInitDlls => "appinit-dlls",
            Self::ComHijack => "com-hijack",
            Self::FileHeuristic => "file-heuristic",
        }
    }

    /// True only for sources whose `location` is a regular file that
    /// move-based quarantine can safely relocate with an exact undo.
    /// Registry keys, service records, WMI objects and COM registrations
    /// are NEVER auto-remediated — they get manual, backed-up instructions.
    pub fn is_file_backed(&self) -> bool {
        match self {
            Self::StartupFolder | Self::ScheduledTask | Self::FileHeuristic => true,
            Self::RegistryRun
            | Self::WindowsService
            | Self::WmiSubscription
            | Self::IfeoDebugger
            | Self::AppInitDlls
            | Self::ComHijack => false,
        }
    }
}

impl fmt::Display for PersistenceSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.tag())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceEntry {
    pub id: String,
    pub source: PersistenceSource,
    pub name: String,
    pub command: String,
    pub location: String,
    /// Extra command-line material the scorer must see but the stable
    /// identity must not: scheduled-task `Arguments` (and second+ actions).
    /// The `id` hash covers `source + name + command` only, so adding this
    /// field never churns existing baseline/quarantine identities, and
    /// `#[serde(default)]` keeps old baselines readable. Detection Engines
    /// v1 stored task arguments in entry details only — the sneaky-PowerShell
    /// heuristic never saw an encoded argument. This field closes that gap.
    #[serde(default)]
    pub arguments: Option<String>,
}

impl PersistenceEntry {
    pub fn new(
        source: PersistenceSource,
        name: impl Into<String>,
        command: impl Into<String>,
        location: impl Into<String>,
    ) -> Self {
        let name = name.into();
        let command = command.into();
        let id = make_id(&source, &name, &command);
        Self {
            id,
            source,
            name,
            command,
            location: location.into(),
            arguments: None,
        }
    }

    /// Attach scorer-visible argument material without touching the stable
    /// identity. Empty/whitespace arguments collapse to `None`.
    pub fn with_arguments(mut self, arguments: Option<String>) -> Self {
        let trimmed = arguments
            .as_deref()
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .map(str::to_owned);
        self.arguments = trimmed;
        self
    }

    /// The full command-line text the scorer should reason about: the stable
    /// `command` plus any attached argument material. Pure; used by risk and
    /// by callers that want one honest string.
    pub fn scorer_command(&self) -> String {
        match self.arguments.as_deref() {
            Some(args) if !args.trim().is_empty() => format!("{} {}", self.command, args),
            _ => self.command.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RiskLevel {
    Safe,
    Suspicious,
    HighRisk,
}

impl fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Safe => "SAFE      ",
            Self::Suspicious => "SUSPICIOUS",
            Self::HighRisk => "HIGH-RISK ",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoredEntry {
    pub entry: PersistenceEntry,
    pub score: i32,
    pub risk: RiskLevel,
    /// What backs this finding — every item built through the explicit
    /// `Evidence` constructors. Scorer-produced items are `Observed` with a
    /// detail stating WHAT was witnessed (path token, signature verdict,
    /// hash hit). The `+30 `/-40 ` numeric prefix convention is kept in the
    /// detail for score transparency; frontends strip it for chips.
    pub evidence: Vec<Evidence>,
    /// MITRE ATT&CK technique for the finding's source — the single source
    /// of truth (see `attack::technique_for_source`). Empty when the source
    /// has no mapping. Frontends must prefer these fields over any local
    /// copy of the mapping.
    pub attack: AttackInfo,
}

/// MITRE ATT&CK reference attached to a scored finding (owned strings so
/// the struct stays serializable; values come from `attack::TECHNIQUE_*`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackInfo {
    pub id: String,
    pub name: String,
}

impl AttackInfo {
    pub fn none() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
        }
    }
}

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
const SEPARATOR: u8 = 0x1f;

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

pub fn make_id(source: &PersistenceSource, name: &str, command: &str) -> String {
    let mut material = Vec::with_capacity(name.len() + command.len() + 24);
    material.extend_from_slice(source.tag().as_bytes());
    material.push(SEPARATOR);
    material.extend_from_slice(name.as_bytes());
    material.push(SEPARATOR);
    material.extend_from_slice(command.as_bytes());
    format!("{:016x}", fnv1a(&material))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_is_stable_and_hex() {
        let a = make_id(
            &PersistenceSource::StartupFolder,
            "update.bat",
            "C:\\Temp\\update.bat",
        );
        let b = make_id(
            &PersistenceSource::StartupFolder,
            "update.bat",
            "C:\\Temp\\update.bat",
        );
        assert_eq!(a, b);
        assert_eq!(a.len(), 16);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn id_changes_when_any_field_changes() {
        let base = make_id(&PersistenceSource::StartupFolder, "x", "y");
        assert_ne!(base, make_id(&PersistenceSource::ScheduledTask, "x", "y"));
        assert_ne!(base, make_id(&PersistenceSource::StartupFolder, "z", "y"));
        assert_ne!(base, make_id(&PersistenceSource::StartupFolder, "x", "z"));
    }

    #[test]
    fn constructor_sets_matching_id() {
        let entry = PersistenceEntry::new(
            PersistenceSource::RegistryRun,
            "Sidecar",
            "C:\\sidecar.exe",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        );
        assert_eq!(
            entry.id,
            make_id(
                &PersistenceSource::RegistryRun,
                "Sidecar",
                "C:\\sidecar.exe"
            )
        );
    }
}
