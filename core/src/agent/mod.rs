//! AI coding-agent visibility, flight recorder, change radar and case files.
//!
//! * [`detection`] recognises supported agent processes and local model servers.
//! * [`session`] tracks process hierarchies, orphan state, and graceful termination.
//! * [`recorder`] records metadata-only workspace changes during an
//!   explicitly started session.
//! * [`windows`] compares the persistence evidence C.U.R.E already collects.
//! * [`casefile`] builds privacy-safe shareable summaries (JSON, HTML, Markdown).
//!
//! The separation is deliberate: a running process is not activity, an
//! observed file change is not attribution, and a new startup entry is not
//! malware.

pub mod casefile;
pub mod detection;
pub mod inventory;
pub mod recorder;
pub mod session;
pub mod windows;

pub use casefile::AgentCaseFile;
pub use detection::{
    enumerate_agent_processes, mask_command_line, AgentCategory, AgentKind, DetectedAgentProcess,
    ExecutableIdentity,
};
pub use inventory::{
    scan_agent_inventory, AgentInventoryReport, AgentPersistenceHook, AgentScanConfig,
    EditorExtensionEntry, IncompleteItem, InstalledAgentFolder, McpServerEntry,
    SecretExposureFinding,
};
pub use recorder::{
    capture_workspace, now_unix, ChangeKind, EvidenceConfidence, FlightCoverage, FlightEvent,
    FlightSession, ObservationSource, WorkspaceSnapshot,
};
pub use session::{
    end_agent_process_single, end_agent_process_tree, inspect_agent_sessions,
    process_exit_confirmed, process_has_windows, request_graceful_shutdown, AgentSessionDetail,
    SessionProcessState,
};
pub use windows::{
    compare as compare_windows, load as load_windows_snapshot, save as save_windows_snapshot,
    WindowsChangeItem, WindowsChangeStatus, WindowsChanges, WindowsSnapshot,
};
