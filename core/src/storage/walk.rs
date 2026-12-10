//! The directory walker.
//!
//! Every traversal in this engine goes through here so that the safety
//! properties hold in exactly one place and are testable in isolation:
//!
//! * **links are never followed** — a reparse point is recorded and skipped,
//!   so a junction cannot walk the walker out of the authorised root, and a
//!   self-referential link cannot make it loop;
//! * **unreadable entries never abort a scan** — they are counted, reported
//!   as partial, and the walk continues;
//! * **the walk is cancellable** at any entry boundary, and says so;
//! * **bounds are explicit** — depth, entry count and wall-clock, so a
//!   pathological tree degrades into a reported limit instead of a hang.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use super::fsx;
use super::tiers::{self, TierContext};
use super::types::{FileRecord, FolderRecord, SafetyTier, ScanFailure, ScanProgress, StorageClass};

/// Hard limits. A scan that hits one reports the limit instead of pretending
/// to have finished.
#[derive(Debug, Clone)]
pub struct WalkLimits {
    pub max_depth: usize,
    pub max_entries: u64,
    pub max_duration_ms: u64,
    /// Files smaller than this are counted but not itemised. Keeps a temp
    /// directory from producing a million rows for a few megabytes.
    pub min_item_size: u64,
    /// A download that has not been modified for this many days is labelled
    /// as an old download. Age is a label, never a verdict.
    pub idle_days: u64,
    /// A temporary or cached file modified more recently than this is not
    /// treated as a regenerable leftover: it is probably in use.
    pub recent_file_seconds: u64,
}

impl Default for WalkLimits {
    fn default() -> Self {
        WalkLimits {
            max_depth: 64,
            max_entries: 4_000_000,
            max_duration_ms: 120_000,
            min_item_size: 0,
            idle_days: 30,
            recent_file_seconds: 3600,
        }
    }
}

/// Why a walk stopped early, when it did.
#[derive(Debug, Clone, Default)]
pub struct WalkOutcome {
    pub cancelled: bool,
    pub hit_depth_limit: bool,
    pub hit_entry_limit: bool,
    pub hit_time_limit: bool,
    pub reparse_points_skipped: u64,
    pub permission_denied_dirs: u64,
    pub permission_denied_files: u64,
    pub locked_or_vanished: u64,
}

impl WalkOutcome {
    pub fn limited(&self) -> bool {
        self.hit_depth_limit || self.hit_entry_limit || self.hit_time_limit
    }

    pub fn limit_reason(&self) -> Option<&'static str> {
        if self.hit_time_limit {
            Some("time limit reached")
        } else if self.hit_entry_limit {
            Some("entry limit reached")
        } else if self.hit_depth_limit {
            Some("directory depth limit reached")
        } else {
            None
        }
    }
}

/// Per-root counters, merged into the scan coverage afterwards.
#[derive(Debug, Clone, Default)]
pub struct RootStats {
    pub files_seen: u64,
    pub dirs_seen: u64,
    pub bytes_logical: u64,
    pub bytes_allocated: u64,
    pub failures: Vec<ScanFailure>,
    /// Links deliberately not followed. Not a failure.
    pub skipped_links: Vec<ScanFailure>,
    pub outcome: WalkOutcome,
}

/// Sink for walker output.
pub struct WalkSink {
    pub files: Vec<FileRecord>,
    pub folders: Vec<FolderRecord>,
}

impl WalkSink {
    pub fn new() -> WalkSink {
        WalkSink {
            files: Vec::new(),
            folders: Vec::new(),
        }
    }
}

impl Default for WalkSink {
    fn default() -> Self {
        WalkSink::new()
    }
}

/// Live progress callback. Invoked at most a few hundred times a second.
pub type ProgressFn<'a> = &'a mut dyn FnMut(ScanProgress);

/// Everything one walk needs. Grouped so the call site cannot get the
/// arguments in the wrong order — a mis-ordered safety argument here would be
/// invisible and load-bearing.
#[derive(Debug, Clone, Copy)]
pub struct WalkRequest<'a> {
    pub root: &'a Path,
    pub class: StorageClass,
    pub ctx: &'a TierContext,
    pub limits: &'a WalkLimits,
    pub cancel: &'a Arc<AtomicBool>,
    pub scan_id: &'a str,
    pub root_label: &'a str,
}

/// Check if a directory is a protected Windows OS or system root container that must never be entered.
pub fn is_skipped_system_dir(path: &Path, root: &Path) -> bool {
    if path == root {
        return false;
    }
    let s = path.to_string_lossy();
    let lower = s.to_ascii_lowercase().replace('/', "\\");
    let trimmed = lower.trim_end_matches('\\');

    // Windows OS, System binaries, and drive-root system containers
    if trimmed.ends_with(r"\windows")
        || trimmed.ends_with(r"\program files")
        || trimmed.ends_with(r"\program files (x86)")
        || trimmed.ends_with(r"\system volume information")
        || trimmed.ends_with(r"\$recycle.bin")
        || trimmed.ends_with(r"\perflogs")
        || trimmed.ends_with(r"\recovery")
        || trimmed.ends_with(r"\msocache")
    {
        return true;
    }

    // Heavy deep recursive loops: UWP virtualized LocalCache and git object databases
    trimmed.ends_with(r"\.git\objects")
        || (trimmed.contains(r"\appdata\local\packages") && trimmed.contains(r"\localcache"))
}

/// Walk one root and append its files and folder aggregates to `sink`.
///
/// `class` is the provenance assigned to every file found under `root`.
/// Roots are already class-specific (the catalogue hands over resolved cache
/// directories, not `AppData`), so inheritance is the correct rule.
pub fn walk_root(req: WalkRequest<'_>, sink: &mut WalkSink, progress: ProgressFn<'_>) -> RootStats {
    let WalkRequest {
        root,
        class,
        ctx,
        limits,
        cancel,
        scan_id,
        root_label,
    } = req;
    let mut stats = RootStats::default();
    let started = Instant::now();
    /* One clock reading for the whole root, so every file in it is judged
    against the same moment. */
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut entries_seen: u64 = 0;
    let mut last_emit = Instant::now();

    // Identity set of directories already entered, so a hardlink-free tree
    // that somehow re-presents the same directory is only visited once.
    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();

    // Explicit stack: recursion on a deep tree would blow the real stack.
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];

    while let Some((dir, depth)) = stack.pop() {
        if is_skipped_system_dir(&dir, root) {
            continue;
        }
        if cancel.load(Ordering::Relaxed) {
            stats.outcome.cancelled = true;
            break;
        }
        if started.elapsed().as_millis() as u64 > limits.max_duration_ms {
            stats.outcome.hit_time_limit = true;
            break;
        }
        if entries_seen > limits.max_entries {
            stats.outcome.hit_entry_limit = true;
            break;
        }

        let readers = match std::fs::read_dir(&dir) {
            Ok(r) => r,
            Err(e) => {
                let denied = e.kind() == std::io::ErrorKind::PermissionDenied;
                if denied {
                    stats.outcome.permission_denied_dirs += 1;
                }
                stats.failures.push(ScanFailure {
                    path: dir.clone(),
                    reason: describe_io(&e),
                    is_permission: denied,
                });
                continue;
            }
        };

        if !visited_dirs.insert(dir.clone()) {
            continue;
        }
        stats.dirs_seen += 1;

        let mut subtree_files: u64 = 0;
        let mut subtree_logical: u64 = 0;
        let mut subtree_allocated: u64 = 0;
        let mut subtree_dirs: u64 = 0;
        let mut subtree_incomplete = false;

        for entry in readers {
            if cancel.load(Ordering::Relaxed) {
                stats.outcome.cancelled = true;
                break;
            }
            entries_seen += 1;
            if entries_seen > limits.max_entries {
                stats.outcome.hit_entry_limit = true;
                subtree_incomplete = true;
                break;
            }
            // Same per-entry deadline as the parallel walker: a single
            // huge directory must not be able to blow the time budget.
            if entries_seen.is_multiple_of(1024)
                && started.elapsed().as_millis() as u64 > limits.max_duration_ms
            {
                stats.outcome.hit_time_limit = true;
                subtree_incomplete = true;
                break;
            }

            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    stats.outcome.locked_or_vanished += 1;
                    stats.failures.push(ScanFailure {
                        path: dir.clone(),
                        reason: describe_io(&e),
                        is_permission: e.kind() == std::io::ErrorKind::PermissionDenied,
                    });
                    continue;
                }
            };
            let path = entry.path();

            // `symlink_metadata` never resolves a link, so every check below
            // describes the *entry*, not whatever it might point at.
            let md = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) => {
                    stats.outcome.locked_or_vanished += 1;
                    stats.failures.push(ScanFailure {
                        path: path.clone(),
                        reason: describe_io(&e),
                        is_permission: e.kind() == std::io::ErrorKind::PermissionDenied,
                    });
                    continue;
                }
            };

            if fsx::is_reparse_point(&md) {
                stats.outcome.reparse_points_skipped += 1;
                /* A link inside this folder was not followed, so the
                folder's totals do not include what is behind it. */
                subtree_incomplete = true;
                /* Recorded separately from the failures. Not following a link
                is the policy working, not a read that went wrong, and
                mixing the two would downgrade an otherwise complete
                measurement. */
                stats.skipped_links.push(ScanFailure {
                    path: path.clone(),
                    reason: "link or reparse point — not followed".to_string(),
                    is_permission: false,
                });
                continue;
            }

            if md.is_dir() {
                if is_skipped_system_dir(&path, root) {
                    continue;
                }
                if depth + 1 > limits.max_depth {
                    stats.outcome.hit_depth_limit = true;
                    /* The tree below this point was not walked, so this
                    folder's totals are partial. Saying so is the point
                    of the field. */
                    subtree_incomplete = true;
                    continue;
                }
                subtree_dirs += 1;
                stack.push((path, depth + 1));
                continue;
            }

            if !md.is_file() {
                // Sockets, FIFOs and device nodes carry no reclaimable bytes.
                continue;
            }

            let logical = md.len();
            let allocated = fsx::allocated_size(&path, logical);
            subtree_files += 1;
            subtree_logical += logical;
            subtree_allocated += allocated.bytes;
            stats.files_seen += 1;
            stats.bytes_logical += logical;
            stats.bytes_allocated += allocated.bytes;

            let modified = fsx::unix_seconds(md.modified());
            let accessed = fsx::unix_seconds(md.accessed());
            let created = fsx::unix_seconds(md.created());
            /* The catalogue says what the root is; the file itself says
            what it is. A build directory under `D:\\Projects` and an
            installer in Downloads are recognised here, not by guessing
            at the location afterwards. */
            let file_class =
                tiers::refine_class(&path, class, modified, now_unix, limits.idle_days);
            let mut classification = tiers::classify(&path, file_class, ctx);
            let extension = tiers::extension(&path);

            /* A temporary file that was written moments ago is very probably
            in use right now. The engine may still remove it if the
            operator picks it, but it must not be presented as a
            regenerable leftover, because the bytes may come back or the
            file may be held open by a running program. The same guard is
            applied when the plan is built and again when it is executed,
            so a file that was fresh when it was measured cannot be
            quietly promoted back to "safe" later. */
            tiers::apply_activity_guard(
                &mut classification,
                file_class,
                modified,
                now_unix,
                limits.recent_file_seconds,
                false,
            );

            if logical >= limits.min_item_size {
                sink.files.push(FileRecord {
                    path: path.clone(),
                    size_logical: logical,
                    size_allocated: Some(allocated.bytes),
                    modified_unix: modified,
                    // Recorded, deliberately never used as evidence: Windows
                    // frequently has last-access updates switched off, so a
                    // stale atime proves nothing either way.
                    accessed_unix: accessed,
                    created_unix: created,
                    extension,
                    hard_link_count: fsx::hard_link_count(&path),
                    is_reparse_point: false,
                    is_read_only: fsx::is_read_only(&md),
                    is_hidden: fsx::is_hidden(&md),
                    is_system: fsx::is_system(&md),
                    class: file_class,
                    tier: classification.tier,
                    reasons: classification.reasons,
                });
            }

            if last_emit.elapsed().as_millis() >= 120 {
                last_emit = Instant::now();
                progress(ScanProgress {
                    scan_id: scan_id.to_string(),
                    phase: "walking".to_string(),
                    root_label: root_label.to_string(),
                    current_path: path.to_string_lossy().to_string(),
                    dirs_seen: stats.dirs_seen,
                    files_seen: stats.files_seen,
                    bytes_seen: stats.bytes_logical,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    // An ETA from one root's samples is a guess. The caller
                    // decides when enough samples exist to show one.
                    eta_ms: None,
                });
            }
        }

        sink.folders.push(FolderRecord {
            path: dir.clone(),
            depth,
            size_logical: subtree_logical,
            size_allocated: subtree_allocated,
            file_count: subtree_files,
            dir_count: subtree_dirs,
            class,
            tier: tiers::classify(&dir, class, ctx).tier,
            incomplete: subtree_incomplete,
        });
    }

    if cancel.load(Ordering::Relaxed) {
        stats.outcome.cancelled = true;
    }
    stats
}

/// Parallel version of [`walk_root`] using `std::thread::scope` (zero extra crates).
/// Preserves every safety property: never follows reparse points, tracks denied
/// directories honestly, enforces depth/entry/duration bounds, and cancels cleanly.
pub fn walk_root_parallel(
    req: WalkRequest<'_>,
    sink: &mut WalkSink,
    progress: ProgressFn<'_>,
) -> RootStats {
    use std::sync::atomic::{AtomicU64, AtomicUsize};
    use std::sync::Mutex;

    let WalkRequest {
        root,
        class,
        ctx,
        limits,
        cancel,
        scan_id,
        root_label,
    } = req;
    let started = Instant::now();
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let queue: Mutex<Vec<(PathBuf, usize)>> = Mutex::new(vec![(root.to_path_buf(), 0)]);
    let visited_dirs: Mutex<HashSet<PathBuf>> = Mutex::new(HashSet::new());
    let active_workers = AtomicU64::new(0);

    let entries_seen = AtomicU64::new(0);
    let dirs_seen = AtomicU64::new(0);
    let files_seen = AtomicU64::new(0);
    let bytes_logical = AtomicU64::new(0);
    let bytes_allocated = AtomicU64::new(0);
    let reparse_skipped = AtomicU64::new(0);
    let perm_denied_dirs = AtomicU64::new(0);
    let perm_denied_files = AtomicU64::new(0);
    let locked_vanished = AtomicU64::new(0);
    let hit_depth = AtomicBool::new(false);
    let hit_entries = AtomicBool::new(false);
    let hit_time = AtomicBool::new(false);

    let failures_acc: Mutex<Vec<ScanFailure>> = Mutex::new(Vec::new());
    let skipped_acc: Mutex<Vec<ScanFailure>> = Mutex::new(Vec::new());
    let files_acc: Mutex<Vec<FileRecord>> = Mutex::new(Vec::new());
    let folders_acc: Mutex<Vec<FolderRecord>> = Mutex::new(Vec::new());

    let last_emit = Mutex::new(Instant::now() - std::time::Duration::from_millis(150));
    let latest_progress: Mutex<Option<ScanProgress>> = Mutex::new(None);
    let finished_workers = AtomicUsize::new(0);

    // Panic-safe finish accounting: the progress pump below waits for
    // every worker to report finished. If a worker panicked without
    // incrementing (the old manual increment at loop end was skipped by
    // unwinding), the pump would spin forever and the scan would hang.
    // The guard increments on drop — normal exit or unwind alike.
    struct FinishGuard<'a>(&'a AtomicUsize);
    impl Drop for FinishGuard<'_> {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Release);
        }
    }

    let num_workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 4))
        .unwrap_or(2);

    std::thread::scope(|scope| {
        for _ in 0..num_workers {
            scope.spawn(|| {
                let _finish_guard = FinishGuard(&finished_workers);
                let mut local_files = Vec::new();
                let mut local_folders = Vec::new();
                let mut local_failures = Vec::new();
                let mut local_skipped = Vec::new();

                loop {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    if started.elapsed().as_millis() as u64 > limits.max_duration_ms {
                        hit_time.store(true, Ordering::Relaxed);
                        break;
                    }
                    if entries_seen.load(Ordering::Relaxed) > limits.max_entries {
                        hit_entries.store(true, Ordering::Relaxed);
                        break;
                    }

                    let next = {
                        let mut q = queue.lock().unwrap();
                        if let Some(item) = q.pop() {
                            active_workers.fetch_add(1, Ordering::SeqCst);
                            Some(item)
                        } else {
                            None
                        }
                    };

                    let Some((dir, depth)) = next else {
                        if active_workers.load(Ordering::SeqCst) == 0 {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(2));
                        continue;
                    };

                    if is_skipped_system_dir(&dir, root) {
                        active_workers.fetch_sub(1, Ordering::SeqCst);
                        continue;
                    }

                    let readers = match std::fs::read_dir(&dir) {
                        Ok(r) => r,
                        Err(e) => {
                            let denied = e.kind() == std::io::ErrorKind::PermissionDenied;
                            if denied {
                                perm_denied_dirs.fetch_add(1, Ordering::Relaxed);
                            }
                            local_failures.push(ScanFailure {
                                path: dir.clone(),
                                reason: describe_io(&e),
                                is_permission: denied,
                            });
                            active_workers.fetch_sub(1, Ordering::SeqCst);
                            continue;
                        }
                    };

                    {
                        let mut vis = visited_dirs.lock().unwrap();
                        if !vis.insert(dir.clone()) {
                            active_workers.fetch_sub(1, Ordering::SeqCst);
                            continue;
                        }
                    }
                    dirs_seen.fetch_add(1, Ordering::Relaxed);

                    // Report the directory being entered immediately
                    // (throttled like file events): a directory with a
                    // very large entry list otherwise leaves the UI
                    // showing the previous path for minutes.
                    {
                        let should_emit = last_emit
                            .try_lock()
                            .is_ok_and(|g| g.elapsed().as_millis() >= 120);
                        if should_emit {
                            if let Ok(mut g) = last_emit.try_lock() {
                                *g = Instant::now();
                            }
                            if let Ok(mut slot) = latest_progress.try_lock() {
                                *slot = Some(ScanProgress {
                                    scan_id: scan_id.to_string(),
                                    phase: "walking".to_string(),
                                    root_label: root_label.to_string(),
                                    current_path: dir.to_string_lossy().to_string(),
                                    dirs_seen: dirs_seen.load(Ordering::Relaxed),
                                    files_seen: files_seen.load(Ordering::Relaxed),
                                    bytes_seen: bytes_logical.load(Ordering::Relaxed),
                                    elapsed_ms: started.elapsed().as_millis() as u64,
                                    eta_ms: None,
                                });
                            }
                        }
                    }

                    let mut subtree_files: u64 = 0;
                    let mut subtree_logical: u64 = 0;
                    let mut subtree_allocated: u64 = 0;
                    let mut subtree_dirs: u64 = 0;
                    let mut subtree_incomplete = false;
                    let mut child_dirs: Vec<(PathBuf, usize)> = Vec::new();
                    let mut dir_entries: u64 = 0;

                    for entry in readers {
                        if cancel.load(Ordering::Relaxed) {
                            break;
                        }
                        if entries_seen.fetch_add(1, Ordering::Relaxed) >= limits.max_entries {
                            hit_entries.store(true, Ordering::Relaxed);
                            subtree_incomplete = true;
                            break;
                        }
                        // Per-entry deadline: checking only at directory
                        // boundaries lets one huge directory blow the
                        // whole time budget (observed: minutes of silence
                        // on a single root). Cheap counter, checked rarely.
                        dir_entries += 1;
                        if dir_entries.is_multiple_of(1024)
                            && started.elapsed().as_millis() as u64 > limits.max_duration_ms
                        {
                            hit_time.store(true, Ordering::Relaxed);
                            subtree_incomplete = true;
                            break;
                        }

                        let entry = match entry {
                            Ok(e) => e,
                            Err(e) => {
                                locked_vanished.fetch_add(1, Ordering::Relaxed);
                                local_failures.push(ScanFailure {
                                    path: dir.clone(),
                                    reason: describe_io(&e),
                                    is_permission: e.kind() == std::io::ErrorKind::PermissionDenied,
                                });
                                continue;
                            }
                        };
                        let path = entry.path();
                        let md = match std::fs::symlink_metadata(&path) {
                            Ok(m) => m,
                            Err(e) => {
                                locked_vanished.fetch_add(1, Ordering::Relaxed);
                                if e.kind() == std::io::ErrorKind::PermissionDenied {
                                    perm_denied_files.fetch_add(1, Ordering::Relaxed);
                                }
                                local_failures.push(ScanFailure {
                                    path: path.clone(),
                                    reason: describe_io(&e),
                                    is_permission: e.kind() == std::io::ErrorKind::PermissionDenied,
                                });
                                continue;
                            }
                        };

                        if fsx::is_reparse_point(&md) {
                            reparse_skipped.fetch_add(1, Ordering::Relaxed);
                            subtree_incomplete = true;
                            local_skipped.push(ScanFailure {
                                path,
                                reason: "link or reparse point — not followed".to_string(),
                                is_permission: false,
                            });
                            continue;
                        }

                        if md.is_dir() {
                            if is_skipped_system_dir(&path, root) {
                                continue;
                            }
                            if depth + 1 > limits.max_depth {
                                hit_depth.store(true, Ordering::Relaxed);
                                subtree_incomplete = true;
                                continue;
                            }
                            subtree_dirs += 1;
                            child_dirs.push((path, depth + 1));
                            continue;
                        }

                        if !md.is_file() {
                            continue;
                        }

                        let logical = md.len();
                        let allocated = fsx::allocated_size(&path, logical);
                        subtree_files += 1;
                        subtree_logical += logical;
                        subtree_allocated += allocated.bytes;
                        let f_seen = files_seen.fetch_add(1, Ordering::Relaxed) + 1;
                        let b_seen = bytes_logical.fetch_add(logical, Ordering::Relaxed) + logical;
                        bytes_allocated.fetch_add(allocated.bytes, Ordering::Relaxed);

                        let modified = fsx::unix_seconds(md.modified());
                        let accessed = fsx::unix_seconds(md.accessed());
                        let created = fsx::unix_seconds(md.created());
                        let file_class =
                            tiers::refine_class(&path, class, modified, now_unix, limits.idle_days);
                        let mut classification = tiers::classify(&path, file_class, ctx);
                        let extension = tiers::extension(&path);

                        tiers::apply_activity_guard(
                            &mut classification,
                            file_class,
                            modified,
                            now_unix,
                            limits.recent_file_seconds,
                            false,
                        );

                        if logical >= limits.min_item_size {
                            local_files.push(FileRecord {
                                path: path.clone(),
                                size_logical: logical,
                                size_allocated: Some(allocated.bytes),
                                modified_unix: modified,
                                accessed_unix: accessed,
                                created_unix: created,
                                extension,
                                hard_link_count: fsx::hard_link_count(&path),
                                is_reparse_point: false,
                                is_read_only: fsx::is_read_only(&md),
                                is_hidden: fsx::is_hidden(&md),
                                is_system: fsx::is_system(&md),
                                class: file_class,
                                tier: classification.tier,
                                reasons: classification.reasons,
                            });
                        }

                        let should_emit = last_emit
                            .try_lock()
                            .is_ok_and(|g| g.elapsed().as_millis() >= 120);
                        if should_emit {
                            if let Ok(mut g) = last_emit.try_lock() {
                                *g = Instant::now();
                            }
                            if let Ok(mut slot) = latest_progress.try_lock() {
                                *slot = Some(ScanProgress {
                                    scan_id: scan_id.to_string(),
                                    phase: "walking".to_string(),
                                    root_label: root_label.to_string(),
                                    current_path: path.to_string_lossy().to_string(),
                                    dirs_seen: dirs_seen.load(Ordering::Relaxed),
                                    files_seen: f_seen,
                                    bytes_seen: b_seen,
                                    elapsed_ms: started.elapsed().as_millis() as u64,
                                    eta_ms: None,
                                });
                            }
                        }
                    }

                    let folder_tier = tiers::classify(&dir, class, ctx).tier;
                    local_folders.push(FolderRecord {
                        path: dir,
                        depth,
                        size_logical: subtree_logical,
                        size_allocated: subtree_allocated,
                        file_count: subtree_files,
                        dir_count: subtree_dirs,
                        class,
                        tier: folder_tier,
                        incomplete: subtree_incomplete,
                    });

                    if !child_dirs.is_empty() {
                        let mut q = queue.lock().unwrap();
                        q.extend(child_dirs);
                    }
                    active_workers.fetch_sub(1, Ordering::SeqCst);
                }

                // finished_workers is incremented by FinishGuard on drop.
                if !local_files.is_empty() {
                    files_acc.lock().unwrap().extend(local_files);
                }
                if !local_folders.is_empty() {
                    folders_acc.lock().unwrap().extend(local_folders);
                }
                if !local_failures.is_empty() {
                    failures_acc.lock().unwrap().extend(local_failures);
                }
                if !local_skipped.is_empty() {
                    skipped_acc.lock().unwrap().extend(local_skipped);
                }
            });
        }

        // Pump progress events on the caller's thread so `ProgressFn` stays `!Send`.
        while finished_workers.load(Ordering::Acquire) < num_workers {
            if let Some(p) = latest_progress.lock().unwrap().take() {
                progress(p);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        if let Some(p) = latest_progress.lock().unwrap().take() {
            progress(p);
        }
    });

    sink.files
        .extend(files_acc.into_inner().unwrap_or_default());
    sink.folders
        .extend(folders_acc.into_inner().unwrap_or_default());

    RootStats {
        files_seen: files_seen.load(Ordering::Relaxed),
        dirs_seen: dirs_seen.load(Ordering::Relaxed),
        bytes_logical: bytes_logical.load(Ordering::Relaxed),
        bytes_allocated: bytes_allocated.load(Ordering::Relaxed),
        failures: failures_acc.into_inner().unwrap_or_default(),
        skipped_links: skipped_acc.into_inner().unwrap_or_default(),
        outcome: WalkOutcome {
            cancelled: cancel.load(Ordering::Relaxed),
            hit_depth_limit: hit_depth.load(Ordering::Relaxed),
            hit_entry_limit: hit_entries.load(Ordering::Relaxed),
            hit_time_limit: hit_time.load(Ordering::Relaxed),
            reparse_points_skipped: reparse_skipped.load(Ordering::Relaxed),
            permission_denied_dirs: perm_denied_dirs.load(Ordering::Relaxed),
            permission_denied_files: perm_denied_files.load(Ordering::Relaxed),
            locked_or_vanished: locked_vanished.load(Ordering::Relaxed),
        },
    }
}

/// Turn an `io::Error` into wording that tells the operator something useful.
pub fn describe_io(e: &std::io::Error) -> String {
    // Raw codes first: Windows reports a sharing violation as an uncategorised
    // error, so matching on `ErrorKind` alone would print the raw Win32 text
    // for the single most common real-world cause.
    match e.raw_os_error() {
        Some(32) => return "locked by another process".to_string(),
        Some(5) => return "access denied".to_string(),
        Some(3) => return "path not found".to_string(),
        _ => {}
    }
    use std::io::ErrorKind::*;
    match e.kind() {
        PermissionDenied => "access denied".to_string(),
        NotFound => "no longer exists".to_string(),
        _ => e.to_string(),
    }
}

/// Free space on the volume holding `path`, for the "is this even worth it"
/// question.
pub fn volume_of(path: &Path) -> Option<fsx::VolumeSpace> {
    fsx::volume_space(path)
}

/// Tier helper re-exported so callers do not need to reach into `tiers`.
pub fn classify(path: &Path, class: StorageClass, ctx: &TierContext) -> (SafetyTier, Vec<String>) {
    let c = tiers::classify(path, class, ctx);
    (c.tier, c.reasons)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ctx(root: &Path) -> TierContext {
        TierContext {
            windows_dir: root.join("__win__"),
            program_files: Vec::new(),
            program_data: Vec::new(),
            system_volume: Vec::new(),
        }
    }

    #[test]
    fn walk_root_parallel_measures_dot_dirs_and_matches_walk_root() {
        let base = std::env::temp_dir().join(format!(
            "cure_walk_parallel_{}_{}",
            std::process::id(),
            crate::agent::now_unix()
        ));
        let dot_dir = base.join(".hidden_toolchain");
        let reg_dir = base.join("regular_docs");
        std::fs::create_dir_all(&dot_dir).unwrap();
        std::fs::create_dir_all(&reg_dir).unwrap();
        std::fs::write(dot_dir.join("cache.bin"), vec![0x41u8; 4096]).unwrap();
        std::fs::write(reg_dir.join("notes.txt"), vec![0x42u8; 1024]).unwrap();

        let ctx = test_ctx(&base);
        let limits = WalkLimits::default();
        let cancel = Arc::new(AtomicBool::new(false));

        let mut seq_sink = WalkSink::new();
        let seq_stats = walk_root(
            WalkRequest {
                root: &base,
                class: StorageClass::Other,
                ctx: &ctx,
                limits: &limits,
                cancel: &cancel,
                scan_id: "test-seq",
                root_label: "test",
            },
            &mut seq_sink,
            &mut |_| {},
        );

        let mut par_sink = WalkSink::new();
        let par_stats = walk_root_parallel(
            WalkRequest {
                root: &base,
                class: StorageClass::Other,
                ctx: &ctx,
                limits: &limits,
                cancel: &cancel,
                scan_id: "test-par",
                root_label: "test",
            },
            &mut par_sink,
            &mut |_| {},
        );

        assert_eq!(par_stats.files_seen, 2);
        assert_eq!(par_stats.files_seen, seq_stats.files_seen);
        assert_eq!(par_stats.dirs_seen, seq_stats.dirs_seen);
        assert_eq!(par_stats.bytes_logical, 5120);
        assert_eq!(par_stats.bytes_logical, seq_stats.bytes_logical);
        assert!(par_sink
            .folders
            .iter()
            .any(|f| f.path.file_name().and_then(|n| n.to_str()) == Some(".hidden_toolchain")));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn walk_root_parallel_respects_cancel_flag() {
        let base = std::env::temp_dir().join(format!(
            "cure_walk_cancel_{}_{}",
            std::process::id(),
            crate::agent::now_unix()
        ));
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("a.txt"), b"hello").unwrap();

        let ctx = test_ctx(&base);
        let limits = WalkLimits::default();
        let cancel = Arc::new(AtomicBool::new(true));
        let mut sink = WalkSink::new();
        let stats = walk_root_parallel(
            WalkRequest {
                root: &base,
                class: StorageClass::Other,
                ctx: &ctx,
                limits: &limits,
                cancel: &cancel,
                scan_id: "test-cancel",
                root_label: "test",
            },
            &mut sink,
            &mut |_| {},
        );

        assert!(stats.outcome.cancelled);
        assert_eq!(stats.files_seen, 0);

        let _ = std::fs::remove_dir_all(&base);
    }
}
