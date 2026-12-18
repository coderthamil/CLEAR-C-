use std::collections::BTreeMap;
use std::fs::{self, Metadata};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::safety::{
    AgeCheck, RejectReason, SafetyPolicy, is_old_enough, is_reparse_point, validate_target_root,
    verify_child_for_action,
};
use crate::targets::{Category, CleanTarget};

/// Runtime options controlling scan and deletion behavior.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub min_age: Duration,
    pub include_readonly: bool,
    pub record_entries: bool,
    pub now: SystemTime,
}

impl ScanOptions {
    #[must_use]
    pub fn with_min_age_days(days: u64) -> Self {
        Self {
            min_age: Duration::from_secs(days.saturating_mul(86_400)),
            include_readonly: false,
            record_entries: false,
            now: SystemTime::now(),
        }
    }
}

/// Whether the scanner should only inspect or actually remove eligible items.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    DryRun,
    Apply,
}

/// Outcome recorded for an individual file when `--verbose` is enabled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryAction {
    WouldDelete,
    Deleted,
    SkippedRecent,
    SkippedReadOnly,
    SkippedReparse,
    SkippedLocked,
    SkippedUnknownAge,
    SkippedProtected,
}

impl EntryAction {
    #[must_use]
    pub const fn tag(&self) -> &'static str {
        match self {
            Self::WouldDelete => "WOULD DELETE",
            Self::Deleted => "DELETED",
            Self::SkippedRecent => "SKIP (RECENT)",
            Self::SkippedReadOnly => "SKIP (READ-ONLY)",
            Self::SkippedReparse => "SKIP (LINK)",
            Self::SkippedLocked => "SKIP (LOCKED/DENIED)",
            Self::SkippedUnknownAge => "SKIP (NO AGE)",
            Self::SkippedProtected => "SKIP (PROTECTED)",
        }
    }
}

/// Detailed record for a single inspected file (populated only when `record_entries` is true).
#[derive(Debug, Clone)]
pub struct FileEntry {
    pub category: Category,
    pub path: PathBuf,
    pub bytes: u64,
    pub action: EntryAction,
}

/// Details for a target root that was skipped by safety checks (excluding normally missing dirs).
#[derive(Debug, Clone)]
pub struct RejectedTarget {
    pub category: Category,
    pub label: String,
    pub path: PathBuf,
    pub reason: RejectReason,
}

/// Aggregated statistics for a single category or the full run.
#[derive(Debug, Clone, Default)]
pub struct Stats {
    pub eligible_files: u64,
    pub eligible_bytes: u64,
    pub deleted_files: u64,
    pub deleted_bytes: u64,
    pub deleted_dirs: u64,
    pub skipped_recent: u64,
    pub skipped_readonly: u64,
    pub skipped_reparse: u64,
    pub skipped_locked_or_denied: u64,
    pub skipped_unknown_age: u64,
    pub skipped_protected: u64,
}

impl Stats {
    pub fn add_assign(&mut self, other: &Self) {
        self.eligible_files = self.eligible_files.saturating_add(other.eligible_files);
        self.eligible_bytes = self.eligible_bytes.saturating_add(other.eligible_bytes);
        self.deleted_files = self.deleted_files.saturating_add(other.deleted_files);
        self.deleted_bytes = self.deleted_bytes.saturating_add(other.deleted_bytes);
        self.deleted_dirs = self.deleted_dirs.saturating_add(other.deleted_dirs);
        self.skipped_recent = self.skipped_recent.saturating_add(other.skipped_recent);
        self.skipped_readonly = self.skipped_readonly.saturating_add(other.skipped_readonly);
        self.skipped_reparse = self.skipped_reparse.saturating_add(other.skipped_reparse);
        self.skipped_locked_or_denied = self
            .skipped_locked_or_denied
            .saturating_add(other.skipped_locked_or_denied);
        self.skipped_unknown_age = self
            .skipped_unknown_age
            .saturating_add(other.skipped_unknown_age);
        self.skipped_protected = self.skipped_protected.saturating_add(other.skipped_protected);
    }

    #[must_use]
    pub const fn total_skipped(&self) -> u64 {
        self.skipped_recent
            + self.skipped_readonly
            + self.skipped_reparse
            + self.skipped_locked_or_denied
            + self.skipped_unknown_age
            + self.skipped_protected
    }
}

/// Complete report produced by a dry-run scan or an apply pass.
#[derive(Debug, Clone)]
pub struct RunReport {
    pub mode: Mode,
    pub min_age_days: u64,
    pub categories: BTreeMap<Category, Stats>,
    pub totals: Stats,
    pub targets_scanned: usize,
    pub rejected_targets: Vec<RejectedTarget>,
    pub entries: Vec<FileEntry>,
    pub recycle_bin: Option<RecycleBinInfo>,
}

/// Read-only informational size estimate for the Windows Recycle Bin.
#[derive(Debug, Clone, Copy)]
pub struct RecycleBinInfo {
    pub files: u64,
    pub bytes: u64,
}

/// Executes a scan (or safe cleanup when `mode == Mode::Apply`) across all supplied targets.
#[must_use]
pub fn run_cleanup(
    targets: &[CleanTarget],
    policy: &SafetyPolicy,
    options: &ScanOptions,
    mode: Mode,
    min_age_days: u64,
    include_recycle_bin_info: bool,
) -> RunReport {
    let mut categories: BTreeMap<Category, Stats> = BTreeMap::new();
    let mut totals = Stats::default();
    let mut targets_scanned = 0usize;
    let mut rejected_targets = Vec::new();
    let mut entries = Vec::new();

    for target in targets {
        let cat_stats = categories.entry(target.category).or_default();
        let canonical_root = match validate_target_root(&target.path, policy) {
            Ok(root) => root,
            Err(RejectReason::Missing) => continue,
            Err(reason) => {
                if matches!(reason, RejectReason::ReparsePoint) {
                    cat_stats.skipped_reparse = cat_stats.skipped_reparse.saturating_add(1);
                } else if matches!(
                    reason,
                    RejectReason::ProtectedPath
                        | RejectReason::TooShallow
                        | RejectReason::NotOnTargetDrive(_)
                ) {
                    cat_stats.skipped_protected = cat_stats.skipped_protected.saturating_add(1);
                } else {
                    cat_stats.skipped_locked_or_denied =
                        cat_stats.skipped_locked_or_denied.saturating_add(1);
                }
                rejected_targets.push(RejectedTarget {
                    category: target.category,
                    label: target.label.clone(),
                    path: target.path.clone(),
                    reason,
                });
                continue;
            }
        };

        targets_scanned += 1;
        let target_stats =
            process_target(target, &canonical_root, options, mode, &mut entries);
        cat_stats.add_assign(&target_stats);
    }

    for stats in categories.values() {
        totals.add_assign(stats);
    }

    let recycle_bin = if include_recycle_bin_info {
        measure_recycle_bin()
    } else {
        None
    };

    RunReport {
        mode,
        min_age_days,
        categories,
        totals,
        targets_scanned,
        rejected_targets,
        entries,
        recycle_bin,
    }
}

fn process_target(
    target: &CleanTarget,
    canonical_root: &Path,
    options: &ScanOptions,
    mode: Mode,
    entries: &mut Vec<FileEntry>,
) -> Stats {
    let mut stats = Stats::default();
    let mut stack: Vec<PathBuf> = vec![canonical_root.to_path_buf()];
    let mut dirs_to_prune: Vec<(PathBuf, bool)> = Vec::new();

    while let Some(current_dir) = stack.pop() {
        if current_dir != canonical_root {
            match verify_child_for_action(&current_dir, canonical_root) {
                Ok(dir_meta) => {
                    if !dir_meta.is_dir() {
                        continue;
                    }
                    let old_enough =
                        is_old_enough(&dir_meta, options.min_age, options.now) == AgeCheck::Eligible;
                    dirs_to_prune.push((current_dir.clone(), old_enough));
                }
                Err(RejectReason::ReparsePoint) => {
                    stats.skipped_reparse = stats.skipped_reparse.saturating_add(1);
                    continue;
                }
                Err(RejectReason::PathEscape | RejectReason::ProtectedPath) => {
                    stats.skipped_protected = stats.skipped_protected.saturating_add(1);
                    continue;
                }
                Err(_) => {
                    stats.skipped_locked_or_denied = stats.skipped_locked_or_denied.saturating_add(1);
                    continue;
                }
            }
        }

        let Ok(read_dir) = fs::read_dir(&current_dir) else {
            stats.skipped_locked_or_denied = stats.skipped_locked_or_denied.saturating_add(1);
            continue;
        };

        for item in read_dir {
            let Ok(dir_entry) = item else {
                stats.skipped_locked_or_denied = stats.skipped_locked_or_denied.saturating_add(1);
                continue;
            };
            let child_path = dir_entry.path();
            let file_name = dir_entry.file_name();
            let name_str = file_name.to_string_lossy();

            let Ok(meta) = fs::symlink_metadata(&child_path) else {
                stats.skipped_locked_or_denied = stats.skipped_locked_or_denied.saturating_add(1);
                continue;
            };

            if is_reparse_point(&meta) {
                stats.skipped_reparse = stats.skipped_reparse.saturating_add(1);
                record(entries, options, target.category, child_path, 0, EntryAction::SkippedReparse);
                continue;
            }

            if meta.is_dir() {
                if target.recursive && target.file_pattern.is_none() {
                    stack.push(child_path);
                }
                continue;
            }

            if !meta.is_file() {
                continue;
            }

            if let Some(pattern) = &target.file_pattern {
                if !pattern.matches(&name_str) {
                    continue;
                }
            }

            process_file(
                target.category,
                &child_path,
                canonical_root,
                &meta,
                options,
                mode,
                &mut stats,
                entries,
            );
        }
    }

    // Remove empty subdirectories bottom-up only in Apply mode and never for pattern targets.
    if mode == Mode::Apply && target.recursive && target.file_pattern.is_none() {
        for (dir_path, was_old_enough) in dirs_to_prune.into_iter().rev() {
            if !was_old_enough {
                continue;
            }
            let Ok(fresh_meta) = verify_child_for_action(&dir_path, canonical_root) else {
                continue;
            };
            if !fresh_meta.is_dir() {
                continue;
            }
            if fs::remove_dir(&dir_path).is_ok() {
                stats.deleted_dirs = stats.deleted_dirs.saturating_add(1);
            }
        }
    }

    stats
}

#[allow(clippy::too_many_arguments)]
fn process_file(
    category: Category,
    path: &Path,
    canonical_root: &Path,
    meta: &Metadata,
    options: &ScanOptions,
    mode: Mode,
    stats: &mut Stats,
    entries: &mut Vec<FileEntry>,
) {
    let size = meta.len();

    match is_old_enough(meta, options.min_age, options.now) {
        AgeCheck::Eligible => {}
        AgeCheck::TooRecent => {
            stats.skipped_recent = stats.skipped_recent.saturating_add(1);
            record(entries, options, category, path.to_path_buf(), size, EntryAction::SkippedRecent);
            return;
        }
        AgeCheck::Unknown => {
            stats.skipped_unknown_age = stats.skipped_unknown_age.saturating_add(1);
            record(
                entries,
                options,
                category,
                path.to_path_buf(),
                size,
                EntryAction::SkippedUnknownAge,
            );
            return;
        }
    }

    if meta.permissions().readonly() && !options.include_readonly {
        stats.skipped_readonly = stats.skipped_readonly.saturating_add(1);
        record(
            entries,
            options,
            category,
            path.to_path_buf(),
            size,
            EntryAction::SkippedReadOnly,
        );
        return;
    }

    stats.eligible_files = stats.eligible_files.saturating_add(1);
    stats.eligible_bytes = stats.eligible_bytes.saturating_add(size);

    if mode == Mode::DryRun {
        record(
            entries,
            options,
            category,
            path.to_path_buf(),
            size,
            EntryAction::WouldDelete,
        );
        return;
    }

    delete_verified_file(category, path, canonical_root, size, options, stats, entries);
}

#[allow(clippy::too_many_arguments)]
fn delete_verified_file(
    category: Category,
    path: &Path,
    canonical_root: &Path,
    fallback_size: u64,
    options: &ScanOptions,
    stats: &mut Stats,
    entries: &mut Vec<FileEntry>,
) {
    // Re-verify containment, non-reparse, type, and age immediately prior to deletion.
    let fresh_meta = match verify_child_for_action(path, canonical_root) {
        Ok(m) => m,
        Err(reason) => {
            record_verify_rejection(category, path, fallback_size, &reason, options, stats, entries);
            return;
        }
    };

    if !fresh_meta.is_file()
        || is_old_enough(&fresh_meta, options.min_age, options.now) != AgeCheck::Eligible
    {
        stats.skipped_recent = stats.skipped_recent.saturating_add(1);
        return;
    }

    let fresh_size = fresh_meta.len();
    let mut cleared_readonly = false;
    if fresh_meta.permissions().readonly() {
        if !options.include_readonly {
            stats.skipped_readonly = stats.skipped_readonly.saturating_add(1);
            return;
        }
        let mut perms = fresh_meta.permissions();
        // Safe: only cleared immediately prior to `remove_file` on a verified non-reparse cache file.
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        if fs::set_permissions(path, perms).is_err() {
            stats.skipped_locked_or_denied = stats.skipped_locked_or_denied.saturating_add(1);
            record(entries, options, category, path.to_path_buf(), fresh_size, EntryAction::SkippedLocked);
            return;
        }
        cleared_readonly = true;
    }

    match fs::remove_file(path) {
        Ok(()) => {
            stats.deleted_files = stats.deleted_files.saturating_add(1);
            stats.deleted_bytes = stats.deleted_bytes.saturating_add(fresh_size);
            record(entries, options, category, path.to_path_buf(), fresh_size, EntryAction::Deleted);
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(_) => {
            if cleared_readonly {
                if let Ok(m) = fs::symlink_metadata(path) {
                    let mut perms = m.permissions();
                    perms.set_readonly(true);
                    let _ = fs::set_permissions(path, perms);
                }
            }
            stats.skipped_locked_or_denied = stats.skipped_locked_or_denied.saturating_add(1);
            record(entries, options, category, path.to_path_buf(), fresh_size, EntryAction::SkippedLocked);
        }
    }
}

fn record_verify_rejection(
    category: Category,
    path: &Path,
    size: u64,
    reason: &RejectReason,
    options: &ScanOptions,
    stats: &mut Stats,
    entries: &mut Vec<FileEntry>,
) {
    let action = match reason {
        RejectReason::ReparsePoint => {
            stats.skipped_reparse = stats.skipped_reparse.saturating_add(1);
            EntryAction::SkippedReparse
        }
        RejectReason::PathEscape | RejectReason::ProtectedPath => {
            stats.skipped_protected = stats.skipped_protected.saturating_add(1);
            EntryAction::SkippedProtected
        }
        _ => {
            stats.skipped_locked_or_denied = stats.skipped_locked_or_denied.saturating_add(1);
            EntryAction::SkippedLocked
        }
    };
    record(entries, options, category, path.to_path_buf(), size, action);
}

fn record(
    entries: &mut Vec<FileEntry>,
    options: &ScanOptions,
    category: Category,
    path: PathBuf,
    bytes: u64,
    action: EntryAction,
) {
    if options.record_entries {
        entries.push(FileEntry {
            category,
            path,
            bytes,
            action,
        });
    }
}

/// Strictly read-only estimate of `C:\$Recycle.Bin` contents (never modifies or deletes anything).
#[cfg(windows)]
fn measure_recycle_bin() -> Option<RecycleBinInfo> {
    const MAX_ENTRIES: usize = 50_000;

    let root = Path::new(r"C:\$Recycle.Bin");
    let root_meta = fs::symlink_metadata(root).ok()?;
    if is_reparse_point(&root_meta) || !root_meta.is_dir() {
        return None;
    }

    let mut stack = vec![root.to_path_buf()];
    let mut files = 0u64;
    let mut bytes = 0u64;
    let mut visited = 0usize;

    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for item in rd.flatten() {
            visited += 1;
            if visited > MAX_ENTRIES {
                return Some(RecycleBinInfo { files, bytes });
            }
            let path = item.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if is_reparse_point(&meta) {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let name = item.file_name();
                if name.to_string_lossy().eq_ignore_ascii_case("desktop.ini") {
                    continue;
                }
                files = files.saturating_add(1);
                bytes = bytes.saturating_add(meta.len());
            }
        }
    }

    if files == 0 {
        None
    } else {
        Some(RecycleBinInfo { files, bytes })
    }
}

#[cfg(not(windows))]
fn measure_recycle_bin() -> Option<RecycleBinInfo> {
    None
}
