use std::fs::{self, Metadata};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Policy governing which directories `clearc` is allowed to scan or clean.
#[derive(Debug, Clone)]
pub struct SafetyPolicy {
    /// Required drive letter on Windows (e.g. `Some('C')`). `None` disables drive check (tests/non-Windows).
    pub required_drive: Option<char>,
    /// Current user profile directory, used to protect personal folders even if env vars are misconfigured.
    pub user_profile: Option<PathBuf>,
    /// Minimum number of normal path components after the root/drive prefix.
    pub min_depth: usize,
    /// Whether to enforce the built-in protected Windows/personal directory deny-list.
    pub enforce_protected_paths: bool,
}

impl SafetyPolicy {
    /// Default production policy for cleaning Windows drive `C:` only.
    #[must_use]
    pub fn windows_c_drive(user_profile: Option<PathBuf>) -> Self {
        Self {
            required_drive: if cfg!(windows) { Some('C') } else { None },
            user_profile,
            min_depth: 2,
            enforce_protected_paths: true,
        }
    }

    /// Policy for isolated temporary-directory tests (still forbids reparse points and escapes).
    #[must_use]
    pub fn for_tests() -> Self {
        Self {
            required_drive: None,
            user_profile: None,
            min_depth: 1,
            enforce_protected_paths: true,
        }
    }
}

/// Reason a target root or candidate path was safely rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RejectReason {
    Missing,
    NotAbsolute,
    NotDirectory,
    NotOnTargetDrive(char),
    TooShallow,
    ProtectedPath,
    ReparsePoint,
    PathEscape,
    Unreadable(String),
}

impl RejectReason {
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::Missing => "directory does not exist".to_owned(),
            Self::NotAbsolute => "path is not absolute".to_owned(),
            Self::NotDirectory => "path is not a directory".to_owned(),
            Self::NotOnTargetDrive(drive) => format!("path is not on {drive}:\\ drive"),
            Self::TooShallow => "path is too close to drive root".to_owned(),
            Self::ProtectedPath => "path is protected by safety guardrails".to_owned(),
            Self::ReparsePoint => "path is a symlink or NTFS reparse point".to_owned(),
            Self::PathEscape => "path resolves outside the allowed target root".to_owned(),
            Self::Unreadable(msg) => format!("cannot inspect path: {msg}"),
        }
    }
}

/// Result of checking a file or directory's modification age against `min_age`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgeCheck {
    Eligible,
    TooRecent,
    Unknown,
}

/// Checks whether metadata represents a symlink or Windows NTFS reparse point (junction/mount point).
#[must_use]
pub fn is_reparse_point(meta: &Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Strips Windows `\\?\` verbatim disk prefix (leaving `\\?\UNC\...` untouched so UNC checks fail closed).
#[must_use]
pub fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        if !rest.starts_with(r"UNC\") {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

/// Returns `true` if `path` resides on the specified local Windows drive letter (e.g. `'C'`).
#[must_use]
pub fn is_on_drive(path: &Path, drive: char) -> bool {
    let stripped = strip_verbatim_prefix(path);
    let raw = stripped.to_string_lossy();
    let bytes = raw.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && (bytes[0] as char).eq_ignore_ascii_case(&drive)
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

/// Normalizes a path into lowercased backslash-separated form without trailing separator or `\\?\`.
#[must_use]
pub fn normalize_windows_key(path: &Path) -> String {
    let stripped = strip_verbatim_prefix(path);
    let mut s = stripped.to_string_lossy().replace('/', "\\");
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    if s.len() == 2 && s.as_bytes()[1] == b':' {
        s.push('\\');
    }
    s.to_ascii_lowercase()
}

/// Checks whether `path` is equal to or a descendant of `prefix`, respecting path component boundaries.
#[must_use]
pub fn path_within(path: &Path, prefix: &Path) -> bool {
    if cfg!(windows) {
        let p_key = normalize_windows_key(path);
        let root_key = normalize_windows_key(prefix);
        if p_key == root_key {
            return true;
        }
        let root_with_sep = if root_key.ends_with('\\') {
            root_key
        } else {
            format!("{root_key}\\")
        };
        p_key.starts_with(&root_with_sep)
    } else {
        path.starts_with(prefix)
    }
}

/// Checks whether `path` is strictly inside `prefix` (descendant, not equal).
#[must_use]
pub fn path_strictly_within(path: &Path, prefix: &Path) -> bool {
    if cfg!(windows) {
        let p_key = normalize_windows_key(path);
        let root_key = normalize_windows_key(prefix);
        p_key != root_key && path_within(path, prefix)
    } else {
        path != prefix && path.starts_with(prefix)
    }
}

/// Returns `true` if `path` matches a protected Windows system directory or personal user directory.
#[must_use]
pub fn is_protected_path(path: &Path, user_profile: Option<&Path>) -> bool {
    // Exact-only protected roots (safe child dirs like C:\Windows\Temp or C:\ProgramData\...\WER are allowed).
    const EXACT_PROTECTED: &[&str] = &[
        r"c:\",
        r"c:\windows",
        r"c:\users",
        r"c:\programdata",
        r"c:\programdata\microsoft",
        r"c:\programdata\microsoft\windows",
    ];
    // Entire subtrees that must never be targeted or cleaned.
    const SUBTREE_PROTECTED: &[&str] = &[
        r"c:\windows\system32",
        r"c:\windows\syswow64",
        r"c:\windows\winsxs",
        r"c:\windows\boot",
        r"c:\windows\fonts",
        r"c:\windows\installer",
        r"c:\windows\prefetch",
        r"c:\windows\systemapps",
        r"c:\windows\servicing",
        r"c:\windows\systemresources",
        r"c:\program files",
        r"c:\program files (x86)",
        r"c:\$recycle.bin",
        r"c:\system volume information",
        r"c:\recovery",
        r"c:\perflogs",
    ];

    let key = normalize_windows_key(path);
    if EXACT_PROTECTED.contains(&key.as_str()) {
        return true;
    }

    for protected in SUBTREE_PROTECTED {
        if key == *protected || key.starts_with(&format!("{protected}\\")) {
            return true;
        }
    }

    // Protect C:\Users\<user> itself, AppData parent folders, and personal user folders.
    if let Some(rest) = key.strip_prefix(r"c:\users\") {
        let mut parts = rest.split('\\');
        if let Some(user_dir) = parts.next() {
            if !user_dir.is_empty() {
                match parts.next() {
                    None => return true,
                    Some(sub) if is_personal_folder_name(sub) => return true,
                    Some("appdata") => match parts.next() {
                        None => return true,
                        Some("local" | "locallow" | "roaming") => {
                            if parts.next().is_none() {
                                return true;
                            }
                        }
                        Some(_) => {}
                    },
                    Some(_) => {}
                }
            }
        }
    }

    if let Some(profile) = user_profile {
        let prof_key = normalize_windows_key(profile);
        if key == prof_key {
            return true;
        }
        if let Some(rest) = key.strip_prefix(&format!("{prof_key}\\")) {
            let mut parts = rest.split('\\');
            if let Some(sub) = parts.next() {
                if is_personal_folder_name(sub) {
                    return true;
                }
                if sub == "appdata" {
                    match parts.next() {
                        None => return true,
                        Some("local" | "locallow" | "roaming") => {
                            if parts.next().is_none() {
                                return true;
                            }
                        }
                        Some(_) => {}
                    }
                }
            }
        }
    }

    false
}

fn is_personal_folder_name(name: &str) -> bool {
    matches!(
        name,
        "documents"
            | "desktop"
            | "downloads"
            | "pictures"
            | "music"
            | "videos"
            | "onedrive"
            | "contacts"
            | "favorites"
            | "saved games"
            | "links"
            | "searches"
    )
}

fn normal_component_count(path: &Path) -> usize {
    path.components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .count()
}

/// Validates a target root directory before scanning or deleting anything inside it.
///
/// # Errors
/// Returns a [`RejectReason`] if the path is missing, redirected by a reparse point,
/// outside the required drive, too shallow, or inside a protected directory.
pub fn validate_target_root(raw_root: &Path, policy: &SafetyPolicy) -> Result<PathBuf, RejectReason> {
    if !raw_root.is_absolute() {
        return Err(RejectReason::NotAbsolute);
    }

    if policy.enforce_protected_paths
        && is_protected_path(raw_root, policy.user_profile.as_deref())
    {
        return Err(RejectReason::ProtectedPath);
    }

    let meta = match fs::symlink_metadata(raw_root) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(RejectReason::Missing);
        }
        Err(err) => return Err(RejectReason::Unreadable(err.to_string())),
    };

    if is_reparse_point(&meta) {
        return Err(RejectReason::ReparsePoint);
    }
    if !meta.is_dir() {
        return Err(RejectReason::NotDirectory);
    }

    let canonical = fs::canonicalize(raw_root).map_err(|e| RejectReason::Unreadable(e.to_string()))?;

    if let Some(drive) = policy.required_drive {
        if !is_on_drive(&canonical, drive) {
            return Err(RejectReason::NotOnTargetDrive(drive));
        }
    }

    let cleaned = strip_verbatim_prefix(&canonical);
    if normal_component_count(&cleaned) < policy.min_depth {
        return Err(RejectReason::TooShallow);
    }

    if policy.enforce_protected_paths
        && is_protected_path(&cleaned, policy.user_profile.as_deref())
    {
        return Err(RejectReason::ProtectedPath);
    }

    Ok(canonical)
}

/// Verifies a child file or subdirectory right before deletion (mitigates traversal and junction swaps).
///
/// # Errors
/// Returns a [`RejectReason`] if the candidate contains `..`, is a reparse point,
/// or resolves outside `canonical_root`.
pub fn verify_child_for_action(
    candidate: &Path,
    canonical_root: &Path,
) -> Result<Metadata, RejectReason> {
    if candidate
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(RejectReason::PathEscape);
    }

    if !path_strictly_within(candidate, canonical_root) {
        return Err(RejectReason::PathEscape);
    }

    let parent = candidate.parent().ok_or(RejectReason::PathEscape)?;
    let canonical_parent =
        fs::canonicalize(parent).map_err(|e| RejectReason::Unreadable(e.to_string()))?;
    if !path_within(&canonical_parent, canonical_root) {
        return Err(RejectReason::PathEscape);
    }

    let meta =
        fs::symlink_metadata(candidate).map_err(|e| RejectReason::Unreadable(e.to_string()))?;
    if is_reparse_point(&meta) {
        return Err(RejectReason::ReparsePoint);
    }

    Ok(meta)
}

/// Checks whether a file/directory is at least `min_age` old (fails closed on unreadable/future timestamps).
#[must_use]
pub fn is_old_enough(meta: &Metadata, min_age: Duration, now: SystemTime) -> AgeCheck {
    if min_age.is_zero() {
        return AgeCheck::Eligible;
    }
    let Ok(modified) = meta.modified() else {
        return AgeCheck::Unknown;
    };
    let Ok(elapsed) = now.duration_since(modified) else {
        return AgeCheck::Unknown;
    };
    if elapsed >= min_age {
        AgeCheck::Eligible
    } else {
        AgeCheck::TooRecent
    }
}
