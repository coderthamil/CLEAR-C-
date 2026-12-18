use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::safety::{is_reparse_point, normalize_windows_key};

/// High-level cleanup category shown in CLI output and selectable via `--category`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Category {
    UserTemp,
    WindowsTemp,
    Thumbnails,
    BrowserCache,
    CrashDumps,
    ShaderCache,
    DeliveryOpt,
    DevCache,
    WindowsUpdate,
}

impl Category {
    pub const ALL: &'static [Self] = &[
        Self::UserTemp,
        Self::WindowsTemp,
        Self::Thumbnails,
        Self::BrowserCache,
        Self::CrashDumps,
        Self::ShaderCache,
        Self::DeliveryOpt,
        Self::DevCache,
        Self::WindowsUpdate,
    ];

    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::UserTemp => "user-temp",
            Self::WindowsTemp => "windows-temp",
            Self::Thumbnails => "thumbnails",
            Self::BrowserCache => "browser-cache",
            Self::CrashDumps => "crash-dumps",
            Self::ShaderCache => "shader-cache",
            Self::DeliveryOpt => "delivery-opt",
            Self::DevCache => "dev-cache",
            Self::WindowsUpdate => "windows-update",
        }
    }

    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::UserTemp => "User Temp",
            Self::WindowsTemp => "Windows Temp",
            Self::Thumbnails => "Thumbnail & Icon Cache",
            Self::BrowserCache => "Browser Caches",
            Self::CrashDumps => "Crash Dumps & WER",
            Self::ShaderCache => "GPU Shader Caches",
            Self::DeliveryOpt => "Delivery Optimization",
            Self::DevCache => "Developer Caches",
            Self::WindowsUpdate => "Windows Update Cache",
        }
    }

    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::UserTemp => "Per-user temporary files",
            Self::WindowsTemp => "System temporary files (may require Admin)",
            Self::Thumbnails => "Explorer thumbcache_*.db and iconcache_*.db",
            Self::BrowserCache => "Chrome, Edge, Brave, and Firefox caches only",
            Self::CrashDumps => "App crash dumps and Windows Error Reporting archives",
            Self::ShaderCache => "DirectX, NVIDIA, and AMD shader caches",
            Self::DeliveryOpt => "Windows Delivery Optimization download cache",
            Self::DevCache => "Opt-in: npm, pip, uv, NuGet, Cargo, and Gradle caches",
            Self::WindowsUpdate => "Opt-in: Windows Update SoftwareDistribution\\Download",
        }
    }

    #[must_use]
    pub const fn default_enabled(self) -> bool {
        !matches!(self, Self::DevCache | Self::WindowsUpdate)
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let lower = raw.trim().to_ascii_lowercase();
        Self::ALL.iter().copied().find(|c| c.id() == lower)
    }
}

/// Optional filename filter applied to direct children of a target directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilePattern {
    pub prefixes: Vec<&'static str>,
    pub suffix: &'static str,
}

impl FilePattern {
    #[must_use]
    pub fn matches(&self, file_name: &str) -> bool {
        let lower = file_name.to_ascii_lowercase();
        let has_prefix = self
            .prefixes
            .iter()
            .any(|p| lower.starts_with(&p.to_ascii_lowercase()));
        has_prefix && lower.ends_with(&self.suffix.to_ascii_lowercase())
    }
}

/// A single allowlisted cleanup target directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanTarget {
    pub category: Category,
    pub label: String,
    pub path: PathBuf,
    pub recursive: bool,
    /// When `Some`, only direct files matching this pattern are considered (never deletes directories).
    pub file_pattern: Option<FilePattern>,
}

/// Environment paths injected cleanly so target discovery stays pure and testable without mutating env vars.
#[derive(Debug, Clone, Default)]
pub struct WindowsEnv {
    pub system_root: PathBuf,
    pub program_data: Option<PathBuf>,
    pub local_app_data: Option<PathBuf>,
    pub user_profile: Option<PathBuf>,
    pub temp: Option<PathBuf>,
    pub tmp: Option<PathBuf>,
}

impl WindowsEnv {
    /// Captures relevant Windows environment variables from the current process.
    #[must_use]
    pub fn from_process() -> Self {
        let system_root = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("windir"))
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        let program_data = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .or_else(|| Some(PathBuf::from(r"C:\ProgramData")));
        Self {
            system_root,
            program_data,
            local_app_data: std::env::var_os("LOCALAPPDATA").map(PathBuf::from),
            user_profile: std::env::var_os("USERPROFILE").map(PathBuf::from),
            temp: std::env::var_os("TEMP").map(PathBuf::from),
            tmp: std::env::var_os("TMP").map(PathBuf::from),
        }
    }
}

/// Resolves all allowlisted Windows cleanup targets matching `selected_categories`.
#[must_use]
pub fn resolve_targets(env: &WindowsEnv, selected_categories: &BTreeSet<Category>) -> Vec<CleanTarget> {
    let mut targets = Vec::new();
    let mut seen_keys = BTreeSet::new();

    let mut push_unique = |target: CleanTarget| {
        let pattern_key = target.file_pattern.as_ref().map_or_else(String::new, |p| {
            format!("|{}|{}", p.prefixes.join(","), p.suffix)
        });
        let key = format!("{}{pattern_key}", normalize_windows_key(&target.path));
        if seen_keys.insert(key) {
            targets.push(target);
        }
    };

    if selected_categories.contains(&Category::UserTemp) {
        add_temp_targets(env, &mut push_unique);
    }
    if selected_categories.contains(&Category::WindowsTemp) {
        push_unique(CleanTarget {
            category: Category::WindowsTemp,
            label: "Windows Temp".to_owned(),
            path: env.system_root.join("Temp"),
            recursive: true,
            file_pattern: None,
        });
    }
    if selected_categories.contains(&Category::Thumbnails) {
        if let Some(local) = &env.local_app_data {
            push_unique(CleanTarget {
                category: Category::Thumbnails,
                label: "Explorer Thumbnail & Icon Caches".to_owned(),
                path: local.join("Microsoft").join("Windows").join("Explorer"),
                recursive: false,
                file_pattern: Some(FilePattern {
                    prefixes: vec!["thumbcache_", "iconcache_"],
                    suffix: ".db",
                }),
            });
        }
    }
    if selected_categories.contains(&Category::BrowserCache) {
        if let Some(local) = &env.local_app_data {
            add_chromium_targets(
                &local.join("Google").join("Chrome").join("User Data"),
                "Chrome",
                &mut push_unique,
            );
            add_chromium_targets(
                &local.join("Microsoft").join("Edge").join("User Data"),
                "Edge",
                &mut push_unique,
            );
            add_chromium_targets(
                &local
                    .join("BraveSoftware")
                    .join("Brave-Browser")
                    .join("User Data"),
                "Brave",
                &mut push_unique,
            );
            add_firefox_targets(
                &local.join("Mozilla").join("Firefox").join("Profiles"),
                &mut push_unique,
            );
        }
    }
    if selected_categories.contains(&Category::CrashDumps) {
        add_crash_dump_targets(env, &mut push_unique);
    }
    if selected_categories.contains(&Category::ShaderCache) {
        add_shader_targets(env, &mut push_unique);
    }
    if selected_categories.contains(&Category::DeliveryOpt) {
        push_unique(CleanTarget {
            category: Category::DeliveryOpt,
            label: "Delivery Optimization Cache".to_owned(),
            path: env
                .system_root
                .join("ServiceProfiles")
                .join("NetworkService")
                .join("AppData")
                .join("Local")
                .join("Microsoft")
                .join("Windows")
                .join("DeliveryOptimization")
                .join("Cache"),
            recursive: true,
            file_pattern: None,
        });
    }
    if selected_categories.contains(&Category::DevCache) {
        add_dev_targets(env, &mut push_unique);
    }
    if selected_categories.contains(&Category::WindowsUpdate) {
        push_unique(CleanTarget {
            category: Category::WindowsUpdate,
            label: "SoftwareDistribution Download".to_owned(),
            path: env.system_root.join("SoftwareDistribution").join("Download"),
            recursive: true,
            file_pattern: None,
        });
    }

    targets
}

fn add_temp_targets<F: FnMut(CleanTarget)>(env: &WindowsEnv, push: &mut F) {
    if let Some(local) = &env.local_app_data {
        push(CleanTarget {
            category: Category::UserTemp,
            label: "LocalAppData Temp".to_owned(),
            path: local.join("Temp"),
            recursive: true,
            file_pattern: None,
        });
        push(CleanTarget {
            category: Category::UserTemp,
            label: "Windows INetCache".to_owned(),
            path: local.join("Microsoft").join("Windows").join("INetCache"),
            recursive: true,
            file_pattern: None,
        });
    }
    if let Some(temp) = &env.temp {
        push(CleanTarget {
            category: Category::UserTemp,
            label: "TEMP".to_owned(),
            path: temp.clone(),
            recursive: true,
            file_pattern: None,
        });
    }
    if let Some(tmp) = &env.tmp {
        push(CleanTarget {
            category: Category::UserTemp,
            label: "TMP".to_owned(),
            path: tmp.clone(),
            recursive: true,
            file_pattern: None,
        });
    }
}

fn add_crash_dump_targets<F: FnMut(CleanTarget)>(env: &WindowsEnv, push: &mut F) {
    if let Some(local) = &env.local_app_data {
        for (label, path) in [
            ("User CrashDumps", local.join("CrashDumps")),
            (
                "User WER ReportArchive",
                local
                    .join("Microsoft")
                    .join("Windows")
                    .join("WER")
                    .join("ReportArchive"),
            ),
            (
                "User WER ReportQueue",
                local
                    .join("Microsoft")
                    .join("Windows")
                    .join("WER")
                    .join("ReportQueue"),
            ),
        ] {
            push(CleanTarget {
                category: Category::CrashDumps,
                label: label.to_owned(),
                path,
                recursive: true,
                file_pattern: None,
            });
        }
    }
    if let Some(pd) = &env.program_data {
        for (label, sub) in [
            ("System WER ReportArchive", "ReportArchive"),
            ("System WER ReportQueue", "ReportQueue"),
        ] {
            push(CleanTarget {
                category: Category::CrashDumps,
                label: label.to_owned(),
                path: pd
                    .join("Microsoft")
                    .join("Windows")
                    .join("WER")
                    .join(sub),
                recursive: true,
                file_pattern: None,
            });
        }
    }
}

fn add_shader_targets<F: FnMut(CleanTarget)>(env: &WindowsEnv, push: &mut F) {
    if let Some(local) = &env.local_app_data {
        for (label, path) in [
            ("Direct3D Shader Cache", local.join("D3DSCache")),
            ("NVIDIA DXCache", local.join("NVIDIA").join("DXCache")),
            ("NVIDIA GLCache", local.join("NVIDIA").join("GLCache")),
            ("AMD DxCache", local.join("AMD").join("DxCache")),
            ("AMD GLCache", local.join("AMD").join("GLCache")),
        ] {
            push(CleanTarget {
                category: Category::ShaderCache,
                label: label.to_owned(),
                path,
                recursive: true,
                file_pattern: None,
            });
        }
    }
}

fn add_dev_targets<F: FnMut(CleanTarget)>(env: &WindowsEnv, push: &mut F) {
    if let Some(local) = &env.local_app_data {
        for (label, path) in [
            ("npm Cache", local.join("npm-cache")),
            ("pip Cache", local.join("pip").join("Cache")),
            ("uv Cache", local.join("uv").join("cache")),
            ("NuGet HTTP Cache", local.join("NuGet").join("v3-cache")),
        ] {
            push(CleanTarget {
                category: Category::DevCache,
                label: label.to_owned(),
                path,
                recursive: true,
                file_pattern: None,
            });
        }
    }
    if let Some(profile) = &env.user_profile {
        for (label, path) in [
            (
                "Cargo Registry Cache",
                profile.join(".cargo").join("registry").join("cache"),
            ),
            ("Gradle Caches", profile.join(".gradle").join("caches")),
        ] {
            push(CleanTarget {
                category: Category::DevCache,
                label: label.to_owned(),
                path,
                recursive: true,
                file_pattern: None,
            });
        }
    }
}

fn add_chromium_targets<F>(user_data: &Path, browser: &str, push: &mut F)
where
    F: FnMut(CleanTarget),
{
    for shared in ["ShaderCache", "GrShaderCache"] {
        push(CleanTarget {
            category: Category::BrowserCache,
            label: format!("{browser} {shared}"),
            path: user_data.join(shared),
            recursive: true,
            file_pattern: None,
        });
    }

    for profile_dir in discover_child_dirs(user_data, |name| {
        name.eq_ignore_ascii_case("Default")
            || name.to_ascii_lowercase().starts_with("profile ")
    }) {
        let profile_name = profile_dir
            .file_name()
            .map_or_else(|| "Profile".to_owned(), |n| n.to_string_lossy().into_owned());

        let cache_data = profile_dir.join("Cache").join("Cache_Data");
        if cache_data.is_dir() {
            push(CleanTarget {
                category: Category::BrowserCache,
                label: format!("{browser} ({profile_name}) Cache"),
                path: cache_data,
                recursive: true,
                file_pattern: None,
            });
        } else {
            push(CleanTarget {
                category: Category::BrowserCache,
                label: format!("{browser} ({profile_name}) Cache"),
                path: profile_dir.join("Cache"),
                recursive: true,
                file_pattern: None,
            });
        }

        for sub in ["Code Cache", "GPUCache"] {
            push(CleanTarget {
                category: Category::BrowserCache,
                label: format!("{browser} ({profile_name}) {sub}"),
                path: profile_dir.join(sub),
                recursive: true,
                file_pattern: None,
            });
        }
    }
}

fn add_firefox_targets<F>(profiles_dir: &Path, push: &mut F)
where
    F: FnMut(CleanTarget),
{
    for profile_dir in discover_child_dirs(profiles_dir, |_| true) {
        let profile_name = profile_dir
            .file_name()
            .map_or_else(|| "Profile".to_owned(), |n| n.to_string_lossy().into_owned());
        push(CleanTarget {
            category: Category::BrowserCache,
            label: format!("Firefox ({profile_name}) cache2"),
            path: profile_dir.join("cache2").join("entries"),
            recursive: true,
            file_pattern: None,
        });
        push(CleanTarget {
            category: Category::BrowserCache,
            label: format!("Firefox ({profile_name}) startupCache"),
            path: profile_dir.join("startupCache"),
            recursive: true,
            file_pattern: None,
        });
    }
}

fn discover_child_dirs<P>(parent: &Path, predicate: P) -> Vec<PathBuf>
where
    P: Fn(&str) -> bool,
{
    let Ok(parent_meta) = fs::symlink_metadata(parent) else {
        return Vec::new();
    };
    if is_reparse_point(&parent_meta) || !parent_meta.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(parent) else {
        return Vec::new();
    };

    let mut dirs = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !predicate(&name_str) {
            continue;
        }
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if !is_reparse_point(&meta) && meta.is_dir() {
                dirs.push(path);
            }
        }
    }
    dirs.sort();
    dirs
}
