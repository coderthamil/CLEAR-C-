#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use clearc::cli::{CliConfig, DEFAULT_MIN_AGE_DAYS, ParseOutcome, parse_args};
use clearc::format::{Style, escape_json, format_bytes};
use clearc::report::{render_json_report, render_text_report};
use clearc::safety::{
    AgeCheck, RejectReason, SafetyPolicy, is_old_enough, is_on_drive, is_protected_path,
    path_strictly_within, path_within, strip_verbatim_prefix, validate_target_root,
    verify_child_for_action,
};
use clearc::scanner::{Mode, ScanOptions, run_cleanup};
use clearc::targets::{Category, CleanTarget, FilePattern, WindowsEnv, resolve_targets};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("clearc_test_{label}_{pid}_{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create isolated test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn test_target(root: &Path) -> CleanTarget {
    CleanTarget {
        category: Category::UserTemp,
        label: "Test Temp".to_owned(),
        path: root.to_path_buf(),
        recursive: true,
        file_pattern: None,
    }
}

#[test]
fn formats_bytes_human_readably() {
    assert_eq!(format_bytes(0), "0 B");
    assert_eq!(format_bytes(512), "512 B");
    assert_eq!(format_bytes(1024), "1.00 KB");
    assert_eq!(format_bytes(1536), "1.50 KB");
    assert_eq!(format_bytes(12 * 1024 * 1024), "12.0 MB");
    assert_eq!(format_bytes(128 * 1024 * 1024), "128 MB");
    assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.00 GB");
}

#[test]
fn escapes_json_strings_properly() {
    assert_eq!(
        escape_json("C:\\Users\\Alice\\a\"b\n\t\u{0007}"),
        r#"C:\\Users\\Alice\\a\"b\n\t\u0007"#
    );
}

#[test]
fn parses_cli_defaults_and_flags() {
    let ParseOutcome::Run(defaults) = parse_args::<[&str; 0], &str>([]).expect("default args")
    else {
        panic!("expected Run outcome");
    };
    assert!(!defaults.apply);
    assert_eq!(defaults.min_age_days, DEFAULT_MIN_AGE_DAYS);
    assert!(defaults.categories.contains(&Category::UserTemp));
    assert!(defaults.categories.contains(&Category::BrowserCache));
    assert!(!defaults.categories.contains(&Category::DevCache));
    assert!(!defaults.categories.contains(&Category::WindowsUpdate));

    let ParseOutcome::Run(custom) = parse_args([
        "--apply",
        "--yes",
        "--min-age-days=3",
        "--category",
        "user-temp,browser-cache",
        "--include-dev",
        "--json",
    ])
    .expect("custom args") else {
        panic!("expected Run outcome");
    };
    assert!(custom.apply);
    assert!(custom.yes);
    assert!(custom.json);
    assert_eq!(custom.min_age_days, 3);
    assert!(custom.categories.contains(&Category::UserTemp));
    assert!(custom.categories.contains(&Category::BrowserCache));
    assert!(custom.categories.contains(&Category::DevCache));
    assert!(!custom.categories.contains(&Category::WindowsTemp));

    assert_eq!(parse_args(["--help"]), Ok(ParseOutcome::Help));
    assert_eq!(parse_args(["-V"]), Ok(ParseOutcome::Version));
}

#[test]
fn rejects_invalid_and_unsafe_cli_combinations() {
    assert!(parse_args(["--apply", "--dry-run"]).is_err());
    assert!(parse_args(["--yes"]).is_err());
    assert!(parse_args(["--apply", "--json"]).is_err());
    assert!(parse_args(["--category", "system32"]).is_err());
    assert!(parse_args(["--category", " , "]).is_err());
    assert!(parse_args(["--min-age-days", "9999"]).is_err());
    assert!(parse_args(["--min-age-days", "-1"]).is_err());
    assert!(parse_args(["--bogus"]).is_err());
}

#[test]
fn drive_and_verbatim_guards_work() {
    assert_eq!(
        strip_verbatim_prefix(Path::new(r"\\?\C:\Windows\Temp")),
        PathBuf::from(r"C:\Windows\Temp")
    );
    assert_eq!(
        strip_verbatim_prefix(Path::new(r"\\?\UNC\server\share\dir")),
        PathBuf::from(r"\\?\UNC\server\share\dir")
    );

    assert!(is_on_drive(Path::new(r"C:\Windows\Temp"), 'C'));
    assert!(is_on_drive(Path::new(r"c:/Users/Alice/AppData/Local/Temp"), 'C'));
    assert!(is_on_drive(Path::new(r"\\?\C:\Windows\Temp"), 'C'));
    assert!(!is_on_drive(Path::new(r"D:\Temp"), 'C'));
    assert!(!is_on_drive(Path::new(r"\\server\share\Temp"), 'C'));
    assert!(!is_on_drive(Path::new(r"\\?\UNC\server\share\Temp"), 'C'));
}

#[test]
fn protected_path_guard_blocks_system_and_personal_dirs() {
    let profile = Path::new(r"C:\Users\Alice");

    for blocked in [
        r"C:\",
        r"C:\Windows",
        r"C:\Windows\System32",
        r"C:\Windows\System32\drivers",
        r"C:\Windows\WinSxS\Manifests",
        r"C:\Windows\Prefetch",
        r"C:\Windows\Installer",
        r"C:\Program Files",
        r"C:\Program Files (x86)\App",
        r"C:\ProgramData",
        r"C:\$Recycle.Bin\S-1-5-21",
        r"C:\Users",
        r"C:\Users\Alice",
        r"C:\Users\Alice\Documents",
        r"C:\Users\Alice\Documents\Temp",
        r"C:\Users\Alice\Desktop",
        r"C:\Users\Alice\Downloads",
        r"C:\Users\Alice\OneDrive\Stuff",
        r"C:\Users\Alice\AppData",
        r"C:\Users\Alice\AppData\Local",
        r"C:\Users\Alice\AppData\Roaming",
    ] {
        assert!(
            is_protected_path(Path::new(blocked), Some(profile)),
            "expected path to be protected: {blocked}"
        );
    }

    for allowed in [
        r"C:\Windows\Temp",
        r"C:\Windows\SoftwareDistribution\Download",
        r"C:\ProgramData\Microsoft\Windows\WER\ReportArchive",
        r"C:\Users\Alice\AppData\Local\Temp",
        r"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Default\Cache\Cache_Data",
        r"C:\Users\Alice\.cargo\registry\cache",
        r"C:\Users\Alice\.gradle\caches",
    ] {
        assert!(
            !is_protected_path(Path::new(allowed), Some(profile)),
            "expected safe cache path to be allowed: {allowed}"
        );
    }
}

#[test]
fn path_containment_respects_component_boundaries() {
    let root = if cfg!(windows) {
        Path::new(r"C:\Users\Alice\AppData\Local\Temp")
    } else {
        Path::new("/tmp/clearc_root")
    };
    let child = root.join("file.tmp");
    let sibling = if cfg!(windows) {
        PathBuf::from(r"C:\Users\Alice\AppData\Local\Temp2\file.tmp")
    } else {
        PathBuf::from("/tmp/clearc_root2/file.tmp")
    };

    assert!(path_within(root, root));
    assert!(!path_strictly_within(root, root));
    assert!(path_strictly_within(&child, root));
    assert!(!path_within(&sibling, root));
}

#[test]
fn verify_child_rejects_traversal_and_root_itself() {
    let temp = TempDir::new("verify");
    let canonical = validate_target_root(temp.path(), &SafetyPolicy::for_tests())
        .expect("validate test root");
    let file = canonical.join("old.tmp");
    fs::write(&file, b"abc").expect("write file");

    assert_eq!(
        verify_child_for_action(&canonical, &canonical).unwrap_err(),
        RejectReason::PathEscape
    );
    assert_eq!(
        verify_child_for_action(&canonical.join("..").join("other"), &canonical).unwrap_err(),
        RejectReason::PathEscape
    );
    assert!(verify_child_for_action(&file, &canonical).is_ok());
}

#[test]
fn age_check_fails_closed_for_future_timestamps() {
    let temp = TempDir::new("age");
    let file = temp.path().join("sample.tmp");
    fs::write(&file, b"hello").expect("write sample");
    let meta = fs::symlink_metadata(&file).expect("metadata");

    let modified = meta.modified().expect("mtime");
    assert_eq!(
        is_old_enough(&meta, Duration::ZERO, modified),
        AgeCheck::Eligible
    );
    assert_eq!(
        is_old_enough(
            &meta,
            Duration::from_secs(60),
            modified + Duration::from_secs(30)
        ),
        AgeCheck::TooRecent
    );
    assert_eq!(
        is_old_enough(
            &meta,
            Duration::from_secs(60),
            modified + Duration::from_secs(60)
        ),
        AgeCheck::Eligible
    );
    assert_eq!(
        is_old_enough(
            &meta,
            Duration::from_secs(60),
            modified - Duration::from_secs(60)
        ),
        AgeCheck::Unknown
    );
}

#[test]
fn browser_targets_only_include_caches_and_deduplicate_temp() {
    let temp = TempDir::new("targets");
    let local = temp.path().join("Local");
    let chrome_default = local
        .join("Google")
        .join("Chrome")
        .join("User Data")
        .join("Default");
    fs::create_dir_all(chrome_default.join("Cache").join("Cache_Data")).expect("chrome cache");
    fs::create_dir_all(chrome_default.join("Cookies")).expect("cookies dir");

    let env = WindowsEnv {
        system_root: temp.path().join("Windows"),
        program_data: Some(temp.path().join("ProgramData")),
        local_app_data: Some(local.clone()),
        user_profile: Some(temp.path().join("Profile")),
        temp: Some(local.join("Temp")),
        tmp: Some(local.join("Temp")),
    };

    let mut cats = BTreeSet::new();
    cats.insert(Category::UserTemp);
    cats.insert(Category::BrowserCache);
    let resolved = resolve_targets(&env, &cats);

    let temp_count = resolved
        .iter()
        .filter(|t| t.label == "LocalAppData Temp" || t.label == "TEMP" || t.label == "TMP")
        .count();
    assert_eq!(temp_count, 1, "identical temp paths must be deduplicated");

    for target in &resolved {
        let lower = target.path.to_string_lossy().to_ascii_lowercase();
        for forbidden in ["cookies", "history", "login data", "bookmarks", "sessions", "extensions"] {
            assert!(
                !lower.contains(forbidden),
                "browser target must never touch {forbidden}: {}",
                target.path.display()
            );
        }
    }
    assert!(
        resolved
            .iter()
            .any(|t| t.path.ends_with(Path::new("Cache").join("Cache_Data")))
    );
}

#[test]
fn file_pattern_matches_thumbnail_and_icon_caches_only() {
    let pattern = FilePattern {
        prefixes: vec!["thumbcache_", "iconcache_"],
        suffix: ".db",
    };
    assert!(pattern.matches("thumbcache_96.db"));
    assert!(pattern.matches("IconCache_256.DB"));
    assert!(!pattern.matches("thumbcache_96.tmp"));
    assert!(!pattern.matches("explorer_settings.db"));
}

#[test]
fn dry_run_preserves_files_and_apply_cleans_safely() {
    let temp = TempDir::new("cleanup");
    let nested = temp.path().join("nested").join("deep");
    fs::create_dir_all(&nested).expect("create nested");
    let f1 = temp.path().join("a.tmp");
    let f2 = nested.join("b.tmp");
    let readonly = temp.path().join("ro.tmp");
    fs::write(&f1, vec![0u8; 100]).expect("write f1");
    fs::write(&f2, vec![0u8; 250]).expect("write f2");
    fs::write(&readonly, vec![0u8; 50]).expect("write readonly");

    let mut perms = fs::metadata(&readonly).expect("ro meta").permissions();
    perms.set_readonly(true);
    fs::set_permissions(&readonly, perms).expect("set readonly");

    let target = test_target(temp.path());
    let policy = SafetyPolicy::for_tests();
    let future_now = SystemTime::now() + Duration::from_secs(10 * 86_400);

    let mut dry_opts = ScanOptions::with_min_age_days(7);
    dry_opts.now = future_now;
    dry_opts.record_entries = true;

    let dry = run_cleanup(
        std::slice::from_ref(&target),
        &policy,
        &dry_opts,
        Mode::DryRun,
        7,
        false,
    );
    assert_eq!(dry.totals.eligible_files, 2);
    assert_eq!(dry.totals.eligible_bytes, 350);
    assert_eq!(dry.totals.deleted_files, 0);
    assert_eq!(dry.totals.skipped_readonly, 1);
    assert!(f1.exists() && f2.exists() && readonly.exists());

    // Ensure dry-run text and JSON render cleanly.
    let ParseOutcome::Run(cfg) = parse_args::<[&str; 0], &str>([]).expect("cfg") else {
        panic!("expected run");
    };
    let text = render_text_report(&dry, &cfg, Style::disabled());
    assert!(text.contains("DRY RUN"));
    let json = render_json_report(&dry);
    assert!(json.contains("\"eligible_files\": 2"));
    assert!(json.contains("\"eligible_bytes\": 350"));

    // Apply without include_readonly: deletes f1, f2, and empty nested/deep + nested; keeps root & ro.tmp.
    let applied = run_cleanup(
        std::slice::from_ref(&target),
        &policy,
        &dry_opts,
        Mode::Apply,
        7,
        false,
    );
    assert_eq!(applied.totals.deleted_files, 2);
    assert_eq!(applied.totals.deleted_bytes, 350);
    assert_eq!(applied.totals.deleted_dirs, 2);
    assert!(!f1.exists());
    assert!(!f2.exists());
    assert!(!nested.exists());
    assert!(temp.path().exists(), "target root must never be deleted");
    assert!(readonly.exists(), "read-only file must be skipped by default");

    // Apply with include_readonly: removes ro.tmp too.
    dry_opts.include_readonly = true;
    let applied_ro = run_cleanup(&[target], &policy, &dry_opts, Mode::Apply, 7, false);
    assert_eq!(applied_ro.totals.deleted_files, 1);
    assert!(!readonly.exists());
}

#[test]
fn recent_files_are_skipped_when_min_age_is_nonzero() {
    let temp = TempDir::new("recent");
    let file = temp.path().join("fresh.tmp");
    fs::write(&file, b"active").expect("write fresh");

    let target = test_target(temp.path());
    let opts = ScanOptions::with_min_age_days(7);
    let report = run_cleanup(
        &[target],
        &SafetyPolicy::for_tests(),
        &opts,
        Mode::Apply,
        7,
        false,
    );
    assert_eq!(report.totals.deleted_files, 0);
    assert_eq!(report.totals.skipped_recent, 1);
    assert!(file.exists());
}

#[test]
fn pattern_target_only_removes_matching_direct_files() {
    let temp = TempDir::new("pattern");
    let match_file = temp.path().join("thumbcache_32.db");
    let keep_file = temp.path().join("settings.db");
    let sub = temp.path().join("sub");
    fs::create_dir_all(&sub).expect("create sub");
    let nested_match = sub.join("thumbcache_96.db");
    fs::write(&match_file, b"1234").expect("write match");
    fs::write(&keep_file, b"5678").expect("write keep");
    fs::write(&nested_match, b"9999").expect("write nested");

    let target = CleanTarget {
        category: Category::Thumbnails,
        label: "Thumbnails".to_owned(),
        path: temp.path().to_path_buf(),
        recursive: false,
        file_pattern: Some(FilePattern {
            prefixes: vec!["thumbcache_", "iconcache_"],
            suffix: ".db",
        }),
    };
    let opts = ScanOptions::with_min_age_days(0);
    let report = run_cleanup(
        &[target],
        &SafetyPolicy::for_tests(),
        &opts,
        Mode::Apply,
        0,
        false,
    );

    assert_eq!(report.totals.deleted_files, 1);
    assert_eq!(report.totals.deleted_dirs, 0);
    assert!(!match_file.exists());
    assert!(keep_file.exists());
    assert!(nested_match.exists());
    assert!(sub.exists());
}

#[test]
fn report_renders_applied_summary() {
    let temp = TempDir::new("applied_report");
    let file = temp.path().join("x.tmp");
    fs::write(&file, b"123456").expect("write file");
    let opts = ScanOptions::with_min_age_days(0);
    let report = run_cleanup(
        &[test_target(temp.path())],
        &SafetyPolicy::for_tests(),
        &opts,
        Mode::Apply,
        0,
        false,
    );
    let cfg = CliConfig {
        apply: true,
        yes: true,
        min_age_days: 0,
        categories: BTreeSet::from([Category::UserTemp]),
        explicit_categories: true,
        include_dev: false,
        include_system: false,
        include_readonly: false,
        list_targets: false,
        verbose: false,
        json: false,
        no_color: true,
    };
    let out = render_text_report(&report, &cfg, Style::disabled());
    assert!(out.contains("APPLIED"));
    assert!(out.contains("6 B"));
}
