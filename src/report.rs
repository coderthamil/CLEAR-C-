use std::fmt::Write as _;

use crate::cli::CliConfig;
use crate::format::{Style, escape_json, format_bytes};
use crate::scanner::{Mode, RunReport};
use crate::targets::CleanTarget;

/// Renders a human-readable summary report of a scan or cleanup run.
#[must_use]
pub fn render_text_report(report: &RunReport, config: &CliConfig, style: Style) -> String {
    let mut out = String::new();
    append_table(&mut out, report, style);
    append_skipped_summary(&mut out, report);
    append_rejected_and_details(&mut out, report, config, style);
    append_footer(&mut out, report, config, style);
    out
}

fn append_table(out: &mut String, report: &RunReport, style: Style) {
    let header = match report.mode {
        Mode::DryRun => style.bold("clearc - C: Drive Safe Cleanup (DRY RUN)"),
        Mode::Apply => style.bold("clearc - C: Drive Safe Cleanup (APPLIED)"),
    };
    let _ = writeln!(out, "{header}");
    let _ = writeln!(
        out,
        "{}",
        style.dim(&format!(
            "Minimum age: {} day(s) | Targets scanned: {} | Drive guard: C:\\ only",
            report.min_age_days, report.targets_scanned
        ))
    );
    out.push('\n');

    let size_col = if report.mode == Mode::Apply { "Freed" } else { "Reclaimable" };
    let _ = writeln!(
        out,
        "{:<24} {:>9} {:>12} {:>10}",
        style.bold("Category"),
        style.bold("Files"),
        style.bold(size_col),
        style.bold("Skipped")
    );
    let _ = writeln!(out, "{}", "-".repeat(59));

    for (cat, stats) in &report.categories {
        let (files, bytes) = if report.mode == Mode::Apply {
            (stats.deleted_files, stats.deleted_bytes)
        } else {
            (stats.eligible_files, stats.eligible_bytes)
        };
        let size_str = format_bytes(bytes);
        let size_colored = if bytes > 0 {
            if report.mode == Mode::Apply {
                style.green(&format!("{size_str:>12}"))
            } else {
                style.cyan(&format!("{size_str:>12}"))
            }
        } else {
            style.dim(&format!("{size_str:>12}"))
        };
        let _ = writeln!(
            out,
            "{:<24} {:>9} {size_colored} {:>10}",
            cat.display_name(),
            files,
            stats.total_skipped()
        );
    }

    let _ = writeln!(out, "{}", "-".repeat(59));
    let (total_files, total_bytes) = if report.mode == Mode::Apply {
        (report.totals.deleted_files, report.totals.deleted_bytes)
    } else {
        (report.totals.eligible_files, report.totals.eligible_bytes)
    };
    let total_line = format!(
        "{:<24} {:>9} {:>12} {:>10}",
        "Total",
        total_files,
        format_bytes(total_bytes),
        report.totals.total_skipped()
    );
    let _ = writeln!(out, "{}", style.bold(&total_line));

    if report.mode == Mode::Apply && report.totals.deleted_dirs > 0 {
        let _ = writeln!(
            out,
            "{}",
            style.dim(&format!(
                "Empty directories removed: {}",
                report.totals.deleted_dirs
            ))
        );
    }
}

fn append_skipped_summary(out: &mut String, report: &RunReport) {
    if report.totals.total_skipped() == 0 {
        return;
    }
    out.push('\n');
    let mut parts = Vec::new();
    for (count, label) in [
        (report.totals.skipped_recent, "too recent"),
        (report.totals.skipped_readonly, "read-only"),
        (report.totals.skipped_reparse, "symlink/junction"),
        (report.totals.skipped_locked_or_denied, "locked/denied"),
        (report.totals.skipped_unknown_age, "unknown age"),
        (report.totals.skipped_protected, "protected"),
    ] {
        if count > 0 {
            parts.push(format!("{count} {label}"));
        }
    }
    let _ = writeln!(out, "Skipped: {}", parts.join(", "));
}

fn append_rejected_and_details(
    out: &mut String,
    report: &RunReport,
    config: &CliConfig,
    style: Style,
) {
    if !report.rejected_targets.is_empty() {
        out.push('\n');
        let _ = writeln!(out, "{}", style.yellow("Safety-rejected target paths:"));
        for rejected in &report.rejected_targets {
            let _ = writeln!(
                out,
                "  - {} ({}): {}",
                rejected.label,
                rejected.path.display(),
                rejected.reason.describe()
            );
        }
    }
    if config.verbose && !report.entries.is_empty() {
        out.push('\n');
        let _ = writeln!(out, "{}", style.bold("File details:"));
        for entry in &report.entries {
            let _ = writeln!(
                out,
                "  [{:<20}] {:>10}  {}",
                entry.action.tag(),
                format_bytes(entry.bytes),
                entry.path.display()
            );
        }
    }
}

fn append_footer(out: &mut String, report: &RunReport, config: &CliConfig, style: Style) {
    if let Some(rb) = report.recycle_bin {
        out.push('\n');
        let _ = writeln!(
            out,
            "{}",
            style.dim(&format!(
                "Note: Recycle Bin contains {} file(s) (~{}). Not touched by clearc — empty it from the Desktop icon if desired.",
                rb.files,
                format_bytes(rb.bytes)
            ))
        );
    }

    if report.mode == Mode::DryRun {
        out.push('\n');
        if report.totals.eligible_files > 0 {
            let _ = writeln!(
                out,
                "{}",
                style.yellow("No files were deleted. Re-run with --apply to remove eligible items.")
            );
        } else {
            let _ = writeln!(out, "{}", style.green("Nothing eligible to clean right now."));
        }
        if !config.explicit_categories && (!config.include_dev || !config.include_system) {
            let mut flags = Vec::new();
            if !config.include_dev {
                flags.push("--include-dev");
            }
            if !config.include_system {
                flags.push("--include-system");
            }
            let _ = writeln!(
                out,
                "{}",
                style.dim(&format!(
                    "Tip: Pass {} to also inspect opt-in caches.",
                    flags.join(" / ")
                ))
            );
        }
    }
}

/// Renders the resolved target allowlist for `--list-targets`.
#[must_use]
pub fn render_target_list(targets: &[CleanTarget], style: Style) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}", style.bold("Resolved allowlisted targets:"));
    for target in targets {
        let mode = if target.file_pattern.is_some() {
            "pattern"
        } else if target.recursive {
            "recursive"
        } else {
            "flat"
        };
        let exists = if target.path.exists() { "present" } else { "absent" };
        let _ = writeln!(
            out,
            "  [{:<14}] {:<34} ({mode}, {exists})\n                   {}",
            target.category.id(),
            target.label,
            target.path.display()
        );
    }
    out
}

/// Renders a structured JSON report without external serialization dependencies.
#[must_use]
pub fn render_json_report(report: &RunReport) -> String {
    let mut out = String::new();
    let mode = match report.mode {
        Mode::DryRun => "dry-run",
        Mode::Apply => "apply",
    };

    out.push_str("{\n");
    let _ = writeln!(out, "  \"mode\": \"{mode}\",");
    let _ = writeln!(out, "  \"min_age_days\": {},", report.min_age_days);
    let _ = writeln!(out, "  \"targets_scanned\": {},", report.targets_scanned);
    out.push_str("  \"totals\": {\n");
    let _ = writeln!(out, "    \"eligible_files\": {},", report.totals.eligible_files);
    let _ = writeln!(out, "    \"eligible_bytes\": {},", report.totals.eligible_bytes);
    let _ = writeln!(out, "    \"deleted_files\": {},", report.totals.deleted_files);
    let _ = writeln!(out, "    \"deleted_bytes\": {},", report.totals.deleted_bytes);
    let _ = writeln!(out, "    \"deleted_dirs\": {},", report.totals.deleted_dirs);
    let _ = writeln!(out, "    \"skipped_recent\": {},", report.totals.skipped_recent);
    let _ = writeln!(
        out,
        "    \"skipped_readonly\": {},",
        report.totals.skipped_readonly
    );
    let _ = writeln!(
        out,
        "    \"skipped_reparse\": {},",
        report.totals.skipped_reparse
    );
    let _ = writeln!(
        out,
        "    \"skipped_locked_or_denied\": {},",
        report.totals.skipped_locked_or_denied
    );
    let _ = writeln!(
        out,
        "    \"skipped_unknown_age\": {},",
        report.totals.skipped_unknown_age
    );
    let _ = writeln!(
        out,
        "    \"skipped_protected\": {}",
        report.totals.skipped_protected
    );
    out.push_str("  },\n");

    out.push_str("  \"categories\": [\n");
    for (idx, (cat, stats)) in report.categories.iter().enumerate() {
        let comma = if idx + 1 < report.categories.len() { "," } else { "" };
        out.push_str("    {\n");
        let _ = writeln!(out, "      \"id\": \"{}\",", escape_json(cat.id()));
        let _ = writeln!(
            out,
            "      \"name\": \"{}\",",
            escape_json(cat.display_name())
        );
        let _ = writeln!(out, "      \"eligible_files\": {},", stats.eligible_files);
        let _ = writeln!(out, "      \"eligible_bytes\": {},", stats.eligible_bytes);
        let _ = writeln!(out, "      \"deleted_files\": {},", stats.deleted_files);
        let _ = writeln!(out, "      \"deleted_bytes\": {},", stats.deleted_bytes);
        let _ = writeln!(out, "      \"deleted_dirs\": {},", stats.deleted_dirs);
        let _ = writeln!(out, "      \"skipped_total\": {}", stats.total_skipped());
        let _ = writeln!(out, "    }}{comma}");
    }
    out.push_str("  ],\n");

    out.push_str("  \"rejected_targets\": [\n");
    for (idx, rej) in report.rejected_targets.iter().enumerate() {
        let comma = if idx + 1 < report.rejected_targets.len() { "," } else { "" };
        let path_s = rej.path.to_string_lossy();
        let reason_s = rej.reason.describe();
        out.push_str("    {\n");
        let _ = writeln!(out, "      \"category\": \"{}\",", escape_json(rej.category.id()));
        let _ = writeln!(out, "      \"label\": \"{}\",", escape_json(&rej.label));
        let _ = writeln!(out, "      \"path\": \"{}\",", escape_json(&path_s));
        let _ = writeln!(out, "      \"reason\": \"{}\"", escape_json(&reason_s));
        let _ = writeln!(out, "    }}{comma}");
    }
    out.push_str("  ],\n");

    match report.recycle_bin {
        Some(rb) => {
            let _ = writeln!(
                out,
                "  \"recycle_bin\": {{ \"files\": {}, \"bytes\": {} }}",
                rb.files, rb.bytes
            );
        }
        None => {
            out.push_str("  \"recycle_bin\": null\n");
        }
    }
    out.push_str("}\n");
    out
}
