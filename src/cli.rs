use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::targets::Category;

pub const DEFAULT_MIN_AGE_DAYS: u64 = 7;
pub const MAX_MIN_AGE_DAYS: u64 = 3650;

/// Parsed command-line configuration for `clearc`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct CliConfig {
    pub apply: bool,
    pub yes: bool,
    pub min_age_days: u64,
    pub categories: BTreeSet<Category>,
    pub explicit_categories: bool,
    pub include_dev: bool,
    pub include_system: bool,
    pub include_readonly: bool,
    pub list_targets: bool,
    pub verbose: bool,
    pub json: bool,
    pub no_color: bool,
}

/// Top-level parse outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseOutcome {
    Run(CliConfig),
    Help,
    Version,
}

/// Parses CLI arguments (excluding `argv[0]`).
///
/// # Errors
/// Returns a user-facing error message for unknown flags, missing values, invalid categories,
/// or conflicting flag combinations.
pub fn parse_args<I, S>(args: I) -> Result<ParseOutcome, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut apply = false;
    let mut dry_run = false;
    let mut yes = false;
    let mut min_age_days = DEFAULT_MIN_AGE_DAYS;
    let mut include_dev = false;
    let mut include_system = false;
    let mut include_readonly = false;
    let mut list_targets = false;
    let mut verbose = false;
    let mut json = false;
    let mut no_color = false;
    let mut explicit_categories: BTreeSet<Category> = BTreeSet::new();

    let mut iter = args.into_iter().map(Into::into);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(ParseOutcome::Help),
            "-V" | "--version" => return Ok(ParseOutcome::Version),
            "--apply" => apply = true,
            "--dry-run" => dry_run = true,
            "-y" | "--yes" => yes = true,
            "--include-dev" => include_dev = true,
            "--include-system" => include_system = true,
            "--all" => {
                include_dev = true;
                include_system = true;
            }
            "--include-readonly" => include_readonly = true,
            "--list-targets" => list_targets = true,
            "-v" | "--verbose" => verbose = true,
            "--json" => json = true,
            "--no-color" => no_color = true,
            "--min-age-days" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "Missing value for --min-age-days".to_owned())?;
                min_age_days = parse_min_age_days(&raw)?;
            }
            "--category" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "Missing value for --category".to_owned())?;
                parse_categories_into(&raw, &mut explicit_categories)?;
            }
            other if other.starts_with("--min-age-days=") => {
                let raw = &other["--min-age-days=".len()..];
                min_age_days = parse_min_age_days(raw)?;
            }
            other if other.starts_with("--category=") => {
                let raw = &other["--category=".len()..];
                parse_categories_into(raw, &mut explicit_categories)?;
            }
            other => {
                return Err(format!(
                    "Unknown argument: '{other}'. Run with --help to see available options."
                ));
            }
        }
    }

    if apply && dry_run {
        return Err("Cannot combine --apply with --dry-run.".to_owned());
    }
    if yes && !apply {
        return Err("--yes requires --apply (default mode is already a safe dry run).".to_owned());
    }
    if apply && json && !yes {
        return Err(
            "--apply with --json requires --yes because interactive prompts cannot run in JSON mode."
                .to_owned(),
        );
    }

    let has_explicit = !explicit_categories.is_empty();
    let mut categories = if has_explicit {
        explicit_categories
    } else {
        Category::ALL
            .iter()
            .copied()
            .filter(|c| c.default_enabled())
            .collect()
    };

    if include_dev {
        categories.insert(Category::DevCache);
    }
    if include_system {
        categories.insert(Category::WindowsUpdate);
    }

    Ok(ParseOutcome::Run(CliConfig {
        apply,
        yes,
        min_age_days,
        categories,
        explicit_categories: has_explicit,
        include_dev,
        include_system,
        include_readonly,
        list_targets,
        verbose,
        json,
        no_color,
    }))
}

fn parse_min_age_days(raw: &str) -> Result<u64, String> {
    let value: u64 = raw.trim().parse().map_err(|_| {
        format!("Invalid value for --min-age-days: '{raw}' (expected an integer 0..={MAX_MIN_AGE_DAYS}).")
    })?;
    if value > MAX_MIN_AGE_DAYS {
        return Err(format!(
            "--min-age-days value {value} exceeds maximum allowed ({MAX_MIN_AGE_DAYS})."
        ));
    }
    Ok(value)
}

fn parse_categories_into(raw: &str, out: &mut BTreeSet<Category>) -> Result<(), String> {
    let mut found_any = false;
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(cat) = Category::parse(trimmed) else {
            let valid: Vec<&str> = Category::ALL.iter().map(|c| c.id()).collect();
            return Err(format!(
                "Unknown category: '{trimmed}'. Valid categories: {}",
                valid.join(", ")
            ));
        };
        out.insert(cat);
        found_any = true;
    }
    if !found_any {
        return Err("Empty value provided for --category.".to_owned());
    }
    Ok(())
}

/// Returns concise CLI help documentation.
#[must_use]
pub fn help_text() -> String {
    let mut out = String::from(
        "clearc - Safe, dependency-free Windows C: drive cleaner\n\n\
USAGE:\n    clearc [OPTIONS]\n\n\
By default, clearc runs in safe DRY-RUN mode on drive C: and never deletes files.\n\n\
OPTIONS:\n\
    --apply                 Actually delete eligible files (prompts [y/N] first)\n\
    --dry-run               Preview only without deleting (default)\n\
    -y, --yes               Skip confirmation prompt (requires --apply)\n\
    --min-age-days <N>      Only remove items unmodified for >= N days (default: 7)\n\
    --include-dev           Include opt-in dev caches (npm, pip, uv, NuGet, Cargo, Gradle)\n\
    --include-system        Include opt-in Windows Update download cache\n\
    --all                   Include both --include-dev and --include-system\n\
    --category <NAMES>      Comma-separated categories to run (repeatable)\n\
    --include-readonly      Allow removing read-only files inside safe cache folders\n\
    --list-targets          Show resolved safe target paths on this machine and exit\n\
    -v, --verbose           List individual inspected files\n\
    --json                  Emit structured JSON output\n\
    --no-color              Disable ANSI color output\n\
    -h, --help              Show this help text\n\
    -V, --version           Show version\n\n\
CATEGORIES:\n",
    );

    for cat in Category::ALL {
        let tag = if cat.default_enabled() { "default" } else { "opt-in " };
        let _ = writeln!(
            out,
            "    {:<16} [{tag}] {}",
            cat.id(),
            cat.description()
        );
    }

    out.push_str(
        "\nEXAMPLES:\n\
    clearc                               Preview safe C: drive cleanup (7+ days old)\n\
    clearc --include-dev                 Also preview developer package caches\n\
    clearc --category user-temp --apply  Clean user temp files older than 7 days\n\
    clearc --apply --min-age-days 3      Prompt and clean files older than 3 days\n",
    );
    out
}
