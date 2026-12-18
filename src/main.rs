#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::process::ExitCode;

use clearc::cli::{ParseOutcome, help_text, parse_args};
use clearc::format::{Style, format_bytes};
use clearc::report::{render_json_report, render_target_list, render_text_report};
use clearc::safety::SafetyPolicy;
use clearc::scanner::{Mode, ScanOptions, run_cleanup};
use clearc::targets::{WindowsEnv, resolve_targets};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config = match parse_args(args) {
        Ok(ParseOutcome::Help) => {
            print!("{}", help_text());
            return ExitCode::SUCCESS;
        }
        Ok(ParseOutcome::Version) => {
            println!("clearc {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Ok(ParseOutcome::Run(cfg)) => cfg,
        Err(msg) => {
            eprintln!("Error: {msg}");
            return ExitCode::from(2);
        }
    };

    let style = Style::detect(config.no_color || config.json);
    let env = WindowsEnv::from_process();
    let policy = SafetyPolicy::windows_c_drive(env.user_profile.clone());
    let targets = resolve_targets(&env, &config.categories);

    if config.list_targets {
        print!("{}", render_target_list(&targets, style));
        return ExitCode::SUCCESS;
    }

    let mut options = ScanOptions::with_min_age_days(config.min_age_days);
    options.include_readonly = config.include_readonly;
    options.record_entries = config.verbose && !config.json;

    if !config.apply {
        let report = run_cleanup(&targets, &policy, &options, Mode::DryRun, config.min_age_days, true);
        print_report(&report, &config, style);
        return ExitCode::SUCCESS;
    }

    if !config.yes {
        let preview = run_cleanup(&targets, &policy, &options, Mode::DryRun, config.min_age_days, true);
        print_report(&preview, &config, style);

        if preview.totals.eligible_files == 0 {
            return ExitCode::SUCCESS;
        }

        match confirm_deletion(preview.totals.eligible_files, preview.totals.eligible_bytes) {
            Ok(true) => {}
            Ok(false) => {
                println!("Aborted. No files were deleted.");
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("Error reading confirmation: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    let apply_report =
        run_cleanup(&targets, &policy, &options, Mode::Apply, config.min_age_days, true);
    print_report(&apply_report, &config, style);
    ExitCode::SUCCESS
}

fn print_report(report: &clearc::scanner::RunReport, config: &clearc::cli::CliConfig, style: Style) {
    if config.json {
        print!("{}", render_json_report(report));
    } else {
        print!("{}", render_text_report(report, config, style));
    }
}

fn confirm_deletion(files: u64, bytes: u64) -> io::Result<bool> {
    print!(
        "\nProceed to delete {files} file(s) ({}) from the listed C:\\ cache folders? [y/N]: ",
        format_bytes(bytes)
    );
    io::stdout().flush()?;

    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    let answer = input.trim();
    Ok(answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes"))
}
