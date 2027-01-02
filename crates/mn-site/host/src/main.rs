//! Pure-Rust CLI entrypoint for `mn-site build`, `mn-site check`, `mn-site deploy`, and `mn-site wallpapers`.

use mn_site::{SiteTarget, build, verify_output_with_bundles};
use mn_site_host::Host;
use mn_site_host::cli::{Command, parse_args_os};
use mn_site_host::error::SiteError;
use mn_site_host::pages_deploy::deploy_pages;
use mn_site_host::terminal::sanitize_terminal_text;
use mn_site_host::wallpaper::render_all_wallpapers;
use std::env;
use std::fs;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn main() -> ExitCode {
    let cmd = match parse_args_os(env::args_os().skip(1)) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("ERR: {}", sanitize_terminal_text(&err.to_string()));
            return if matches!(err, SiteError::CliUsage(_)) {
                ExitCode::from(2)
            } else {
                ExitCode::FAILURE
            };
        }
    };
    let res = match cmd {
        Command::Build {
            opts,
            expect_island,
            expect_arcade,
            expect_flagship,
        } => build::<Host>(&opts).and_then(|()| {
            verify_output_with_bundles::<Host>(
                &opts.out,
                expect_island,
                expect_arcade,
                expect_flagship,
            )
        }),
        Command::Check {
            mut opts,
            explicit_out,
            expect_island,
            expect_arcade,
            expect_flagship,
        } => {
            let is_temp = explicit_out.is_none();
            if is_temp {
                let ns = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
                opts.out = env::temp_dir()
                    .join(format!("mn-site-check-{}-{ns}-{seq}", std::process::id()));
            }
            let check_res = build::<Host>(&opts).and_then(|()| {
                verify_output_with_bundles::<Host>(
                    &opts.out,
                    expect_island,
                    expect_arcade,
                    expect_flagship,
                )
            });
            let out_display = sanitize_terminal_text(&opts.out.display().to_string());
            let repo_display = sanitize_terminal_text(&opts.repo.display().to_string());
            let target_label = match opts.target {
                SiteTarget::Website => "website",
                SiteTarget::GhPages => "gh-pages",
            };
            if is_temp {
                let _ = fs::remove_dir_all(&opts.out);
            }
            check_res.map(|()| {
                println!(
                    "OK: mn-site check target={target_label} repo={repo_display} out={out_display}"
                );
            })
        }
        Command::Deploy(opts) => deploy_pages(&opts).map(|report| {
            println!(
                "OK: mn-site deploy project={} files={} dry_run={}",
                sanitize_terminal_text(&report.project),
                report.total_files,
                report.dry_run
            );
        }),
        Command::Wallpapers { out } => {
            let out_display = sanitize_terminal_text(&out.display().to_string());
            render_all_wallpapers(&out).map(|()| {
                println!("OK: mn-site wallpapers out={out_display}");
            })
        }
        Command::Help => {
            println!("Usage: mn-site <build|check|deploy|wallpapers> [flags]");
            Ok(())
        }
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ERR: {}", sanitize_terminal_text(&err.to_string()));
            ExitCode::FAILURE
        }
    }
}
