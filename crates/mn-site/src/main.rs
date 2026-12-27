//! Pure-Rust CLI entrypoint for `mn-site build`, `mn-site deploy`, and `mn-site wallpapers`.

use mn_site::pages_deploy::{DeployOptions, deploy_pages};
use mn_site::wallpaper::render_all_wallpapers;
use mn_site::{BuildOptions, SiteTarget, build, verify_output_with_bundles};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
        Some("build") => {
            let target = match arg_val(&args, "--target").as_deref() {
                Some("gh-pages") => SiteTarget::GhPages,
                _ => SiteTarget::Website,
            };
            let island_dir = arg_val(&args, "--island-dir").map(PathBuf::from);
            let arcade_dir = arg_val(&args, "--arcade-dir").map(PathBuf::from);
            let flagship_dir = arg_val(&args, "--flagship-dir").map(PathBuf::from);
            let fonts_dir = arg_val(&args, "--fonts-dir").map(PathBuf::from);
            let expect_island = island_dir.is_some() && matches!(target, SiteTarget::Website);
            let expect_arcade = arcade_dir.is_some() && matches!(target, SiteTarget::Website);
            let expect_flagship = flagship_dir.is_some() && matches!(target, SiteTarget::Website);
            let opts = BuildOptions {
                target,
                repo: PathBuf::from(arg_val(&args, "--repo").unwrap_or_else(|| ".".to_owned())),
                out: PathBuf::from(
                    arg_val(&args, "--out").unwrap_or_else(|| "dist/website".to_owned()),
                ),
                origin: arg_val(&args, "--origin")
                    .unwrap_or_else(|| "https://mandrh.dev".to_owned()),
                base_path: arg_val(&args, "--base-path").unwrap_or_else(|| "/".to_owned()),
                git_sha: env::var("SRX_GIT_SHA").unwrap_or_else(|_| "0000000".to_owned()),
                island_dir,
                arcade_dir,
                flagship_dir,
                fonts_dir,
            };
            build(&opts).and_then(|()| {
                verify_output_with_bundles(&opts.out, expect_island, expect_arcade, expect_flagship)
            })
        }
        Some("deploy") => {
            let opts = DeployOptions {
                dir: PathBuf::from(
                    arg_val(&args, "--dir").unwrap_or_else(|| "dist/website".to_owned()),
                ),
                project: arg_val(&args, "--project").unwrap_or_else(|| "mandrh-web".to_owned()),
                branch: arg_val(&args, "--branch").unwrap_or_else(|| "main".to_owned()),
                account_id: env::var("CLOUDFLARE_ACCOUNT_ID").ok(),
                commit_hash: arg_val(&args, "--commit-hash"),
                dry_run: args.iter().any(|a| a == "--dry-run"),
            };
            deploy_pages(&opts).map(|report| {
                println!(
                    "OK: mn-site deploy project={} files={} dry_run={}",
                    report.project, report.total_files, report.dry_run
                );
            })
        }
        Some("wallpapers") => {
            let out = PathBuf::from(
                arg_val(&args, "--out").unwrap_or_else(|| "dist/wallpapers".to_owned()),
            );
            render_all_wallpapers(&out).map(|()| {
                println!("OK: mn-site wallpapers out={}", out.display());
            })
        }
        _ => {
            eprintln!("Usage: mn-site <build|deploy|wallpapers> [flags]");
            return ExitCode::from(2);
        }
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ERR: {err}");
            ExitCode::FAILURE
        }
    }
}
