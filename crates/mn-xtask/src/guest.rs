//! `cargo xtask guest build`: drive pinned containers to build the guest kernel and rootfs.
//!
//! No bind mounts and no shell: files move with `docker cp`, and each command is an argument list.
//! Downloads, sources, and binaries stay in the gitignored `.mn-cache/guest/`.

use crate::fsio;
use crate::guest_recipe::{self as recipe, Digests, Recipe};
use crate::sha256::sha256_file;
use crate::terminal::sanitize_terminal_text;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

const RECIPE_PATH: &str = ".srx/guest-recipe.yaml";
const FRAGMENT_PATH: &str = ".srx/guest-kernel.config";
const INIT_SOURCE: &str = "crates/mn-guest-init/src/main.rs";
const CACHE_DIR: &str = ".mn-cache/guest";
const MANIFEST: &str = "manifest.sha256";
const ARTIFACTS: [&str; 5] = [MANIFEST, "vmlinux", "rootfs.erofs", "kernel.config", "init"];
const MAX_KERNEL_BYTES: u64 = 256 * 1024 * 1024;
const MAX_TARBALL_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_JOBS: usize = 16;

/// The one host tool that the recipe calls.
pub trait Docker {
    fn run(&mut self, args: &[String]) -> Result<(), String>;
}

struct DockerCli;

impl Docker for DockerCli {
    fn run(&mut self, args: &[String]) -> Result<(), String> {
        let shown = sanitize_terminal_text(&args.join(" "));
        // `run --detach` and `rm` print only the container name or ID.
        let quiet = matches!(args.first().map(String::as_str), Some("run" | "rm"));
        let mut command = Command::new("docker");
        command.args(args).stdin(std::process::Stdio::null());
        if quiet {
            command.stdout(std::process::Stdio::null());
        }
        let status = command
            .status()
            .map_err(|e| format!("Failed running docker (is it installed?): {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("docker {shown} failed with {status}."))
        }
    }
}

struct Build<'a> {
    repo_root: &'a Path,
    docker: &'a mut dyn Docker,
    recipe: Recipe,
    fragment: String,
    jobs: usize,
}

pub fn run(repo_root: &Path, options: &[String]) -> Result<(), String> {
    let check_reproducible = parse_options(options)?;
    let jobs = std::thread::available_parallelism()
        .map_or(1, std::num::NonZero::get)
        .min(MAX_JOBS);
    let digests = build(repo_root, &mut DockerCli, jobs, check_reproducible)?;
    let checked = if check_reproducible {
        "two builds match"
    } else {
        "one build, reproducibility not checked"
    };
    println!("OK: guest build passed ({checked}) in {CACHE_DIR}/out/:");
    print!("{}", recipe::manifest(&digests));
    Ok(())
}

fn parse_options(options: &[String]) -> Result<bool, String> {
    match options {
        [] => Ok(false),
        [flag] if flag == "--check-reproducible" => Ok(true),
        _ => Err("Usage: cargo xtask guest build [--check-reproducible]".to_owned()),
    }
}

fn read(repo_root: &Path, rel: &str) -> Result<String, String> {
    fsio::read_regular_utf8_capped(&repo_root.join(rel), fsio::MAX_XTASK_FILE_BYTES, rel)
}

fn remove_if_present(path: &Path) -> Result<(), String> {
    let safe = sanitize_terminal_text(&path.display().to_string());
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(format!("Failed inspecting '{safe}': {err}")),
    };
    if fsio::is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return Err(format!(
            "Refusing to remove symlink or non-regular file '{safe}'."
        ));
    }
    match fs::remove_file(path) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => {
            Err(format!("Failed removing '{safe}': {err}"))
        }
        _ => Ok(()),
    }
}

/// Removes the artifacts of an earlier build, so a failed build leaves none that look current.
fn clear_artifacts(dir: &Path) -> Result<(), String> {
    fsio::ensure_safe_dir_nofollow(dir)?;
    ARTIFACTS
        .iter()
        .try_for_each(|name| remove_if_present(&dir.join(name)))
}

fn digest(path: &Path) -> Result<String, String> {
    sha256_file(path).map_err(|e| {
        let safe = sanitize_terminal_text(&path.display().to_string());
        format!("Failed hashing '{safe}': {e}")
    })
}

fn verify_tarball(path: &Path, expected: &str) -> Result<(), String> {
    let actual = digest(path)?;
    if actual == expected {
        return Ok(());
    }
    let safe = sanitize_terminal_text(&path.display().to_string());
    Err(format!(
        "SHA-256 mismatch for '{safe}': expected {expected}, got {actual}."
    ))
}

fn host_path(path: &Path) -> Result<String, String> {
    let text = path
        .to_str()
        .ok_or_else(|| "Repository path is not valid UTF-8.".to_owned())?;
    if text.is_empty()
        || text.starts_with('-')
        || text
            .chars()
            .any(|c| c.is_control() || crate::terminal::is_invisible_or_bidi(c))
    {
        let safe = sanitize_terminal_text(text);
        return Err(format!("Unsafe host path '{safe}'."));
    }
    Ok(text.to_owned())
}

fn owned(words: &[&str]) -> Vec<String> {
    words.iter().map(|&word| word.to_owned()).collect()
}

impl Build<'_> {
    /// Runs `body` in a new container and removes the container on success and failure.
    fn with_container<T>(
        &mut self,
        name: &str,
        image: &str,
        network: Option<&str>,
        body: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<T, String> {
        let started = self.docker.run(&recipe::run_args(name, image, network));
        let result = started.and_then(|()| body(self));
        let removed = self.docker.run(&owned(&["rm", "--force", name]));
        match (result, removed) {
            (Ok(value), Ok(())) => Ok(value),
            (Ok(_), Err(err)) => Err(err),
            (Err(err), _) => Err(err),
        }
    }

    fn exec(&mut self, name: &str, env: &[String], command: &[String]) -> Result<(), String> {
        self.docker.run(&recipe::exec_args(name, env, command))
    }

    fn copy_in(&mut self, from: &Path, name: &str, to: &str) -> Result<(), String> {
        let _ = fsio::open_regular_nofollow(from, Some(MAX_TARBALL_BYTES), "guest build input")?;
        let args = ["cp".to_owned(), host_path(from)?, format!("{name}:{to}")];
        self.docker.run(&args)
    }

    fn copy_out(&mut self, name: &str, from: &str, to: &Path) -> Result<(), String> {
        if let Some(parent) = to.parent().filter(|p| !p.as_os_str().is_empty()) {
            fsio::ensure_safe_dir_nofollow(parent)?;
        }
        remove_if_present(to)?;
        let args = ["cp".to_owned(), format!("{name}:{from}"), host_path(to)?];
        self.docker.run(&args)?;
        let meta = fs::symlink_metadata(to).map_err(|e| {
            let safe = sanitize_terminal_text(&to.display().to_string());
            format!("Failed inspecting copied artifact '{safe}': {e}")
        })?;
        if fsio::is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
            let safe = sanitize_terminal_text(&to.display().to_string());
            return Err(format!(
                "Refusing symlink or non-regular copied artifact '{safe}'."
            ));
        }
        Ok(())
    }

    /// Returns the cached kernel tarball, fetched with the pinned tools if it is absent.
    fn tarball(&mut self, builder: &str) -> Result<PathBuf, String> {
        let dir = self.repo_root.join(CACHE_DIR).join("downloads");
        fsio::ensure_safe_dir_nofollow(&dir)?;
        let file = format!("linux-{}.tar.xz", self.recipe.kernel_version);
        let cached = dir.join(&file);
        if fs::symlink_metadata(&cached).is_ok() {
            verify_tarball(&cached, &self.recipe.kernel_sha256)
                .map_err(|e| format!("{e} Delete the cached file and run again."))?;
            return Ok(cached);
        }
        let mut curl = owned(&[
            "curl",
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--retry",
            "5",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--output",
            "/build/linux.tar.xz",
        ]);
        curl.push(self.recipe.kernel_url.clone());
        self.exec(builder, &[], &curl)?;
        let part = dir.join(format!("{file}.part"));
        self.copy_out(builder, "/build/linux.tar.xz", &part)?;
        if let Err(err) = verify_tarball(&part, &self.recipe.kernel_sha256) {
            remove_if_present(&part)?;
            return Err(err);
        }
        fsio::verify_existing_real_dir(&dir)?;
        if let Ok(meta) = fs::symlink_metadata(&cached)
            && (fsio::is_symlink_or_reparse(&meta) || !meta.file_type().is_file())
        {
            let safe = sanitize_terminal_text(&cached.display().to_string());
            return Err(format!(
                "Refusing symlink or non-regular cached tarball '{safe}'."
            ));
        }
        fs::rename(&part, &cached).map_err(|e| format!("Failed caching the tarball: {e}"))?;
        Ok(cached)
    }

    fn compile_init(&mut self, name: &str, out: &Path) -> Result<(), String> {
        self.exec(name, &[], &owned(&["mkdir", "-p", "/src", "/out"]))?;
        self.copy_in(&self.repo_root.join(INIT_SOURCE), name, "/src/main.rs")?;
        self.exec(name, &[], &recipe::init_compile_command())?;
        let init = out.join("init");
        self.copy_out(name, "/out/init", &init)?;
        let bytes = fsio::read_regular_file_capped(&init, MAX_KERNEL_BYTES, "guest init")?;
        recipe::check_static_elf(&bytes).map_err(|e| format!("guest init: {e}"))
    }

    fn in_builder(&mut self, name: &str, init_name: &str, out: &Path) -> Result<(), String> {
        for command in recipe::provision_steps(&self.recipe) {
            self.exec(name, &[], &command)?;
        }
        self.exec(name, &[], &owned(&["mkdir", "-p", "/build/rootfs/sbin"]))?;
        let tarball = self.tarball(name)?;
        // Nothing after this point may fetch anything.
        self.docker
            .run(&owned(&["network", "disconnect", "bridge", name]))?;

        self.copy_in(&tarball, name, "/build/linux.tar.xz")?;
        self.copy_in(
            &self.repo_root.join(FRAGMENT_PATH),
            name,
            "/build/fragment.config",
        )?;
        for step in recipe::kernel_steps(&self.recipe, self.jobs) {
            self.exec(name, &step.env, &step.command)?;
        }
        let config = out.join("kernel.config");
        self.copy_out(name, "/build/linux/.config", &config)?;
        let text =
            fsio::read_regular_utf8_capped(&config, fsio::MAX_XTASK_FILE_BYTES, "kernel .config")?;
        recipe::check_kernel_config(&self.fragment, &text)?;
        let kernel = out.join("vmlinux");
        self.copy_out(name, "/build/linux/vmlinux", &kernel)?;
        let bytes = fsio::read_regular_file_capped(&kernel, MAX_KERNEL_BYTES, "vmlinux")?;
        recipe::check_static_elf(&bytes).map_err(|e| format!("vmlinux: {e}"))?;

        let image = self.recipe.init_image.clone();
        self.with_container(init_name, &image, Some("none"), |build| {
            build.compile_init(init_name, out)
        })?;
        let to = format!("/build/rootfs{}", recipe::INIT_PATH);
        self.copy_in(&out.join("init"), name, &to)?;
        remove_if_present(&out.join("init"))?;
        for command in recipe::rootfs_steps(&self.recipe) {
            self.exec(name, &[], &command)?;
        }
        self.copy_out(name, "/build/rootfs.erofs", &out.join("rootfs.erofs"))
    }

    /// One build from new containers into `out`.
    fn once(&mut self, round: u8, out: &Path) -> Result<Digests, String> {
        let pid = std::process::id();
        let name = format!("mandrh-guest-{pid}-builder-{round}");
        let init_name = format!("mandrh-guest-{pid}-init-{round}");
        let image = self.recipe.builder_image.clone();
        self.with_container(&name, &image, None, |build| {
            build.in_builder(&name, &init_name, out)
        })?;
        Ok(Digests {
            kernel: digest(&out.join("vmlinux"))?,
            rootfs: digest(&out.join("rootfs.erofs"))?,
        })
    }
}

fn build(
    repo_root: &Path,
    docker: &mut dyn Docker,
    jobs: usize,
    check_reproducible: bool,
) -> Result<Digests, String> {
    let out = repo_root.join(CACHE_DIR).join("out");
    let repro = repo_root.join(CACHE_DIR).join("repro");
    clear_artifacts(&out)?;
    clear_artifacts(&repro)?;
    let mut build = Build {
        repo_root,
        docker,
        recipe: recipe::parse_recipe(&read(repo_root, RECIPE_PATH)?)?,
        fragment: read(repo_root, FRAGMENT_PATH)?,
        jobs,
    };
    let result = build.once(1, &out).and_then(|first| {
        if check_reproducible {
            let second = build.once(2, &repro)?;
            recipe::compare_digests(&first, &second)?;
            clear_artifacts(&repro)?;
        }
        Ok(first)
    });
    match result {
        Ok(digests) => {
            fsio::write_regular_atomic_nofollow(
                &out.join(MANIFEST),
                recipe::manifest(&digests).as_bytes(),
            )?;
            Ok(digests)
        }
        Err(err) => {
            // A failed build keeps no artifact in `out`.
            clear_artifacts(&out)?;
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::{sha256_file, sha256_hex};
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    const TARBALL: &[u8] = b"fake kernel tarball";

    fn elf() -> Vec<u8> {
        let mut bytes = vec![0u8; 64 + 56];
        bytes[..6].copy_from_slice(b"\x7fELF\x02\x01");
        bytes[18] = 0x3e;
        bytes[32] = 64;
        bytes[54] = 56;
        bytes[56] = 1;
        bytes[64] = 1;
        bytes
    }

    /// A temporary repository with the committed recipe, pinned to the fake tarball.
    struct Repo(PathBuf);

    impl Repo {
        fn new() -> Result<Self, String> {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let root = std::env::temp_dir().join(format!(
                "mn-xtask-guest-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&root);
            let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
            // macOS reaches its temporary directory through a symlink.
            fs::create_dir_all(&root).map_err(|e| e.to_string())?;
            let root = root.canonicalize().map_err(|e| e.to_string())?;
            for rel in [
                ".srx/guest-recipe.yaml",
                ".srx/guest-kernel.config",
                "crates/mn-guest-init/src/main.rs",
            ] {
                let to = root.join(rel);
                fs::create_dir_all(to.parent().ok_or("no parent")?).map_err(|e| e.to_string())?;
                let mut text = fs::read_to_string(source.join(rel)).map_err(|e| e.to_string())?;
                if rel.ends_with(".yaml") {
                    text = text
                        .lines()
                        .map(|line| {
                            if line.starts_with("kernel_sha256:") {
                                format!("kernel_sha256: \"{}\"\n", sha256_hex(TARBALL))
                            } else {
                                format!("{line}\n")
                            }
                        })
                        .collect();
                }
                fs::write(to, text).map_err(|e| e.to_string())?;
            }
            Ok(Self(root))
        }

        fn path(&self, rel: &str) -> PathBuf {
            self.0.join(".mn-cache/guest").join(rel)
        }
    }

    impl Drop for Repo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Records each call and plays the part of the containers in `docker cp`.
    struct Fake {
        calls: Vec<String>,
        config: String,
        tarball: Vec<u8>,
        init: Vec<u8>,
        fail_on: Option<&'static str>,
        rootfs_varies: bool,
        images: usize,
    }

    impl Fake {
        fn new(repo: &Repo) -> Result<Self, String> {
            let fragment = fs::read_to_string(repo.0.join(".srx/guest-kernel.config"))
                .map_err(|e| e.to_string())?;
            Ok(Self {
                calls: Vec::new(),
                config: fragment
                    .lines()
                    .filter(|l| l.ends_with("=y"))
                    .map(|l| format!("{l}\n"))
                    .collect(),
                tarball: TARBALL.to_vec(),
                init: elf(),
                fail_on: None,
                rootfs_varies: false,
                images: 0,
            })
        }

        fn count(&self, needle: &str) -> usize {
            self.calls.iter().filter(|c| c.contains(needle)).count()
        }

        fn position(&self, needle: &str) -> Option<usize> {
            self.calls.iter().position(|c| c.contains(needle))
        }
    }

    impl Docker for Fake {
        fn run(&mut self, args: &[String]) -> Result<(), String> {
            let call = args.join(" ");
            self.calls.push(call.clone());
            if self.fail_on.is_some_and(|needle| call.contains(needle)) {
                return Err(format!("injected failure: {call}"));
            }
            let [verb, from, to] = args else {
                return Ok(());
            };
            if verb != "cp" || !from.starts_with("mandrh-guest-") {
                return Ok(());
            }
            let bytes = match from.rsplit('/').next().unwrap_or_default() {
                "linux.tar.xz" => self.tarball.clone(),
                ".config" => self.config.clone().into_bytes(),
                "vmlinux" => elf(),
                "init" => self.init.clone(),
                "rootfs.erofs" => {
                    self.images += 1;
                    let n = if self.rootfs_varies { self.images } else { 0 };
                    format!("erofs {n}").into_bytes()
                }
                other => return Err(format!("unexpected copy of {other}")),
            };
            fs::write(to, bytes).map_err(|e| e.to_string())
        }
    }

    fn assert_cleaned_up(fake: &Fake) {
        assert_eq!(fake.count("run --detach"), fake.count("rm --force"));
    }

    #[test]
    fn options_accept_only_the_reproducibility_flag() {
        assert_eq!(parse_options(&[]), Ok(false));
        assert_eq!(
            parse_options(&["--check-reproducible".to_owned()]),
            Ok(true)
        );
        assert!(parse_options(&["--fast".to_owned()]).is_err());
    }

    #[test]
    fn a_build_records_the_digest_of_each_artifact() -> Result<(), String> {
        let repo = Repo::new()?;
        let mut fake = Fake::new(&repo)?;
        let digests = build(&repo.0, &mut fake, 4, false)?;

        let kernel = sha256_file(&repo.path("out/vmlinux")).map_err(|e| e.to_string())?;
        let rootfs = sha256_file(&repo.path("out/rootfs.erofs")).map_err(|e| e.to_string())?;
        assert_eq!((&digests.kernel, &digests.rootfs), (&kernel, &rootfs));
        let manifest = fs::read_to_string(repo.path("out/manifest.sha256"));
        assert_eq!(
            manifest.map_err(|e| e.to_string())?,
            format!("{kernel}  vmlinux\n{rootfs}  rootfs.erofs\n")
        );
        assert!(repo.path("downloads/linux-6.18.71.tar.xz").is_file());
        assert!(!repo.path("out/init").exists());
        assert!(fake.position("network disconnect bridge") < fake.position(" tar "));
        assert!(fake.position("curl") < fake.position("network disconnect"));
        assert_eq!(fake.count("--proto-redir =https"), 1);
        assert_eq!(
            fake.count("--network none docker.io/library/rust@sha256:"),
            1
        );
        assert_cleaned_up(&fake);
        Ok(())
    }

    #[test]
    fn a_cached_tarball_is_verified_and_not_fetched_again() -> Result<(), String> {
        let repo = Repo::new()?;
        build(&repo.0, &mut Fake::new(&repo)?, 4, false)?;
        let mut again = Fake::new(&repo)?;
        build(&repo.0, &mut again, 4, false)?;
        assert_eq!(again.count("curl --"), 0);

        fs::write(repo.path("downloads/linux-6.18.71.tar.xz"), b"tampered")
            .map_err(|e| e.to_string())?;
        let mut tampered = Fake::new(&repo)?;
        let err = build(&repo.0, &mut tampered, 4, false)
            .err()
            .unwrap_or_default();
        assert!(err.contains("SHA-256 mismatch"), "{err}");
        assert_eq!(tampered.count("make --silent"), 0);
        assert!(!repo.path("out/manifest.sha256").exists());
        assert_cleaned_up(&tampered);
        Ok(())
    }

    #[test]
    fn a_download_with_the_wrong_digest_is_discarded() -> Result<(), String> {
        let repo = Repo::new()?;
        let mut fake = Fake::new(&repo)?;
        fake.tarball = b"not the pinned bytes".to_vec();
        let err = build(&repo.0, &mut fake, 4, false)
            .err()
            .unwrap_or_default();
        assert!(err.contains("SHA-256 mismatch"), "{err}");
        assert!(!repo.path("downloads/linux-6.18.71.tar.xz").exists());
        assert!(!repo.path("downloads/linux-6.18.71.tar.xz.part").exists());
        assert_eq!(fake.count("make --silent"), 0);
        assert_cleaned_up(&fake);
        Ok(())
    }

    #[test]
    fn a_failed_command_removes_containers_and_the_old_manifest() -> Result<(), String> {
        let repo = Repo::new()?;
        build(&repo.0, &mut Fake::new(&repo)?, 4, false)?;
        for step in [
            "apt-get",
            " vmlinux",
            "rustc",
            "mkfs.erofs",
            "network disconnect",
        ] {
            let mut fake = Fake::new(&repo)?;
            fake.fail_on = Some(step);
            let err = build(&repo.0, &mut fake, 4, false)
                .err()
                .unwrap_or_default();
            assert!(err.contains("injected failure"), "{step}: {err}");
            assert!(!repo.path("out/manifest.sha256").exists(), "{step}");
            assert!(!repo.path("out/rootfs.erofs").exists(), "{step}");
            assert_cleaned_up(&fake);
        }
        Ok(())
    }

    #[test]
    fn a_dropped_symbol_or_a_dynamic_init_stops_the_build() -> Result<(), String> {
        let repo = Repo::new()?;
        let mut fake = Fake::new(&repo)?;
        fake.config = fake.config.replace("CONFIG_VMGENID=y\n", "");
        let err = build(&repo.0, &mut fake, 4, false)
            .err()
            .unwrap_or_default();
        assert!(err.contains("CONFIG_VMGENID"), "{err}");
        assert_eq!(fake.count("mkfs.erofs -T"), 0);

        let mut fake = Fake::new(&repo)?;
        fake.init[64] = 3;
        let err = build(&repo.0, &mut fake, 4, false)
            .err()
            .unwrap_or_default();
        assert!(err.contains("interpreter"), "{err}");
        assert!(!repo.path("out/manifest.sha256").exists());
        Ok(())
    }

    #[test]
    fn the_reproducibility_check_builds_twice_from_new_containers() -> Result<(), String> {
        let repo = Repo::new()?;
        let mut fake = Fake::new(&repo)?;
        build(&repo.0, &mut fake, 4, true)?;
        assert_eq!(fake.count("--jobs=4 vmlinux"), 2);
        assert_eq!(fake.count("run --detach"), 4);
        assert_eq!(fake.count("curl --"), 1);
        assert!(repo.path("out/manifest.sha256").is_file());
        assert_cleaned_up(&fake);

        let mut fake = Fake::new(&repo)?;
        fake.rootfs_varies = true;
        let err = build(&repo.0, &mut fake, 4, true).err().unwrap_or_default();
        assert!(err.contains("not reproducible: rootfs.erofs"), "{err}");
        assert!(!repo.path("out/manifest.sha256").exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn symlink_guards_reject_poisoned_inputs_outputs_and_cache() -> Result<(), String> {
        use std::os::unix::fs::symlink;

        assert!(host_path(Path::new("-flag")).is_err());
        assert!(host_path(Path::new("/tmp/bad\u{202E}path")).is_err());

        let repo = Repo::new()?;
        let outside = repo.0.join("outside.txt");
        fs::write(&outside, b"keep").map_err(|e| e.to_string())?;
        let link = repo.0.join("link.txt");
        symlink(&outside, &link).map_err(|e| e.to_string())?;
        assert!(remove_if_present(&link).is_err());
        assert_eq!(fs::read(&outside).map_err(|e| e.to_string())?, b"keep");

        let init_path = repo.0.join(INIT_SOURCE);
        fs::remove_file(&init_path).map_err(|e| e.to_string())?;
        symlink(&outside, &init_path).map_err(|e| e.to_string())?;
        let err = build(&repo.0, &mut Fake::new(&repo)?, 4, false)
            .err()
            .unwrap_or_default();
        assert!(err.contains("symlink") || err.contains("regular"), "{err}");

        struct SymlinkCopyOut {
            target: PathBuf,
        }
        impl Docker for SymlinkCopyOut {
            fn run(&mut self, args: &[String]) -> Result<(), String> {
                if let [verb, _, to] = args
                    && verb == "cp"
                {
                    symlink(&self.target, to).map_err(|e| e.to_string())?;
                }
                Ok(())
            }
        }
        let repo2 = Repo::new()?;
        let out_file = repo2.path("out/artifact");
        let mut docker = SymlinkCopyOut {
            target: outside.clone(),
        };
        let mut b = Build {
            repo_root: &repo2.0,
            docker: &mut docker,
            recipe: recipe::parse_recipe(&read(&repo2.0, RECIPE_PATH)?)?,
            fragment: read(&repo2.0, FRAGMENT_PATH)?,
            jobs: 1,
        };
        let err = b
            .copy_out("mandrh-guest-test", "/out/init", &out_file)
            .err()
            .unwrap_or_default();
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(fs::read(&outside).map_err(|e| e.to_string())?, b"keep");

        let repo3 = Repo::new()?;
        let dl = repo3.path("downloads");
        fsio::ensure_safe_dir_nofollow(&dl)?;
        symlink(&outside, dl.join("linux-6.18.71.tar.xz")).map_err(|e| e.to_string())?;
        let err = build(&repo3.0, &mut Fake::new(&repo3)?, 4, false)
            .err()
            .unwrap_or_default();
        assert!(err.contains("symlink") || err.contains("regular"), "{err}");
        Ok(())
    }
}
