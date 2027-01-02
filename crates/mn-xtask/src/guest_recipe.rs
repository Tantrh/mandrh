//! Pure rules for `cargo xtask guest build`: pins, kernel config, commands, and artifacts.

use crate::terminal::sanitize_terminal_text;

const KERNEL_URL_PREFIX: &str = "https://cdn.kernel.org/pub/linux/kernel/";
const SNAPSHOT_HOST: &str = "http://snapshot.debian.org/archive";
const RUST_TARGET: &str = "x86_64-unknown-linux-musl";
/// Directories that the guest needs as mount points on a read-only root.
const MOUNT_POINTS: [&str; 5] = ["dev", "proc", "run", "sys", "tmp"];
/// Where the rootfs holds its init, relative to the guest root.
pub const INIT_PATH: &str = "/sbin/init";
/// A container stops and removes itself after this time if the xtask is killed.
const CONTAINER_TTL_SECS: &str = "7200";

/// Pinned inputs from `.srx/guest-recipe.yaml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipe {
    pub kernel_version: String,
    pub kernel_url: String,
    pub kernel_sha256: String,
    pub builder_image: String,
    pub init_image: String,
    pub apt_snapshot: String,
    pub apt_packages: Vec<String>,
    pub source_date_epoch: u64,
    pub rootfs_uuid: String,
}

/// Symbols that the guest cannot do without, whatever the fragment says.
pub const REQUIRED_SYMBOLS: &[&str] = &[
    "CONFIG_ACPI",
    "CONFIG_DEVTMPFS",
    "CONFIG_DEVTMPFS_MOUNT",
    "CONFIG_EROFS_FS",
    "CONFIG_HW_RANDOM_VIRTIO",
    "CONFIG_SERIAL_8250",
    "CONFIG_SERIAL_8250_CONSOLE",
    "CONFIG_VIRTIO_BLK",
    "CONFIG_VIRTIO_MMIO",
    "CONFIG_VIRTIO_VSOCKETS",
    "CONFIG_VMGENID",
];

/// Kernel and rootfs digests of one build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Digests {
    pub kernel: String,
    pub rootfs: String,
}

/// One command inside a container, with its environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub env: Vec<String>,
    pub command: Vec<String>,
}

const KEYS: [&str; 10] = [
    "schema_version",
    "kernel_version",
    "kernel_url",
    "kernel_sha256",
    "builder_image",
    "init_image",
    "apt_snapshot",
    "apt_packages",
    "source_date_epoch",
    "rootfs_uuid",
];

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

fn is_kernel_version(value: &str) -> bool {
    value.split('.').count() >= 2 && value.split('.').all(is_digits)
}

fn is_pinned_image(value: &str) -> bool {
    value.split_once("@sha256:").is_some_and(|(name, digest)| {
        !name.contains("..")
            && !name.contains("//")
            && name.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"./_-".contains(&b))
            && is_lower_hex(digest, 64)
    })
}

fn is_safe_kernel_url(value: &str, tarball: &str) -> bool {
    let Some(rest) = value.strip_prefix(KERNEL_URL_PREFIX) else {
        return false;
    };
    if rest.is_empty()
        || rest.starts_with('/')
        || !value.ends_with(tarball)
        || rest.contains("..")
        || rest.contains("//")
    {
        return false;
    }
    rest.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_'))
}

fn is_snapshot(value: &str) -> bool {
    value
        .strip_suffix('Z')
        .and_then(|rest| rest.split_once('T'))
        .is_some_and(|(date, time)| {
            date.len() == 8 && time.len() == 6 && is_digits(date) && is_digits(time)
        })
}

/// Debian package name. A leading letter or digit keeps it from being an `apt-get` option.
fn is_package(value: &str) -> bool {
    value
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+-.".contains(&b))
}

fn is_uuid(value: &str) -> bool {
    let groups: Vec<&str> = value.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(group, len)| is_lower_hex(group, len))
}

/// Strictly parses the flat `key: "value"` recipe. Every value reaches a command line.
pub fn parse_recipe(raw: &str) -> Result<Recipe, String> {
    let mut values: [Option<String>; KEYS.len()] = Default::default();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let safe = sanitize_terminal_text(line);
        let (key, value) = line
            .split_once(": ")
            .and_then(|(key, value)| {
                let value = value.strip_prefix('"')?.strip_suffix('"')?;
                Some((key, value))
            })
            .ok_or_else(|| format!("Malformed recipe line: '{safe}'."))?;
        let slot = KEYS
            .iter()
            .position(|known| *known == key)
            .and_then(|index| values.get_mut(index))
            .ok_or_else(|| format!("Unknown recipe key: '{safe}'."))?;
        if slot.replace(value.to_owned()).is_some() {
            return Err(format!("Duplicate recipe key: '{safe}'."));
        }
    }
    let take = |key: &str, valid: &dyn Fn(&str) -> bool| -> Result<String, String> {
        let value = KEYS
            .iter()
            .position(|known| *known == key)
            .and_then(|index| values.get(index)?.clone())
            .ok_or_else(|| format!("Recipe key '{key}' is missing."))?;
        if valid(&value) {
            Ok(value)
        } else {
            let safe = sanitize_terminal_text(&value);
            Err(format!(
                "Recipe key '{key}' has a rejected value: '{safe}'."
            ))
        }
    };
    take("schema_version", &|v| v == "1")?;
    let kernel_version = take("kernel_version", &is_kernel_version)?;
    let tarball = format!("/linux-{kernel_version}.tar.xz");
    let kernel_url = take("kernel_url", &|v| is_safe_kernel_url(v, &tarball))?;
    let apt_packages = take("apt_packages", &|v| v.split(' ').all(is_package))?;
    let source_date_epoch = take("source_date_epoch", &is_digits)?
        .parse()
        .map_err(|e| format!("Recipe key 'source_date_epoch' is out of range: {e}"))?;
    Ok(Recipe {
        kernel_version,
        kernel_url,
        kernel_sha256: take("kernel_sha256", &|v| is_lower_hex(v, 64))?,
        builder_image: take("builder_image", &is_pinned_image)?,
        init_image: take("init_image", &is_pinned_image)?,
        apt_snapshot: take("apt_snapshot", &is_snapshot)?,
        apt_packages: apt_packages.split(' ').map(str::to_owned).collect(),
        source_date_epoch,
        rootfs_uuid: take("rootfs_uuid", &is_uuid)?,
    })
}

/// Fails unless the final `.config` kept every `=y` request and every required symbol.
///
/// Kconfig drops a request without an error when a dependency is not met.
pub fn check_kernel_config(fragment: &str, config: &str) -> Result<(), String> {
    let built_in = |symbol: &str| {
        config
            .lines()
            .any(|line| line.strip_suffix("=y") == Some(symbol))
    };
    let mut wanted: Vec<&str> = REQUIRED_SYMBOLS.to_vec();
    let mut unwanted = Vec::new();
    for line in fragment.lines() {
        if let Some(symbol) = line.strip_suffix("=y") {
            wanted.push(symbol);
        } else if let Some(symbol) = line
            .strip_prefix("# ")
            .and_then(|rest| rest.strip_suffix(" is not set"))
        {
            unwanted.push(symbol);
        }
    }
    wanted.sort_unstable();
    wanted.dedup();
    let missing: Vec<&str> = wanted.into_iter().filter(|s| !built_in(s)).collect();
    let extra: Vec<&str> = unwanted
        .into_iter()
        .filter(|symbol| {
            config
                .lines()
                .filter_map(|line| line.split_once('='))
                .any(|(name, _)| name == *symbol)
        })
        .collect();
    if missing.is_empty() && extra.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "Kernel .config check failed. Not built in: [{}]. Must be unset: [{}].",
            sanitize_terminal_text(&missing.join(", ")),
            sanitize_terminal_text(&extra.join(", "))
        ))
    }
}

fn le(bytes: &[u8], at: usize, len: usize) -> Result<u64, String> {
    at.checked_add(len)
        .and_then(|end| bytes.get(at..end))
        .map(|field| {
            field
                .iter()
                .rev()
                .fold(0, |acc, b| (acc << 8) | u64::from(*b))
        })
        .ok_or_else(|| "ELF file is truncated.".to_owned())
}

/// Fails unless `bytes` is an x86_64 ELF file that needs no program interpreter.
pub fn check_static_elf(bytes: &[u8]) -> Result<(), String> {
    const PT_INTERP: u64 = 3;
    const EM_X86_64: u64 = 0x3e;
    if !bytes.starts_with(b"\x7fELF\x02\x01") {
        return Err("Not a 64-bit little-endian ELF file.".to_owned());
    }
    if le(bytes, 18, 2)? != EM_X86_64 {
        return Err("ELF file is not for x86_64.".to_owned());
    }
    let table = usize::try_from(le(bytes, 32, 8)?).map_err(|_| "ELF file is truncated.")?;
    let size = le(bytes, 54, 2)? as usize;
    for index in 0..le(bytes, 56, 2)? as usize {
        let at = table.saturating_add(index.saturating_mul(size));
        if at.saturating_add(size) > bytes.len() {
            return Err("ELF program header table is truncated.".to_owned());
        }
        if le(bytes, at, 4)? == PT_INTERP {
            return Err("ELF file needs a program interpreter, so it is not static.".to_owned());
        }
    }
    Ok(())
}

/// Fails unless two builds gave the same kernel and rootfs.
pub fn compare_digests(first: &Digests, second: &Digests) -> Result<(), String> {
    let differing: Vec<String> = [
        ("vmlinux", &first.kernel, &second.kernel),
        ("rootfs.erofs", &first.rootfs, &second.rootfs),
    ]
    .into_iter()
    .filter(|(_, a, b)| a != b)
    .map(|(name, a, b)| format!("{name} {a} != {b}"))
    .collect();
    if differing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "Build is not reproducible: {}.",
            differing.join("; ")
        ))
    }
}

/// Manifest in the `sha256sum --check` format.
pub fn manifest(digests: &Digests) -> String {
    format!(
        "{}  vmlinux\n{}  rootfs.erofs\n",
        digests.kernel, digests.rootfs
    )
}

fn words(text: &str) -> Vec<String> {
    text.split_ascii_whitespace().map(str::to_owned).collect()
}

/// `docker` arguments that start a disposable container.
pub fn run_args(name: &str, image: &str, network: Option<&str>) -> Vec<String> {
    let mut args = words("run --detach --rm --platform linux/amd64 --name");
    args.push(name.to_owned());
    if let Some(network) = network {
        args.extend(["--network".to_owned(), network.to_owned()]);
    }
    args.extend([
        image.to_owned(),
        "sleep".to_owned(),
        CONTAINER_TTL_SECS.to_owned(),
    ]);
    args
}

/// `docker` arguments that run one command in a container, without a shell.
pub fn exec_args(name: &str, env: &[String], command: &[String]) -> Vec<String> {
    let mut args = vec!["exec".to_owned()];
    for pair in env {
        args.extend(["--env".to_owned(), pair.clone()]);
    }
    args.push(name.to_owned());
    args.extend_from_slice(command);
    args
}

/// Commands that install the build tools from the pinned Debian snapshot.
pub fn provision_steps(recipe: &Recipe) -> Vec<Vec<String>> {
    // The image lists `deb.debian.org`; point each list at the same snapshot.
    let rewrite = format!(
        r"s|^URIs: http://deb.debian.org/\(.*\)$|URIs: {SNAPSHOT_HOST}/\1/{}|",
        recipe.apt_snapshot
    );
    let mut sed = words("sed -i -e");
    sed.push(rewrite);
    sed.push("/etc/apt/sources.list.d/debian.sources".to_owned());
    // A snapshot `Release` file expires; apt still verifies its signature.
    let apt = "apt-get -o Acquire::Retries=5 -o Acquire::Check-Valid-Until=false";
    let mut install = words(apt);
    install.extend(words("install --yes --no-install-recommends"));
    install.extend(recipe.apt_packages.iter().cloned());
    vec![sed, words(&format!("{apt} update")), install]
}

/// Commands that build `vmlinux` from `/build/linux.tar.xz` and `/build/fragment.config`.
pub fn kernel_steps(recipe: &Recipe, jobs: usize) -> Vec<Step> {
    let epoch = recipe.source_date_epoch;
    let env = vec![
        format!("KBUILD_BUILD_TIMESTAMP=@{epoch}"),
        "KBUILD_BUILD_USER=mandrh".to_owned(),
        "KBUILD_BUILD_HOST=mandrh".to_owned(),
        "KBUILD_BUILD_VERSION=1".to_owned(),
        format!("SOURCE_DATE_EPOCH={epoch}"),
        "LC_ALL=C".to_owned(),
        "TZ=UTC".to_owned(),
    ];
    let make = "make --silent --directory=/build/linux ARCH=x86_64";
    [
        "mkdir -p /build/linux".to_owned(),
        "tar --extract --file=/build/linux.tar.xz --directory=/build/linux --strip-components=1"
            .to_owned(),
        format!("{make} KCONFIG_ALLCONFIG=/build/fragment.config allnoconfig"),
        format!("{make} --jobs={jobs} vmlinux"),
    ]
    .iter()
    .map(|command| Step {
        env: env.clone(),
        command: words(command),
    })
    .collect()
}

/// `rustc` command that compiles `/src/main.rs` to a static `/out/init`.
pub fn init_compile_command() -> Vec<String> {
    words(&format!(
        "rustc --edition 2024 --crate-name mn_guest_init --target {RUST_TARGET} \
         -C target-feature=+crt-static -C opt-level=z -C codegen-units=1 -C panic=abort \
         -C strip=symbols -o /out/init /src/main.rs"
    ))
}

/// Commands that stage `/build/rootfs` around its init and pack the EROFS image.
pub fn rootfs_steps(recipe: &Recipe) -> Vec<Vec<String>> {
    let dirs: Vec<String> = MOUNT_POINTS
        .iter()
        .chain(&["sbin"])
        .map(|dir| format!("/build/rootfs/{dir}"))
        .collect();
    let mut mkdir = words("mkdir -p");
    mkdir.extend(dirs.iter().cloned());
    let mut chmod = words(&format!(
        "chmod 0755 /build/rootfs /build/rootfs{INIT_PATH}"
    ));
    chmod.extend(dirs);
    let mkfs = words(&format!(
        "mkfs.erofs -T {} -U {} --all-root -x-1 /build/rootfs.erofs /build/rootfs",
        recipe.source_date_epoch, recipe.rootfs_uuid
    ));
    vec![mkdir, chmod, mkfs]
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA_A: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn repo_file(rel: &str) -> Result<String, String> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        std::fs::read_to_string(root.join(rel)).map_err(|e| format!("{rel}: {e}"))
    }

    pub fn committed() -> Result<Recipe, String> {
        parse_recipe(&repo_file(".srx/guest-recipe.yaml")?)
    }

    fn mutate(key: &str, value: &str) -> Result<String, String> {
        let raw = repo_file(".srx/guest-recipe.yaml")?;
        let prefix = format!("{key}:");
        Ok(raw
            .lines()
            .map(|line| {
                if line.starts_with(&prefix) {
                    format!("{key}: \"{value}\"\n")
                } else {
                    format!("{line}\n")
                }
            })
            .collect())
    }

    #[test]
    fn committed_recipe_parses() -> Result<(), String> {
        let recipe = committed()?;
        assert_eq!(recipe.kernel_version, "6.18.71");
        assert!(recipe.builder_image.contains("@sha256:"));
        assert!(recipe.init_image.contains("@sha256:"));
        assert!(recipe.apt_packages.iter().any(|p| p == "erofs-utils"));
        Ok(())
    }

    #[test]
    fn recipe_rejects_url_smuggling_and_image_traversal() -> Result<(), String> {
        let bad = [
            (
                "kernel_url",
                "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.18.71.tar.xz?x=/linux-6.18.71.tar.xz",
            ),
            (
                "kernel_url",
                "https://cdn.kernel.org/pub/linux/kernel/v6.x/a#b/linux-6.18.71.tar.xz",
            ),
            (
                "kernel_url",
                "https://cdn.kernel.org/pub/linux/kernel/@evil/linux-6.18.71.tar.xz",
            ),
            (
                "kernel_url",
                "https://cdn.kernel.org/pub/linux/kernel/v6.x/a b/linux-6.18.71.tar.xz",
            ),
            (
                "kernel_url",
                "https://cdn.kernel.org/pub/linux/kernel/%2e%2e/linux-6.18.71.tar.xz",
            ),
            (
                "kernel_url",
                "https://cdn.kernel.org/pub/linux/kernel//v6.x/linux-6.18.71.tar.xz",
            ),
            (
                "kernel_url",
                "https://cdn.kernel.org/pub/linux/kernel/v6.x/\u{202E}/linux-6.18.71.tar.xz",
            ),
            (
                "builder_image",
                "docker.io/library/../debian@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979",
            ),
            (
                "builder_image",
                "docker.io//library/debian@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979",
            ),
        ];
        for (key, value) in bad {
            let err = parse_recipe(&mutate(key, value)?).err();
            assert!(
                err.as_deref().is_some_and(|e| e.contains(key)),
                "{key}={value}: {err:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn recipe_rejects_unpinned_or_unsafe_values() -> Result<(), String> {
        let bad = [
            ("schema_version", "2"),
            ("kernel_version", "6.18.71;id"),
            (
                "kernel_url",
                "http://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.18.71.tar.xz",
            ),
            ("kernel_url", "https://example.com/linux-6.18.71.tar.xz"),
            (
                "kernel_url",
                "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.18.70.tar.xz",
            ),
            ("kernel_sha256", "abc"),
            ("builder_image", "docker.io/library/debian:trixie"),
            (
                "builder_image",
                "-v@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979",
            ),
            ("init_image", "rust@sha256:short"),
            ("apt_snapshot", "latest"),
            ("apt_packages", "make $(id)"),
            ("apt_packages", "--allow-unauthenticated"),
            ("apt_packages", ""),
            ("source_date_epoch", "now"),
            ("rootfs_uuid", "random"),
        ];
        for (key, value) in bad {
            let err = parse_recipe(&mutate(key, value)?).err();
            assert!(
                err.as_deref().is_some_and(|e| e.contains(key)),
                "{key}={value}: {err:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn recipe_rejects_missing_duplicate_and_unknown_keys() -> Result<(), String> {
        let raw = repo_file(".srx/guest-recipe.yaml")?;
        let missing: String = raw
            .lines()
            .filter(|l| !l.starts_with("rootfs_uuid:"))
            .map(|l| format!("{l}\n"))
            .collect();
        let duplicate = format!("{raw}rootfs_uuid: \"{SHA_A}\"\n");
        let unknown = format!("{raw}extra: \"1\"\n");
        for (text, needle) in [
            (missing, "rootfs_uuid"),
            (duplicate, "Duplicate"),
            (unknown, "extra"),
            ("not a pair\n".to_owned(), "Malformed"),
        ] {
            let err = parse_recipe(&text).err();
            assert!(
                err.as_deref().is_some_and(|e| e.contains(needle)),
                "{needle}: {err:?}"
            );
        }
        Ok(())
    }

    fn full_config(fragment: &str) -> String {
        fragment
            .lines()
            .filter(|l| l.ends_with("=y"))
            .map(|l| format!("{l}\n"))
            .collect()
    }

    #[test]
    fn committed_fragment_requests_every_required_symbol() -> Result<(), String> {
        let fragment = repo_file(".srx/guest-kernel.config")?;
        for symbol in REQUIRED_SYMBOLS {
            let line = format!("{symbol}=y");
            assert!(fragment.lines().any(|l| l == line), "{symbol}");
        }
        check_kernel_config(&fragment, &full_config(&fragment))
    }

    #[test]
    fn config_check_names_each_missing_symbol() -> Result<(), String> {
        let fragment = repo_file(".srx/guest-kernel.config")?;
        let config = full_config(&fragment)
            .replace("CONFIG_VMGENID=y\n", "# CONFIG_VMGENID is not set\n")
            .replace("CONFIG_VIRTIO_BLK=y\n", "CONFIG_VIRTIO_BLK=m\n")
            .replace("CONFIG_ACPI=y\n", "CONFIG_ACPI_TABLE=y\n")
            .replace("CONFIG_SECCOMP=y\n", "");
        let err = check_kernel_config(&fragment, &config)
            .err()
            .unwrap_or_default();
        for symbol in [
            "CONFIG_VMGENID",
            "CONFIG_VIRTIO_BLK",
            "CONFIG_ACPI",
            "CONFIG_SECCOMP",
        ] {
            assert!(err.contains(symbol), "{symbol}: {err}");
        }
        Ok(())
    }

    #[test]
    fn config_check_requires_symbols_that_a_fragment_forgets() {
        let err = check_kernel_config("", "").err().unwrap_or_default();
        assert!(err.contains("CONFIG_VMGENID"), "{err}");
    }

    #[test]
    fn config_check_rejects_a_symbol_that_the_fragment_disables() -> Result<(), String> {
        let fragment = repo_file(".srx/guest-kernel.config")?;
        let config = format!("{}CONFIG_MODULES=y\n", full_config(&fragment));
        let err = check_kernel_config(&fragment, &config)
            .err()
            .unwrap_or_default();
        assert!(err.contains("CONFIG_MODULES"), "{err}");
        Ok(())
    }

    /// A 64-bit little-endian ELF header with one program header of `kind`.
    pub fn elf(machine: u16, kind: u32) -> Vec<u8> {
        let mut bytes = vec![0u8; 64 + 56];
        bytes[..6].copy_from_slice(b"\x7fELF\x02\x01");
        bytes[18..20].copy_from_slice(&machine.to_le_bytes());
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
        bytes[64..68].copy_from_slice(&kind.to_le_bytes());
        bytes
    }

    #[test]
    fn static_elf_check_rejects_interpreters_and_other_machines() {
        assert_eq!(check_static_elf(&elf(0x3e, 1)), Ok(()));
        for (bytes, needle) in [
            (elf(0x3e, 3), "interpreter"),
            (elf(0xb7, 1), "x86_64"),
            (b"#!/bin/sh".to_vec(), "ELF"),
            (elf(0x3e, 1)[..80].to_vec(), "truncated"),
        ] {
            let err = check_static_elf(&bytes).err().unwrap_or_default();
            assert!(err.contains(needle), "{needle}: {err}");
        }
    }

    fn digests(kernel: &str, rootfs: &str) -> Digests {
        Digests {
            kernel: kernel.to_owned(),
            rootfs: rootfs.to_owned(),
        }
    }

    #[test]
    fn digest_comparison_names_each_artifact_that_differs() {
        assert_eq!(
            compare_digests(&digests("a", "b"), &digests("a", "b")),
            Ok(())
        );
        let err = compare_digests(&digests("a", "b"), &digests("c", "b"))
            .err()
            .unwrap_or_default();
        assert!(err.contains("vmlinux a != c"), "{err}");
        assert!(!err.contains("rootfs"), "{err}");
        let err = compare_digests(&digests("a", "b"), &digests("a", "d"))
            .err()
            .unwrap_or_default();
        assert!(err.contains("rootfs.erofs b != d"), "{err}");
    }

    #[test]
    fn manifest_uses_the_sha256sum_format() {
        assert_eq!(
            manifest(&digests("aa", "bb")),
            "aa  vmlinux\nbb  rootfs.erofs\n"
        );
    }

    #[test]
    fn containers_are_disposable_and_network_is_explicit() {
        let args = run_args("n", "img@sha256:x", Some("none"));
        assert_eq!(
            args.join(" "),
            "run --detach --rm --platform linux/amd64 --name n --network none img@sha256:x sleep 7200"
        );
        assert!(!run_args("n", "i", None).contains(&"--network".to_owned()));
        let exec = exec_args("n", &["A=1".to_owned()], &["make".to_owned()]);
        assert_eq!(exec.join(" "), "exec --env A=1 n make");
    }

    fn joined(commands: &[Vec<String>]) -> String {
        commands.iter().map(|c| c.join(" ") + "\n").collect()
    }

    #[test]
    fn apt_installs_only_from_the_pinned_snapshot() -> Result<(), String> {
        let text = joined(&provision_steps(&committed()?));
        assert!(
            text.contains("http://snapshot.debian.org/archive/\\1/20261218T000000Z|"),
            "{text}"
        );
        assert!(
            text.contains("Acquire::Check-Valid-Until=false update"),
            "{text}"
        );
        assert!(
            text.contains("install --yes --no-install-recommends bc bison"),
            "{text}"
        );
        assert!(!text.contains("sh -c"), "{text}");
        Ok(())
    }

    #[test]
    fn kernel_build_applies_the_fragment_and_fixes_the_build_identity() -> Result<(), String> {
        let steps = kernel_steps(&committed()?, 16);
        let text = joined(&steps.iter().map(|s| s.command.clone()).collect::<Vec<_>>());
        assert!(
            text.contains("KCONFIG_ALLCONFIG=/build/fragment.config allnoconfig"),
            "{text}"
        );
        assert!(text.contains("ARCH=x86_64 --jobs=16 vmlinux"), "{text}");
        let env = &steps.last().ok_or("no steps")?.env;
        for pair in [
            "KBUILD_BUILD_TIMESTAMP=@1798019023",
            "KBUILD_BUILD_USER=mandrh",
            "KBUILD_BUILD_HOST=mandrh",
            "KBUILD_BUILD_VERSION=1",
            "SOURCE_DATE_EPOCH=1798019023",
            "LC_ALL=C",
            "TZ=UTC",
        ] {
            assert!(env.iter().any(|e| e == pair), "{pair}: {env:?}");
        }
        Ok(())
    }

    #[test]
    fn rootfs_image_has_fixed_time_uuid_and_ownership() -> Result<(), String> {
        let text = joined(&rootfs_steps(&committed()?));
        assert!(
            text.contains(
                "mkfs.erofs -T 1798019023 -U e504a781-ee90-439d-a7b7-47b045ef8293 --all-root -x-1 /build/rootfs.erofs /build/rootfs"
            ),
            "{text}"
        );
        for dir in ["dev", "proc", "run", "sys", "tmp"] {
            assert!(
                text.contains(&format!("/build/rootfs/{dir}")),
                "{dir}: {text}"
            );
        }
        assert!(text.contains("chmod 0755"), "{text}");
        Ok(())
    }

    #[test]
    fn init_sits_where_the_kernel_looks_on_a_disk_root() -> Result<(), String> {
        // The boot arguments in `mn-vmm` set no `init=`, and `/init` works only from an initramfs.
        let searched = ["/sbin/init", "/etc/init", "/bin/init", "/bin/sh"];
        assert!(searched.contains(&INIT_PATH));
        let text = joined(&rootfs_steps(&committed()?));
        assert!(
            text.contains(&format!(
                "chmod 0755 /build/rootfs /build/rootfs{INIT_PATH}"
            )),
            "{text}"
        );
        assert!(text.contains("/build/rootfs/sbin\n"), "{text}");
        Ok(())
    }

    #[test]
    fn speculation_mitigations_are_requested_one_by_one() -> Result<(), String> {
        // `allnoconfig` leaves each mitigation off even when `CONFIG_CPU_MITIGATIONS` is set.
        let fragment = repo_file(".srx/guest-kernel.config")?;
        for name in [
            "PAGE_TABLE_ISOLATION",
            "RETPOLINE",
            "RETHUNK",
            "RETBLEED",
            "SPECTRE_V2",
            "SRSO",
        ] {
            let line = format!("CONFIG_MITIGATION_{name}=y");
            assert!(fragment.lines().any(|l| l == line), "{name}");
        }
        Ok(())
    }

    #[test]
    fn init_is_compiled_static_without_cargo_or_dependencies() {
        let command = init_compile_command().join(" ");
        assert!(command.starts_with("rustc "), "{command}");
        assert!(
            command.contains("--target x86_64-unknown-linux-musl"),
            "{command}"
        );
        assert!(command.contains("target-feature=+crt-static"), "{command}");
    }
}
