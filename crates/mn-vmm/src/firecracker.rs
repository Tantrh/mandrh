//! Pure-Rust Firecracker `>= 1.19.0` machine-config and `virtio-mmio` plan generator.

use crate::{
    ForkTier, MIN_FIRECRACKER_VERSION, MicroVmLaunchSpec, VirtioTransport, VmmError,
    parse_semver_triple, validate_firecracker_launch,
};

/// Minimum unreserved guest `AF_VSOCK` context ID (`0..=2` are reserved).
pub const MIN_GUEST_VSOCK_CID: u32 = 3;

/// Validated Firecracker microVM launch plan ready to emit `--config-file` JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirecrackerVmPlan {
    pub tier: ForkTier,
    pub kernel_image_path: String,
    pub rootfs_path: String,
    pub vsock_uds_path: String,
    pub guest_cid: u32,
    pub boot_args: String,
    pub vcpu_count: u8,
    pub mem_size_mib: u32,
    pub smt: bool,
    pub ro_rootfs: bool,
    pub entropy_enabled: bool,
    pub vmgenid_enabled: bool,
    pub transport: VirtioTransport,
    pub seccomp_level: u8,
}

fn validate_safe_path(path: &str) -> Result<(), VmmError> {
    if path.is_empty()
        || path.contains("..")
        || path
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'"' || b == b'\\')
    {
        return Err(VmmError::InvalidPath);
    }
    Ok(())
}

/// Validates `spec`, paths, and `guest_cid`, returning a hardened [`FirecrackerVmPlan`].
pub fn build_firecracker_config(
    spec: &MicroVmLaunchSpec,
    kernel_path: &str,
    rootfs_path: &str,
    vsock_uds: &str,
    guest_cid: u32,
) -> Result<FirecrackerVmPlan, VmmError> {
    let tier = validate_firecracker_launch(spec)?;
    if guest_cid < MIN_GUEST_VSOCK_CID {
        return Err(VmmError::InvalidGuestCid);
    }
    validate_safe_path(kernel_path)?;
    validate_safe_path(rootfs_path)?;
    validate_safe_path(vsock_uds)?;

    let boot_args = match spec.transport {
        VirtioTransport::Mmio => "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda ro",
        VirtioTransport::Pci => "console=ttyS0 reboot=k panic=1 root=/dev/vda ro",
    };

    Ok(FirecrackerVmPlan {
        tier,
        kernel_image_path: kernel_path.to_owned(),
        rootfs_path: rootfs_path.to_owned(),
        vsock_uds_path: vsock_uds.to_owned(),
        guest_cid,
        boot_args: boot_args.to_owned(),
        vcpu_count: spec.vcpu_count,
        mem_size_mib: spec.mem_mib,
        smt: false,
        ro_rootfs: true,
        entropy_enabled: true,
        vmgenid_enabled: spec.vmgenid_enabled,
        transport: spec.transport,
        seccomp_level: 2,
    })
}

impl FirecrackerVmPlan {
    /// Emits canonical Firecracker `--config-file` JSON with read-only rootfs and zero NICs.
    pub fn render_json(&self) -> String {
        let entropy = if self.entropy_enabled {
            ",\"entropy\":{}"
        } else {
            ""
        };
        format!(
            "{{\"boot-source\":{{\"kernel_image_path\":\"{}\",\"boot_args\":\"{}\"}},\"drives\":[{{\"drive_id\":\"rootfs\",\"path_on_host\":\"{}\",\"is_root_device\":true,\"is_read_only\":{}}}],\"machine-config\":{{\"vcpu_count\":{},\"mem_size_mib\":{},\"smt\":{}}},\"vsock\":{{\"guest_cid\":{},\"uds_path\":\"{}\"}}{},\"network-interfaces\":[]}}",
            self.kernel_image_path,
            self.boot_args,
            self.rootfs_path,
            self.ro_rootfs,
            self.vcpu_count,
            self.mem_size_mib,
            self.smt,
            self.guest_cid,
            self.vsock_uds_path,
            entropy,
        )
    }
}

/// Parses `firecracker --version` stdout and enforces `MIN_FIRECRACKER_VERSION` (`1.19.0`).
pub fn parse_firecracker_version_output(stdout: &str) -> Result<(u16, u16, u16), VmmError> {
    let token = stdout
        .split_ascii_whitespace()
        .map(|raw| raw.trim_start_matches('v'))
        .find(|cand| cand.bytes().next().is_some_and(|b| b.is_ascii_digit()))
        .ok_or(VmmError::InvalidVersionString)?;
    let parsed = parse_semver_triple(token)?;
    if parsed < MIN_FIRECRACKER_VERSION {
        return Err(VmmError::FirecrackerTooOld);
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PixmanWaylandCaps;

    fn base_spec() -> MicroVmLaunchSpec {
        MicroVmLaunchSpec {
            firecracker_version: MIN_FIRECRACKER_VERSION,
            transport: VirtioTransport::Mmio,
            allow_audited_pci: false,
            has_kvm: true,
            uffd_enabled: true,
            vmgenid_enabled: true,
            vcpu_count: 2,
            mem_mib: 512,
            wayland_caps: PixmanWaylandCaps::quarantined_default(),
        }
    }

    #[test]
    fn builds_hardened_tier_a_and_tier_b_firecracker_json() -> Result<(), VmmError> {
        let plan = build_firecracker_config(
            &base_spec(),
            "/boot/mandrh-vmlinux",
            "/var/lib/mandrh/rootfs.erofs",
            "/run/mandrh/vsock.sock",
            3,
        )?;
        assert_eq!(plan.tier, ForkTier::TierAQuiescedUffd);
        assert_eq!(plan.seccomp_level, 2);
        assert!(!plan.smt);
        assert!(plan.ro_rootfs);
        assert!(plan.entropy_enabled);
        let json = plan.render_json();
        assert!(
            json.contains(
                "\"boot_args\":\"console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda ro\""
            )
        );
        assert!(json.contains("\"is_read_only\":true"));
        assert!(json.contains("\"smt\":false"));
        assert!(json.contains("\"guest_cid\":3"));
        assert!(json.contains("\"entropy\":{}"));
        assert!(json.contains("\"network-interfaces\":[]"));

        let tier_b = build_firecracker_config(
            &MicroVmLaunchSpec {
                has_kvm: false,
                uffd_enabled: false,
                vmgenid_enabled: false,
                transport: VirtioTransport::Pci,
                allow_audited_pci: true,
                ..base_spec()
            },
            "/boot/mandrh-vmlinux",
            "/var/lib/mandrh/rootfs.erofs",
            "/run/mandrh/vsock.sock",
            7,
        )?;
        assert_eq!(tier_b.tier, ForkTier::TierBStorageCow);
        assert!(!tier_b.boot_args.contains("pci=off"));
        Ok(())
    }

    #[test]
    fn rejects_reserved_cids_and_unsafe_paths() {
        for bad_cid in [0, 1, 2] {
            assert_eq!(
                build_firecracker_config(
                    &base_spec(),
                    "/boot/vmlinux",
                    "/var/lib/rootfs.erofs",
                    "/run/vsock.sock",
                    bad_cid
                ),
                Err(VmmError::InvalidGuestCid)
            );
        }
        for bad_path in ["", "/boot/../evil", "/boot/a\"b", "/boot/a b", "/boot/a\\b"] {
            assert_eq!(
                build_firecracker_config(
                    &base_spec(),
                    bad_path,
                    "/var/lib/rootfs.erofs",
                    "/run/vsock.sock",
                    3
                ),
                Err(VmmError::InvalidPath)
            );
        }
    }

    #[test]
    fn parses_firecracker_version_output_and_enforces_floor() {
        assert_eq!(
            parse_firecracker_version_output("Firecracker v1.19.0\n"),
            Ok((1, 19, 0))
        );
        assert_eq!(
            parse_firecracker_version_output("v1.20.1-rc1"),
            Ok((1, 20, 1))
        );
        assert_eq!(parse_firecracker_version_output("1.19.2"), Ok((1, 19, 2)));
        assert_eq!(
            parse_firecracker_version_output("Firecracker v1.18.9"),
            Err(VmmError::FirecrackerTooOld)
        );
        assert_eq!(
            parse_firecracker_version_output("no version here"),
            Err(VmmError::InvalidVersionString)
        );
    }
}
