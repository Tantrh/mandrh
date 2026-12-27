//! Pure-Rust Cloud Hypervisor pinned `VFIO` GPU launch plan generator (non-forkable).

use crate::firecracker::MIN_GUEST_VSOCK_CID;

/// Typed errors emitted when validating a pinned `VFIO` Cloud Hypervisor launch plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VfioPlanError {
    VfioLaneNotForkable,
    VfioLaneNotMigratable,
    HostDriverStillBound,
    FlrResetRequired,
    InvalidPciBdf,
    InvalidGuestCid,
    InvalidPath,
    InvalidResources,
}

/// Launch parameters for a dedicated, non-forkable Cloud Hypervisor `VFIO` GPU microVM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudHypervisorVfioSpec {
    pub iommu_group: u16,
    pub pci_bdf: (u8, u8, u8),
    pub kernel_image_path: String,
    pub rootfs_path: String,
    pub vsock_uds_path: String,
    pub guest_cid: u32,
    pub vcpu_count: u8,
    pub mem_mib: u32,
    pub allow_fork: bool,
    pub allow_live_migration: bool,
    pub host_driver_unbound: bool,
    pub flr_reset_done: bool,
}

/// Validated Cloud Hypervisor `VFIO` launch plan ready to emit JSON config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudHypervisorVfioPlan {
    pub iommu_group: u16,
    pub pci_bdf: (u8, u8, u8),
    pub sysfs_path: String,
    pub kernel_image_path: String,
    pub rootfs_path: String,
    pub vsock_uds_path: String,
    pub guest_cid: u32,
    pub vcpu_count: u8,
    pub mem_mib: u32,
    pub iommu: bool,
    pub forkable: bool,
    pub migratable: bool,
}

/// Parses a PCI `BB:DD.F` address (hex bus `u8`, dev `< 32`, fn `< 8`).
pub fn parse_pci_bdf(raw: &str) -> Result<(u8, u8, u8), VfioPlanError> {
    let trimmed = raw.trim();
    let Some((bus_str, rest)) = trimmed.split_once(':') else {
        return Err(VfioPlanError::InvalidPciBdf);
    };
    let Some((dev_str, fn_str)) = rest.split_once('.') else {
        return Err(VfioPlanError::InvalidPciBdf);
    };
    if bus_str.len() != 2 || dev_str.len() != 2 || fn_str.len() != 1 {
        return Err(VfioPlanError::InvalidPciBdf);
    }
    let bus = u8::from_str_radix(bus_str, 16).map_err(|_| VfioPlanError::InvalidPciBdf)?;
    let dev = u8::from_str_radix(dev_str, 16).map_err(|_| VfioPlanError::InvalidPciBdf)?;
    let func = u8::from_str_radix(fn_str, 16).map_err(|_| VfioPlanError::InvalidPciBdf)?;
    if dev >= 32 || func >= 8 {
        return Err(VfioPlanError::InvalidPciBdf);
    }
    Ok((bus, dev, func))
}

fn validate_safe_path(path: &str) -> Result<(), VfioPlanError> {
    if path.is_empty()
        || path.contains("..")
        || path
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'"' || b == b'\\')
    {
        return Err(VfioPlanError::InvalidPath);
    }
    Ok(())
}

/// Validates `spec` and returns a hardened, non-forkable [`CloudHypervisorVfioPlan`].
pub fn build_cloud_hypervisor_vfio_plan(
    spec: &CloudHypervisorVfioSpec,
) -> Result<CloudHypervisorVfioPlan, VfioPlanError> {
    if spec.allow_fork {
        return Err(VfioPlanError::VfioLaneNotForkable);
    }
    if spec.allow_live_migration {
        return Err(VfioPlanError::VfioLaneNotMigratable);
    }
    if !spec.host_driver_unbound {
        return Err(VfioPlanError::HostDriverStillBound);
    }
    if !spec.flr_reset_done {
        return Err(VfioPlanError::FlrResetRequired);
    }
    let (bus, dev, func) = spec.pci_bdf;
    if dev >= 32 || func >= 8 {
        return Err(VfioPlanError::InvalidPciBdf);
    }
    if spec.guest_cid < MIN_GUEST_VSOCK_CID {
        return Err(VfioPlanError::InvalidGuestCid);
    }
    if spec.vcpu_count == 0 || spec.mem_mib < 256 {
        return Err(VfioPlanError::InvalidResources);
    }
    validate_safe_path(&spec.kernel_image_path)?;
    validate_safe_path(&spec.rootfs_path)?;
    validate_safe_path(&spec.vsock_uds_path)?;

    Ok(CloudHypervisorVfioPlan {
        iommu_group: spec.iommu_group,
        pci_bdf: spec.pci_bdf,
        sysfs_path: format!("/sys/bus/pci/devices/0000:{bus:02x}:{dev:02x}.{func:x}"),
        kernel_image_path: spec.kernel_image_path.clone(),
        rootfs_path: spec.rootfs_path.clone(),
        vsock_uds_path: spec.vsock_uds_path.clone(),
        guest_cid: spec.guest_cid,
        vcpu_count: spec.vcpu_count,
        mem_mib: spec.mem_mib,
        iommu: true,
        forkable: false,
        migratable: false,
    })
}

impl CloudHypervisorVfioPlan {
    /// Emits canonical Cloud Hypervisor pinned `VFIO` JSON with read-only rootfs and zero NICs.
    pub fn render_json(&self) -> String {
        let mem_bytes = u64::from(self.mem_mib).saturating_mul(1024 * 1024);
        format!(
            "{{\"cpus\":{{\"boot_vcpus\":{},\"max_vcpus\":{}}},\"memory\":{{\"size\":{},\"shared\":false}},\"payload\":{{\"kernel\":\"{}\",\"cmdline\":\"console=ttyS0 reboot=k panic=1\"}},\"disks\":[{{\"path\":\"{}\",\"readonly\":true}}],\"vsock\":{{\"cid\":{},\"socket\":\"{}\"}},\"devices\":[{{\"path\":\"{}\",\"iommu\":{}}}],\"iommu\":{},\"iommu_group\":{},\"net\":[],\"forkable\":{},\"migratable\":{}}}",
            self.vcpu_count,
            self.vcpu_count,
            mem_bytes,
            self.kernel_image_path,
            self.rootfs_path,
            self.guest_cid,
            self.vsock_uds_path,
            self.sysfs_path,
            self.iommu,
            self.iommu,
            self.iommu_group,
            self.forkable,
            self.migratable,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_spec() -> CloudHypervisorVfioSpec {
        CloudHypervisorVfioSpec {
            iommu_group: 12,
            pci_bdf: (0x03, 0x00, 0x00),
            kernel_image_path: "/boot/mandrh-vmlinux".to_owned(),
            rootfs_path: "/var/lib/mandrh/rootfs.erofs".to_owned(),
            vsock_uds_path: "/run/mandrh/vfio-vsock.sock".to_owned(),
            guest_cid: 4,
            vcpu_count: 4,
            mem_mib: 2048,
            allow_fork: false,
            allow_live_migration: false,
            host_driver_unbound: true,
            flr_reset_done: true,
        }
    }

    #[test]
    fn parses_pci_bdf_and_rejects_invalid_addresses() {
        assert_eq!(parse_pci_bdf("03:00.0"), Ok((0x03, 0x00, 0x00)));
        assert_eq!(parse_pci_bdf("ff:1f.7"), Ok((0xff, 0x1f, 0x07)));
        assert_eq!(parse_pci_bdf("0a:0f.3"), Ok((0x0a, 0x0f, 0x03)));
        assert_eq!(parse_pci_bdf("03:20.0"), Err(VfioPlanError::InvalidPciBdf));
        assert_eq!(parse_pci_bdf("03:00.8"), Err(VfioPlanError::InvalidPciBdf));
        assert_eq!(parse_pci_bdf("3:00.0"), Err(VfioPlanError::InvalidPciBdf));
        assert_eq!(parse_pci_bdf("03:0.0"), Err(VfioPlanError::InvalidPciBdf));
        assert_eq!(parse_pci_bdf("bad"), Err(VfioPlanError::InvalidPciBdf));
        assert_eq!(parse_pci_bdf("03:00.00"), Err(VfioPlanError::InvalidPciBdf));
    }

    #[test]
    fn builds_non_forkable_pinned_vfio_json_plan() -> Result<(), VfioPlanError> {
        let plan = build_cloud_hypervisor_vfio_plan(&valid_spec())?;
        assert!(!plan.forkable);
        assert!(!plan.migratable);
        assert!(plan.iommu);
        assert_eq!(plan.sysfs_path, "/sys/bus/pci/devices/0000:03:00.0");

        let json = plan.render_json();
        assert!(json.contains("\"cpus\":{\"boot_vcpus\":4,\"max_vcpus\":4}"));
        assert!(json.contains("\"memory\":{\"size\":2147483648,\"shared\":false}"));
        assert!(json.contains("\"readonly\":true"));
        assert!(json.contains(
            "\"devices\":[{\"path\":\"/sys/bus/pci/devices/0000:03:00.0\",\"iommu\":true}]"
        ));
        assert!(json.contains("\"iommu\":true"));
        assert!(json.contains("\"net\":[]"));
        assert!(json.contains("\"forkable\":false"));
        assert!(json.contains("\"migratable\":false"));
        Ok(())
    }

    #[test]
    fn rejects_fork_migration_bound_driver_flr_cid_path_and_resources() {
        let mut s = valid_spec();
        s.allow_fork = true;
        assert_eq!(
            build_cloud_hypervisor_vfio_plan(&s),
            Err(VfioPlanError::VfioLaneNotForkable)
        );

        let mut s = valid_spec();
        s.allow_live_migration = true;
        assert_eq!(
            build_cloud_hypervisor_vfio_plan(&s),
            Err(VfioPlanError::VfioLaneNotMigratable)
        );

        let mut s = valid_spec();
        s.host_driver_unbound = false;
        assert_eq!(
            build_cloud_hypervisor_vfio_plan(&s),
            Err(VfioPlanError::HostDriverStillBound)
        );

        let mut s = valid_spec();
        s.flr_reset_done = false;
        assert_eq!(
            build_cloud_hypervisor_vfio_plan(&s),
            Err(VfioPlanError::FlrResetRequired)
        );

        let mut s = valid_spec();
        s.pci_bdf = (0, 32, 0);
        assert_eq!(
            build_cloud_hypervisor_vfio_plan(&s),
            Err(VfioPlanError::InvalidPciBdf)
        );

        let mut s = valid_spec();
        s.guest_cid = 2;
        assert_eq!(
            build_cloud_hypervisor_vfio_plan(&s),
            Err(VfioPlanError::InvalidGuestCid)
        );

        let mut s = valid_spec();
        s.rootfs_path = "/var/lib/../secret".to_owned();
        assert_eq!(
            build_cloud_hypervisor_vfio_plan(&s),
            Err(VfioPlanError::InvalidPath)
        );

        let mut s = valid_spec();
        s.mem_mib = 128;
        assert_eq!(
            build_cloud_hypervisor_vfio_plan(&s),
            Err(VfioPlanError::InvalidResources)
        );

        let mut s = valid_spec();
        s.vcpu_count = 0;
        assert_eq!(
            build_cloud_hypervisor_vfio_plan(&s),
            Err(VfioPlanError::InvalidResources)
        );
    }
}
