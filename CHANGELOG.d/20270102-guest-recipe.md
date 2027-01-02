### Added

* Add `cargo xtask guest build` for a pinned Linux x86_64 guest kernel and EROFS rootfs.
* Add a CI job that builds the guest twice, compares the digests, and boots it on KVM.
