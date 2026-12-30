//! Pure-Rust classic Linux `seccomp-bpf` (`sock_filter`) compiler and VM evaluator (`MN-0.2`).

/// Linux `audit` architecture constant for `x86_64`.
pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;

/// Linux `audit` architecture constant for `aarch64`.
pub const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;

/// Legacy 32-bit `i386` architecture constant used in arch-confusion rejection tests.
pub const AUDIT_ARCH_I386: u32 = 0x4000_0003;

/// `seccomp` verdict terminating the offending process immediately.
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;

/// `seccomp` verdict permitting the system call.
pub const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;

/// Classic BPF opcode: load 32-bit word at absolute packet offset `k`.
pub const BPF_LD_W_ABS: u16 = 0x20;

/// Classic BPF opcode: jump `jt` if `A == k`, else jump `jf`.
pub const BPF_JMP_JEQ_K: u16 = 0x15;

/// Classic BPF opcode: return immediate constant `k`.
pub const BPF_RET_K: u16 = 0x06;

/// Byte offset of `nr` inside Linux `struct seccomp_data`.
pub const SECCOMP_DATA_OFFSET_NR: u32 = 0;

/// Byte offset of `arch` inside Linux `struct seccomp_data`.
pub const SECCOMP_DATA_OFFSET_ARCH: u32 = 4;

/// Maximum permitted syscall entries in one compiled allowlist.
pub const MAX_ALLOW_SYSCALLS: usize = 64;

/// Maximum classic BPF instructions permitted during evaluation.
pub const MAX_BPF_INSNS: usize = 128;

const X86_64_FORBIDDEN: &[u32] = &[101, 165, 166, 169, 175, 246, 313, 321];
const AARCH64_FORBIDDEN: &[u32] = &[39, 40, 104, 105, 117, 142, 273, 280];

/// Target CPU architecture compiled into the `seccomp-bpf` header check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompArch {
    X86_64,
    Aarch64,
}

impl SeccompArch {
    /// Returns the Linux `AUDIT_ARCH_*` constant matching `self`.
    pub const fn audit_arch(self) -> u32 {
        match self {
            Self::X86_64 => AUDIT_ARCH_X86_64,
            Self::Aarch64 => AUDIT_ARCH_AARCH64,
        }
    }

    /// Returns syscalls always rejected at compile time (`ptrace`, `mount`, `umount2`, `reboot`, `init_module`, `kexec_load`, `finit_module`, `bpf`).
    pub const fn forbidden_syscalls(self) -> &'static [u32] {
        match self {
            Self::X86_64 => X86_64_FORBIDDEN,
            Self::Aarch64 => AARCH64_FORBIDDEN,
        }
    }
}

/// Classic Linux `struct sock_filter` instruction (`8` bytes little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BpfInsn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

impl BpfInsn {
    /// Serializes this instruction into canonical little-endian wire bytes.
    pub const fn encode_le(&self) -> [u8; 8] {
        let c = self.code.to_le_bytes();
        let k = self.k.to_le_bytes();
        [c[0], c[1], self.jt, self.jf, k[0], k[1], k[2], k[3]]
    }

    /// Decodes one classic BPF instruction from little-endian wire bytes.
    pub const fn decode_le(bytes: &[u8; 8]) -> Self {
        Self {
            code: u16::from_le_bytes([bytes[0], bytes[1]]),
            jt: bytes[2],
            jf: bytes[3],
            k: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        }
    }
}

/// Mirror of Linux `struct seccomp_data` (`64` bytes little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeccompData {
    pub nr: u32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

impl SeccompData {
    /// Encodes `seccomp_data` into canonical `64`-byte little-endian layout.
    pub fn encode_le(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0..4].copy_from_slice(&self.nr.to_le_bytes());
        out[4..8].copy_from_slice(&self.arch.to_le_bytes());
        out[8..16].copy_from_slice(&self.instruction_pointer.to_le_bytes());
        for (idx, arg) in self.args.iter().enumerate() {
            let start = 16 + idx * 8;
            out[start..start + 8].copy_from_slice(&arg.to_le_bytes());
        }
        out
    }
}

/// Typed errors emitted by `seccomp-bpf` compilation and evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompError {
    EmptyAllowlist,
    AllowlistTooLarge,
    DuplicateSyscall(u32),
    ForbiddenSyscall(u32),
    InvalidProgram,
    InvalidJumpTarget,
    MissingReturn,
    UnalignedOffset(u32),
}

/// Compiled classic `seccomp-bpf` filter program with architecture guard and default kill.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeccompProgram {
    pub arch: SeccompArch,
    pub insns: Vec<BpfInsn>,
}

impl SeccompProgram {
    /// Compiles a fail-closed allowlist filter rejecting architecture confusion and banned syscalls.
    pub fn compile(arch: SeccompArch, allow_syscalls: &[u32]) -> Result<Self, SeccompError> {
        if allow_syscalls.is_empty() {
            return Err(SeccompError::EmptyAllowlist);
        }
        if allow_syscalls.len() > MAX_ALLOW_SYSCALLS {
            return Err(SeccompError::AllowlistTooLarge);
        }
        let forbidden = arch.forbidden_syscalls();
        for (idx, &nr) in allow_syscalls.iter().enumerate() {
            if forbidden.contains(&nr) {
                return Err(SeccompError::ForbiddenSyscall(nr));
            }
            if allow_syscalls[idx + 1..].contains(&nr) {
                return Err(SeccompError::DuplicateSyscall(nr));
            }
        }

        let n = allow_syscalls.len();
        let kill_idx = 3 + n;
        let allow_idx = 4 + n;
        let mut insns = Vec::with_capacity(allow_idx + 1);

        // pc=0: A = seccomp_data.arch
        insns.push(BpfInsn {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_OFFSET_ARCH,
        });
        // pc=1: if A == expected_arch -> fall through to pc=2; else jump to kill_idx
        insns.push(BpfInsn {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: (kill_idx - 2) as u8,
            k: arch.audit_arch(),
        });
        // pc=2: A = seccomp_data.nr
        insns.push(BpfInsn {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_OFFSET_NR,
        });
        // pc=3..3+n: allowlist checks jumping directly to allow_idx
        for (idx, &nr) in allow_syscalls.iter().enumerate() {
            let pc = 3 + idx;
            insns.push(BpfInsn {
                code: BPF_JMP_JEQ_K,
                jt: (allow_idx - pc - 1) as u8,
                jf: 0,
                k: nr,
            });
        }
        // pc=kill_idx: default deny (kill process)
        insns.push(BpfInsn {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_KILL_PROCESS,
        });
        // pc=allow_idx: explicit allow
        insns.push(BpfInsn {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });

        Ok(Self { arch, insns })
    }

    /// Serializes all classic BPF instructions into `8 * insns.len()` wire bytes.
    pub fn encode_bytecode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.insns.len() * 8);
        for insn in &self.insns {
            out.extend_from_slice(&insn.encode_le());
        }
        out
    }

    /// Evaluates the classic BPF program deterministically against `data`.
    pub fn evaluate(&self, data: &SeccompData) -> Result<u32, SeccompError> {
        if self.insns.is_empty() || self.insns.len() > MAX_BPF_INSNS {
            return Err(SeccompError::InvalidProgram);
        }
        let packet = data.encode_le();
        let mut acc = 0u32;
        let mut pc = 0usize;
        let mut steps = 0usize;

        while pc < self.insns.len() {
            steps += 1;
            if steps > MAX_BPF_INSNS {
                return Err(SeccompError::InvalidProgram);
            }
            let insn = self.insns[pc];
            match insn.code {
                BPF_LD_W_ABS => {
                    if insn.k != SECCOMP_DATA_OFFSET_NR && insn.k != SECCOMP_DATA_OFFSET_ARCH {
                        return Err(SeccompError::UnalignedOffset(insn.k));
                    }
                    let start = insn.k as usize;
                    acc = u32::from_le_bytes([
                        packet[start],
                        packet[start + 1],
                        packet[start + 2],
                        packet[start + 3],
                    ]);
                    pc += 1;
                }
                BPF_JMP_JEQ_K => {
                    let jump = if acc == insn.k {
                        usize::from(insn.jt)
                    } else {
                        usize::from(insn.jf)
                    };
                    let next = pc
                        .checked_add(1)
                        .and_then(|v| v.checked_add(jump))
                        .ok_or(SeccompError::InvalidJumpTarget)?;
                    if next >= self.insns.len() {
                        return Err(SeccompError::InvalidJumpTarget);
                    }
                    pc = next;
                }
                BPF_RET_K => return Ok(insn.k),
                _ => return Err(SeccompError::InvalidProgram),
            }
        }
        Err(SeccompError::MissingReturn)
    }
}

/// Modelled conformance report covering classic `seccomp-bpf` invariants (`MN-0.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeccompConformanceReport {
    pub arch_confusion_killed: bool,
    pub forbidden_syscalls_rejected_at_compile: bool,
    pub allowlist_and_default_kill_verified: bool,
    pub bpf_bytecode_encoding_verified: bool,
    pub all_passed: bool,
}

/// Executes deterministic `seccomp-bpf` compiler and VM evaluator conformance checks.
pub fn run_seccomp_conformance() -> Result<SeccompConformanceReport, SeccompError> {
    let prog = SeccompProgram::compile(SeccompArch::X86_64, &[0, 1, 202, 232])?;

    let arch_confusion_killed = prog.evaluate(&SeccompData {
        nr: 0,
        arch: AUDIT_ARCH_I386,
        instruction_pointer: 0,
        args: [0; 6],
    })? == SECCOMP_RET_KILL_PROCESS;

    let forbidden_syscalls_rejected_at_compile = X86_64_FORBIDDEN.iter().all(|&nr| {
        SeccompProgram::compile(SeccompArch::X86_64, &[nr])
            == Err(SeccompError::ForbiddenSyscall(nr))
    }) && AARCH64_FORBIDDEN.iter().all(|&nr| {
        SeccompProgram::compile(SeccompArch::Aarch64, &[nr])
            == Err(SeccompError::ForbiddenSyscall(nr))
    });

    let allow_ok = prog.evaluate(&SeccompData {
        nr: 202,
        arch: AUDIT_ARCH_X86_64,
        instruction_pointer: 0,
        args: [0; 6],
    })? == SECCOMP_RET_ALLOW;
    let deny_ok = prog.evaluate(&SeccompData {
        nr: 59,
        arch: AUDIT_ARCH_X86_64,
        instruction_pointer: 0,
        args: [0; 6],
    })? == SECCOMP_RET_KILL_PROCESS;
    let allowlist_and_default_kill_verified = allow_ok && deny_ok;

    let raw = prog.encode_bytecode();
    let mut roundtrip_ok = raw.len() == prog.insns.len() * 8;
    for (idx, chunk) in raw.as_chunks::<8>().0.iter().enumerate() {
        if BpfInsn::decode_le(chunk) != prog.insns[idx] {
            roundtrip_ok = false;
        }
    }
    let bpf_bytecode_encoding_verified = roundtrip_ok;

    let all_passed = arch_confusion_killed
        && forbidden_syscalls_rejected_at_compile
        && allowlist_and_default_kill_verified
        && bpf_bytecode_encoding_verified;

    Ok(SeccompConformanceReport {
        arch_confusion_killed,
        forbidden_syscalls_rejected_at_compile,
        allowlist_and_default_kill_verified,
        bpf_bytecode_encoding_verified,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_aarch64_and_rejects_bad_allowlists() -> Result<(), SeccompError> {
        assert_eq!(
            SeccompProgram::compile(SeccompArch::Aarch64, &[]),
            Err(SeccompError::EmptyAllowlist)
        );
        let oversized: Vec<u32> = (1000..1000 + (MAX_ALLOW_SYSCALLS as u32) + 1).collect();
        assert_eq!(
            SeccompProgram::compile(SeccompArch::X86_64, &oversized),
            Err(SeccompError::AllowlistTooLarge)
        );
        assert_eq!(
            SeccompProgram::compile(SeccompArch::X86_64, &[1, 1]),
            Err(SeccompError::DuplicateSyscall(1))
        );

        let arm = SeccompProgram::compile(SeccompArch::Aarch64, &[63, 64])?;
        assert_eq!(
            arm.evaluate(&SeccompData {
                nr: 63,
                arch: AUDIT_ARCH_AARCH64,
                instruction_pointer: 0,
                args: [0; 6],
            })?,
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            arm.evaluate(&SeccompData {
                nr: 63,
                arch: AUDIT_ARCH_X86_64,
                instruction_pointer: 0,
                args: [0; 6],
            })?,
            SECCOMP_RET_KILL_PROCESS
        );
        Ok(())
    }

    #[test]
    fn evaluator_rejects_malformed_programs() {
        let data = SeccompData {
            nr: 0,
            arch: AUDIT_ARCH_X86_64,
            instruction_pointer: 0,
            args: [0; 6],
        };
        assert_eq!(
            SeccompProgram {
                arch: SeccompArch::X86_64,
                insns: Vec::new(),
            }
            .evaluate(&data),
            Err(SeccompError::InvalidProgram)
        );
        assert_eq!(
            SeccompProgram {
                arch: SeccompArch::X86_64,
                insns: vec![BpfInsn {
                    code: BPF_LD_W_ABS,
                    jt: 0,
                    jf: 0,
                    k: 12,
                }],
            }
            .evaluate(&data),
            Err(SeccompError::UnalignedOffset(12))
        );
        assert_eq!(
            SeccompProgram {
                arch: SeccompArch::X86_64,
                insns: vec![BpfInsn {
                    code: BPF_JMP_JEQ_K,
                    jt: 9,
                    jf: 0,
                    k: 0,
                }],
            }
            .evaluate(&data),
            Err(SeccompError::InvalidJumpTarget)
        );
        assert_eq!(
            SeccompProgram {
                arch: SeccompArch::X86_64,
                insns: vec![BpfInsn {
                    code: BPF_LD_W_ABS,
                    jt: 0,
                    jf: 0,
                    k: 0,
                }],
            }
            .evaluate(&data),
            Err(SeccompError::MissingReturn)
        );
    }

    #[test]
    fn seccomp_conformance_passes() -> Result<(), SeccompError> {
        let report = run_seccomp_conformance()?;
        assert!(report.all_passed);
        assert!(report.arch_confusion_killed);
        assert!(report.forbidden_syscalls_rejected_at_compile);
        assert!(report.allowlist_and_default_kill_verified);
        assert!(report.bpf_bytecode_encoding_verified);
        Ok(())
    }
}
