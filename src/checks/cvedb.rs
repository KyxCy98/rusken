//! Component-specific CVE records used by the detection modules.
//!
//! These records are candidate metadata, not proof of exploitability. Kernel
//! stable branches frequently receive backports without following the mainline
//! version number, so `KernelCve` supports branch-specific fixed ranges.
//! Distribution package advisories remain authoritative for vendor builds.

use crate::cve::{CveRecord, PackageVersion, Version, VersionRange, range};
use crate::engine::{Distro, ScanContext};
use crate::poc::PocOutcome;
use crate::report::{Report, Severity};
use crate::validation::{self, ComponentState, KernelGate, PatchState, Reachability, Verdict};
use std::fs;

/// A fixed range for one maintained kernel branch.
///
/// When a CVE has a stable-branch backport, this entry takes precedence over
/// the generic upstream range for that major/minor series.
#[derive(Clone, Copy)]
pub struct KernelBranchFix {
    pub major: u32,
    pub minor: u32,
    pub introduced: Version,
    pub fixed: Version,
}

const fn branch_fix(
    major: u32,
    minor: u32,
    introduced: Version,
    fixed: Version,
) -> KernelBranchFix {
    KernelBranchFix {
        major,
        minor,
        introduced,
        fixed,
    }
}

/// One kernel CVE together with the configuration and runtime gates that make
/// the vulnerable code reachable.
#[derive(Clone, Copy)]
pub struct KernelCve {
    pub id: &'static str,
    pub description: &'static str,
    /// Generic upstream introduction boundary.
    pub introduced: &'static str,
    /// Generic upstream fixed boundary.
    pub fixed: &'static str,
    /// Branch-specific exceptions for stable/LTS kernels.
    pub branch_fixes: &'static [KernelBranchFix],
    pub config: Option<&'static str>,
    pub module_name: Option<&'static str>,
    pub gate: KernelGate,
    pub severity: Severity,
    pub reference: &'static str,
}

impl KernelCve {
    /// Return the range that applies to this particular kernel branch.
    ///
    /// A matching branch entry is authoritative, including an empty range
    /// (`introduced == fixed`) which represents a branch not affected by the
    /// vulnerability. Other branches use the generic upstream boundaries.
    pub fn affected_range(&self, version: Version) -> Option<VersionRange> {
        for branch in self.branch_fixes {
            if branch.major == version.major && branch.minor == version.minor {
                let affected = VersionRange {
                    introduced: branch.introduced,
                    fixed: branch.fixed,
                };
                return if affected.contains(version) {
                    Some(affected)
                } else {
                    None
                };
            }
        }

        let introduced = Version::parse(self.introduced)?;
        let fixed = Version::parse(self.fixed)?;
        let affected = VersionRange { introduced, fixed };
        return if affected.contains(version) {
            Some(affected)
        } else {
            None
        };
    }

    /// Check whether a kernel release falls inside its applicable range.
    pub fn affects(&self, version: Version) -> bool {
        return self.affected_range(version).is_some();
    }
}

const CVE_2022_0847_BRANCHES: &[KernelBranchFix] = &[
    branch_fix(
        5,
        10,
        Version::new(5, 10, 0, 0),
        Version::new(5, 10, 102, 0),
    ),
    branch_fix(5, 15, Version::new(5, 15, 0, 0), Version::new(5, 15, 25, 0)),
    branch_fix(5, 16, Version::new(5, 16, 0, 0), Version::new(5, 16, 11, 0)),
];

const CVE_2021_22555_BRANCHES: &[KernelBranchFix] = &[
    branch_fix(4, 4, Version::new(4, 4, 0, 0), Version::new(4, 4, 267, 0)),
    branch_fix(4, 9, Version::new(4, 9, 0, 0), Version::new(4, 9, 267, 0)),
    branch_fix(
        4,
        14,
        Version::new(4, 14, 0, 0),
        Version::new(4, 14, 231, 0),
    ),
    branch_fix(
        4,
        19,
        Version::new(4, 19, 0, 0),
        Version::new(4, 19, 188, 0),
    ),
    branch_fix(5, 4, Version::new(5, 4, 0, 0), Version::new(5, 4, 113, 0)),
    branch_fix(5, 10, Version::new(5, 10, 0, 0), Version::new(5, 10, 31, 0)),
    branch_fix(5, 11, Version::new(5, 11, 0, 0), Version::new(5, 11, 15, 0)),
];

const CVE_2021_33909_BRANCHES: &[KernelBranchFix] = &[
    branch_fix(4, 9, Version::new(4, 9, 0, 0), Version::new(4, 9, 272, 0)),
    branch_fix(
        4,
        14,
        Version::new(4, 14, 0, 0),
        Version::new(4, 14, 240, 0),
    ),
    branch_fix(
        4,
        19,
        Version::new(4, 19, 0, 0),
        Version::new(4, 19, 194, 0),
    ),
    branch_fix(5, 4, Version::new(5, 4, 0, 0), Version::new(5, 4, 134, 0)),
    branch_fix(5, 10, Version::new(5, 10, 0, 0), Version::new(5, 10, 46, 0)),
];

const CVE_2022_0185_BRANCHES: &[KernelBranchFix] = &[
    branch_fix(5, 4, Version::new(5, 4, 0, 0), Version::new(5, 4, 173, 0)),
    branch_fix(5, 10, Version::new(5, 10, 0, 0), Version::new(5, 10, 93, 0)),
    branch_fix(5, 15, Version::new(5, 15, 0, 0), Version::new(5, 15, 16, 0)),
    branch_fix(5, 16, Version::new(5, 16, 0, 0), Version::new(5, 16, 2, 0)),
];

const CVE_2021_3490_BRANCHES: &[KernelBranchFix] = &[
    branch_fix(5, 10, Version::new(5, 10, 0, 0), Version::new(5, 10, 37, 0)),
    branch_fix(5, 11, Version::new(5, 11, 0, 0), Version::new(5, 11, 21, 0)),
    branch_fix(5, 12, Version::new(5, 12, 0, 0), Version::new(5, 12, 4, 0)),
];

const CVE_2022_0492_BRANCHES: &[KernelBranchFix] = &[
    branch_fix(4, 9, Version::new(4, 9, 0, 0), Version::new(4, 9, 301, 0)),
    branch_fix(
        4,
        14,
        Version::new(4, 14, 0, 0),
        Version::new(4, 14, 266, 0),
    ),
    branch_fix(
        4,
        19,
        Version::new(4, 19, 0, 0),
        Version::new(4, 19, 229, 0),
    ),
    branch_fix(5, 4, Version::new(5, 4, 0, 0), Version::new(5, 4, 177, 0)),
    branch_fix(5, 10, Version::new(5, 10, 0, 0), Version::new(5, 10, 97, 0)),
    branch_fix(5, 15, Version::new(5, 15, 0, 0), Version::new(5, 15, 20, 0)),
    branch_fix(5, 16, Version::new(5, 16, 0, 0), Version::new(5, 16, 6, 0)),
];

const CVE_2022_0995_BRANCHES: &[KernelBranchFix] = &[
    branch_fix(
        5,
        10,
        Version::new(5, 10, 0, 0),
        Version::new(5, 10, 106, 0),
    ),
    branch_fix(5, 15, Version::new(5, 15, 0, 0), Version::new(5, 15, 29, 0)),
    branch_fix(5, 16, Version::new(5, 16, 0, 0), Version::new(5, 16, 18, 0)),
];

const CVE_2023_0386_BRANCHES: &[KernelBranchFix] = &[
    branch_fix(5, 15, Version::new(5, 15, 0, 0), Version::new(5, 15, 91, 0)),
    branch_fix(6, 1, Version::new(6, 1, 0, 0), Version::new(6, 1, 9, 0)),
    // The 6.2 mainline release already includes the fix.
    branch_fix(6, 2, Version::new(6, 2, 0, 0), Version::new(6, 2, 0, 0)),
];

const CVE_2024_0582_BRANCHES: &[KernelBranchFix] = &[branch_fix(
    6,
    6,
    Version::new(6, 6, 0, 0),
    Version::new(6, 6, 5, 0),
)];

const CVE_2024_1086_BRANCHES: &[KernelBranchFix] = &[
    branch_fix(
        5,
        10,
        Version::new(5, 10, 0, 0),
        Version::new(5, 10, 209, 0),
    ),
    branch_fix(
        5,
        15,
        Version::new(5, 15, 0, 0),
        Version::new(5, 15, 149, 0),
    ),
    branch_fix(6, 1, Version::new(6, 1, 0, 0), Version::new(6, 1, 76, 0)),
    branch_fix(6, 6, Version::new(6, 6, 0, 0), Version::new(6, 6, 15, 0)),
    branch_fix(6, 7, Version::new(6, 7, 0, 0), Version::new(6, 7, 3, 0)),
];

const CVE_2024_26581_BRANCHES: &[KernelBranchFix] = &[
    // 6.2 and 6.3 were unaffected; 6.4 was affected starting at 6.4.8.
    branch_fix(6, 2, Version::new(6, 2, 0, 0), Version::new(6, 2, 0, 0)),
    branch_fix(6, 3, Version::new(6, 3, 0, 0), Version::new(6, 3, 0, 0)),
    branch_fix(6, 4, Version::new(6, 4, 8, 0), Version::new(6, 5, 0, 0)),
    branch_fix(5, 4, Version::new(5, 4, 262, 0), Version::new(5, 4, 269, 0)),
    branch_fix(
        5,
        10,
        Version::new(5, 10, 190, 0),
        Version::new(5, 10, 210, 0),
    ),
    branch_fix(
        5,
        15,
        Version::new(5, 15, 124, 0),
        Version::new(5, 15, 149, 0),
    ),
    branch_fix(6, 1, Version::new(6, 1, 43, 0), Version::new(6, 1, 78, 0)),
    branch_fix(6, 6, Version::new(6, 6, 0, 0), Version::new(6, 6, 17, 0)),
    branch_fix(6, 7, Version::new(6, 7, 0, 0), Version::new(6, 7, 5, 0)),
];

const CVE_2025_21756_BRANCHES: &[KernelBranchFix] = &[
    branch_fix(
        5,
        10,
        Version::new(5, 10, 0, 0),
        Version::new(5, 10, 235, 0),
    ),
    branch_fix(
        5,
        15,
        Version::new(5, 15, 0, 0),
        Version::new(5, 15, 179, 0),
    ),
    branch_fix(6, 1, Version::new(6, 1, 0, 0), Version::new(6, 1, 131, 0)),
    branch_fix(6, 6, Version::new(6, 6, 0, 0), Version::new(6, 6, 79, 0)),
    branch_fix(6, 12, Version::new(6, 12, 0, 0), Version::new(6, 12, 16, 0)),
    branch_fix(6, 13, Version::new(6, 13, 0, 0), Version::new(6, 13, 4, 0)),
];

const CVE_2026_46333_BRANCHES: &[KernelBranchFix] = &[
    branch_fix(3, 16, Version::new(3, 16, 52, 0), Version::new(3, 17, 0, 0)),
    branch_fix(4, 4, Version::new(4, 4, 40, 0), Version::new(4, 5, 0, 0)),
    branch_fix(4, 8, Version::new(4, 8, 16, 0), Version::new(4, 9, 0, 0)),
    branch_fix(4, 9, Version::new(4, 9, 1, 0), Version::new(4, 10, 0, 0)),
    branch_fix(
        5,
        10,
        Version::new(5, 10, 0, 0),
        Version::new(5, 10, 256, 0),
    ),
    branch_fix(
        5,
        15,
        Version::new(5, 15, 0, 0),
        Version::new(5, 15, 207, 0),
    ),
    branch_fix(6, 1, Version::new(6, 1, 0, 0), Version::new(6, 1, 173, 0)),
    branch_fix(6, 6, Version::new(6, 6, 0, 0), Version::new(6, 6, 139, 0)),
    branch_fix(6, 12, Version::new(6, 12, 0, 0), Version::new(6, 12, 89, 0)),
    branch_fix(6, 18, Version::new(6, 18, 0, 0), Version::new(6, 18, 31, 0)),
    branch_fix(7, 0, Version::new(7, 0, 0, 0), Version::new(7, 0, 8, 0)),
];

pub static KERNEL_CVES: &[KernelCve] = &[
    KernelCve {
        id: "CVE-2022-0847",
        description: "Dirty Pipe pipe-buffer use-after-free",
        introduced: "5.8.0",
        fixed: "5.17.0",
        branch_fixes: CVE_2022_0847_BRANCHES,
        config: None,
        module_name: None,
        gate: KernelGate::None,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2022-0847",
    },
    KernelCve {
        id: "CVE-2022-0185",
        description: "fs_context heap overflow through unprivileged user namespaces",
        introduced: "5.1.0",
        fixed: "5.16.2",
        branch_fixes: CVE_2022_0185_BRANCHES,
        // fs_context is a core VFS implementation detail, not a Kconfig gate.
        // Do not use a non-existent CONFIG_FS_CONTEXT symbol to rule this out.
        config: None,
        module_name: None,
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2022-0185",
    },
    KernelCve {
        id: "CVE-2023-0386",
        description: "OverlayFS privilege escalation",
        introduced: "5.11.0",
        fixed: "6.2.0",
        branch_fixes: CVE_2023_0386_BRANCHES,
        config: Some("CONFIG_OVERLAY_FS"),
        module_name: None,
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-0386",
    },
    KernelCve {
        id: "CVE-2024-1086",
        description: "nf_tables verdict handling use-after-free privilege escalation",
        introduced: "3.15.0",
        fixed: "6.8.0",
        branch_fixes: CVE_2024_1086_BRANCHES,
        config: Some("CONFIG_NF_TABLES"),
        module_name: Some("nf_tables"),
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2024-1086",
    },
    KernelCve {
        id: "CVE-2024-0582",
        description: "io_uring page use-after-free",
        introduced: "6.4.0",
        fixed: "6.6.5",
        branch_fixes: CVE_2024_0582_BRANCHES,
        config: Some("CONFIG_IO_URING"),
        module_name: None,
        gate: KernelGate::IoUring,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2024-0582",
    },
    KernelCve {
        id: "CVE-2025-21756",
        description: "vsock use-after-free during transport reassignment",
        introduced: "5.5.0",
        fixed: "6.14.0",
        branch_fixes: CVE_2025_21756_BRANCHES,
        config: Some("CONFIG_VSOCKETS"),
        module_name: Some("vsock"),
        gate: KernelGate::None,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2025-21756",
    },
    KernelCve {
        id: "CVE-2026-46333",
        description: "ptrace access checks may bypass dumpability restrictions for tasks without an mm pointer",
        introduced: "4.10.0",
        fixed: "7.1.0",
        branch_fixes: CVE_2026_46333_BRANCHES,
        // The affected path is in ptrace/dumpability logic; no Kconfig gate is
        // established by the upstream advisory.
        config: None,
        module_name: None,
        gate: KernelGate::None,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2026-46333",
    },
    KernelCve {
        id: "CVE-2021-3490",
        description: "eBPF ALU32 bounds tracking privilege escalation",
        introduced: "5.7.0",
        fixed: "5.13.0",
        branch_fixes: CVE_2021_3490_BRANCHES,
        config: Some("CONFIG_BPF_SYSCALL"),
        module_name: None,
        gate: KernelGate::UnprivilegedBpf,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2021-3490",
    },
    KernelCve {
        id: "CVE-2022-0492",
        description: "cgroup v1 release_agent privilege escalation",
        introduced: "2.6.24",
        fixed: "5.17.0",
        branch_fixes: CVE_2022_0492_BRANCHES,
        config: Some("CONFIG_CGROUPS"),
        module_name: None,
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2022-0492",
    },
    KernelCve {
        id: "CVE-2021-33909",
        description: "Sequoia seq_file size_t overflow",
        introduced: "3.16.0",
        fixed: "5.13.4",
        branch_fixes: CVE_2021_33909_BRANCHES,
        config: None,
        module_name: None,
        gate: KernelGate::None,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2021-33909",
    },
    KernelCve {
        id: "CVE-2019-18683",
        description: "V4L2 vivid driver use-after-free; requires the vivid driver and local access to the video device",
        introduced: "0.0.0",
        fixed: "5.3.9",
        branch_fixes: &[],
        config: Some("CONFIG_VIDEO_VIVID"),
        module_name: Some("vivid"),
        gate: KernelGate::Device("/dev/video0"),
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2019-18683",
    },
    KernelCve {
        id: "CVE-2021-22555",
        description: "netfilter x_tables heap out-of-bounds write",
        introduced: "2.6.19",
        fixed: "5.12.0",
        branch_fixes: CVE_2021_22555_BRANCHES,
        config: Some("CONFIG_NETFILTER_XTABLES"),
        module_name: Some("x_tables"),
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2021-22555",
    },
    KernelCve {
        id: "CVE-2022-25636",
        description: "nf_dup_netdev out-of-bounds write",
        introduced: "5.4.0",
        // The CVE record limits the affected upstream window to 5.4 through
        // 5.6.10; later 5.x releases must not be swept into this range.
        fixed: "5.6.11",
        branch_fixes: &[],
        config: Some("CONFIG_NF_DUP_NETDEV"),
        module_name: Some("nf_dup_netdev"),
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2022-25636",
    },
    KernelCve {
        id: "CVE-2022-0995",
        description: "watch_queue out-of-bounds write",
        introduced: "5.8.0",
        fixed: "5.17.0",
        branch_fixes: CVE_2022_0995_BRANCHES,
        config: Some("CONFIG_WATCH_QUEUE"),
        module_name: None,
        gate: KernelGate::None,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2022-0995",
    },
    KernelCve {
        id: "CVE-2022-1015",
        description: "nf_tables stack out-of-bounds write",
        introduced: "5.12.0",
        fixed: "5.17.2",
        branch_fixes: &[],
        config: Some("CONFIG_NF_TABLES"),
        module_name: Some("nf_tables"),
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2022-1015",
    },
    KernelCve {
        id: "CVE-2022-1016",
        description: "nf_tables stack out-of-bounds read",
        introduced: "5.12.0",
        fixed: "5.17.2",
        branch_fixes: &[],
        config: Some("CONFIG_NF_TABLES"),
        module_name: Some("nf_tables"),
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2022-1016",
    },
    KernelCve {
        id: "CVE-2023-0179",
        description: "nft_payload out-of-bounds write",
        introduced: "5.5.0",
        fixed: "6.1.8",
        branch_fixes: &[],
        config: Some("CONFIG_NF_TABLES"),
        module_name: Some("nf_tables"),
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-0179",
    },
    KernelCve {
        id: "CVE-2023-32233",
        description: "nf_tables anonymous set use-after-free",
        introduced: "5.10.0",
        fixed: "6.3.2",
        branch_fixes: &[],
        config: Some("CONFIG_NF_TABLES"),
        module_name: Some("nf_tables"),
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-32233",
    },
    KernelCve {
        id: "CVE-2023-35001",
        description: "nft_byteorder out-of-bounds access",
        introduced: "5.6.0",
        fixed: "6.4.4",
        branch_fixes: &[],
        config: Some("CONFIG_NF_TABLES"),
        module_name: Some("nf_tables"),
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-35001",
    },
    KernelCve {
        id: "CVE-2023-4015",
        description: "nft_immediate use-after-free",
        introduced: "5.6.0",
        fixed: "6.5.0",
        branch_fixes: &[],
        config: Some("CONFIG_NF_TABLES"),
        module_name: Some("nf_tables"),
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-4015",
    },
    KernelCve {
        id: "CVE-2023-4147",
        description: "nf_tables chain use-after-free",
        introduced: "5.6.0",
        fixed: "6.5.0",
        branch_fixes: &[],
        config: Some("CONFIG_NF_TABLES"),
        module_name: Some("nf_tables"),
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-4147",
    },
    KernelCve {
        id: "CVE-2023-4623",
        description: "cls_u32 use-after-free",
        introduced: "4.14.0",
        fixed: "6.5.0",
        branch_fixes: &[],
        config: Some("CONFIG_NET_SCHED"),
        module_name: Some("sch_htb"),
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-4623",
    },
    KernelCve {
        id: "CVE-2023-5197",
        description: "nf_tables use-after-free",
        introduced: "5.15.0",
        fixed: "6.5.7",
        branch_fixes: &[],
        config: Some("CONFIG_NF_TABLES"),
        module_name: Some("nf_tables"),
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-5197",
    },
    KernelCve {
        id: "CVE-2024-1085",
        description: "nft_set_rbtree use-after-free",
        introduced: "5.10.0",
        fixed: "6.7.2",
        branch_fixes: &[],
        config: Some("CONFIG_NF_TABLES"),
        module_name: Some("nf_tables"),
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2024-1085",
    },
    KernelCve {
        id: "CVE-2024-0193",
        description: "nft_set_pipapo use-after-free",
        introduced: "5.6.0",
        fixed: "6.7.0",
        branch_fixes: &[],
        config: Some("CONFIG_NF_TABLES"),
        module_name: Some("nf_tables"),
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2024-0193",
    },
    KernelCve {
        id: "CVE-2024-26581",
        description: "nft_set_rbtree garbage-collection interval handling use-after-free",
        introduced: "6.1.43",
        fixed: "6.8.0",
        branch_fixes: CVE_2024_26581_BRANCHES,
        config: Some("CONFIG_NF_TABLES"),
        module_name: Some("nf_tables"),
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2024-26581",
    },
    KernelCve {
        id: "CVE-2024-26809",
        description: "nft_set_pipapo double free",
        introduced: "5.6.0",
        fixed: "6.8.0",
        branch_fixes: &[],
        config: Some("CONFIG_NF_TABLES"),
        module_name: Some("nf_tables"),
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2024-26809",
    },
    KernelCve {
        id: "CVE-2024-27397",
        description: "nft_set_rbtree use-after-free",
        introduced: "5.6.0",
        fixed: "6.8.0",
        branch_fixes: &[],
        config: Some("CONFIG_NF_TABLES"),
        module_name: Some("nf_tables"),
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2024-27397",
    },
];

pub const SUDO_CVES: &[CveRecord<'static>] = &[
    CveRecord {
        id: "CVE-2019-14287",
        component: "sudo",
        description: "bypass of a !root policy through a crafted UID",
        ranges: &[range(Version::new(0, 0, 0, 0), Version::new(1, 8, 28, 0))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2019-14287",
    },
    CveRecord {
        id: "CVE-2021-3156",
        component: "sudo",
        description: "Baron Samedit heap overflow privilege escalation",
        ranges: &[
            range(Version::new(1, 8, 2, 0), Version::new(1, 8, 32, 0)),
            range(Version::new(1, 9, 0, 0), Version::new(1, 9, 5, 2)),
        ],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2021-3156",
    },
    CveRecord {
        id: "CVE-2021-23240",
        component: "sudo",
        description: "sudoedit temporary-file symlink race in SELinux RBAC permissive mode",
        ranges: &[
            range(Version::new(1, 8, 0, 0), Version::new(1, 8, 32, 0)),
            range(Version::new(1, 9, 0, 0), Version::new(1, 9, 5, 0)),
        ],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2021-23240",
    },
    CveRecord {
        id: "CVE-2022-43995",
        component: "sudo",
        description: "crypt password backend heap out-of-bounds read",
        ranges: &[range(Version::new(1, 8, 0, 0), Version::new(1, 9, 12, 1))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2022-43995",
    },
    CveRecord {
        id: "CVE-2023-22809",
        component: "sudo",
        description: "sudoedit arbitrary file write through EDITOR handling",
        ranges: &[range(Version::new(1, 8, 0, 0), Version::new(1, 9, 12, 2))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-22809",
    },
    CveRecord {
        id: "CVE-2023-27320",
        component: "sudo",
        description: "double free in per-command chroot before sudo 1.9.13p2",
        ranges: &[range(Version::new(1, 9, 8, 0), Version::new(1, 9, 13, 2))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-27320",
    },
    CveRecord {
        id: "CVE-2023-28486",
        component: "sudo",
        description: "unescaped control characters in log messages before sudo 1.9.13",
        ranges: &[range(Version::new(0, 0, 0, 0), Version::new(1, 9, 13, 0))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-28486",
    },
    CveRecord {
        id: "CVE-2023-42465",
        component: "sudo",
        description: "rowhammer fault-injection weakness in sudo authentication logic",
        ranges: &[range(Version::new(0, 0, 0, 0), Version::new(1, 9, 15, 0))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-42465",
    },
    CveRecord {
        id: "CVE-2025-32462",
        component: "sudo",
        description: "sudo host option policy bypass",
        ranges: &[range(Version::new(1, 8, 8, 0), Version::new(1, 9, 17, 1))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2025-32462",
    },
    CveRecord {
        id: "CVE-2025-32463",
        component: "sudo",
        description: "sudo chroot option privilege escalation",
        ranges: &[range(Version::new(1, 9, 14, 0), Version::new(1, 9, 17, 1))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2025-32463",
    },
    CveRecord {
        id: "CVE-2026-35535",
        component: "sudo",
        description: "failed setuid, setgid, or setgroups privilege drop before running the mailer",
        // Introduced in Sudo 1.9.4p1 and fixed by an upstream commit after
        // 1.9.17p2. The next patch-level value is an exclusive tagged-build
        // sentinel; distribution backports must still use vendor metadata.
        ranges: &[range(Version::new(1, 9, 4, 1), Version::new(1, 9, 17, 3))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2026-35535",
    },
];

pub const POLKIT_CVES: &[CveRecord<'static>] = &[
    CveRecord {
        id: "CVE-2021-4034",
        component: "polkit",
        description: "PwnKit pkexec argument-vector memory corruption",
        ranges: &[range(Version::new(0, 0, 0, 0), Version::new(0, 120, 0, 0))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2021-4034",
    },
    CveRecord {
        id: "CVE-2021-3560",
        component: "polkit",
        description: "polkitd D-Bus authentication bypass privilege escalation",
        // Upstream fixed this issue in polkit 0.119; keep the upper bound
        // exclusive so 0.119 is not marked as affected.
        ranges: &[range(
            Version::new(0, 113, 0, 0),
            Version::new(0, 119, 0, 0),
        )],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2021-3560",
    },
];

pub const GLIBC_CVES: &[CveRecord<'static>] = &[
    CveRecord {
        id: "CVE-2023-4911",
        component: "glibc",
        description: "Looney Tunables dynamic loader buffer overflow",
        ranges: &[range(Version::new(2, 34, 0, 0), Version::new(2, 39, 0, 0))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-4911",
    },
    CveRecord {
        id: "CVE-2023-6246",
        component: "glibc",
        description: "syslog heap buffer overflow",
        ranges: &[range(Version::new(2, 36, 0, 0), Version::new(2, 39, 0, 0))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-6246",
    },
    CveRecord {
        id: "CVE-2024-2961",
        component: "glibc",
        description: "iconv ISO-2022-CN-EXT output buffer overflow",
        ranges: &[range(Version::new(2, 1, 93, 0), Version::new(2, 40, 0, 0))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2024-2961",
    },
];

pub const OPENSSH_CVES: &[CveRecord<'static>] = &[
    CveRecord {
        id: "CVE-2024-6387",
        component: "openssh",
        description: "regreSSHion signal-handler race in sshd",
        ranges: &[range(Version::new(8, 5, 0, 1), Version::new(9, 8, 0, 1))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2024-6387",
    },
    CveRecord {
        id: "CVE-2023-38408",
        component: "openssh",
        description: "ssh-agent PKCS#11 remote code execution",
        ranges: &[range(Version::new(5, 5, 0, 0), Version::new(9, 3, 0, 2))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-38408",
    },
    CveRecord {
        id: "CVE-2024-6409",
        component: "openssh",
        description: "regreSSHion variant signal-handler race in sshd",
        ranges: &[range(Version::new(8, 7, 0, 1), Version::new(9, 8, 0, 1))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2024-6409",
    },
    CveRecord {
        id: "CVE-2023-48795",
        component: "openssh",
        description: "Terrapin SSH prefix truncation attack",
        ranges: &[range(Version::new(0, 0, 0, 0), Version::new(9, 6, 0, 0))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-48795",
    },
];

pub const SYSTEMD_CVES: &[CveRecord<'static>] = &[
    CveRecord {
        id: "CVE-2021-33910",
        component: "systemd",
        description: "unit-name path allocation can exhaust memory and crash the system",
        ranges: &[
            range(Version::new(220, 0, 0, 0), Version::new(246, 15, 0, 0)),
            range(Version::new(247, 0, 0, 0), Version::new(247, 8, 0, 0)),
            range(Version::new(248, 0, 0, 0), Version::new(248, 5, 0, 0)),
            range(Version::new(249, 0, 0, 0), Version::new(249, 1, 0, 0)),
        ],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2021-33910",
    },
    CveRecord {
        id: "CVE-2023-26604",
        component: "systemd",
        description: "systemctl may invoke an unsafe pager when run through certain sudo policies",
        ranges: &[range(Version::new(0, 0, 0, 0), Version::new(247, 0, 0, 0))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-26604",
    },
];

pub const UTIL_LINUX_CVES: &[CveRecord<'static>] = &[
    CveRecord {
        id: "CVE-2021-3995",
        component: "util-linux",
        description: "libmount FUSE unmount UID-prefix authorization logic error",
        ranges: &[range(Version::new(2, 34, 0, 0), Version::new(2, 37, 3, 0))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2021-3995",
    },
    CveRecord {
        id: "CVE-2021-3996",
        component: "util-linux",
        description: "libmount FUSE unmount authorization logic error for filesystems in world-writable locations",
        ranges: &[range(Version::new(2, 34, 0, 0), Version::new(2, 37, 3, 0))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2021-3996",
    },
];

pub const SHADOW_CVES: &[CveRecord<'static>] = &[CveRecord {
    id: "CVE-2024-56433",
    component: "shadow-utils",
    description: "disputed default subordinate-ID allocation can overlap locally managed network UIDs; impact depends on actual subuid mappings and shared-filesystem identity semantics",
    ranges: &[range(Version::new(4, 4, 0, 0), Version::new(4, 17, 1, 0))],
    reference: "https://nvd.nist.gov/vuln/detail/CVE-2024-56433",
}];

/// A curated advisory entry for one specific distribution release.
///
/// A Debian or Ubuntu package version is meaningful only together with its
/// distribution release. Never apply a Bookworm fixed version to Trixie,
/// Bullseye, Jammy, or another release merely because the distro family matches.
pub struct Advisory {
    pub distro: Distro,
    /// Release codename (for example `bookworm`, `trixie`, `bullseye`, `jammy`).
    pub release: &'static str,
    pub component: &'static str,
    pub cve: &'static str,
    pub fixed: &'static str,
}

pub const ADVISORIES: &[Advisory] = &[
    Advisory {
        distro: Distro::Debian,
        release: "buster",
        component: "sudo",
        cve: "CVE-2021-3156",
        fixed: "1.8.27-1+deb10u3",
    },
    Advisory {
        distro: Distro::Debian,
        release: "sid",
        component: "sudo",
        cve: "CVE-2021-3156",
        fixed: "1.9.5p1-1.1",
    },
    Advisory {
        distro: Distro::Debian,
        release: "buster",
        component: "sudo",
        cve: "CVE-2023-22809",
        fixed: "1.8.27-1+deb10u5",
    },
    Advisory {
        distro: Distro::Debian,
        release: "bullseye",
        component: "sudo",
        cve: "CVE-2023-22809",
        fixed: "1.9.5p2-3+deb11u1",
    },
    Advisory {
        distro: Distro::Debian,
        release: "bookworm",
        component: "sudo",
        cve: "CVE-2023-22809",
        fixed: "1.9.13p3-1+deb12u2",
    },
    Advisory {
        distro: Distro::Debian,
        release: "sid",
        component: "sudo",
        cve: "CVE-2023-22809",
        fixed: "1.9.12p2-1",
    },
    Advisory {
        distro: Distro::Debian,
        release: "bookworm",
        component: "glibc",
        cve: "CVE-2023-4911",
        fixed: "2.36-9+deb12u3",
    },
    Advisory {
        distro: Distro::Debian,
        release: "bullseye",
        component: "glibc",
        cve: "CVE-2023-4911",
        fixed: "2.31-13+deb11u7",
    },
    Advisory {
        distro: Distro::Debian,
        release: "bookworm",
        component: "glibc",
        cve: "CVE-2024-2961",
        fixed: "2.36-9+deb12u6",
    },
    Advisory {
        distro: Distro::Debian,
        release: "bullseye",
        component: "glibc",
        cve: "CVE-2024-2961",
        fixed: "2.31-13+deb11u9",
    },
    Advisory {
        distro: Distro::Debian,
        release: "bookworm",
        component: "openssh",
        cve: "CVE-2024-6387",
        fixed: "1:9.2p1-2+deb12u3",
    },
    Advisory {
        distro: Distro::Debian,
        release: "sid",
        component: "openssh",
        cve: "CVE-2024-6387",
        fixed: "1:9.7p1-7",
    },
    Advisory {
        distro: Distro::Debian,
        release: "buster",
        component: "systemd",
        cve: "CVE-2021-33910",
        fixed: "241-7~deb10u8",
    },
    Advisory {
        distro: Distro::Debian,
        release: "sid",
        component: "systemd",
        cve: "CVE-2021-33910",
        fixed: "247.3-6",
    },
    Advisory {
        distro: Distro::Debian,
        release: "buster",
        component: "systemd",
        cve: "CVE-2023-26604",
        fixed: "241-7~deb10u9",
    },
    Advisory {
        distro: Distro::Debian,
        release: "sid",
        component: "systemd",
        cve: "CVE-2023-26604",
        fixed: "247.1-2",
    },
    Advisory {
        distro: Distro::Debian,
        release: "bullseye",
        component: "sudo",
        cve: "CVE-2025-32462",
        fixed: "1.9.5p2-3+deb11u2",
    },
    Advisory {
        distro: Distro::Debian,
        release: "bookworm",
        component: "sudo",
        cve: "CVE-2025-32462",
        fixed: "1.9.13p3-1+deb12u2",
    },
    Advisory {
        distro: Distro::Debian,
        release: "trixie",
        component: "sudo",
        cve: "CVE-2025-32462",
        fixed: "1.9.16p2-3+deb13u5",
    },
    Advisory {
        distro: Distro::Debian,
        release: "sid",
        component: "sudo",
        cve: "CVE-2025-32462",
        fixed: "1.9.16p2-3",
    },
    Advisory {
        distro: Distro::Debian,
        release: "bullseye",
        component: "sudo",
        cve: "CVE-2026-35535",
        fixed: "1.9.5p2-3+deb11u4",
    },
    Advisory {
        distro: Distro::Debian,
        release: "bookworm",
        component: "sudo",
        cve: "CVE-2026-35535",
        fixed: "1.9.13p3-1+deb12u4",
    },
    Advisory {
        distro: Distro::Debian,
        release: "trixie",
        component: "sudo",
        cve: "CVE-2026-35535",
        fixed: "1.9.16p2-3+deb13u2",
    },
    Advisory {
        distro: Distro::Debian,
        release: "sid",
        component: "sudo",
        cve: "CVE-2026-35535",
        fixed: "1.9.17p2-5",
    },
    Advisory {
        distro: Distro::Ubuntu,
        release: "jammy",
        component: "sudo",
        cve: "CVE-2026-35535",
        fixed: "1.9.9-1ubuntu2.6",
    },
    Advisory {
        distro: Distro::Ubuntu,
        release: "noble",
        component: "sudo",
        cve: "CVE-2026-35535",
        fixed: "1.9.15p5-3ubuntu5.24.04.2",
    },
    Advisory {
        distro: Distro::Ubuntu,
        release: "questing",
        component: "sudo",
        cve: "CVE-2026-35535",
        fixed: "1.9.17p2-1ubuntu1.1",
    },
    Advisory {
        distro: Distro::Ubuntu,
        release: "jammy",
        component: "glibc",
        cve: "CVE-2023-4911",
        fixed: "2.35-0ubuntu3.4",
    },
    // Ubuntu security tracker for 22.04 LTS (jammy): glibc is fixed in
    // 2.35-0ubuntu3.7. Do not use the later Debian revision, which does not
    // describe the Ubuntu package stream.
    Advisory {
        distro: Distro::Ubuntu,
        release: "jammy",
        component: "glibc",
        cve: "CVE-2024-2961",
        fixed: "2.35-0ubuntu3.7",
    },
    // Ubuntu USN-6859-1 fixed CVE-2024-6387 for 22.04 LTS.
    Advisory {
        distro: Distro::Ubuntu,
        release: "jammy",
        component: "openssh",
        cve: "CVE-2024-6387",
        fixed: "1:8.9p1-3ubuntu0.10",
    },
    Advisory {
        distro: Distro::Ubuntu,
        release: "jammy",
        component: "openssh",
        cve: "CVE-2023-38408",
        fixed: "1:8.9p1-3ubuntu0.3",
    },
    // Ubuntu fixed Terrapin (CVE-2023-48795) in 1:8.9p1-3ubuntu0.5 for
    // 22.04 LTS; .6 belongs to a different update stream.
    Advisory {
        distro: Distro::Ubuntu,
        release: "jammy",
        component: "openssh",
        cve: "CVE-2023-48795",
        fixed: "1:8.9p1-3ubuntu0.5",
    },
];

/// A vendor notice that a specific distribution release is not affected.
///
/// "Not affected" is positive vendor evidence and must not be confused with a
/// missing advisory. For example, Ubuntu marks CVE-2024-6409 as not affected
/// on 22.04 LTS because the affected OpenSSH cleanup code only existed in
/// 8.7p1 and 8.8p1, yet the generic upstream range still covers 8.9p1.
pub struct NotAffectedAdvisory {
    pub distro: Distro,
    pub release: &'static str,
    pub component: &'static str,
    pub cve: &'static str,
}

pub const NOT_AFFECTED_ADVISORIES: &[NotAffectedAdvisory] = &[
    NotAffectedAdvisory {
        distro: Distro::Ubuntu,
        release: "jammy",
        component: "openssh",
        cve: "CVE-2024-6409",
    },
    NotAffectedAdvisory {
        distro: Distro::Ubuntu,
        release: "jammy",
        component: "glibc",
        cve: "CVE-2023-6246",
    },
];

/// True when the vendor explicitly marks this release as not affected.
pub fn builtin_not_affected_for_release(
    distro: Distro,
    release: &str,
    component: &str,
    cve: &str,
) -> bool {
    return NOT_AFFECTED_ADVISORIES.iter().any(|advisory| {
        advisory.distro == distro
            && advisory.release.eq_ignore_ascii_case(release)
            && advisory.component.eq_ignore_ascii_case(component)
            && advisory.cve.eq_ignore_ascii_case(cve)
    });
}

/// Release-aware lookup for a built-in advisory fixed version.
pub fn builtin_advisory_for_release(
    distro: Distro,
    release: &str,
    component: &str,
    cve: &str,
) -> Option<&'static str> {
    ADVISORIES
        .iter()
        .find(|advisory| {
            advisory.distro == distro
                && advisory.release.eq_ignore_ascii_case(release)
                && advisory.component.eq_ignore_ascii_case(component)
                && advisory.cve.eq_ignore_ascii_case(cve)
        })
        .map(|advisory| advisory.fixed)
}

/// Compatibility lookup for callers that do not hold a `ScanContext`. Resolve
/// the local distribution release from `/etc/os-release` so a release-specific
/// fixed version is never applied to a different Debian/Ubuntu release.
///
/// The validation path uses `builtin_advisory_for_release` with the codename
/// captured in `ScanContext` so tests and callers can inject a release.
#[allow(dead_code)]
pub fn builtin_advisory(distro: Distro, component: &str, cve: &str) -> Option<&'static str> {
    let text = fs::read_to_string("/etc/os-release").ok()?;
    let release = parse_os_release_codename(&text)?;
    return builtin_advisory_for_release(distro, &release, component, cve);
}

fn parse_os_release_codename(text: &str) -> Option<String> {
    for line in text.lines() {
        let (key, raw_value) = match line.split_once('=') {
            Some(pair) => pair,
            None => continue,
        };
        if key != "VERSION_CODENAME" {
            continue;
        }

        let value = raw_value.trim();
        let value = if value.len() >= 2 {
            let first = value.as_bytes()[0];
            let last = value.as_bytes()[value.len() - 1];
            if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
                &value[1..value.len() - 1]
            } else {
                value
            }
        } else {
            value
        };

        if value.is_empty() {
            return None;
        }
        return Some(value.to_string());
    }
    return None;
}

pub fn kernel_cve(id: &str) -> Option<&'static KernelCve> {
    return KERNEL_CVES.iter().find(|cve| cve.id == id);
}

/// Build a runtime record for a kernel CVE and emit its validation result.
///
/// The active branch range is copied into the short-lived `CveRecord`; this
/// prevents the generic upstream bound from overriding a stable-branch fix.
pub fn emit_kernel_cve(
    report: &mut Report,
    category: &'static str,
    cve: &KernelCve,
    version: Version,
    version_source: String,
    reachability: Reachability,
    reachability_reason: String,
    patch: PatchState,
    patch_reason: String,
    poc: &PocOutcome,
    mitigation: &'static str,
) -> Option<Verdict> {
    let affected_range = cve.affected_range(version)?;
    let record = CveRecord {
        id: cve.id,
        component: "linux-kernel",
        description: cve.description,
        ranges: std::slice::from_ref(&affected_range),
        reference: cve.reference,
    };

    let state = ComponentState::new("linux-kernel", Some(version), version_source)
        .with_reachability(reachability, reachability_reason)
        .with_patch(patch, patch_reason)
        .with_poc(poc);

    return Some(validation::emit_cve(
        report,
        category,
        &record,
        &state,
        cve.severity,
        mitigation,
    ));
}

/// Build a kernel CVE result with the exact running package version attached.
///
/// `uname -r` is retained only as the upstream candidate selector. The native
/// package version is carried separately so reports expose the package evidence
/// used for vendor backport decisions.
pub fn emit_kernel_cve_with_package(
    context: &ScanContext,
    report: &mut Report,
    category: &'static str,
    cve: &KernelCve,
    version: Version,
    version_source: String,
    reachability: Reachability,
    reachability_reason: String,
    patch: PatchState,
    patch_reason: String,
    package_version: Option<String>,
    package_source: String,
    poc: &PocOutcome,
    mitigation: &'static str,
) -> Option<Verdict> {
    let affected_range = cve.affected_range(version)?;
    let record = CveRecord {
        id: cve.id,
        component: "linux-kernel",
        description: cve.description,
        ranges: std::slice::from_ref(&affected_range),
        reference: cve.reference,
    };

    let parsed_package = match context.distro {
        Distro::Ubuntu | Distro::Debian => {
            package_version.as_deref().and_then(PackageVersion::parse)
        }
        // PackageVersion models dpkg ordering. RPM and pacman versions stay
        // visible in package_source and are compared with their native tools.
        Distro::Fedora | Distro::Arch | Distro::Other => None,
    };
    let package_source = match (
        context.distro,
        package_version.as_deref(),
        parsed_package.as_ref(),
    ) {
        (Distro::Ubuntu | Distro::Debian, Some(raw), None) => format!(
            "{package_source}; package version '{raw}' could not be normalized by the dpkg version parser"
        ),
        _ => package_source,
    };
    let state = ComponentState::new("linux-kernel", Some(version), version_source)
        .with_context(context)
        .with_package(parsed_package, package_source)
        .with_reachability(reachability, reachability_reason)
        .with_patch(patch, patch_reason)
        .with_poc(poc);

    return Some(validation::emit_cve(
        report,
        category,
        &record,
        &state,
        cve.severity,
        mitigation,
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cve::{MatchResult, evaluate};

    #[test]
    fn sudo_table_matches_known_versions() {
        let old = Version::new(1, 8, 27, 0);
        // CVE-2026-35535 affects Sudo through 1.9.17p2. The exclusive
        // fixed boundary for that entry is therefore 1.9.17p3, not p1.
        let fixed = Version::new(1, 9, 17, 3);
        let mut old_matches = 0usize;
        let mut fixed_matches = 0usize;

        for record in SUDO_CVES {
            if evaluate(record, old) == MatchResult::Affected {
                old_matches += 1;
            }
            if evaluate(record, fixed) == MatchResult::Affected {
                fixed_matches += 1;
            }
        }

        assert!(old_matches >= 1);
        assert_eq!(fixed_matches, 0);
    }

    #[test]
    fn sudo_2026_mailer_cve_includes_1_9_17p2() {
        let record = SUDO_CVES
            .iter()
            .find(|record| record.id == "CVE-2026-35535")
            .expect("CVE-2026-35535 must be present");
        assert_eq!(
            evaluate(record, Version::new(1, 9, 17, 2)),
            MatchResult::Affected
        );
        assert_eq!(
            evaluate(record, Version::new(1, 9, 17, 3)),
            MatchResult::NotAffected
        );
    }

    #[test]
    fn pwnkit_range_is_half_open() {
        let record = &POLKIT_CVES[0];
        assert_eq!(
            evaluate(record, Version::new(0, 105, 0, 0)),
            MatchResult::Affected
        );
        assert_eq!(
            evaluate(record, Version::new(0, 120, 0, 0)),
            MatchResult::NotAffected
        );
    }

    #[test]
    fn openssh_patch_suffix_is_ordered() {
        let record = &OPENSSH_CVES[0];
        assert_eq!(
            evaluate(record, Version::new(9, 7, 0, 1)),
            MatchResult::Affected
        );
        assert_eq!(
            evaluate(record, Version::new(9, 8, 0, 1)),
            MatchResult::NotAffected
        );
    }

    #[test]
    fn kernel_lookup_finds_dirty_pipe() {
        let cve = kernel_cve("CVE-2022-0847").expect("Dirty Pipe record must exist");
        assert_eq!(cve.introduced, "5.8.0");
    }

    #[test]
    fn kernel_dirty_pipe_respects_lts_backports() {
        let cve = kernel_cve("CVE-2022-0847").unwrap();
        assert!(cve.affects(Version::new(5, 10, 101, 0)));
        assert!(!cve.affects(Version::new(5, 10, 102, 0)));
        assert!(cve.affects(Version::new(5, 15, 24, 0)));
        assert!(!cve.affects(Version::new(5, 15, 25, 0)));
        assert!(cve.affects(Version::new(5, 16, 10, 0)));
        assert!(!cve.affects(Version::new(5, 16, 11, 0)));
    }

    #[test]
    fn kernel_2022_0185_respects_stable_backports() {
        let cve = kernel_cve("CVE-2022-0185").unwrap();
        assert!(cve.affects(Version::new(5, 4, 172, 0)));
        assert!(!cve.affects(Version::new(5, 4, 173, 0)));
        assert!(cve.affects(Version::new(5, 10, 92, 0)));
        assert!(!cve.affects(Version::new(5, 10, 93, 0)));
        assert!(cve.affects(Version::new(5, 15, 15, 0)));
        assert!(!cve.affects(Version::new(5, 15, 16, 0)));
        assert!(cve.affects(Version::new(5, 16, 1, 0)));
        assert!(!cve.affects(Version::new(5, 16, 2, 0)));
    }

    #[test]
    fn kernel_2021_33909_respects_stable_backports() {
        let cve = kernel_cve("CVE-2021-33909").unwrap();
        assert!(cve.affects(Version::new(4, 14, 239, 0)));
        assert!(!cve.affects(Version::new(4, 14, 240, 0)));
        assert!(cve.affects(Version::new(5, 4, 133, 0)));
        assert!(!cve.affects(Version::new(5, 4, 134, 0)));
    }

    #[test]
    fn kernel_2021_22555_respects_511_backport() {
        let cve = kernel_cve("CVE-2021-22555").unwrap();
        assert!(cve.affects(Version::new(5, 11, 14, 0)));
        assert!(!cve.affects(Version::new(5, 11, 15, 0)));
    }

    #[test]
    fn kernel_2024_1086_respects_lts_backports() {
        let cve = kernel_cve("CVE-2024-1086").unwrap();
        assert!(cve.affects(Version::new(6, 1, 75, 0)));
        assert!(!cve.affects(Version::new(6, 1, 76, 0)));
        assert!(cve.affects(Version::new(5, 10, 208, 0)));
        assert!(!cve.affects(Version::new(5, 10, 209, 0)));
        assert!(cve.affects(Version::new(6, 6, 14, 0)));
        assert!(!cve.affects(Version::new(6, 6, 15, 0)));
        assert!(!cve.affects(Version::new(6, 8, 0, 0)));
    }

    #[test]
    fn kernel_2025_21756_respects_lts_backports() {
        let cve = kernel_cve("CVE-2025-21756").unwrap();
        assert!(cve.affects(Version::new(6, 12, 15, 0)));
        assert!(!cve.affects(Version::new(6, 12, 16, 0)));
        assert!(cve.affects(Version::new(5, 10, 234, 0)));
        assert!(!cve.affects(Version::new(5, 10, 235, 0)));
    }

    #[test]
    fn kernel_2026_46333_respects_lts_backports() {
        let cve = kernel_cve("CVE-2026-46333").unwrap();
        assert!(!cve.affects(Version::new(3, 16, 51, 0)));
        assert!(cve.affects(Version::new(3, 16, 52, 0)));
        assert!(!cve.affects(Version::new(3, 17, 0, 0)));
        assert!(!cve.affects(Version::new(4, 9, 0, 0)));
        assert!(cve.affects(Version::new(4, 9, 1, 0)));
        assert!(cve.affects(Version::new(4, 10, 0, 0)));
        assert!(cve.affects(Version::new(6, 12, 88, 0)));
        assert!(!cve.affects(Version::new(6, 12, 89, 0)));
        assert!(cve.affects(Version::new(6, 18, 30, 0)));
        assert!(!cve.affects(Version::new(6, 18, 31, 0)));
        assert!(!cve.affects(Version::new(4, 4, 39, 0)));
        assert!(cve.affects(Version::new(4, 4, 40, 0)));
        assert!(!cve.affects(Version::new(4, 5, 0, 0)));
    }

    #[test]
    fn kernel_2024_0582_stops_at_the_6_6_5_fix() {
        let cve = kernel_cve("CVE-2024-0582").unwrap();
        assert!(cve.affects(Version::new(6, 4, 0, 0)));
        assert!(cve.affects(Version::new(6, 6, 4, 0)));
        assert!(!cve.affects(Version::new(6, 6, 5, 0)));
        assert!(!cve.affects(Version::new(6, 7, 0, 0)));
    }

    #[test]
    fn kernel_2024_26581_respects_stable_branches() {
        let cve = kernel_cve("CVE-2024-26581").unwrap();
        assert!(cve.affects(Version::new(5, 4, 268, 0)));
        assert!(!cve.affects(Version::new(5, 4, 269, 0)));
        assert!(cve.affects(Version::new(5, 10, 209, 0)));
        assert!(!cve.affects(Version::new(5, 10, 210, 0)));
        assert!(cve.affects(Version::new(5, 15, 148, 0)));
        assert!(!cve.affects(Version::new(5, 15, 149, 0)));
        assert!(!cve.affects(Version::new(6, 2, 0, 0)));
        assert!(!cve.affects(Version::new(6, 3, 0, 0)));
        assert!(!cve.affects(Version::new(6, 4, 7, 0)));
        assert!(cve.affects(Version::new(6, 4, 8, 0)));
        // Upstream marks 6.5 through pre-6.8 as affected; 6.5.0 is not
        // a fixed boundary. Stable branches 6.6 and 6.7 have their own fixes.
        assert!(cve.affects(Version::new(6, 5, 0, 0)));
        assert!(cve.affects(Version::new(6, 1, 77, 0)));
        assert!(!cve.affects(Version::new(6, 1, 78, 0)));
        assert!(cve.affects(Version::new(6, 6, 16, 0)));
        assert!(!cve.affects(Version::new(6, 6, 17, 0)));
        assert!(cve.affects(Version::new(6, 7, 4, 0)));
        assert!(!cve.affects(Version::new(6, 7, 5, 0)));
        assert!(!cve.affects(Version::new(6, 8, 0, 0)));
    }

    #[test]
    fn kernel_2023_0386_respects_stable_branches() {
        let cve = kernel_cve("CVE-2023-0386").unwrap();
        assert!(cve.affects(Version::new(5, 15, 90, 0)));
        assert!(!cve.affects(Version::new(5, 15, 91, 0)));
        assert!(cve.affects(Version::new(6, 1, 8, 0)));
        assert!(!cve.affects(Version::new(6, 1, 9, 0)));
        assert!(!cve.affects(Version::new(6, 2, 0, 0)));
    }

    #[test]
    fn kernel_2021_22555_respects_stable_backports() {
        let cve = kernel_cve("CVE-2021-22555").unwrap();
        assert!(cve.affects(Version::new(5, 4, 112, 0)));
        assert!(!cve.affects(Version::new(5, 4, 113, 0)));
        assert!(cve.affects(Version::new(5, 10, 30, 0)));
        assert!(!cve.affects(Version::new(5, 10, 31, 0)));
    }

    #[test]
    fn util_linux_cves_start_at_234() {
        for record in UTIL_LINUX_CVES {
            assert_eq!(
                evaluate(record, Version::new(2, 33, 9, 0)),
                MatchResult::NotAffected
            );
            assert_eq!(
                evaluate(record, Version::new(2, 34, 0, 0)),
                MatchResult::Affected
            );
            assert_eq!(
                evaluate(record, Version::new(2, 37, 3, 0)),
                MatchResult::NotAffected
            );
        }
    }

    #[test]
    fn systemd_cves_use_branch_specific_ranges() {
        let allocation = SYSTEMD_CVES
            .iter()
            .find(|record| record.id == "CVE-2021-33910")
            .unwrap();
        assert_eq!(
            evaluate(allocation, Version::new(247, 7, 0, 0)),
            MatchResult::Affected
        );
        assert_eq!(
            evaluate(allocation, Version::new(247, 8, 0, 0)),
            MatchResult::NotAffected
        );
        assert_eq!(
            evaluate(allocation, Version::new(249, 0, 0, 0)),
            MatchResult::Affected
        );
        assert_eq!(
            evaluate(allocation, Version::new(249, 1, 0, 0)),
            MatchResult::NotAffected
        );

        let pager = SYSTEMD_CVES
            .iter()
            .find(|record| record.id == "CVE-2023-26604")
            .unwrap();
        assert_eq!(
            evaluate(pager, Version::new(246, 6, 0, 0)),
            MatchResult::Affected
        );
        assert_eq!(
            evaluate(pager, Version::new(246, 99, 0, 0)),
            MatchResult::Affected
        );
        assert_eq!(
            evaluate(pager, Version::new(247, 0, 0, 0)),
            MatchResult::NotAffected
        );
    }

    #[test]
    fn sudo_2021_3156_uses_disjoint_upstream_branches() {
        let record = SUDO_CVES
            .iter()
            .find(|record| record.id == "CVE-2021-3156")
            .unwrap();
        assert_eq!(
            evaluate(record, Version::new(1, 8, 31, 2)),
            MatchResult::Affected
        );
        assert_eq!(
            evaluate(record, Version::new(1, 8, 32, 0)),
            MatchResult::NotAffected
        );
        assert_eq!(
            evaluate(record, Version::new(1, 9, 4, 9)),
            MatchResult::Affected
        );
        assert_eq!(
            evaluate(record, Version::new(1, 9, 5, 2)),
            MatchResult::NotAffected
        );
    }

    #[test]
    fn sudo_2021_23240_has_selinux_scope_and_disjoint_ranges() {
        let record = SUDO_CVES
            .iter()
            .find(|record| record.id == "CVE-2021-23240")
            .unwrap();
        assert_eq!(
            evaluate(record, Version::new(1, 8, 31, 9)),
            MatchResult::Affected
        );
        assert_eq!(
            evaluate(record, Version::new(1, 8, 32, 0)),
            MatchResult::NotAffected
        );
        assert_eq!(
            evaluate(record, Version::new(1, 9, 4, 9)),
            MatchResult::Affected
        );
        assert_eq!(
            evaluate(record, Version::new(1, 9, 5, 0)),
            MatchResult::NotAffected
        );
    }

    #[test]
    fn sudo_2022_43995_stops_at_1_9_12p1() {
        let record = SUDO_CVES
            .iter()
            .find(|record| record.id == "CVE-2022-43995")
            .unwrap();
        assert_eq!(
            evaluate(record, Version::new(1, 9, 12, 0)),
            MatchResult::Affected
        );
        assert_eq!(
            evaluate(record, Version::new(1, 9, 12, 1)),
            MatchResult::NotAffected
        );
    }

    #[test]
    fn kernel_2022_25636_stops_after_5_6_10() {
        let cve = kernel_cve("CVE-2022-25636").unwrap();
        assert!(cve.affects(Version::new(5, 4, 0, 0)));
        assert!(cve.affects(Version::new(5, 6, 10, 0)));
        assert!(!cve.affects(Version::new(5, 6, 11, 0)));
        assert!(!cve.affects(Version::new(5, 7, 0, 0)));
    }

    #[test]
    fn kernel_2019_18683_stops_after_5_3_8() {
        let cve = kernel_cve("CVE-2019-18683").unwrap();
        assert!(cve.affects(Version::new(5, 3, 8, 0)));
        assert!(!cve.affects(Version::new(5, 3, 9, 0)));
    }

    #[test]
    fn kernel_2022_0995_includes_515_stable_fix() {
        let cve = kernel_cve("CVE-2022-0995").unwrap();
        assert!(cve.affects(Version::new(5, 15, 28, 0)));
        assert!(!cve.affects(Version::new(5, 15, 29, 0)));
    }

    #[test]
    fn polkit_2021_3560_stops_at_0119() {
        let record = POLKIT_CVES
            .iter()
            .find(|record| record.id == "CVE-2021-3560")
            .unwrap();
        assert_eq!(
            evaluate(record, Version::new(0, 118, 0, 0)),
            MatchResult::Affected
        );
        assert_eq!(
            evaluate(record, Version::new(0, 119, 0, 0)),
            MatchResult::NotAffected
        );
    }

    #[test]
    fn shadow_2024_56433_range_includes_4170_but_remains_a_candidate() {
        let record = &SHADOW_CVES[0];
        assert_eq!(
            evaluate(record, Version::new(4, 4, 0, 0)),
            MatchResult::Affected
        );
        assert_eq!(
            evaluate(record, Version::new(4, 17, 0, 0)),
            MatchResult::Affected
        );
        assert_eq!(
            evaluate(record, Version::new(4, 17, 1, 0)),
            MatchResult::NotAffected
        );
    }

    #[test]
    fn builtin_advisories_require_release_identity() {
        assert_eq!(
            parse_os_release_codename("ID=debian\nVERSION_CODENAME=\"bookworm\"\n"),
            Some(String::from("bookworm"))
        );
        assert_eq!(
            builtin_advisory_for_release(Distro::Debian, "bookworm", "glibc", "CVE-2023-4911"),
            Some("2.36-9+deb12u3")
        );
        assert_eq!(
            builtin_advisory_for_release(Distro::Debian, "bullseye", "glibc", "CVE-2023-4911"),
            Some("2.31-13+deb11u7")
        );
        assert_eq!(
            builtin_advisory_for_release(Distro::Debian, "trixie", "glibc", "CVE-2023-4911"),
            None
        );
    }

    #[test]
    fn os_release_without_codename_is_unknown() {
        assert_eq!(
            parse_os_release_codename("ID=debian\nVERSION_ID=13\n"),
            None
        );
    }

    #[test]
    fn every_kernel_record_has_a_reference_and_valid_bounds() {
        for cve in KERNEL_CVES {
            assert!(cve.reference.starts_with("https://"));
            assert!(!cve.id.is_empty());
            assert!(Version::parse(cve.introduced).is_some());
            assert!(Version::parse(cve.fixed).is_some());
        }
    }

    #[test]
    fn every_component_record_has_a_reference() {
        let tables: &[&[CveRecord<'static>]] = &[
            SUDO_CVES,
            POLKIT_CVES,
            GLIBC_CVES,
            OPENSSH_CVES,
            SYSTEMD_CVES,
            UTIL_LINUX_CVES,
            SHADOW_CVES,
        ];

        for table in tables {
            for record in *table {
                assert!(record.reference.starts_with("https://"));
                assert!(!record.id.is_empty());
                assert!(!record.component.is_empty());
                assert!(!record.ranges.is_empty());
            }
        }
    }
}
