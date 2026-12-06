//! Component-specific CVE records used by the detection modules.
//!
//! Every record names the component it applies to and carries a half-open
//! affected range. A record is only a candidate: the validation layer combines
//! it with reachability and patch evidence before reporting a finding.

use crate::cve::range;
use crate::cve::CveRecord;
use crate::cve::PackageVersion;
use crate::cve::Version;
use crate::cve::VersionRange;
use crate::engine::Distro;
use crate::poc::PocOutcome;
use crate::report::Report;
use crate::report::Severity;
use crate::validation::self;
use crate::validation::ComponentState;
use crate::validation::KernelGate;
use crate::validation::PatchState;
use crate::validation::Reachability;
use crate::validation::Verdict;

/// One kernel CVE together with the configuration and runtime gates that make
/// the vulnerable code reachable.
#[derive(Clone, Copy)]
pub struct KernelCve {
    pub id: &'static str,
    pub description: &'static str,
    pub introduced: &'static str,
    pub fixed: &'static str,
    pub config: Option<&'static str>,
    pub module_name: Option<&'static str>,
    pub gate: KernelGate,
    pub severity: Severity,
    pub reference: &'static str,
}

impl KernelCve {
    /// Check whether a kernel version falls inside the affected range.
    pub fn affects(&self, version: Version) -> bool {
        let introduced = match Version::parse(self.introduced) {
            Some(version) => version,
            None => return false,
        };
        let fixed = match Version::parse(self.fixed) {
            Some(version) => version,
            None => return false,
        };
        let affected_range = VersionRange { introduced, fixed };
        return affected_range.contains(version);
    }
}

pub static KERNEL_CVES: &[KernelCve] = &[
    KernelCve {
        id: "CVE-2022-0847",
        description: "Dirty Pipe pipe-buffer use-after-free",
        introduced: "5.8.0",
        fixed: "5.16.11",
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
        config: Some("CONFIG_FS_CONTEXT"),
        module_name: None,
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2022-0185",
    },
    KernelCve {
        id: "CVE-2023-0386",
        description: "OverlayFS privilege escalation",
        introduced: "5.11.0",
        fixed: "6.1.9",
        config: Some("CONFIG_OVERLAY_FS"),
        module_name: None,
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-0386",
    },
    KernelCve {
        id: "CVE-2024-1086",
        description: "nf_tables double-free privilege escalation",
        introduced: "5.14.0",
        fixed: "6.7.3",
        config: Some("CONFIG_NF_TABLES"),
        module_name: Some("nf-tables"),
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2024-1086",
    },
    KernelCve {
        id: "CVE-2024-0582",
        description: "io_uring page use-after-free",
        introduced: "6.4.0",
        fixed: "6.7.0",
        config: Some("CONFIG_IO_URING"),
        module_name: None,
        gate: KernelGate::IoUring,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2024-0582",
    },
    KernelCve {
        id: "CVE-2025-21756",
        description: "vsock use-after-free",
        introduced: "5.15.0",
        fixed: "6.13.0",
        config: Some("CONFIG_VSOCKETS"),
        module_name: Some("vsock"),
        gate: KernelGate::None,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2025-21756",
    },
    KernelCve {
        id: "CVE-2026-46333",
        description: "ptrace get_dumpable credential disclosure",
        introduced: "4.10.0",
        fixed: "6.17.0",
        config: Some("CONFIG_CHECKPOINT_RESTORE"),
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
        config: Some("CONFIG_BPF_SYSCALL"),
        module_name: None,
        gate: KernelGate::UnprivilegedBpf,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2021-3490",
    },
    KernelCve {
        id: "CVE-2022-0492",
        description: "cgroup v1 release_agent privilege escalation",
        introduced: "4.0.0",
        fixed: "5.17.2",
        config: Some("CONFIG_CGROUPS"),
        module_name: None,
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2022-0492",
    },
    KernelCve {
        id: "CVE-2021-33909",
        description: "Sequoia seq_file size_t overflow",
        introduced: "4.4.0",
        fixed: "5.13.4",
        config: None,
        module_name: None,
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2021-33909",
    },
    KernelCve {
        id: "CVE-2019-18683",
        description: "v4l2 use-after-free through video device ioctls",
        introduced: "4.9.0",
        fixed: "5.4.0",
        config: Some("CONFIG_VIDEO_V4L2"),
        module_name: None,
        gate: KernelGate::Device("/dev/video"),
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2019-18683",
    },
    KernelCve {
        id: "CVE-2021-22555",
        description: "netfilter heap out-of-bounds write",
        introduced: "2.6.19",
        fixed: "5.12.0",
        config: Some("CONFIG_NETFILTER"),
        module_name: Some("xt_compat"),
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2021-22555",
    },
    KernelCve {
        id: "CVE-2022-25636",
        description: "nf_dup_netdev out-of-bounds write",
        introduced: "5.4.0",
        fixed: "5.16.12",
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
        fixed: "5.16.4",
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
        config: Some("CONFIG_NF_TABLES"),
        module_name: Some("nf_tables"),
        gate: KernelGate::Userns,
        severity: Severity::High,
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2024-0193",
    },
    KernelCve {
        id: "CVE-2024-26581",
        description: "nft_set_rbtree use-after-free",
        introduced: "6.1.0",
        fixed: "6.7.2",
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
        ranges: &[range(Version::new(0, 0, 0, 0), Version::new(1, 9, 5, 2))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2021-3156",
    },
    CveRecord {
        id: "CVE-2021-23240",
        component: "sudo",
        description: "SELinux relabeling of arbitrary files",
        ranges: &[range(Version::new(0, 0, 0, 0), Version::new(1, 9, 5, 2))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2021-23240",
    },
    CveRecord {
        id: "CVE-2022-43995",
        component: "sudo",
        description: "crypt heap out-of-bounds read",
        ranges: &[range(Version::new(0, 0, 0, 0), Version::new(1, 9, 12, 2))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2022-43995",
    },
    CveRecord {
        id: "CVE-2023-22809",
        component: "sudo",
        description: "sudoedit arbitrary file write through EDITOR handling",
        ranges: &[range(Version::new(0, 0, 0, 0), Version::new(1, 9, 12, 2))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-22809",
    },
    CveRecord {
        id: "CVE-2023-27320",
        component: "sudo",
        description: "double free in per-command chroot",
        ranges: &[range(Version::new(0, 0, 0, 0), Version::new(1, 9, 13, 2))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-27320",
    },
    CveRecord {
        id: "CVE-2023-28486",
        component: "sudo",
        description: "unescaped control characters in logs",
        ranges: &[range(Version::new(0, 0, 0, 0), Version::new(1, 9, 13, 0))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-28486",
    },
    CveRecord {
        id: "CVE-2023-42465",
        component: "sudo",
        description: "row hammer authentication bypass",
        ranges: &[range(Version::new(0, 0, 0, 0), Version::new(1, 9, 15, 0))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-42465",
    },
    CveRecord {
        id: "CVE-2025-32462",
        component: "sudo",
        description: "sudo host option policy bypass",
        ranges: &[range(Version::new(0, 0, 0, 0), Version::new(1, 9, 17, 1))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2025-32462",
    },
    CveRecord {
        id: "CVE-2025-32463",
        component: "sudo",
        description: "sudo chroot option privilege escalation",
        ranges: &[range(Version::new(0, 0, 0, 0), Version::new(1, 9, 17, 1))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2025-32463",
    },
    CveRecord {
        id: "CVE-2026-35535",
        component: "sudo",
        description: "setuid and setgid failure during mailer privilege drop",
        ranges: &[],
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
        ranges: &[range(Version::new(0, 113, 0, 0), Version::new(0, 119, 0, 0))],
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
        ranges: &[range(Version::new(2, 37, 0, 0), Version::new(2, 39, 0, 0))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-6246",
    },
    CveRecord {
        id: "CVE-2024-2961",
        component: "glibc",
        description: "iconv ISO-2022-CN-EXT out-of-bounds write",
        ranges: &[range(Version::new(2, 37, 0, 0), Version::new(2, 40, 0, 0))],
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
        description: "Terrapin prefix truncation attack",
        ranges: &[range(Version::new(0, 0, 0, 0), Version::new(9, 6, 0, 0))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-48795",
    },
];

pub const SYSTEMD_CVES: &[CveRecord<'static>] = &[
    CveRecord {
        id: "CVE-2021-33910",
        component: "systemd",
        description: "alloca denial of service in unit-name handling",
        ranges: &[range(Version::new(220, 0, 0, 0), Version::new(249, 0, 0, 0))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2021-33910",
    },
    CveRecord {
        id: "CVE-2023-26604",
        component: "systemd",
        description: "systemctl pager environment privilege escalation",
        ranges: &[range(Version::new(0, 0, 0, 0), Version::new(252, 0, 0, 0))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-26604",
    },
];

pub const UTIL_LINUX_CVES: &[CveRecord<'static>] = &[
    CveRecord {
        id: "CVE-2021-3995",
        component: "util-linux",
        description: "libmount unmount size_t underflow",
        ranges: &[range(Version::new(2, 27, 0, 0), Version::new(2, 37, 3, 0))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2021-3995",
    },
    CveRecord {
        id: "CVE-2021-3996",
        component: "util-linux",
        description: "libmount unmount buffer overflow",
        ranges: &[range(Version::new(2, 27, 0, 0), Version::new(2, 37, 3, 0))],
        reference: "https://nvd.nist.gov/vuln/detail/CVE-2021-3996",
    },
];

pub const SHADOW_CVES: &[CveRecord<'static>] = &[CveRecord {
    id: "CVE-2024-56433",
    component: "shadow-utils",
    description: "default subordinate ID ranges may overlap system users",
    ranges: &[range(Version::new(0, 0, 0, 0), Version::new(4, 17, 0, 0))],
    reference: "https://nvd.nist.gov/vuln/detail/CVE-2024-56433",
}];

/// A curated advisory entry for a distribution build.
///
/// Entries are a seed only. The administrator-updatable TSV
/// (`/etc/rusken/advisories.tsv`) takes precedence and can add or override
/// entries without rebuilding Rusken.
pub struct Advisory {
    pub distro: Distro,
    pub component: &'static str,
    pub cve: &'static str,
    pub fixed: &'static str,
}

pub const ADVISORIES: &[Advisory] = &[
    Advisory {
        distro: Distro::Debian,
        component: "sudo",
        cve: "CVE-2021-3156",
        fixed: "1.9.5p2-3",
    },
    Advisory {
        distro: Distro::Debian,
        component: "sudo",
        cve: "CVE-2023-22809",
        fixed: "1.9.13p2-1",
    },
    Advisory {
        distro: Distro::Debian,
        component: "glibc",
        cve: "CVE-2023-4911",
        fixed: "2.36-9+deb12u3",
    },
    Advisory {
        distro: Distro::Debian,
        component: "glibc",
        cve: "CVE-2024-2961",
        fixed: "2.36-9+deb12u7",
    },
    Advisory {
        distro: Distro::Debian,
        component: "openssh",
        cve: "CVE-2024-6387",
        fixed: "1:9.2p1-2+deb12u3",
    },
    Advisory {
        distro: Distro::Debian,
        component: "systemd",
        cve: "CVE-2021-33910",
        fixed: "247.3-7",
    },
    Advisory {
        distro: Distro::Ubuntu,
        component: "glibc",
        cve: "CVE-2023-4911",
        fixed: "2.35-0ubuntu3.4",
    },
    Advisory {
        distro: Distro::Ubuntu,
        component: "glibc",
        cve: "CVE-2024-2961",
        fixed: "2.35-0ubuntu3.8",
    },
];

/// Look up a built-in advisory fixed version.
pub fn builtin_advisory(distro: Distro, component: &str, cve: &str) -> Option<&'static str> {
    for advisory in ADVISORIES {
        if advisory.distro != distro {
            continue;
        }
        if advisory.component.eq_ignore_ascii_case(component) == false {
            continue;
        }
        if advisory.cve.eq_ignore_ascii_case(cve) == false {
            continue;
        }
        return Some(advisory.fixed);
    }
    return None;
}

pub fn kernel_cve(id: &str) -> Option<&'static KernelCve> {
    return KERNEL_CVES.iter().find(|cve| cve.id == id);
}

/// Build the runtime record for a kernel CVE and emit its validation result.
///
/// The record borrows a local range, so the helper keeps record construction
/// and emission in one place instead of duplicating it in every module.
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
    let introduced = Version::parse(cve.introduced)?;
    let fixed = Version::parse(cve.fixed)?;
    let affected_range = VersionRange { introduced, fixed };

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cve::evaluate;
    use crate::cve::MatchResult;

    #[test]
    fn sudo_table_matches_known_versions() {
        let old = Version::new(1, 8, 27, 0);
        let fixed = Version::new(1, 9, 17, 1);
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
    fn every_kernel_record_has_a_reference() {
        for cve in KERNEL_CVES {
            assert!(cve.reference.starts_with("https://"));
            assert_eq!(cve.id.is_empty(), false);
        }
    }
}
