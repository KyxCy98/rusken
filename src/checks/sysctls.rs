use std::fs;

use crate::cve::Version;
use crate::engine::{Check, ScanContext};
use crate::report::{Report, Severity};
use crate::validation::{self, KernelGate, Verdict};

use super::cvedb;

pub struct SysctlCheck;

impl Check for SysctlCheck {
    fn name(&self) -> &'static str {
        return "sysctl";
    }

    fn run(&self, context: &ScanContext, report: &mut Report) {
        run(context, report);
    }
}

/// One kernel runtime parameter and the policy that applies to it.
struct SysctlRule {
    key: &'static str,
    label: &'static str,
    expected: &'static str,
    validator: fn(&str) -> bool,
    severity: Severity,
    cve: Option<&'static str>,
}

fn is_zero(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed == "0" {
        return true;
    }
    return false;
}

fn is_one(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed == "1" {
        return true;
    }
    return false;
}

fn is_two(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed == "2" {
        return true;
    }
    return false;
}

fn is_one_or_two(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed == "1" {
        return true;
    }
    if trimmed == "2" {
        return true;
    }
    return false;
}

fn is_at_least_one(value: &str) -> bool {
    let parsed = value.trim().parse::<i64>();
    let number = match parsed {
        Ok(number) => number,
        Err(_) => return false,
    };
    if number >= 1 {
        return true;
    }
    return false;
}

fn is_at_least_two(value: &str) -> bool {
    let parsed = value.trim().parse::<i64>();
    let number = match parsed {
        Ok(number) => number,
        Err(_) => return false,
    };
    if number >= 2 {
        return true;
    }
    return false;
}

fn is_at_least_eight(value: &str) -> bool {
    let parsed = value.trim().parse::<i64>();
    let number = match parsed {
        Ok(number) => number,
        Err(_) => return false,
    };
    if number >= 8 {
        return true;
    }
    return false;
}

fn is_at_least_twenty_eight(value: &str) -> bool {
    let parsed = value.trim().parse::<i64>();
    let number = match parsed {
        Ok(number) => number,
        Err(_) => return false,
    };
    if number >= 28 {
        return true;
    }
    return false;
}

fn is_at_least_4096(value: &str) -> bool {
    let parsed = value.trim().parse::<i64>();
    let number = match parsed {
        Ok(number) => number,
        Err(_) => return false,
    };
    if number >= 4096 {
        return true;
    }
    return false;
}

fn is_sysrq_disabled(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed == "0" {
        return true;
    }
    if trimmed == "176" {
        return true;
    }
    return false;
}

fn is_core_pattern_safe(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.starts_with('|') == false {
        return true;
    }

    let safe_helpers = [
        "/usr/share/apport/apport",
        "/usr/lib/systemd/systemd-coredump",
        "/lib/systemd/systemd-coredump",
        "/usr/libexec/abrt-hook-ccpp",
        "/usr/sbin/abrt-hook-ccpp",
        "/bin/false",
    ];

    for helper in safe_helpers {
        if trimmed.contains(helper) {
            return true;
        }
    }

    return false;
}

const RULES: &[SysctlRule] = &[
    SysctlRule {
        key: "kernel.randomize_va_space",
        label: "ASLR",
        expected: "2 (full)",
        validator: is_two,
        severity: Severity::High,
        cve: None,
    },
    SysctlRule {
        key: "kernel.kptr_restrict",
        label: "kptr_restrict",
        expected: ">= 1",
        validator: is_one_or_two,
        severity: Severity::Medium,
        cve: Some("kernel pointer disclosure / KASLR bypass"),
    },
    SysctlRule {
        key: "kernel.dmesg_restrict",
        label: "dmesg_restrict",
        expected: "1",
        validator: is_one,
        severity: Severity::Medium,
        cve: Some("kernel pointer and stack disclosure"),
    },
    SysctlRule {
        key: "kernel.yama.ptrace_scope",
        label: "ptrace_scope",
        expected: ">= 1",
        validator: is_at_least_one,
        severity: Severity::Medium,
        cve: Some("CVE-2026-46333 (ptrace get_dumpable)"),
    },
    SysctlRule {
        key: "kernel.unprivileged_bpf_disabled",
        label: "bpf_disabled",
        expected: "1 or 2",
        validator: is_one_or_two,
        severity: Severity::Medium,
        cve: Some("BPF verifier privilege-escalation bugs"),
    },
    SysctlRule {
        key: "kernel.kexec_load_disabled",
        label: "kexec_load_disabled",
        expected: "1",
        validator: is_one,
        severity: Severity::Medium,
        cve: Some("kexec Secure Boot and lockdown bypass"),
    },
    SysctlRule {
        key: "kernel.perf_event_paranoid",
        label: "perf_paranoid",
        expected: ">= 2",
        validator: is_at_least_two,
        severity: Severity::Medium,
        cve: None,
    },
    SysctlRule {
        key: "kernel.unprivileged_userns_clone",
        label: "userns_clone",
        expected: "0",
        validator: is_zero,
        severity: Severity::Medium,
        cve: Some("CVE-2022-0185, CVE-2023-0386, CVE-2024-1086"),
    },
    SysctlRule {
        key: "kernel.apparmor_restrict_unprivileged_userns",
        label: "apparmor_userns",
        expected: "1",
        validator: is_one,
        severity: Severity::Medium,
        cve: Some("CVE-2022-0185, CVE-2023-0386, CVE-2024-1086"),
    },
    SysctlRule {
        key: "kernel.unprivileged_userfaultfd",
        label: "userfaultfd",
        expected: "0",
        validator: is_zero,
        severity: Severity::Medium,
        cve: Some("userfaultfd use-after-free exploits"),
    },
    SysctlRule {
        key: "kernel.io_uring_disabled",
        label: "io_uring_disabled",
        expected: "1 or 2",
        validator: is_one_or_two,
        severity: Severity::Medium,
        cve: Some("CVE-2024-0582, CVE-2025-21836, CVE-2025-38204"),
    },
    SysctlRule {
        key: "kernel.sysrq",
        label: "sysrq",
        expected: "0 or 176",
        validator: is_sysrq_disabled,
        severity: Severity::Medium,
        cve: None,
    },
    SysctlRule {
        key: "kernel.core_pattern",
        label: "core_pattern",
        expected: "file path or known helper",
        validator: is_core_pattern_safe,
        severity: Severity::Medium,
        cve: Some("core-dump pipe hijack and SUID leak"),
    },
    SysctlRule {
        key: "kernel.modules_disabled",
        label: "modules_disabled",
        expected: "1 (best) or 0 for DKMS",
        validator: is_one_or_two,
        severity: Severity::Low,
        cve: None,
    },
    SysctlRule {
        key: "kernel.panic_on_oops",
        label: "panic_on_oops",
        expected: "1 (server)",
        validator: is_one,
        severity: Severity::Low,
        cve: None,
    },
    SysctlRule {
        key: "fs.suid_dumpable",
        label: "suid_dumpable",
        expected: "0",
        validator: is_zero,
        severity: Severity::High,
        cve: Some("SUID core-dump information leak"),
    },
    SysctlRule {
        key: "fs.protected_symlinks",
        label: "protected_symlinks",
        expected: "1",
        validator: is_one,
        severity: Severity::Medium,
        cve: Some("symlink-race privilege escalation"),
    },
    SysctlRule {
        key: "fs.protected_hardlinks",
        label: "protected_hardlinks",
        expected: "1",
        validator: is_one,
        severity: Severity::Medium,
        cve: Some("hardlink-race privilege escalation"),
    },
    SysctlRule {
        key: "fs.protected_fifos",
        label: "protected_fifos",
        expected: "2",
        validator: is_two,
        severity: Severity::Medium,
        cve: Some("FIFO-race privilege escalation"),
    },
    SysctlRule {
        key: "fs.protected_regular",
        label: "protected_regular",
        expected: "2",
        validator: is_two,
        severity: Severity::Medium,
        cve: Some("/dev/null redirect attacks"),
    },
    SysctlRule {
        key: "vm.mmap_min_addr",
        label: "mmap_min_addr",
        expected: ">= 4096",
        validator: is_at_least_4096,
        severity: Severity::High,
        cve: Some("NULL-dereference privilege escalation"),
    },
    SysctlRule {
        key: "vm.mmap_rnd_bits",
        label: "mmap_rnd_bits",
        expected: ">= 28 (x86_64)",
        validator: is_at_least_twenty_eight,
        severity: Severity::Medium,
        cve: None,
    },
    SysctlRule {
        key: "vm.mmap_rnd_compat_bits",
        label: "mmap_rnd_compat_bits",
        expected: ">= 8",
        validator: is_at_least_eight,
        severity: Severity::Medium,
        cve: None,
    },
    SysctlRule {
        key: "vm.unprivileged_userfaultfd",
        label: "vm.userfaultfd",
        expected: "0",
        validator: is_zero,
        severity: Severity::Medium,
        cve: Some("userfaultfd use-after-free exploits"),
    },
    SysctlRule {
        key: "net.ipv4.ip_forward",
        label: "ip_forward",
        expected: "0 (unless router)",
        validator: is_zero,
        severity: Severity::Medium,
        cve: None,
    },
    SysctlRule {
        key: "net.ipv4.conf.all.accept_redirects",
        label: "accept_redirects",
        expected: "0",
        validator: is_zero,
        severity: Severity::Medium,
        cve: None,
    },
    SysctlRule {
        key: "net.ipv4.conf.all.accept_source_route",
        label: "accept_source_route",
        expected: "0",
        validator: is_zero,
        severity: Severity::Medium,
        cve: None,
    },
    SysctlRule {
        key: "net.ipv4.conf.all.send_redirects",
        label: "send_redirects",
        expected: "0",
        validator: is_zero,
        severity: Severity::Medium,
        cve: None,
    },
    SysctlRule {
        key: "net.ipv4.conf.all.secure_redirects",
        label: "secure_redirects",
        expected: "0",
        validator: is_zero,
        severity: Severity::Medium,
        cve: None,
    },
    SysctlRule {
        key: "net.ipv4.conf.all.log_martians",
        label: "log_martians",
        expected: "1",
        validator: is_one,
        severity: Severity::Low,
        cve: None,
    },
    SysctlRule {
        key: "net.ipv4.conf.all.rp_filter",
        label: "rp_filter",
        expected: "1 or 2",
        validator: is_one_or_two,
        severity: Severity::Medium,
        cve: None,
    },
    SysctlRule {
        key: "net.ipv4.conf.all.proxy_arp",
        label: "proxy_arp",
        expected: "0",
        validator: is_zero,
        severity: Severity::Medium,
        cve: None,
    },
    SysctlRule {
        key: "net.ipv4.tcp_syncookies",
        label: "tcp_syncookies",
        expected: "1",
        validator: is_one,
        severity: Severity::Medium,
        cve: None,
    },
    SysctlRule {
        key: "net.ipv4.icmp_echo_ignore_broadcasts",
        label: "icmp_ignore_bcast",
        expected: "1",
        validator: is_one,
        severity: Severity::Low,
        cve: None,
    },
    SysctlRule {
        key: "net.ipv4.icmp_ignore_bogus_error_responses",
        label: "icmp_ignore_bogus",
        expected: "1",
        validator: is_one,
        severity: Severity::Low,
        cve: None,
    },
    SysctlRule {
        key: "net.ipv6.conf.all.accept_redirects",
        label: "ipv6_accept_redirects",
        expected: "0",
        validator: is_zero,
        severity: Severity::Medium,
        cve: None,
    },
    SysctlRule {
        key: "net.ipv6.conf.all.accept_source_route",
        label: "ipv6_accept_source_route",
        expected: "0",
        validator: is_zero,
        severity: Severity::Medium,
        cve: None,
    },
    SysctlRule {
        key: "net.ipv6.conf.all.forwarding",
        label: "ipv6_forwarding",
        expected: "0 (unless router)",
        validator: is_zero,
        severity: Severity::Medium,
        cve: None,
    },
    SysctlRule {
        key: "net.core.bpf_jit_harden",
        label: "bpf_jit_harden",
        expected: ">= 1",
        validator: is_at_least_one,
        severity: Severity::Medium,
        cve: Some("BPF JIT spraying (CVE-2017-16995, CVE-2020-8835)"),
    },
];

pub fn run(context: &ScanContext, report: &mut Report) {
    if context.in_container {
        report.info(
            "sysctl",
            "container",
            "running inside a container; some sysctls are host-managed",
        );
    }

    for rule in RULES {
        check_rule(rule, report);
    }

    check_persistence(report);
    check_kernel_cves(context, report);
}

fn is_sysctl_gate(gate: KernelGate) -> bool {
    match gate {
        KernelGate::Userns => return true,
        KernelGate::IoUring => return true,
        KernelGate::UnprivilegedBpf => return true,
        _ => return false,
    }
}

fn check_kernel_cves(context: &ScanContext, report: &mut Report) {
    let identity = match &context.kernel {
        Some(identity) => identity,
        None => {
            report.unverified(
                Severity::Medium,
                "sysctl",
                "cve",
                "kernel identity is unavailable; sysctl-gated CVEs cannot be matched",
            );
            return;
        }
    };

    let version = match Version::parse(&identity.release) {
        Some(version) => version,
        None => {
            report.unverified(
                Severity::Medium,
                "sysctl",
                "cve",
                format!(
                    "cannot parse kernel release {}; sysctl-gated CVEs cannot be matched",
                    identity.release
                ),
            );
            return;
        }
    };

    let (patch, patch_reason) = validation::vendor_patch_state(context, "linux-kernel");
    let mut candidates = 0usize;
    let mut open = 0usize;

    for cve in cvedb::KERNEL_CVES {
        if is_sysctl_gate(cve.gate) == false {
            continue;
        }
        if cve.affects(version) == false {
            continue;
        }

        candidates += 1;

        let (reachability, reachability_reason) = validation::evaluate_gate(cve.gate);
        let poc = validation::poc_for_gate(cve.gate);
        let verdict = match cvedb::emit_kernel_cve(
            report,
            "sysctl",
            cve,
            version,
            format!("uname release {}", identity.release),
            reachability,
            reachability_reason,
            patch,
            patch_reason.clone(),
            &poc,
            "Enable the restrictive sysctl and apply the vendor kernel update",
        ) {
            Some(verdict) => verdict,
            None => continue,
        };

        match verdict {
            Verdict::Confirmed => {
                open += 1;
            }
            Verdict::Suspected => {
                open += 1;
            }
            Verdict::Unverified => {
                open += 1;
            }
            _ => {}
        }
    }

    if candidates == 0 {
        report.clean(
            "sysctl",
            "cve",
            "no sysctl-gated kernel CVE matches this release",
        );
    } else if open == 0 {
        report.info(
            "sysctl",
            "cve",
            format!(
                "{candidates} sysctl-gated version match(es) ruled out by the current mitigation state"
            ),
        );
    }
}

fn check_rule(rule: &SysctlRule, report: &mut Report) {
    let path = format!("/proc/sys/{}", rule.key.replace('.', "/"));
    let result = fs::read_to_string(&path);

    let value = match result {
        Ok(value) => value,
        Err(error) => {
            if error.kind() == std::io::ErrorKind::NotFound {
                report.info(
                    "sysctl",
                    rule.label,
                    "not exposed by this kernel",
                );
                return;
            }
            if error.kind() == std::io::ErrorKind::PermissionDenied {
                report.inaccessible(
                    "sysctl",
                    rule.label,
                    format!("permission denied reading {path}"),
                );
                return;
            }
            report.info(
                "sysctl",
                rule.label,
                format!("read error: {error}"),
            );
            return;
        }
    };

    let trimmed = value.trim();

    if (rule.validator)(trimmed) {
        let mut message = format!("= {trimmed} (expect {})", rule.expected);
        if let Some(cve) = rule.cve {
            message.push_str(&format!("; mitigates {cve}"));
        }
        report.clean("sysctl", rule.label, message);
        return;
    }

    let mut message = format!("= {trimmed} (expect {})", rule.expected);
    if let Some(cve) = rule.cve {
        message.push_str(&format!("; not mitigated: {cve}"));
    }
    report.suspected(rule.severity, "sysctl", rule.label, message);
}

fn check_persistence(report: &mut Report) {
    let mut combined = String::new();

    if let Ok(text) = fs::read_to_string("/etc/sysctl.conf") {
        combined.push_str(&text);
        combined.push('\n');
    }

    let directories = [
        "/run/sysctl.d",
        "/etc/sysctl.d",
        "/usr/local/lib/sysctl.d",
        "/usr/lib/sysctl.d",
        "/lib/sysctl.d",
    ];

    for directory in directories {
        let entries = match fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(_) => continue,
        };

        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.ends_with(".conf") == false {
                continue;
            }
            if let Ok(text) = fs::read_to_string(entry.path()) {
                combined.push_str(&text);
                combined.push('\n');
            }
        }
    }

    let critical = [
        "kernel.randomize_va_space",
        "kernel.kptr_restrict",
        "kernel.dmesg_restrict",
        "kernel.yama.ptrace_scope",
        "kernel.unprivileged_bpf_disabled",
        "kernel.kexec_load_disabled",
        "kernel.perf_event_paranoid",
        "fs.suid_dumpable",
        "fs.protected_symlinks",
        "fs.protected_hardlinks",
        "vm.mmap_min_addr",
        "net.ipv4.tcp_syncookies",
    ];

    let mut missing: Vec<&str> = Vec::new();
    for key in critical {
        if combined.contains(key) == false {
            missing.push(key);
        }
    }

    if missing.is_empty() {
        report.clean(
            "sysctl",
            "persistence",
            "all critical sysctls persisted in sysctl configuration",
        );
        return;
    }

    if missing.len() == critical.len() {
        report.info(
            "sysctl",
            "persistence",
            "no sysctl persistence files found; runtime settings may revert on reboot",
        );
        return;
    }

    report.suspected(
        Severity::Medium,
        "sysctl",
        "persistence",
        format!(
            "{} critical sysctls are not persisted: {}",
            missing.len(),
            missing.join(", ")
        ),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_validator() {
        assert!(is_zero("0"));
        assert!(is_zero(" 0\n"));
        assert!(!is_zero("1"));
    }

    #[test]
    fn one_validator() {
        assert!(is_one("1"));
        assert!(!is_one("2"));
        assert!(!is_one("11"));
    }

    #[test]
    fn two_validator() {
        assert!(is_two("2"));
        assert!(!is_two("1"));
    }

    #[test]
    fn one_or_two_validator() {
        assert!(is_one_or_two("1"));
        assert!(is_one_or_two("2"));
        assert!(!is_one_or_two("0"));
        assert!(!is_one_or_two("3"));
    }

    #[test]
    fn at_least_validators() {
        assert!(is_at_least_one("5"));
        assert!(!is_at_least_one("0"));
        assert!(!is_at_least_one("x"));
        assert!(is_at_least_two("2"));
        assert!(!is_at_least_two("1"));
        assert!(is_at_least_eight("8"));
        assert!(!is_at_least_eight("7"));
        assert!(is_at_least_twenty_eight("32"));
        assert!(!is_at_least_twenty_eight("27"));
        assert!(is_at_least_4096("65536"));
        assert!(!is_at_least_4096("4095"));
    }

    #[test]
    fn sysrq_validator() {
        assert!(is_sysrq_disabled("0"));
        assert!(is_sysrq_disabled("176"));
        assert!(!is_sysrq_disabled("1"));
    }

    #[test]
    fn core_pattern_validator() {
        assert!(is_core_pattern_safe("core"));
        assert!(is_core_pattern_safe("|/usr/lib/systemd/systemd-coredump %P"));
        assert!(!is_core_pattern_safe("|/tmp/evil-helper %p"));
    }

    #[test]
    fn run_emits_one_entry_per_rule() {
        let context = ScanContext::collect();
        let mut report = Report::new();
        run(&context, &mut report);
        assert!(report.len() >= RULES.len());
    }
}
