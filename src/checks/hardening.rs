use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::cve::{PackageVersion, Version};
use crate::engine::{Check, ScanContext};
use crate::probe;
use crate::report::{Report, Severity};
use crate::validation::{self, ComponentState, Reachability};

use super::cvedb;

const DPKG_STATUS: &str = "/var/lib/dpkg/status";
const MAX_PACKAGE_STATUS_SIZE: u64 = 32 * 1024 * 1024;
const MAX_RPM_DATABASE_SIZE: u64 = 128 * 1024 * 1024;
const MAX_SQLITE_RECORD_SIZE: usize = 8 * 1024 * 1024;
const MAX_RPM_HEADER_SIZE: usize = 8 * 1024 * 1024;
const MAX_SQLITE_ROWS: usize = 2_000_000;
const MAX_SQLITE_OVERFLOW_PAGES: usize = 16_384;

pub struct HardeningCheck;

impl Check for HardeningCheck {
    fn name(&self) -> &'static str {
        "hardening"
    }

    fn run(&self, context: &ScanContext, report: &mut Report) {
        run(context, report);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PackageLookup {
    Found(String),
    Missing,
    Unavailable(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GraceTime {
    Zero,
    NonZero,
    Unknown,
}

pub fn run(context: &ScanContext, report: &mut Report) {
    check_selinux(report);
    check_apparmor(report);
    check_smack(report);
    check_tomoyo(report);
    check_lockdown(report);
    check_ima(report);
    check_seccomp(report);
    check_module_signing(report);
    check_taint(report);
    check_current_user(context, report);
    check_container(context, report);
    check_binary_inventory(report);
    check_pkexec(context, report);
    check_glibc_cves(context, report);
    check_openssh_cves(context, report);
    check_systemd_cves(context, report);
}

fn check_selinux(report: &mut Report) {
    let enforce_path = "/sys/fs/selinux/enforce";
    let value = match fs::read_to_string(enforce_path) {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            report.info(
                "hardening",
                "SELinux",
                "SELinux enforcement interface is not present; this is distribution-dependent",
            );
            return;
        }
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            report.inaccessible("hardening", "SELinux", "enforcement state is not readable");
            return;
        }
        Err(error) => {
            report.unverified(
                Severity::Low,
                "hardening",
                "SELinux",
                format!("cannot read enforcement state: {error}"),
            );
            return;
        }
    };

    match value.trim() {
        "1" => report.clean("hardening", "SELinux", "enforcing"),
        "0" => report.info(
            "hardening",
            "SELinux",
            "permissive mode; enforcement policy is not blocking violations",
        ),
        other => report.unverified(
            Severity::Low,
            "hardening",
            "SELinux",
            format!("unrecognized enforcement value: {other}"),
        ),
    }

    if let Ok(policy_version) = fs::read_to_string("/sys/fs/selinux/policyvers") {
        report.info(
            "hardening",
            "SELinux policy",
            format!("policy version {}", policy_version.trim()),
        );
    }
}

fn check_apparmor(report: &mut Report) {
    let enabled = match fs::read_to_string("/sys/module/apparmor/parameters/enabled") {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            report.info(
                "hardening",
                "AppArmor",
                "kernel AppArmor interface is not present",
            );
            return;
        }
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            report.inaccessible("hardening", "AppArmor", "enabled state is not readable");
            return;
        }
        Err(error) => {
            report.unverified(
                Severity::Low,
                "hardening",
                "AppArmor",
                format!("cannot read enabled state: {error}"),
            );
            return;
        }
    };

    if !enabled.trim().eq_ignore_ascii_case("Y") {
        report.info(
            "hardening",
            "AppArmor",
            format!(
                "kernel interface reports enabled={}; profile enforcement is inactive",
                enabled.trim()
            ),
        );
        return;
    }

    let profiles = match fs::read_to_string("/sys/kernel/security/apparmor/profiles") {
        Ok(profiles) => profiles,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            report.inaccessible(
                "hardening",
                "AppArmor",
                "AppArmor is enabled but its profile list is not readable",
            );
            return;
        }
        Err(error) => {
            report.unverified(
                Severity::Low,
                "hardening",
                "AppArmor",
                format!("enabled state is known but profiles cannot be inspected: {error}"),
            );
            return;
        }
    };

    let (enforcing, complain) = apparmor_profile_counts(&profiles);
    if enforcing > 0 {
        report.clean(
            "hardening",
            "AppArmor",
            format!("enabled; {enforcing} enforcing profile(s), {complain} complain profile(s)"),
        );
    } else if complain > 0 {
        report.info(
            "hardening",
            "AppArmor",
            format!("enabled, but all {complain} loaded profile(s) are in complain mode"),
        );
    } else {
        report.info(
            "hardening",
            "AppArmor",
            "enabled but no profiles are loaded; enforcement coverage is not established",
        );
    }
}

fn apparmor_profile_counts(text: &str) -> (usize, usize) {
    let mut enforcing = 0usize;
    let mut complain = 0usize;

    for line in text.lines() {
        let line = line.trim();
        if line.ends_with("(enforce)") {
            enforcing += 1;
        } else if line.ends_with("(complain)") {
            complain += 1;
        }
    }

    return (enforcing, complain);
}

fn check_smack(report: &mut Report) {
    let root = Path::new("/sys/fs/smackfs");
    if !root.is_dir() {
        report.info(
            "hardening",
            "Smack",
            "Smack filesystem interface is not mounted",
        );
        return;
    }

    let ambient = match fs::read_to_string(root.join("ambient")) {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            report.inaccessible(
                "hardening",
                "Smack",
                "Smack is present but ambient label is unreadable",
            );
            return;
        }
        Err(error) => {
            report.unverified(
                Severity::Low,
                "hardening",
                "Smack",
                format!("Smack interface is mounted but state cannot be inspected: {error}"),
            );
            return;
        }
    };

    report.info(
        "hardening",
        "Smack",
        format!(
            "Smack interface mounted; ambient label is {}",
            ambient.trim()
        ),
    );
}

fn check_tomoyo(report: &mut Report) {
    let root = Path::new("/sys/kernel/security/tomoyo");
    if !root.is_dir() {
        report.info(
            "hardening",
            "TOMOYO",
            "TOMOYO securityfs interface is not present",
        );
        return;
    }

    let profile = root.join("profile");
    let domain_policy = root.join("domain_policy");
    let profile_readable = fs::read_to_string(&profile).is_ok();
    let domain_text = match fs::read_to_string(&domain_policy) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            report.inaccessible("hardening", "TOMOYO", "domain policy is not readable");
            return;
        }
        Err(error) => {
            report.unverified(
                Severity::Low,
                "hardening",
                "TOMOYO",
                format!("interface exists but domain policy cannot be inspected: {error}"),
            );
            return;
        }
    };

    let domains = domain_text
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
        .count();

    if domains > 0 && profile_readable {
        report.info(
            "hardening",
            "TOMOYO",
            format!("domain policy is readable ({domains} non-empty record(s)); enforcement state requires policy-level review"),
        );
    } else {
        report.info(
            "hardening",
            "TOMOYO",
            "securityfs interface exists, but active policy enforcement could not be established",
        );
    }
}

fn check_lockdown(report: &mut Report) {
    let text = match fs::read_to_string("/sys/kernel/security/lockdown") {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            report.inaccessible("hardening", "lockdown", "lockdown state is not readable");
            return;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            report.info(
                "hardening",
                "lockdown",
                "interface is unavailable; support depends on kernel configuration and boot mode",
            );
            return;
        }
        Err(error) => {
            report.unverified(
                Severity::Low,
                "hardening",
                "lockdown",
                format!("cannot inspect lockdown interface: {error}"),
            );
            return;
        }
    };

    let value = text.trim();
    if value.contains("[confidentiality]") {
        report.clean("hardening", "lockdown", "confidentiality mode is active");
    } else if value.contains("[integrity]") {
        report.clean("hardening", "lockdown", "integrity mode is active");
    } else if value.contains("[none]") {
        report.info(
            "hardening",
            "lockdown",
            "lockdown mode is none; this is a hardening choice, not proof of a vulnerability",
        );
    } else {
        report.unverified(
            Severity::Low,
            "hardening",
            "lockdown",
            format!("unrecognized lockdown interface value: {value}"),
        );
    }
}

fn check_ima(report: &mut Report) {
    let root = Path::new("/sys/kernel/security/ima");
    if !root.is_dir() {
        report.info(
            "hardening",
            "IMA",
            "IMA securityfs interface is not present",
        );
        return;
    }

    let policy_text = match fs::read_to_string(root.join("policy")) {
        Ok(policy_text) => policy_text,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            report.inaccessible("hardening", "IMA", "IMA policy is not readable");
            return;
        }
        Err(error) => {
            report.unverified(
                Severity::Low,
                "hardening",
                "IMA",
                format!("IMA interface exists but policy cannot be inspected: {error}"),
            );
            return;
        }
    };

    let mut measure = 0usize;
    let mut appraise = 0usize;
    let mut audit = 0usize;
    let mut active_rules = 0usize;

    for line in policy_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        active_rules += 1;
        match trimmed.split_whitespace().next().unwrap_or("") {
            "measure" => measure += 1,
            "appraise" => appraise += 1,
            "audit" => audit += 1,
            _ => {}
        }
    }

    if active_rules == 0 {
        report.info(
            "hardening",
            "IMA",
            "IMA interface is present but no active policy rules were exposed",
        );
    } else {
        report.info("hardening", "IMA", format!("{active_rules} policy rule(s): measure={measure}, appraise={appraise}, audit={audit}"));
        if appraise > 0 {
            report.clean(
                "hardening",
                "IMA appraisal",
                format!("{appraise} appraisal rule(s) present"),
            );
        } else {
            report.info(
                "hardening",
                "IMA appraisal",
                "no appraisal rule was identified; appraisal is an optional deployment policy",
            );
        }
    }

    let measurement = root.join("ascii_runtime_measurements");
    match fs::metadata(&measurement) {
        Ok(metadata) => report.info(
            "hardening",
            "IMA measurement",
            format!(
                "measurement interface present; current size {} bytes",
                metadata.len()
            ),
        ),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => report.inaccessible(
            "hardening",
            "IMA measurement",
            "measurement metadata is not readable",
        ),
        Err(_) => {}
    }
}

fn check_seccomp(report: &mut Report) {
    let status = match fs::read_to_string("/proc/self/status") {
        Ok(status) => status,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            report.inaccessible(
                "hardening",
                "seccomp (self)",
                "/proc/self/status is not readable",
            );
            return;
        }
        Err(error) => {
            report.unverified(
                Severity::Low,
                "hardening",
                "seccomp (self)",
                format!("cannot inspect current process status: {error}"),
            );
            return;
        }
    };

    let (mode, no_new_privs) = parse_process_security_status(&status);
    match mode {
        Some(0) => report.info(
            "hardening",
            "seccomp (self)",
            "no seccomp filter is active on the Rusken process; this says nothing about other processes",
        ),
        Some(1) => report.clean("hardening", "seccomp (self)", "strict seccomp mode is active on the Rusken process"),
        Some(2) => report.clean("hardening", "seccomp (self)", "seccomp filter mode is active on the Rusken process"),
        Some(value) => report.info(
            "hardening",
            "seccomp (self)",
            format!("unrecognized seccomp mode {value}"),
        ),
        None => report.unverified(
            Severity::Low,
            "hardening",
            "seccomp (self)",
            "Seccomp field is missing from /proc/self/status",
        ),
    }

    match no_new_privs {
        Some(true) => report.info(
            "hardening",
            "NoNewPrivs (self)",
            "NoNewPrivs=1 for the Rusken process; this is a per-process attribute, not a system-wide control",
        ),
        Some(false) => report.info(
            "hardening",
            "NoNewPrivs (self)",
            "NoNewPrivs=0 for the Rusken process",
        ),
        None => report.unverified(
            Severity::Low,
            "hardening",
            "NoNewPrivs (self)",
            "NoNewPrivs field is missing from /proc/self/status",
        ),
    }

    if Path::new("/proc/sys/kernel/seccomp/actions_avail").exists() {
        report.info(
            "hardening",
            "seccomp",
            "kernel exposes the seccomp actions interface",
        );
    }
}

fn parse_process_security_status(text: &str) -> (Option<u32>, Option<bool>) {
    let mut seccomp = None;
    let mut no_new_privs = None;

    for line in text.lines() {
        if let Some(value) = line.strip_prefix("Seccomp:") {
            seccomp = value.trim().parse::<u32>().ok();
        } else if let Some(value) = line.strip_prefix("NoNewPrivs:") {
            no_new_privs = match value.trim() {
                "0" => Some(false),
                "1" => Some(true),
                _ => None,
            };
        }
    }

    return (seccomp, no_new_privs);
}

fn check_module_signing(report: &mut Report) {
    let parameter = "/sys/module/module/parameters/sig_enforce";
    if let Ok(value) = fs::read_to_string(parameter) {
        match value.trim() {
            "1" | "Y" | "y" => report.clean(
                "hardening",
                "module_sig",
                "runtime module signature enforcement is enabled",
            ),
            "0" | "N" | "n" => report.info(
                "hardening",
                "module_sig",
                "runtime module signature enforcement is disabled",
            ),
            other => report.unverified(
                Severity::Low,
                "hardening",
                "module_sig",
                format!("unrecognized runtime signature enforcement value: {other}"),
            ),
        }
        return;
    }

    match kernel_cmdline_value("module.sig_enforce") {
        Some(value) if value == "1" => {
            report.clean(
                "hardening",
                "module_sig",
                "module.sig_enforce=1 is present on the kernel command line",
            );
            return;
        }
        Some(value) if value == "0" => {
            report.info(
                "hardening",
                "module_sig",
                "module.sig_enforce=0 is present on the kernel command line",
            );
            return;
        }
        Some(value) => {
            report.unverified(
                Severity::Low,
                "hardening",
                "module_sig",
                format!("unrecognized module.sig_enforce value: {value}"),
            );
            return;
        }
        None => {}
    }

    match read_kernel_config_value("CONFIG_MODULE_SIG_FORCE") {
        Some(value) if value == "y" => report.clean("hardening", "module_sig", "CONFIG_MODULE_SIG_FORCE=y"),
        Some(value) if value == "n" => report.info("hardening", "module_sig", "CONFIG_MODULE_SIG_FORCE is disabled"),
        Some(value) => report.unverified(Severity::Low, "hardening", "module_sig", format!("unexpected CONFIG_MODULE_SIG_FORCE value {value}")),
        None => report.unverified(
            Severity::Low,
            "hardening",
            "module_sig",
            "module signature enforcement cannot be determined from runtime parameter, command line, or readable kernel config",
        ),
    }
}

fn check_taint(report: &mut Report) {
    let text = match fs::read_to_string("/proc/sys/kernel/tainted") {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            report.inaccessible("hardening", "kernel taint", "taint value is not readable");
            return;
        }
        Err(error) => {
            report.unverified(
                Severity::Low,
                "hardening",
                "kernel taint",
                format!("cannot read taint value: {error}"),
            );
            return;
        }
    };

    let value = match text.trim().parse::<u64>() {
        Ok(value) => value,
        Err(error) => {
            report.unverified(
                Severity::Low,
                "hardening",
                "kernel taint",
                format!("cannot parse taint value: {error}"),
            );
            return;
        }
    };

    if value == 0 {
        report.clean("hardening", "kernel taint", "taint value is zero");
        return;
    }

    let decoded = decode_taint_flags(value);
    let has_oops = value & (1u64 << 7) != 0;
    let has_warning = value & (1u64 << 9) != 0;
    let summary = format!("0x{value:x} [{}]", decoded.join(", "));

    if has_oops {
        report.suspected(
            Severity::High,
            "hardening",
            "kernel taint",
            format!("kernel Oops/BUG taint is set; current system integrity and stability need review: {summary}"),
        );
    } else if has_warning {
        report.suspected(
            Severity::Medium,
            "hardening",
            "kernel taint",
            format!("kernel warning taint is set; inspect kernel diagnostics: {summary}"),
        );
    } else {
        report.info(
            "hardening",
            "kernel taint",
            format!("kernel is tainted; taint flags are diagnostic context, not proof of compromise: {summary}"),
        );
    }
}

fn decode_taint_flags(value: u64) -> Vec<String> {
    let flags: &[(u32, &str)] = &[
        (0, "proprietary module"),
        (1, "forced module load"),
        (2, "SMP unsupported"),
        (3, "forced module unload"),
        (4, "machine check"),
        (5, "bad page"),
        (6, "user-requested taint"),
        (7, "kernel Oops/BUG"),
        (8, "ACPI override"),
        (9, "kernel warning"),
        (10, "staging driver"),
        (11, "firmware workaround"),
        (12, "out-of-tree module"),
        (13, "unsigned module"),
        (14, "soft lockup"),
        (15, "livepatch"),
        (16, "auxiliary taint"),
        (17, "RANDSTRUCT"),
        (18, "test module"),
    ];

    let mut decoded = Vec::new();
    let mut known_mask = 0u64;
    for (bit, name) in flags {
        let mask = 1u64 << bit;
        known_mask |= mask;
        if value & mask != 0 {
            decoded.push((*name).to_string());
        }
    }

    let unknown = value & !known_mask;
    if unknown != 0 {
        decoded.push(format!("unknown bits 0x{unknown:x}"));
    }

    return decoded;
}

fn check_current_user(context: &ScanContext, report: &mut Report) {
    report.info(
        "hardening",
        "scanner privilege",
        format!(
            "{}; binary and system inspection is limited to resources visible to this execution context",
            context.privilege.describe()
        ),
    );
}

fn check_container(context: &ScanContext, report: &mut Report) {
    if context.in_container {
        report.info(
            "hardening",
            "container",
            "the scanner is running in a container; host LSM, kernel, and device visibility may be incomplete",
        );
    }
}

#[derive(Clone, Copy)]
struct BinarySpec {
    name: &'static str,
    purpose: &'static str,
    paths: &'static [&'static str],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ElfIdentity {
    class: u8,
    endian: u8,
    machine: u16,
}

const SECURITY_BINARY_INVENTORY: &[BinarySpec] = &[
    BinarySpec {
        name: "sudo",
        purpose: "privilege delegation",
        paths: &["/usr/bin/sudo", "/bin/sudo", "/usr/sbin/sudo", "/sbin/sudo"],
    },
    BinarySpec {
        name: "su",
        purpose: "user identity switching",
        paths: &["/usr/bin/su", "/bin/su", "/usr/sbin/su", "/sbin/su"],
    },
    BinarySpec {
        name: "pkexec",
        purpose: "polkit privileged execution",
        paths: &["/usr/bin/pkexec", "/bin/pkexec"],
    },
    BinarySpec {
        name: "passwd",
        purpose: "account password management",
        paths: &["/usr/bin/passwd", "/bin/passwd"],
    },
    BinarySpec {
        name: "chage",
        purpose: "account aging management",
        paths: &["/usr/bin/chage", "/bin/chage"],
    },
    BinarySpec {
        name: "chfn",
        purpose: "account finger information management",
        paths: &["/usr/bin/chfn", "/bin/chfn"],
    },
    BinarySpec {
        name: "chsh",
        purpose: "account login shell management",
        paths: &["/usr/bin/chsh", "/bin/chsh"],
    },
    BinarySpec {
        name: "newgrp",
        purpose: "supplementary group switching",
        paths: &["/usr/bin/newgrp", "/bin/newgrp"],
    },
    BinarySpec {
        name: "gpasswd",
        purpose: "group password administration",
        paths: &["/usr/bin/gpasswd", "/bin/gpasswd"],
    },
    BinarySpec {
        name: "mount",
        purpose: "filesystem mount administration",
        paths: &["/usr/bin/mount", "/bin/mount"],
    },
    BinarySpec {
        name: "umount",
        purpose: "filesystem unmount administration",
        paths: &["/usr/bin/umount", "/bin/umount"],
    },
    BinarySpec {
        name: "fusermount",
        purpose: "FUSE mount helper",
        paths: &["/usr/bin/fusermount", "/bin/fusermount"],
    },
    BinarySpec {
        name: "fusermount3",
        purpose: "FUSE3 mount helper",
        paths: &["/usr/bin/fusermount3", "/bin/fusermount3"],
    },
    BinarySpec {
        name: "ssh",
        purpose: "OpenSSH client",
        paths: &["/usr/bin/ssh", "/bin/ssh"],
    },
    BinarySpec {
        name: "ssh-agent",
        purpose: "OpenSSH authentication agent",
        paths: &["/usr/bin/ssh-agent", "/bin/ssh-agent"],
    },
    BinarySpec {
        name: "sshd",
        purpose: "OpenSSH server daemon",
        paths: &["/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd"],
    },
    BinarySpec {
        name: "systemctl",
        purpose: "systemd service manager interface",
        paths: &["/usr/bin/systemctl", "/bin/systemctl"],
    },
    BinarySpec {
        name: "journalctl",
        purpose: "systemd journal inspection",
        paths: &["/usr/bin/journalctl", "/bin/journalctl"],
    },
    BinarySpec {
        name: "polkitd",
        purpose: "polkit authorization daemon",
        paths: &[
            "/usr/lib/polkit-1/polkitd",
            "/usr/libexec/polkit-1/polkitd",
            "/usr/lib/polkit/polkitd",
        ],
    },
    BinarySpec {
        name: "pkcheck",
        purpose: "polkit authorization query",
        paths: &["/usr/bin/pkcheck", "/bin/pkcheck"],
    },
    BinarySpec {
        name: "pkaction",
        purpose: "polkit action inspection",
        paths: &["/usr/bin/pkaction", "/bin/pkaction"],
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BinaryInventoryState {
    Present,
    Missing,
    Inaccessible,
    Unverified,
}

/// Names available to the CLI/report layer for per-binary inspection.
///
/// Retained as a stable inspection API even though the default scan reports the
/// whole inventory through `check_binary_inventory`.
#[allow(dead_code)]
pub fn binary_inventory_names() -> Vec<&'static str> {
    SECURITY_BINARY_INVENTORY
        .iter()
        .map(|spec| spec.name)
        .collect()
}

/// Inspect one known system binary without creating or modifying it.
/// Returns false when `name` is not part of the built-in inventory.
///
/// Retained for targeted inspection by an embedding caller; the default scan
/// inspects every entry with `inspect_binary_spec`.
#[allow(dead_code)]
pub fn inspect_binary(name: &str, report: &mut Report) -> bool {
    let spec = match SECURITY_BINARY_INVENTORY
        .iter()
        .find(|spec| spec.name.eq_ignore_ascii_case(name))
    {
        Some(spec) => spec,
        None => return false,
    };

    let _ = inspect_binary_spec(spec, report);
    return true;
}

fn check_binary_inventory(report: &mut Report) {
    let mut present = 0usize;
    let mut missing = 0usize;
    let mut inaccessible = 0usize;
    let mut unverified = 0usize;

    for spec in SECURITY_BINARY_INVENTORY {
        match inspect_binary_spec(spec, report) {
            BinaryInventoryState::Present => present += 1,
            BinaryInventoryState::Missing => missing += 1,
            BinaryInventoryState::Inaccessible => inaccessible += 1,
            BinaryInventoryState::Unverified => unverified += 1,
        }
    }

    report.info(
        "hardening",
        "binary inventory summary",
        format!(
            "{present} present, {missing} absent from standard locations, {inaccessible} inaccessible, {unverified} unverified; each binary has an individual report entry and can be requested by name",
        ),
    );
}

fn inspect_binary_spec(spec: &BinarySpec, report: &mut Report) -> BinaryInventoryState {
    let mut selected: Option<(PathBuf, fs::Metadata)> = None;
    let mut denied_paths = Vec::new();
    let mut other_errors = Vec::new();

    for candidate in spec.paths {
        match fs::metadata(candidate) {
            Ok(metadata) => {
                if !metadata.is_file() {
                    other_errors.push(format!("{candidate} is not a regular file"));
                    continue;
                }
                selected = Some((PathBuf::from(candidate), metadata));
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                denied_paths.push((*candidate).to_string());
            }
            Err(error) => other_errors.push(format!("{candidate}: {error}")),
        }
    }

    match selected {
        Some((path, metadata)) => {
            let mode = metadata.permissions().mode() & 0o7777;
            let suid = mode & 0o4000 != 0;
            let sgid = mode & 0o2000 != 0;
            let executable = mode & 0o111 != 0;
            let canonical = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            let elf_text = match read_elf_identity(&canonical) {
                Ok(Some(identity)) => format!(
                    "ELF{} {}-endian machine={} ({})",
                    if identity.class == 1 { 32 } else { 64 },
                    if identity.endian == 1 {
                        "little"
                    } else {
                        "big"
                    },
                    identity.machine,
                    elf_machine_name(identity.machine),
                ),
                Ok(None) => String::from("non-ELF executable"),
                Err(error) => format!("binary header unreadable: {error}"),
            };
            let detail = format!(
                "present; purpose={}; path={}; canonical={}; uid={} gid={} mode={:04o} suid={} sgid={} executable={} size={} bytes; {}",
                spec.purpose,
                path.display(),
                canonical.display(),
                metadata.uid(),
                metadata.gid(),
                mode,
                suid,
                sgid,
                executable,
                metadata.len(),
                elf_text,
            );

            if mode & 0o022 != 0 {
                report.suspected(
                    Severity::High,
                    "hardening",
                    format!("binary/{}", spec.name),
                    format!("{detail}; group/world write permission is set on a system executable"),
                );
            } else if suid && metadata.uid() != 0 {
                report.suspected(
                    Severity::Medium,
                    "hardening",
                    format!("binary/{}", spec.name),
                    format!("{detail}; SUID bit is set but file owner is not root; verify package ownership and intended privilege model"),
                );
            } else if !executable {
                report.suspected(
                    Severity::Low,
                    "hardening",
                    format!("binary/{}", spec.name),
                    format!("{detail}; known binary path has no execute permission bits"),
                );
            } else {
                report.info("hardening", format!("binary/{}", spec.name), detail);
            }
            BinaryInventoryState::Present
        }
        None if !denied_paths.is_empty() => {
            report.inaccessible(
                "hardening",
                format!("binary/{}", spec.name),
                format!(
                    "cannot inspect known path(s): {}; purpose={}",
                    denied_paths.join(", "),
                    spec.purpose
                ),
            );
            BinaryInventoryState::Inaccessible
        }
        None if !other_errors.is_empty() => {
            report.unverified(
                Severity::Low,
                "hardening",
                format!("binary/{}", spec.name),
                format!(
                    "no usable executable found; {}; purpose={}",
                    other_errors.join("; "),
                    spec.purpose
                ),
            );
            BinaryInventoryState::Unverified
        }
        None => {
            report.info(
                "hardening",
                format!("binary/{}", spec.name),
                format!("not found in standard locations; optional and distribution-dependent; purpose={}; checked={}", spec.purpose, spec.paths.join(", ")),
            );
            BinaryInventoryState::Missing
        }
    }
}

fn read_elf_identity(path: &Path) -> Result<Option<ElfIdentity>, String> {
    let mut file = fs::File::open(path).map_err(|error| error.to_string())?;
    let mut header = [0u8; 20];
    let mut offset = 0usize;
    while offset < header.len() {
        match file.read(&mut header[offset..]) {
            Ok(0) => break,
            Ok(count) => offset += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.to_string()),
        }
    }
    return Ok(parse_elf_identity(&header[..offset]));
}

fn parse_elf_identity(header: &[u8]) -> Option<ElfIdentity> {
    if header.len() < 20 || &header[..4] != b"\x7fELF" {
        return None;
    }
    let class = header[4];
    let endian = header[5];
    if (class != 1 && class != 2) || (endian != 1 && endian != 2) {
        return None;
    }
    let machine = if endian == 1 {
        u16::from_le_bytes([header[18], header[19]])
    } else {
        u16::from_be_bytes([header[18], header[19]])
    };
    Some(ElfIdentity {
        class,
        endian,
        machine,
    })
}

fn elf_machine_name(machine: u16) -> &'static str {
    match machine {
        3 => "x86",
        8 => "MIPS",
        20 => "PowerPC",
        21 => "PowerPC64",
        22 => "s390",
        40 => "ARM",
        62 => "x86_64",
        183 => "AArch64",
        243 => "RISC-V",
        _ => "unknown",
    }
}

fn check_pkexec(context: &ScanContext, report: &mut Report) {
    let binary = inspect_pkexec();
    let package = installed_package(&["polkitd", "policykit-1", "polkit"]);
    let version_text = match package {
        PackageLookup::Found(version) => Some(version),
        PackageLookup::Missing => None,
        PackageLookup::Unavailable(reason) => {
            report.unverified(Severity::Medium, "hardening", "cve polkit", reason);
            None
        }
    };

    let upstream = version_text.as_deref().and_then(package_upstream_version);
    let version = upstream.as_deref().and_then(Version::parse);
    if version_text.is_some() && version.is_none() {
        report.unverified(
            Severity::Medium,
            "hardening",
            "cve polkit",
            "installed polkit package version could not be normalized or parsed; CVE applicability is unverified",
        );
    }
    let version_source = match (&version_text, &upstream) {
        (Some(package), Some(upstream)) => {
            format!("native package {package}; upstream version {upstream}")
        }
        _ => String::from("polkit package version is unavailable"),
    };

    if version_text.is_none() && binary.is_some() {
        report.unverified(
            Severity::Medium,
            "hardening",
            "cve polkit",
            "pkexec is present but native package version metadata is unavailable; CVE applicability cannot be established",
        );
    }

    if binary.is_none() && version_text.is_none() {
        report.info(
            "hardening",
            "pkexec",
            "pkexec and installed polkit package metadata were not found",
        );
        return;
    }

    match &binary {
        Some((path, metadata)) => {
            let mode = metadata.permissions().mode() & 0o7777;
            report.info(
                "hardening",
                "pkexec binary",
                format!(
                    "{} uid={} gid={} mode={mode:o}",
                    path.display(),
                    metadata.uid(),
                    metadata.gid()
                ),
            );
        }
        None => report.info(
            "hardening",
            "pkexec binary",
            "pkexec executable was not found",
        ),
    }

    let package_version = version_text.as_deref().and_then(PackageVersion::parse);
    let changelog = probe::package_changelog_any(&["polkitd", "policykit-1", "polkit"]);

    for record in cvedb::POLKIT_CVES {
        let (reachability, reason) = match record.id {
            "CVE-2021-4034" => pkexec_reachability(binary.as_ref()),
            "CVE-2021-3560" => reachability_from_process("polkitd"),
            _ => (
                Reachability::Unknown,
                String::from("no CVE-specific prerequisite evaluator exists"),
            ),
        };

        let (patch, patch_reason) = validation::resolve_patch(
            context,
            "polkit",
            record.id,
            package_version.clone(),
            &changelog,
        );

        let state = ComponentState::new("polkit", version, version_source.clone())
            .with_reachability(reachability, reason)
            .with_patch(patch, patch_reason)
            .with_package(package_version.clone(), "native polkit package version")
            .with_context(context);

        validation::emit_cve(
            report,
            "hardening",
            record,
            &state,
            Severity::High,
            "Apply the distribution polkit security update and verify its vendor advisory",
        );
    }
}

fn inspect_pkexec() -> Option<(std::path::PathBuf, fs::Metadata)> {
    let candidates = ["/usr/bin/pkexec", "/bin/pkexec"];
    for candidate in candidates {
        match fs::metadata(candidate) {
            Ok(metadata) if metadata.is_file() => {
                return Some((Path::new(candidate).to_path_buf(), metadata));
            }
            _ => {}
        }
    }
    return None;
}

fn pkexec_reachability(
    binary: Option<&(std::path::PathBuf, fs::Metadata)>,
) -> (Reachability, String) {
    let (path, metadata) = match binary {
        Some(binary) => binary,
        None => {
            return (
                Reachability::NotReachable,
                String::from("pkexec executable is not installed"),
            );
        }
    };

    let mode = metadata.permissions().mode();
    if !pkexec_mode_is_reachable(metadata.uid(), mode) {
        return (
            Reachability::NotReachable,
            format!(
                "pkexec is not a root-owned SUID executable (uid={}, mode={mode:o})",
                metadata.uid()
            ),
        );
    }

    match mount_is_nosuid(path) {
        Some(true) => {
            return (
                Reachability::NotReachable,
                String::from("pkexec resides on a nosuid mount; its SUID bit is not effective"),
            );
        }
        None => {
            return (
                Reachability::Unknown,
                String::from(
                    "pkexec is root-owned and SUID, but mount flags could not be verified",
                ),
            );
        }
        Some(false) => {}
    }

    return (
        Reachability::Reachable,
        String::from(
            "pkexec is root-owned SUID on a mount without nosuid; CVE-specific package patch state is evaluated separately",
        ),
    );
}

fn mount_is_nosuid(path: &Path) -> Option<bool> {
    let canonical = fs::canonicalize(path).ok()?;
    let text = fs::read_to_string("/proc/self/mountinfo").ok()?;
    let mut best_length = 0usize;
    let mut result = None;

    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        let mount_point = decode_mount_field(fields[4]);
        let mount_path = Path::new(&mount_point);
        if !canonical.starts_with(mount_path) {
            continue;
        }
        let length = mount_point.len();
        if length < best_length {
            continue;
        }
        let nosuid = fields[5].split(',').any(|option| option == "nosuid");
        best_length = length;
        result = Some(nosuid);
    }

    return result;
}

fn decode_mount_field(value: &str) -> String {
    value
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn pkexec_mode_is_reachable(uid: u32, mode: u32) -> bool {
    return uid == 0 && mode & 0o4000 != 0 && mode & 0o111 != 0;
}

fn check_glibc_cves(context: &ScanContext, report: &mut Report) {
    let package = installed_package(&["libc6", "glibc"]);
    let package_text = match package {
        PackageLookup::Found(version) => version,
        PackageLookup::Missing => {
            report.info(
                "hardening",
                "cve glibc",
                "libc6 package metadata was not found",
            );
            return;
        }
        PackageLookup::Unavailable(reason) => {
            report.unverified(Severity::Medium, "hardening", "cve glibc", reason);
            return;
        }
    };

    let upstream = match package_upstream_version(&package_text) {
        Some(version) => version,
        None => {
            report.unverified(
                Severity::Medium,
                "hardening",
                "cve glibc",
                format!("cannot derive upstream glibc version from package {package_text}"),
            );
            return;
        }
    };
    let version = match Version::parse(&upstream) {
        Some(version) => version,
        None => {
            report.unverified(
                Severity::Medium,
                "hardening",
                "cve glibc",
                format!("cannot parse upstream glibc version {upstream}"),
            );
            return;
        }
    };

    let package_version = PackageVersion::parse(&package_text);
    let changelog = probe::package_changelog_any(&["libc6", "glibc"]);
    let (setuid_reachability, setuid_reason) = validation::setuid_reachability(
        &[
            "/usr/bin/su",
            "/bin/su",
            "/usr/bin/sudo",
            "/bin/sudo",
            "/usr/bin/passwd",
            "/usr/bin/pkexec",
            "/bin/mount",
            "/usr/bin/mount",
            "/usr/bin/chsh",
            "/usr/bin/chfn",
            "/usr/bin/newgrp",
            "/usr/bin/gpasswd",
        ],
        "glibc SUID consumer",
    );

    for record in cvedb::GLIBC_CVES {
        let (reachability, reason) = match record.id {
            "CVE-2023-4911" => (setuid_reachability, setuid_reason.clone()),
            "CVE-2023-6246" => (
                Reachability::Unknown,
                String::from(
                    "glibc is installed; vulnerable syslog call-path usage by privileged consumers was not established",
                ),
            ),
            "CVE-2024-2961" => (
                Reachability::Unknown,
                String::from(
                    "glibc is installed; affected iconv conversion usage by a relevant application was not established",
                ),
            ),
            _ => (
                Reachability::Unknown,
                String::from("no CVE-specific prerequisite evaluator exists"),
            ),
        };

        let (patch, patch_reason) = validation::resolve_patch(
            context,
            "glibc",
            record.id,
            package_version.clone(),
            &changelog,
        );

        let state = ComponentState::new(
            "glibc",
            Some(version),
            format!("native package {package_text}; upstream {upstream}"),
        )
        .with_reachability(reachability, reason)
        .with_patch(patch, patch_reason)
        .with_package(
            package_version.clone(),
            format!("native package {package_text}"),
        )
        .with_context(context);

        validation::emit_cve(
            report,
            "hardening",
            record,
            &state,
            Severity::High,
            "Apply the distribution glibc security update and review affected consumers",
        );
    }
}

fn check_openssh_cves(context: &ScanContext, report: &mut Report) {
    let server_package = installed_package(&["openssh-server", "openssh"]);
    let client_package = installed_package(&["openssh-client", "openssh-clients", "openssh"]);
    let server_version = package_upstream_lookup(&server_package);
    let client_version = package_upstream_lookup(&client_package);
    let server_package_version = package_native_version(&server_package);
    let client_package_version = package_native_version(&client_package);

    let sshd_state = reachability_from_process("sshd");
    let agent_state = reachability_from_process("ssh-agent");
    let grace_time = effective_login_grace_time();

    for record in cvedb::OPENSSH_CVES {
        let (package, version, source, reachability, reason, severity) = match record.id {
            "CVE-2024-6387" => {
                let (version, source) = match &server_version {
                    Some((version, source)) => (*version, source.clone()),
                    None => {
                        emit_package_unavailable(report, "openssh server", &server_package);
                        continue;
                    }
                };
                let (mut reachability, mut reason) = sshd_state.clone();
                match grace_time {
                    GraceTime::Zero => {
                        if reachability != Reachability::NotReachable {
                            reachability = Reachability::Unknown;
                        }
                        reason.push_str("; LoginGraceTime 0 appears in the on-disk configuration as a mitigation, but the running daemon's effective configuration was not verified");
                    }
                    GraceTime::Unknown => {
                        if reachability != Reachability::NotReachable {
                            reachability = Reachability::Unknown;
                        }
                        reason.push_str("; effective LoginGraceTime could not be established from the available read-only sources");
                    }
                    GraceTime::NonZero => {
                        if reachability != Reachability::NotReachable {
                            reachability = Reachability::Unknown;
                        }
                        reason.push_str("; the main configuration contains a non-zero LoginGraceTime, but the running daemon's effective configuration was not verified");
                    }
                }
                (
                    "openssh-server",
                    Some(version),
                    source,
                    reachability,
                    reason,
                    Severity::High,
                )
            }
            "CVE-2024-6409" => {
                let (version, source) = match &server_version {
                    Some((version, source)) => (*version, source.clone()),
                    None => {
                        emit_package_unavailable(report, "openssh server", &server_package);
                        continue;
                    }
                };
                (
                    "openssh-server",
                    Some(version),
                    source,
                    Reachability::Unknown,
                    String::from(
                        "CVE-2024-6409 is vendor-build-specific; generic upstream version and sshd process presence do not establish applicability",
                    ),
                    Severity::High,
                )
            }
            "CVE-2023-38408" => {
                let (version, source) = match &client_version {
                    Some((version, source)) => (*version, source.clone()),
                    None => {
                        emit_package_unavailable(report, "openssh client", &client_package);
                        continue;
                    }
                };
                let (process_state, process_reason) = agent_state.clone();
                let (reachability, reason) = if process_state == Reachability::Reachable {
                    (
                        Reachability::Unknown,
                        format!(
                            "{process_reason}; agent forwarding and vulnerable PKCS#11 provider use were not established"
                        ),
                    )
                } else {
                    (process_state, process_reason)
                };
                (
                    "openssh-client",
                    Some(version),
                    source,
                    reachability,
                    reason,
                    Severity::High,
                )
            }
            "CVE-2023-48795" => {
                let server_matches = server_version
                    .as_ref()
                    .map(|(version, _)| record.ranges.iter().any(|range| range.contains(*version)))
                    .unwrap_or(false);
                let client_matches = client_version
                    .as_ref()
                    .map(|(version, _)| record.ranges.iter().any(|range| range.contains(*version)))
                    .unwrap_or(false);
                let selected = match (server_version.as_ref(), client_version.as_ref()) {
                    (Some(_), Some(client)) if client_matches && !server_matches => {
                        Some((client, "openssh-client"))
                    }
                    (Some(server), _) => Some((server, "openssh-server")),
                    (None, Some(client)) => Some((client, "openssh-client")),
                    (None, None) => None,
                };
                let (version, source, package_label) = match selected {
                    Some(((version, source), label)) => (*version, source.clone(), label),
                    None => {
                        report.unverified(
                            Severity::Medium,
                            "hardening",
                            "cve openssh",
                            "neither OpenSSH server nor client package metadata is available",
                        );
                        continue;
                    }
                };
                (
                    package_label,
                    Some(version),
                    source,
                    Reachability::Unknown,
                    String::from(
                        "Terrapin applicability depends on negotiated transport algorithms and endpoint role; package presence alone is insufficient",
                    ),
                    Severity::Medium,
                )
            }
            _ => continue,
        };

        let (selected_package_version, changelog_packages): (&Option<PackageVersion>, &[&str]) =
            match package {
                "openssh-server" => (&server_package_version, &["openssh-server", "openssh"]),
                "openssh-client" => (
                    &client_package_version,
                    &["openssh-client", "openssh-clients", "openssh"],
                ),
                _ => {
                    if server_package_version.is_some() {
                        (&server_package_version, &["openssh-server", "openssh"])
                    } else {
                        (
                            &client_package_version,
                            &["openssh-client", "openssh-clients", "openssh"],
                        )
                    }
                }
            };

        let changelog = probe::package_changelog_any(changelog_packages);
        let (patch, patch_reason) = validation::resolve_patch(
            context,
            "openssh",
            record.id,
            selected_package_version.as_ref().cloned(),
            &changelog,
        );

        let state = ComponentState::new(package, version, source)
            .with_reachability(reachability, reason)
            .with_patch(patch, patch_reason)
            .with_package(
                selected_package_version.clone(),
                "native package version retained with epoch and distribution revision",
            )
            .with_context(context);

        validation::emit_cve(
            report,
            "hardening",
            record,
            &state,
            severity,
            "Apply the distribution OpenSSH security update and verify the affected endpoint configuration",
        );
    }
}

fn effective_login_grace_time() -> GraceTime {
    match fs::read_to_string("/etc/ssh/sshd_config") {
        Ok(text) => parse_login_grace_time(&text),
        Err(_) => GraceTime::Unknown,
    }
}

fn parse_login_grace_time(text: &str) -> GraceTime {
    let mut saw_match = false;
    for physical in text.lines() {
        let line = physical.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let key = parts.next().unwrap_or("");
        if key.eq_ignore_ascii_case("Match") {
            saw_match = true;
            continue;
        }
        if key.eq_ignore_ascii_case("Include") || saw_match {
            return GraceTime::Unknown;
        }
        if key.eq_ignore_ascii_case("LoginGraceTime") {
            return match parts.next() {
                Some("0") | Some("0s") | Some("0S") => GraceTime::Zero,
                Some(_) => GraceTime::NonZero,
                None => GraceTime::Unknown,
            };
        }
    }

    // The default is non-zero, but an unseen include or vendor default must
    // not be guessed by a static reader.
    return GraceTime::Unknown;
}

fn check_systemd_cves(context: &ScanContext, report: &mut Report) {
    let package = installed_package(&["systemd"]);
    let (version, source) = match package_upstream_lookup(&package) {
        Some(value) => value,
        None => {
            emit_package_unavailable(report, "systemd", &package);
            return;
        }
    };

    let journald_state = reachability_from_process("systemd-journald");
    let package_version = package_native_version(&package);
    let changelog = probe::package_changelog("systemd");

    for record in cvedb::SYSTEMD_CVES {
        let (reachability, reason, severity) = match record.id {
            "CVE-2021-33910" => (journald_state.0, journald_state.1.clone(), Severity::High),
            "CVE-2023-26604" => (
                Reachability::Unknown,
                String::from(
                    "systemd package is installed; affected pager invocation and environment context were not established",
                ),
                Severity::Medium,
            ),
            _ => (
                Reachability::Unknown,
                String::from("no CVE-specific prerequisite evaluator exists"),
                Severity::Medium,
            ),
        };

        let (patch, patch_reason) = validation::resolve_patch(
            context,
            "systemd",
            record.id,
            package_version.clone(),
            &changelog,
        );

        let state = ComponentState::new("systemd", Some(version), source.clone())
            .with_reachability(reachability, reason)
            .with_patch(patch, patch_reason)
            .with_package(package_version.clone(), "native systemd package version")
            .with_context(context);

        validation::emit_cve(
            report,
            "hardening",
            record,
            &state,
            severity,
            "Apply the distribution systemd security update and review the affected service context",
        );
    }
}

fn reachability_from_process(name: &str) -> (Reachability, String) {
    match process_running(name) {
        Some(true) => (
            Reachability::Reachable,
            format!("{name} process is running"),
        ),
        Some(false) => (
            Reachability::NotReachable,
            format!("{name} process is not running"),
        ),
        None => (
            Reachability::Unknown,
            format!("{name} process state could not be inspected"),
        ),
    }
}

fn process_running(expected: &str) -> Option<bool> {
    let entries = fs::read_dir("/proc").ok()?;
    let mut readable = false;
    let mut inaccessible = false;

    for entry in entries.flatten() {
        let name = entry.file_name();
        let pid_text = name.to_string_lossy();
        if pid_text.is_empty() || !pid_text.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let comm_path = entry.path().join("comm");
        match fs::read_to_string(comm_path) {
            Ok(comm) => {
                readable = true;
                if comm.trim() == expected {
                    return Some(true);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => inaccessible = true,
        }
    }

    if inaccessible || !readable {
        None
    } else {
        Some(false)
    }
}

fn installed_package(names: &[&str]) -> PackageLookup {
    let mut database_seen = false;
    let mut failures = Vec::new();

    match fs::metadata(DPKG_STATUS) {
        Ok(metadata) => {
            database_seen = true;
            if metadata.len() <= MAX_PACKAGE_STATUS_SIZE {
                match fs::read_to_string(DPKG_STATUS) {
                    Ok(text) => {
                        if let Some(version) = find_dpkg_package_version(&text, names) {
                            return PackageLookup::Found(version);
                        }
                    }
                    Err(error) => failures.push(format!("dpkg status: {error}")),
                }
            } else {
                failures.push(String::from(
                    "dpkg status database exceeds inspection size limit",
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => failures.push(format!("dpkg status: {error}")),
    }

    match find_pacman_package_version("/var/lib/pacman/local", names) {
        Ok(Some(version)) => return PackageLookup::Found(version),
        Ok(None) => {
            if Path::new("/var/lib/pacman/local").is_dir() {
                database_seen = true;
            }
        }
        Err(error) => failures.push(format!("pacman local database: {error}")),
    }

    match find_apk_package_version("/lib/apk/db/installed", names) {
        Ok(Some(version)) => return PackageLookup::Found(version),
        Ok(None) => {
            if Path::new("/lib/apk/db/installed").exists() {
                database_seen = true;
            }
        }
        Err(error) => failures.push(format!("apk installed database: {error}")),
    }

    match find_rpm_package_version(names) {
        Ok(Some(version)) => return PackageLookup::Found(version),
        Ok(None) => {
            if rpm_database_present() {
                database_seen = true;
            }
        }
        Err(error) => failures.push(format!("rpm package database: {error}")),
    }

    if database_seen && failures.is_empty() {
        return PackageLookup::Missing;
    }

    if failures.is_empty() {
        failures.push(String::from(
            "no supported native package database found (dpkg, pacman, apk, or RPM SQLite/BDB)",
        ));
    }
    return PackageLookup::Unavailable(failures.join("; "));
}

const RPM_SQLITE_PATHS: &[&str] = &[
    "/usr/lib/sysimage/rpm/rpmdb.sqlite",
    "/var/lib/rpm/rpmdb.sqlite",
];
const RPM_BDB_PATHS: &[&str] = &["/usr/lib/sysimage/rpm/Packages", "/var/lib/rpm/Packages"];
const RPM_NDB_PATHS: &[&str] = &[
    "/usr/lib/sysimage/rpm/Packages.db",
    "/var/lib/rpm/Packages.db",
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum SqliteValue {
    Null,
    Integer(i64),
    Text(String),
    Blob(Vec<u8>),
    Other,
}

fn rpm_database_present() -> bool {
    RPM_SQLITE_PATHS.iter().any(|path| Path::new(path).exists())
        || RPM_BDB_PATHS.iter().any(|path| Path::new(path).exists())
        || RPM_NDB_PATHS.iter().any(|path| Path::new(path).exists())
}

fn find_rpm_package_version(names: &[&str]) -> Result<Option<String>, String> {
    let mut seen = HashSet::new();
    let mut errors = Vec::new();
    let mut database_found = false;

    for candidate in RPM_SQLITE_PATHS {
        let path = Path::new(candidate);
        let metadata = match fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                errors.push(format!("{candidate}: {error}"));
                continue;
            }
        };
        database_found = true;
        if !metadata.is_file() {
            errors.push(format!("{candidate} is not a regular file"));
            continue;
        }
        if metadata.len() > MAX_RPM_DATABASE_SIZE {
            errors.push(format!(
                "{candidate} exceeds the 256 MiB RPM database limit"
            ));
            continue;
        }
        let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if !seen.insert(canonical.clone()) {
            continue;
        }

        // A zero-dependency reader cannot merge SQLite WAL/journal state. Refuse
        // to return a potentially stale package version when a live journal exists.
        let mut sidecar_problem = false;
        for suffix in ["-wal", "-journal"] {
            let sidecar = PathBuf::from(format!("{}{}", canonical.display(), suffix));
            match fs::metadata(&sidecar) {
                Ok(sidecar_metadata) if sidecar_metadata.len() > 0 => {
                    sidecar_problem = true;
                    errors.push(format!("{} has a non-empty SQLite {suffix} sidecar; a consistent read-only snapshot cannot be guaranteed", canonical.display()));
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    sidecar_problem = true;
                    errors.push(format!("cannot inspect {}: {error}", sidecar.display()));
                }
            }
        }
        if sidecar_problem {
            continue;
        }

        let database_result = read_rpm_sqlite_database(&canonical, names);
        let mut changed_journal_state = false;
        for suffix in ["-wal", "-journal"] {
            let sidecar = PathBuf::from(format!("{}{}", canonical.display(), suffix));
            match fs::metadata(&sidecar) {
                Ok(sidecar_metadata) if sidecar_metadata.len() > 0 => changed_journal_state = true,
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => changed_journal_state = true,
            }
        }
        if changed_journal_state {
            errors.push(format!(
                "{} acquired a SQLite journal during inspection; package state is unverified",
                canonical.display()
            ));
            continue;
        }
        match database_result {
            Ok(Some(version)) => return Ok(Some(version)),
            Ok(None) => {}
            Err(error) => errors.push(format!("{}: {error}", canonical.display())),
        }
    }

    if database_found {
        if errors.is_empty() {
            return Ok(None);
        }
        return Err(errors.join("; "));
    }

    for candidate in RPM_BDB_PATHS {
        let path = Path::new(candidate);
        match fs::metadata(path) {
            Ok(metadata) => {
                database_found = true;
                if !metadata.is_file() {
                    errors.push(format!("{candidate} is not a regular RPM Berkeley DB file"));
                    continue;
                }
                match read_rpm_bdb_database(path, names) {
                    Ok(Some(version)) => return Ok(Some(version)),
                    Ok(None) => {}
                    Err(error) => errors.push(format!("{candidate}: {error}")),
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => errors.push(format!("{candidate}: {error}")),
        }
    }

    for candidate in RPM_NDB_PATHS {
        match fs::metadata(candidate) {
            Ok(_) => {
                database_found = true;
                errors.push(format!("{candidate} uses the RPM NDB backend; this build currently supports RPM SQLite and Berkeley DB metadata, but not NDB"));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => errors.push(format!("{candidate}: {error}")),
        }
    }

    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    if database_found {
        return Ok(None);
    }
    return Ok(None);
}

fn read_bounded_stable_file(path: &Path, maximum: u64) -> Result<Vec<u8>, String> {
    let file = fs::File::open(path).map_err(|error| format!("cannot open database: {error}"))?;
    let before = file
        .metadata()
        .map_err(|error| format!("cannot stat open database: {error}"))?;
    if !before.is_file() {
        return Err(String::from("database is not a regular file"));
    }
    if before.len() > maximum {
        return Err(format!(
            "database exceeds {} MiB inspection limit",
            maximum / (1024 * 1024)
        ));
    }

    let capacity = usize::try_from(before.len().min(16 * 1024 * 1024)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(capacity);
    file.take(maximum.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read database: {error}"))?;
    if bytes.len() as u64 > maximum {
        return Err(String::from(
            "database grew beyond inspection size limit while being read",
        ));
    }

    let after = fs::metadata(path).map_err(|error| format!("cannot restat database: {error}"))?;
    if before.dev() != after.dev()
        || before.ino() != after.ino()
        || before.len() != after.len()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
    {
        return Err(String::from(
            "database changed during inspection; retry after package-manager activity finishes",
        ));
    }

    Ok(bytes)
}

fn read_rpm_bdb_database(path: &Path, names: &[&str]) -> Result<Option<String>, String> {
    // RPM's legacy BDB Packages database stores package headers as values.
    // Scan a bounded, read-only snapshot and accept only structurally valid
    // RPM headers. This intentionally does not open or mutate the BDB environment.
    let bytes = read_bounded_stable_file(path, MAX_RPM_DATABASE_SIZE)?;
    scan_rpm_bdb_bytes(&bytes, names)
}

fn scan_rpm_bdb_bytes(bytes: &[u8], names: &[&str]) -> Result<Option<String>, String> {
    let mut cursor = 0usize;
    let mut headers_seen = 0usize;
    let mut versions = HashSet::new();

    while cursor
        .checked_add(16)
        .map(|end| end <= bytes.len())
        .unwrap_or(false)
    {
        if bytes.get(cursor..cursor + 4) != Some(&[0x8e, 0xad, 0xe8, 0x01][..]) {
            cursor += 1;
            continue;
        }

        let reserved = u32::from_be_bytes([
            bytes[cursor + 4],
            bytes[cursor + 5],
            bytes[cursor + 6],
            bytes[cursor + 7],
        ]);
        let index_count = u32::from_be_bytes([
            bytes[cursor + 8],
            bytes[cursor + 9],
            bytes[cursor + 10],
            bytes[cursor + 11],
        ]) as usize;
        let data_size = u32::from_be_bytes([
            bytes[cursor + 12],
            bytes[cursor + 13],
            bytes[cursor + 14],
            bytes[cursor + 15],
        ]) as usize;

        if reserved != 0 || index_count == 0 || index_count > 65_536 {
            cursor += 1;
            continue;
        }
        let header_size = match index_count
            .checked_mul(16)
            .and_then(|index_bytes| 16usize.checked_add(index_bytes))
            .and_then(|header_start| header_start.checked_add(data_size))
        {
            Some(size) if size <= MAX_RPM_HEADER_SIZE => size,
            _ => {
                cursor += 1;
                continue;
            }
        };
        let end = match cursor.checked_add(header_size) {
            Some(end) if end <= bytes.len() => end,
            _ => {
                cursor += 1;
                continue;
            }
        };

        headers_seen += 1;
        if headers_seen > MAX_SQLITE_ROWS {
            return Err(String::from(
                "RPM BDB header count exceeds inspection limit",
            ));
        }
        if let Some((name, version)) = parse_rpm_header_package(&bytes[cursor..end]) {
            if names.iter().any(|candidate| *candidate == name) {
                versions.insert(version);
            }
            cursor = end;
        } else {
            cursor += 1;
        }
    }

    if headers_seen == 0 {
        return Err(String::from(
            "no structurally valid RPM headers were found in the BDB Packages file",
        ));
    }
    if versions.len() > 1 {
        return Err(String::from(
            "multiple installed RPM package variants with different versions matched; package architecture must be resolved before CVE matching",
        ));
    }
    Ok(versions.into_iter().next())
}

fn read_rpm_sqlite_database(path: &Path, names: &[&str]) -> Result<Option<String>, String> {
    let bytes = read_bounded_stable_file(path, MAX_RPM_DATABASE_SIZE)?;
    if bytes.len() < 100 || &bytes[..16] != b"SQLite format 3\0" {
        return Err(String::from("file is not a SQLite 3 database"));
    }

    let mut page_size = u16::from_be_bytes([bytes[16], bytes[17]]) as usize;
    if page_size == 1 {
        page_size = 65_536;
    }
    if !(512..=65_536).contains(&page_size) || !page_size.is_power_of_two() {
        return Err(String::from("invalid SQLite page size"));
    }
    let reserved = bytes[20] as usize;
    let usable_size = page_size
        .checked_sub(reserved)
        .ok_or_else(|| String::from("invalid SQLite reserved-byte count"))?;
    if usable_size < 480 || bytes.len() % page_size != 0 {
        return Err(String::from("SQLite database has invalid page geometry"));
    }
    if bytes[56..60] != [0, 0, 0, 1] {
        return Err(String::from("SQLite database is not UTF-8 encoded"));
    }
    let page_count = bytes.len() / page_size;
    if page_count == 0 || page_count > (MAX_RPM_DATABASE_SIZE as usize / 512) {
        return Err(String::from(
            "SQLite page count is outside supported bounds",
        ));
    }

    let packages_root =
        sqlite_find_table_root_page(&bytes, page_size, usable_size, page_count, "Packages")?
            .ok_or_else(|| String::from("RPM SQLite database has no Packages table"))?;

    let mut versions = HashSet::new();
    sqlite_visit_table_rows(
        &bytes,
        page_size,
        usable_size,
        page_count,
        packages_root,
        &mut |row| {
            for value in row {
                if let SqliteValue::Blob(header) = value {
                    if let Some((name, version)) = parse_rpm_header_package(header) {
                        if names.iter().any(|candidate| *candidate == name) {
                            versions.insert(version);
                        }
                    }
                }
            }
            false
        },
    )?;

    if versions.len() > 1 {
        return Err(String::from(
            "multiple installed RPM package variants with different versions matched; package architecture must be resolved before CVE matching",
        ));
    }
    return Ok(versions.into_iter().next());
}

fn sqlite_find_table_root_page(
    bytes: &[u8],
    page_size: usize,
    usable_size: usize,
    page_count: usize,
    wanted: &str,
) -> Result<Option<u32>, String> {
    let mut root_page = None;
    sqlite_visit_table_rows(bytes, page_size, usable_size, page_count, 1, &mut |row| {
        if row.len() < 4 {
            return false;
        }
        let is_table = matches!(row.first(), Some(SqliteValue::Text(kind)) if kind == "table");
        let name_matches = matches!(row.get(1), Some(SqliteValue::Text(name)) if name == wanted);
        if !is_table || !name_matches {
            return false;
        }
        if let Some(SqliteValue::Integer(page)) = row.get(3) {
            if *page > 0 && *page <= u32::MAX as i64 {
                root_page = Some(*page as u32);
                return true;
            }
        }
        false
    })?;
    Ok(root_page)
}

fn sqlite_visit_table_rows<F>(
    bytes: &[u8],
    page_size: usize,
    usable_size: usize,
    page_count: usize,
    root_page: u32,
    visitor: &mut F,
) -> Result<bool, String>
where
    F: FnMut(&[SqliteValue]) -> bool,
{
    let mut pending = vec![root_page];
    let mut visited = HashSet::new();
    let mut rows_seen = 0usize;

    while let Some(page_number) = pending.pop() {
        if page_number == 0 || page_number as usize > page_count {
            return Err(format!(
                "SQLite B-tree references invalid page {page_number}"
            ));
        }
        if !visited.insert(page_number) {
            return Err(format!(
                "SQLite B-tree contains a page cycle at {page_number}"
            ));
        }
        if visited.len() > page_count {
            return Err(String::from("SQLite B-tree traversal exceeded page count"));
        }

        let page_start = (page_number as usize - 1)
            .checked_mul(page_size)
            .ok_or_else(|| String::from("SQLite page offset overflow"))?;
        let page_end = page_start
            .checked_add(page_size)
            .ok_or_else(|| String::from("SQLite page boundary overflow"))?;
        let page = bytes
            .get(page_start..page_end)
            .ok_or_else(|| String::from("SQLite page lies outside database"))?;
        let header_start = if page_number == 1 { 100 } else { 0 };
        let page_type = *page
            .get(header_start)
            .ok_or_else(|| String::from("truncated SQLite B-tree page header"))?;

        match page_type {
            0x05 => {
                let header_end = header_start + 12;
                if page.len() < header_end {
                    return Err(String::from("truncated SQLite interior page"));
                }
                let cell_count =
                    u16::from_be_bytes([page[header_start + 3], page[header_start + 4]]) as usize;
                let rightmost = u32::from_be_bytes([
                    page[header_start + 8],
                    page[header_start + 9],
                    page[header_start + 10],
                    page[header_start + 11],
                ]);
                for index in 0..cell_count {
                    let pointer_start = header_start + 12 + index * 2;
                    let pointer = u16::from_be_bytes([
                        *page
                            .get(pointer_start)
                            .ok_or_else(|| String::from("truncated SQLite cell pointer array"))?,
                        *page
                            .get(pointer_start + 1)
                            .ok_or_else(|| String::from("truncated SQLite cell pointer array"))?,
                    ]) as usize;
                    let child = page
                        .get(pointer..pointer + 4)
                        .ok_or_else(|| String::from("truncated SQLite interior cell"))?;
                    let child_page = u32::from_be_bytes([child[0], child[1], child[2], child[3]]);
                    pending.push(child_page);
                }
                pending.push(rightmost);
            }
            0x0d => {
                let header_end = header_start + 8;
                if page.len() < header_end {
                    return Err(String::from("truncated SQLite leaf page"));
                }
                let cell_count =
                    u16::from_be_bytes([page[header_start + 3], page[header_start + 4]]) as usize;
                for index in 0..cell_count {
                    rows_seen += 1;
                    if rows_seen > MAX_SQLITE_ROWS {
                        return Err(String::from("SQLite table exceeds row inspection limit"));
                    }
                    let pointer_start = header_start + 8 + index * 2;
                    let pointer = u16::from_be_bytes([
                        *page
                            .get(pointer_start)
                            .ok_or_else(|| String::from("truncated SQLite cell pointer array"))?,
                        *page
                            .get(pointer_start + 1)
                            .ok_or_else(|| String::from("truncated SQLite cell pointer array"))?,
                    ]) as usize;
                    let payload = sqlite_read_leaf_payload(
                        bytes,
                        page_size,
                        usable_size,
                        page_count,
                        page_number,
                        pointer,
                    )?;
                    let row = sqlite_parse_record(&payload)
                        .ok_or_else(|| String::from("invalid SQLite record payload"))?;
                    if visitor(&row) {
                        return Ok(true);
                    }
                }
            }
            other => {
                return Err(format!(
                    "unsupported SQLite table B-tree page type 0x{other:02x}"
                ));
            }
        }
    }

    Ok(false)
}

fn sqlite_read_leaf_payload(
    bytes: &[u8],
    page_size: usize,
    usable_size: usize,
    page_count: usize,
    page_number: u32,
    cell_offset: usize,
) -> Result<Vec<u8>, String> {
    let page_start = (page_number as usize - 1) * page_size;
    let page = bytes
        .get(page_start..page_start + page_size)
        .ok_or_else(|| String::from("SQLite leaf page is truncated"))?;
    let mut cursor = cell_offset;
    let (payload_size, consumed) = sqlite_read_varint(page, cursor)
        .ok_or_else(|| String::from("invalid SQLite payload-size varint"))?;
    cursor += consumed;
    let (_, consumed) = sqlite_read_varint(page, cursor)
        .ok_or_else(|| String::from("invalid SQLite rowid varint"))?;
    cursor += consumed;

    let payload_size = usize::try_from(payload_size)
        .map_err(|_| String::from("SQLite payload size overflows address space"))?;
    if payload_size > MAX_SQLITE_RECORD_SIZE {
        return Err(String::from("SQLite record exceeds inspection size limit"));
    }
    let max_local = usable_size.saturating_sub(35);
    let min_local = ((usable_size.saturating_sub(12) * 32) / 255).saturating_sub(23);
    let local_size = if payload_size <= max_local {
        payload_size
    } else {
        let candidate = min_local + (payload_size - min_local) % (usable_size - 4);
        if candidate > max_local {
            min_local
        } else {
            candidate
        }
    };

    let local_end = cursor
        .checked_add(local_size)
        .ok_or_else(|| String::from("SQLite local payload offset overflow"))?;
    if local_end > usable_size {
        return Err(String::from(
            "SQLite local payload overlaps reserved page bytes",
        ));
    }
    let local = page
        .get(cursor..local_end)
        .ok_or_else(|| String::from("truncated SQLite local payload"))?;
    let mut payload = Vec::with_capacity(payload_size);
    payload.extend_from_slice(local);
    if payload.len() == payload_size {
        return Ok(payload);
    }

    let overflow_pointer = local_end;
    if overflow_pointer + 4 > usable_size {
        return Err(String::from(
            "SQLite overflow pointer overlaps reserved page bytes",
        ));
    }
    let pointer_bytes = page
        .get(overflow_pointer..overflow_pointer + 4)
        .ok_or_else(|| String::from("missing SQLite overflow page pointer"))?;
    let mut overflow_page = u32::from_be_bytes([
        pointer_bytes[0],
        pointer_bytes[1],
        pointer_bytes[2],
        pointer_bytes[3],
    ]);
    let mut pages_read = 0usize;
    let mut visited = HashSet::new();

    while payload.len() < payload_size {
        pages_read += 1;
        if pages_read > MAX_SQLITE_OVERFLOW_PAGES
            || overflow_page == 0
            || overflow_page as usize > page_count
        {
            return Err(String::from("invalid or excessive SQLite overflow chain"));
        }
        if !visited.insert(overflow_page) {
            return Err(String::from("SQLite overflow chain contains a cycle"));
        }
        let overflow_start = (overflow_page as usize - 1) * page_size;
        let overflow = bytes
            .get(overflow_start..overflow_start + usable_size)
            .ok_or_else(|| String::from("truncated SQLite overflow page"))?;
        let next = u32::from_be_bytes([overflow[0], overflow[1], overflow[2], overflow[3]]);
        let remaining = payload_size - payload.len();
        let chunk_size = remaining.min(usable_size - 4);
        payload.extend_from_slice(&overflow[4..4 + chunk_size]);
        overflow_page = next;
    }

    Ok(payload)
}

fn sqlite_read_varint(bytes: &[u8], start: usize) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for index in 0..8 {
        let byte = *bytes.get(start + index)?;
        value = (value << 7) | (byte & 0x7f) as u64;
        if byte & 0x80 == 0 {
            return Some((value, index + 1));
        }
    }
    let ninth = *bytes.get(start + 8)?;
    value = (value << 8) | ninth as u64;
    Some((value, 9))
}

fn sqlite_parse_record(payload: &[u8]) -> Option<Vec<SqliteValue>> {
    let (header_size, header_varint_size) = sqlite_read_varint(payload, 0)?;
    let header_size = usize::try_from(header_size).ok()?;
    if header_size < header_varint_size || header_size > payload.len() {
        return None;
    }
    let mut header_cursor = header_varint_size;
    let mut serial_types = Vec::new();
    while header_cursor < header_size {
        let (serial, consumed) = sqlite_read_varint(payload, header_cursor)?;
        header_cursor = header_cursor.checked_add(consumed)?;
        if header_cursor > header_size {
            return None;
        }
        serial_types.push(serial);
        if serial_types.len() > 256 {
            return None;
        }
    }

    let mut data_cursor = header_size;
    let mut fields = Vec::with_capacity(serial_types.len());
    for serial in serial_types {
        let length = match serial {
            0 | 8 | 9 => 0usize,
            1 => 1,
            2 => 2,
            3 => 3,
            4 => 4,
            5 => 6,
            6 | 7 => 8,
            10 | 11 => return None,
            value if value >= 12 => usize::try_from(if value % 2 == 0 {
                (value - 12) / 2
            } else {
                (value - 13) / 2
            })
            .ok()?,
            _ => return None,
        };
        let end = data_cursor.checked_add(length)?;
        let value_bytes = payload.get(data_cursor..end)?;
        let value = match serial {
            0 => SqliteValue::Null,
            8 => SqliteValue::Integer(0),
            9 => SqliteValue::Integer(1),
            1..=6 => SqliteValue::Integer(sqlite_signed_integer(value_bytes)?),
            7 => SqliteValue::Other,
            value if value >= 12 && value % 2 == 0 => SqliteValue::Blob(value_bytes.to_vec()),
            value if value >= 13 => {
                SqliteValue::Text(String::from_utf8(value_bytes.to_vec()).ok()?)
            }
            _ => return None,
        };
        fields.push(value);
        data_cursor = end;
    }
    Some(fields)
}

fn sqlite_signed_integer(bytes: &[u8]) -> Option<i64> {
    if bytes.is_empty() || bytes.len() > 8 {
        return None;
    }
    let mut value = 0u64;
    for byte in bytes {
        value = (value << 8) | *byte as u64;
    }
    let bits = bytes.len() * 8;
    if bits < 64 && (value & (1u64 << (bits - 1))) != 0 {
        value |= u64::MAX << bits;
    }
    Some(value as i64)
}

fn parse_rpm_header_package(header: &[u8]) -> Option<(String, String)> {
    if header.len() < 16 || header.get(0..4)? != &[0x8e, 0xad, 0xe8, 0x01][..] {
        return None;
    }
    if header[4..8].iter().any(|byte| *byte != 0) {
        return None;
    }
    let index_count = u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as usize;
    let data_size = u32::from_be_bytes([header[12], header[13], header[14], header[15]]) as usize;
    if index_count > 65_536 {
        return None;
    }
    let index_start = 16usize;
    let data_start = index_start.checked_add(index_count.checked_mul(16)?)?;
    let data_end = data_start.checked_add(data_size)?;
    if data_end > header.len() {
        return None;
    }

    let mut name = None;
    let mut version = None;
    let mut release = None;
    let mut epoch = 0u64;

    for index in 0..index_count {
        let offset = index_start + index * 16;
        let tag = u32::from_be_bytes([
            header[offset],
            header[offset + 1],
            header[offset + 2],
            header[offset + 3],
        ]);
        let kind = u32::from_be_bytes([
            header[offset + 4],
            header[offset + 5],
            header[offset + 6],
            header[offset + 7],
        ]);
        let data_offset = u32::from_be_bytes([
            header[offset + 8],
            header[offset + 9],
            header[offset + 10],
            header[offset + 11],
        ]) as usize;
        let count = u32::from_be_bytes([
            header[offset + 12],
            header[offset + 13],
            header[offset + 14],
            header[offset + 15],
        ]);
        if data_offset > data_size {
            return None;
        }
        let value_start = data_start.checked_add(data_offset)?;
        match tag {
            1000..=1002 if kind == 6 && count == 1 => {
                let value_end = header
                    .get(value_start..data_end)?
                    .iter()
                    .position(|byte| *byte == 0)?
                    + value_start;
                let value = std::str::from_utf8(header.get(value_start..value_end)?)
                    .ok()?
                    .to_string();
                match tag {
                    1000 => name = Some(value),
                    1001 => version = Some(value),
                    1002 => release = Some(value),
                    _ => {}
                }
            }
            1003 if kind == 4 && count == 1 => {
                let bytes = header.get(value_start..value_start + 4)?;
                epoch = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64;
            }
            1003 if kind == 5 && count == 1 => {
                let bytes = header.get(value_start..value_start + 8)?;
                epoch = u64::from_be_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]);
            }
            _ => {}
        }
    }

    let name = name?;
    let version = version?;
    let release = release?;
    if name.is_empty() || version.is_empty() || release.is_empty() {
        return None;
    }
    let package_version = if epoch == 0 {
        format!("{version}-{release}")
    } else {
        format!("{epoch}:{version}-{release}")
    };
    Some((name, package_version))
}

fn find_pacman_package_version(root: &str, names: &[&str]) -> Result<Option<String>, String> {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };

    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => return Err(error.to_string()),
        };
        let desc_path = entry.path().join("desc");
        let metadata = match fs::metadata(&desc_path) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        if metadata.len() > 1024 * 1024 {
            continue;
        }
        let text = match fs::read_to_string(desc_path) {
            Ok(text) => text,
            Err(_) => continue,
        };
        if let Some((name, version)) = parse_pacman_desc(&text) {
            if names.contains(&name) {
                return Ok(Some(version));
            }
        }
    }

    return Ok(None);
}

fn parse_pacman_desc(text: &str) -> Option<(&str, String)> {
    let mut field = "";
    let mut name = None;
    let mut version = None;

    for line in text.lines() {
        if line.starts_with('%') && line.ends_with('%') {
            field = line;
            continue;
        }
        if line.is_empty() {
            continue;
        }
        match field {
            "%NAME%" if name.is_none() => name = Some(line),
            "%VERSION%" if version.is_none() => version = Some(line.to_string()),
            _ => {}
        }
        if name.is_some() && version.is_some() {
            break;
        }
    }

    Some((name?, version?))
}

fn find_apk_package_version(path: &str, names: &[&str]) -> Result<Option<String>, String> {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    if metadata.len() > MAX_PACKAGE_STATUS_SIZE {
        return Err(String::from(
            "apk installed database exceeds inspection size limit",
        ));
    }
    let text = fs::read_to_string(path).map_err(|error| error.to_string())?;
    return Ok(find_apk_package_version_in_text(&text, names));
}

fn find_apk_package_version_in_text(text: &str, names: &[&str]) -> Option<String> {
    for paragraph in text.split("\n\n") {
        let mut package = None;
        let mut version = None;
        for line in paragraph.lines() {
            if let Some(value) = line.strip_prefix("P:") {
                package = Some(value.trim());
            } else if let Some(value) = line.strip_prefix("V:") {
                version = Some(value.trim());
            }
        }
        if package.map(|value| names.contains(&value)).unwrap_or(false) {
            if let Some(version) = version {
                if !version.is_empty() {
                    return Some(version.to_string());
                }
            }
        }
    }
    return None;
}

fn find_dpkg_package_version(text: &str, names: &[&str]) -> Option<String> {
    for paragraph in text.split("\n\n") {
        let mut package = None;
        let mut status = None;
        let mut version = None;

        for line in paragraph.lines() {
            if line.starts_with(' ') || line.starts_with('\t') {
                continue;
            }
            if let Some(value) = line.strip_prefix("Package:") {
                package = Some(value.trim());
            } else if let Some(value) = line.strip_prefix("Status:") {
                status = Some(value.trim());
            } else if let Some(value) = line.strip_prefix("Version:") {
                version = Some(value.trim());
            }
        }

        let package_matches = package
            .map(|package| names.contains(&package))
            .unwrap_or(false);
        if package_matches && status == Some("install ok installed") {
            if let Some(version) = version {
                if !version.is_empty() {
                    return Some(version.to_string());
                }
            }
        }
    }

    return None;
}

fn package_upstream_version(package_version: &str) -> Option<String> {
    let trimmed = package_version.trim();
    if trimmed.is_empty() {
        return None;
    }

    let without_epoch = match trimmed.split_once(':') {
        Some((_, version)) => version,
        None => trimmed,
    };
    let upstream = match without_epoch.rsplit_once('-') {
        Some((version, _revision)) => version,
        None => without_epoch,
    };

    if upstream.is_empty() {
        return None;
    }

    let normalized = upstream.replace("_p", "p");
    return Some(normalized);
}

fn package_upstream_lookup(package: &PackageLookup) -> Option<(Version, String)> {
    let package_text = match package {
        PackageLookup::Found(version) => version,
        _ => return None,
    };
    let upstream = package_upstream_version(package_text)?;
    let version = Version::parse(&upstream)?;
    return Some((
        version,
        format!("native package {package_text}; upstream {upstream}"),
    ));
}

/// Parse the full native package version without dropping epoch or revision.
///
/// The upstream `Version` is used for CVE range matching, but the native
/// package version must reach vendor advisory comparison unchanged.
fn package_native_version(package: &PackageLookup) -> Option<PackageVersion> {
    let package_text = match package {
        PackageLookup::Found(version) => version,
        _ => return None,
    };
    return PackageVersion::parse(package_text);
}

fn emit_package_unavailable(report: &mut Report, component: &str, package: &PackageLookup) {
    match package {
        PackageLookup::Missing => report.info(
            "hardening",
            format!("cve {component}"),
            format!(
                "installed {component} package was not found in supported native package metadata"
            ),
        ),
        PackageLookup::Unavailable(reason) => report.unverified(
            Severity::Medium,
            "hardening",
            format!("cve {component}"),
            format!("{component} package version is unavailable: {reason}"),
        ),
        PackageLookup::Found(version) => report.unverified(
            Severity::Medium,
            "hardening",
            format!("cve {component}"),
            format!("cannot parse package version {version}"),
        ),
    }
}

fn read_kernel_config_value(key: &str) -> Option<String> {
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
    let release = release.trim();
    let candidates = [
        format!("/boot/config-{release}"),
        format!("/usr/lib/modules/{release}/config"),
        format!("/lib/modules/{release}/build/.config"),
        format!("/usr/lib/modules/{release}/build/.config"),
    ];

    for path in candidates {
        let config = match fs::read_to_string(path) {
            Ok(config) => config,
            Err(_) => continue,
        };
        let prefix = format!("{key}=");
        let unset = format!("# {key} is not set");
        for line in config.lines() {
            let line = line.trim();
            if let Some(value) = line.strip_prefix(prefix.as_str()) {
                return Some(value.trim_matches('"').to_string());
            }
            if line == unset.as_str() {
                return Some(String::from("n"));
            }
        }
    }

    return None;
}

fn kernel_cmdline_value(key: &str) -> Option<String> {
    let text = fs::read_to_string("/proc/cmdline").ok()?;
    let prefix = format!("{key}=");
    for token in text.split_whitespace() {
        if let Some(value) = token.strip_prefix(prefix.as_str()) {
            return Some(value.to_string());
        }
    }
    return None;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_inventory_names_are_unique() {
        let mut names = HashSet::new();
        for spec in SECURITY_BINARY_INVENTORY {
            assert!(names.insert(spec.name));
            assert!(!spec.paths.is_empty());
        }
    }

    #[test]
    fn elf_identity_parser_reads_64_bit_little_endian_x86_64() {
        let mut header = [0u8; 20];
        header[..4].copy_from_slice(b"\x7fELF");
        header[4] = 2;
        header[5] = 1;
        header[18..20].copy_from_slice(&62u16.to_le_bytes());
        assert_eq!(
            parse_elf_identity(&header),
            Some(ElfIdentity {
                class: 2,
                endian: 1,
                machine: 62
            })
        );
        assert_eq!(elf_machine_name(62), "x86_64");
    }

    #[test]
    fn elf_identity_parser_rejects_non_elf_and_invalid_encoding() {
        assert_eq!(parse_elf_identity(b"not an elf executable"), None);
        let mut header = [0u8; 20];
        header[..4].copy_from_slice(b"\x7fELF");
        header[4] = 3;
        header[5] = 1;
        assert_eq!(parse_elf_identity(&header), None);
    }

    #[test]
    fn sqlite_varint_reads_one_and_multi_byte_values() {
        assert_eq!(sqlite_read_varint(&[0x7f], 0), Some((127, 1)));
        assert_eq!(sqlite_read_varint(&[0x81, 0x00], 0), Some((128, 2)));
    }

    #[test]
    fn sqlite_signed_integer_preserves_negative_values() {
        assert_eq!(sqlite_signed_integer(&[0xff]), Some(-1));
        assert_eq!(sqlite_signed_integer(&[0x01, 0x00]), Some(256));
    }

    #[test]
    fn rpm_header_parser_reads_name_version_release_and_epoch() {
        let mut data = Vec::new();
        let name_offset = data.len() as u32;
        data.extend_from_slice(b"polkit\0");
        let version_offset = data.len() as u32;
        data.extend_from_slice(b"124\0");
        let release_offset = data.len() as u32;
        data.extend_from_slice(b"2.el9\0");
        let epoch_offset = data.len() as u32;
        data.extend_from_slice(&2u32.to_be_bytes());

        let entries = [
            (1000u32, 6u32, name_offset, 1u32),
            (1001, 6, version_offset, 1),
            (1002, 6, release_offset, 1),
            (1003, 4, epoch_offset, 1),
        ];
        let mut header = vec![0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0];
        header.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        header.extend_from_slice(&(data.len() as u32).to_be_bytes());
        for (tag, kind, offset, count) in entries {
            header.extend_from_slice(&tag.to_be_bytes());
            header.extend_from_slice(&kind.to_be_bytes());
            header.extend_from_slice(&offset.to_be_bytes());
            header.extend_from_slice(&count.to_be_bytes());
        }
        header.extend_from_slice(&data);

        assert_eq!(
            parse_rpm_header_package(&header),
            Some((String::from("polkit"), String::from("2:124-2.el9")))
        );
    }

    #[test]
    fn rpm_bdb_scanner_extracts_a_valid_header_blob() {
        let mut data = Vec::new();
        let name_offset = data.len() as u32;
        data.extend_from_slice(b"polkit\0");
        let version_offset = data.len() as u32;
        data.extend_from_slice(b"124\0");
        let release_offset = data.len() as u32;
        data.extend_from_slice(b"2.el9\0");
        let entries = [
            (1000u32, 6u32, name_offset, 1u32),
            (1001, 6, version_offset, 1),
            (1002, 6, release_offset, 1),
        ];
        let mut header = vec![0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0];
        header.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        header.extend_from_slice(&(data.len() as u32).to_be_bytes());
        for (tag, kind, offset, count) in entries {
            header.extend_from_slice(&tag.to_be_bytes());
            header.extend_from_slice(&kind.to_be_bytes());
            header.extend_from_slice(&offset.to_be_bytes());
            header.extend_from_slice(&count.to_be_bytes());
        }
        header.extend_from_slice(&data);

        assert_eq!(
            scan_rpm_bdb_bytes(&header, &["polkit"]).unwrap().as_deref(),
            Some("124-2.el9")
        );
    }

    #[test]
    fn rpm_header_parser_rejects_non_header_data() {
        assert_eq!(parse_rpm_header_package(b"not an rpm header"), None);
    }

    #[test]
    fn dpkg_parser_selects_installed_version() {
        let status = "Package: libc6\nStatus: install ok installed\nVersion: 2.36-9+deb12u7\n\nPackage: libc6-dev\nStatus: deinstall ok config-files\nVersion: 2.36-9+deb12u7\n";
        assert_eq!(
            find_dpkg_package_version(status, &["libc6"]).as_deref(),
            Some("2.36-9+deb12u7")
        );
    }

    #[test]
    fn dpkg_parser_ignores_uninstalled_packages() {
        let status =
            "Package: openssh-server\nStatus: deinstall ok config-files\nVersion: 1:9.2p1-2\n";
        assert_eq!(find_dpkg_package_version(status, &["openssh-server"]), None);
    }

    #[test]
    fn package_upstream_version_strips_epoch_and_revision() {
        assert_eq!(
            package_upstream_version("1:9.2p1-2+deb12u3").as_deref(),
            Some("9.2p1")
        );
        assert_eq!(
            package_upstream_version("2.36-9+deb12u7").as_deref(),
            Some("2.36")
        );
    }

    #[test]
    fn pacman_desc_parser_reads_name_and_version() {
        let desc = "%NAME%\nopenssh\n\n%VERSION%\n9.9p2-1\n";
        assert_eq!(
            parse_pacman_desc(desc),
            Some(("openssh", String::from("9.9p2-1")))
        );
    }

    #[test]
    fn apk_status_parser_reads_package_version() {
        let status = "P:openssh-server\nV:9.9_p2-r0\n\nP:musl\nV:1.2.5-r0\n";
        assert_eq!(
            find_apk_package_version_in_text(status, &["openssh-server"]).as_deref(),
            Some("9.9_p2-r0")
        );
    }

    #[test]
    fn alpine_package_revision_is_removed_without_losing_patch_level() {
        assert_eq!(
            package_upstream_version("9.9_p2-r0").as_deref(),
            Some("9.9p2")
        );
    }

    #[test]
    fn mountinfo_escape_sequences_are_decoded() {
        assert_eq!(decode_mount_field("/mnt/a\\040b"), "/mnt/a b");
    }

    #[test]
    fn apparmor_profile_states_are_counted_exactly() {
        let profiles = "profile-a (enforce)\nprofile-b (complain)\nprofile-c (enforce)\n";
        assert_eq!(apparmor_profile_counts(profiles), (2, 1));
    }

    #[test]
    fn login_grace_time_parser_handles_directive_and_uncertainty() {
        assert_eq!(
            parse_login_grace_time("LoginGraceTime 0\n"),
            GraceTime::Zero
        );
        assert_eq!(
            parse_login_grace_time("LoginGraceTime 0s\n"),
            GraceTime::Zero
        );
        assert_eq!(
            parse_login_grace_time("LoginGraceTime 120\n"),
            GraceTime::NonZero
        );
        assert_eq!(
            parse_login_grace_time("Include /etc/ssh/sshd_config.d/*.conf\n"),
            GraceTime::Unknown
        );
        assert_eq!(
            parse_login_grace_time("Match User test\nLoginGraceTime 0\n"),
            GraceTime::Unknown
        );
    }

    #[test]
    fn seccomp_status_parser_is_process_scoped() {
        let status = "Name:\ttest\nNoNewPrivs:\t1\nSeccomp:\t2\n";
        assert_eq!(parse_process_security_status(status), (Some(2), Some(true)));
    }

    #[test]
    fn taint_decoder_preserves_unknown_bits() {
        let decoded = decode_taint_flags((1u64 << 7) | (1u64 << 40));
        assert!(decoded.iter().any(|value| value == "kernel Oops/BUG"));
        assert!(
            decoded
                .iter()
                .any(|value| value == "unknown bits 0x10000000000")
        );
    }

    #[test]
    fn pkexec_requires_root_owner_suid_and_execute_bit() {
        assert!(!pkexec_mode_is_reachable(1000, 0o4755));
        assert!(!pkexec_mode_is_reachable(0, 0o0755));
        assert!(!pkexec_mode_is_reachable(0, 0o4600));
        assert!(pkexec_mode_is_reachable(0, 0o4755));
    }

    #[test]
    fn run_does_not_panic() {
        let context = ScanContext::collect();
        let mut report = Report::new();
        run(&context, &mut report);
        assert!(report.len() > 0);
    }
}
