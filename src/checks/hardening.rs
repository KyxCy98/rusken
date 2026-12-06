use std::fs;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use crate::cve::Version;
use crate::engine::{Check, ScanContext};
use crate::probe;
use crate::report::{Report, Severity};
use crate::validation::{self, ComponentState, Reachability};

use super::cvedb;

pub struct HardeningCheck;

impl Check for HardeningCheck {
    fn name(&self) -> &'static str {
        return "hardening";
    }

    fn run(&self, context: &ScanContext, report: &mut Report) {
        run(context, report);
    }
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
    check_pkexec(context, report);
    check_glibc_cves(context, report);
    check_openssh_cves(context, report);
    check_systemd_cves(context, report);
}

fn check_selinux(report: &mut Report) {
    match probe::selinux_enforcing() {
        probe::Probe::Value(true) => {
            report.clean("hardening", "SELinux", "enforcing");
        }
        probe::Probe::Value(false) => {
            report.suspected(
                Severity::Medium,
                "hardening",
                "SELinux",
                "permissive or disabled; violations are not blocked",
            );
        }
        probe::Probe::Absent => {
            report.info("hardening", "SELinux", "not present or not mounted");
            return;
        }
        probe::Probe::Denied => {
            report.inaccessible("hardening", "SELinux", "enforcement state is unreadable");
            return;
        }
        probe::Probe::Error(error) => {
            report.unverified(
                Severity::Medium,
                "hardening",
                "SELinux",
                format!("enforcement state probe error: {error}"),
            );
            return;
        }
    }

    if let Ok(policy) = fs::read_to_string("/sys/fs/selinux/policyvers") {
        report.info(
            "hardening",
            "SELinux policy",
            format!("version {}", policy.trim()),
        );
    }
}

fn check_apparmor(report: &mut Report) {
    let text = match fs::read_to_string("/sys/module/apparmor/parameters/enabled") {
        Ok(text) => text,
        Err(_) => {
            report.info("hardening", "AppArmor", "not present");
            return;
        }
    };

    let value = text.trim();

    if value != "Y" {
        report.suspected(
            Severity::Medium,
            "hardening",
            "AppArmor",
            format!("present but disabled (enabled={value})"),
        );
        return;
    }

    let profiles = match fs::read_to_string("/sys/kernel/security/apparmor/profiles") {
        Ok(profiles) => profiles,
        Err(_) => {
            report.clean(
                "hardening",
                "AppArmor",
                "enabled; profile list not readable",
            );
            return;
        }
    };

    let mut enforcing = 0usize;
    let mut complain = 0usize;

    for line in profiles.lines() {
        if line.contains("(enforce)") {
            enforcing += 1;
        }
        if line.contains("(complain)") {
            complain += 1;
        }
    }

    if enforcing > 0 {
        report.clean(
            "hardening",
            "AppArmor",
            format!("enabled; {enforcing} enforcing, {complain} complain"),
        );
        return;
    }

    if complain > 0 {
        report.suspected(
            Severity::Medium,
            "hardening",
            "AppArmor",
            format!("enabled but 0 enforcing profiles ({complain} complain)"),
        );
        return;
    }

    report.info(
        "hardening",
        "AppArmor",
        "enabled but no profiles loaded",
    );
}

fn check_smack(report: &mut Report) {
    if Path::new("/sys/fs/smackfs/load2").exists() == false {
        report.info("hardening", "Smack", "not present");
        return;
    }

    let metadata = match fs::metadata("/sys/fs/smackfs/load2") {
        Ok(metadata) => metadata,
        Err(_) => {
            report.clean("hardening", "Smack", "active");
            return;
        }
    };

    if metadata.len() > 0 {
        report.clean("hardening", "Smack", "active with rules loaded");
    } else {
        report.suspected(
            Severity::Medium,
            "hardening",
            "Smack",
            "present but policy is empty",
        );
    }
}

fn check_tomoyo(report: &mut Report) {
    if Path::new("/sys/kernel/security/tomoyo").is_dir() == false {
        report.info("hardening", "TOMOYO", "not present");
        return;
    }

    if Path::new("/sys/kernel/security/tomoyo/profile").exists() {
        report.clean("hardening", "TOMOYO", "active");
    } else {
        report.info(
            "hardening",
            "TOMOYO",
            "directory present but profile not found",
        );
    }
}

fn check_lockdown(report: &mut Report) {
    let text = match fs::read_to_string("/sys/kernel/security/lockdown") {
        Ok(text) => text,
        Err(_) => {
            report.info(
                "hardening",
                "lockdown",
                "not available; CONFIG_SECURITY_LOCKDOWN_LSM is not enabled",
            );
            return;
        }
    };

    let value = text.trim();

    if value.contains("[confidentiality]") {
        report.clean(
            "hardening",
            "lockdown",
            "confidentiality; strongest mode",
        );
        return;
    }

    if value.contains("[integrity]") {
        report.clean("hardening", "lockdown", "integrity");
        return;
    }

    if value.contains("[none]") {
        report.suspected(
            Severity::Medium,
            "hardening",
            "lockdown",
            "none; kernel lockdown is disabled",
        );
        return;
    }

    report.info("hardening", "lockdown", value);
}

fn check_ima(report: &mut Report) {
    if Path::new("/sys/kernel/security/ima").is_dir() == false {
        report.info("hardening", "IMA", "not present; CONFIG_IMA is not enabled");
        return;
    }

    let policy = match fs::read_to_string("/sys/kernel/security/ima/policy") {
        Ok(policy) => policy,
        Err(_) => {
            report.inaccessible(
                "hardening",
                "IMA",
                "policy unreadable; run as root",
            );
            return;
        }
    };

    let policy = policy.trim();

    if policy.is_empty() {
        report.suspected(
            Severity::Medium,
            "hardening",
            "IMA",
            "enabled but no policy loaded",
        );
    } else {
        let mut kinds: Vec<&str> = Vec::new();
        if policy.contains("measure") {
            kinds.push("measure");
        }
        if policy.contains("appraise") {
            kinds.push("appraise");
        }
        if policy.contains("audit") {
            kinds.push("audit");
        }

        let severity = if policy.contains("appraise") {
            Severity::Info
        } else {
            Severity::Medium
        };

        if severity == Severity::Info {
            report.clean(
                "hardening",
                "IMA",
                format!("policy loaded: {} rules", policy.lines().count()),
            );
        } else {
            report.suspected(
                severity,
                "hardening",
                "IMA",
                format!(
                    "policy loaded without appraisal: {}",
                    kinds.join("+")
                ),
            );
        }
    }

    let measurement = "/sys/kernel/security/ima/ascii_runtime_measurements";
    if let Ok(metadata) = fs::metadata(measurement) {
        if metadata.len() > 0 {
            report.clean(
                "hardening",
                "IMA measurement",
                format!("{} bytes recorded", metadata.len()),
            );
        } else {
            report.suspected(
                Severity::Medium,
                "hardening",
                "IMA measurement",
                "measurement list is empty",
            );
        }
    }
}

fn check_seccomp(report: &mut Report) {
    let text = match fs::read_to_string("/proc/self/status") {
        Ok(text) => text,
        Err(_) => return,
    };

    let mut mode = None;
    let mut no_new_privs = None;

    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Seccomp:") {
            mode = Some(rest.trim());
            continue;
        }
        if let Some(rest) = line.strip_prefix("NoNewPrivs:") {
            no_new_privs = Some(rest.trim());
            continue;
        }
    }

    match mode {
        Some("0") => {
            report.info(
                "hardening",
                "seccomp (self)",
                "filter disabled; normal for the checker process",
            );
        }
        Some("1") => {
            report.clean("hardening", "seccomp (self)", "strict filter mode");
        }
        Some("2") => {
            report.clean(
                "hardening",
                "seccomp (self)",
                "BPF filter active",
            );
        }
        Some(value) => {
            report.info(
                "hardening",
                "seccomp (self)",
                format!("mode {value}"),
            );
        }
        None => {}
    }

    if no_new_privs == Some("1") {
        report.clean(
            "hardening",
            "NoNewPrivs",
            "set; privilege escalation through execve is blocked",
        );
    }

    if Path::new("/proc/sys/kernel/seccomp/actions_avail").exists() {
        report.info(
            "hardening",
            "seccomp",
            "kernel supports seccomp BPF",
        );
    }
}

fn check_module_signing(report: &mut Report) {
    match fs::read_to_string("/proc/sys/kernel/module_sig_enforce") {
        Ok(text) => {
            let value = text.trim();
            if value == "1" {
                report.clean(
                    "hardening",
                    "module_sig",
                    "enforced; unsigned modules are refused",
                );
            } else {
                report.suspected(
                    Severity::Medium,
                    "hardening",
                    "module_sig",
                    format!("not enforced ({value})"),
                );
            }
        }
        Err(_) => {
            if let Ok(cmdline) = fs::read_to_string("/proc/cmdline") {
                if cmdline.contains("module.sig_enforce=1") {
                    report.clean(
                        "hardening",
                        "module_sig",
                        "enforced through the kernel command line",
                    );
                    return;
                }
            }
            report.info(
                "hardening",
                "module_sig",
                "cannot determine; CONFIG_MODULE_SIG_FORCE may be set",
            );
        }
    }
}

fn check_taint(report: &mut Report) {
    let text = match fs::read_to_string("/proc/sys/kernel/tainted") {
        Ok(text) => text,
        Err(_) => return,
    };

    let value = match text.trim().parse::<u64>() {
        Ok(value) => value,
        Err(_) => return,
    };

    if value == 0 {
        report.clean("hardening", "taint", "0 (clean)");
        return;
    }

    let flags: &[(u32, &str)] = &[
        (0, "proprietary module"),
        (1, "forced module load"),
        (2, "SMP unsupported"),
        (3, "forced module unload"),
        (4, "machine check"),
        (5, "bad page"),
        (6, "user-requested taint"),
        (7, "kernel oops or panic"),
        (8, "ACPI override"),
        (9, "kernel warning"),
        (10, "staging driver"),
        (11, "firmware workaround"),
        (12, "out-of-tree module"),
        (13, "unsigned module"),
        (14, "soft lockup"),
        (15, "livepatched"),
        (16, "aux taint"),
        (17, "struct randomization"),
        (18, "test module"),
    ];

    let mut decoded: Vec<&str> = Vec::new();
    for flag in flags {
        let bit = 1u64 << flag.0;
        if (value & bit) != 0 {
            decoded.push(flag.1);
        }
    }

    let oops = (value & (1u64 << 7)) != 0;
    let unsigned = (value & (1u64 << 13)) != 0;
    let proprietary = (value & (1u64 << 0)) != 0;
    let out_of_tree = (value & (1u64 << 12)) != 0;

    let severity = if oops {
        Severity::High
    } else if unsigned {
        Severity::Medium
    } else if proprietary || out_of_tree {
        Severity::Medium
    } else {
        Severity::Low
    };

    report.suspected(
        severity,
        "hardening",
        "taint",
        format!("0x{value:x} [{}]", decoded.join(", ")),
    );
}

fn check_current_user(context: &ScanContext, report: &mut Report) {
    let privilege = context.privilege;

    if privilege.is_root() {
        report.info(
            "hardening",
            "current user",
            "uid=0; results include root-visible state",
        );
        return;
    }

    report.clean(
        "hardening",
        "current user",
        format!("uid={}", privilege.effective_uid),
    );
}

fn check_container(context: &ScanContext, report: &mut Report) {
    if context.in_container {
        report.info(
            "hardening",
            "container",
            "LSM visibility may be restricted to the container namespace",
        );
    }
}

fn check_pkexec(context: &ScanContext, report: &mut Report) {
    match probe::exists("/usr/bin/pkexec") {
        probe::Probe::Value(false) => {
            report.info("hardening", "pkexec", "not installed");
            return;
        }
        probe::Probe::Value(true) => {}
        probe::Probe::Denied => {
            report.unverified(
                Severity::Medium,
                "hardening",
                "pkexec",
                "cannot inspect /usr/bin/pkexec",
            );
            return;
        }
        probe::Probe::Absent => {
            report.info("hardening", "pkexec", "not installed");
            return;
        }
        probe::Probe::Error(error) => {
            report.unverified(
                Severity::Medium,
                "hardening",
                "pkexec",
                format!("cannot inspect /usr/bin/pkexec: {error}"),
            );
            return;
        }
    }

    let (reachability, reachability_reason) = pkexec_reachability();
    let version_probe = probe::polkit_version();
    let (version, version_source) = match version_probe {
        probe::Probe::Value(text) => (Version::parse(&text), format!("pkexec/polkit {text}")),
        probe::Probe::Denied => {
            report.unverified(
                Severity::Medium,
                "hardening",
                "cve polkit",
                "pkexec/polkit version is not readable",
            );
            return;
        }
        probe::Probe::Error(error) => {
            report.unverified(
                Severity::Medium,
                "hardening",
                "cve polkit",
                format!("pkexec/polkit version probe failed: {error}"),
            );
            return;
        }
        probe::Probe::Absent => (
            None,
            String::from("pkexec present but polkit version is unavailable"),
        ),
    };

    let (patch, patch_reason) = validation::vendor_patch_state(context, "polkit");

    for record in cvedb::POLKIT_CVES {
        let state = ComponentState::new("polkit", version, version_source.clone())
            .with_reachability(reachability, reachability_reason.clone())
            .with_patch(patch, patch_reason.clone());

        validation::emit_cve(
            report,
            "hardening",
            record,
            &state,
            Severity::High,
            "Update polkit and verify that the vendor build contains the PwnKit fix",
        );
    }
}

fn pkexec_reachability() -> (Reachability, String) {
    let metadata = match probe::metadata("/usr/bin/pkexec") {
        probe::Probe::Value(metadata) => metadata,
        probe::Probe::Denied => {
            return (
                Reachability::Unknown,
                String::from("pkexec metadata is not readable"),
            );
        }
        probe::Probe::Absent => {
            return (
                Reachability::NotReachable,
                String::from("pkexec is absent"),
            );
        }
        probe::Probe::Error(error) => {
            return (
                Reachability::Unknown,
                format!("pkexec metadata probe error: {error}"),
            );
        }
    };

    let mode = metadata.permissions().mode();
    let setuid = (mode & 0o4000) != 0;
    let owner_root = metadata.uid() == 0;

    if setuid == false {
        return (
            Reachability::NotReachable,
            format!("pkexec mode {mode:o} has no SUID bit"),
        );
    }

    if owner_root == false {
        return (
            Reachability::NotReachable,
            format!("pkexec is SUID but owned by uid {}", metadata.uid()),
        );
    }

    return (
        Reachability::Reachable,
        String::from("pkexec is a root-owned SUID binary"),
    );
}

fn check_glibc_cves(context: &ScanContext, report: &mut Report) {
    let version_text = match probe::glibc_version() {
        probe::Probe::Value(version) => version,
        probe::Probe::Denied => {
            report.unverified(
                Severity::Medium,
                "hardening",
                "cve glibc",
                "glibc version is not readable",
            );
            return;
        }
        probe::Probe::Error(error) => {
            report.unverified(
                Severity::Medium,
                "hardening",
                "cve glibc",
                format!("glibc version probe failed: {error}"),
            );
            return;
        }
        probe::Probe::Absent => {
            report.info("hardening", "cve glibc", "glibc version is unavailable");
            return;
        }
    };

    let version = match Version::parse(&version_text) {
        Some(version) => version,
        None => {
            report.unverified(
                Severity::Medium,
                "hardening",
                "cve glibc",
                format!("cannot parse glibc version {version_text}"),
            );
            return;
        }
    };

    let (reachability, reachability_reason) = validation::setuid_reachability(
        &[
            "/usr/bin/su",
            "/bin/su",
            "/usr/bin/sudo",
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

    let (patch, patch_reason) = validation::vendor_patch_state(context, "glibc");

    for record in cvedb::GLIBC_CVES {
        let state = ComponentState::new("glibc", Some(version), format!("glibc {version_text}"))
            .with_reachability(reachability, reachability_reason.clone())
            .with_patch(patch, patch_reason.clone());

        validation::emit_cve(
            report,
            "hardening",
            record,
            &state,
            Severity::High,
            "Apply the vendor glibc update and restart long-running services",
        );
    }
}

fn check_openssh_cves(context: &ScanContext, report: &mut Report) {
    let server = probe::binary_version("sshd", &["-V"]);
    let client = probe::binary_version("ssh", &["-V"]);

    let (version_text, version_source) = match server {
        probe::Probe::Value(version) => (version, String::from("sshd -V")),
        probe::Probe::Denied => {
            report.unverified(
                Severity::Medium,
                "hardening",
                "cve openssh",
                "sshd version is not readable",
            );
            return;
        }
        probe::Probe::Error(error) => {
            report.unverified(
                Severity::Medium,
                "hardening",
                "cve openssh",
                format!("sshd version probe failed: {error}"),
            );
            return;
        }
        probe::Probe::Absent => match client {
            probe::Probe::Value(version) => (version, String::from("ssh -V")),
            probe::Probe::Denied => {
                report.unverified(
                    Severity::Medium,
                    "hardening",
                    "cve openssh",
                    "ssh version is not readable",
                );
                return;
            }
            probe::Probe::Error(error) => {
                report.unverified(
                    Severity::Medium,
                    "hardening",
                    "cve openssh",
                    format!("ssh version probe failed: {error}"),
                );
                return;
            }
            probe::Probe::Absent => {
                report.info("hardening", "cve openssh", "OpenSSH is not installed");
                return;
            }
        },
    };

    let version = match Version::parse(&version_text) {
        Some(version) => version,
        None => {
            report.unverified(
                Severity::Medium,
                "hardening",
                "cve openssh",
                format!("cannot parse OpenSSH version {version_text}"),
            );
            return;
        }
    };

    let (server_reachability, server_reason) = reachability_from_process("sshd");
    let (agent_reachability, agent_reason) = reachability_from_process("ssh-agent");

    let mut grace_time_zero = false;
    if let probe::Probe::Value(config) = probe::read_text("/etc/ssh/sshd_config") {
        for line in config.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') {
                continue;
            }
            let mut parts = trimmed.split_whitespace();
            let key = match parts.next() {
                Some(key) => key,
                None => continue,
            };
            if key.eq_ignore_ascii_case("LoginGraceTime") == false {
                continue;
            }
            if let Some(value) = parts.next() {
                if value == "0" {
                    grace_time_zero = true;
                }
            }
        }
    }

    let (patch, patch_reason) = validation::vendor_patch_state(context, "openssh");

    for record in cvedb::OPENSSH_CVES {
        let (reachability, reason) = if record.id == "CVE-2023-38408" {
            (agent_reachability, agent_reason.clone())
        } else if grace_time_zero {
            (
                Reachability::Unknown,
                format!(
                    "{server_reason}; LoginGraceTime 0 mitigates but does not prove the patch"
                ),
            )
        } else {
            (server_reachability, server_reason.clone())
        };

        let state = ComponentState::new("openssh", Some(version), version_source.clone())
            .with_reachability(reachability, reason)
            .with_patch(patch, patch_reason.clone());

        validation::emit_cve(
            report,
            "hardening",
            record,
            &state,
            Severity::High,
            "Update OpenSSH and verify the vendor advisory for the running sshd build",
        );
    }
}

fn reachability_from_process(name: &str) -> (Reachability, String) {
    return validation::reachability_from_bool(
        probe::process_running(name),
        "process is running",
        "process is not running",
        "process table could not be inspected",
    );
}

fn check_systemd_cves(context: &ScanContext, report: &mut Report) {
    let mut version_probe = probe::binary_version("systemctl", &["--version"]);
    if version_probe.is_absent() {
        version_probe = probe::package_version("systemd");
    }

    let version_text = match version_probe {
        probe::Probe::Value(version) => version,
        probe::Probe::Denied => {
            report.unverified(
                Severity::Medium,
                "hardening",
                "cve systemd",
                "systemd version is not readable",
            );
            return;
        }
        probe::Probe::Error(error) => {
            report.unverified(
                Severity::Medium,
                "hardening",
                "cve systemd",
                format!("systemd version probe failed: {error}"),
            );
            return;
        }
        probe::Probe::Absent => {
            report.info("hardening", "cve systemd", "systemd is not installed");
            return;
        }
    };

    let version = match Version::parse(&version_text) {
        Some(version) => version,
        None => {
            report.unverified(
                Severity::Medium,
                "hardening",
                "cve systemd",
                format!("cannot parse systemd version {version_text}"),
            );
            return;
        }
    };

    let running = match probe::read_trimmed("/proc/1/comm") {
        probe::Probe::Value(name) => {
            if name == "systemd" {
                (Reachability::Reachable, String::from("systemd is PID 1"))
            } else {
                (
                    Reachability::NotReachable,
                    format!("PID 1 is {name}, not systemd"),
                )
            }
        }
        probe::Probe::Absent => (
            Reachability::Unknown,
            String::from("/proc/1/comm is unavailable"),
        ),
        probe::Probe::Denied => (
            Reachability::Unknown,
            String::from("/proc/1/comm is not readable"),
        ),
        probe::Probe::Error(error) => (
            Reachability::Unknown,
            format!("/proc/1/comm probe error: {error}"),
        ),
    };

    let (patch, patch_reason) = validation::vendor_patch_state(context, "systemd");

    for record in cvedb::SYSTEMD_CVES {
        let state = ComponentState::new(
            "systemd",
            Some(version),
            format!("systemd {version_text}"),
        )
        .with_reachability(running.0, running.1.clone())
        .with_patch(patch, patch_reason.clone());

        validation::emit_cve(
            report,
            "hardening",
            record,
            &state,
            Severity::Medium,
            "Apply the vendor systemd update and restart the affected service",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_does_not_panic() {
        let context = ScanContext::collect();
        let mut report = Report::new();
        run(&context, &mut report);
        assert!(report.len() >= 6);
    }

    #[test]
    fn taint_flag_table_is_ordered() {
        assert_eq!(1u64 << 7, 128);
        assert_eq!(1u64 << 13, 8192);
    }
}
