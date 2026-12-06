use std::collections::HashMap;
use std::fs;

use crate::cve::Version;
use crate::engine::{Check, ScanContext};
use crate::probe;
use crate::report::{Report, Severity};
use crate::validation::{self, ComponentState, Reachability};

use super::cvedb;

pub struct MountsCheck;

impl Check for MountsCheck {
    fn name(&self) -> &'static str {
        return "mounts";
    }

    fn run(&self, context: &ScanContext, report: &mut Report) {
        run(context, report);
    }
}

#[derive(Debug, Clone)]
struct Mount {
    device: String,
    path: String,
    fstype: String,
    options: Vec<String>,
}

impl Mount {
    fn has(&self, option: &str) -> bool {
        for current in &self.options {
            if current == option {
                return true;
            }
        }
        return false;
    }

    fn value(&self, key: &str) -> Option<&str> {
        let prefix = format!("{key}=");
        for current in &self.options {
            if let Some(value) = current.strip_prefix(&prefix) {
                return Some(value);
            }
        }
        return None;
    }
}

struct PathPolicy {
    path: &'static str,
    required: &'static [&'static str],
    severity: Severity,
    reason: &'static str,
}

const PATH_POLICIES: &[PathPolicy] = &[
    PathPolicy {
        path: "/tmp",
        required: &["nosuid", "nodev", "noexec"],
        severity: Severity::High,
        reason: "world-writable; missing nosuid or noexec enables SUID staging and payload execution",
    },
    PathPolicy {
        path: "/var/tmp",
        required: &["nosuid", "nodev", "noexec"],
        severity: Severity::High,
        reason: "world-writable and persistent across reboot",
    },
    PathPolicy {
        path: "/dev/shm",
        required: &["nosuid", "nodev"],
        severity: Severity::Medium,
        reason: "shared memory; noexec is not required for JIT compatibility",
    },
    PathPolicy {
        path: "/run",
        required: &["nosuid", "nodev"],
        severity: Severity::Medium,
        reason: "volatile runtime state",
    },
    PathPolicy {
        path: "/run/lock",
        required: &["nosuid", "nodev", "noexec"],
        severity: Severity::Medium,
        reason: "user-writable lock directory",
    },
    PathPolicy {
        path: "/run/shm",
        required: &["nosuid", "nodev", "noexec"],
        severity: Severity::Medium,
        reason: "legacy alias for /dev/shm",
    },
    PathPolicy {
        path: "/boot",
        required: &["nosuid", "nodev"],
        severity: Severity::Medium,
        reason: "kernel and initramfs should never be SUID-executable from here",
    },
    PathPolicy {
        path: "/boot/efi",
        required: &["nosuid", "nodev", "noexec"],
        severity: Severity::Medium,
        reason: "EFI System Partition",
    },
    PathPolicy {
        path: "/efi",
        required: &["nosuid", "nodev", "noexec"],
        severity: Severity::Medium,
        reason: "EFI System Partition at an alternate path",
    },
    PathPolicy {
        path: "/home",
        required: &["nosuid"],
        severity: Severity::Medium,
        reason: "user-writable; nosuid blocks user-planted SUID binaries",
    },
    PathPolicy {
        path: "/var",
        required: &["nosuid"],
        severity: Severity::Low,
        reason: "daemon-writable; nosuid recommended",
    },
    PathPolicy {
        path: "/srv",
        required: &["nosuid", "nodev", "noexec"],
        severity: Severity::Medium,
        reason: "service data often writable by daemons",
    },
];

const PSEUDO_FILESYSTEMS: &[&str] = &[
    "proc",
    "sysfs",
    "cgroup",
    "cgroup2",
    "devpts",
    "mqueue",
    "fusectl",
    "bpf",
    "securityfs",
    "tracefs",
    "debugfs",
    "configfs",
    "pstore",
    "hugetlbfs",
    "autofs",
    "binfmt_misc",
];

const PSEUDO_REQUIRED: &[&str] = &["nosuid", "nodev", "noexec"];

pub fn run(context: &ScanContext, report: &mut Report) {
    if context.in_container {
        report.info(
            "mounts",
            "container",
            "mount table reflects the container namespace",
        );
    }

    let mounts = match parse_mounts() {
        Some(mounts) => mounts,
        None => {
            report.inaccessible("mounts", "/proc/mounts", "unreadable");
            return;
        }
    };

    check_path_policies(&mounts, report);
    check_pseudo_filesystems(&mounts, report);
    check_proc_hardening(&mounts, report);
    check_duplicates(&mounts, report);
    check_overlay_root(&mounts, report);
    check_overlay_cve(context, &mounts, report);
    check_util_linux_cves(context, report);
}

fn check_overlay_cve(context: &ScanContext, mounts: &[Mount], report: &mut Report) {
    let identity = match &context.kernel {
        Some(identity) => identity,
        None => {
            report.unverified(
                Severity::Medium,
                "mounts",
                "cve overlayfs",
                "kernel identity is unavailable; overlayfs CVE cannot be matched",
            );
            return;
        }
    };

    let version = match Version::parse(&identity.release) {
        Some(version) => version,
        None => {
            report.unverified(
                Severity::Medium,
                "mounts",
                "cve overlayfs",
                format!(
                    "cannot parse kernel release {}; overlayfs CVE cannot be matched",
                    identity.release
                ),
            );
            return;
        }
    };

    let cve = match cvedb::kernel_cve("CVE-2023-0386") {
        Some(cve) => cve,
        None => return,
    };

    let (mut reachability, mut reason) = validation::evaluate_gate(cve.gate);

    if reachability != Reachability::NotReachable {
        let config = probe::kernel_config(&identity.release);
        match probe::config_enabled(&config, "CONFIG_OVERLAY_FS") {
            Some(false) => {
                reachability = Reachability::NotReachable;
                reason = String::from("CONFIG_OVERLAY_FS is not compiled into this kernel");
            }
            Some(true) => {
                reason = format!("{reason}; CONFIG_OVERLAY_FS is compiled in");
            }
            None => {
                reachability = Reachability::Unknown;
                reason = format!("{reason}; CONFIG_OVERLAY_FS state is unknown");
            }
        }
    }

    if reachability != Reachability::NotReachable {
        let mut mounted = probe::mount_present("overlay").value().unwrap_or(false);
        if mounted == false {
            for mount in mounts {
                if mount.fstype == "overlay" {
                    mounted = true;
                    break;
                }
            }
        }

        if mounted {
            reason = format!("{reason}; overlayfs is currently mounted");
        } else {
            reason = format!(
                "{reason}; overlayfs is not mounted now but can be mounted in a user namespace"
            );
        }
    }

    let (patch, patch_reason) = validation::vendor_patch_state(context, "linux-kernel");
    let poc = validation::poc_for_gate(cve.gate);
    cvedb::emit_kernel_cve(
        report,
        "mounts",
        cve,
        version,
        format!("uname release {}", identity.release),
        reachability,
        reason,
        patch,
        patch_reason,
        &poc,
        "Apply the vendor kernel update and restrict unprivileged user namespaces",
    );
}

fn check_util_linux_cves(context: &ScanContext, report: &mut Report) {
    let binary = probe::binary_version("mount", &["--version"]);
    let package = probe::package_version("util-linux");

    let (version_text, source) = match binary {
        probe::Probe::Value(version) => (Some(version), String::from("mount --version")),
        probe::Probe::Denied => {
            report.unverified(
                Severity::Medium,
                "mounts",
                "cve util-linux",
                "mount --version is not readable",
            );
            return;
        }
        probe::Probe::Error(error) => {
            report.unverified(
                Severity::Medium,
                "mounts",
                "cve util-linux",
                format!("mount --version probe failed: {error}"),
            );
            return;
        }
        probe::Probe::Absent => match package {
            probe::Probe::Value(version) => (Some(version), String::from("package util-linux")),
            probe::Probe::Denied => {
                report.unverified(
                    Severity::Medium,
                    "mounts",
                    "cve util-linux",
                    "util-linux package version is not readable",
                );
                return;
            }
            probe::Probe::Error(error) => {
                report.unverified(
                    Severity::Medium,
                    "mounts",
                    "cve util-linux",
                    format!("util-linux package probe failed: {error}"),
                );
                return;
            }
            probe::Probe::Absent => {
                report.info("mounts", "cve util-linux", "util-linux is not installed");
                return;
            }
        },
    };

    let version = match version_text.as_deref().and_then(Version::parse) {
        Some(version) => version,
        None => {
            report.unverified(
                Severity::Medium,
                "mounts",
                "cve util-linux",
                "cannot parse util-linux version",
            );
            return;
        }
    };

    let (reachability, reachability_reason) = validation::setuid_reachability(
        &[
            "/bin/mount",
            "/usr/bin/mount",
            "/bin/umount",
            "/usr/bin/umount",
        ],
        "libmount caller",
    );

    let (patch, patch_reason) = validation::vendor_patch_state(context, "util-linux");

    for record in cvedb::UTIL_LINUX_CVES {
        let state = ComponentState::new("util-linux", Some(version), source.clone())
            .with_reachability(reachability, reachability_reason.clone())
            .with_patch(patch, patch_reason.clone());

        validation::emit_cve(
            report,
            "mounts",
            record,
            &state,
            Severity::High,
            "Apply the util-linux update from the vendor",
        );
    }
}

fn check_path_policies(mounts: &[Mount], report: &mut Report) {
    for policy in PATH_POLICIES {
        let found = mounts.iter().find(|mount| mount.path == policy.path);

        match found {
            Some(mount) => {
                let missing = missing_options(&mount.options, policy.required);
                if missing.is_empty() {
                    report.clean(
                        "mounts",
                        policy.path,
                        format!("{}; {}", mount.options.join(","), policy.reason),
                    );
                } else {
                    report.suspected(
                        policy.severity,
                        "mounts",
                        policy.path,
                        format!("missing {}; {}", missing.join(","), policy.reason),
                    );
                }
            }
            None => {
                if is_world_writable_path(policy.path) {
                    report_uninherited_policy(policy, mounts, report);
                } else {
                    report.info(
                        "mounts",
                        policy.path,
                        "not a separate mount; inherits parent",
                    );
                }
            }
        }
    }
}

fn report_uninherited_policy(
    policy: &PathPolicy,
    mounts: &[Mount],
    report: &mut Report,
) {
    let root = mounts.iter().find(|mount| mount.path == "/");

    let root_hardened = match root {
        Some(mount) => {
            let missing = missing_options(&mount.options, policy.required);
            missing.is_empty()
        }
        None => false,
    };

    if root_hardened {
        report.clean(
            "mounts",
            policy.path,
            format!(
                "not a separate mount; inherits {} from /",
                policy.required.join(",")
            ),
        );
        return;
    }

    report.suspected(
        Severity::Medium,
        "mounts",
        policy.path,
        format!(
            "not a separate mount and / does not provide {}; {}",
            policy.required.join(","),
            policy.reason
        ),
    );
}

fn is_world_writable_path(path: &str) -> bool {
    match path {
        "/tmp" => return true,
        "/var/tmp" => return true,
        "/dev/shm" => return true,
        "/run" => return true,
        "/run/lock" => return true,
        "/run/shm" => return true,
        _ => return false,
    }
}

fn check_pseudo_filesystems(mounts: &[Mount], report: &mut Report) {
    let mut clean_count = 0usize;
    let mut problems: Vec<String> = Vec::new();

    for mount in mounts {
        let mut is_pseudo = false;
        for fstype in PSEUDO_FILESYSTEMS {
            if mount.fstype == *fstype {
                is_pseudo = true;
                break;
            }
        }

        if is_pseudo == false {
            continue;
        }

        let missing = missing_options(&mount.options, PSEUDO_REQUIRED);
        if missing.is_empty() {
            clean_count += 1;
            continue;
        }

        problems.push(format!(
            "{} at {} missing {}",
            mount.fstype,
            mount.path,
            missing.join(",")
        ));
    }

    for problem in &problems {
        report.suspected(
            Severity::Medium,
            "mounts",
            "pseudo_fs",
            problem.clone(),
        );
    }

    if clean_count > 0 {
        report.clean(
            "mounts",
            "pseudo_fs",
            format!("{clean_count} pseudo-filesystem mounts properly hardened"),
        );
    }

    if clean_count == 0 && problems.is_empty() {
        report.info(
            "mounts",
            "pseudo_fs",
            "no pseudo-filesystem mounts detected",
        );
    }
}

fn check_proc_hardening(mounts: &[Mount], report: &mut Report) {
    let proc_mount = match mounts.iter().find(|mount| mount.path == "/proc") {
        Some(mount) => mount,
        None => {
            report.info("mounts", "/proc", "not found");
            return;
        }
    };

    if proc_mount.has("subset=pid") {
        report.clean(
            "mounts",
            "/proc_hidepid",
            "subset=pid provides process isolation",
        );
        return;
    }

    let value = proc_mount.value("hidepid");

    match value {
        Some("0") => {
            report.suspected(
                Severity::Medium,
                "mounts",
                "/proc_hidepid",
                "hidepid=0 exposes every process to every user",
            );
        }
        Some("1") => {
            report.clean("mounts", "/proc_hidepid", "hidepid=1 partial isolation");
        }
        Some("2") => {
            report.clean("mounts", "/proc_hidepid", "hidepid=2 strong isolation");
        }
        Some("3") => {
            report.clean("mounts", "/proc_hidepid", "hidepid=3 strong isolation");
        }
        Some("4") => {
            report.clean("mounts", "/proc_hidepid", "hidepid=4 strong isolation");
        }
        Some(other) => {
            report.info(
                "mounts",
                "/proc_hidepid",
                format!("hidepid={other} is not recognized"),
            );
        }
        None => {
            report.suspected(
                Severity::Medium,
                "mounts",
                "/proc_hidepid",
                "no hidepid or subset=pid; process enumeration is open to all users",
            );
        }
    }
}

fn check_duplicates(mounts: &[Mount], report: &mut Report) {
    let mut by_path: HashMap<&str, Vec<&Mount>> = HashMap::new();

    for mount in mounts {
        by_path.entry(mount.path.as_str()).or_default().push(mount);
    }

    let mut found = 0usize;

    for (path, list) in &by_path {
        if list.len() <= 1 {
            continue;
        }

        let mut devices: Vec<&str> = Vec::new();
        for mount in list {
            devices.push(mount.device.as_str());
        }

        report.suspected(
            Severity::Medium,
            "mounts",
            "duplicate",
            format!(
                "{} mounts at {}; devices: {}; later mounts shadow earlier ones",
                list.len(),
                path,
                devices.join(", ")
            ),
        );
        found += 1;
    }

    if found == 0 {
        report.clean("mounts", "duplicate", "no shadowed mount points");
    }
}

fn check_overlay_root(mounts: &[Mount], report: &mut Report) {
    let root = match mounts.iter().find(|mount| mount.path == "/") {
        Some(mount) => mount,
        None => return,
    };

    if root.fstype == "overlay" {
        report.info(
            "mounts",
            "overlayfs_root",
            "root is overlayfs; CVE-2023-0386 is relevant if unprivileged user namespaces are enabled",
        );
    }

    if root.fstype == "crypto" {
        report.clean("mounts", "encrypted_root", "root is on an encrypted filesystem");
        return;
    }
    if root.fstype == "dm-crypt" {
        report.clean("mounts", "encrypted_root", "root is on an encrypted filesystem");
        return;
    }
    if root.fstype == "fscrypt" {
        report.clean("mounts", "encrypted_root", "root is on an encrypted filesystem");
        return;
    }
}

fn parse_mounts() -> Option<Vec<Mount>> {
    let text = fs::read_to_string("/proc/mounts").ok()?;
    let mut mounts = Vec::new();

    for line in text.lines() {
        let mut parts = line.split_whitespace();

        let device = match parts.next() {
            Some(value) => value,
            None => continue,
        };
        let path = match parts.next() {
            Some(value) => value,
            None => continue,
        };
        let fstype = match parts.next() {
            Some(value) => value,
            None => continue,
        };
        let options_text = match parts.next() {
            Some(value) => value,
            None => continue,
        };

        let mut options = Vec::new();
        for option in options_text.split(',') {
            options.push(option.to_string());
        }

        mounts.push(Mount {
            device: device.to_string(),
            path: path.to_string(),
            fstype: fstype.to_string(),
            options,
        });
    }

    return Some(mounts);
}

fn missing_options<'a>(options: &[String], required: &[&'a str]) -> Vec<&'a str> {
    let mut missing: Vec<&'a str> = Vec::new();

    for requirement in required {
        let mut present = false;
        for option in options {
            if option == requirement {
                present = true;
                break;
            }
        }
        if present == false {
            missing.push(requirement);
        }
    }

    return missing;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(text: &str) -> Vec<String> {
        let mut result = Vec::new();
        for part in text.split(',') {
            result.push(part.to_string());
        }
        return result;
    }

    #[test]
    fn missing_options_detects_all_present() {
        let opts = options("rw,nosuid,nodev,noexec,relatime");
        let missing = missing_options(&opts, &["nosuid", "nodev", "noexec"]);
        assert!(missing.is_empty());
    }

    #[test]
    fn missing_options_detects_none_present() {
        let opts = options("rw,relatime");
        let missing = missing_options(&opts, &["nosuid", "nodev", "noexec"]);
        assert_eq!(missing, vec!["nosuid", "nodev", "noexec"]);
    }

    #[test]
    fn missing_options_detects_partial() {
        let opts = options("rw,nosuid");
        let missing = missing_options(&opts, &["nosuid", "nodev", "noexec"]);
        assert_eq!(missing, vec!["nodev", "noexec"]);
    }

    #[test]
    fn mount_option_lookup() {
        let mount = Mount {
            device: "tmpfs".to_string(),
            path: "/proc".to_string(),
            fstype: "proc".to_string(),
            options: options("rw,nosuid,nodev,noexec,hidepid=2"),
        };
        assert_eq!(mount.has("nosuid"), true);
        assert_eq!(mount.has("suid"), false);
        assert_eq!(mount.value("hidepid"), Some("2"));
        assert_eq!(mount.value("missing"), None);
    }

    #[test]
    fn world_writable_classification() {
        assert!(is_world_writable_path("/tmp"));
        assert!(is_world_writable_path("/var/tmp"));
        assert!(is_world_writable_path("/dev/shm"));
        assert!(!is_world_writable_path("/boot"));
        assert!(!is_world_writable_path("/home"));
    }

    #[test]
    fn parse_mounts_returns_entries() {
        let mounts = parse_mounts().expect("/proc/mounts should be readable");
        assert!(!mounts.is_empty());
    }

    #[test]
    fn run_does_not_panic() {
        let context = ScanContext::collect();
        let mut report = Report::new();
        run(&context, &mut report);
        assert!(report.len() > 0);
    }
}
