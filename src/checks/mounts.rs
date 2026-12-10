use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::cve::{PackageVersion, Version};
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
    id: u64,
    parent_id: u64,
    major_minor: String,
    root: String,
    path: String,
    mount_options: Vec<String>,
    optional_fields: Vec<String>,
    fstype: String,
    device: String,
    super_options: Vec<String>,
}

impl Mount {
    fn has(&self, option: &str) -> bool {
        self.mount_options.iter().any(|current| current == option)
    }

    fn value(&self, key: &str) -> Option<&str> {
        let prefix = format!("{key}=");
        self.mount_options
            .iter()
            .chain(self.super_options.iter())
            .find_map(|current| current.strip_prefix(&prefix))
    }
}

#[derive(Clone, Copy)]
struct OptionPolicy {
    option: &'static str,
    severity: Severity,
    reason: &'static str,
}

struct PathPolicy {
    path: &'static str,
    requirements: &'static [OptionPolicy],
}

const TMP_REQUIREMENTS: &[OptionPolicy] = &[
    OptionPolicy {
        option: "nosuid",
        severity: Severity::Medium,
        reason: "SUID/SGID bits are honored on this mount",
    },
    OptionPolicy {
        option: "nodev",
        severity: Severity::Low,
        reason: "device nodes are permitted on this mount",
    },
    OptionPolicy {
        option: "noexec",
        severity: Severity::Low,
        reason: "direct execution from this temporary filesystem is permitted",
    },
];

const VAR_TMP_REQUIREMENTS: &[OptionPolicy] = &[
    OptionPolicy {
        option: "nosuid",
        severity: Severity::Medium,
        reason: "SUID/SGID bits are honored on this persistent temporary mount",
    },
    OptionPolicy {
        option: "nodev",
        severity: Severity::Low,
        reason: "device nodes are permitted on this persistent temporary mount",
    },
    OptionPolicy {
        option: "noexec",
        severity: Severity::Low,
        reason: "direct execution from this persistent temporary filesystem is permitted",
    },
];

const SHARED_RUNTIME_REQUIREMENTS: &[OptionPolicy] = &[
    OptionPolicy {
        option: "nosuid",
        severity: Severity::Medium,
        reason: "SUID/SGID bits are honored on this shared runtime mount",
    },
    OptionPolicy {
        option: "nodev",
        severity: Severity::Low,
        reason: "device nodes are permitted on this shared runtime mount",
    },
];

const PRIVATE_DATA_REQUIREMENTS: &[OptionPolicy] = &[OptionPolicy {
    option: "nosuid",
    severity: Severity::Low,
    reason: "SUID/SGID execution is not disabled on this data mount",
}];

const PATH_POLICIES: &[PathPolicy] = &[
    PathPolicy {
        path: "/tmp",
        requirements: TMP_REQUIREMENTS,
    },
    PathPolicy {
        path: "/var/tmp",
        requirements: VAR_TMP_REQUIREMENTS,
    },
    PathPolicy {
        path: "/dev/shm",
        requirements: SHARED_RUNTIME_REQUIREMENTS,
    },
    PathPolicy {
        path: "/run",
        requirements: SHARED_RUNTIME_REQUIREMENTS,
    },
    PathPolicy {
        path: "/run/lock",
        requirements: SHARED_RUNTIME_REQUIREMENTS,
    },
    PathPolicy {
        path: "/run/shm",
        requirements: SHARED_RUNTIME_REQUIREMENTS,
    },
    PathPolicy {
        path: "/home",
        requirements: PRIVATE_DATA_REQUIREMENTS,
    },
    PathPolicy {
        path: "/var",
        requirements: PRIVATE_DATA_REQUIREMENTS,
    },
    PathPolicy {
        path: "/srv",
        requirements: PRIVATE_DATA_REQUIREMENTS,
    },
];

struct PseudoPolicy {
    fstype: &'static str,
    required: &'static [&'static str],
}

const PSEUDO_POLICIES: &[PseudoPolicy] = &[
    PseudoPolicy {
        fstype: "proc",
        required: &["nosuid", "nodev", "noexec"],
    },
    PseudoPolicy {
        fstype: "sysfs",
        required: &["nosuid", "nodev", "noexec"],
    },
    PseudoPolicy {
        fstype: "cgroup",
        required: &["nosuid", "nodev", "noexec"],
    },
    PseudoPolicy {
        fstype: "cgroup2",
        required: &["nosuid", "nodev", "noexec"],
    },
    PseudoPolicy {
        fstype: "devpts",
        required: &["nosuid", "noexec"],
    },
    PseudoPolicy {
        fstype: "mqueue",
        required: &["nosuid", "nodev", "noexec"],
    },
    PseudoPolicy {
        fstype: "fusectl",
        required: &["nosuid", "nodev", "noexec"],
    },
    PseudoPolicy {
        fstype: "bpf",
        required: &["nosuid", "nodev", "noexec"],
    },
    PseudoPolicy {
        fstype: "securityfs",
        required: &["nosuid", "nodev", "noexec"],
    },
    PseudoPolicy {
        fstype: "tracefs",
        required: &["nosuid", "nodev", "noexec"],
    },
    PseudoPolicy {
        fstype: "debugfs",
        required: &["nosuid", "nodev", "noexec"],
    },
    PseudoPolicy {
        fstype: "configfs",
        required: &["nosuid", "nodev", "noexec"],
    },
    PseudoPolicy {
        fstype: "pstore",
        required: &["nosuid", "nodev", "noexec"],
    },
    PseudoPolicy {
        fstype: "binfmt_misc",
        required: &["nosuid", "nodev", "noexec"],
    },
];

pub fn run(context: &ScanContext, report: &mut Report) {
    if context.in_container {
        report.info(
            "mounts",
            "container",
            "mount information describes the current process mount namespace",
        );
    }

    let (mounts, malformed_lines) = match parse_mounts() {
        Some((mounts, malformed_lines)) if !mounts.is_empty() => (mounts, malformed_lines),
        Some(_) => {
            report.unverified(
                Severity::Medium,
                "mounts",
                "/proc/self/mountinfo",
                "mount table was readable but contained no valid entries",
            );
            return;
        }
        None => {
            report.inaccessible(
                "mounts",
                "/proc/self/mountinfo",
                "cannot read mount information",
            );
            return;
        }
    };

    if malformed_lines > 0 {
        report.unverified(
            Severity::Low,
            "mounts",
            "/proc/self/mountinfo",
            format!(
                "{malformed_lines} malformed mount record(s) were skipped; related coverage may be incomplete"
            ),
        );
    }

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
                reason = String::from(
                    "CONFIG_OVERLAY_FS is not enabled in the inspected kernel configuration",
                );
            }
            Some(true) => {
                reason = format!("{reason}; CONFIG_OVERLAY_FS is enabled");
            }
            None => {
                reachability = Reachability::Unknown;
                reason = format!("{reason}; CONFIG_OVERLAY_FS state is unavailable");
            }
        }
    }

    if reachability != Reachability::NotReachable {
        let overlay_mounts = mounts
            .iter()
            .filter(|mount| mount.fstype == "overlay")
            .count();
        if overlay_mounts > 0 {
            reason = format!(
                "{reason}; {overlay_mounts} overlayfs mount(s) are visible in this namespace"
            );
        } else {
            reason = format!(
                "{reason}; overlayfs is not currently mounted in this namespace; this alone does not establish or exclude exploitability"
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
        "Apply the vendor kernel update and review unprivileged user-namespace policy",
    );
}

fn check_util_linux_cves(context: &ScanContext, report: &mut Report) {
    let package = probe::package_version("util-linux");
    let package_text = match package {
        probe::Probe::Value(version) => version,
        probe::Probe::Denied => {
            report.unverified(
                Severity::Medium,
                "mounts",
                "cve util-linux",
                "util-linux package metadata is not readable",
            );
            return;
        }
        probe::Probe::Error(error) => {
            report.unverified(
                Severity::Medium,
                "mounts",
                "cve util-linux",
                format!("util-linux package metadata probe failed: {error}"),
            );
            return;
        }
        probe::Probe::Absent => {
            report.info(
                "mounts",
                "cve util-linux",
                "util-linux package metadata is unavailable",
            );
            return;
        }
    };

    let upstream_text = match upstream_package_version(&package_text) {
        Some(version) => version,
        None => {
            report.unverified(
                Severity::Medium,
                "mounts",
                "cve util-linux",
                format!("cannot derive upstream version from package version {package_text}"),
            );
            return;
        }
    };

    let version = match Version::parse(&upstream_text) {
        Some(version) => version,
        None => {
            report.unverified(
                Severity::Medium,
                "mounts",
                "cve util-linux",
                format!("cannot parse util-linux upstream version {upstream_text}"),
            );
            return;
        }
    };

    let package_version = PackageVersion::parse(&package_text);
    let changelog = probe::package_changelog_any(&["util-linux", "mount"]);

    // CveRecord contains version ranges and references, but no per-record
    // reachability gate. For util-linux CVEs in this module, use the existing
    // privilege-context probe for the mount/umount caller binaries instead of
    // trying to read a nonexistent `record.gate` field.
    let (reachability, reachability_reason) = validation::setuid_reachability(
        &[
            "/bin/mount",
            "/usr/bin/mount",
            "/bin/umount",
            "/usr/bin/umount",
        ],
        "libmount caller",
    );

    for record in cvedb::UTIL_LINUX_CVES {
        let (patch, patch_reason) = validation::resolve_patch(
            context,
            "util-linux",
            record.id,
            package_version.clone(),
            &changelog,
        );

        let state = ComponentState::new(
            "util-linux",
            Some(version),
            format!("package {package_text}; upstream {upstream_text}"),
        )
        .with_reachability(reachability, reachability_reason.clone())
        .with_patch(patch, patch_reason)
        .with_package(
            package_version.clone(),
            format!("native package {package_text}"),
        )
        .with_context(context);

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

fn upstream_package_version(package_version: &str) -> Option<String> {
    let trimmed = package_version.trim();
    if trimmed.is_empty() {
        return None;
    }

    let without_epoch = match trimmed.rsplit_once(':') {
        Some((_, version)) => version,
        None => trimmed,
    };
    let upstream = match without_epoch.rsplit_once('-') {
        Some((version, _)) => version,
        None => without_epoch,
    };

    if upstream.is_empty() {
        return None;
    }

    return Some(upstream.to_string());
}

fn check_path_policies(mounts: &[Mount], report: &mut Report) {
    for policy in PATH_POLICIES {
        let requested_path = Path::new(policy.path);
        match fs::metadata(requested_path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                report.info(
                    "mounts",
                    policy.path,
                    "path does not exist; mount policy is not applicable",
                );
                continue;
            }
            Err(error) => {
                report.unverified(
                    Severity::Low,
                    "mounts",
                    policy.path,
                    format!("cannot inspect path metadata: {error}"),
                );
                continue;
            }
        }

        let effective_path = match fs::canonicalize(requested_path) {
            Ok(path) => path,
            Err(_) => requested_path.to_path_buf(),
        };
        let mount = match find_mount_for_path(mounts, &effective_path) {
            Some(mount) => mount,
            None => {
                report.unverified(
                    Severity::Low,
                    "mounts",
                    policy.path,
                    "no covering mount entry was found for the existing path",
                );
                continue;
            }
        };

        let mut missing: Vec<String> = Vec::new();
        let mut has_medium_issue = false;
        for requirement in policy.requirements {
            if mount.has(requirement.option) {
                continue;
            }

            if matches!(requirement.severity, Severity::Medium) {
                has_medium_issue = true;
            }
            missing.push(format!("{} ({})", requirement.option, requirement.reason));
        }
        let highest_severity = if has_medium_issue {
            Severity::Medium
        } else {
            Severity::Low
        };

        if missing.is_empty() {
            report.clean(
                "mounts",
                policy.path,
                format!(
                    "effective mount {} ({}) has required hardening options",
                    mount.path,
                    mount.mount_options.join(",")
                ),
            );
        } else {
            report.suspected(
                highest_severity,
                "mounts",
                policy.path,
                format!(
                    "effective mount {} lacks recommended controls: {}; policy deviation only, not proof of exploitability",
                    mount.path,
                    missing.join("; ")
                ),
            );
        }
    }
}

fn find_mount_for_path<'a>(mounts: &'a [Mount], path: &Path) -> Option<&'a Mount> {
    let mut candidates: Vec<&Mount> = Vec::new();
    let mut deepest = 0usize;

    for mount in mounts {
        let mount_path = Path::new(&mount.path);
        if !path.starts_with(mount_path) {
            continue;
        }

        let depth = mount_path.components().count();
        if candidates.is_empty() || depth > deepest {
            candidates.clear();
            candidates.push(mount);
            deepest = depth;
        } else if depth == deepest {
            candidates.push(mount);
        }
    }

    if candidates.is_empty() {
        return None;
    }

    // In a stacked mount, the visible mount is not the parent of another
    // mount at the same mount point (mountinfo parent IDs define the stack).
    for candidate in &candidates {
        let is_parent = candidates
            .iter()
            .any(|other| other.parent_id == candidate.id);
        if !is_parent {
            return Some(*candidate);
        }
    }

    return candidates.last().copied();
}

fn check_pseudo_filesystems(mounts: &[Mount], report: &mut Report) {
    for mount in mounts {
        let policy = match PSEUDO_POLICIES
            .iter()
            .find(|policy| policy.fstype == mount.fstype)
        {
            Some(policy) => policy,
            None => continue,
        };

        let missing = missing_options(&mount.mount_options, policy.required);
        if missing.is_empty() {
            report.clean(
                "mounts",
                format!("pseudo_fs:{}", mount.path),
                format!(
                    "{} mounted with {}",
                    mount.fstype,
                    mount.mount_options.join(",")
                ),
            );
        } else {
            report.suspected(
                Severity::Low,
                "mounts",
                format!("pseudo_fs:{}", mount.path),
                format!(
                    "{} mount is missing recommended options {}; review against the host and workload policy",
                    mount.fstype,
                    missing.join(",")
                ),
            );
        }
    }
}

fn check_proc_hardening(mounts: &[Mount], report: &mut Report) {
    let proc_mount = match find_mount_for_path(mounts, Path::new("/proc")) {
        Some(mount) if mount.path == "/proc" => mount,
        Some(mount) => {
            report.unverified(
                Severity::Low,
                "mounts",
                "/proc_hidepid",
                format!(
                    "/proc resolves through mount {}; dedicated proc mount not identified",
                    mount.path
                ),
            );
            return;
        }
        None => {
            report.unverified(
                Severity::Low,
                "mounts",
                "/proc_hidepid",
                "proc mount was not found",
            );
            return;
        }
    };

    match proc_mount.value("hidepid") {
        Some("0") | Some("off") => {
            report.suspected(
                Severity::Low,
                "mounts",
                "/proc_hidepid",
                "hidepid is disabled; process metadata is broadly visible, which may be acceptable for this host policy",
            );
        }
        Some("1") | Some("noaccess") => {
            report.clean(
                "mounts",
                "/proc_hidepid",
                "hidepid=1 restricts access to other users' process details",
            );
        }
        Some("2") | Some("invisible") => {
            report.clean(
                "mounts",
                "/proc_hidepid",
                "hidepid=2 hides other users' process directories",
            );
        }
        Some("4") | Some("ptraceable") => {
            report.clean(
                "mounts",
                "/proc_hidepid",
                "hidepid=4 limits process visibility to tasks the caller may ptrace",
            );
        }
        Some(other) => {
            report.unverified(
                Severity::Low,
                "mounts",
                "/proc_hidepid",
                format!("unrecognized hidepid value {other}"),
            );
        }
        None => {
            report.info(
                "mounts",
                "/proc_hidepid",
                "hidepid is not configured; this is the procfs default and is not independently a vulnerability",
            );
        }
    }
}

fn check_duplicates(mounts: &[Mount], report: &mut Report) {
    let mut by_path: BTreeMap<&str, Vec<&Mount>> = BTreeMap::new();
    for mount in mounts {
        by_path.entry(mount.path.as_str()).or_default().push(mount);
    }

    for (path, entries) in by_path {
        if entries.len() <= 1 {
            continue;
        }

        let mut descriptions: Vec<String> = Vec::new();
        for mount in entries {
            descriptions.push(format!(
                "id={} parent={} dev={} device={} type={} root={} mount_opts={} super_opts={} optional={}",
                mount.id,
                mount.parent_id,
                mount.major_minor,
                mount.device,
                mount.fstype,
                mount.root,
                mount.mount_options.join(","),
                mount.super_options.join(","),
                mount.optional_fields.join(",")
            ));
        }

        report.info(
            "mounts",
            "stacked_mount",
            format!(
                "{} mount entries share {}; stacked mounts can be intentional: {}",
                descriptions.len(),
                path,
                descriptions.join(" | ")
            ),
        );
    }
}

fn check_overlay_root(mounts: &[Mount], report: &mut Report) {
    let root = match find_mount_for_path(mounts, Path::new("/")) {
        Some(mount) if mount.path == "/" => mount,
        _ => return,
    };

    if root.fstype == "overlay" {
        report.info(
            "mounts",
            "overlayfs_root",
            "root filesystem uses overlayfs; kernel vulnerability assessment is performed separately",
        );
    }
}

fn parse_mounts() -> Option<(Vec<Mount>, usize)> {
    let text = fs::read_to_string("/proc/self/mountinfo").ok()?;
    let mut mounts = Vec::new();
    let mut malformed_lines = 0usize;

    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }

        match parse_mountinfo_line(line) {
            Some(mount) => mounts.push(mount),
            None => malformed_lines += 1,
        }
    }

    if mounts.is_empty() {
        return None;
    }

    return Some((mounts, malformed_lines));
}

fn parse_mountinfo_line(line: &str) -> Option<Mount> {
    let (left, right) = line.split_once(" - ")?;
    let left_parts: Vec<&str> = left.split_whitespace().collect();
    let right_parts: Vec<&str> = right.split_whitespace().collect();

    if left_parts.len() < 6 || right_parts.len() < 3 {
        return None;
    }

    let id = left_parts[0].parse::<u64>().ok()?;
    let parent_id = left_parts[1].parse::<u64>().ok()?;
    if !left_parts[2].contains(':') {
        return None;
    }

    let mount_options = split_options(left_parts[5]);
    let optional_fields = left_parts[6..]
        .iter()
        .map(|value| value.to_string())
        .collect();
    let super_options = split_options(right_parts[2]);

    return Some(Mount {
        id,
        parent_id,
        major_minor: left_parts[2].to_string(),
        root: decode_mount_field(left_parts[3]),
        path: decode_mount_field(left_parts[4]),
        mount_options,
        optional_fields,
        fstype: right_parts[0].to_string(),
        device: decode_mount_field(right_parts[1]),
        super_options,
    });
}

fn split_options(text: &str) -> Vec<String> {
    text.split(',').map(|value| value.to_string()).collect()
}

fn decode_mount_field(text: &str) -> String {
    text.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn missing_options<'a>(options: &[String], required: &[&'a str]) -> Vec<&'a str> {
    required
        .iter()
        .copied()
        .filter(|requirement| !options.iter().any(|option| option == requirement))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(text: &str) -> Vec<String> {
        split_options(text)
    }

    fn mount(path: &str, options_text: &str) -> Mount {
        Mount {
            id: 1,
            parent_id: 0,
            major_minor: "0:1".to_string(),
            root: "/".to_string(),
            path: path.to_string(),
            mount_options: options(options_text),
            optional_fields: Vec::new(),
            fstype: "tmpfs".to_string(),
            device: "tmpfs".to_string(),
            super_options: options("rw"),
        }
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
    fn mount_option_lookup_uses_per_mount_options() {
        let mount = Mount {
            device: "tmpfs".to_string(),
            path: "/proc".to_string(),
            mount_options: options("rw,nosuid,nodev,noexec,hidepid=2"),
            super_options: options("rw"),
            ..mount("/proc", "rw,nosuid,nodev,noexec,hidepid=2")
        };
        assert!(mount.has("nosuid"));
        assert!(!mount.has("suid"));
        assert_eq!(mount.value("hidepid"), Some("2"));
        assert_eq!(mount.value("missing"), None);
    }

    #[test]
    fn mountinfo_parser_handles_optional_fields_and_escaped_paths() {
        let line = "36 25 8:1 /root /mnt/my\\040disk rw,nosuid,nodev shared:7 master:2 - ext4 /dev/sda1 rw,errors=remount-ro";
        let parsed = parse_mountinfo_line(line).expect("valid mountinfo line");
        assert_eq!(parsed.id, 36);
        assert_eq!(parsed.parent_id, 25);
        assert_eq!(parsed.major_minor, "8:1");
        assert_eq!(parsed.root, "/root");
        assert_eq!(parsed.path, "/mnt/my disk");
        assert_eq!(parsed.fstype, "ext4");
        assert_eq!(parsed.device, "/dev/sda1");
        assert!(parsed.has("nosuid"));
        assert!(
            parsed
                .optional_fields
                .iter()
                .any(|value| value == "shared:7")
        );
    }

    #[test]
    fn mountinfo_parser_rejects_incomplete_lines() {
        assert!(parse_mountinfo_line("36 25 8:1 / /mnt rw,nosuid").is_none());
        assert!(parse_mountinfo_line("not-a-mountinfo-line").is_none());
    }

    #[test]
    fn mountinfo_field_decoding_handles_kernel_escapes() {
        assert_eq!(decode_mount_field("/mnt/a\\040b"), "/mnt/a b");
        assert_eq!(decode_mount_field("/mnt/a\\011b"), "/mnt/a\tb");
        assert_eq!(decode_mount_field("/mnt/a\\012b"), "/mnt/a\nb");
        assert_eq!(decode_mount_field("/mnt/a\\134b"), "/mnt/a\\b");
    }

    #[test]
    fn path_lookup_uses_the_most_specific_mount() {
        let mounts = vec![
            mount("/", "rw"),
            mount("/var", "rw,nosuid"),
            mount("/var/tmp", "rw,nosuid,nodev"),
        ];
        let found =
            find_mount_for_path(&mounts, Path::new("/var/tmp/cache")).expect("covering mount");
        assert_eq!(found.path, "/var/tmp");
    }

    #[test]
    fn path_lookup_does_not_match_sibling_prefixes() {
        let mounts = vec![mount("/", "rw"), mount("/tmp", "rw,nosuid")];
        let found =
            find_mount_for_path(&mounts, Path::new("/tmp2/file")).expect("root mount covers path");
        assert_eq!(found.path, "/");
    }

    #[test]
    fn debian_package_version_extracts_upstream_component() {
        assert_eq!(
            upstream_package_version("1:2.40.2-5+deb13u2").as_deref(),
            Some("2.40.2")
        );
        assert_eq!(
            upstream_package_version("2.39.3-1").as_deref(),
            Some("2.39.3")
        );
        assert_eq!(
            upstream_package_version("2.40.2").as_deref(),
            Some("2.40.2")
        );
        assert_eq!(upstream_package_version("").as_deref(), None);
    }

    #[test]
    fn proc_hidepid_values_are_not_confused_with_subset_pid() {
        let proc_mount = Mount {
            mount_options: options("rw,nosuid,nodev,noexec"),
            super_options: options("rw,hidepid=2,subset=pid"),
            ..mount("/proc", "rw,nosuid,nodev,noexec")
        };
        assert_eq!(proc_mount.value("hidepid"), Some("2"));
        assert_eq!(proc_mount.value("subset"), Some("pid"));
    }

    #[test]
    fn stacked_mount_lookup_selects_visible_top_mount() {
        let base = Mount {
            id: 10,
            parent_id: 1,
            ..mount("/mnt", "rw")
        };
        let top = Mount {
            id: 11,
            parent_id: 10,
            ..mount("/mnt", "rw,nosuid")
        };
        let mounts = vec![base.clone(), top.clone()];
        let found = find_mount_for_path(&mounts, Path::new("/mnt/file"))
            .expect("stacked mount covers path");
        assert_eq!(found.id, top.id);
    }

    #[test]
    fn parse_mounts_returns_entries() {
        let (mounts, malformed_lines) =
            parse_mounts().expect("/proc/self/mountinfo should be readable");
        assert!(!mounts.is_empty());
        assert!(mounts.iter().any(|mount| mount.path == "/"));
        assert_eq!(malformed_lines, 0);
    }

    #[test]
    fn run_does_not_panic() {
        let context = ScanContext::collect();
        let mut report = Report::new();
        run(&context, &mut report);
        assert!(report.len() > 0);
    }
}
