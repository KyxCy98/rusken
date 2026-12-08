use std::fs;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use crate::cve::Version;
use crate::engine::{Check, ScanContext};
use crate::probe;
use crate::report::{Report, Severity};
use crate::validation::{self, KernelGate, Verdict};

use super::cvedb;

pub struct DevCheck;

impl Check for DevCheck {
    fn name(&self) -> &'static str {
        return "dev";
    }

    fn run(&self, context: &ScanContext, report: &mut Report) {
        run(context, report);
    }
}

struct SensitiveDevice {
    path: &'static str,
    severity: Severity,
    reason: &'static str,
    must_be_absent: bool,
}

const SENSITIVE_DEVICES: &[SensitiveDevice] = &[
    SensitiveDevice {
        path: "/dev/mem",
        severity: Severity::Critical,
        reason: "physical memory access",
        must_be_absent: false,
    },
    SensitiveDevice {
        path: "/dev/kmem",
        severity: Severity::Critical,
        reason: "kernel virtual memory",
        must_be_absent: true,
    },
    SensitiveDevice {
        path: "/dev/port",
        severity: Severity::Critical,
        reason: "I/O port access",
        must_be_absent: false,
    },
    SensitiveDevice {
        path: "/dev/kcore",
        severity: Severity::Critical,
        reason: "kernel core image",
        must_be_absent: false,
    },
    SensitiveDevice {
        path: "/dev/kmsg",
        severity: Severity::Medium,
        reason: "kernel log disclosure",
        must_be_absent: false,
    },
    SensitiveDevice {
        path: "/dev/io",
        severity: Severity::Medium,
        reason: "legacy x86 I/O port",
        must_be_absent: false,
    },
    SensitiveDevice {
        path: "/dev/cpu_dma_latency",
        severity: Severity::Medium,
        reason: "CPU DMA latency control",
        must_be_absent: false,
    },
    SensitiveDevice {
        path: "/dev/hpet",
        severity: Severity::Medium,
        reason: "high precision event timer",
        must_be_absent: false,
    },
    SensitiveDevice {
        path: "/dev/rtc",
        severity: Severity::Low,
        reason: "real time clock timing side channel",
        must_be_absent: false,
    },
    SensitiveDevice {
        path: "/dev/nvram",
        severity: Severity::Medium,
        reason: "firmware NVRAM persistence",
        must_be_absent: false,
    },
    SensitiveDevice {
        path: "/dev/sgx_enclave",
        severity: Severity::Medium,
        reason: "SGX enclave attack surface",
        must_be_absent: false,
    },
    SensitiveDevice {
        path: "/dev/sgx_provision",
        severity: Severity::Medium,
        reason: "SGX provisioning key material",
        must_be_absent: false,
    },
    SensitiveDevice {
        path: "/dev/vhost-net",
        severity: Severity::Medium,
        reason: "vhost networking VM escape surface",
        must_be_absent: false,
    },
    SensitiveDevice {
        path: "/dev/vhost-vsock",
        severity: Severity::Medium,
        reason: "vhost vsock guest escape surface",
        must_be_absent: false,
    },
];

const SAFE_WORLD_WRITABLE: &[&str] = &[
    "null",
    "zero",
    "full",
    "random",
    "urandom",
    "tty",
    "ptmx",
];

const REQUIRED_NODES: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
    "/dev/ptmx",
    "/dev/console",
];

const REQUIRED_SYMLINKS: &[(&str, &str)] = &[
    ("/dev/fd", "/proc/self/fd"),
    ("/dev/stdin", "/proc/self/fd/0"),
    ("/dev/stdout", "/proc/self/fd/1"),
    ("/dev/stderr", "/proc/self/fd/2"),
];

pub fn run(context: &ScanContext, report: &mut Report) {
    if context.in_container {
        report.info(
            "dev",
            "container",
            "inside a container; /dev is filtered and some nodes are unavailable",
        );
    }

    check_sensitive_devices(report);
    check_required_nodes(report);
    check_required_symlinks(report);
    check_world_writable(report);
    check_suid_sgid(report);
    check_cpu_msr(report);
    check_device_classes(report);
    check_dev_mounts(report);
    check_dangling_symlinks(report);
    check_devmem_config(context, report);
    check_device_cves(context, report);
}

fn check_devmem_config(context: &ScanContext, report: &mut Report) {
    match probe::exists("/dev/mem") {
        probe::Probe::Value(false) => {
            report.clean("dev", "devmem_config", "/dev/mem is absent");
            return;
        }
        probe::Probe::Value(true) => {}
        probe::Probe::Denied => {
            report.unverified(
                Severity::Medium,
                "dev",
                "devmem_config",
                "cannot inspect /dev/mem presence",
            );
            return;
        }
        probe::Probe::Absent => {
            report.clean("dev", "devmem_config", "/dev/mem is absent");
            return;
        }
        probe::Probe::Error(error) => {
            report.unverified(
                Severity::Medium,
                "dev",
                "devmem_config",
                format!("cannot inspect /dev/mem presence: {error}"),
            );
            return;
        }
    }

    let identity = match &context.kernel {
        Some(identity) => identity,
        None => {
            report.unverified(
                Severity::Medium,
                "dev",
                "devmem_config",
                "/dev/mem exists but kernel identity is unavailable",
            );
            return;
        }
    };

    let config = probe::kernel_config(&identity.release);
    match probe::config_enabled(&config, "CONFIG_STRICT_DEVMEM") {
        Some(true) => {
            report.clean(
                "dev",
                "devmem_config",
                "CONFIG_STRICT_DEVMEM is enabled",
            );
        }
        Some(false) => {
            let world_accessible = match probe::file_mode("/dev/mem") {
                probe::Probe::Value(mode) => (mode & 0o007) != 0,
                _ => false,
            };

            if world_accessible {
                report.confirmed(
                    Severity::Critical,
                    "dev",
                    "devmem_config",
                    "CONFIG_STRICT_DEVMEM is disabled and /dev/mem is world-accessible",
                );
            } else {
                report.suspected(
                    Severity::High,
                    "dev",
                    "devmem_config",
                    "CONFIG_STRICT_DEVMEM is disabled; privileged /dev/mem access can map kernel memory",
                );
            }
        }
        None => {
            report.unverified(
                Severity::Medium,
                "dev",
                "devmem_config",
                "/dev/mem exists but CONFIG_STRICT_DEVMEM state is unknown",
            );
        }
    }
}

fn check_device_cves(context: &ScanContext, report: &mut Report) {
    let identity = match &context.kernel {
        Some(identity) => identity,
        None => {
            report.unverified(
                Severity::Medium,
                "dev",
                "cve",
                "kernel identity is unavailable; device-gated CVEs cannot be matched",
            );
            return;
        }
    };

    let version = match Version::parse(&identity.release) {
        Some(version) => version,
        None => {
            report.unverified(
                Severity::Medium,
                "dev",
                "cve",
                format!(
                    "cannot parse kernel release {}; device-gated CVEs cannot be matched",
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
        match cve.gate {
            KernelGate::Device(_) => {}
            _ => continue,
        }
        if cve.affects(version) == false {
            continue;
        }

        candidates += 1;

        let (reachability, reachability_reason) = validation::evaluate_gate(cve.gate);
        let poc = validation::poc_for_gate(cve.gate);
        let verdict = match cvedb::emit_kernel_cve(
            report,
            "dev",
            cve,
            version,
            format!("uname release {}", identity.release),
            reachability,
            reachability_reason,
            patch,
            patch_reason.clone(),
            &poc,
            "Remove or restrict the exposed device node and apply the vendor kernel update",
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
            "dev",
            "cve",
            "no device-gated kernel CVE matches this release",
        );
    } else if open == 0 {
        report.info(
            "dev",
            "cve",
            format!(
                "{candidates} device-gated version match(es) ruled out because the device surface is absent"
            ),
        );
    }
}

fn is_safe_world_writable(name: &str) -> bool {
    for safe in SAFE_WORLD_WRITABLE {
        if name == *safe {
            return true;
        }
    }
    return false;
}

fn check_sensitive_devices(report: &mut Report) {
    for device in SENSITIVE_DEVICES {
        check_one_device(device, report);
    }
}

fn check_one_device(device: &SensitiveDevice, report: &mut Report) {
    if let Ok(link_metadata) = fs::symlink_metadata(device.path) {
        if link_metadata.file_type().is_symlink() {
            if device.must_be_absent {
                report.confirmed(
                    Severity::High,
                    "dev",
                    device.path,
                    format!("symlink present; {}; should be removed", device.reason),
                );
                return;
            }

            let target = match fs::read_link(device.path) {
                Ok(target) => target.display().to_string(),
                Err(_) => String::from("?"),
            };
            report.suspected(
                Severity::Medium,
                "dev",
                device.path,
                format!("unexpected symlink to {target}; {}", device.reason),
            );
            return;
        }
    }

    let metadata = match fs::metadata(device.path) {
        Ok(metadata) => metadata,
        Err(_) => {
            if device.must_be_absent {
                report.clean("dev", device.path, "absent as expected");
            } else {
                report.info("dev", device.path, "absent");
            }
            return;
        }
    };

    if device.must_be_absent {
        report.confirmed(
            Severity::High,
            "dev",
            device.path,
            format!("present; {}; should be removed", device.reason),
        );
        return;
    }

    if metadata.file_type().is_char_device() == false {
        report.suspected(
            Severity::Medium,
            "dev",
            device.path,
            format!("not a character device; {}", device.reason),
        );
        return;
    }

    let mode = metadata.permissions().mode() & 0o777;
    let uid = metadata.uid();
    let world_accessible = (mode & 0o007) != 0;

    if uid == 0 && world_accessible == false {
        report.clean("dev", device.path, format!("mode {mode:o} uid {uid}"));
        return;
    }

    report.confirmed(
        device.severity,
        "dev",
        device.path,
        format!(
            "mode {mode:o} uid {uid}; expected root ownership and no world bits; {}",
            device.reason
        ),
    );
}

fn check_required_nodes(report: &mut Report) {
    let mut missing: Vec<&str> = Vec::new();

    for path in REQUIRED_NODES {
        if Path::new(path).exists() == false {
            missing.push(path);
        }
    }

    if missing.is_empty() {
        report.clean(
            "dev",
            "required",
            format!("all {} standard nodes present", REQUIRED_NODES.len()),
        );
        return;
    }

    report.confirmed(
        Severity::High,
        "dev",
        "required",
        format!("missing nodes: {}; the system may be broken", missing.join(", ")),
    );
}

fn check_required_symlinks(report: &mut Report) {
    for pair in REQUIRED_SYMLINKS {
        let link = pair.0;
        let expected = pair.1;

        let target = match fs::read_link(link) {
            Ok(target) => target,
            Err(_) => {
                report.info("dev", link, "absent");
                continue;
            }
        };

        let target_text = target.to_string_lossy();

        if target_text == expected {
            report.clean("dev", link, format!("-> {target_text}"));
            continue;
        }

        if target_text.starts_with(expected) {
            report.clean("dev", link, format!("-> {target_text}"));
            continue;
        }

        report.suspected(
            Severity::Medium,
            "dev",
            link,
            format!("-> {target_text}; expected {expected}; symlink hijack risk"),
        );
    }
}

fn check_world_writable(report: &mut Report) {
    let entries = match fs::read_dir("/dev") {
        Ok(entries) => entries,
        Err(_) => {
            report.inaccessible("dev", "world-writable", "/dev unreadable");
            return;
        }
    };

    let mut total = 0usize;
    let mut bad: Vec<(String, u32)> = Vec::new();

    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();

        if is_safe_world_writable(&name) {
            continue;
        }

        let metadata = match fs::symlink_metadata(entry.path()) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };

        if metadata.file_type().is_symlink() {
            continue;
        }

        let mode = metadata.permissions().mode() & 0o7777;

        // `/dev/shm` and `/dev/mqueue` are world-writable tmpfs directories
        // with the sticky bit (1777) by design. The sticky bit prevents one
        // user from removing another user's entries, so this is not a defect.
        if metadata.file_type().is_dir() && (mode & 0o1000) != 0 {
            continue;
        }

        total += 1;

        if (mode & 0o002) != 0 {
            bad.push((entry.path().display().to_string(), mode));
        }
    }

    if bad.is_empty() {
        report.clean(
            "dev",
            "world-writable",
            format!("none found among {total} scanned entries"),
        );
        return;
    }

    for entry in bad {
        report.confirmed(
            Severity::Medium,
            "dev",
            entry.0,
            format!("world-writable entry (mode {:o})", entry.1),
        );
    }
}

fn check_suid_sgid(report: &mut Report) {
    let entries = match fs::read_dir("/dev") {
        Ok(entries) => entries,
        Err(_) => return,
    };

    let mut bad: Vec<(String, u32)> = Vec::new();

    for entry in entries.flatten() {
        let metadata = match fs::symlink_metadata(entry.path()) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };

        if metadata.file_type().is_symlink() {
            continue;
        }

        let mode = metadata.permissions().mode() & 0o7777;
        let bits = mode & 0o6000;

        if bits != 0 {
            bad.push((entry.path().display().to_string(), bits));
        }
    }

    if bad.is_empty() {
        report.clean("dev", "suid_sgid", "no SUID or SGID bits on device nodes");
        return;
    }

    for entry in bad {
        let tag = if (entry.1 & 0o4000) != 0 {
            "SUID"
        } else {
            "SGID"
        };
        report.confirmed(
            Severity::High,
            "dev",
            entry.0,
            format!("{tag} bit set on a device node"),
        );
    }
}

fn check_cpu_msr(report: &mut Report) {
    let directory = Path::new("/dev/cpu");

    if directory.is_dir() == false {
        report.clean("dev", "cpu_msr", "no /dev/cpu; msr module not loaded");
        return;
    }

    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(_) => return,
    };

    let mut total = 0usize;
    let mut bad = 0usize;

    for entry in entries.flatten() {
        let msr = entry.path().join("msr");
        let metadata = match fs::metadata(&msr) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };

        total += 1;
        let mode = metadata.permissions().mode() & 0o777;
        let uid = metadata.uid();

        if (mode & 0o007) != 0 || uid != 0 {
            bad += 1;
            report.confirmed(
                Severity::High,
                "dev",
                msr.display().to_string(),
                format!("mode {mode:o} uid {uid}; MSR device is world-accessible"),
            );
        }
    }

    if total == 0 {
        report.info("dev", "cpu_msr", "no MSR nodes present");
        return;
    }

    if bad == 0 {
        report.clean(
            "dev",
            "cpu_msr",
            format!("{total} MSR device(s) properly restricted"),
        );
    }
}

fn check_device_classes(report: &mut Report) {
    let classes: &[(&str, &str, Severity, &str)] = &[
        ("/dev/input", "input", Severity::Medium, "keylogger and HID injection"),
        ("/dev/snd", "audio", Severity::Low, "audio capture"),
        ("/dev/video0", "video", Severity::Medium, "webcam capture"),
        ("/dev/dri", "gpu", Severity::Low, "GPU access"),
    ];

    for class in classes {
        let directory = Path::new(class.0);

        if directory.exists() == false {
            continue;
        }

        let entries = match fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(_) => continue,
        };

        let mut total = 0usize;
        let mut bad: Vec<(String, u32)> = Vec::new();

        for entry in entries.flatten() {
            let metadata = match fs::symlink_metadata(entry.path()) {
                Ok(metadata) => metadata,
                Err(_) => continue,
            };

            if metadata.file_type().is_symlink() {
                continue;
            }
            if metadata.is_dir() {
                continue;
            }

            total += 1;
            let mode = metadata.permissions().mode() & 0o777;

            if (mode & 0o004) != 0 || (mode & 0o002) != 0 {
                bad.push((entry.path().display().to_string(), mode));
            }
        }

        if total == 0 {
            continue;
        }

        if bad.is_empty() {
            report.clean(
                "dev",
                class.1,
                format!("{total} node(s) properly restricted"),
            );
            continue;
        }

        for entry in bad {
            report.confirmed(
                class.2,
                "dev",
                entry.0,
                format!(
                    "mode {:o}; world-accessible {} ({})",
                    entry.1, class.1, class.3
                ),
            );
        }
    }
}

fn check_dev_mounts(report: &mut Report) {
    let text = match fs::read_to_string("/proc/mounts") {
        Ok(text) => text,
        Err(_) => return,
    };

    let checks: &[(&str, &[&str])] = &[
        ("/dev", &["nosuid", "relatime"]),
        ("/dev/shm", &["nosuid", "nodev"]),
        ("/dev/pts", &["nosuid", "noexec"]),
        ("/dev/mqueue", &["nosuid", "nodev", "noexec"]),
    ];

    for check in checks {
        let mountpoint = check.0;
        let expected = check.1;
        let mut found = false;

        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();

            if parts.len() < 4 {
                continue;
            }
            if parts[1] != mountpoint {
                continue;
            }

            found = true;
            let options: Vec<&str> = parts[3].split(',').collect();
            let mut missing: Vec<&str> = Vec::new();

            for requirement in expected {
                let mut present = false;
                for option in &options {
                    if option == requirement {
                        present = true;
                        break;
                    }
                }
                if present == false {
                    missing.push(requirement);
                }
            }

            if missing.is_empty() {
                report.clean("dev", mountpoint, parts[3].to_string());
            } else {
                report.suspected(
                    Severity::Medium,
                    "dev",
                    mountpoint,
                    format!("{}; missing {}", parts[3], missing.join(",")),
                );
            }
            break;
        }

        if found == false {
            report.info("dev", mountpoint, "not a separate mount");
        }
    }
}

fn check_dangling_symlinks(report: &mut Report) {
    let directories = [
        "/dev/disk/by-id",
        "/dev/disk/by-uuid",
        "/dev/disk/by-label",
        "/dev/disk/by-path",
        "/dev/disk/by-partuuid",
    ];

    let mut dangling = 0usize;
    let mut total = 0usize;

    for directory in directories {
        let path = Path::new(directory);

        if path.is_dir() == false {
            continue;
        }

        let entries = match fs::read_dir(path) {
            Ok(entries) => entries,
            Err(_) => continue,
        };

        for entry in entries.flatten() {
            total += 1;

            let target = match fs::read_link(entry.path()) {
                Ok(target) => target,
                Err(_) => continue,
            };

            let resolved = if target.is_absolute() {
                target
            } else {
                path.join(target)
            };

            if resolved.exists() == false {
                dangling += 1;
            }
        }
    }

    if total == 0 {
        report.info("dev", "disk_links", "no udev disk symlinks present");
        return;
    }

    if dangling == 0 {
        report.clean(
            "dev",
            "disk_links",
            format!("{total} udev symlinks, none dangling"),
        );
        return;
    }

    report.info(
        "dev",
        "disk_links",
        format!("{dangling}/{total} dangling; usually removed disks"),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_world_writable_is_exact() {
        assert!(is_safe_world_writable("null"));
        assert!(is_safe_world_writable("urandom"));
        assert!(!is_safe_world_writable("tty0"));
        assert!(!is_safe_world_writable("kvm"));
        assert!(!is_safe_world_writable(""));
    }

    #[test]
    fn sensitive_device_table_is_complete() {
        assert_eq!(SENSITIVE_DEVICES.len(), 14);
        let mut kmem_present = false;
        for device in SENSITIVE_DEVICES {
            if device.path == "/dev/kmem" && device.must_be_absent {
                kmem_present = true;
            }
        }
        assert!(kmem_present);
    }

    #[test]
    fn required_nodes_are_present_in_table() {
        assert!(REQUIRED_NODES.contains(&"/dev/null"));
        assert!(REQUIRED_NODES.contains(&"/dev/urandom"));
        assert!(REQUIRED_NODES.contains(&"/dev/ptmx"));
    }

    #[test]
    fn required_symlinks_are_well_formed() {
        for pair in REQUIRED_SYMLINKS {
            assert!(pair.0.starts_with("/dev/"));
            assert!(pair.1.starts_with("/proc/self/fd"));
        }
    }

    #[test]
    fn run_does_not_panic() {
        let context = ScanContext::collect();
        let mut report = Report::new();
        run(&context, &mut report);
        assert!(report.len() >= 20);
    }
}
