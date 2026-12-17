use std::collections::{BTreeSet, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

use crate::cve::Version;
use crate::engine::{Check, Distro, ScanContext};
use crate::probe;
use crate::report::{Report, Severity};
use crate::validation::{self, PatchState, Reachability};

use super::cvedb;

pub struct KernelCheck;

impl Check for KernelCheck {
    fn name(&self) -> &'static str {
        return "kernel";
    }

    fn run(&self, context: &ScanContext, report: &mut Report) {
        run(context, report);
    }
}

const TAINT_FLAGS: &[&str] = &[
    "proprietary module loaded",
    "module force-loaded",
    "system running out of specification",
    "module force-unloaded",
    "machine check exception",
    "bad page or unexpected page flags",
    "userspace-requested taint",
    "kernel OOPS or BUG occurred",
    "ACPI table overridden",
    "kernel warning issued",
    "staging driver loaded",
    "firmware workaround applied",
    "externally built module loaded",
    "unsigned module loaded",
    "soft lockup occurred",
    "kernel live-patched",
    "distribution-defined auxiliary taint",
    "randstruct kernel build",
    "in-kernel test executed",
    "firmware device debugging operation",
];

pub fn run(context: &ScanContext, report: &mut Report) {
    let identity = match &context.kernel {
        Some(identity) => identity,
        None => {
            report.inaccessible(
                "kernel",
                "uname",
                "kernel identity is unavailable from the collected system context",
            );
            return;
        }
    };

    report.info("kernel", "sysname", identity.sysname.clone());

    report.info("kernel", "release", identity.release.clone());

    report.info("kernel", "version", identity.version.clone());

    report.info("kernel", "machine", identity.machine.clone());

    report.info(
        "kernel",
        "distribution",
        format!(
            "{} ({})",
            context.distro.label(),
            context.os_release.pretty_name
        ),
    );
    report.info("kernel", "privilege", context.privilege.describe());

    let config = load_kernel_config(&identity.release);
    match &config {
        Some(_) => report.info(
            "kernel",
            "config",
            "kernel configuration is available for feature and CVE gating",
        ),
        None => report.inaccessible(
            "kernel",
            "config",
            "no readable uncompressed kernel config was found; compressed config is not decompressed because the scanner has no external runtime dependency",
        ),
    }

    let cmdline = load_kernel_cmdline();
    if cmdline.is_none() {
        report.inaccessible("kernel", "cmdline", "kernel command line is unavailable");
    }

    check_version_age(&identity.release, report);
    check_cmdline(&cmdline, report);
    check_secure_boot(report);
    check_dkms(&identity.release, report);
    check_modules(report);
    check_driver_bindings(report);
    check_initramfs(&identity.release, context.in_container, report);
    check_grub(&identity.release, report);
    check_dmesg(report);
    check_tainted(report);
    check_attack_surface(report);
    check_cpu_mitigations(report);
    let cpu_identity = check_cpu_runtime_identity(report);
    check_intel_affected_processors(&cpu_identity, report);
    check_kernel_mitigations(&config, &cmdline, report);
    check_backport(context, &identity.release, report);
    check_cves(context, &identity.release, &config, report);
    check_selftests(&config, report);
}

fn parse_kernel_version(release: &str) -> Option<Version> {
    // Distro releases commonly append ABI/flavour suffixes (for example
    // 6.8.0-56-generic). Version::parse owns the numeric version semantics.
    return Version::parse(release);
}

fn check_version_age(release: &str, report: &mut Report) {
    match parse_kernel_version(release) {
        Some(version) => report.info(
            "kernel",
            "kernel age",
            format!(
                "running kernel release {}.{}; support lifecycle must be determined from the distribution advisory, not the upstream version alone",
                version.major, version.minor
            ),
        ),
        None => report.unverified(
            Severity::Low,
            "kernel",
            "kernel age",
            format!("cannot parse release {release}; vendor support status is unknown"),
        ),
    }
}

fn load_kernel_cmdline() -> Option<Vec<String>> {
    let text = fs::read_to_string("/proc/cmdline").ok()?;
    return Some(parse_kernel_cmdline(&text));
}

fn parse_kernel_cmdline(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;

    for character in text.chars() {
        if escaped {
            current.push(character);
            escaped = false;
            continue;
        }

        if character == '\\' {
            escaped = true;
            continue;
        }

        if let Some(active_quote) = quote {
            if character == active_quote {
                quote = None;
            } else {
                current.push(character);
            }
            continue;
        }

        if character == '\'' || character == '"' {
            quote = Some(character);
            continue;
        }

        if character.is_whitespace() {
            if current.is_empty() == false {
                tokens.push(std::mem::take(&mut current));
            }
        } else {
            current.push(character);
        }
    }

    if escaped {
        current.push('\\');
    }
    if current.is_empty() == false {
        tokens.push(current);
    }

    return tokens;
}

fn last_parameter_value<'a>(tokens: &'a [String], key: &str) -> Option<&'a str> {
    let prefix = format!("{key}=");
    tokens
        .iter()
        .rev()
        .find_map(|token| token.strip_prefix(&prefix))
}

fn check_cmdline(tokens: &Option<Vec<String>>, report: &mut Report) {
    let tokens = match tokens {
        Some(tokens) => tokens,
        None => return,
    };

    let disabled_flags: &[(&str, Severity, &str)] = &[
        (
            "nopti",
            Severity::Medium,
            "page-table isolation is explicitly disabled",
        ),
        ("nosmap", Severity::Medium, "SMAP is explicitly disabled"),
        ("nosmep", Severity::Medium, "SMEP is explicitly disabled"),
        (
            "nokaslr",
            Severity::Medium,
            "kernel address-space layout randomization is explicitly disabled",
        ),
    ];

    for (parameter, severity, reason) in disabled_flags {
        if tokens.iter().any(|token| token.as_str() == *parameter) {
            report.suspected(
                *severity,
                "kernel",
                "cmdline",
                format!("{parameter}: {reason}"),
            );
        }
    }

    if last_parameter_value(tokens, "mitigations") == Some("off") {
        report.suspected(
            Severity::High,
            "kernel",
            "cmdline",
            "mitigations=off: CPU vulnerability mitigations are explicitly disabled",
        );
    }
    if last_parameter_value(tokens, "page_poison") == Some("0") {
        report.suspected(
            Severity::Low,
            "kernel",
            "cmdline",
            "page_poison=0: page poisoning is explicitly disabled",
        );
    }
    if last_parameter_value(tokens, "init_on_alloc") == Some("0") {
        report.suspected(
            Severity::Low,
            "kernel",
            "cmdline",
            "init_on_alloc=0: allocation initialization is explicitly disabled",
        );
    }

    if tokens.iter().any(|token| token == "nokaslr") == false {
        report.info(
            "kernel",
            "cmdline",
            "nokaslr is absent; this alone does not prove KASLR is supported or active on this architecture",
        );
    }

    let mut iommu_state = None;
    for token in tokens {
        if token == "intel_iommu=on" || token == "amd_iommu=on" {
            iommu_state = Some(true);
        } else if token == "intel_iommu=off" || token == "amd_iommu=off" || token == "iommu=off" {
            iommu_state = Some(false);
        } else if token == "iommu=on" || token == "iommu=pt" {
            iommu_state = Some(true);
        }
    }

    match iommu_state {
        Some(true) => report.info("kernel", "iommu", "kernel command line requests IOMMU activation"),
        Some(false) => report.info("kernel", "iommu", "kernel command line explicitly disables IOMMU"),
        None => report.info(
            "kernel",
            "iommu",
            "no explicit IOMMU state was found on the kernel command line; hardware and firmware state are not inferred",
        ),
    }
}

fn check_secure_boot(report: &mut Report) {
    let directory = Path::new("/sys/firmware/efi/efivars");

    if directory.is_dir() == false {
        report.info(
            "kernel",
            "secure boot",
            "EFI firmware environment is not present",
        );
        return;
    }

    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(_) => {
            report.inaccessible("kernel", "secure boot", "efivars unreadable");
            return;
        }
    };

    let mut state = None;

    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();

        if name.starts_with("SecureBoot-") == false {
            continue;
        }

        if let Ok(buffer) = fs::read(entry.path()) {
            if buffer.len() >= 5 {
                match buffer[4] {
                    0 => state = Some(false),
                    1 => state = Some(true),
                    _ => state = None,
                }
            }
        }
    }

    match state {
        Some(true) => {
            report.clean("kernel", "secure boot", "enabled");
        }
        Some(false) => {
            report.info(
                "kernel",
                "secure boot",
                "firmware reports Secure Boot disabled; this is a hardening-policy decision, not proof of a kernel vulnerability",
            );
        }
        None => {
            report.inaccessible("kernel", "secure boot", "state could not be determined");
        }
    }
}

fn check_dkms(release: &str, report: &mut Report) {
    let base = Path::new("/var/lib/dkms");

    if base.is_dir() == false {
        report.info("kernel", "dkms", "DKMS is not installed");
        return;
    }

    let modules = match fs::read_dir(base) {
        Ok(modules) => modules,
        Err(_) => return,
    };

    for module in modules.flatten() {
        let module_name = module.file_name().to_string_lossy().into_owned();
        let versions = match fs::read_dir(module.path()) {
            Ok(versions) => versions,
            Err(_) => continue,
        };

        for version in versions.flatten() {
            let version_name = version.file_name().to_string_lossy().into_owned();
            let mut built = false;

            if let Ok(entries) = fs::read_dir(version.path()) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name == release {
                        built = true;
                        break;
                    }
                }
            }

            if built {
                report.info(
                    "kernel",
                    "dkms",
                    format!("{module_name} {version_name} has build metadata for {release}"),
                );
            } else {
                report.info(
                    "kernel",
                    "dkms",
                    format!("{module_name} {version_name} has no visible build directory for {release}; this may be stale metadata or an intentionally inactive module"),
                );
            }
        }
    }
}

fn check_modules(report: &mut Report) {
    let text = match fs::read_to_string("/proc/modules") {
        Ok(text) => text,
        Err(error) => {
            report.inaccessible(
                "kernel",
                "modules",
                format!("loaded module list is unavailable: {error}"),
            );
            return;
        }
    };

    let mut count = 0usize;
    for line in text.lines() {
        if line.split_whitespace().next().is_some() {
            count += 1;
        }
    }

    report.info(
        "kernel",
        "modules",
        format!("{count} loadable modules currently listed in /proc/modules; built-in modules are not represented there"),
    );
}

/// Enumerate device-to-driver bindings exposed by sysfs. This only inventories
/// bindings; it does not claim that a driver is vulnerable or audit its code.
fn check_driver_bindings(report: &mut Report) {
    let root = Path::new("/sys/bus");
    let buses = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) => {
            report.inaccessible(
                "kernel",
                "driver_bindings",
                format!("cannot enumerate /sys/bus: {error}"),
            );
            return;
        }
    };

    let mut bus_count = 0usize;
    let mut device_count = 0usize;
    let mut bound_count = 0usize;
    let mut unreadable_count = 0usize;
    let mut drivers: BTreeSet<String> = BTreeSet::new();
    let mut truncated = false;

    for bus in buses.flatten() {
        if bus_count >= 128 || device_count >= 8192 {
            truncated = true;
            break;
        }
        bus_count += 1;
        let devices_path = bus.path().join("devices");
        let devices = match fs::read_dir(&devices_path) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                unreadable_count += 1;
                continue;
            }
        };

        for device in devices.flatten() {
            if device_count >= 8192 {
                truncated = true;
                break;
            }
            device_count += 1;
            let driver_link = device.path().join("driver");
            match fs::read_link(&driver_link) {
                Ok(target) => {
                    bound_count += 1;
                    if let Some(name) = target.file_name().and_then(|value| value.to_str()) {
                        drivers.insert(name.to_string());
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(_) => unreadable_count += 1,
            }
        }
    }

    let details = format!(
        "buses={bus_count}; devices_seen={device_count}; devices_with_driver_binding={bound_count}; unique_bound_drivers={}; unreadable_entries={unreadable_count}; truncated={truncated}; sysfs binding inventory only, not driver vulnerability analysis",
        if drivers.is_empty() {
            String::from("none observed")
        } else {
            drivers.into_iter().collect::<Vec<_>>().join(", ")
        }
    );
    if device_count == 0 && unreadable_count > 0 {
        report.unverified(Severity::Low, "kernel", "driver_bindings", details);
    } else {
        report.info("kernel", "driver_bindings", details);
    }
}

fn check_initramfs(release: &str, in_container: bool, report: &mut Report) {
    if in_container {
        report.info(
            "kernel",
            "initramfs",
            "container mount namespace does not provide reliable host boot-artifact visibility",
        );
        return;
    }

    let candidates = [
        format!("/boot/initramfs-{release}.img"),
        format!("/boot/initrd.img-{release}"),
        format!("/boot/initrd-{release}"),
    ];

    for candidate in &candidates {
        if Path::new(candidate).is_file() {
            report.info(
                "kernel",
                "initramfs",
                format!("matching boot image found at {candidate}"),
            );
            return;
        }
    }

    let uki_directories = ["/boot/efi/EFI/Linux", "/efi/EFI/Linux", "/boot/EFI/Linux"];
    for directory in uki_directories {
        if let Ok(entries) = fs::read_dir(directory) {
            for entry in entries.flatten() {
                if entry
                    .path()
                    .extension()
                    .map(|extension| extension == "efi")
                    .unwrap_or(false)
                {
                    report.info("kernel", "initramfs", format!("Unified Kernel Image candidate found in {directory}; release association is not inferred"));
                    return;
                }
            }
        }
    }

    report.info(
        "kernel",
        "initramfs",
        format!("no standard initramfs image for {release} was found; kernels with built-in drivers, UKI layouts, and custom boot layouts may not require a separate image"),
    );
}

fn check_grub(release: &str, report: &mut Report) {
    let candidates = [
        "/boot/grub/grub.cfg",
        "/boot/grub2/grub.cfg",
        "/etc/grub2.cfg",
    ];

    let mut unreadable = false;
    for candidate in candidates {
        let text = match fs::read_to_string(candidate) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                unreadable = true;
                continue;
            }
        };

        if text.contains(release) {
            report.info("kernel", "grub", format!("running release {release} appears in {candidate}; this does not establish the selected boot entry or boot-chain integrity"));
        } else {
            report.info("kernel", "grub", format!("running release {release} was not found in {candidate}; custom boot configuration or generated entries may explain this"));
        }
        return;
    }

    if unreadable {
        report.unverified(
            Severity::Low,
            "kernel",
            "grub",
            "one or more standard GRUB configuration paths exist but could not be read",
        );
    } else {
        report.info("kernel", "grub", "GRUB configuration was not found in standard locations; another boot manager may be in use");
    }
}

const KMSG_NONBLOCK: i32 = 0x800; // Linux O_NONBLOCK
const MAX_KERNEL_LOG_BYTES: usize = 1024 * 1024;

fn read_kernel_log() -> io::Result<String> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(KMSG_NONBLOCK)
        .open("/dev/kmsg")?;

    let mut output = Vec::new();
    let mut buffer = [0u8; 8192];

    loop {
        if output.len() >= MAX_KERNEL_LOG_BYTES {
            break;
        }

        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                let remaining = MAX_KERNEL_LOG_BYTES - output.len();
                output.extend_from_slice(&buffer[..read.min(remaining)]);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }

    return Ok(String::from_utf8_lossy(&output).into_owned());
}

fn check_dmesg(report: &mut Report) {
    let text = match read_kernel_log() {
        Ok(text) => text,
        Err(error) => {
            report.inaccessible(
                "kernel",
                "kernel_log",
                format!("/dev/kmsg is unavailable or access was denied: {error}"),
            );
            return;
        }
    };

    if text.is_empty() {
        report.info("kernel", "kernel_log", "no kernel log records were readable; this is not proof that no historical faults occurred");
        return;
    }

    let patterns = [
        "kernel panic",
        "oops:",
        "bug:",
        "general protection fault",
        "kasan:",
        "ubsan:",
        "refcount_t: underflow",
        "refcount_t: saturated",
        "warning:",
    ];

    let mut hits: Vec<String> = Vec::new();
    let mut serious = false;

    for line in text.lines() {
        let message = match line.split_once(';') {
            Some((_, message)) => message.trim(),
            None => line.trim(),
        };
        let lower = message.to_ascii_lowercase();
        for pattern in patterns {
            if lower.contains(pattern) {
                if pattern != "warning:" {
                    serious = true;
                }
                if hits.len() < 5 {
                    hits.push(message.chars().take(240).collect());
                }
                break;
            }
        }
    }

    if hits.is_empty() {
        report.clean(
            "kernel",
            "kernel_log",
            "no known kernel-fault markers were found in the readable kernel ring buffer",
        );
        return;
    }

    let details = format!(
        "{} diagnostic record(s): {}; ring-buffer entries may be historical and require timestamp/context review",
        hits.len(),
        hits.join(" | ")
    );
    if serious {
        report.suspected(Severity::Medium, "kernel", "kernel_log", details);
    } else {
        report.info("kernel", "kernel_log", details);
    }
}

fn check_tainted(report: &mut Report) {
    let text = match fs::read_to_string("/proc/sys/kernel/tainted") {
        Ok(text) => text,
        Err(error) => {
            report.inaccessible(
                "kernel",
                "tainted",
                format!("kernel taint state is unavailable: {error}"),
            );
            return;
        }
    };

    let value = match text.trim().parse::<u64>() {
        Ok(value) => value,
        Err(error) => {
            report.unverified(
                Severity::Low,
                "kernel",
                "tainted",
                format!("invalid taint value: {error}"),
            );
            return;
        }
    };

    if value == 0 {
        report.clean("kernel", "tainted", "0; kernel is currently not tainted");
        return;
    }

    let mut decoded: Vec<String> = Vec::new();
    for (index, flag) in TAINT_FLAGS.iter().enumerate() {
        if (value & (1u64 << index)) != 0 {
            decoded.push(format!("bit {index}: {flag}"));
        }
    }

    let unknown_bits = value & !((1u64 << TAINT_FLAGS.len()) - 1);
    if unknown_bits != 0 {
        decoded.push(format!("unknown/vendor-specific bits: 0x{unknown_bits:x}"));
    }

    let details = format!(
        "taint=0x{value:x}; {}; taint records kernel provenance and is not by itself proof of compromise",
        decoded.join("; ")
    );
    if (value & (1u64 << 7)) != 0 {
        report.suspected(Severity::Medium, "kernel", "tainted", details);
    } else {
        report.info("kernel", "tainted", details);
    }
}

fn read_sysctl(path: &str) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    return Some(text.trim().to_string());
}

fn check_attack_surface(report: &mut Report) {
    check_userns(report);
    check_bpf(report);
    check_perf(report);
    check_kptr(report);
    check_ptrace(report);
    check_aslr(report);
    check_mmap_min_addr(report);
    check_io_uring(report);
    check_kexec(report);
    check_userfaultfd(report);
    check_filesystem_protections(report);
}

fn check_userns(report: &mut Report) {
    match read_sysctl("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").as_deref() {
        Some("1") => report.info(
            "kernel",
            "userns_apparmor",
            "AppArmor restriction is enabled; effective user-namespace access depends on the calling process profile",
        ),
        Some("0") => report.info(
            "kernel",
            "userns_apparmor",
            "AppArmor unprivileged user-namespace restriction is disabled",
        ),
        Some(value) => report.unverified(
            Severity::Low,
            "kernel",
            "userns_apparmor",
            format!("unrecognized AppArmor user-namespace restriction value {value}"),
        ),
        None => report.info(
            "kernel",
            "userns_apparmor",
            "AppArmor user-namespace restriction sysctl is not exposed",
        ),
    }

    match unprivileged_userns_enabled() {
        Some(true) => report.info(
            "kernel",
            "userns",
            "unprivileged user namespaces appear enabled; this is attack-surface information, not a vulnerability finding",
        ),
        Some(false) => report.clean(
            "kernel",
            "userns",
            "unprivileged user namespace creation is disabled by an exposed kernel policy control",
        ),
        None => report.unverified(
            Severity::Low,
            "kernel",
            "userns",
            "available sysctls do not establish whether unprivileged user namespaces are permitted",
        ),
    }
}

fn check_bpf(report: &mut Report) {
    let value = match read_sysctl("/proc/sys/kernel/unprivileged_bpf_disabled") {
        Some(value) => value,
        None => {
            report.info(
                "kernel",
                "bpf",
                "unprivileged BPF policy sysctl is not exposed by this kernel",
            );
            return;
        }
    };

    match value.as_str() {
        "0" => report.info("kernel", "bpf", "unprivileged BPF calls are enabled; this describes attack surface, not a vulnerability"),
        "1" => report.clean("kernel", "bpf", "unprivileged BPF calls are disabled without runtime re-enable"),
        "2" => report.clean("kernel", "bpf", "unprivileged BPF calls are disabled; an administrator may change the setting"),
        _ => report.unverified(Severity::Low, "kernel", "bpf", format!("unrecognized unprivileged_bpf_disabled value {value}")),
    }
}

fn check_perf(report: &mut Report) {
    let value = match read_sysctl("/proc/sys/kernel/perf_event_paranoid") {
        Some(value) => value,
        None => {
            report.info("kernel", "perf", "perf_event_paranoid is not exposed");
            return;
        }
    };

    match value.parse::<i32>() {
        Ok(number) if number < 2 => report.info("kernel", "perf", format!("perf_event_paranoid={number}; performance event access is less restricted and remains subject to capabilities and perf policy")),
        Ok(number) if number >= 2 => report.clean("kernel", "perf", format!("perf_event_paranoid={number}")),
        Ok(number) => report.unverified(Severity::Low, "kernel", "perf", format!("unrecognized perf_event_paranoid value {number}")),
        Err(error) => report.unverified(Severity::Low, "kernel", "perf", format!("cannot parse perf_event_paranoid: {error}")),
    }
}

fn check_kptr(report: &mut Report) {
    let value = match read_sysctl("/proc/sys/kernel/kptr_restrict") {
        Some(value) => value,
        None => {
            report.info("kernel", "kptr_restrict", "sysctl is not exposed");
            return;
        }
    };

    match value.as_str() {
        "0" => report.info("kernel", "kptr_restrict", "kptr_restrict=0; %pK restrictions are disabled, but actual disclosure depends on the interface and its permissions"),
        "1" | "2" => report.clean("kernel", "kptr_restrict", format!("kptr_restrict={value}; %pK pointer restrictions are enabled")),
        _ => report.unverified(Severity::Low, "kernel", "kptr_restrict", format!("unrecognized value {value}")),
    }
}

fn check_ptrace(report: &mut Report) {
    let value = match read_sysctl("/proc/sys/kernel/yama/ptrace_scope") {
        Some(value) => value,
        None => {
            report.info("kernel", "ptrace", "Yama ptrace_scope is not exposed; standard ptrace credential and dumpability checks may still apply");
            return;
        }
    };

    match value.as_str() {
        "0" => report.info("kernel", "ptrace", "ptrace_scope=0; classic ptrace rules remain in effect and this does not mean arbitrary users can trace every process"),
        "1" | "2" | "3" => report.clean("kernel", "ptrace", format!("Yama ptrace_scope={value}")),
        _ => report.unverified(Severity::Low, "kernel", "ptrace", format!("unrecognized ptrace_scope value {value}")),
    }
}

fn check_aslr(report: &mut Report) {
    let value = match read_sysctl("/proc/sys/kernel/randomize_va_space") {
        Some(value) => value,
        None => {
            report.inaccessible("kernel", "aslr", "randomize_va_space is unavailable");
            return;
        }
    };

    match value.as_str() {
        "0" => report.suspected(
            Severity::Medium,
            "kernel",
            "aslr",
            "address-space randomization is disabled",
        ),
        "1" => report.info(
            "kernel",
            "aslr",
            "partial address-space randomization is enabled; heap randomization is not included",
        ),
        "2" => report.clean(
            "kernel",
            "aslr",
            "full address-space randomization policy is enabled",
        ),
        _ => report.unverified(
            Severity::Low,
            "kernel",
            "aslr",
            format!("unrecognized randomize_va_space value {value}"),
        ),
    }
}

fn check_mmap_min_addr(report: &mut Report) {
    let value = match read_sysctl("/proc/sys/vm/mmap_min_addr") {
        Some(value) => value,
        None => {
            report.info("kernel", "mmap_min_addr", "sysctl is not exposed");
            return;
        }
    };

    match value.parse::<u64>() {
        Ok(0) => report.info("kernel", "mmap_min_addr", "mmap_min_addr=0; low-address mapping protection is not configured, but this alone does not establish an exploitable null-dereference issue"),
        Ok(number) => report.clean("kernel", "mmap_min_addr", format!("mmap_min_addr={number}")),
        Err(error) => report.unverified(Severity::Low, "kernel", "mmap_min_addr", format!("cannot parse value: {error}")),
    }
}

fn check_io_uring(report: &mut Report) {
    let value = match read_sysctl("/proc/sys/kernel/io_uring_disabled") {
        Some(value) => value,
        None => {
            report.info(
                "kernel",
                "io_uring",
                "io_uring_disabled is not exposed by this kernel",
            );
            return;
        }
    };

    match value.as_str() {
        "0" => report.info(
            "kernel",
            "io_uring",
            "io_uring creation is available subject to credentials and kernel policy",
        ),
        "1" => report.clean(
            "kernel",
            "io_uring",
            "io_uring is disabled for unprivileged callers outside the configured group",
        ),
        "2" => report.clean(
            "kernel",
            "io_uring",
            "creation of new io_uring instances is disabled for all callers",
        ),
        _ => report.unverified(
            Severity::Low,
            "kernel",
            "io_uring",
            format!("unrecognized io_uring_disabled value {value}"),
        ),
    }
}

fn check_kexec(report: &mut Report) {
    let value = match read_sysctl("/proc/sys/kernel/kexec_load_disabled") {
        Some(value) => value,
        None => {
            report.info("kernel", "kexec", "kexec_load_disabled is not exposed");
            return;
        }
    };

    match value.as_str() {
        "0" => report.info("kernel", "kexec", "kexec image loading is not disabled; this is a capability surface, not proof of a vulnerability"),
        "1" => report.clean("kernel", "kexec", "kexec image loading is disabled"),
        _ => report.unverified(Severity::Low, "kernel", "kexec", format!("unrecognized kexec_load_disabled value {value}")),
    }
}

fn check_userfaultfd(report: &mut Report) {
    let value = match read_sysctl("/proc/sys/vm/unprivileged_userfaultfd") {
        Some(value) => value,
        None => {
            report.info(
                "kernel",
                "userfaultfd",
                "unprivileged_userfaultfd is not exposed",
            );
            return;
        }
    };

    match value.as_str() {
        "0" => report.clean(
            "kernel",
            "userfaultfd",
            "unprivileged userfaultfd is disabled",
        ),
        "1" => report.info(
            "kernel",
            "userfaultfd",
            "unprivileged userfaultfd is enabled; review whether workloads require this capability",
        ),
        _ => report.unverified(
            Severity::Low,
            "kernel",
            "userfaultfd",
            format!("unrecognized value {value}"),
        ),
    }
}

fn check_filesystem_protections(report: &mut Report) {
    // Level 1 enables the conventional sticky-directory protections. Level 2
    // is stricter for FIFO/regular-file protections and is not a universal
    // compatibility baseline.
    let checks = [
        ("/proc/sys/fs/protected_symlinks", 1u32),
        ("/proc/sys/fs/protected_hardlinks", 1u32),
        ("/proc/sys/fs/protected_fifos", 1u32),
        ("/proc/sys/fs/protected_regular", 1u32),
    ];

    let mut available = 0usize;
    let mut compliant = 0usize;
    let mut deviations = Vec::new();
    let mut unavailable = Vec::new();

    for (path, minimum) in checks {
        match read_sysctl(path) {
            Some(value) => match value.parse::<u32>() {
                Ok(number) => {
                    available += 1;
                    if number >= minimum {
                        compliant += 1;
                    } else {
                        deviations.push(format!(
                            "{}={number} (baseline >= {minimum})",
                            path.rsplit('/').next().unwrap_or(path)
                        ));
                    }
                }
                Err(_) => unavailable.push(format!(
                    "{} has invalid value {value}",
                    path.rsplit('/').next().unwrap_or(path)
                )),
            },
            None => unavailable.push(format!(
                "{} unavailable",
                path.rsplit('/').next().unwrap_or(path)
            )),
        }
    }

    if available == 0 {
        report.unverified(
            Severity::Low,
            "kernel",
            "fs_protected",
            format!(
                "none of the {} filesystem hardening sysctls could be validated: {}",
                checks.len(),
                unavailable.join(", ")
            ),
        );
        return;
    }

    if deviations.is_empty() && unavailable.is_empty() {
        report.clean(
            "kernel",
            "fs_protected",
            format!("{compliant}/{available} available filesystem protections meet the baseline"),
        );
    } else if deviations.is_empty() {
        report.unverified(
            Severity::Low,
            "kernel",
            "fs_protected",
            format!(
                "{compliant}/{available} available protections meet the baseline; {}",
                unavailable.join(", ")
            ),
        );
    } else {
        report.suspected(
            Severity::Low,
            "kernel",
            "fs_protected",
            format!(
                "{}; {}",
                deviations.join(", "),
                if unavailable.is_empty() {
                    String::from("all policy controls were readable")
                } else {
                    unavailable.join(", ")
                }
            ),
        );
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CpuMitigationStatus {
    NotAffected,
    Mitigated,
    Vulnerable,
    Unknown,
    Other,
}

fn classify_cpu_mitigation_status(value: &str) -> CpuMitigationStatus {
    let lower = value.trim().to_ascii_lowercase();

    // Kernel vulnerability files may append residual exposure information to
    // a mitigation string, for example "Mitigation: ...; SMT vulnerable".
    // Explicit negative status should not be confused with a positive
    // vulnerability marker.
    if lower.starts_with("not vulnerable") {
        return CpuMitigationStatus::NotAffected;
    }

    // A status may include a residual clause such as "SMT not vulnerable".
    // Treat only a positive occurrence of the word as vulnerability evidence;
    // a raw substring match would misclassify "not vulnerable" as vulnerable.
    let has_positive_vulnerable_marker = lower
        .match_indices("vulnerable")
        .any(|(index, _)| !lower[..index].trim_end().ends_with("not"));
    if lower.starts_with("vulnerable")
        || has_positive_vulnerable_marker
        || lower.starts_with("no microcode")
        || lower.starts_with("mitigation: none")
        || lower.contains("not mitigated")
    {
        return CpuMitigationStatus::Vulnerable;
    }

    if lower.is_empty() || lower.starts_with("unknown") || lower.contains("host state unknown") {
        return CpuMitigationStatus::Unknown;
    }

    if lower == "not affected" || lower.starts_with("not affected ") {
        return CpuMitigationStatus::NotAffected;
    }

    if lower.starts_with("mitigation:") || lower.starts_with("mitigated") {
        return CpuMitigationStatus::Mitigated;
    }

    return CpuMitigationStatus::Other;
}

fn check_cpu_mitigations(report: &mut Report) {
    let directory = Path::new("/sys/devices/system/cpu/vulnerabilities");
    if directory.is_dir() == false {
        report.info(
            "kernel",
            "cpu_mitigations",
            "CPU vulnerability sysfs interface is not present; hardware vulnerability state is not inferred from CPU model or kernel version",
        );
        return;
    }

    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) => {
            report.inaccessible(
                "kernel",
                "cpu_mitigations",
                format!("cannot enumerate vulnerability status: {error}"),
            );
            return;
        }
    };

    let mut inspected = 0usize;
    let mut vulnerable = 0usize;
    let mut mitigated = 0usize;
    let mut not_affected = 0usize;
    let mut unknown = 0usize;
    let mut unreadable = 0usize;

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let text = match fs::read_to_string(entry.path()) {
            Ok(text) => text,
            Err(_) => {
                unreadable += 1;
                continue;
            }
        };

        inspected += 1;
        let value = text.trim();
        match classify_cpu_mitigation_status(value) {
            CpuMitigationStatus::NotAffected => {
                not_affected += 1;
                report.clean("kernel", "cpu_mitigation", format!("{name}: {value}"));
            }
            CpuMitigationStatus::Mitigated => {
                mitigated += 1;
                report.info(
                    "kernel",
                    "cpu_mitigation",
                    format!("{name}: kernel reports an active mitigation: {value}"),
                );
            }
            CpuMitigationStatus::Vulnerable => {
                vulnerable += 1;
                report.suspected(
                    Severity::High,
                    "kernel",
                    "cpu_mitigation",
                    format!("{name}: {value}; kernel-reported residual CPU vulnerability requires review"),
                );
            }
            CpuMitigationStatus::Unknown => {
                unknown += 1;
                report.unverified(
                    Severity::Medium,
                    "kernel",
                    "cpu_mitigation",
                    format!("{name}: {value}"),
                );
            }
            CpuMitigationStatus::Other => {
                report.info(
                    "kernel",
                    "cpu_mitigation",
                    format!("{name}: unclassified kernel status: {value}"),
                );
            }
        }
    }

    if inspected == 0 {
        report.unverified(
            Severity::Low,
            "kernel",
            "cpu_mitigations",
            "no CPU vulnerability status files could be read",
        );
    } else {
        report.info(
            "kernel",
            "cpu_mitigation_summary",
            format!(
                "inspected={inspected}; not_affected={not_affected}; mitigated={mitigated}; residual_vulnerable={vulnerable}; unknown={unknown}; unreadable={unreadable}"
            ),
        );
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct CpuInfoRecord {
    vendor_id: Option<String>,
    model_name: Option<String>,
    family: Option<u32>,
    model: Option<u32>,
    stepping: Option<String>,
    microcode: Option<String>,
    implementer: Option<String>,
    part: Option<String>,
    variant: Option<String>,
    revision: Option<String>,
}

#[derive(Default, Debug, PartialEq, Eq)]
struct CpuInfoSummary {
    logical_cpus: usize,
    vendors: Vec<String>,
    model_names: Vec<String>,
    families: Vec<String>,
    models: Vec<String>,
    steppings: Vec<String>,
    microcode_versions: Vec<String>,
    implementers: Vec<String>,
    parts: Vec<String>,
    variants: Vec<String>,
    revisions: Vec<String>,
    x86_cpus_without_microcode: usize,
    records: Vec<CpuInfoRecord>,
}

fn push_unique(values: &mut Vec<String>, value: &str) {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return;
    }
    if values.iter().any(|existing| existing == trimmed) == false {
        values.push(trimmed.to_string());
    }
}

fn cpuinfo_decimal(record: &HashMap<String, String>, key: &str) -> Option<u32> {
    record.get(key)?.trim().parse::<u32>().ok()
}

fn consume_cpuinfo_record(record: &HashMap<String, String>, summary: &mut CpuInfoSummary) {
    let is_cpu_record = record.contains_key("processor")
        || record.contains_key("model name")
        || record.contains_key("vendor_id")
        || record.contains_key("CPU implementer");
    if is_cpu_record == false {
        return;
    }

    summary.logical_cpus += 1;
    let vendor_id = record.get("vendor_id").cloned();
    let model_name = record.get("model name").cloned();
    let family = cpuinfo_decimal(record, "cpu family");
    let model = cpuinfo_decimal(record, "model");
    let stepping = record.get("stepping").cloned();
    let microcode = record.get("microcode").cloned();
    let implementer = record.get("CPU implementer").cloned();
    let part = record.get("CPU part").cloned();
    let variant = record.get("CPU variant").cloned();
    let revision = record.get("CPU revision").cloned();

    if let Some(value) = vendor_id.as_deref() {
        push_unique(&mut summary.vendors, value);
    }
    if let Some(value) = model_name.as_deref() {
        push_unique(&mut summary.model_names, value);
    }
    if let Some(value) = family {
        push_unique(&mut summary.families, &value.to_string());
    }
    if let Some(value) = model {
        push_unique(&mut summary.models, &value.to_string());
    }
    if let Some(value) = stepping.as_deref() {
        push_unique(&mut summary.steppings, value);
    }
    if let Some(value) = microcode.as_deref() {
        push_unique(&mut summary.microcode_versions, value);
    }
    if let Some(value) = implementer.as_deref() {
        push_unique(&mut summary.implementers, value);
    }
    if let Some(value) = part.as_deref() {
        push_unique(&mut summary.parts, value);
    }
    if let Some(value) = variant.as_deref() {
        push_unique(&mut summary.variants, value);
    }
    if let Some(value) = revision.as_deref() {
        push_unique(&mut summary.revisions, value);
    }

    let is_x86 = vendor_id.is_some() || family.is_some();
    if is_x86 && microcode.as_deref().map(str::trim).unwrap_or("").is_empty() {
        summary.x86_cpus_without_microcode += 1;
    }

    summary.records.push(CpuInfoRecord {
        vendor_id,
        model_name,
        family,
        model,
        stepping,
        microcode,
        implementer,
        part,
        variant,
        revision,
    });
}

fn parse_cpuinfo_summary(text: &str) -> CpuInfoSummary {
    let mut summary = CpuInfoSummary::default();
    let mut record: HashMap<String, String> = HashMap::new();

    for line in text.lines().chain(std::iter::once("")) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if record.is_empty() == false {
                consume_cpuinfo_record(&record, &mut summary);
                record.clear();
            }
            continue;
        }
        if let Some((key, value)) = trimmed.split_once(':') {
            record.insert(key.trim().to_string(), value.trim().to_string());
        }
    }
    return summary;
}

fn check_cpu_runtime_identity(report: &mut Report) -> CpuInfoSummary {
    let text = match fs::read_to_string("/proc/cpuinfo") {
        Ok(text) => text,
        Err(error) => {
            report.inaccessible(
                "kernel",
                "cpu_identity",
                format!("cannot read /proc/cpuinfo: {error}"),
            );
            return CpuInfoSummary::default();
        }
    };

    let summary = parse_cpuinfo_summary(&text);
    if summary.logical_cpus == 0 {
        report.unverified(
            Severity::Low,
            "kernel",
            "cpu_identity",
            "/proc/cpuinfo was readable but no CPU records could be parsed",
        );
    } else {
        report.info(
            "kernel",
            "cpu_identity",
            format!(
                "logical_cpus={}; vendor={}; model_name={}; family={}; model={}; stepping={}; ARM_implementer={}; ARM_part={}; ARM_variant={}; ARM_revision={}",
                summary.logical_cpus,
                if summary.vendors.is_empty() { "unknown".to_string() } else { summary.vendors.join(", ") },
                if summary.model_names.is_empty() { "unknown".to_string() } else { summary.model_names.join(" | ") },
                if summary.families.is_empty() { "unknown".to_string() } else { summary.families.join(", ") },
                if summary.models.is_empty() { "unknown".to_string() } else { summary.models.join(", ") },
                if summary.steppings.is_empty() { "unknown".to_string() } else { summary.steppings.join(", ") },
                if summary.implementers.is_empty() { "n/a".to_string() } else { summary.implementers.join(", ") },
                if summary.parts.is_empty() { "n/a".to_string() } else { summary.parts.join(", ") },
                if summary.variants.is_empty() { "n/a".to_string() } else { summary.variants.join(", ") },
                if summary.revisions.is_empty() { "n/a".to_string() } else { summary.revisions.join(", ") },
            ),
        );
    }

    if summary.microcode_versions.is_empty() {
        report.unverified(
            Severity::Low,
            "kernel",
            "cpu_microcode",
            "no microcode revision was exposed in /proc/cpuinfo; this alone does not prove missing microcode or CPU vulnerability",
        );
    } else if summary.x86_cpus_without_microcode > 0 {
        report.unverified(
            Severity::Low,
            "kernel",
            "cpu_microcode",
            format!(
                "microcode revisions={} but {} x86 CPU record(s) did not expose a revision; heterogeneous or virtualized CPU presentation may affect visibility",
                summary.microcode_versions.join(", "),
                summary.x86_cpus_without_microcode
            ),
        );
    } else {
        report.info(
            "kernel",
            "cpu_microcode",
            format!(
                "microcode revision(s) exposed by the running kernel: {}",
                summary.microcode_versions.join(", ")
            ),
        );
    }

    match fs::read_to_string("/sys/devices/system/cpu/smt/active") {
        Ok(value) => match value.trim() {
            "1" => report.info(
                "kernel",
                "smt",
                "SMT is active according to the kernel sysfs interface",
            ),
            "0" => report.info(
                "kernel",
                "smt",
                "SMT is inactive according to the kernel sysfs interface",
            ),
            other => report.unverified(
                Severity::Low,
                "kernel",
                "smt",
                format!("unrecognized SMT active state: {other}"),
            ),
        },
        Err(_) => report.info(
            "kernel",
            "smt",
            "SMT active-state sysfs interface is unavailable; state is not inferred",
        ),
    }

    match fs::read_to_string("/sys/devices/system/cpu/smt/control") {
        Ok(value) => report.info(
            "kernel",
            "smt_control",
            format!("kernel SMT control policy: {}", value.trim()),
        ),
        Err(_) => report.info(
            "kernel",
            "smt_control",
            "SMT control policy is not exposed by this kernel",
        ),
    }

    return summary;
}

const INTEL_AFFECTED_PROCESSOR_PATHS: &[&str] = &[
    "/etc/rusken/Intel_affected_processor_list.csv",
    "/usr/share/rusken/Intel_affected_processor_list.csv",
    "/usr/local/share/rusken/Intel_affected_processor_list.csv",
    "data/Intel_affected_processor_list.csv",
    "Intel_affected_processor_list.csv",
];

/// RFC 4180-style CSV parser supporting escaped quotes and embedded newlines.
fn parse_csv_records(text: &str) -> Vec<Vec<String>> {
    let mut records: Vec<Vec<String>> = Vec::new();
    let mut fields: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();

    while let Some(character) = chars.next() {
        if quoted {
            if character == '"' {
                if chars.peek() == Some(&'"') {
                    field.push('"');
                    chars.next();
                } else {
                    quoted = false;
                }
            } else {
                field.push(character);
            }
            continue;
        }

        match character {
            '"' if field.is_empty() => quoted = true,
            ',' => fields.push(std::mem::take(&mut field)),
            '\n' => {
                fields.push(std::mem::take(&mut field));
                if fields.iter().any(|value| value.is_empty() == false) {
                    records.push(std::mem::take(&mut fields));
                } else {
                    fields.clear();
                }
            }
            '\r' if chars.peek() == Some(&'\n') => {}
            _ => field.push(character),
        }
    }

    if field.is_empty() == false || fields.is_empty() == false {
        fields.push(field);
        records.push(fields);
    }
    return records;
}

fn parse_decimal_or_hex(value: &str) -> Option<u32> {
    let trimmed = value.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        return u32::from_str_radix(hex, 16).ok();
    }
    return trimmed.parse::<u32>().ok();
}

fn intel_family_model_key(family: u32, model: u32) -> Option<String> {
    if family > 0xff || model > 0xff {
        return None;
    }
    return Some(format!("{family:02X}_{model:02X}H"));
}

fn intel_stepping_key(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(decimal) = trimmed.parse::<u32>() {
        return Some(format!("{decimal:X}"));
    }
    return Some(
        trimmed
            .trim_start_matches("0x")
            .trim_start_matches("0X")
            .to_ascii_uppercase(),
    );
}

fn intel_cpuid_signature(family: u32, model: u32, stepping: u32) -> Option<String> {
    if family > 0xff || model > 0xff || stepping > 0xf {
        return None;
    }
    let base_family = if family >= 0x10 { 0x0f } else { family };
    let ext_family = if family > 0x0f { family - 0x0f } else { 0 };
    let base_model = model & 0x0f;
    let ext_model = (model >> 4) & 0x0f;
    let mut signature = (base_family << 8) | (base_model << 4) | stepping;
    if base_family == 0x06 || base_family == 0x0f {
        signature |= ext_model << 16;
    }
    if base_family == 0x0f {
        signature |= ext_family << 20;
    }
    return Some(format!("{signature:X}"));
}

#[derive(Clone, Copy, Debug, Default)]
struct IntelHybridInfo {
    hybrid_id: Option<u8>,
    core_type: Option<u8>,
}

#[cfg(target_arch = "x86_64")]
fn intel_hybrid_info() -> IntelHybridInfo {
    // CPUID is a read-only processor identification instruction. This samples
    // the logical CPU on which Rusken executes; on hybrid/migrating systems it
    // cannot prove that every logical CPU exposes the same core type.
    let max_leaf = core::arch::x86_64::__cpuid(0).eax;
    if max_leaf < 7 {
        return IntelHybridInfo::default();
    }
    let leaf7 = core::arch::x86_64::__cpuid_count(7, 0);
    let hybrid_id = Some(((leaf7.edx >> 15) & 1) as u8);
    let core_type = if max_leaf >= 0x1a {
        Some((core::arch::x86_64::__cpuid(0x1a).eax >> 24) as u8)
    } else {
        None
    };
    return IntelHybridInfo {
        hybrid_id,
        core_type,
    };
}

#[cfg(target_arch = "x86")]
fn intel_hybrid_info() -> IntelHybridInfo {
    let max_leaf = core::arch::x86::__cpuid(0).eax;
    if max_leaf < 7 {
        return IntelHybridInfo::default();
    }
    let leaf7 = core::arch::x86::__cpuid_count(7, 0);
    let hybrid_id = Some(((leaf7.edx >> 15) & 1) as u8);
    let core_type = if max_leaf >= 0x1a {
        Some((core::arch::x86::__cpuid(0x1a).eax >> 24) as u8)
    } else {
        None
    };
    return IntelHybridInfo {
        hybrid_id,
        core_type,
    };
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
fn intel_hybrid_info() -> IntelHybridInfo {
    return IntelHybridInfo::default();
}

#[derive(Clone, Debug)]
struct IntelCpuIdentity {
    family_model: String,
    stepping: String,
    cpuid: String,
    microcode: Option<String>,
}

fn intel_identities(summary: &CpuInfoSummary) -> Vec<IntelCpuIdentity> {
    let mut identities: Vec<IntelCpuIdentity> = Vec::new();
    for record in &summary.records {
        if record.vendor_id.as_deref() != Some("GenuineIntel") {
            continue;
        }
        let (family, model, stepping) =
            match (record.family, record.model, record.stepping.as_deref()) {
                (Some(family), Some(model), Some(stepping)) => (family, model, stepping),
                _ => continue,
            };
        let family_model = match intel_family_model_key(family, model) {
            Some(value) => value,
            None => continue,
        };
        let stepping_key = match intel_stepping_key(stepping) {
            Some(value) => value,
            None => continue,
        };
        let stepping_numeric = match parse_decimal_or_hex(stepping) {
            Some(value) => value,
            None => continue,
        };
        let cpuid = match intel_cpuid_signature(family, model, stepping_numeric) {
            Some(value) => value,
            None => continue,
        };
        let microcode = record
            .microcode
            .as_deref()
            .map(str::trim)
            .filter(|value| value.is_empty() == false)
            .map(str::to_string);
        if identities.iter().any(|item| {
            item.family_model == family_model
                && item.stepping == stepping_key
                && item.cpuid == cpuid
                && item.microcode == microcode
        }) == false
        {
            identities.push(IntelCpuIdentity {
                family_model,
                stepping: stepping_key,
                cpuid,
                microcode,
            });
        }
    }
    return identities;
}

fn csv_index(header: &[String], name: &str) -> Option<usize> {
    header
        .iter()
        .position(|value| value.trim().eq_ignore_ascii_case(name))
}

fn intel_stepping_matches(row: &str, stepping: &str) -> bool {
    if row.trim().eq_ignore_ascii_case("All") {
        return true;
    }
    // Intel publishes both individual values and comma-separated sets, e.g.
    // "5, 6, 7, 8". A literal whole-cell comparison misses all but singletons.
    for group in row.split(" - ") {
        for candidate in group.split(',') {
            if intel_stepping_key(candidate.trim()).as_deref() == Some(stepping) {
                return true;
            }
        }
    }
    return false;
}

fn intel_cpuid_matches(row: &str, cpuid: &str) -> bool {
    // Some Intel rows contain several CPUID signatures in one CSV cell.
    for group in row.split(" - ") {
        for candidate in group.split(',') {
            let value = candidate
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(|character: char| !character.is_ascii_hexdigit())
                .trim_start_matches("0x")
                .trim_start_matches("0X");
            if value.eq_ignore_ascii_case(cpuid) {
                return true;
            }
        }
    }
    return false;
}

/// Intel's MCU Update column uses hexadecimal revision identifiers. Linux
/// exposes the currently loaded x86 revision in /proc/cpuinfo (normally 0x...).
/// Numeric comparison is only a firmware currency check against Intel's table;
/// it is not proof that every per-CVE mitigation is enabled.
fn intel_microcode_revision(value: &str) -> Option<u64> {
    let trimmed = value.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.is_empty() {
        return None;
    }
    return u64::from_str_radix(hex, 16).ok();
}

fn intel_microcode_meets_reference(current: Option<&str>, reference: &str) -> Option<bool> {
    let current = intel_microcode_revision(current?)?;
    let reference = intel_microcode_revision(reference)?;
    return Some(current >= reference);
}

fn intel_cpuid_expression_value<'a>(requirement: &'a str, marker: &str) -> Option<&'a str> {
    let position = requirement.find(marker)?;
    let after_marker = &requirement[position + marker.len()..];
    let equals = after_marker.find('=')?;
    let value = after_marker[equals + 1..].trim_start();
    let end = value.find("CPUID.").unwrap_or(value.len());
    // Intel separates adjacent CPUID predicates with a hyphen (for example
    // `...EDX[15]=0 - CPUID.0x1A...`). Exclude that delimiter from the first
    // predicate's value before parsing it as a bit/hex value.
    let value = value[..end].trim().trim_end_matches('-').trim();
    if value.is_empty() {
        return None;
    }
    return Some(value);
}

fn intel_hybrid_row_matches(requirement: &str, info: IntelHybridInfo) -> Option<bool> {
    let requirement = requirement.trim();
    if requirement.is_empty() || requirement.eq_ignore_ascii_case("NA") {
        return Some(true);
    }

    let mut recognized = 0usize;
    if let Some(expected) = intel_cpuid_expression_value(requirement, "CPUID.0x7.EDX[15]") {
        recognized += 1;
        let allowed = expected
            .split(',')
            .map(str::trim)
            .map(parse_decimal_or_hex)
            .collect::<Option<Vec<u32>>>()?;
        if allowed.iter().any(|value| *value > 1) {
            return None;
        }
        match info.hybrid_id {
            Some(actual) if allowed.iter().any(|value| *value as u8 == actual) => {}
            Some(_) => return Some(false),
            None => return None,
        }
    }

    if let Some(expected) = intel_cpuid_expression_value(requirement, "CPUID.0x1A.EAX[31:24]") {
        recognized += 1;
        let allowed = expected
            .split(',')
            .map(str::trim)
            .map(|value| {
                let hex = value
                    .strip_prefix("0x")
                    .or_else(|| value.strip_prefix("0X"))
                    .unwrap_or(value);
                u8::from_str_radix(hex, 16).ok()
            })
            .collect::<Option<Vec<u8>>>()?;
        match info.core_type {
            Some(actual) if allowed.contains(&actual) => {}
            Some(_) => return Some(false),
            None => return None,
        }
    }

    // Intel's current CSV uses adjacent CPUID conditions in some rows, with
    // whitespace rather than a hyphen between expressions. Refuse a row if it
    // contains an expression this implementation does not understand.
    if recognized == 0 || requirement.matches("CPUID.").count() != recognized {
        return None;
    }
    return Some(true);
}

fn read_intel_processor_dataset() -> Result<(String, String), String> {
    let mut errors: Vec<String> = Vec::new();
    for path in INTEL_AFFECTED_PROCESSOR_PATHS {
        match fs::read_to_string(path) {
            Ok(text) => {
                let normalized = text.trim_start_matches('\u{feff}').to_string();
                if normalized.starts_with("CPUID Family_Model,") {
                    return Ok((path.to_string(), normalized));
                }
                errors.push(format!("{path}: file header does not match Intel CSV"));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => errors.push(format!("{path}: {error}")),
        }
    }
    if errors.is_empty() {
        return Err("Intel affected-processor CSV is not installed".to_string());
    }
    return Err(errors.join("; "));
}

fn check_intel_affected_processors(summary: &CpuInfoSummary, report: &mut Report) {
    if summary
        .vendors
        .iter()
        .any(|vendor| vendor == "GenuineIntel")
        == false
    {
        report.info("kernel", "intel_cpu_advisories", "Intel affected-processor matching skipped: /proc/cpuinfo does not identify a GenuineIntel CPU");
        return;
    }

    let identities = intel_identities(summary);
    if identities.is_empty() {
        report.unverified(Severity::Low, "kernel", "intel_cpu_advisories", "Intel CPU detected, but Family/Model/Stepping fields were insufficient to derive an Intel CPUID signature");
        return;
    }

    let (dataset_path, text) = match read_intel_processor_dataset() {
        Ok(value) => value,
        Err(error) => {
            report.unverified(Severity::Low, "kernel", "intel_cpu_advisories", format!("cannot match Intel CPU guidance: {error}; install the official Intel CSV dataset and refresh it periodically"));
            return;
        }
    };
    let rows = parse_csv_records(&text);
    if rows.len() < 2 {
        report.unverified(
            Severity::Low,
            "kernel",
            "intel_cpu_advisories",
            format!("Intel dataset at {dataset_path} contains no data rows"),
        );
        return;
    }

    let header = &rows[0];
    let family_index = match csv_index(header, "CPUID Family_Model") {
        Some(value) => value,
        None => {
            report.unverified(
                Severity::Low,
                "kernel",
                "intel_cpu_advisories",
                "Intel CSV is missing the CPUID Family_Model column",
            );
            return;
        }
    };
    let stepping_index = match csv_index(header, "Stepping") {
        Some(value) => value,
        None => {
            report.unverified(
                Severity::Low,
                "kernel",
                "intel_cpu_advisories",
                "Intel CSV is missing the Stepping column",
            );
            return;
        }
    };
    let hybrid_index = match csv_index(header, "CPUID Hybrid Identification") {
        Some(value) => value,
        None => {
            report.unverified(
                Severity::Low,
                "kernel",
                "intel_cpu_advisories",
                "Intel CSV is missing the CPUID Hybrid Identification column",
            );
            return;
        }
    };
    let name_index = csv_index(header, "Code Name(s) / Microarchitecture(s)");
    let segment_index = csv_index(header, "Segment");
    let cpuid_index = match csv_index(header, "CPUID") {
        Some(value) => value,
        None => {
            report.unverified(
                Severity::Low,
                "kernel",
                "intel_cpu_advisories",
                "Intel CSV is missing the CPUID signature column",
            );
            return;
        }
    };
    let mcu_index = match csv_index(header, "MCU Update") {
        Some(value) => value,
        None => {
            report.unverified(Severity::Low, "kernel", "intel_cpu_advisories", "Intel CSV is missing the MCU Update column; refusing to reinterpret later columns as firmware guidance");
            return;
        }
    };

    let hybrid_info = intel_hybrid_info();
    let mut exact_matches = 0usize;
    let mut hybrid_unknowns = 0usize;
    let mut output_count = 0usize;
    let mut intel_not_affected_cells = 0usize;
    let mut intel_other_guidance_cells = 0usize;
    let mut microcode_reported: BTreeSet<String> = BTreeSet::new();

    for identity in &identities {
        for row in rows.iter().skip(1) {
            if row
                .get(family_index)
                .map(|value| value.trim().eq_ignore_ascii_case(&identity.family_model))
                .unwrap_or(false)
                == false
            {
                continue;
            }
            if row
                .get(stepping_index)
                .map(|value| intel_stepping_matches(value, &identity.stepping))
                .unwrap_or(false)
                == false
            {
                continue;
            }
            if row
                .get(cpuid_index)
                .map(|value| intel_cpuid_matches(value, &identity.cpuid))
                .unwrap_or(false)
                == false
            {
                continue;
            }

            let hybrid = row
                .get(hybrid_index)
                .map(|value| intel_hybrid_row_matches(value, hybrid_info))
                .unwrap_or(None);
            if hybrid == Some(false) {
                continue;
            }
            if hybrid.is_none() {
                hybrid_unknowns += 1;
                continue;
            }
            exact_matches += 1;
            let name = name_index
                .and_then(|index| row.get(index))
                .map(String::as_str)
                .unwrap_or("unknown code name");
            let segment = segment_index
                .and_then(|index| row.get(index))
                .map(String::as_str)
                .unwrap_or("unknown segment");
            let mcu = row
                .get(mcu_index)
                .map(String::as_str)
                .unwrap_or("not specified");
            let mcu_comparison = if mcu.trim().is_empty() || mcu.eq_ignore_ascii_case("NA") {
                String::from("Intel MCU reference not specified for this row")
            } else {
                match intel_microcode_meets_reference(identity.microcode.as_deref(), mcu) {
                    Some(true) => format!(
                        "current microcode {} meets/exceeds Intel MCU reference {mcu}",
                        identity.microcode.as_deref().unwrap_or("unknown")
                    ),
                    Some(false) => format!(
                        "current microcode {} is below Intel MCU reference {mcu}; review platform firmware/microcode updates",
                        identity.microcode.as_deref().unwrap_or("unknown")
                    ),
                    None => format!(
                        "Intel MCU reference={mcu}; current /proc/cpuinfo microcode is absent or not parseable"
                    ),
                }
            };

            if !mcu.trim().is_empty() && !mcu.eq_ignore_ascii_case("NA") {
                let microcode_key = format!(
                    "{}:{}:{}",
                    identity.cpuid,
                    identity.microcode.as_deref().unwrap_or("unknown"),
                    mcu
                );
                if microcode_reported.insert(microcode_key) {
                    match intel_microcode_meets_reference(identity.microcode.as_deref(), mcu) {
                        Some(false) => report.suspected(
                            Severity::Medium,
                            "kernel",
                            "intel_microcode",
                            format!("CPU {} reports microcode {} below Intel table MCU reference {mcu}; this indicates a processor firmware update gap, not proof that a particular CVE is exploitable", identity.cpuid, identity.microcode.as_deref().unwrap_or("unknown")),
                        ),
                        None => report.unverified(
                            Severity::Low,
                            "kernel",
                            "intel_microcode",
                            format!("Intel table MCU reference is {mcu}, but current microcode revision could not be compared"),
                        ),
                        Some(true) => {}
                    }
                }
            }

            let mut relevant: Vec<String> = Vec::new();
            let advisory_start = mcu_index + 1;
            for index in advisory_start..header.len().min(row.len()) {
                let status = row[index].trim();
                if status.is_empty() {
                    continue;
                }
                if status.eq_ignore_ascii_case("Not Affected") {
                    intel_not_affected_cells += 1;
                    continue;
                }
                intel_other_guidance_cells += 1;
                let title = header
                    .get(index)
                    .map(String::as_str)
                    .unwrap_or("Intel advisory");
                let advisory_id = title
                    .split(" - ")
                    .find(|part| part.trim().starts_with("CVE-"))
                    .unwrap_or(title);
                relevant.push(format!("{}={}", advisory_id.trim(), status));
            }
            let detail = if relevant.is_empty() {
                String::from("all populated issue cells on this Intel row say Not Affected")
            } else {
                relevant
                    .iter()
                    .take(16)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("; ")
            };
            if output_count < 8 {
                report.info("kernel", "intel_cpu_advisory_row", format!("CPUID {} Family_Model={} stepping={}; {} ({segment}); {mcu_comparison}; Intel per-issue guidance: {detail}; this table guidance does not replace live kernel mitigation status", identity.cpuid, identity.family_model, identity.stepping, name));
                output_count += 1;
            }
        }
    }

    if exact_matches > 0 {
        report.info("kernel", "intel_cpu_advisories", format!("matched {exact_matches} Intel table row(s) from {dataset_path}; processor identity was matched by Family_Model, stepping, CPUID signature and hybrid constraints where specified; across matched rows: {intel_other_guidance_cells} non-Not-Affected guidance cells and {intel_not_affected_cells} Not Affected cells; Not Affected is Intel product guidance, not a kernel runtime verdict"));
        if exact_matches > 8 {
            report.info(
                "kernel",
                "intel_cpu_advisory_rows",
                format!(
                    "{} additional matching row(s) were omitted from the detail output",
                    exact_matches - 8
                ),
            );
        }
    } else if hybrid_unknowns > 0 {
        report.unverified(Severity::Low, "kernel", "intel_cpu_advisories", format!("{hybrid_unknowns} row(s) matched Family_Model/Stepping/CPUID but the hybrid-core CPUID constraint could not be proven on the executing logical CPU; no not-affected conclusion is made"));
    } else {
        report.unverified(Severity::Low, "kernel", "intel_cpu_advisories", format!("no row matched the Intel CSV for the sampled logical CPU Family_Model/Stepping/CPUID/hybrid identity; this is not evidence of being unaffected because Intel notes EOSL processors may be omitted and hybrid systems can expose different core identities; dataset={dataset_path}"));
    }

    if summary.logical_cpus > 1 && hybrid_info.hybrid_id == Some(1) {
        report.info("kernel", "intel_cpu_hybrid_scope", "CPUID hybrid identity was sampled on the logical CPU executing Rusken; on hybrid systems this sample is not a per-logical-CPU inventory, so row matching must not be interpreted as coverage of every core type");
    }
}

fn check_kernel_mitigations(
    config: &Option<HashMap<String, String>>,
    cmdline: &Option<Vec<String>>,
    report: &mut Report,
) {
    check_lockdown(report);
    check_module_signing(config, cmdline, report);
    check_modules_disabled(report);
    check_kallsyms(report);
    check_init_on_alloc(config, cmdline, report);
    check_locking_diagnostics(config, report);
}

/// Read lockdep/lock-stat capabilities without writing sysctls or enabling
/// instrumentation. Existing counters are diagnostic data, not a proof that
/// all locking paths are correct.
fn check_locking_diagnostics(config: &Option<HashMap<String, String>>, report: &mut Report) {
    let symbols = [
        "CONFIG_LOCKDEP",
        "CONFIG_PROVE_LOCKING",
        "CONFIG_DEBUG_LOCK_ALLOC",
        "CONFIG_LOCK_STAT",
    ];
    let mut states: Vec<String> = Vec::new();
    for symbol in symbols {
        let state = match config_enabled(config, symbol) {
            Some(true) => "enabled",
            Some(false) => "disabled",
            None => "unknown",
        };
        states.push(format!("{symbol}={state}"));
    }
    if config.is_some() {
        report.info("kernel", "locking_config", states.join("; "));
    } else {
        report.unverified(
            Severity::Low,
            "kernel",
            "locking_config",
            "kernel config unavailable; lockdep build options cannot be established",
        );
    }

    // The kernel documentation describes /proc/sys/kernel/lock_stat as a
    // control for enabling instrumentation. Read it only; never write it.
    match fs::read_to_string("/proc/sys/kernel/lock_stat") {
        Ok(value) => report.info(
            "kernel",
            "lock_stat_control",
            format!(
                "read-only lock_stat control state={}; Rusken did not change it",
                value.trim()
            ),
        ),
        Err(error) if error.kind() == io::ErrorKind::NotFound => report.info(
            "kernel",
            "lock_stat_control",
            "/proc/sys/kernel/lock_stat is not exposed",
        ),
        Err(error) => report.unverified(
            Severity::Low,
            "kernel",
            "lock_stat_control",
            format!("could not read /proc/sys/kernel/lock_stat: {error}"),
        ),
    }

    for (key, path) in [
        ("lockdep_stats", "/proc/lockdep_stats"),
        ("lock_stats", "/proc/lock_stat"),
    ] {
        match fs::read_to_string(path) {
            Ok(text) => {
                let sample = text
                    .lines()
                    .take(3)
                    .map(str::trim)
                    .filter(|line| line.is_empty() == false)
                    .collect::<Vec<_>>()
                    .join(" | ");
                report.info("kernel", key, format!("read-only diagnostic data available at {path}; sample={sample}; counters do not certify locking correctness"));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                report.info(
                    "kernel",
                    key,
                    format!("{path} is not exposed; Rusken did not enable lock instrumentation"),
                );
            }
            Err(error) => report.unverified(
                Severity::Low,
                "kernel",
                key,
                format!("{path} could not be read: {error}"),
            ),
        }
    }
}

fn check_lockdown(report: &mut Report) {
    let text = match fs::read_to_string("/sys/kernel/security/lockdown") {
        Ok(text) => text,
        Err(_) => {
            report.info("kernel", "lockdown", "not available");
            return;
        }
    };

    let value = text.trim();

    if value.contains("[confidentiality]") {
        report.clean("kernel", "lockdown", "confidentiality");
    } else if value.contains("[integrity]") {
        report.clean("kernel", "lockdown", "integrity");
    } else if value.contains("[none]") {
        report.info("kernel", "lockdown", "none");
    } else {
        report.info("kernel", "lockdown", value);
    }
}

fn check_module_signing(
    config: &Option<HashMap<String, String>>,
    cmdline: &Option<Vec<String>>,
    report: &mut Report,
) {
    let command_line_state = cmdline
        .as_ref()
        .and_then(|tokens| last_parameter_value(tokens, "module.sig_enforce"));
    let enabled = match command_line_state {
        Some("1") => Some(true),
        Some("0") => Some(false),
        Some(_) => None,
        None => config_enabled(config, "CONFIG_MODULE_SIG_FORCE"),
    };

    match enabled {
        Some(true) => report.clean("kernel", "module_sig", "module signature enforcement is enabled by kernel configuration or command line"),
        Some(false) => report.info("kernel", "module_sig", "module signature enforcement is not forced by the available config or command-line state; lockdown and distribution policy may add restrictions"),
        None => report.unverified(Severity::Low, "kernel", "module_sig", "module signature enforcement could not be established from readable kernel config and command line"),
    }
}

fn check_modules_disabled(report: &mut Report) {
    let value = match read_sysctl("/proc/sys/kernel/modules_disabled") {
        Some(value) => value,
        None => {
            report.info("kernel", "modules_disabled", "sysctl is not exposed");
            return;
        }
    };

    match value.as_str() {
        "1" => report.clean("kernel", "modules_disabled", "module loading is disabled for the running kernel"),
        "0" => report.info("kernel", "modules_disabled", "module loading remains available subject to module-signing, lockdown, and capability policy"),
        _ => report.unverified(Severity::Low, "kernel", "modules_disabled", format!("unrecognized value {value}")),
    }
}

fn check_kallsyms(report: &mut Report) {
    let text = match fs::read_to_string("/proc/kallsyms") {
        Ok(text) => text,
        Err(error) => {
            report.inaccessible(
                "kernel",
                "kallsyms",
                format!("cannot read /proc/kallsyms: {error}"),
            );
            return;
        }
    };

    let mut visible = false;
    let mut inspected = 0usize;
    for line in text.lines().take(128) {
        let address = match line.split_whitespace().next() {
            Some(address) => address,
            None => continue,
        };
        inspected += 1;
        if address
            .bytes()
            .any(|byte| byte.is_ascii_hexdigit() && byte != b'0')
        {
            visible = true;
            break;
        }
    }

    if inspected == 0 {
        report.unverified(
            Severity::Low,
            "kernel",
            "kallsyms",
            "no symbol address records were available to inspect",
        );
    } else if visible {
        report.info("kernel", "kallsyms", "non-zero kernel symbol addresses are visible to this process; exposure depends on privilege, kptr_restrict, and procfs permissions");
    } else {
        report.clean(
            "kernel",
            "kallsyms",
            "sampled kernel symbol addresses are zeroed for this process",
        );
    }
}

fn check_init_on_alloc(
    config: &Option<HashMap<String, String>>,
    cmdline: &Option<Vec<String>>,
    report: &mut Report,
) {
    let tokens = match cmdline {
        Some(tokens) => tokens,
        None => {
            report.unverified(
                Severity::Low,
                "kernel",
                "init_on_alloc",
                "kernel command line is unavailable",
            );
            return;
        }
    };

    let command_line_value = tokens
        .iter()
        .rev()
        .find_map(|token| token.strip_prefix("init_on_alloc="));
    let enabled = match command_line_value {
        Some("1") | Some("on") => Some(true),
        Some("0") | Some("off") => Some(false),
        Some(other) => {
            report.unverified(
                Severity::Low,
                "kernel",
                "init_on_alloc",
                format!("unrecognized init_on_alloc parameter {other}"),
            );
            return;
        }
        None => config_enabled(config, "CONFIG_INIT_ON_ALLOC_DEFAULT_ON"),
    };

    match enabled {
        Some(true) => report.clean("kernel", "init_on_alloc", "allocation initialization is enabled by command line or kernel build configuration"),
        Some(false) => report.info("kernel", "init_on_alloc", "allocation initialization is not enabled by the available configuration evidence"),
        None => report.unverified(Severity::Low, "kernel", "init_on_alloc", "neither a decisive command-line parameter nor an explicit kernel config value is available"),
    }
}

fn check_backport(context: &ScanContext, release: &str, report: &mut Report) {
    match context.distro {
        Distro::Ubuntu => {
            if let Some(abi) = ubuntu_abi(release) {
                report.info("kernel", "ubuntu_abi", format!("kernel ABI {abi}"));
            }
            let package = format!("linux-image-{release}");
            match debian_package_version(&package) {
                Some(version) => {
                    report.info("kernel", "ubuntu_package", format!("{package} = {version}"))
                }
                None => report.unverified(
                    Severity::Low,
                    "kernel",
                    "ubuntu_package",
                    format!("installed package metadata for {package} is unavailable"),
                ),
            }
            if Path::new("/var/run/reboot-required").exists() {
                report.info(
                    "kernel",
                    "reboot_required",
                    "distribution reboot-required marker is present; it does not identify which package requires the reboot",
                );
            }
        }
        Distro::Debian => {
            let package = format!("linux-image-{release}");
            match debian_package_version(&package) {
                Some(version) => {
                    report.info("kernel", "debian_package", format!("{package} = {version}"))
                }
                None => report.unverified(
                    Severity::Low,
                    "kernel",
                    "debian_package",
                    format!("installed package metadata for {package} is unavailable"),
                ),
            }
            if Path::new("/var/run/reboot-required").exists() {
                report.info(
                    "kernel",
                    "reboot_required",
                    "distribution reboot-required marker is present; it does not identify which package requires the reboot",
                );
            }
        }
        Distro::Fedora => {
            report.info(
                "kernel",
                "backport",
                "verify against the Fedora security tracker",
            );
        }
        Distro::Arch => {
            report.info(
                "kernel",
                "backport",
                "verify against the Arch security tracker",
            );
        }
        Distro::Other => {
            report.info(
                "kernel",
                "backport",
                "unknown distribution; consult the vendor security tracker",
            );
        }
    }
}

#[derive(Clone, Debug)]
struct KernelPackageEvidence {
    package_name: Option<String>,
    package_version: Option<String>,
    package_source: String,
    changelog: probe::Probe<String>,
}

fn kernel_package_candidates(context: &ScanContext, release: &str) -> Vec<String> {
    let mut packages: Vec<String> = Vec::new();

    match context.distro {
        Distro::Ubuntu | Distro::Debian => {
            packages.push(format!("linux-image-{release}"));
            packages.push(format!("linux-image-unsigned-{release}"));
        }
        Distro::Fedora => {
            packages.push(String::from("kernel-core"));
            packages.push(String::from("kernel"));
        }
        Distro::Arch => {
            // pkgbase identifies the package family that installed the module
            // tree for this exact uname release, including custom kernel builds.
            let pkgbase_path = format!("/usr/lib/modules/{release}/pkgbase");
            let pkgbase = fs::read_to_string(&pkgbase_path)
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| value.is_empty() == false);

            if let Some(package) = pkgbase {
                packages.push(package);
            } else {
                let lower = release.to_ascii_lowercase();
                if lower.contains("zen") {
                    packages.push(String::from("linux-zen"));
                } else if lower.contains("hardened") {
                    packages.push(String::from("linux-hardened"));
                } else if lower.contains("lts") {
                    packages.push(String::from("linux-lts"));
                } else {
                    packages.push(String::from("linux"));
                }
            }
        }
        Distro::Other => {
            packages.push(format!("linux-image-{release}"));
            packages.push(String::from("kernel-core"));
            packages.push(String::from("kernel"));
        }
    }

    return packages;
}

fn rpm_evr_matches_kernel_release(evr: &str, release: &str) -> bool {
    let mut version_release = evr.trim();
    if let Some((epoch, rest)) = version_release.split_once(':') {
        if epoch.is_empty() == false && epoch.chars().all(|character| character.is_ascii_digit()) {
            version_release = rest;
        }
    }

    if release == version_release {
        return true;
    }

    // uname appends the architecture to many RPM kernel releases, while the
    // package EVR normally does not (for example .x86_64).
    if let Some(suffix) = release.strip_prefix(version_release) {
        if suffix.starts_with('.') || suffix.starts_with('+') {
            return true;
        }
    }

    return false;
}

fn read_kernel_package_version(
    distro: Distro,
    release: &str,
    package: &str,
) -> probe::Probe<String> {
    if distro == Distro::Arch {
        // The currently installed meta-package can be newer than a kernel that
        // is still running before reboot. Require pacman to confirm that the
        // release-specific module tree belongs to this exact package first.
        let pkgbase_path = format!("/usr/lib/modules/{release}/pkgbase");
        let ownership = match probe::command_stdout("pacman", &["-Qo", &pkgbase_path]) {
            probe::Probe::Value(output) => output,
            probe::Probe::Absent => {
                return probe::Probe::Error(format!(
                    "pacman could not establish package ownership for {pkgbase_path}"
                ));
            }
            probe::Probe::Denied => return probe::Probe::Denied,
            probe::Probe::Error(error) => return probe::Probe::Error(error),
        };

        match pacman_owned_package(&ownership) {
            Some(owner) if owner == package => return probe::package_version(package),
            Some(owner) => {
                return probe::Probe::Error(format!(
                    "running kernel module tree is owned by {owner}, not candidate package {package}"
                ));
            }
            None => {
                return probe::Probe::Error(format!(
                    "cannot parse pacman ownership result for {pkgbase_path}"
                ));
            }
        }
    }

    if distro == Distro::Fedora {
        // A machine can keep multiple kernel-core RPMs installed. Query every
        // EVR and select only the one matching uname -r; taking the first RPM
        // result could accidentally validate a different, non-running kernel.
        let output = match probe::command_stdout(
            "rpm",
            &["-q", "--qf", "%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n", package],
        ) {
            probe::Probe::Value(output) => output,
            probe::Probe::Absent => return probe::Probe::Absent,
            probe::Probe::Denied => return probe::Probe::Denied,
            probe::Probe::Error(error) => return probe::Probe::Error(error),
        };

        for evr in output.lines() {
            if rpm_evr_matches_kernel_release(evr, release) {
                return probe::Probe::Value(evr.trim().to_string());
            }
        }

        return probe::Probe::Error(format!(
            "no installed {package} EVR matched running kernel release {release}"
        ));
    }

    return probe::package_version(package);
}

fn pacman_owned_package(output: &str) -> Option<&str> {
    let (_, owner_and_version) = output.split_once(" is owned by ")?;
    return owner_and_version.split_whitespace().next();
}

fn read_kernel_package_changelog(distro: Distro, package: Option<&str>) -> probe::Probe<String> {
    // Fedora's shared kernel-core documentation can describe multiple
    // concurrently installed kernel builds. Do not treat a cumulative or
    // ambiguous changelog as proof for the particular kernel currently booted.
    if distro == Distro::Fedora {
        return probe::Probe::Absent;
    }

    match package {
        Some(package) => return probe::package_changelog(package),
        None => return probe::Probe::Absent,
    }
}

fn inspect_kernel_package(context: &ScanContext, release: &str) -> KernelPackageEvidence {
    let candidates = kernel_package_candidates(context, release);
    let mut package_name: Option<String> = None;
    let mut package_version: Option<String> = None;

    for package in &candidates {
        match read_kernel_package_version(context.distro, release, package) {
            probe::Probe::Value(value) => {
                let trimmed = value.trim();
                if trimmed.is_empty() == false {
                    package_name = Some(package.clone());
                    package_version = Some(trimmed.to_string());
                    break;
                }
            }
            probe::Probe::Absent => {}
            probe::Probe::Denied => {}
            probe::Probe::Error(_) => {}
        }
    }

    let package_source = match (&package_name, &package_version) {
        (Some(name), Some(version)) => format!(
            "native package manager reported installed running-kernel package {name}={version}"
        ),
        _ => format!(
            "no installed package version could be mapped confidently to running kernel release {release}; candidates tried: {}",
            candidates.join(", ")
        ),
    };

    let changelog = read_kernel_package_changelog(context.distro, package_name.as_deref());

    return KernelPackageEvidence {
        package_name,
        package_version,
        package_source,
        changelog,
    };
}

fn native_package_version_at_least(distro: Distro, installed: &str, fixed: &str) -> Option<bool> {
    match distro {
        Distro::Ubuntu | Distro::Debian => {
            let ge = Command::new("dpkg")
                .args(["--compare-versions", installed, "ge", fixed])
                .output()
                .ok()?;
            if ge.status.success() {
                return Some(true);
            }

            let lt = Command::new("dpkg")
                .args(["--compare-versions", installed, "lt", fixed])
                .output()
                .ok()?;
            if lt.status.success() {
                return Some(false);
            }

            return None;
        }
        Distro::Fedora => {
            // rpmdev-vercmp uses RPM's own EVR comparison implementation.
            // Exit 0 = equal, 11 = first argument newer, 12 = second newer.
            let output = Command::new("rpmdev-vercmp")
                .args([installed, fixed])
                .output()
                .ok()?;
            match output.status.code() {
                Some(0) | Some(11) => return Some(true),
                Some(12) => return Some(false),
                _ => return None,
            }
        }
        Distro::Arch => {
            let output = probe::command_stdout("vercmp", &[installed, fixed]);
            match output {
                probe::Probe::Value(value) => match value.trim().parse::<i32>() {
                    Ok(ordering) => return Some(ordering >= 0),
                    Err(_) => return None,
                },
                _ => return None,
            }
        }
        Distro::Other => return None,
    }
}

fn changelog_mentions_cve_for_installed_package(
    distro: Distro,
    changelog: &probe::Probe<String>,
    installed_version: Option<&str>,
    cve_id: &str,
) -> bool {
    if distro != Distro::Debian && distro != Distro::Ubuntu {
        return false;
    }
    let installed = match installed_version {
        Some(value) if value.trim().is_empty() == false => value.trim(),
        _ => return false,
    };
    let text = match changelog {
        probe::Probe::Value(text) => text,
        _ => return false,
    };

    let mut lines = text.lines();
    let header = match lines.find(|line| line.trim().is_empty() == false) {
        Some(value) => value,
        None => return false,
    };
    let header_version = match header
        .split_once('(')
        .and_then(|(_, rest)| rest.split_once(')'))
    {
        Some((value, _)) => value.trim(),
        None => return false,
    };
    if header_version != installed {
        return false;
    }

    let mut saw_cve_fix = false;
    for line in lines {
        let trimmed = line.trim();
        if trimmed.contains("; urgency=") {
            break;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains(&cve_id.to_ascii_lowercase())
            && [
                "fix", "patch", "security", "resolve", "address", "mitigat", "backport", "close",
            ]
            .iter()
            .any(|keyword| lower.contains(keyword))
        {
            saw_cve_fix = true;
            break;
        }
    }
    return saw_cve_fix;
}

fn resolve_kernel_patch_state(
    context: &ScanContext,
    cve_id: &str,
    package: &KernelPackageEvidence,
) -> (PatchState, String) {
    let fixed_version = match probe::advisory_file_entry_release(
        context.distro.label(),
        if context.os_release.version_codename.is_empty() {
            &context.os_release.version_id
        } else {
            &context.os_release.version_codename
        },
        "linux-kernel",
        cve_id,
    ) {
        probe::Probe::Value(value)
            if value.eq_ignore_ascii_case("not-affected")
                || value.eq_ignore_ascii_case("not affected") =>
        {
            return (
                PatchState::NotAffected,
                format!("local vendor advisory marks {cve_id} as not affected for this release"),
            );
        }
        probe::Probe::Value(value) => Some(value),
        probe::Probe::Absent => {
            let release = if context.os_release.version_codename.is_empty() {
                context.os_release.version_id.as_str()
            } else {
                context.os_release.version_codename.as_str()
            };
            if cvedb::builtin_not_affected_for_release(
                context.distro,
                release,
                "linux-kernel",
                cve_id,
            ) {
                return (
                    PatchState::NotAffected,
                    format!(
                        "built-in vendor advisory marks {cve_id} not affected for release {release}"
                    ),
                );
            }
            cvedb::builtin_advisory_for_release(context.distro, release, "linux-kernel", cve_id)
                .map(|value| value.to_string())
        }
        probe::Probe::Denied => {
            return (
                PatchState::Unknown,
                "local kernel advisory table is not readable".to_string(),
            );
        }
        probe::Probe::Error(error) => {
            return (
                PatchState::Unknown,
                format!("local kernel advisory lookup failed: {error}"),
            );
        }
    };

    if let Some(fixed) = fixed_version {
        let installed = match package.package_version.as_deref() {
            Some(value) => value,
            None => {
                return (
                    PatchState::Unknown,
                    format!(
                        "advisory fixed version {fixed} is known, but the running kernel package version could not be read"
                    ),
                );
            }
        };

        match native_package_version_at_least(context.distro, installed, &fixed) {
            Some(true) => {
                return (
                    PatchState::Patched,
                    format!(
                        "{}={installed} is at or above vendor advisory fixed version {fixed}",
                        package.package_name.as_deref().unwrap_or("kernel package")
                    ),
                );
            }
            Some(false) => {
                return (
                    PatchState::Unpatched,
                    format!(
                        "{}={installed} is below vendor advisory fixed version {fixed}",
                        package.package_name.as_deref().unwrap_or("kernel package")
                    ),
                );
            }
            None => {
                if changelog_mentions_cve_for_installed_package(
                    context.distro,
                    &package.changelog,
                    package.package_version.as_deref(),
                    cve_id,
                ) {
                    return (
                        PatchState::Patched,
                        format!(
                            "installed kernel package changelog references {cve_id}; native version comparator was unavailable"
                        ),
                    );
                }
                return (
                    PatchState::Unknown,
                    format!(
                        "advisory fixed version {fixed} is known, but native {} version comparison was unavailable or inconclusive",
                        context.distro.label()
                    ),
                );
            }
        }
    }

    if changelog_mentions_cve_for_installed_package(
        context.distro,
        &package.changelog,
        package.package_version.as_deref(),
        cve_id,
    ) {
        return (
            PatchState::Patched,
            format!(
                "installed kernel package {} changelog references {cve_id}",
                package
                    .package_name
                    .as_deref()
                    .unwrap_or("(package name unknown)")
            ),
        );
    }

    let (fallback, reason) = validation::vendor_patch_state(context, "linux-kernel");
    return (
        fallback,
        format!("{reason}; no matching local advisory or changelog evidence was available"),
    );
}

fn check_cves(
    context: &ScanContext,
    release: &str,
    config: &Option<HashMap<String, String>>,
    report: &mut Report,
) {
    let version = match parse_kernel_version(release) {
        Some(version) => version,
        None => {
            report.unverified(
                Severity::Medium,
                "kernel",
                "cve",
                "cannot parse kernel version; CVE catalog candidate matching skipped, but independent runtime posture checks were still performed",
            );
            return;
        }
    };

    let modules = loaded_modules();
    let package = inspect_kernel_package(context, release);
    match (&package.package_name, &package.package_version) {
        (Some(name), Some(version)) => report.info(
            "kernel",
            "kernel_package",
            format!("running kernel package: {name}={version}"),
        ),
        _ => report.unverified(
            Severity::Low,
            "kernel",
            "kernel_package",
            package.package_source.clone(),
        ),
    }

    let mut candidates = 0usize;
    let mut confirmed = 0usize;
    let mut suspected = 0usize;
    let mut unverified = 0usize;
    let mut patched = 0usize;
    let mut not_reachable = 0usize;

    for cve in cvedb::KERNEL_CVES {
        // The upstream/branch range is only a candidate selector. It is not a
        // final verdict; runtime reachability and vendor patch evidence below
        // are independently evaluated for every candidate.
        if cve.affects(version) == false {
            continue;
        }

        candidates += 1;

        let mut reachability = Reachability::Unknown;
        let mut reason =
            String::from("no CVE-specific runtime exposure evidence has been established");

        if let Some(key) = cve.config {
            match config_enabled(config, key) {
                Some(false) => {
                    reachability = Reachability::NotReachable;
                    reason = format!("{key} is not compiled into this kernel");
                }
                None => {
                    reachability = Reachability::Unknown;
                    reason = format!(
                        "{key} state is unknown because the running kernel config is unavailable"
                    );
                }
                Some(true) => {
                    reason = format!(
                        "{key} is compiled in; compilation alone does not establish runtime reachability"
                    );
                }
            }
        }

        if reachability != Reachability::NotReachable {
            if let Some(module_name) = cve.module_name {
                let module_state = match cve.config.and_then(|key| config_value(config, key)) {
                    // Built-in modules do not appear in /proc/modules.
                    Some("y") => Some(true),
                    Some("n") => Some(false),
                    Some("m") => module_loaded(&modules, module_name),
                    _ => match module_loaded(&modules, module_name) {
                        Some(true) => Some(true),
                        Some(false) | None => None,
                    },
                };

                match module_state {
                    Some(false) => {
                        reachability = Reachability::NotReachable;
                        reason = format!("{module_name} is not available in the running kernel");
                    }
                    None => {
                        reachability = Reachability::Unknown;
                        reason =
                            format!("{reason}; {module_name} built-in/loaded state is unknown");
                    }
                    Some(true) => {
                        reason = format!(
                            "{reason}; {module_name} is built-in or currently loaded, but this does not by itself establish CVE-specific reachability"
                        );
                    }
                }
            }
        }

        if reachability != Reachability::NotReachable {
            let (gate_state, gate_reason) = validation::evaluate_gate(cve.gate);
            match gate_state {
                Reachability::NotReachable => {
                    reachability = Reachability::NotReachable;
                    reason = gate_reason;
                }
                Reachability::Unknown => {
                    reachability = Reachability::Unknown;
                    reason = format!("{reason}; {gate_reason}");
                }
                Reachability::Reachable => {
                    reason = format!("{reason}; {gate_reason}");
                }
            }
        }

        let (patch_state, patch_reason) = resolve_kernel_patch_state(context, cve.id, &package);
        let poc = validation::poc_for_gate(cve.gate);
        let verdict = match cvedb::emit_kernel_cve_with_package(
            context,
            report,
            "kernel",
            cve,
            version,
            format!("uname release {release}; used only to select candidate CVE ranges"),
            reachability,
            reason,
            patch_state,
            patch_reason,
            package.package_version.clone(),
            package.package_source.clone(),
            &poc,
            "Apply the vendor kernel update and confirm the advisory covers this CVE",
        ) {
            Some(verdict) => verdict,
            None => continue,
        };

        match verdict {
            validation::Verdict::Confirmed => confirmed += 1,
            validation::Verdict::Suspected => suspected += 1,
            validation::Verdict::Unverified => unverified += 1,
            validation::Verdict::Patched => patched += 1,
            validation::Verdict::NotReachable => not_reachable += 1,
            validation::Verdict::NotAffected => {}
        }
    }

    if candidates == 0 {
        report.info(
            "kernel",
            "cve",
            "no local CVE catalog range matched this release; this is a catalog-coverage limit, not evidence that the running kernel is vulnerability-free",
        );
    }

    report.info(
        "kernel",
        "cve_summary",
        format!(
            "candidate_ranges={candidates}; confirmed={confirmed}; suspected={suspected}; unverified={unverified}; patched_by_vendor_evidence={patched}; not_reachable_in_current_posture={not_reachable}"
        ),
    );
    report.info(
        "kernel",
        "cve_method",
        "kernel release ranges select candidates only; a version match alone cannot produce suspected or confirmed; suspected requires an applicable vendor advisory proving the active package is below the fixed version or a positive CVE-specific runtime exposure probe; config/module presence alone is not proof of runtime exploitability; missing evidence remains unknown",
    );
}

fn check_selftests(config: &Option<HashMap<String, String>>, report: &mut Report) {
    match config_enabled(config, "CONFIG_KUNIT") {
        Some(true) => report.info("kernel", "kunit", "CONFIG_KUNIT is enabled in the available kernel build config; this does not prove KUnit tests were built or executed"),
        Some(false) => report.info("kernel", "kunit", "CONFIG_KUNIT is disabled in the available kernel build config"),
        None => report.unverified(Severity::Low, "kernel", "kunit", "CONFIG_KUNIT could not be established from the available kernel config"),
    }

    let candidates = [
        "/usr/lib/kselftest",
        "/usr/libexec/kselftest",
        "/usr/lib/linux-tools/kselftest",
        "/usr/src/linux/tools/testing/selftests",
        "/sys/kernel/debug/kunit",
    ];
    let found: Vec<&str> = candidates
        .iter()
        .copied()
        .filter(|candidate| Path::new(candidate).is_dir())
        .collect();
    if found.is_empty() {
        report.info("kernel", "selftests", "no standard KUnit/kselftest artefact directory was found; Rusken only checks availability and never runs kernel tests automatically");
    } else {
        report.info("kernel", "selftests", format!("test-related directories present: {}; presence does not establish test execution or passing results; Rusken did not run tests", found.join(", ")));
    }
}

fn load_kernel_config(release: &str) -> Option<HashMap<String, String>> {
    let candidates = [
        PathBuf::from(format!("/boot/config-{release}")),
        PathBuf::from(format!("/usr/lib/modules/{release}/config")),
        PathBuf::from(format!("/lib/modules/{release}/build/.config")),
    ];

    for path in candidates {
        if let Ok(text) = fs::read_to_string(&path) {
            let parsed = parse_kernel_config(&text);
            if parsed.is_empty() == false {
                return Some(parsed);
            }
        }
    }

    // /proc/config.gz is intentionally not delegated to an external gzip
    // process. Without a decompressor dependency, leave this source unknown.
    return None;
}

fn parse_kernel_config(text: &str) -> HashMap<String, String> {
    let mut config: HashMap<String, String> = HashMap::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(key) = trimmed
            .strip_prefix("# ")
            .and_then(|value| value.strip_suffix(" is not set"))
        {
            if key.starts_with("CONFIG_") {
                config.insert(key.to_string(), String::from("n"));
            }
            continue;
        }

        if trimmed.starts_with('#') {
            continue;
        }

        if let Some((key, value)) = trimmed.split_once('=') {
            if key.starts_with("CONFIG_") {
                config.insert(key.to_string(), value.trim_matches('"').to_string());
            }
        }
    }

    return config;
}

fn config_value<'a>(config: &'a Option<HashMap<String, String>>, key: &str) -> Option<&'a str> {
    return config.as_ref()?.get(key).map(String::as_str);
}

fn config_enabled(config: &Option<HashMap<String, String>>, key: &str) -> Option<bool> {
    match config_value(config, key)? {
        "y" | "m" => Some(true),
        "n" => Some(false),
        _ => None,
    }
}

fn loaded_modules() -> Option<Vec<String>> {
    let text = fs::read_to_string("/proc/modules").ok()?;
    let mut modules = Vec::new();

    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let name = match parts.next() {
            Some(name) => name,
            None => continue,
        };
        modules.push(name.replace('_', "-"));
    }

    return Some(modules);
}

fn module_loaded(modules: &Option<Vec<String>>, name: &str) -> Option<bool> {
    let normalized = name.replace('_', "-");
    let underscored = name.replace('-', "_");
    let sysfs_names = [name.to_string(), normalized.clone(), underscored];
    for module_name in &sysfs_names {
        let sysfs_path = PathBuf::from(format!("/sys/module/{module_name}"));
        if sysfs_path.is_dir() {
            // /sys/module exposes both built-in and currently loaded modules.
            return Some(true);
        }
    }

    let modules = modules.as_ref()?;
    if modules.iter().any(|module| module == &normalized) {
        return Some(true);
    }

    // Absence from /proc/modules alone does not prove unreachability:
    // a modular component may be loadable on demand.
    return None;
}

fn unprivileged_userns_enabled() -> Option<bool> {
    match probe::userns_enabled() {
        probe::Probe::Value(enabled) => return Some(enabled),
        probe::Probe::Absent => return None,
        probe::Probe::Denied => return None,
        probe::Probe::Error(_) => return None,
    }
}

fn ubuntu_abi(release: &str) -> Option<u32> {
    let mut parts = release.split('-');
    let _kernel = parts.next()?;
    let abi = parts.next()?;
    return abi.parse::<u32>().ok();
}

fn debian_package_version(package: &str) -> Option<String> {
    let text = fs::read_to_string("/var/lib/dpkg/status").ok()?;
    return parse_dpkg_status_version(&text, package);
}

fn parse_dpkg_status_version(text: &str, package: &str) -> Option<String> {
    let mut current_package: Option<&str> = None;
    let mut current_status: Option<&str> = None;
    let mut current_version: Option<String> = None;

    for line in text.lines().chain(std::iter::once("")) {
        if line.is_empty() {
            if current_package == Some(package)
                && current_status
                    .map(is_dpkg_installed_status)
                    .unwrap_or(false)
            {
                return current_version;
            }
            current_package = None;
            current_status = None;
            current_version = None;
            continue;
        }

        if let Some(value) = line.strip_prefix("Package: ") {
            current_package = Some(value.trim());
        } else if let Some(value) = line.strip_prefix("Status: ") {
            current_status = Some(value.trim());
        } else if let Some(value) = line.strip_prefix("Version: ") {
            current_version = Some(value.trim().to_string());
        }
    }

    return None;
}

fn is_dpkg_installed_status(status: &str) -> bool {
    let fields: Vec<&str> = status.split_whitespace().collect();
    fields.len() == 3 && fields[1] == "ok" && fields[2] == "installed"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_mitigation_parser_preserves_residual_smt_risk() {
        assert_eq!(
            classify_cpu_mitigation_status("Not affected"),
            CpuMitigationStatus::NotAffected
        );
        assert_eq!(
            classify_cpu_mitigation_status("Mitigation: Clear Register File"),
            CpuMitigationStatus::Mitigated
        );
        assert_eq!(
            classify_cpu_mitigation_status("Mitigation: Clear CPU buffers; SMT vulnerable"),
            CpuMitigationStatus::Vulnerable
        );
        assert_eq!(
            classify_cpu_mitigation_status("Mitigation: Clear CPU buffers; SMT not vulnerable"),
            CpuMitigationStatus::Mitigated
        );
        assert_eq!(
            classify_cpu_mitigation_status("Vulnerable: No microcode"),
            CpuMitigationStatus::Vulnerable
        );
        assert_eq!(
            classify_cpu_mitigation_status("Mitigation: None"),
            CpuMitigationStatus::Vulnerable
        );
        assert_eq!(
            classify_cpu_mitigation_status("Mitigation: Clear CPU buffers; SMT Host state unknown"),
            CpuMitigationStatus::Unknown
        );
        assert_eq!(
            classify_cpu_mitigation_status("SMT vulnerable; host state unknown"),
            CpuMitigationStatus::Vulnerable
        );
        assert_eq!(
            classify_cpu_mitigation_status("Unknown: No mitigations"),
            CpuMitigationStatus::Unknown
        );
        assert_eq!(
            classify_cpu_mitigation_status("Not vulnerable"),
            CpuMitigationStatus::NotAffected
        );
    }

    #[test]
    fn pacman_owner_parser_extracts_the_release_specific_kernel_package() {
        assert_eq!(
            pacman_owned_package(
                "/usr/lib/modules/6.12.1-arch1-1/pkgbase is owned by linux 6.12.1.arch1-1"
            ),
            Some("linux")
        );
        assert_eq!(pacman_owned_package("No package owns this file"), None);
    }

    #[test]
    fn intel_stepping_and_cpuid_match_comma_separated_values() {
        assert!(intel_stepping_matches("5, 6, 7, 8", "7"));
        assert!(intel_cpuid_matches("806F5, 806F6, 806F7, 806F8", "806F7"));
        assert!(!intel_cpuid_matches("806F5, 806F6", "806F7"));
    }

    #[test]
    fn intel_microcode_reference_uses_hex_revisions() {
        assert_eq!(
            intel_microcode_meets_reference(Some("0x0000003e"), "0x3e"),
            Some(true)
        );
        assert_eq!(
            intel_microcode_meets_reference(Some("0x3d"), "0x3e"),
            Some(false)
        );
        assert_eq!(intel_microcode_meets_reference(None, "0x3e"), None);
        // Intel's CSV can represent hexadecimal revisions without a 0x prefix.
        assert_eq!(
            intel_microcode_meets_reference(Some("0x24000026"), "24000026"),
            Some(true)
        );
    }

    #[test]
    fn intel_hybrid_matching_accepts_whitespace_and_multiple_core_types() {
        let info = IntelHybridInfo {
            hybrid_id: Some(0),
            core_type: Some(0x40),
        };
        assert_eq!(
            intel_hybrid_row_matches(
                "CPUID.0x7.EDX[15] = 0 - CPUID.0x1A.EAX[31:24] = 20, 40",
                info
            ),
            Some(true)
        );
        assert_eq!(
            intel_hybrid_row_matches("CPUID.0x7.EDX[15] =0 CPUID.0x1A.EAX[31:24] = 40", info),
            Some(true)
        );
    }

    #[test]
    fn intel_family_model_and_signature_follow_cpuid_encoding() {
        assert_eq!(intel_family_model_key(6, 63), Some(String::from("06_3FH")));
        assert_eq!(intel_cpuid_signature(6, 63, 2), Some(String::from("306F2")));
        // Intel's published Alder Lake table example: family 06, model 97h,
        // stepping 2 has signature 90672.
        assert_eq!(
            intel_cpuid_signature(6, 151, 2),
            Some(String::from("90672"))
        );
        assert_eq!(intel_stepping_key("11"), Some(String::from("B")));
    }

    #[test]
    fn intel_csv_parser_preserves_quoted_commas_and_embedded_newlines() {
        let rows = parse_csv_records(
            "Family,Name,Mitigation\n06_97H,\"Alder Lake, Desktop\nMobile\",MCU\n",
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1][1], "Alder Lake, Desktop\nMobile");
    }

    #[test]
    fn intel_hybrid_rows_require_the_requested_cpuid_bits() {
        let info = IntelHybridInfo {
            hybrid_id: Some(1),
            core_type: Some(0x40),
        };
        assert_eq!(
            intel_hybrid_row_matches("CPUID.0x7.EDX[15]=1", info),
            Some(true)
        );
        assert_eq!(
            intel_hybrid_row_matches("CPUID.0x7.EDX[15]=0,1", info),
            Some(true)
        );
        assert_eq!(
            intel_hybrid_row_matches("CPUID.0x7.EDX[15]=0", info),
            Some(false)
        );
        assert_eq!(
            intel_hybrid_row_matches("CPUID.0x7.EDX[15]=1 - CPUID.0x1A.EAX[31:24]=40", info),
            Some(true)
        );
        assert_eq!(
            intel_hybrid_row_matches("CPUID.0x7.EDX[15]=1 - CPUID.0x1A.EAX[31:24]=20", info),
            Some(false)
        );
    }

    #[test]
    fn cpuinfo_summary_collects_microcode_and_missing_records() {
        let text = "processor : 0\nvendor_id : GenuineIntel\ncpu family : 6\nmodel : 158\nmodel name : Example CPU\nmicrocode : 0xea\n\nprocessor : 1\nvendor_id : GenuineIntel\ncpu family : 6\nmodel : 158\nmodel name : Example CPU\n";
        let summary = parse_cpuinfo_summary(text);
        assert_eq!(summary.logical_cpus, 2);
        assert_eq!(summary.vendors, vec![String::from("GenuineIntel")]);
        assert_eq!(summary.families, vec![String::from("6")]);
        assert_eq!(summary.models, vec![String::from("158")]);
        assert_eq!(summary.microcode_versions, vec![String::from("0xea")]);
        assert_eq!(summary.x86_cpus_without_microcode, 1);
    }

    #[test]
    fn changelog_cve_evidence_requires_exact_installed_package_version_and_current_stanza() {
        let current = probe::Probe::Value(String::from(
            "linux (6.1.120-1) bookworm; urgency=medium\n\n  * Fix CVE-2025-12345 in the kernel\n\nlinux (6.1.119-1) bookworm; urgency=medium\n\n  * Fix CVE-2025-99999\n",
        ));
        assert!(changelog_mentions_cve_for_installed_package(
            Distro::Debian,
            &current,
            Some("6.1.120-1"),
            "CVE-2025-12345",
        ));
        assert!(!changelog_mentions_cve_for_installed_package(
            Distro::Debian,
            &current,
            Some("6.1.119-1"),
            "CVE-2025-12345",
        ));
        assert!(!changelog_mentions_cve_for_installed_package(
            Distro::Fedora,
            &current,
            Some("6.1.120-1"),
            "CVE-2025-12345",
        ));
    }

    #[test]
    fn rpm_package_version_must_match_running_kernel_release() {
        assert_eq!(
            rpm_evr_matches_kernel_release("0:6.15.4-200.fc42", "6.15.4-200.fc42.x86_64"),
            true
        );
        assert_eq!(
            rpm_evr_matches_kernel_release("0:6.15.4-199.fc42", "6.15.4-200.fc42.x86_64"),
            false
        );
    }

    #[test]
    fn debian_kernel_package_comparison_uses_dpkg_semantics() {
        if Command::new("dpkg").arg("--version").output().is_ok() {
            assert_eq!(
                native_package_version_at_least(Distro::Debian, "6.8.0-56.57", "6.8.0-56.56"),
                Some(true)
            );
            assert_eq!(
                native_package_version_at_least(Distro::Ubuntu, "6.8.0-56.56", "6.8.0-56.57"),
                Some(false)
            );
        }
    }

    #[test]
    fn parse_release() {
        let version = parse_kernel_version("6.8.0-56-generic").unwrap();
        assert_eq!(version.major, 6);
        assert_eq!(version.minor, 8);
    }

    #[test]
    fn config_parsing_and_gating() {
        let config = parse_kernel_config("CONFIG_FOO=y\n# CONFIG_BAR is not set\nCONFIG_BAZ=m\n");
        assert_eq!(config.get("CONFIG_FOO").map(|v| v.as_str()), Some("y"));
        let wrapped = Some(config);
        assert_eq!(config_enabled(&wrapped, "CONFIG_FOO"), Some(true));
        assert_eq!(config_value(&wrapped, "CONFIG_FOO"), Some("y"));
        assert_eq!(config_value(&wrapped, "CONFIG_BAZ"), Some("m"));
        assert_eq!(config_enabled(&wrapped, "CONFIG_BAZ"), Some(true));
        assert_eq!(config_enabled(&wrapped, "CONFIG_BAR"), Some(false));
        assert_eq!(config_enabled(&wrapped, "CONFIG_MISSING"), None);
        assert_eq!(config_enabled(&None, "CONFIG_FOO"), None);
    }

    #[test]
    fn kernel_cmdline_parser_respects_quotes_and_escapes() {
        let tokens = parse_kernel_cmdline("root=/dev/sda1 foo=\"a b\" single='c d' escaped=a\\ b");
        assert_eq!(
            tokens,
            vec!["root=/dev/sda1", "foo=a b", "single=c d", "escaped=a b"]
        );
    }

    #[test]
    fn last_parameter_value_uses_last_occurrence() {
        let tokens = parse_kernel_cmdline(
            "mitigations=off mitigations=auto init_on_alloc=0 init_on_alloc=1",
        );
        assert_eq!(last_parameter_value(&tokens, "mitigations"), Some("auto"));
        assert_eq!(last_parameter_value(&tokens, "init_on_alloc"), Some("1"));
    }

    #[test]
    fn ubuntu_abi_parsing() {
        assert_eq!(ubuntu_abi("6.8.0-56-generic"), Some(56));
        assert_eq!(ubuntu_abi("6.8.0"), None);
    }

    #[test]
    fn taint_flag_indices_match_kernel_documentation() {
        assert_eq!(TAINT_FLAGS[7], "kernel OOPS or BUG occurred");
        assert_eq!(TAINT_FLAGS[14], "soft lockup occurred");
        assert_eq!(TAINT_FLAGS[15], "kernel live-patched");
        assert_eq!(TAINT_FLAGS[18], "in-kernel test executed");
    }

    #[test]
    fn dpkg_status_recognizes_held_installed_packages() {
        assert!(is_dpkg_installed_status("install ok installed"));
        assert!(is_dpkg_installed_status("hold ok installed"));
        assert!(!is_dpkg_installed_status("deinstall ok config-files"));
    }

    #[test]
    fn dpkg_status_parser_selects_installed_package() {
        let status = "Package: sample\nStatus: install ok installed\nVersion: 1:2.3-4\n\nPackage: other\nStatus: deinstall ok config-files\nVersion: 9.9\n";
        assert_eq!(
            parse_dpkg_status_version(status, "sample"),
            Some(String::from("1:2.3-4"))
        );
        assert_eq!(parse_dpkg_status_version(status, "other"), None);
        let held = "Package: held-sample\nStatus: hold ok installed\nVersion: 3.4-1\n";
        assert_eq!(
            parse_dpkg_status_version(held, "held-sample"),
            Some(String::from("3.4-1"))
        );
    }

    #[test]
    fn kernel_config_records_not_set_are_false_and_missing_is_unknown() {
        let config = Some(parse_kernel_config(
            "# CONFIG_FOO is not set\nCONFIG_BAR=m\n",
        ));
        assert_eq!(config_enabled(&config, "CONFIG_FOO"), Some(false));
        assert_eq!(config_enabled(&config, "CONFIG_BAR"), Some(true));
        assert_eq!(config_enabled(&config, "CONFIG_BAZ"), None);
    }

    #[test]
    fn run_does_not_panic() {
        let context = ScanContext::collect();
        let mut report = Report::new();
        run(&context, &mut report);
        assert!(!report.is_empty());
    }
}
