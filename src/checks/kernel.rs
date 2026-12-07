use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::path::PathBuf;

use crate::cve::Version;
use crate::engine::{Check, Distro, ScanContext};
use crate::report::{Report, Severity};
use crate::validation::{self, Reachability};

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
        format!("{} ({})", context.distro.label(), context.os_release.pretty_name),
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
    check_initramfs(&identity.release, context.in_container, report);
    check_grub(&identity.release, report);
    check_dmesg(report);
    check_tainted(report);
    check_attack_surface(report);
    check_cpu_mitigations(report);
    check_kernel_mitigations(&config, &cmdline, report);
    check_backport(context, &identity.release, report);
    check_cves(context, &identity.release, &config, report);
    check_selftests(report);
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
    tokens.iter().rev().find_map(|token| token.strip_prefix(&prefix))
}


fn check_cmdline(tokens: &Option<Vec<String>>, report: &mut Report) {
    let tokens = match tokens {
        Some(tokens) => tokens,
        None => return,
    };

    let disabled_flags: &[(&str, Severity, &str)] = &[
        ("nopti", Severity::Medium, "page-table isolation is explicitly disabled"),
        ("nosmap", Severity::Medium, "SMAP is explicitly disabled"),
        ("nosmep", Severity::Medium, "SMEP is explicitly disabled"),
        ("nokaslr", Severity::Medium, "kernel address-space layout randomization is explicitly disabled"),
    ];

    for (parameter, severity, reason) in disabled_flags {
        if tokens.iter().any(|token| token.as_str() == *parameter) {
            report.suspected(*severity, "kernel", "cmdline", format!("{parameter}: {reason}"));
        }
    }

    if last_parameter_value(tokens, "mitigations") == Some("off") {
        report.suspected(Severity::High, "kernel", "cmdline", "mitigations=off: CPU vulnerability mitigations are explicitly disabled");
    }
    if last_parameter_value(tokens, "page_poison") == Some("0") {
        report.suspected(Severity::Low, "kernel", "cmdline", "page_poison=0: page poisoning is explicitly disabled");
    }
    if last_parameter_value(tokens, "init_on_alloc") == Some("0") {
        report.suspected(Severity::Low, "kernel", "cmdline", "init_on_alloc=0: allocation initialization is explicitly disabled");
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
            report.inaccessible(
                "kernel",
                "secure boot",
                "state could not be determined",
            );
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


fn check_initramfs(release: &str, in_container: bool, report: &mut Report) {
    if in_container {
        report.info("kernel", "initramfs", "container mount namespace does not provide reliable host boot-artifact visibility");
        return;
    }

    let candidates = [
        format!("/boot/initramfs-{release}.img"),
        format!("/boot/initrd.img-{release}"),
        format!("/boot/initrd-{release}"),
    ];

    for candidate in &candidates {
        if Path::new(candidate).is_file() {
            report.info("kernel", "initramfs", format!("matching boot image found at {candidate}"));
            return;
        }
    }

    let uki_directories = [
        "/boot/efi/EFI/Linux",
        "/efi/EFI/Linux",
        "/boot/EFI/Linux",
    ];
    for directory in uki_directories {
        if let Ok(entries) = fs::read_dir(directory) {
            for entry in entries.flatten() {
                if entry.path().extension().map(|extension| extension == "efi").unwrap_or(false) {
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
        report.unverified(Severity::Low, "kernel", "grub", "one or more standard GRUB configuration paths exist but could not be read");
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
        report.clean("kernel", "kernel_log", "no known kernel-fault markers were found in the readable kernel ring buffer");
        return;
    }

    let details = format!("{} diagnostic record(s): {}; ring-buffer entries may be historical and require timestamp/context review", hits.len(), hits.join(" | "));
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
            report.inaccessible("kernel", "tainted", format!("kernel taint state is unavailable: {error}"));
            return;
        }
    };

    let value = match text.trim().parse::<u64>() {
        Ok(value) => value,
        Err(error) => {
            report.unverified(Severity::Low, "kernel", "tainted", format!("invalid taint value: {error}"));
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

    let details = format!("taint=0x{value:x}; {}; taint records kernel provenance and is not by itself proof of compromise", decoded.join("; "));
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
            report.info("kernel", "bpf", "unprivileged BPF policy sysctl is not exposed by this kernel");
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
        "0" => report.suspected(Severity::Medium, "kernel", "aslr", "address-space randomization is disabled"),
        "1" => report.info("kernel", "aslr", "partial address-space randomization is enabled; heap randomization is not included"),
        "2" => report.clean("kernel", "aslr", "full address-space randomization policy is enabled"),
        _ => report.unverified(Severity::Low, "kernel", "aslr", format!("unrecognized randomize_va_space value {value}")),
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
            report.info("kernel", "io_uring", "io_uring_disabled is not exposed by this kernel");
            return;
        }
    };

    match value.as_str() {
        "0" => report.info("kernel", "io_uring", "io_uring creation is available subject to credentials and kernel policy"),
        "1" => report.clean("kernel", "io_uring", "io_uring is disabled for unprivileged callers outside the configured group"),
        "2" => report.clean("kernel", "io_uring", "creation of new io_uring instances is disabled for all callers"),
        _ => report.unverified(Severity::Low, "kernel", "io_uring", format!("unrecognized io_uring_disabled value {value}")),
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
            report.info("kernel", "userfaultfd", "unprivileged_userfaultfd is not exposed");
            return;
        }
    };

    match value.as_str() {
        "0" => report.clean("kernel", "userfaultfd", "unprivileged userfaultfd is disabled"),
        "1" => report.info("kernel", "userfaultfd", "unprivileged userfaultfd is enabled; review whether workloads require this capability"),
        _ => report.unverified(Severity::Low, "kernel", "userfaultfd", format!("unrecognized value {value}")),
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
                        deviations.push(format!("{}={number} (baseline >= {minimum})", path.rsplit('/').next().unwrap_or(path)));
                    }
                }
                Err(_) => unavailable.push(format!("{} has invalid value {value}", path.rsplit('/').next().unwrap_or(path))),
            },
            None => unavailable.push(format!("{} unavailable", path.rsplit('/').next().unwrap_or(path))),
        }
    }

    if available == 0 {
        report.unverified(Severity::Low, "kernel", "fs_protected", format!("none of the {} filesystem hardening sysctls could be validated: {}", checks.len(), unavailable.join(", ")));
        return;
    }

    if deviations.is_empty() && unavailable.is_empty() {
        report.clean("kernel", "fs_protected", format!("{compliant}/{available} available filesystem protections meet the baseline"));
    } else if deviations.is_empty() {
        report.unverified(Severity::Low, "kernel", "fs_protected", format!("{compliant}/{available} available protections meet the baseline; {}", unavailable.join(", ")));
    } else {
        report.suspected(Severity::Low, "kernel", "fs_protected", format!("{}; {}", deviations.join(", "), if unavailable.is_empty() { String::from("all policy controls were readable") } else { unavailable.join(", ") }));
    }
}


fn check_cpu_mitigations(report: &mut Report) {
    let directory = Path::new("/sys/devices/system/cpu/vulnerabilities");
    if directory.is_dir() == false {
        report.info("kernel", "cpu_mitigations", "CPU vulnerability sysfs interface is not present");
        return;
    }

    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) => {
            report.inaccessible("kernel", "cpu_mitigations", format!("cannot enumerate vulnerability status: {error}"));
            return;
        }
    };

    let mut inspected = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let text = match fs::read_to_string(entry.path()) {
            Ok(text) => text,
            Err(_) => continue,
        };
        inspected += 1;
        let value = text.trim();
        let lower = value.to_ascii_lowercase();

        if lower == "not affected" || lower.starts_with("mitigation:") || lower.starts_with("mitigated") {
            report.clean("kernel", "cpu_mitigation", format!("{name}: {value}"));
        } else if lower == "vulnerable" || lower.starts_with("vulnerable:") {
            report.suspected(Severity::High, "kernel", "cpu_mitigation", format!("{name}: {value}"));
        } else if lower.starts_with("unknown") {
            report.unverified(Severity::Medium, "kernel", "cpu_mitigation", format!("{name}: {value}"));
        } else {
            report.info("kernel", "cpu_mitigation", format!("{name}: unclassified kernel status: {value}"));
        }
    }

    if inspected == 0 {
        report.unverified(Severity::Low, "kernel", "cpu_mitigations", "no CPU vulnerability status files could be read");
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
            report.inaccessible("kernel", "kallsyms", format!("cannot read /proc/kallsyms: {error}"));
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
        if address.bytes().any(|byte| byte.is_ascii_hexdigit() && byte != b'0') {
            visible = true;
            break;
        }
    }

    if inspected == 0 {
        report.unverified(Severity::Low, "kernel", "kallsyms", "no symbol address records were available to inspect");
    } else if visible {
        report.info("kernel", "kallsyms", "non-zero kernel symbol addresses are visible to this process; exposure depends on privilege, kptr_restrict, and procfs permissions");
    } else {
        report.clean("kernel", "kallsyms", "sampled kernel symbol addresses are zeroed for this process");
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
            report.unverified(Severity::Low, "kernel", "init_on_alloc", "kernel command line is unavailable");
            return;
        }
    };

    let command_line_value = tokens.iter().rev().find_map(|token| token.strip_prefix("init_on_alloc="));
    let enabled = match command_line_value {
        Some("1") | Some("on") => Some(true),
        Some("0") | Some("off") => Some(false),
        Some(other) => {
            report.unverified(Severity::Low, "kernel", "init_on_alloc", format!("unrecognized init_on_alloc parameter {other}"));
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
                report.info(
                    "kernel",
                    "ubuntu_abi",
                    format!("kernel ABI {abi}"),
                );
            }
            let package = format!("linux-image-{release}");
            match debian_package_version(&package) {
                Some(version) => report.info("kernel", "ubuntu_package", format!("{package} = {version}")),
                None => report.unverified(Severity::Low, "kernel", "ubuntu_package", format!("installed package metadata for {package} is unavailable")),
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
                Some(version) => report.info("kernel", "debian_package", format!("{package} = {version}")),
                None => report.unverified(Severity::Low, "kernel", "debian_package", format!("installed package metadata for {package} is unavailable")),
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
                "cannot parse kernel version; CVE matching skipped",
            );
            return;
        }
    };

    let modules = loaded_modules();
    let (base_patch, base_patch_reason) =
        validation::vendor_patch_state(context, "linux-kernel");

    let mut affected = 0usize;
    let mut open = 0usize;

    for cve in cvedb::KERNEL_CVES {
        if cve.affects(version) == false {
            continue;
        }

        affected += 1;

        let mut reachability = Reachability::Reachable;
        let mut reason = String::from("no additional exposure gate applies");

        if let Some(key) = cve.config {
            match config_enabled(config, key) {
                Some(false) => {
                    reachability = Reachability::NotReachable;
                    reason = format!("{key} is not compiled into this kernel");
                }
                None => {
                    reachability = Reachability::Unknown;
                    reason = format!("{key} state is unknown because the config is unavailable");
                }
                Some(true) => {
                    reason = format!("{key} is compiled in");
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
                        reason = format!("{reason}; {module_name} module state is unknown");
                    }
                    Some(true) => {
                        reason = format!("{reason}; {module_name} is present as a built-in or loaded module");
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
                    if reachability != Reachability::Unknown {
                        reachability = Reachability::Unknown;
                    }
                    reason = format!("{reason}; {gate_reason}");
                }
                Reachability::Reachable => {
                    reason = format!("{reason}; {gate_reason}");
                }
            }
        }

        let poc = validation::poc_for_gate(cve.gate);
        let verdict = match cvedb::emit_kernel_cve(
            report,
            "kernel",
            cve,
            version,
            format!("uname release {release}"),
            reachability,
            reason,
            base_patch,
            base_patch_reason.clone(),
            &poc,
            "Apply the vendor kernel update and confirm the advisory covers this CVE",
        ) {
            Some(verdict) => verdict,
            None => continue,
        };

        match verdict {
            validation::Verdict::Confirmed => {
                open += 1;
            }
            validation::Verdict::Suspected => {
                open += 1;
            }
            validation::Verdict::Unverified => {
                open += 1;
            }
            _ => {}
        }
    }

    if affected == 0 {
        report.info(
            "kernel",
            "cve",
            "no release match in the local CVE table; this does not establish that the kernel has no vulnerabilities",
        );
    } else if open == 0 {
        report.info(
            "kernel",
            "cve",
            format!(
                "{affected} version match(es) ruled out by config, module, or exposure evidence"
            ),
        );
    }

    report.info(
        "kernel",
        "cve",
        "version matching is not exploitability validation; vendor advisories decide backports",
    );
}

fn check_selftests(report: &mut Report) {
    let candidates = [
        "/usr/lib/kselftest",
        "/usr/libexec/kselftest",
        "/usr/lib/linux-tools/kselftest",
    ];

    for candidate in candidates {
        if Path::new(candidate).is_dir() {
            report.info("kernel", "selftests", format!("present at {candidate}"));
            return;
        }
    }

    report.info(
        "kernel",
        "selftests",
        "not installed; only useful for kernel developers",
    );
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


fn config_value<'a>(
    config: &'a Option<HashMap<String, String>>,
    key: &str,
) -> Option<&'a str> {
    return config.as_ref()?.get(key).map(String::as_str);
}

fn config_enabled(
    config: &Option<HashMap<String, String>>,
    key: &str,
) -> Option<bool> {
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
    if let Some(value) = read_sysctl("/proc/sys/kernel/unprivileged_userns_clone") {
        return match value.as_str() {
            "0" => Some(false),
            "1" => Some(true),
            _ => None,
        };
    }

    if let Some(value) = read_sysctl("/proc/sys/user/max_user_namespaces") {
        return match value.parse::<u64>() {
            Ok(0) => Some(false),
            // A positive quota means namespaces can exist; it does not prove
            // that unprivileged callers are allowed to create them.
            Ok(_) => None,
            Err(_) => None,
        };
    }

    return None;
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
                && current_status.map(is_dpkg_installed_status).unwrap_or(false)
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
        assert_eq!(tokens, vec!["root=/dev/sda1", "foo=a b", "single=c d", "escaped=a b"]);
    }

    #[test]
    fn last_parameter_value_uses_last_occurrence() {
        let tokens = parse_kernel_cmdline("mitigations=off mitigations=auto init_on_alloc=0 init_on_alloc=1");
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
        assert_eq!(parse_dpkg_status_version(status, "sample"), Some(String::from("1:2.3-4")));
        assert_eq!(parse_dpkg_status_version(status, "other"), None);
        let held = "Package: held-sample\nStatus: hold ok installed\nVersion: 3.4-1\n";
        assert_eq!(parse_dpkg_status_version(held, "held-sample"), Some(String::from("3.4-1")));
    }

    #[test]
    fn kernel_config_records_not_set_are_false_and_missing_is_unknown() {
        let config = Some(parse_kernel_config("# CONFIG_FOO is not set\nCONFIG_BAR=m\n"));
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
