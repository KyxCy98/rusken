use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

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
    "proprietary module",
    "forced module load",
    "SMP unsupported",
    "forced module unload",
    "machine check",
    "bad page",
    "user-requested taint",
    "kernel oops or panic",
    "ACPI override",
    "kernel warning",
    "staging driver",
    "firmware workaround",
    "out-of-tree module",
    "unsigned module",
    "soft lockup",
    "livepatched",
    "aux taint",
    "struct randomization",
    "test module",
];

pub fn run(context: &ScanContext, report: &mut Report) {
    let identity = match &context.kernel {
        Some(identity) => identity,
        None => {
            report.inaccessible(
                "kernel",
                "uname",
                "the uname syscall failed; kernel identity is unavailable",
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

    if config.is_some() {
        report.clean(
            "kernel",
            "config",
            "kernel configuration is available for CVE gating",
        );
    } else {
        report.inaccessible(
            "kernel",
            "config",
            "no /boot/config or /proc/config.gz; CVE validation is degraded",
        );
    }

    check_version_age(context, &identity.release, report);
    check_cmdline(report);
    check_secure_boot(report);
    check_dkms(&identity.release, report);
    check_modules(report);
    check_initramfs(&identity.release, report);
    check_grub(&identity.release, report);
    check_dmesg(report);
    check_tainted(report);
    check_hardware(report);
    check_attack_surface(report);
    check_cpu_mitigations(report);
    check_kernel_mitigations(report);
    check_backport(context, &identity.release, report);
    check_cves(context, &identity.release, &config, report);
    check_selftests(report);
}

fn parse_kernel_version(release: &str) -> Option<Version> {
    return Version::parse(release);
}

fn is_lts_series(major: u32, minor: u32) -> bool {
    let series = [
        (4, 19),
        (5, 4),
        (5, 10),
        (5, 15),
        (6, 1),
        (6, 6),
        (6, 12),
    ];

    for candidate in series {
        if candidate.0 == major && candidate.1 == minor {
            return true;
        }
    }

    return false;
}

fn check_version_age(context: &ScanContext, release: &str, report: &mut Report) {
    let version = match parse_kernel_version(release) {
        Some(version) => version,
        None => {
            report.suspected(
                Severity::Medium,
                "kernel",
                "kernel age",
                format!("cannot parse release {release}"),
            );
            return;
        }
    };

    if version.major < 5 {
        report.suspected(
            Severity::Medium,
            "kernel",
            "kernel age",
            format!(
                "major {} is old; upgrade to a supported release",
                version.major
            ),
        );
        return;
    }

    if is_lts_series(version.major, version.minor) {
        report.clean(
            "kernel",
            "kernel age",
            format!("LTS series {}.{}", version.major, version.minor),
        );
        return;
    }

    report.clean(
        "kernel",
        "kernel age",
        format!("release {}.{}", version.major, version.minor),
    );

    let _ = context;
}

fn check_cmdline(report: &mut Report) {
    let text = match fs::read_to_string("/proc/cmdline") {
        Ok(text) => text,
        Err(_) => return,
    };

    if text.trim().is_empty() {
        return;
    }

    let mut tokens: Vec<&str> = Vec::new();
    for token in text.split_whitespace() {
        tokens.push(token);
    }

    let banned: &[(&str, Severity, &str)] = &[
        ("mitigations=off", Severity::High, "CPU mitigations are disabled"),
        ("nopti", Severity::High, "page table isolation is disabled"),
        ("nosmap", Severity::High, "SMAP protection is disabled"),
        ("nosmep", Severity::High, "SMEP protection is disabled"),
        ("nokaslr", Severity::Medium, "KASLR is disabled"),
        ("page_poison=0", Severity::Medium, "page poisoning is disabled"),
        ("init_on_alloc=0", Severity::Medium, "allocation initialization is disabled"),
    ];

    for item in banned {
        let mut present = false;
        for token in &tokens {
            if *token == item.0 {
                present = true;
                break;
            }
        }
        if present {
            report.suspected(item.1, "kernel", "cmdline", item.2);
        }
    }

    let mut kaslr_disabled = false;
    for token in &tokens {
        if token.starts_with("nokaslr") {
            kaslr_disabled = true;
            break;
        }
    }
    if kaslr_disabled == false {
        report.clean(
            "kernel",
            "cmdline",
            "KASLR is not disabled on the kernel command line",
        );
    }

    let mut iommu = false;
    for token in &tokens {
        if token.starts_with("iommu=") {
            iommu = true;
            break;
        }
        if *token == "intel_iommu=on" {
            iommu = true;
            break;
        }
        if *token == "amd_iommu=on" {
            iommu = true;
            break;
        }
    }

    if iommu {
        report.clean("kernel", "cmdline", "IOMMU activation is requested");
    } else {
        report.info("kernel", "cmdline", "IOMMU activation is not requested");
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
                state = Some(buffer[4] == 1);
            }
        }
    }

    match state {
        Some(true) => {
            report.clean("kernel", "secure boot", "enabled");
        }
        Some(false) => {
            report.suspected(
                Severity::Medium,
                "kernel",
                "secure boot",
                "disabled",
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
                report.clean(
                    "kernel",
                    "dkms",
                    format!("{module_name} {version_name} is built for {release}"),
                );
            } else {
                report.suspected(
                    Severity::Medium,
                    "kernel",
                    "dkms",
                    format!(
                        "{module_name} {version_name} has no build for {release}"
                    ),
                );
            }
        }
    }
}

fn check_modules(report: &mut Report) {
    let text = match fs::read_to_string("/proc/modules") {
        Ok(text) => text,
        Err(_) => {
            report.inaccessible(
                "kernel",
                "modules",
                "unable to read loaded kernel modules",
            );
            return;
        }
    };

    let mut modules: Vec<String> = Vec::new();

    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let name = match parts.next() {
            Some(name) => name,
            None => continue,
        };
        modules.push(name.replace('_', "-"));
    }

    report.info(
        "kernel",
        "modules",
        format!("{} modules loaded", modules.len()),
    );

    let dangerous = [
        "algif-aead",
        "af-alg",
        "nf-tables",
        "io-uring",
        "esp4",
        "esp6",
        "ksmbd",
    ];

    for candidate in dangerous {
        for module in &modules {
            if module == candidate {
                report.info(
                    "kernel",
                    "module_loaded",
                    format!("{candidate} is loaded"),
                );
                break;
            }
        }
    }
}

fn check_initramfs(release: &str, report: &mut Report) {
    let candidates = [
        format!("/boot/initramfs-{release}.img"),
        format!("/boot/initrd.img-{release}"),
        format!("/boot/initrd-{release}"),
    ];

    for candidate in &candidates {
        if Path::new(candidate).is_file() {
            report.clean(
                "kernel",
                "initramfs",
                format!("image found at {candidate}"),
            );
            return;
        }
    }

    report.suspected(
        Severity::High,
        "kernel",
        "initramfs",
        format!("no initramfs image found for {release}"),
    );
}

fn check_grub(release: &str, report: &mut Report) {
    let candidates = [
        "/boot/grub/grub.cfg",
        "/boot/grub2/grub.cfg",
        "/etc/grub2.cfg",
    ];

    for candidate in candidates {
        let text = match fs::read_to_string(candidate) {
            Ok(text) => text,
            Err(_) => continue,
        };

        if text.contains(release) {
            report.clean(
                "kernel",
                "grub",
                format!("{release} is referenced in {candidate}"),
            );
        } else {
            report.suspected(
                Severity::Medium,
                "kernel",
                "grub",
                format!("{release} is not referenced in {candidate}"),
            );
        }
        return;
    }

    report.info(
        "kernel",
        "grub",
        "GRUB configuration was not found in standard locations",
    );
}

fn check_dmesg(report: &mut Report) {
    let output = match Command::new("dmesg").arg("-T").output() {
        Ok(output) => output,
        Err(_) => {
            report.inaccessible("kernel", "dmesg", "unable to execute dmesg");
            return;
        }
    };

    if output.status.success() == false {
        report.inaccessible(
            "kernel",
            "dmesg",
            "kernel log access denied; check permissions or dmesg_restrict",
        );
        return;
    }

    let text = String::from_utf8_lossy(&output.stdout);
    let patterns = [
        "Kernel panic",
        "Call Trace",
        "BUG:",
        "Oops",
        "general protection fault",
        "WARNING:",
        "UBSAN:",
        "KASAN:",
        "refcount_t: underflow",
        "refcount_t: saturated",
    ];

    let mut hits: Vec<String> = Vec::new();

    for line in text.lines() {
        for pattern in patterns {
            if line.contains(pattern) {
                hits.push(line.trim().to_string());
                break;
            }
        }
        if hits.len() >= 5 {
            break;
        }
    }

    if hits.is_empty() {
        report.clean(
            "kernel",
            "dmesg",
            "no kernel fault or diagnostic patterns detected",
        );
        return;
    }

    report.suspected(
        Severity::High,
        "kernel",
        "dmesg",
        format!(
            "{} diagnostic entries detected: {}",
            hits.len(),
            hits.join(" | ")
        ),
    );
}

fn check_tainted(report: &mut Report) {
    let text = match fs::read_to_string("/proc/sys/kernel/tainted") {
        Ok(text) => text,
        Err(_) => return,
    };

    let value = match text.trim().parse::<u64>() {
        Ok(value) => value,
        Err(_) => return,
    };

    if value == 0 {
        report.clean("kernel", "tainted", "0 (clean)");
        return;
    }

    let mut decoded: Vec<&str> = Vec::new();

    for (index, flag) in TAINT_FLAGS.iter().enumerate() {
        let bit = 1u64 << index;
        if (value & bit) != 0 {
            decoded.push(flag);
        }
    }

    let severity = if (value & (1u64 << 7)) != 0 {
        Severity::High
    } else {
        Severity::Medium
    };

    report.suspected(
        severity,
        "kernel",
        "tainted",
        format!("0x{value:x} [{}]", decoded.join(", ")),
    );
}

fn check_hardware(report: &mut Report) {
    if let Ok(text) = fs::read_to_string("/proc/meminfo") {
        let mut total = String::new();
        let mut available = String::new();

        for line in text.lines() {
            if line.starts_with("MemTotal:") {
                total = line.trim().to_string();
            }
            if line.starts_with("MemAvailable:") {
                available = line.trim().to_string();
            }
        }

        report.info("kernel", "meminfo", format!("{total} | {available}"));
    }

    check_thermal(report);
    check_power_supply(report);
}

fn check_thermal(report: &mut Report) {
    let directory = Path::new("/sys/class/thermal");

    if directory.is_dir() == false {
        return;
    }

    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(_) => return,
    };

    let mut maximum = 0.0f32;
    let mut hot: Vec<String> = Vec::new();

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();

        if name.starts_with("thermal_zone") == false {
            continue;
        }

        let text = match fs::read_to_string(entry.path().join("temp")) {
            Ok(text) => text,
            Err(_) => continue,
        };

        let millidegrees = match text.trim().parse::<f32>() {
            Ok(value) => value,
            Err(_) => continue,
        };

        let celsius = millidegrees / 1000.0;

        if celsius > maximum {
            maximum = celsius;
        }

        if celsius >= 90.0 {
            hot.push(format!("{name}={celsius:.1}C"));
        }
    }

    if hot.is_empty() {
        report.clean(
            "kernel",
            "thermal",
            format!("maximum temperature {maximum:.1}C"),
        );
    } else {
        report.suspected(
            Severity::Medium,
            "kernel",
            "thermal",
            format!("hot zones: {}", hot.join(", ")),
        );
    }
}

fn check_power_supply(report: &mut Report) {
    let directory = Path::new("/sys/class/power_supply");

    if directory.is_dir() == false {
        return;
    }

    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(_) => return,
    };

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let text = match fs::read_to_string(entry.path().join("status")) {
            Ok(text) => text,
            Err(_) => continue,
        };
        report.info("kernel", "power", format!("{name}: {}", text.trim()));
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
    match unprivileged_userns_enabled() {
        Some(true) => {
            report.suspected(
                Severity::Medium,
                "kernel",
                "userns",
                "unprivileged user namespaces are enabled; broad privilege-escalation surface",
            );
        }
        Some(false) => {
            report.clean(
                "kernel",
                "userns",
                "unprivileged user namespaces are disabled",
            );
        }
        None => {
            report.inaccessible(
                "kernel",
                "userns",
                "user namespace state is unknown",
            );
        }
    }
}

fn check_bpf(report: &mut Report) {
    let value = match read_sysctl("/proc/sys/kernel/unprivileged_bpf_disabled") {
        Some(value) => value,
        None => return,
    };

    if value == "0" {
        report.suspected(
            Severity::Medium,
            "kernel",
            "bpf",
            "unprivileged BPF is enabled",
        );
    } else {
        report.clean(
            "kernel",
            "bpf",
            format!("unprivileged_bpf_disabled={value}"),
        );
    }
}

fn check_perf(report: &mut Report) {
    let value = match read_sysctl("/proc/sys/kernel/perf_event_paranoid") {
        Some(value) => value,
        None => return,
    };

    let number = match value.parse::<i32>() {
        Ok(number) => number,
        Err(_) => return,
    };

    if number < 2 {
        report.suspected(
            Severity::Medium,
            "kernel",
            "perf",
            format!("perf_event_paranoid={number}"),
        );
    } else {
        report.clean(
            "kernel",
            "perf",
            format!("perf_event_paranoid={number}"),
        );
    }
}

fn check_kptr(report: &mut Report) {
    let value = match read_sysctl("/proc/sys/kernel/kptr_restrict") {
        Some(value) => value,
        None => return,
    };

    if value == "0" {
        report.suspected(
            Severity::Medium,
            "kernel",
            "kptr_restrict",
            "kernel pointers are exposed; KASLR bypass",
        );
    }
}

fn check_ptrace(report: &mut Report) {
    let value = match read_sysctl("/proc/sys/kernel/yama/ptrace_scope") {
        Some(value) => value,
        None => return,
    };

    if value == "0" {
        report.suspected(
            Severity::Medium,
            "kernel",
            "ptrace",
            "yama ptrace_scope=0; any process can ptrace another",
        );
    }
}

fn check_aslr(report: &mut Report) {
    let value = match read_sysctl("/proc/sys/kernel/randomize_va_space") {
        Some(value) => value,
        None => return,
    };

    if value == "0" {
        report.suspected(
            Severity::High,
            "kernel",
            "aslr",
            "ASLR is disabled",
        );
    } else {
        report.clean(
            "kernel",
            "aslr",
            format!("randomize_va_space={value}"),
        );
    }
}

fn check_mmap_min_addr(report: &mut Report) {
    let value = match read_sysctl("/proc/sys/vm/mmap_min_addr") {
        Some(value) => value,
        None => return,
    };

    let number = match value.parse::<u64>() {
        Ok(number) => number,
        Err(_) => return,
    };

    if number == 0 {
        report.suspected(
            Severity::High,
            "kernel",
            "mmap_min_addr",
            "0; NULL-dereference privilege escalation is possible",
        );
    }
}

fn check_io_uring(report: &mut Report) {
    let value = match read_sysctl("/proc/sys/kernel/io_uring_disabled") {
        Some(value) => value,
        None => return,
    };

    if value == "0" {
        report.info("kernel", "io_uring", "io_uring is enabled");
    } else {
        report.clean(
            "kernel",
            "io_uring",
            format!("io_uring_disabled={value}"),
        );
    }
}

fn check_kexec(report: &mut Report) {
    let value = match read_sysctl("/proc/sys/kernel/kexec_load_disabled") {
        Some(value) => value,
        None => return,
    };

    if value == "0" {
        report.suspected(
            Severity::Medium,
            "kernel",
            "kexec",
            "kexec_load_disabled=0; kexec attack surface is open",
        );
    }
}

fn check_userfaultfd(report: &mut Report) {
    let value = match read_sysctl("/proc/sys/vm/unprivileged_userfaultfd") {
        Some(value) => value,
        None => return,
    };

    if value == "1" {
        report.suspected(
            Severity::Medium,
            "kernel",
            "userfaultfd",
            "unprivileged userfaultfd is enabled",
        );
    }
}

fn check_filesystem_protections(report: &mut Report) {
    let checks = [
        ("/proc/sys/fs/protected_symlinks", "1"),
        ("/proc/sys/fs/protected_hardlinks", "1"),
        ("/proc/sys/fs/protected_fifos", "2"),
        ("/proc/sys/fs/protected_regular", "2"),
    ];

    let mut good = 0usize;
    let mut total = 0usize;

    for item in checks {
        total += 1;
        let value = match read_sysctl(item.0) {
            Some(value) => value,
            None => continue,
        };
        if value == item.1 {
            good += 1;
        }
    }

    if total == 0 {
        return;
    }

    if good == total {
        report.clean(
            "kernel",
            "fs_protected",
            format!("{good}/{total} filesystem guards are enabled"),
        );
    } else {
        report.suspected(
            Severity::Medium,
            "kernel",
            "fs_protected",
            format!("{good}/{total} filesystem guards are enabled"),
        );
    }
}

fn check_cpu_mitigations(report: &mut Report) {
    let directory = Path::new("/sys/devices/system/cpu/vulnerabilities");

    if directory.is_dir() == false {
        report.info("kernel", "cpu_mitigations", "sysfs entry is not present");
        return;
    }

    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(_) => return,
    };

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let text = match fs::read_to_string(entry.path()) {
            Ok(text) => text,
            Err(_) => continue,
        };

        let value = text.trim();

        let severity = if value.contains("Vulnerable") {
            Severity::High
        } else if value.contains("Unknown") {
            Severity::Medium
        } else {
            Severity::Info
        };

        if severity == Severity::Info {
            report.clean("kernel", "cpu_mitig", format!("{name}: {value}"));
        } else {
            report.suspected(
                severity,
                "kernel",
                "cpu_mitig",
                format!("{name}: {value}"),
            );
        }
    }
}

fn check_kernel_mitigations(report: &mut Report) {
    check_lockdown(report);
    check_module_signing(report);
    check_modules_disabled(report);
    check_kallsyms(report);
    check_init_on_alloc(report);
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

fn check_module_signing(report: &mut Report) {
    let value = match read_sysctl("/proc/sys/kernel/module_sig_enforce") {
        Some(value) => value,
        None => return,
    };

    if value == "1" {
        report.clean("kernel", "module_sig", "enforced");
    } else {
        report.suspected(
            Severity::Medium,
            "kernel",
            "module_sig",
            format!("enforced={value}"),
        );
    }
}

fn check_modules_disabled(report: &mut Report) {
    let value = match read_sysctl("/proc/sys/kernel/modules_disabled") {
        Some(value) => value,
        None => return,
    };

    if value == "1" {
        report.clean(
            "kernel",
            "modules_disabled",
            "1; modules cannot be loaded",
        );
    }
}

fn check_kallsyms(report: &mut Report) {
    let text = match fs::read_to_string("/proc/kallsyms") {
        Ok(text) => text,
        Err(_) => return,
    };

    let mut readable = false;

    for line in text.lines().take(50) {
        let mut parts = line.split_whitespace();
        let address = match parts.next() {
            Some(address) => address,
            None => continue,
        };

        if address.len() > 8 && address != "0000000000000000" {
            readable = true;
            break;
        }
    }

    if readable {
        report.info(
            "kernel",
            "kaslr",
            "kernel addresses are readable; kptr_restrict permits it",
        );
    } else {
        report.clean(
            "kernel",
            "kaslr",
            "kallsyms addresses are hidden",
        );
    }
}

fn check_init_on_alloc(report: &mut Report) {
    let value = match read_sysctl("/proc/sys/kernel/init_on_alloc") {
        Some(value) => value,
        None => return,
    };

    if value == "1" {
        report.clean("kernel", "init_on_alloc", value);
    } else {
        report.info("kernel", "init_on_alloc", value);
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
            if Path::new("/var/run/reboot-required").exists() {
                report.suspected(
                    Severity::Medium,
                    "kernel",
                    "reboot_required",
                    "an update is installed but a reboot has not happened",
                );
            }
        }
        Distro::Debian => {
            let package = format!("linux-image-{release}");
            if let Some(version) = debian_package_version(&package) {
                report.info(
                    "kernel",
                    "debian_package",
                    format!("{package} = {version}"),
                );
            }
            if Path::new("/var/run/reboot-required").exists() {
                report.suspected(
                    Severity::Medium,
                    "kernel",
                    "reboot_required",
                    "an update is installed but a reboot has not happened",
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
            report.suspected(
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
                match module_loaded(&modules, module_name) {
                    Some(false) => {
                        reachability = Reachability::NotReachable;
                        reason = format!("{module_name} is not loaded");
                    }
                    None => {
                        if reachability != Reachability::Unknown {
                            reachability = Reachability::Unknown;
                        }
                        reason = format!("{reason}; {module_name} module state is unknown");
                    }
                    Some(true) => {
                        reason = format!("{reason}; {module_name} is loaded");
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
        report.clean(
            "kernel",
            "cve",
            "no release match in the local CVE table",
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
    let boot_path = PathBuf::from(format!("/boot/config-{release}"));
    if let Ok(text) = fs::read_to_string(&boot_path) {
        return Some(parse_kernel_config(&text));
    }

    if Path::new("/proc/config.gz").exists() {
        if let Ok(output) = Command::new("gzip")
            .args(["-dc", "/proc/config.gz"])
            .output()
        {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                return Some(parse_kernel_config(&text));
            }
        }
    }

    let module_path = PathBuf::from(format!("/usr/lib/modules/{release}/config"));
    if let Ok(text) = fs::read_to_string(&module_path) {
        return Some(parse_kernel_config(&text));
    }

    return None;
}

fn parse_kernel_config(text: &str) -> HashMap<String, String> {
    let mut config: HashMap<String, String> = HashMap::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            continue;
        }

        let pair = match trimmed.split_once('=') {
            Some(pair) => pair,
            None => continue,
        };

        let key = pair.0.to_string();
        let value = pair.1.trim_matches('"').to_string();
        config.insert(key, value);
    }

    return config;
}

fn config_enabled(
    config: &Option<HashMap<String, String>>,
    key: &str,
) -> Option<bool> {
    let config = match config {
        Some(config) => config,
        None => return None,
    };

    let value = match config.get(key) {
        Some(value) => value,
        None => return Some(false),
    };

    if value == "y" {
        return Some(true);
    }
    if value == "m" {
        return Some(true);
    }
    return Some(false);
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
    let modules = match modules {
        Some(modules) => modules,
        None => return None,
    };

    for module in modules {
        if module == name {
            return Some(true);
        }
    }

    return Some(false);
}

fn unprivileged_userns_enabled() -> Option<bool> {
    if let Some(value) = read_sysctl("/proc/sys/kernel/apparmor_restrict_unprivileged_userns") {
        if value == "1" {
            return Some(false);
        }
    }

    if let Some(value) = read_sysctl("/proc/sys/kernel/unprivileged_userns_clone") {
        if value == "1" {
            return Some(true);
        }
        return Some(false);
    }

    if let Some(value) = read_sysctl("/proc/sys/user/max_user_namespaces") {
        let parsed = value.parse::<u64>();
        match parsed {
            Ok(number) => {
                if number > 0 {
                    return Some(true);
                }
                return Some(false);
            }
            Err(_) => return None,
        }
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
    let output = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", package])
        .output()
        .ok()?;

    if output.status.success() == false {
        return None;
    }

    let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if version.is_empty() {
        return None;
    }

    return Some(version);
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
    fn lts_detection() {
        assert!(is_lts_series(6, 1));
        assert!(is_lts_series(5, 15));
        assert!(!is_lts_series(6, 7));
    }

    #[test]
    fn config_parsing_and_gating() {
        let config = parse_kernel_config("CONFIG_FOO=y\n# CONFIG_BAR is not set\nCONFIG_BAZ=m\n");
        assert_eq!(config.get("CONFIG_FOO").map(|v| v.as_str()), Some("y"));
        let wrapped = Some(config);
        assert_eq!(config_enabled(&wrapped, "CONFIG_FOO"), Some(true));
        assert_eq!(config_enabled(&wrapped, "CONFIG_BAZ"), Some(true));
        assert_eq!(config_enabled(&wrapped, "CONFIG_MISSING"), Some(false));
        assert_eq!(config_enabled(&None, "CONFIG_FOO"), None);
    }

    #[test]
    fn ubuntu_abi_parsing() {
        assert_eq!(ubuntu_abi("6.8.0-56-generic"), Some(56));
        assert_eq!(ubuntu_abi("6.8.0"), None);
    }

    #[test]
    fn run_does_not_panic() {
        let context = ScanContext::collect();
        let mut report = Report::new();
        run(&context, &mut report);
        assert!(!report.is_empty());
    }

}
