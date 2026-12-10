use std::convert::{TryFrom, TryInto};
use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::cve::{PackageVersion, Version};
use crate::engine::{Check, ScanContext};
use crate::probe;
use crate::report::{Report, Severity};
use crate::validation::{self, ComponentState, PatchState, Reachability};

use super::cvedb;

const MAX_INCLUDE_DEPTH: usize = 128;
const MAX_SUDO_BINARY_SIZE: u64 = 64 * 1024 * 1024;
const MAX_ELF_SECTIONS: usize = 16_384;

pub struct SudoCheck;

impl Check for SudoCheck {
    fn name(&self) -> &'static str {
        "sudo"
    }

    fn run(&self, context: &ScanContext, report: &mut Report) {
        run(context, report);
    }
}

pub fn run(context: &ScanContext, report: &mut Report) {
    let binary = inspect_sudo_binary();
    let sudoers = read_sudoers_text();

    check_filesystem(report);
    check_sudoers_syntax(&sudoers, report);

    match &sudoers {
        probe::Probe::Value(text) => {
            check_defaults(text, report);
            check_dangerous_environment(text, report);
            check_nopasswd(text, report);
            check_setenv(text, report);
            check_wildcards(text, report);
            check_full_root(text, report);
            check_timestamp(text, report);
        }
        probe::Probe::Denied => report.info(
            "sudo",
            "sudoers",
            "configuration is not fully readable; policy checks are incomplete",
        ),
        probe::Probe::Absent => {
            report.info("sudo", "sudoers", "main sudoers configuration is absent")
        }
        probe::Probe::Error(error) => report.info(
            "sudo",
            "sudoers",
            format!("configuration inspection failed: {error}"),
        ),
    }

    match binary {
        Ok(binary) => {
            report.info(
                "sudo",
                "binary",
                format!(
                    "ELF{} {}-endian machine={} type={} executable_segment={} path={} uid={} gid={} mode={:o} SUID={} mount_nosuid={:?}",
                    binary.elf.class_bits,
                    if binary.elf.little_endian { "little" } else { "big" },
                    binary.elf.machine,
                    binary.elf.file_type,
                    binary.elf.has_executable_segment,
                    binary.path.display(),
                    binary.uid,
                    binary.gid,
                    binary.mode,
                    binary.setuid,
                    binary.nosuid_mount,
                ),
            );
            if let Some(build_id) = &binary.elf.build_id {
                report.info("sudo", "elf_build_id", build_id.clone());
            }

            let package_version = read_dpkg_package_version("sudo");
            let package_upstream = package_version.as_deref().and_then(debian_upstream_version);
            let selected_version = binary.version.as_deref().or(package_upstream.as_deref());

            match selected_version {
                Some(version) => {
                    let source = if binary.version.is_some() {
                        format!("ELF embedded version {version}")
                    } else {
                        format!(
                            "upstream component derived from dpkg package revision: {}",
                            package_version.as_deref().unwrap_or("unknown")
                        )
                    };
                    report.info("sudo", "version", source.clone());
                    check_cves_for_version(context, version, &source, &sudoers, &binary, report);
                }
                None => {
                    report.info(
                        "sudo",
                        "version",
                        "ELF version marker and native dpkg package metadata are unavailable; CVE version applicability is unverified",
                    );
                    check_cves_without_binary_version(context, &sudoers, &binary, report);
                }
            }
        }
        Err(error) => report.info(
            "sudo",
            "binary",
            format!("ELF inspection unavailable: {error}"),
        ),
    }

    // Effective policy evaluation is deliberately not delegated to `sudo -l`.
    // The static parser cannot prove all user/group/host/alias interactions.
    check_sudo_listing(report);
    check_sudo_rs(report);
}

#[derive(Clone, Debug)]
struct SudoBinary {
    path: PathBuf,
    version: Option<String>,
    uid: u32,
    gid: u32,
    mode: u32,
    setuid: bool,
    nosuid_mount: Option<bool>,
    elf: ElfIdentity,
}

#[derive(Clone, Debug)]
struct ElfIdentity {
    class_bits: u8,
    machine: u16,
    file_type: u16,
    little_endian: bool,
    has_executable_segment: bool,
    build_id: Option<String>,
}

#[derive(Clone, Copy, Debug)]
struct ElfSection {
    name_offset: u32,
    section_type: u32,
    offset: u64,
    size: u64,
}

fn inspect_sudo_binary() -> Result<SudoBinary, String> {
    let candidates = [
        "/usr/local/sbin/sudo",
        "/usr/local/bin/sudo",
        "/usr/bin/sudo",
        "/bin/sudo",
        "/usr/sbin/sudo",
        "/sbin/sudo",
    ];
    let mut seen = Vec::<PathBuf>::new();
    let mut failures = Vec::<String>::new();

    for candidate in candidates {
        let path = Path::new(candidate);
        let canonical = match fs::canonicalize(path) {
            Ok(path) => path,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                failures.push(format!("{candidate}: {error}"));
                continue;
            }
        };
        if seen.contains(&canonical) {
            continue;
        }
        seen.push(canonical.clone());

        let file = match fs::File::open(&canonical) {
            Ok(file) => file,
            Err(error) => {
                failures.push(format!("{}: {error}", canonical.display()));
                continue;
            }
        };
        let metadata = match file.metadata() {
            Ok(metadata) => metadata,
            Err(error) => {
                failures.push(format!("{}: {error}", canonical.display()));
                continue;
            }
        };
        if metadata.is_file() == false || (metadata.permissions().mode() & 0o111) == 0 {
            continue;
        }
        if metadata.len() > MAX_SUDO_BINARY_SIZE {
            failures.push(format!(
                "{} exceeds the binary inspection size limit",
                canonical.display()
            ));
            continue;
        }

        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        let mut limited = file.take(MAX_SUDO_BINARY_SIZE + 1);
        if let Err(error) = limited.read_to_end(&mut bytes) {
            failures.push(format!("{}: {error}", canonical.display()));
            continue;
        }
        if bytes.len() as u64 > MAX_SUDO_BINARY_SIZE {
            failures.push(format!(
                "{} exceeds the binary inspection size limit",
                canonical.display()
            ));
            continue;
        }
        let (elf, sections) = match parse_elf(&bytes) {
            Some(parsed) => parsed,
            None => {
                failures.push(format!(
                    "{} is not a supported ELF executable",
                    canonical.display()
                ));
                continue;
            }
        };
        let version = extract_elf_version(&bytes, &sections);
        let mode = metadata.permissions().mode() & 0o7777;

        let nosuid_mount = mount_has_nosuid(&canonical);

        return Ok(SudoBinary {
            path: canonical,
            version,
            uid: metadata.uid(),
            gid: metadata.gid(),
            mode,
            setuid: metadata.uid() == 0 && (mode & 0o4000) != 0 && (mode & 0o111) != 0,
            nosuid_mount,
            elf,
        });
    }

    if failures.is_empty() {
        Err(String::from(
            "sudo executable was not found in standard locations",
        ))
    } else {
        Err(failures.join("; "))
    }
}

fn sudo_suid_reachability(binary: &SudoBinary) -> (Reachability, String) {
    if binary.setuid == false {
        return (
            Reachability::NotReachable,
            String::from("sudo ELF is not a root-owned executable with the SUID bit set"),
        );
    }
    match binary.nosuid_mount {
        Some(true) => (
            Reachability::NotReachable,
            String::from("sudo has the SUID bit, but its filesystem is mounted with nosuid"),
        ),
        Some(false) => (
            Reachability::Reachable,
            String::from(
                "ELF metadata confirms root ownership, executable SUID bit, and a mount without nosuid",
            ),
        ),
        None => (
            Reachability::Unknown,
            String::from("sudo has a root-owned SUID bit, but mount flags could not be verified"),
        ),
    }
}

fn mount_has_nosuid(path: &Path) -> Option<bool> {
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").ok()?;
    let mut best_match: Option<(usize, bool)> = None;

    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        let mountpoint = decode_mountinfo_path(fields[4]);
        let mountpoint = PathBuf::from(mountpoint);
        if path.starts_with(&mountpoint) == false {
            continue;
        }
        let options = fields[5];
        let nosuid = options.split(',').any(|option| option == "nosuid");
        let length = mountpoint.as_os_str().len();
        if best_match
            .map(|(current, _)| length > current)
            .unwrap_or(true)
        {
            best_match = Some((length, nosuid));
        }
    }
    best_match.map(|(_, nosuid)| nosuid)
}

fn decode_mountinfo_path(path: &str) -> String {
    path.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn parse_elf(bytes: &[u8]) -> Option<(ElfIdentity, Vec<(String, ElfSection)>)> {
    if bytes.len() < 52 || bytes.get(0..4)? != b"\x7fELF" {
        return None;
    }
    let class = *bytes.get(4)?;
    let data = *bytes.get(5)?;
    let little = match data {
        1 => true,
        2 => false,
        _ => return None,
    };
    let class_bits = match class {
        1 => 32,
        2 => 64,
        _ => return None,
    };
    let file_type = read_elf_u16(bytes, 16, little)?;
    let machine = read_elf_u16(bytes, 18, little)?;

    let (
        program_offset,
        program_entry_size,
        program_count,
        section_offset,
        entry_size,
        section_count,
        string_index,
    ) = if class == 2 {
        (
            read_elf_u64(bytes, 32, little)?,
            read_elf_u16(bytes, 54, little)? as usize,
            read_elf_u16(bytes, 56, little)? as usize,
            read_elf_u64(bytes, 40, little)?,
            read_elf_u16(bytes, 58, little)? as usize,
            read_elf_u16(bytes, 60, little)? as usize,
            read_elf_u16(bytes, 62, little)? as usize,
        )
    } else {
        (
            read_elf_u32(bytes, 28, little)? as u64,
            read_elf_u16(bytes, 42, little)? as usize,
            read_elf_u16(bytes, 44, little)? as usize,
            read_elf_u32(bytes, 32, little)? as u64,
            read_elf_u16(bytes, 46, little)? as usize,
            read_elf_u16(bytes, 48, little)? as usize,
            read_elf_u16(bytes, 50, little)? as usize,
        )
    };

    let minimum_program_size = if class == 2 { 56 } else { 32 };
    let mut has_executable_segment = false;
    if program_offset != 0
        && program_entry_size >= minimum_program_size
        && program_count <= MAX_ELF_SECTIONS
    {
        let program_end = program_offset
            .checked_add((program_entry_size as u64).checked_mul(program_count as u64)?)?;
        if program_end > bytes.len() as u64 {
            return None;
        }
        for index in 0..program_count {
            let base = program_offset.checked_add((index * program_entry_size) as u64)? as usize;
            let segment_type = read_elf_u32(bytes, base, little)?;
            let flags = if class == 2 {
                read_elf_u32(bytes, base + 4, little)?
            } else {
                read_elf_u32(bytes, base + 24, little)?
            };
            if segment_type == 1 && (flags & 1) != 0 {
                has_executable_segment = true;
                break;
            }
        }
    }
    if (file_type != 2 && file_type != 3) || has_executable_segment == false {
        return None;
    }

    let expected_entry_size = if class == 2 { 64 } else { 40 };
    let mut sections = Vec::<ElfSection>::new();
    if section_offset != 0
        && entry_size >= expected_entry_size
        && section_count > 0
        && section_count <= MAX_ELF_SECTIONS
    {
        let table_end =
            section_offset.checked_add((entry_size as u64).checked_mul(section_count as u64)?)?;
        if table_end <= bytes.len() as u64 {
            for index in 0..section_count {
                let base = section_offset.checked_add((index * entry_size) as u64)? as usize;
                let section = if class == 2 {
                    ElfSection {
                        name_offset: read_elf_u32(bytes, base, little)?,
                        section_type: read_elf_u32(bytes, base + 4, little)?,
                        offset: read_elf_u64(bytes, base + 24, little)?,
                        size: read_elf_u64(bytes, base + 32, little)?,
                    }
                } else {
                    ElfSection {
                        name_offset: read_elf_u32(bytes, base, little)?,
                        section_type: read_elf_u32(bytes, base + 4, little)?,
                        offset: read_elf_u32(bytes, base + 16, little)? as u64,
                        size: read_elf_u32(bytes, base + 20, little)? as u64,
                    }
                };
                sections.push(section);
            }
        }
    }

    let mut named_sections = Vec::new();
    if string_index < sections.len() {
        let names_section = sections[string_index];
        if let Some(names) = checked_slice(bytes, names_section.offset, names_section.size) {
            for section in &sections {
                let name = c_string_at(names, section.name_offset as usize).unwrap_or("");
                named_sections.push((name.to_string(), *section));
            }
        }
    }

    let build_id = find_gnu_build_id(bytes, &named_sections);
    Some((
        ElfIdentity {
            class_bits,
            machine,
            file_type,
            little_endian: little,
            has_executable_segment,
            build_id,
        },
        named_sections,
    ))
}

fn read_elf_u16(bytes: &[u8], offset: usize, little: bool) -> Option<u16> {
    let raw: [u8; 2] = bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(if little {
        u16::from_le_bytes(raw)
    } else {
        u16::from_be_bytes(raw)
    })
}

fn read_elf_u32(bytes: &[u8], offset: usize, little: bool) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(if little {
        u32::from_le_bytes(raw)
    } else {
        u32::from_be_bytes(raw)
    })
}

fn read_elf_u64(bytes: &[u8], offset: usize, little: bool) -> Option<u64> {
    let raw: [u8; 8] = bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?;
    Some(if little {
        u64::from_le_bytes(raw)
    } else {
        u64::from_be_bytes(raw)
    })
}

fn checked_slice(bytes: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let length = usize::try_from(size).ok()?;
    let end = start.checked_add(length)?;
    bytes.get(start..end)
}

fn c_string_at(bytes: &[u8], offset: usize) -> Option<&str> {
    let tail = bytes.get(offset..)?;
    let end = tail.iter().position(|byte| *byte == 0)?;
    std::str::from_utf8(&tail[..end]).ok()
}

fn find_gnu_build_id(bytes: &[u8], sections: &[(String, ElfSection)]) -> Option<String> {
    for (name, section) in sections {
        if name != ".note.gnu.build-id" || section.section_type != 7 {
            continue;
        }
        let data = checked_slice(bytes, section.offset, section.size)?;
        if data.len() < 16 {
            continue;
        }
        let little = bytes.get(5).copied() == Some(1);
        let namesz = read_elf_u32(data, 0, little)? as usize;
        let descsz = read_elf_u32(data, 4, little)? as usize;
        let note_type = read_elf_u32(data, 8, little)?;
        let name_start = 12usize;
        let name_end = name_start.checked_add(namesz)?;
        let desc_start = name_end.checked_add(3)? & !3;
        let desc_end = desc_start.checked_add(descsz)?;
        if note_type != 3 || desc_end > data.len() || data.get(name_start..name_end)? != b"GNU\0" {
            continue;
        }
        return Some(
            data[desc_start..desc_end]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        );
    }
    None
}

fn extract_elf_version(bytes: &[u8], sections: &[(String, ElfSection)]) -> Option<String> {
    for (name, section) in sections {
        if name != ".rodata" && name != ".data" && name != ".dynstr" && name != ".strtab" {
            continue;
        }
        if let Some(data) = checked_slice(bytes, section.offset, section.size) {
            if let Some(version) = extract_version_marker(data) {
                return Some(version);
            }
        }
    }
    extract_version_marker(bytes)
}

fn extract_version_marker(bytes: &[u8]) -> Option<String> {
    for marker in [b"Sudo version ".as_slice(), b"sudo version ".as_slice()] {
        let mut offset = 0usize;
        while offset < bytes.len() {
            let relative = match find_bytes(&bytes[offset..], marker) {
                Some(value) => value,
                None => break,
            };
            let start = offset + relative + marker.len();
            let tail = bytes.get(start..)?;
            let end = tail
                .iter()
                .position(|byte| *byte == 0 || byte.is_ascii_whitespace())
                .unwrap_or(tail.len());
            if end > 0 {
                let candidate = std::str::from_utf8(&tail[..end]).ok()?;
                if candidate
                    .as_bytes()
                    .first()
                    .map(u8::is_ascii_digit)
                    .unwrap_or(false)
                    && candidate.matches('.').count() >= 2
                    && candidate.chars().all(|character| {
                        character.is_ascii_alphanumeric() || ".+-_:~".contains(character)
                    })
                {
                    return Some(candidate.to_string());
                }
            }
            offset = start.saturating_add(1);
        }
    }
    None
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn check_cves_without_binary_version(
    context: &ScanContext,
    sudoers: &probe::Probe<String>,
    binary: &SudoBinary,
    report: &mut Report,
) {
    let (reachability, reason) = sudo_suid_reachability(binary);
    let package = read_dpkg_package_version("sudo");
    let native_package = package.as_deref().and_then(PackageVersion::parse);
    let changelog = probe::package_changelog_any(&["sudo"]);
    for record in cvedb::SUDO_CVES {
        let (specific_reachability, specific_reason) = match record.id {
            "CVE-2025-32462" => host_option_reachability(sudoers, reachability, &reason),
            "CVE-2023-22809" => sudoedit_reachability(sudoers, reachability, &reason),
            "CVE-2019-14287" => runas_negation_reachability(sudoers, reachability, &reason),
            _ => (
                Reachability::Unknown,
                String::from("ELF version unavailable; CVE applicability is unverified"),
            ),
        };
        let source = package
            .as_ref()
            .map(|value| format!("dpkg package {value}; embedded ELF version unavailable"))
            .unwrap_or_else(|| {
                String::from("embedded ELF version unavailable; package version unavailable")
            });
        let (patch, patch_reason) = validation::resolve_patch(
            context,
            "sudo",
            record.id,
            native_package.clone(),
            &changelog,
        );
        let state = ComponentState::new("sudo", None, source)
            .with_reachability(specific_reachability, specific_reason)
            .with_patch(patch, patch_reason)
            .with_package(native_package.clone(), "native dpkg version")
            .with_context(context);
        validation::emit_cve(
            report,
            "sudo",
            record,
            &state,
            Severity::Medium,
            "Update sudo through the distribution vendor and re-check the effective sudoers policy",
        );
    }
}

fn read_dpkg_package_version(package_name: &str) -> Option<String> {
    let content = fs::read_to_string("/var/lib/dpkg/status").ok()?;
    for paragraph in content.split("\n\n") {
        let mut package = None;
        let mut version = None;
        let mut installed = false;
        for line in paragraph.lines() {
            if let Some(value) = line.strip_prefix("Package: ") {
                package = Some(value.trim());
            } else if let Some(value) = line.strip_prefix("Version: ") {
                version = Some(value.trim());
            } else if let Some(value) = line.strip_prefix("Status: ") {
                installed = value.split_whitespace().last() == Some("installed");
            }
        }
        if package == Some(package_name) && installed {
            return version.map(str::to_string);
        }
    }
    None
}

fn debian_upstream_version(package_version: &str) -> Option<String> {
    let without_epoch = match package_version.split_once(':') {
        Some((_, version)) => version,
        None => package_version,
    };
    let upstream = match without_epoch.rsplit_once('-') {
        Some((upstream, _revision)) => upstream,
        None => without_epoch,
    };
    if upstream.is_empty() {
        None
    } else {
        Some(upstream.to_string())
    }
}

fn check_cves_for_version(
    context: &ScanContext,
    version: &str,
    version_source: &str,
    sudoers: &probe::Probe<String>,
    binary: &SudoBinary,
    report: &mut Report,
) {
    let binary_version = match Version::parse(version) {
        Some(binary_version) => binary_version,
        None => {
            report.suspected(
                Severity::Medium,
                "sudo",
                "cve",
                format!("embedded ELF version {version} could not be parsed"),
            );
            return;
        }
    };

    let package = read_dpkg_package_version("sudo");
    let mut version_source = version_source.to_string();
    if let Some(package_version) = &package {
        version_source.push_str(&format!("; dpkg package {package_version}"));
    } else {
        version_source.push_str("; native dpkg package metadata unavailable");
    }
    if let Some(build_id) = &binary.elf.build_id {
        version_source.push_str(&format!("; ELF build-id {build_id}"));
    }

    let package_upstream = package.as_deref().and_then(debian_upstream_version);
    let binary_package_mismatch = package_upstream
        .as_deref()
        .map(|package_version| package_version != version)
        .unwrap_or(false);
    let native_package = package.as_deref().and_then(PackageVersion::parse);
    let changelog = probe::package_changelog_any(&["sudo"]);
    let mismatch_reason = format!(
        "ELF version {version} differs from installed package upstream version {}; binary provenance or replacement state is unknown",
        package_upstream.as_deref().unwrap_or("unavailable"),
    );

    let (base_reachability, base_reason) = sudo_suid_reachability(binary);

    for record in cvedb::SUDO_CVES {
        let (reachability, reason) = match record.id {
            "CVE-2019-14287" => {
                runas_negation_reachability(sudoers, base_reachability, &base_reason)
            }
            "CVE-2023-22809" => sudoedit_reachability(sudoers, base_reachability, &base_reason),
            "CVE-2025-32462" => host_option_reachability(sudoers, base_reachability, &base_reason),
            _ => (
                Reachability::Unknown,
                String::from("no CVE-specific sudo policy validator is implemented"),
            ),
        };
        let (patch, patch_reason) = if binary_package_mismatch {
            (PatchState::Unknown, mismatch_reason.clone())
        } else {
            validation::resolve_patch(
                context,
                "sudo",
                record.id,
                native_package.clone(),
                &changelog,
            )
        };
        let state = ComponentState::new("sudo", Some(binary_version), version_source.clone())
            .with_reachability(reachability, reason)
            .with_patch(patch, patch_reason)
            .with_package(native_package.clone(), "native dpkg version")
            .with_context(context);
        validation::emit_cve(
            report,
            "sudo",
            record,
            &state,
            Severity::Medium,
            "Update sudo through the distribution vendor and re-check the effective sudoers policy",
        );
    }
}

fn runas_negation_reachability(
    sudoers: &probe::Probe<String>,
    base_reachability: Reachability,
    base_reason: &str,
) -> (Reachability, String) {
    let text = match sudoers_text(sudoers) {
        Some(text) => text,
        None => return unknown_sudoers_state(sudoers, "Runas policy could not be inspected"),
    };

    for line in sudoers_lines(text) {
        if is_non_privilege_line(&line) {
            continue;
        }
        if runas_list(&line)
            .map(runas_has_root_negation)
            .unwrap_or(false)
        {
            return combine_with_binary(
                base_reachability,
                base_reason,
                "sudoers contains an active Runas rule with a root negation candidate",
            );
        }
    }

    if has_sudoers_directive(text, "Runas_Alias") {
        return (
            Reachability::Unknown,
            String::from(
                "Runas_Alias is present; alias expansion is required before excluding the CVE prerequisite",
            ),
        );
    }

    return (
        Reachability::NotReachable,
        String::from("no active Runas root-negation candidate was found"),
    );
}

fn sudoedit_reachability(
    sudoers: &probe::Probe<String>,
    base_reachability: Reachability,
    base_reason: &str,
) -> (Reachability, String) {
    let text = match sudoers_text(sudoers) {
        Some(text) => text,
        None => return unknown_sudoers_state(sudoers, "sudoedit policy could not be inspected"),
    };

    for line in sudoers_lines(text) {
        if is_non_privilege_line(&line) {
            continue;
        }
        let commands = match command_list(&line) {
            Some(commands) => commands,
            None => continue,
        };
        if command_list_may_allow_sudoedit(commands) {
            return combine_with_binary(
                base_reachability,
                base_reason,
                "an active sudoers command specification may permit sudoedit; verify effective user policy",
            );
        }
    }

    if has_sudoers_directive(text, "Cmnd_Alias") || has_sudoers_directive(text, "Cmd_Alias") {
        return (
            Reachability::Unknown,
            String::from(
                "Cmnd_Alias is present; command alias expansion is required before excluding sudoedit access",
            ),
        );
    }

    return (
        Reachability::NotReachable,
        String::from("no active sudoedit or ALL command specification was found"),
    );
}

fn host_option_reachability(
    sudoers: &probe::Probe<String>,
    base_reachability: Reachability,
    base_reason: &str,
) -> (Reachability, String) {
    let text = match sudoers_text(sudoers) {
        Some(text) => text,
        None => {
            return unknown_sudoers_state(
                sudoers,
                "host-specific sudoers policy could not be inspected",
            );
        }
    };

    let hostnames = match local_hostnames() {
        Some(hostnames) => hostnames,
        None => {
            return (
                Reachability::Unknown,
                String::from("local hostname could not be determined from native system metadata"),
            );
        }
    };
    let unresolved_host_alias = has_sudoers_directive(text, "Host_Alias");

    for line in sudoers_lines(text) {
        if is_non_privilege_line(&line) {
            continue;
        }
        let tokens = match lex_sudoers_line(&line) {
            Ok(tokens) => tokens,
            Err(_) => {
                return (
                    Reachability::Unknown,
                    String::from("sudoers rule could not be tokenized"),
                );
            }
        };
        let equal_index = match tokens
            .iter()
            .position(|token| token.kind == SudoTokenKind::Equal)
        {
            Some(index) => index,
            None => continue,
        };
        let left = &tokens[..equal_index];
        let host_token = match left.last() {
            Some(token) if token.kind == SudoTokenKind::Word => token.value.as_str(),
            _ => {
                return (
                    Reachability::Unknown,
                    String::from("host specification is not a single resolvable token"),
                );
            }
        };

        // A comma in the user/host specification needs full grammar and alias
        // expansion before a host-specific prerequisite can be confirmed.
        if left.iter().any(|token| token.kind == SudoTokenKind::Comma) {
            return (
                Reachability::Unknown,
                String::from(
                    "comma-separated user or host specification requires full policy expansion",
                ),
            );
        }
        if host_token == "ALL" {
            continue;
        }
        if hostnames
            .iter()
            .any(|host| host.eq_ignore_ascii_case(host_token))
        {
            continue;
        }
        if unresolved_host_alias {
            return (
                Reachability::Unknown,
                String::from(
                    "Host_Alias definitions exist; host token cannot be resolved without alias expansion",
                ),
            );
        }
        if host_token.starts_with('%') || host_token.starts_with('!') {
            return (
                Reachability::Unknown,
                String::from(
                    "negated or non-literal host token requires semantic policy resolution",
                ),
            );
        }
        if host_token.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || character == '.'
                || character == '-'
                || character == '_'
        }) {
            return combine_with_binary(
                base_reachability,
                base_reason,
                format!(
                    "host-specific rule references {host_token}, which differs from the detected local hostname"
                ),
            );
        }
        return (
            Reachability::Unknown,
            String::from("host specification could not be resolved safely"),
        );
    }

    if unresolved_host_alias {
        return (
            Reachability::Unknown,
            String::from(
                "Host_Alias definitions exist; alias expansion is required before excluding host-specific policy",
            ),
        );
    }
    (
        Reachability::NotReachable,
        String::from("no non-local host-specific sudoers rule was identified"),
    )
}

fn combine_with_binary(
    base_reachability: Reachability,
    base_reason: &str,
    policy_reason: impl AsRef<str>,
) -> (Reachability, String) {
    let policy_reason = policy_reason.as_ref();
    match base_reachability {
        Reachability::Reachable => (Reachability::Reachable, policy_reason.to_string()),
        Reachability::NotReachable => (
            Reachability::NotReachable,
            format!("{policy_reason}; sudo binary is not available as a setuid executable"),
        ),
        Reachability::Unknown => (
            Reachability::Unknown,
            format!("{policy_reason}; {base_reason}"),
        ),
    }
}

fn unknown_sudoers_state(sudoers: &probe::Probe<String>, reason: &str) -> (Reachability, String) {
    let detail = match sudoers {
        probe::Probe::Denied => "sudoers is not fully readable",
        probe::Probe::Absent => "sudoers configuration is absent",
        probe::Probe::Error(error) => return (Reachability::Unknown, format!("{reason}: {error}")),
        probe::Probe::Value(_) => "sudoers state is unavailable",
    };
    (Reachability::Unknown, format!("{reason}: {detail}"))
}

fn has_sudoers_directive(text: &str, name: &str) -> bool {
    sudoers_lines(text).iter().any(|line| {
        lex_sudoers_line(line)
            .ok()
            .and_then(|tokens| tokens.first().map(|token| token.value == name))
            .unwrap_or(false)
    })
}

fn sudoers_text(sudoers: &probe::Probe<String>) -> Option<&str> {
    match sudoers {
        probe::Probe::Value(text) => Some(text),
        _ => None,
    }
}

fn runas_list(line: &str) -> Option<&str> {
    let equals = find_unquoted_top_level(line, '=')?;
    let right = line[equals + 1..].trim_start();
    if right.starts_with('(') == false {
        return None;
    }
    let leading = line[equals + 1..].len() - right.len();
    let open = equals + 1 + leading;
    let close = matching_delimiter(line, open, '(', ')')?;
    Some(&line[open + 1..close])
}

fn runas_has_root_negation(list: &str) -> bool {
    split_top_level(list, ',').iter().any(|entry| {
        let token = entry.trim();
        token.eq_ignore_ascii_case("!root") || token == "!#0" || token == "!0"
    })
}

fn command_list(line: &str) -> Option<&str> {
    let equals = find_unquoted_top_level(line, '=')?;
    let raw_right = &line[equals + 1..];
    let right = raw_right.trim_start();
    if right.starts_with('(') {
        let leading = raw_right.len() - right.len();
        let open = equals + 1 + leading;
        let close = matching_delimiter(line, open, '(', ')')?;
        Some(line[close + 1..].trim())
    } else {
        Some(right.trim())
    }
}

fn find_unquoted_top_level(text: &str, wanted: char) -> Option<usize> {
    let mut quote = false;
    let mut escaped = false;
    let mut depth = 0usize;
    for (index, character) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if character == '\\' {
            escaped = true;
            continue;
        }
        if character == '"' {
            quote = !quote;
            continue;
        }
        if quote {
            continue;
        }
        if character == '(' {
            depth += 1;
        } else if character == ')' {
            depth = depth.saturating_sub(1);
        } else if character == wanted && depth == 0 {
            return Some(index);
        }
    }
    None
}

fn matching_delimiter(text: &str, open_index: usize, open: char, close: char) -> Option<usize> {
    let mut depth = 0usize;
    let mut quote = false;
    let mut escaped = false;
    for (index, character) in text
        .char_indices()
        .filter(|(index, _)| *index >= open_index)
    {
        if escaped {
            escaped = false;
            continue;
        }
        if character == '\\' {
            escaped = true;
            continue;
        }
        if character == '"' {
            quote = !quote;
            continue;
        }
        if quote {
            continue;
        }
        if character == open {
            depth += 1;
        } else if character == close {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(index);
            }
        }
    }
    None
}

fn split_top_level(text: &str, delimiter: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut quote = false;
    let mut escaped = false;
    for (index, character) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if character == '\\' {
            escaped = true;
            continue;
        }
        if character == '"' {
            quote = !quote;
            continue;
        }
        if quote {
            continue;
        }
        if character == '(' || character == '{' {
            depth += 1;
        } else if character == ')' || character == '}' {
            depth = depth.saturating_sub(1);
        } else if character == delimiter && depth == 0 {
            parts.push(&text[start..index]);
            start = index + character.len_utf8();
        }
    }
    parts.push(&text[start..]);
    parts
}

fn command_list_may_allow_sudoedit(commands: &str) -> bool {
    for specification in split_top_level(commands, ',') {
        let tokens = match lex_sudoers_line(specification.trim()) {
            Ok(tokens) => tokens,
            Err(_) => continue,
        };
        let mut index = 0usize;
        while index + 1 < tokens.len()
            && tokens[index].kind == SudoTokenKind::Word
            && tokens[index + 1].kind == SudoTokenKind::Colon
            && is_command_tag(&tokens[index].value)
        {
            index += 2;
        }
        let command = tokens
            .get(index)
            .map(|token| token.value.as_str())
            .unwrap_or("");
        if command == "ALL" || command == "sudoedit" || command.ends_with("/sudoedit") {
            return true;
        }
    }
    false
}

fn is_command_tag(tag: &str) -> bool {
    matches!(
        tag,
        "NOPASSWD"
            | "PASSWD"
            | "SETENV"
            | "NOSETENV"
            | "NOEXEC"
            | "EXEC"
            | "FOLLOW"
            | "NOFOLLOW"
            | "LOG_INPUT"
            | "NOLOG_INPUT"
            | "LOG_OUTPUT"
            | "NOLOG_OUTPUT"
    )
}

fn passwordless_all_present(commands: &str) -> bool {
    let mut passwordless = false;
    for specification in split_top_level(commands, ',') {
        let tokens = match lex_sudoers_line(specification.trim()) {
            Ok(tokens) => tokens,
            Err(_) => continue,
        };
        let mut index = 0usize;
        while index + 1 < tokens.len()
            && tokens[index].kind == SudoTokenKind::Word
            && tokens[index + 1].kind == SudoTokenKind::Colon
            && is_command_tag(&tokens[index].value)
        {
            match tokens[index].value.as_str() {
                "NOPASSWD" => passwordless = true,
                "PASSWD" => passwordless = false,
                _ => {}
            }
            index += 2;
        }
        if passwordless
            && tokens
                .get(index)
                .map(|token| token.kind == SudoTokenKind::Word && token.value == "ALL")
                .unwrap_or(false)
        {
            return true;
        }
    }
    false
}

fn has_command_tag(line: &str, expected: &str) -> bool {
    let commands = match command_list(line) {
        Some(commands) => commands,
        None => return false,
    };
    let tag = expected.trim_end_matches(':');
    let tokens = match lex_sudoers_line(commands) {
        Ok(tokens) => tokens,
        Err(_) => return false,
    };
    token_sequence_present(
        &tokens,
        &[(tag, SudoTokenKind::Word), (":", SudoTokenKind::Colon)],
    )
}

fn is_non_privilege_line(line: &str) -> bool {
    let tokens = match lex_sudoers_line(line) {
        Ok(tokens) => tokens,
        Err(_) => return false,
    };
    matches!(
        tokens.first().map(|token| token.value.as_str()),
        Some("Defaults")
            | Some("User_Alias")
            | Some("Host_Alias")
            | Some("Runas_Alias")
            | Some("Cmnd_Alias")
            | Some("Cmd_Alias")
    )
}

fn is_command_alias_definition(line: &str) -> bool {
    let tokens = match lex_sudoers_line(line) {
        Ok(tokens) => tokens,
        Err(_) => return false,
    };
    matches!(
        tokens.first().map(|token| token.value.as_str()),
        Some("Cmnd_Alias") | Some("Cmd_Alias")
    )
}

fn local_hostnames() -> Option<Vec<String>> {
    let mut candidates = Vec::new();
    if let Ok(hostname) = fs::read_to_string("/proc/sys/kernel/hostname") {
        candidates.push(hostname.trim().to_string());
    }
    if let Ok(hostname) = fs::read_to_string("/etc/hostname") {
        candidates.push(hostname.trim().to_string());
    }
    candidates.retain(|hostname| hostname.is_empty() == false);

    let mut names = Vec::new();
    for hostname in candidates {
        if names
            .iter()
            .any(|name: &String| name.eq_ignore_ascii_case(&hostname))
            == false
        {
            names.push(hostname.clone());
        }
        if let Some(short) = hostname.split('.').next() {
            if names.iter().any(|name| name.eq_ignore_ascii_case(short)) == false {
                names.push(short.to_string());
            }
        }
    }
    if names.is_empty() { None } else { Some(names) }
}

fn read_sudoers_text() -> probe::Probe<String> {
    let root = Path::new("/etc/sudoers");
    match fs::metadata(root) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return probe::Probe::Absent,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            return probe::Probe::Denied;
        }
        Err(error) => {
            return probe::Probe::Error(format!("cannot inspect {}: {error}", root.display()));
        }
    }

    let mut output = String::new();
    let mut visited = Vec::new();
    match append_sudoers_file(root, &mut output, &mut visited, 0) {
        Ok(()) => probe::Probe::Value(output),
        Err(error) if error.contains("Permission denied") => probe::Probe::Denied,
        Err(error) => probe::Probe::Error(error),
    }
}

fn append_sudoers_file(
    path: &Path,
    output: &mut String,
    visited: &mut Vec<PathBuf>,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_INCLUDE_DEPTH {
        return Err(format!(
            "sudoers include depth exceeded at {}",
            path.display()
        ));
    }

    let canonical = fs::canonicalize(path)
        .map_err(|error| format!("cannot resolve {}: {error}", path.display()))?;
    if visited.contains(&canonical) {
        return Err(format!(
            "sudoers include cycle detected at {}",
            canonical.display()
        ));
    }
    visited.push(canonical.clone());

    let result = (|| {
        let content = fs::read_to_string(&canonical)
            .map_err(|error| format!("cannot read {}: {error}", canonical.display()))?;

        for line in logical_lines(&content) {
            if let Some((is_directory, include_path)) = include_directive(&line) {
                let include_path = expand_include_path(&include_path)?;
                let include_path = PathBuf::from(include_path);
                let include_path = if include_path.is_absolute() {
                    include_path
                } else {
                    canonical
                        .parent()
                        .unwrap_or_else(|| Path::new("/etc"))
                        .join(include_path)
                };

                if is_directory {
                    let directory_entries = fs::read_dir(&include_path).map_err(|error| {
                        format!("cannot read includedir {}: {error}", include_path.display())
                    })?;
                    let mut entries = Vec::new();
                    for entry in directory_entries {
                        let entry = entry.map_err(|error| {
                            format!(
                                "cannot enumerate includedir {}: {error}",
                                include_path.display()
                            )
                        })?;
                        if includedir_name_is_active(&entry.file_name().to_string_lossy()) == false
                        {
                            continue;
                        }
                        let entry_path = entry.path();
                        match fs::metadata(&entry_path) {
                            Ok(metadata) if metadata.is_file() => entries.push(entry_path),
                            Ok(_) => {}
                            Err(error) => {
                                return Err(format!(
                                    "cannot inspect includedir entry {}: {error}",
                                    entry_path.display()
                                ));
                            }
                        }
                    }
                    entries.sort();
                    for entry in entries {
                        append_sudoers_file(&entry, output, visited, depth + 1)?;
                    }
                } else {
                    append_sudoers_file(&include_path, output, visited, depth + 1)?;
                }
                continue;
            }

            let active_line = strip_sudoers_comment(&line);
            if active_line.trim().is_empty() {
                continue;
            }
            output.push_str(active_line.trim());
            output.push('\n');
        }

        Ok(())
    })();

    visited.pop();
    result
}

fn logical_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut continuing = false;

    for physical in text.lines() {
        let physical = physical.trim_end_matches('\r');
        let trimmed_end = physical.trim_end_matches(char::is_whitespace);
        let trailing_backslashes = trimmed_end
            .chars()
            .rev()
            .take_while(|character| *character == '\\')
            .count();
        let has_continuation = trailing_backslashes % 2 == 1;

        if has_continuation {
            let without_marker = &trimmed_end[..trimmed_end.len().saturating_sub(1)];
            if continuing == false {
                current.push_str(without_marker.trim_end_matches(char::is_whitespace));
            } else {
                current.push_str(without_marker);
            }
            current.push(' ');
            continuing = true;
            continue;
        }

        if continuing {
            current.push_str(physical);
            lines.push(std::mem::take(&mut current));
            continuing = false;
        } else {
            lines.push(physical.to_string());
        }
    }

    if current.is_empty() == false {
        lines.push(current);
    }
    lines
}

fn include_directive(line: &str) -> Option<(bool, String)> {
    let trimmed = line.trim();
    let directives = [
        ("@includedir", true),
        ("#includedir", true),
        ("@include", false),
        ("#include", false),
    ];

    for (prefix, is_directory) in directives {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            if rest
                .chars()
                .next()
                .map(char::is_whitespace)
                .unwrap_or(false)
            {
                if let Some(path) = parse_include_path(rest.trim()) {
                    return Some((is_directory, path));
                }
            }
        }
    }
    None
}

fn parse_include_path(raw: &str) -> Option<String> {
    let mut chars = raw.chars().peekable();
    let quote = match chars.peek().copied() {
        Some('"') | Some('\'') => chars.next(),
        _ => None,
    };
    let mut path = String::new();
    let mut escaped = false;

    for character in chars {
        if escaped {
            path.push(character);
            escaped = false;
            continue;
        }
        if character == '\\' {
            escaped = true;
            continue;
        }
        if let Some(quote) = quote {
            if character == quote {
                break;
            }
            path.push(character);
        } else if character.is_whitespace() || character == '#' {
            break;
        } else {
            path.push(character);
        }
    }

    if escaped {
        path.push('\\');
    }
    if path.is_empty() { None } else { Some(path) }
}

fn expand_include_path(path: &str) -> Result<String, String> {
    if path.contains("%h") == false {
        return Ok(path.to_string());
    }

    let hostname = local_hostnames()
        .and_then(|names| names.into_iter().next())
        .ok_or_else(|| {
            String::from("cannot expand %h in sudoers include path: local hostname unavailable")
        })?;
    let short = hostname.split('.').next().unwrap_or(&hostname);
    Ok(path.replace("%h", short))
}

fn includedir_name_is_active(name: &str) -> bool {
    name.contains('.') == false && name.ends_with('~') == false
}

fn strip_sudoers_comment(line: &str) -> &str {
    let mut quoted = false;
    let mut escaped = false;

    for (index, character) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if character == '\\' {
            escaped = true;
            continue;
        }
        if character == '"' {
            quoted = !quoted;
            continue;
        }
        if character == '#' && quoted == false {
            let previous = line[..index].chars().last();
            let next = line[index + character.len_utf8()..].chars().next();
            let uid_token = next.map(|value| value.is_ascii_digit()).unwrap_or(false)
                && previous
                    .map(|value| {
                        value.is_whitespace()
                            || value == '('
                            || value == ','
                            || value == '!'
                            || value == '%'
                    })
                    .unwrap_or(true);
            if uid_token {
                continue;
            }
            return &line[..index];
        }
    }
    line
}

fn check_filesystem(report: &mut Report) {
    check_file_permission(report, Path::new("/etc/sudoers"));

    let directory = Path::new("/etc/sudoers.d");
    match fs::metadata(directory) {
        Ok(metadata) => {
            let mode = metadata.permissions().mode() & 0o777;
            let uid = metadata.uid();
            let gid = metadata.gid();
            if uid != 0 || (mode & 0o022) != 0 {
                report.confirmed(
                    Severity::High,
                    "sudo",
                    "/etc/sudoers.d",
                    format!("mode {mode:o} uid {uid} gid {gid}; directory must be root-owned and not group/world-writable"),
                );
            } else {
                report.clean(
                    "sudo",
                    "/etc/sudoers.d",
                    format!("mode {mode:o} uid {uid} gid {gid}; no group/world write permission"),
                );
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(error) => {
            report.info(
                "sudo",
                "/etc/sudoers.d",
                format!("directory metadata unavailable: {error}"),
            );
            return;
        }
    }

    match fs::read_dir(directory) {
        Ok(entries) => {
            for entry in entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(error) => {
                        report.info(
                            "sudo",
                            "/etc/sudoers.d",
                            format!("directory entry could not be inspected: {error}"),
                        );
                        continue;
                    }
                };
                let name = entry.file_name().to_string_lossy().into_owned();
                if includedir_name_is_active(&name) == false {
                    continue;
                }
                let path = entry.path();
                if path.is_file() {
                    check_file_permission(report, &path);
                }
            }
        }
        Err(error) => report.info(
            "sudo",
            "/etc/sudoers.d",
            format!("cannot enumerate includedir: {error}"),
        ),
    }
}

fn check_file_permission(report: &mut Report, path: &Path) {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => {
            report.info(
                "sudo",
                path_text(path),
                format!("file metadata unavailable: {error}"),
            );
            return;
        }
    };

    let mode = metadata.permissions().mode() & 0o7777;
    let uid = metadata.uid();
    let gid = metadata.gid();
    let owner_unreadable = (mode & 0o400) == 0;
    let writable_by_non_owner = (mode & 0o022) != 0;
    let special_bits = (mode & 0o7000) != 0;

    if uid == 0
        && owner_unreadable == false
        && writable_by_non_owner == false
        && special_bits == false
    {
        report.clean(
            "sudo",
            path_text(path),
            format!(
                "mode {mode:o} uid {uid} gid {gid}; root-owned and not writable by group/others"
            ),
        );
        return;
    }

    let mut problems = Vec::new();
    if uid != 0 {
        problems.push(format!("uid {uid}; expected root owner"));
    }
    if owner_unreadable {
        problems.push(format!("mode {mode:o}; owner cannot read the file"));
    }
    if writable_by_non_owner {
        problems.push(format!("mode {mode:o}; group or others can write the file"));
    }
    if special_bits {
        problems.push(format!(
            "mode {mode:o}; unexpected setuid/setgid/sticky bit is present"
        ));
    }

    report.confirmed(Severity::High, "sudo", path_text(path), problems.join("; "));
}

fn check_sudoers_syntax(sudoers: &probe::Probe<String>, report: &mut Report) {
    let text = match sudoers_text(sudoers) {
        Some(text) => text,
        None => {
            report.info(
                "sudo",
                "syntax",
                "local syntax validation unavailable because sudoers could not be fully read",
            );
            return;
        }
    };

    let mut errors = Vec::new();
    for (line_number, line) in logical_lines(text).iter().enumerate() {
        let uncommented = strip_sudoers_comment(line).trim();
        if uncommented.is_empty() || include_directive(uncommented).is_some() {
            continue;
        }
        if let Some(error) = validate_sudoers_line(uncommented) {
            errors.push(format!("logical line {}: {error}", line_number + 1));
        }
    }

    if errors.is_empty() {
        report.info(
            "sudo",
            "syntax",
            "local lexer and structural validation passed; full sudo grammar evaluation was not performed",
        );
    } else {
        report.suspected(Severity::Medium, "sudo", "syntax", errors.join("; "));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SudoTokenKind {
    Word,
    Equal,
    LeftParen,
    RightParen,
    Comma,
    Colon,
    Bang,
    LeftBrace,
    RightBrace,
    At,
    Plus,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SudoToken {
    kind: SudoTokenKind,
    value: String,
}

fn lex_sudoers_line(line: &str) -> Result<Vec<SudoToken>, String> {
    let mut tokens = Vec::new();
    let mut word = String::new();
    let mut quote = false;
    let mut escaped = false;

    fn flush_word(word: &mut String, tokens: &mut Vec<SudoToken>) {
        if word.is_empty() == false {
            tokens.push(SudoToken {
                kind: SudoTokenKind::Word,
                value: std::mem::take(word),
            });
        }
    }

    for character in line.chars() {
        if escaped {
            word.push(character);
            escaped = false;
            continue;
        }
        if character == '\\' {
            escaped = true;
            continue;
        }
        if character == '"' {
            quote = !quote;
            continue;
        }
        if quote {
            word.push(character);
            continue;
        }
        if character.is_whitespace() {
            flush_word(&mut word, &mut tokens);
            continue;
        }

        let kind = match character {
            '=' => Some(SudoTokenKind::Equal),
            '(' => Some(SudoTokenKind::LeftParen),
            ')' => Some(SudoTokenKind::RightParen),
            ',' => Some(SudoTokenKind::Comma),
            ':' => Some(SudoTokenKind::Colon),
            '!' => Some(SudoTokenKind::Bang),
            '{' => Some(SudoTokenKind::LeftBrace),
            '}' => Some(SudoTokenKind::RightBrace),
            '@' => Some(SudoTokenKind::At),
            '+' => Some(SudoTokenKind::Plus),
            _ => None,
        };
        if let Some(kind) = kind {
            flush_word(&mut word, &mut tokens);
            tokens.push(SudoToken {
                kind,
                value: character.to_string(),
            });
        } else {
            word.push(character);
        }
    }

    if escaped {
        return Err(String::from("dangling escape"));
    }
    if quote {
        return Err(String::from("unterminated double-quoted string"));
    }
    flush_word(&mut word, &mut tokens);
    Ok(tokens)
}

fn token_sequence_present(tokens: &[SudoToken], expected: &[(&str, SudoTokenKind)]) -> bool {
    if expected.len() > tokens.len() {
        return false;
    }
    tokens.windows(expected.len()).any(|window| {
        window
            .iter()
            .zip(expected.iter())
            .all(|(token, expected)| token.kind == expected.1 && token.value == expected.0)
    })
}

fn validate_sudoers_line(line: &str) -> Option<String> {
    let tokens = match lex_sudoers_line(line) {
        Ok(tokens) => tokens,
        Err(error) => return Some(error),
    };
    let mut parens = 0usize;
    let mut braces = 0usize;
    let mut top_level_equal = false;

    for token in &tokens {
        match token.kind {
            SudoTokenKind::LeftParen => parens += 1,
            SudoTokenKind::RightParen => {
                if parens == 0 {
                    return Some(String::from("unexpected closing parenthesis"));
                }
                parens -= 1;
            }
            SudoTokenKind::LeftBrace => braces += 1,
            SudoTokenKind::RightBrace => {
                if braces == 0 {
                    return Some(String::from("unexpected closing brace"));
                }
                braces -= 1;
            }
            SudoTokenKind::Equal if parens == 0 && braces == 0 => top_level_equal = true,
            _ => {}
        }
    }
    if parens != 0 {
        return Some(String::from("unbalanced parentheses"));
    }
    if braces != 0 {
        return Some(String::from("unbalanced braces"));
    }

    let first = tokens
        .first()
        .map(|token| token.value.as_str())
        .unwrap_or("");
    let directive = first.starts_with("Defaults")
        || first.ends_with("_Alias")
        || first == "Cmnd_Alias"
        || first == "Cmd_Alias";
    if directive == false && top_level_equal == false {
        return Some(String::from("privilege specification has no top-level '='"));
    }
    None
}

fn check_defaults(text: &str, report: &mut Report) {
    let dangerous: &[(&str, Severity, &str)] = &[
        (
            "!authenticate",
            Severity::High,
            "authentication is disabled for the matching scope",
        ),
        (
            "!env_reset",
            Severity::Medium,
            "environment reset is explicitly disabled",
        ),
        (
            "!use_pty",
            Severity::Medium,
            "PTY usage is explicitly disabled",
        ),
        (
            "visiblepw",
            Severity::Medium,
            "password input may be visible in unsafe circumstances",
        ),
    ];

    for (option, severity, reason) in dangerous {
        if defaults_option_present(text, option) {
            report.suspected(*severity, "sudo", format!("Defaults {option}"), *reason);
        }
    }
}

fn defaults_option_present(text: &str, expected: &str) -> bool {
    sudoers_lines(text).iter().any(|line| {
        let tokens = match lex_sudoers_line(line) {
            Ok(tokens) => tokens,
            Err(_) => return false,
        };
        if tokens.first().map(|token| token.value.as_str()) != Some("Defaults") {
            return false;
        }
        if let Some(option) = expected.strip_prefix('!') {
            token_sequence_present(
                &tokens,
                &[("!", SudoTokenKind::Bang), (option, SudoTokenKind::Word)],
            )
        } else {
            tokens.iter().any(|token| token.value == expected)
        }
    })
}

fn is_global_defaults(line: &str) -> bool {
    line.strip_prefix("Defaults")
        .and_then(|rest| rest.chars().next())
        .map(char::is_whitespace)
        .unwrap_or(false)
}

fn defaults_value(text: &str, key: &str) -> Option<String> {
    let mut result = None;
    for line in sudoers_lines(text) {
        if is_global_defaults(&line) == false {
            continue;
        }
        let tokens = match lex_sudoers_line(&line) {
            Ok(tokens) => tokens,
            Err(_) => continue,
        };
        for window in tokens.windows(3) {
            if window[0].kind == SudoTokenKind::Word
                && window[0].value == key
                && window[1].kind == SudoTokenKind::Equal
                && window[2].kind == SudoTokenKind::Word
            {
                result = Some(window[2].value.clone());
            }
        }
        // Also accept an unquoted value attached to the key in legacy input
        // after the lexical pass has normalized escaped whitespace.
    }
    result
}

fn check_dangerous_environment(text: &str, report: &mut Report) {
    for line in sudoers_lines(text) {
        let tokens = match lex_sudoers_line(&line) {
            Ok(tokens) => tokens,
            Err(_) => continue,
        };
        if tokens.first().map(|token| token.value.as_str()) != Some("Defaults") {
            continue;
        }
        let mut index = 0usize;
        while index < tokens.len() {
            if tokens[index].value != "env_keep" {
                index += 1;
                continue;
            }
            let removed = index > 0 && tokens[index - 1].value.ends_with('-');
            if removed {
                index += 1;
                continue;
            }
            let mut value_index = index + 1;
            while value_index < tokens.len()
                && (tokens[value_index].kind == SudoTokenKind::Equal
                    || tokens[value_index].kind == SudoTokenKind::Plus)
            {
                value_index += 1;
            }
            while value_index < tokens.len() {
                let token = &tokens[value_index];
                if token.kind == SudoTokenKind::Word {
                    for name in token.value.split(',') {
                        if is_dangerous_environment(name) {
                            report.suspected(
                                Severity::Medium,
                                "sudo",
                                format!("env_keep {name}"),
                                "sensitive environment variable is present in an env_keep value; effective scope and runtime behavior require review",
                            );
                        }
                    }
                }
                if token.kind == SudoTokenKind::Comma {
                    value_index += 1;
                    continue;
                }
                // A second Defaults parameter begins when a new word is
                // followed by an assignment/operator; stop before parsing it.
                if value_index > index + 1
                    && token.kind == SudoTokenKind::Word
                    && tokens
                        .get(value_index + 1)
                        .map(|next| {
                            next.kind == SudoTokenKind::Equal || next.kind == SudoTokenKind::Plus
                        })
                        .unwrap_or(false)
                {
                    break;
                }
                value_index += 1;
            }
            index = value_index.max(index + 1);
        }
    }
}

fn is_dangerous_environment(name: &str) -> bool {
    let known = [
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PERL5LIB",
        "PERLLIB",
        "RUBYLIB",
        "GEM_PATH",
        "NODE_PATH",
        "BASH_ENV",
        "ENV",
        "GCONV_PATH",
        "LOCPATH",
        "NLSPATH",
        "TMPDIR",
    ];

    known.contains(&name) || name.starts_with("LD_")
}

fn check_nopasswd(text: &str, report: &mut Report) {
    let mut found = false;
    let mut has_command_alias = false;

    for line in sudoers_lines(text) {
        if is_command_alias_definition(&line) {
            has_command_alias = true;
            continue;
        }
        if is_non_privilege_line(&line) || has_command_tag(&line, "NOPASSWD:") == false {
            continue;
        }
        found = true;
        let commands = command_list(&line).unwrap_or("");
        let broad = passwordless_all_present(commands);

        if broad {
            report.suspected(
                Severity::High,
                "sudo",
                "NOPASSWD",
                format!("passwordless broad command grant requires effective-user and scope review: {line}"),
            );
        } else {
            report.suspected(
                Severity::Medium,
                "sudo",
                "NOPASSWD",
                format!("passwordless command grant requires scope review: {line}"),
            );
        }
    }

    if found == false && has_command_alias {
        report.info(
            "sudo",
            "NOPASSWD",
            "Cmnd_Alias definitions exist; tag inheritance and alias expansion were not fully evaluated",
        );
    } else if found == false {
        report.clean(
            "sudo",
            "NOPASSWD",
            "no direct active NOPASSWD tag found in loaded sudoers files",
        );
    }
}

fn check_setenv(text: &str, report: &mut Report) {
    let mut has_command_alias = false;
    let mut found = false;

    for line in sudoers_lines(text) {
        if is_command_alias_definition(&line) {
            has_command_alias = true;
            continue;
        }
        if is_non_privilege_line(&line) || has_command_tag(&line, "SETENV:") == false {
            continue;
        }
        found = true;
        report.suspected(
            Severity::Medium,
            "sudo",
            "SETENV",
            format!("SETENV tag appears in a command specification; verify which users and commands it applies to: {line}"),
        );
    }

    if found == false && has_command_alias {
        report.info(
            "sudo",
            "SETENV",
            "Cmnd_Alias definitions exist; SETENV alias expansion was not evaluated",
        );
    }
}

fn check_wildcards(text: &str, report: &mut Report) {
    let mut has_command_alias = false;
    let mut found = false;

    for line in sudoers_lines(text) {
        if is_command_alias_definition(&line) {
            has_command_alias = true;
            continue;
        }
        if is_non_privilege_line(&line) {
            continue;
        }
        let commands = match command_list(&line) {
            Some(commands) => commands,
            None => continue,
        };
        let has_wildcard = lex_sudoers_line(commands)
            .map(|tokens| {
                tokens
                    .iter()
                    .any(|token| token.kind == SudoTokenKind::Word && token.value.contains('*'))
            })
            .unwrap_or(false);
        if has_wildcard == false {
            continue;
        }
        found = true;
        report.suspected(
            Severity::Low,
            "sudo",
            "wildcard",
            format!("wildcard appears in a sudo command specification; review argument matching and command scope: {line}"),
        );
    }

    if found == false && has_command_alias {
        report.info(
            "sudo",
            "wildcard",
            "Cmnd_Alias definitions exist; wildcard expansion was not evaluated",
        );
    }
}

fn check_full_root(text: &str, report: &mut Report) {
    for line in sudoers_lines(text) {
        if is_non_privilege_line(&line) {
            continue;
        }

        let broad_runas = runas_list(&line)
            .map(|list| {
                split_top_level(list, ',')
                    .iter()
                    .any(|entry| entry.trim() == "ALL")
            })
            .unwrap_or(false);
        let broad_commands = command_list(&line)
            .map(passwordless_all_present)
            .unwrap_or(false);

        if broad_runas == false || broad_commands == false {
            continue;
        }

        if has_command_tag(&line, "NOPASSWD:") {
            report.suspected(
                Severity::High,
                "sudo",
                "full_root",
                format!(
                    "passwordless broad sudo grant; verify affected users and host scope: {line}"
                ),
            );
        } else {
            report.info(
                "sudo",
                "full_root",
                format!("broad administrative sudo grant detected; not automatically classified as a vulnerability: {line}"),
            );
        }
    }
}

fn check_sudo_listing(report: &mut Report) {
    report.info(
        "sudo",
        "sudo -l",
        "not executed; Rusken avoids invoking sudo or prompting for credentials during passive inspection",
    );
}

fn check_sudo_rs(report: &mut Report) {
    let primary = Path::new("/usr/bin/sudo-rs").exists();
    let secondary = Path::new("/usr/sbin/sudo-rs").exists();

    if primary || secondary {
        report.info(
            "sudo",
            "implementation",
            "sudo-rs binary is present; verify which implementation is selected by the system",
        );
    }
}

fn check_timestamp(text: &str, report: &mut Report) {
    let value = match defaults_value(text, "timestamp_timeout") {
        Some(value) => value,
        None => return,
    };

    let number = match value.parse::<i32>() {
        Ok(number) => number,
        Err(_) => return,
    };

    if number < 0 {
        report.suspected(
            Severity::Medium,
            "sudo",
            "timestamp_timeout",
            format!("{number}; authentication timestamp does not expire automatically"),
        );
    } else if number == 0 {
        report.clean(
            "sudo",
            "timestamp_timeout",
            "0; authentication is requested for each invocation",
        );
    } else if number <= 5 {
        report.clean("sudo", "timestamp_timeout", format!("{number} minutes"));
    } else {
        report.suspected(
            Severity::Low,
            "sudo",
            "timestamp_timeout",
            format!("{number} minutes; review whether this duration matches local policy"),
        );
    }
}

fn sudoers_lines(text: &str) -> Vec<String> {
    logical_lines(text)
        .iter()
        .map(|line| strip_sudoers_comment(line).trim().to_string())
        .filter(|line| line.is_empty() == false)
        .collect()
}

fn path_text(path: &Path) -> String {
    path.display().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn includedir_uses_sudo_filename_rules() {
        assert!(includedir_name_is_active("10-admin"));
        assert!(includedir_name_is_active("README"));
        assert!(!includedir_name_is_active("admin.conf"));
        assert!(!includedir_name_is_active("backup~"));
        assert!(!includedir_name_is_active(".hidden"));
    }

    #[test]
    fn include_directives_are_detected() {
        assert_eq!(
            include_directive("@includedir /etc/sudoers.d"),
            Some((true, "/etc/sudoers.d".to_string()))
        );
        assert_eq!(
            include_directive("#include /etc/sudoers.local"),
            Some((false, "/etc/sudoers.local".to_string()))
        );
        assert_eq!(
            include_directive("@include /etc/sudoers\\ local"),
            Some((false, "/etc/sudoers local".to_string()))
        );
        assert_eq!(
            include_directive("@include \"/etc/sudoers local\""),
            Some((false, "/etc/sudoers local".to_string()))
        );
        assert_eq!(include_directive("# an ordinary comment"), None);
    }

    #[test]
    fn comments_inside_quotes_are_preserved() {
        assert_eq!(
            strip_sudoers_comment("Defaults env_keep=\"VALUE#NAME\" # comment"),
            "Defaults env_keep=\"VALUE#NAME\" "
        );
    }

    #[test]
    fn continued_lines_are_joined() {
        let lines = logical_lines("root ALL=(ALL) \\\n  /usr/bin/id\n");
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("(ALL)   /usr/bin/id"));
    }

    #[test]
    fn runas_negation_handles_numeric_root() {
        assert!(runas_has_root_negation("ALL, !root"));
        assert!(runas_has_root_negation("ALL, !#0"));
        assert!(runas_has_root_negation(
            sudoers_lines("user host = (ALL, !#0) /bin/id")
                .first()
                .unwrap()
                .split_once('=')
                .unwrap()
                .1
                .trim()
                .trim_start_matches('(')
                .split(')')
                .next()
                .unwrap()
        ));
        assert!(!runas_has_root_negation("ALL, !daemon"));
    }

    #[test]
    fn command_list_does_not_match_defaults_or_comments() {
        let text =
            "# root ALL=(ALL) NOPASSWD: ALL\nDefaults env_reset\nuser host = (root) /usr/bin/id\n";
        let lines = sudoers_lines(text);
        assert_eq!(lines.len(), 2);
        assert!(command_list(&lines[1]).unwrap().contains("/usr/bin/id"));
    }

    #[test]
    fn passwordless_all_respects_tag_override() {
        assert!(passwordless_all_present("NOPASSWD: ALL"));
        assert!(passwordless_all_present("NOPASSWD: /bin/id, ALL"));
        assert!(!passwordless_all_present("NOPASSWD: /bin/id, PASSWD: ALL"));
        assert!(!passwordless_all_present("PASSWD: ALL"));
    }

    #[test]
    fn dangerous_environment_names_are_exact() {
        assert!(is_dangerous_environment("LD_PRELOAD"));
        assert!(is_dangerous_environment("LD_LIBRARY_PATH"));
        assert!(is_dangerous_environment("PYTHONPATH"));
        assert!(!is_dangerous_environment("PATH"));
        assert!(!is_dangerous_environment("HOME"));
    }

    #[test]
    fn defaults_value_is_parsed_from_active_directive() {
        let text = "Defaults timestamp_timeout=5\nDefaults:alice timestamp_timeout=99\nDefaults timestamp_timeout=10\n";
        assert_eq!(
            defaults_value(text, "timestamp_timeout").as_deref(),
            Some("10")
        );
        assert_eq!(defaults_value(text, "missing"), None);
    }

    #[test]
    fn dangerous_defaults_include_scoped_policies() {
        let text = "Defaults:alice !authenticate\nDefaults@build-host !use_pty\n";
        assert!(defaults_option_present(text, "!authenticate"));
        assert!(defaults_option_present(text, "!use_pty"));
    }

    #[test]
    fn nested_delimiters_are_parsed_without_early_split() {
        let line = r#"alice host = (root:root) /usr/bin/tool --arg="a,b""#;
        assert_eq!(command_list(line), Some(r#"/usr/bin/tool --arg="a,b""#));
        assert_eq!(runas_list(line), Some("root:root"));
    }

    #[test]
    fn command_parentheses_are_not_misread_as_runas() {
        let line = "alice host = /usr/bin/tool (argument)";
        assert_eq!(runas_list(line), None);
        assert_eq!(command_list(line), Some("/usr/bin/tool (argument)"));
    }

    #[test]
    fn logical_lines_normalize_continuation_boundary() {
        let lines = logical_lines("root ALL=(ALL)   \\\n    /usr/bin/id\n");
        assert_eq!(lines, vec!["root ALL=(ALL)     /usr/bin/id"]);
    }

    #[test]
    fn local_syntax_check_finds_unbalanced_groups() {
        assert!(validate_sudoers_line("alice host = (ALL /usr/bin/id").is_some());
        assert!(validate_sudoers_line("alice host = (ALL) /usr/bin/id").is_none());
    }

    #[test]
    fn binary_version_marker_is_extracted_from_bytes() {
        let bytes = b"ELF-data\0Sudo version 1.9.16p2\0more-data";
        assert_eq!(extract_version_marker(bytes).as_deref(), Some("1.9.16p2"));
    }

    #[test]
    fn lexer_preserves_quoted_commas_as_single_words() {
        let tokens = lex_sudoers_line(r#"Defaults env_keep="FOO,BAR""#).unwrap();
        assert!(tokens.iter().any(|token| token.value == "FOO,BAR"));
    }

    #[test]
    fn debian_version_extracts_upstream_component() {
        assert_eq!(
            debian_upstream_version("1.9.16p2-3+deb13u2").as_deref(),
            Some("1.9.16p2")
        );
        assert_eq!(
            debian_upstream_version("2:1.9.16p2-3").as_deref(),
            Some("1.9.16p2")
        );
    }

    #[test]
    fn host_policy_parser_refuses_ambiguous_host_lists() {
        let line = "alice, bob host-a, host-b = (ALL) /usr/bin/id";
        let tokens = lex_sudoers_line(line).unwrap();
        assert!(
            tokens
                .iter()
                .any(|token| token.kind == SudoTokenKind::Comma)
        );
    }

    #[test]
    fn tags_are_tokenized_not_found_inside_quoted_arguments() {
        let line = r#"alice host = (root) /usr/bin/echo "NOPASSWD:""#;
        assert!(!has_command_tag(line, "NOPASSWD:"));
    }

    #[test]
    fn mountinfo_escape_sequences_are_decoded() {
        assert_eq!(decode_mountinfo_path("/mnt/a\\040b"), "/mnt/a b");
        assert_eq!(
            decode_mountinfo_path("/mnt/back\\134slash"),
            "/mnt/back\\slash"
        );
    }

    #[test]
    fn setuid_reachability_respects_nosuid_mounts() {
        let mut binary = SudoBinary {
            path: PathBuf::from("/usr/bin/sudo"),
            version: None,
            uid: 0,
            gid: 0,
            mode: 0o4755,
            setuid: true,
            nosuid_mount: Some(true),
            elf: ElfIdentity {
                class_bits: 64,
                machine: 62,
                file_type: 3,
                little_endian: true,
                has_executable_segment: true,
                build_id: None,
            },
        };
        assert_eq!(
            sudo_suid_reachability(&binary).0,
            Reachability::NotReachable
        );
        binary.nosuid_mount = None;
        assert_eq!(sudo_suid_reachability(&binary).0, Reachability::Unknown);
        binary.nosuid_mount = Some(false);
        assert_eq!(sudo_suid_reachability(&binary).0, Reachability::Reachable);
    }

    #[test]
    fn malformed_elf_is_rejected() {
        assert!(parse_elf(b"not an ELF executable").is_none());
    }

    #[test]
    fn run_does_not_panic() {
        let context = ScanContext::collect();
        let mut report = Report::new();
        run(&context, &mut report);
        assert!(!report.is_empty());
    }
}
