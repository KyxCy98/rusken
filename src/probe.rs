//! Evidence-oriented system probing.
//!
//! Every probe distinguishes four states instead of collapsing everything into
//! an `Option`:
//!
//! - `Value`: the target was read successfully.
//! - `Absent`: the target does not exist.
//! - `Denied`: the target exists but the current privilege cannot read it.
//! - `Error`: the target exists but the read failed for another reason.
//!
//! Keeping `Absent` and `Denied` separate is required so that a permission
//! restriction is never interpreted as a clean result.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

/// The outcome of a single system probe.
#[derive(Clone, Debug)]
pub enum Probe<T> {
    Value(T),
    Absent,
    Denied,
    Error(String),
}

impl<T> Probe<T> {
    /// Convenience predicate retained for probe consumers and tests.
    #[allow(dead_code)]
    pub fn is_absent(&self) -> bool {
        match self {
            Probe::Absent => return true,
            _ => return false,
        }
    }

    pub fn value(self) -> Option<T> {
        match self {
            Probe::Value(value) => return Some(value),
            _ => return None,
        }
    }

    pub fn map<U>(self, function: impl FnOnce(T) -> U) -> Probe<U> {
        match self {
            Probe::Value(value) => return Probe::Value(function(value)),
            Probe::Absent => return Probe::Absent,
            Probe::Denied => return Probe::Denied,
            Probe::Error(error) => return Probe::Error(error),
        }
    }
}

fn classify_file_error(error: &io::Error) -> Probe<String> {
    match error.kind() {
        io::ErrorKind::NotFound => return Probe::Absent,
        io::ErrorKind::PermissionDenied => return Probe::Denied,
        _ => return Probe::Error(error.to_string()),
    }
}

fn classify_command_error(error: &io::Error) -> Probe<String> {
    match error.kind() {
        io::ErrorKind::NotFound => return Probe::Absent,
        io::ErrorKind::PermissionDenied => return Probe::Denied,
        _ => return Probe::Error(error.to_string()),
    }
}

/// Read a file as text while preserving the failure classification.
pub fn read_text(path: &str) -> Probe<String> {
    match fs::read_to_string(path) {
        Ok(text) => return Probe::Value(text),
        Err(error) => return classify_file_error(&error),
    }
}

/// Read a file and strip leading and trailing whitespace.
pub fn read_trimmed(path: &str) -> Probe<String> {
    let text = read_text(path);
    return text.map(|value| value.trim().to_string());
}

/// Read file metadata, following symlinks.
pub fn metadata(path: &str) -> Probe<fs::Metadata> {
    match fs::metadata(path) {
        Ok(metadata) => return Probe::Value(metadata),
        Err(error) => {
            return match error.kind() {
                io::ErrorKind::NotFound => Probe::Absent,
                io::ErrorKind::PermissionDenied => Probe::Denied,
                _ => Probe::Error(error.to_string()),
            };
        }
    }
}

/// Report whether a path exists, following symlinks.
pub fn exists(path: &str) -> Probe<bool> {
    let result = metadata(path);
    return result.map(|_| true);
}

/// Read a sysctl value using its dotted key.
pub fn sysctl(key: &str) -> Probe<String> {
    let path = format!("/proc/sys/{}", key.replace('.', "/"));
    return read_trimmed(&path);
}

/// Run a command and return its stdout on success.
pub fn command_stdout(program: &str, arguments: &[&str]) -> Probe<String> {
    let output = match Command::new(program).args(arguments).output() {
        Ok(output) => output,
        Err(error) => return classify_command_error(&error),
    };

    if output.status.success() == false {
        return Probe::Error(format!(
            "{program} exited with status {}; stderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    return Probe::Value(String::from_utf8_lossy(&output.stdout).to_string());
}

/// Run a command and merge stdout and stderr.
///
/// Version flags frequently write to stderr (`ssh -V` is the common example),
/// so version probing must not discard that stream. A non-zero exit status is
/// reported as an error instead of being presented as a successful banner.
pub fn command_combined(program: &str, arguments: &[&str]) -> Probe<String> {
    let output = match Command::new(program).args(arguments).output() {
        Ok(output) => output,
        Err(error) => return classify_command_error(&error),
    };

    let mut text = String::new();
    text.push_str(&String::from_utf8_lossy(&output.stdout));
    text.push_str(&String::from_utf8_lossy(&output.stderr));

    if output.status.success() == false {
        return Probe::Error(format!(
            "{program} exited with status {}: {}",
            output.status,
            text.trim()
        ));
    }

    return Probe::Value(text);
}

/// Extract the first version-like token from arbitrary command output.
///
/// The scanner starts at the first digit and consumes digits, dots, a `p`
/// suffix (`1.9.5p2`, `8.5p1`) and a dash suffix (`6.8.0-56`). It stops at the
/// first character that cannot belong to a version so that surrounding text
/// such as `OpenSSH_` or `-generic` is ignored.
pub fn first_version_token(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut index = 0usize;

    while index < bytes.len() {
        if bytes[index].is_ascii_digit() == false {
            index += 1;
            continue;
        }

        let start = index;
        let mut end = index;

        while end < bytes.len() {
            let current = bytes[end];

            if current.is_ascii_digit() || current == b'.' {
                end += 1;
                continue;
            }

            if current == b'p' && end + 1 < bytes.len() && bytes[end + 1].is_ascii_digit() {
                end += 1;
                continue;
            }

            if current == b'-' && end + 1 < bytes.len() && bytes[end + 1].is_ascii_digit() {
                end += 1;
                continue;
            }

            break;
        }

        let candidate = &text[start..end];
        if candidate.contains('.') || candidate.len() >= 2 {
            return Some(candidate.to_string());
        }

        index = end;
    }

    return None;
}

/// Read a version string from a command that prints a version banner.
pub fn binary_version(program: &str, arguments: &[&str]) -> Probe<String> {
    let text = match command_combined(program, arguments) {
        Probe::Value(text) => text,
        Probe::Absent => return Probe::Absent,
        Probe::Denied => return Probe::Denied,
        Probe::Error(error) => return Probe::Error(error),
    };

    match first_version_token(&text) {
        Some(version) => return Probe::Value(version),
        None => {
            return Probe::Error(format!("{program} did not print a recognizable version"));
        }
    }
}

/// Parse a kernel configuration file into a key/value map.
pub fn parse_kernel_config(text: &str) -> HashMap<String, String> {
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

/// Load the kernel configuration for a specific release.
pub fn kernel_config(release: &str) -> Probe<HashMap<String, String>> {
    let candidates = [
        format!("/boot/config-{release}"),
        format!("/lib/modules/{release}/config"),
        format!("/usr/lib/modules/{release}/config"),
    ];

    for candidate in candidates {
        match read_text(&candidate) {
            Probe::Value(text) => return Probe::Value(parse_kernel_config(&text)),
            Probe::Denied => return Probe::Denied,
            _ => continue,
        }
    }

    if exists("/proc/config.gz").value() == Some(true) {
        match command_stdout("gzip", &["-dc", "/proc/config.gz"]) {
            Probe::Value(text) => return Probe::Value(parse_kernel_config(&text)),
            Probe::Denied => return Probe::Denied,
            _ => {}
        }
    }

    return Probe::Absent;
}

/// Determine whether a configuration symbol is enabled.
///
/// `Some(true)` means built-in or modular, `Some(false)` means explicitly
/// disabled or absent from a successfully parsed configuration, and `None`
/// means the configuration itself could not be read.
pub fn config_enabled(config: &Probe<HashMap<String, String>>, key: &str) -> Option<bool> {
    let map = match config {
        Probe::Value(map) => map,
        _ => return None,
    };

    let value = match map.get(key) {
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

/// Determine whether unprivileged user namespaces are available.
pub fn userns_enabled() -> Probe<bool> {
    // AppArmor's restriction sysctl is profile-dependent. A value of 1 does
    // not globally disable user namespaces and must not be reported as such.
    let clone_policy = sysctl("kernel.unprivileged_userns_clone");
    let namespace_limit = sysctl("user.max_user_namespaces");
    return evaluate_userns_policy(clone_policy, namespace_limit);
}

fn evaluate_userns_policy(
    clone_policy: Probe<String>,
    namespace_limit: Probe<String>,
) -> Probe<bool> {
    match (clone_policy, namespace_limit) {
        (Probe::Value(clone), Probe::Value(limit)) => {
            let clone_enabled = match clone.as_str() {
                "0" => false,
                "1" => true,
                _ => {
                    return Probe::Error(format!(
                        "unrecognized kernel.unprivileged_userns_clone value: {clone}"
                    ));
                }
            };
            let limit = match limit.parse::<u64>() {
                Ok(limit) => limit,
                Err(_) => {
                    return Probe::Error(format!("unparsable user.max_user_namespaces: {limit}"));
                }
            };
            return Probe::Value(clone_enabled && limit > 0);
        }
        (Probe::Value(clone), Probe::Absent) => match clone.as_str() {
            "0" => return Probe::Value(false),
            "1" => return Probe::Value(true),
            _ => {
                return Probe::Error(format!(
                    "unrecognized kernel.unprivileged_userns_clone value: {clone}"
                ));
            }
        },
        (Probe::Absent, Probe::Value(limit)) => {
            let limit = match limit.parse::<u64>() {
                Ok(limit) => limit,
                Err(_) => {
                    return Probe::Error(format!("unparsable user.max_user_namespaces: {limit}"));
                }
            };
            if limit == 0 {
                return Probe::Value(false);
            }
            // A positive namespace quota alone does not establish whether
            // unprivileged callers are allowed to create namespaces.
            return Probe::Absent;
        }
        (Probe::Denied, Probe::Value(limit)) => {
            if limit.trim() == "0" {
                return Probe::Value(false);
            }
            return Probe::Denied;
        }
        (Probe::Error(error), Probe::Value(limit)) => {
            if limit.trim() == "0" {
                return Probe::Value(false);
            }
            return Probe::Error(error);
        }
        (Probe::Absent, Probe::Absent) => return Probe::Absent,
        (Probe::Denied, _) | (_, Probe::Denied) => return Probe::Denied,
        (Probe::Error(error), _) | (_, Probe::Error(error)) => {
            return Probe::Error(error);
        }
    }
}

/// Report whether SELinux is currently enforcing.
///
/// Retained as a reusable probe. `check_selinux` reports the richer
/// enforcement/policy-version detail directly.
#[allow(dead_code)]
pub fn selinux_enforcing() -> Probe<bool> {
    match read_trimmed("/sys/fs/selinux/enforce") {
        Probe::Value(value) => {
            if value == "1" {
                return Probe::Value(true);
            }
            return Probe::Value(false);
        }
        Probe::Absent => {}
        Probe::Denied => return Probe::Denied,
        Probe::Error(error) => return Probe::Error(error),
    }

    let config = match read_text("/etc/selinux/config") {
        Probe::Value(text) => text,
        Probe::Absent => return Probe::Absent,
        Probe::Denied => return Probe::Denied,
        Probe::Error(error) => return Probe::Error(error),
    };

    for line in config.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if let Some(value) = trimmed.strip_prefix("SELINUX=") {
            let state = value.trim();
            if state == "enforcing" {
                return Probe::Value(true);
            }
            return Probe::Value(false);
        }
    }

    return Probe::Absent;
}

/// Read a package version using the native package manager.
///
/// A package manager reporting that the package is not installed is a
/// definitive `Absent` answer. A permission error or an execution failure is
/// preserved as `Denied`/`Error` so an unreadable database is never mistaken
/// for an absent package.
pub fn package_version(package: &str) -> Probe<String> {
    let mut denied = false;
    let mut last_error: Option<String> = None;

    match command_stdout("dpkg-query", &["-W", "-f=${Version}", package]) {
        Probe::Value(text) => {
            let version = text.trim();
            if version.is_empty() == false && version.contains("no packages found") == false {
                return Probe::Value(version.to_string());
            }
        }
        Probe::Denied => denied = true,
        Probe::Error(error) => {
            if query_reports_missing(&error) == false {
                last_error = Some(format!("dpkg-query: {error}"));
            }
        }
        Probe::Absent => {}
    }

    // EEVR preserves epoch, version, and release instead of dropping the
    // distribution revision. RPM prints "(none)" for an absent epoch.
    match command_stdout(
        "rpm",
        &["-q", "--qf", "%{EPOCHNUM}:%{VERSION}-%{RELEASE}", package],
    ) {
        Probe::Value(text) => {
            let version = text.trim();
            if version.is_empty() == false && version.contains("not installed") == false {
                let normalized = version.strip_prefix("(none):").unwrap_or(version);
                return Probe::Value(normalized.to_string());
            }
        }
        Probe::Denied => denied = true,
        Probe::Error(error) => {
            if query_reports_missing(&error) == false {
                last_error = Some(format!("rpm: {error}"));
            }
        }
        Probe::Absent => {}
    }

    match command_stdout("pacman", &["-Q", package]) {
        Probe::Value(text) => {
            let mut parts = text.split_whitespace();
            let _name = parts.next();
            if let Some(version) = parts.next() {
                return Probe::Value(version.to_string());
            }
        }
        Probe::Denied => denied = true,
        Probe::Error(error) => {
            if query_reports_missing(&error) == false {
                last_error = Some(format!("pacman: {error}"));
            }
        }
        Probe::Absent => {}
    }

    if denied {
        return Probe::Denied;
    }

    if let Some(error) = last_error {
        return Probe::Error(error);
    }

    return Probe::Absent;
}

/// Recognize the "package is not installed" answer that package managers
/// return through a non-zero exit status.
fn query_reports_missing(message: &str) -> bool {
    let lowered = message.to_ascii_lowercase();
    return lowered.contains("no packages found")
        || lowered.contains("not installed")
        || lowered.contains("was not found")
        || lowered.contains("not found in database")
        || lowered.contains("target not found");
}

/// Read the glibc version from the runtime linker.
///
/// Retained as a fallback probe; the glibc check prefers native package
/// metadata so the full distribution revision is preserved.
#[allow(dead_code)]
pub fn glibc_version() -> Probe<String> {
    match command_stdout("getconf", &["GNU_LIBC_VERSION"]) {
        Probe::Value(text) => {
            let trimmed = text.trim();
            if let Some(rest) = trimmed.strip_prefix("glibc ") {
                return Probe::Value(rest.trim().to_string());
            }
            if trimmed.is_empty() == false {
                return Probe::Value(trimmed.to_string());
            }
        }
        _ => {}
    }

    match binary_version("ldd", &["--version"]) {
        Probe::Value(version) => return Probe::Value(version),
        Probe::Absent => {}
        Probe::Denied => return Probe::Denied,
        Probe::Error(_) => {}
    }

    return Probe::Absent;
}

/// Read the polkit version.
///
/// Retained as a fallback probe; the polkit check prefers native package
/// metadata so the full distribution revision is preserved.
#[allow(dead_code)]
pub fn polkit_version() -> Probe<String> {
    match binary_version("pkexec", &["--version"]) {
        Probe::Value(version) => return Probe::Value(version),
        Probe::Absent => {}
        Probe::Denied => return Probe::Denied,
        Probe::Error(_) => {}
    }

    match package_version("policykit-1") {
        Probe::Value(version) => return Probe::Value(version),
        Probe::Absent => {}
        Probe::Denied => return Probe::Denied,
        Probe::Error(_) => {}
    }

    match package_version("polkit") {
        Probe::Value(version) => return Probe::Value(version),
        Probe::Absent => {}
        Probe::Denied => return Probe::Denied,
        Probe::Error(_) => {}
    }

    return Probe::Absent;
}

/// Read the permission bits of a file.
pub fn file_mode(path: &str) -> Probe<u32> {
    let metadata = metadata(path);
    return metadata.map(|value| value.permissions().mode());
}

/// Report whether a file carries the SUID bit.
pub fn is_setuid(path: &str) -> Probe<bool> {
    let mode = file_mode(path);
    return mode.map(|value| (value & 0o4000) != 0);
}

/// Report whether a process with the given command name is running.
///
/// Retained as a reusable probe. The hardening check has its own helper that
/// also captures the matched PID for evidence.
#[allow(dead_code)]
pub fn process_running(name: &str) -> Probe<bool> {
    let directory = match fs::read_dir("/proc") {
        Ok(directory) => directory,
        Err(error) => return classify_file_error(&error).map(|_| false),
    };

    for entry in directory.flatten() {
        let file_name = entry.file_name();
        let pid = file_name.to_string_lossy();

        let mut numeric = true;
        for character in pid.chars() {
            if character.is_ascii_digit() == false {
                numeric = false;
                break;
            }
        }

        if numeric == false {
            continue;
        }

        let path = format!("/proc/{pid}/comm");
        let comm = match read_trimmed(&path) {
            Probe::Value(comm) => comm,
            _ => continue,
        };

        if comm == name {
            return Probe::Value(true);
        }
    }

    return Probe::Value(false);
}

/// Report whether a filesystem type is currently mounted.
///
/// Retained as a reusable probe and exercised by tests.
#[allow(dead_code)]
pub fn mount_present(fstype: &str) -> Probe<bool> {
    let text = match read_text("/proc/mounts") {
        Probe::Value(text) => text,
        Probe::Absent => return Probe::Absent,
        Probe::Denied => return Probe::Denied,
        Probe::Error(error) => return Probe::Error(error),
    };

    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let _device = parts.next();
        let _path = parts.next();
        let current = match parts.next() {
            Some(current) => current,
            None => continue,
        };

        if current == fstype {
            return Probe::Value(true);
        }
    }

    return Probe::Value(false);
}

/// Report whether a device entry with the given prefix exists under /dev.
///
/// Retained as a reusable probe; kernel checks use `first_device` when they
/// need the concrete path for evidence.
#[allow(dead_code)]
pub fn device_present(prefix: &str) -> Probe<bool> {
    let directory = match fs::read_dir("/dev") {
        Ok(directory) => directory,
        Err(error) => return classify_file_error(&error).map(|_| false),
    };

    for entry in directory.flatten() {
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();

        if name.starts_with(prefix) {
            return Probe::Value(true);
        }
    }

    return Probe::Value(false);
}

/// Return the first device entry under /dev with the given prefix.
pub fn first_device(prefix: &str) -> Probe<String> {
    let directory = match fs::read_dir("/dev") {
        Ok(directory) => directory,
        Err(error) => return classify_file_error(&error),
    };

    for entry in directory.flatten() {
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy().to_string();

        if name.starts_with(prefix) {
            return Probe::Value(format!("/dev/{name}"));
        }
    }

    return Probe::Absent;
}

/// Read the installed package changelog, decompressing it when needed.
///
/// Debian and Ubuntu ship `changelog.Debian.gz`; Fedora and Arch usually ship
/// a plain `CHANGELOG`. The changelog describes changes that are already part
/// of the installed build, so a CVE reference is evidence that the fix is
/// present. A missing changelog stays `Absent` instead of being treated as
/// "not patched".
pub fn package_changelog(package: &str) -> Probe<String> {
    let gz_candidates = [
        format!("/usr/share/doc/{package}/changelog.Debian.gz"),
        format!("/usr/share/doc/{package}/changelog.gz"),
    ];

    for path in gz_candidates {
        match metadata(&path) {
            Probe::Value(_) => match command_stdout("gzip", &["-dc", &path]) {
                Probe::Value(text) => return Probe::Value(text),
                Probe::Denied => return Probe::Denied,
                Probe::Error(error) => return Probe::Error(error),
                Probe::Absent => {}
            },
            Probe::Denied => return Probe::Denied,
            Probe::Error(error) => return Probe::Error(error),
            Probe::Absent => {}
        }
    }

    let plain_candidates = [
        format!("/usr/share/doc/{package}/changelog.Debian"),
        format!("/usr/share/doc/{package}/changelog"),
        format!("/usr/share/doc/{package}/CHANGELOG"),
    ];

    for path in plain_candidates {
        match read_text(&path) {
            Probe::Value(text) => return Probe::Value(text),
            Probe::Denied => return Probe::Denied,
            Probe::Error(error) => return Probe::Error(error),
            Probe::Absent => {}
        }
    }

    return Probe::Absent;
}

/// Read the changelog of the first package name that has one.
///
/// A single component can be packaged under different names across
/// distributions, for example `libc6` versus `glibc`. The probe keeps looking
/// after an absent or denied candidate so a readable alternative is not missed.
pub fn package_changelog_any(packages: &[&str]) -> Probe<String> {
    let mut denied = false;
    let mut last_error: Option<String> = None;

    for package in packages {
        match package_changelog(package) {
            Probe::Value(text) => return Probe::Value(text),
            Probe::Denied => {
                denied = true;
            }
            Probe::Error(error) => {
                last_error = Some(error);
            }
            Probe::Absent => {}
        }
    }

    if denied {
        return Probe::Denied;
    }

    if let Some(error) = last_error {
        return Probe::Error(error);
    }

    return Probe::Absent;
}

/// Legacy release-agnostic local advisory lookup.
///
/// Reads only the four-column `distro<TAB>component<TAB>cve<TAB>fixed_version`
/// form. New code should call `advisory_file_entry_release` so release-specific
/// vendor fixes cannot accidentally cross distro releases.
#[allow(dead_code)]
pub fn advisory_file_entry(distro: &str, component: &str, cve: &str) -> Probe<String> {
    return advisory_file_entry_release(distro, "", component, cve);
}

fn advisory_line_entry(
    distro: &str,
    release: &str,
    component: &str,
    cve: &str,
    line: &str,
) -> Option<String> {
    let fields: Vec<&str> = line.trim().split('\t').collect();
    if fields.len() < 4 || !fields[0].eq_ignore_ascii_case(distro) {
        return None;
    }

    // Preferred: distro, release, component, CVE, fixed-version.
    if fields.len() >= 5
        && fields[2].eq_ignore_ascii_case(component)
        && fields[3].eq_ignore_ascii_case(cve)
    {
        if release.is_empty() || !fields[1].trim().eq_ignore_ascii_case(release) {
            return None;
        }
        return Some(fields[4].trim().to_string());
    }

    // Legacy: distro, component, CVE, fixed-version[, release].
    if fields[1].eq_ignore_ascii_case(component) && fields[2].eq_ignore_ascii_case(cve) {
        let row_release = fields.get(4).map(|value| value.trim()).unwrap_or("");
        if !row_release.is_empty()
            && (release.is_empty() || !row_release.eq_ignore_ascii_case(release))
        {
            return None;
        }
        return Some(fields[3].trim().to_string());
    }

    return None;
}

/// Release-aware local advisory lookup.
///
/// A legacy four-column row applies to every release of its distro. A
/// release-specific row may place the release in column two (preferred) or
/// append it as column five (backward compatibility). A release-specific row is
/// never applied when the running release is unknown or different.
pub fn advisory_file_entry_release(
    distro: &str,
    release: &str,
    component: &str,
    cve: &str,
) -> Probe<String> {
    let paths = [
        "/etc/rusken/advisories.tsv",
        "/usr/share/rusken/advisories.tsv",
    ];

    let mut denied = false;
    let mut last_error: Option<String> = None;

    for path in paths {
        let text = match read_text(path) {
            Probe::Value(text) => text,
            Probe::Denied => {
                denied = true;
                continue;
            }
            Probe::Error(error) => {
                last_error = Some(error);
                continue;
            }
            Probe::Absent => continue,
        };

        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with('#') {
                continue;
            }

            if let Some(value) = advisory_line_entry(distro, release, component, cve, trimmed) {
                return Probe::Value(value);
            }
        }
    }

    if denied {
        return Probe::Denied;
    }

    if let Some(error) = last_error {
        return Probe::Error(error);
    }

    return Probe::Absent;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_map_preserves_failures() {
        let value: Probe<u32> = Probe::Value(2);
        assert_eq!(value.map(|number| number * 2).value(), Some(4));

        let absent: Probe<u32> = Probe::Absent;
        assert!(absent.map(|number| number * 2).is_absent());

        let denied: Probe<u32> = Probe::Denied;
        match denied.map(|number| number * 2) {
            Probe::Denied => {}
            _ => panic!("denied probe must stay denied"),
        }
    }

    #[test]
    fn advisory_line_parser_supports_release_first_legacy_and_release_suffix() {
        assert_eq!(
            advisory_line_entry(
                "ubuntu",
                "noble",
                "linux-kernel",
                "CVE-2026-1000",
                "ubuntu\tnoble\tlinux-kernel\tCVE-2026-1000\t6.8.0-90.91"
            ),
            Some(String::from("6.8.0-90.91"))
        );
        assert_eq!(
            advisory_line_entry(
                "ubuntu",
                "jammy",
                "linux-kernel",
                "CVE-2026-1000",
                "ubuntu\tnoble\tlinux-kernel\tCVE-2026-1000\t6.8.0-90.91"
            ),
            None
        );
        assert_eq!(
            advisory_line_entry(
                "debian",
                "bookworm",
                "linux-kernel",
                "CVE-2026-1000",
                "debian\tlinux-kernel\tCVE-2026-1000\t6.1.120-1\tbookworm"
            ),
            Some(String::from("6.1.120-1"))
        );
        assert_eq!(
            advisory_line_entry(
                "debian",
                "bookworm",
                "linux-kernel",
                "CVE-2026-1000",
                "debian\tlinux-kernel\tCVE-2026-1000\t6.1.120-1"
            ),
            Some(String::from("6.1.120-1"))
        );
    }

    #[test]
    fn config_parser_reads_values() {
        let text = "CONFIG_FOO=y\n# CONFIG_BAR is not set\nCONFIG_BAZ=m\n";
        let config = parse_kernel_config(text);
        assert_eq!(
            config.get("CONFIG_FOO").map(|value| value.as_str()),
            Some("y")
        );
        assert_eq!(
            config.get("CONFIG_BAZ").map(|value| value.as_str()),
            Some("m")
        );
        assert_eq!(config.get("CONFIG_BAR"), None);
    }

    #[test]
    fn config_enabled_is_tri_state() {
        let text = "CONFIG_FOO=y\nCONFIG_BAR=m\nCONFIG_QUX=n\n";
        let config = Probe::Value(parse_kernel_config(text));
        assert_eq!(config_enabled(&config, "CONFIG_FOO"), Some(true));
        assert_eq!(config_enabled(&config, "CONFIG_BAR"), Some(true));
        assert_eq!(config_enabled(&config, "CONFIG_QUX"), Some(false));
        assert_eq!(config_enabled(&config, "CONFIG_MISSING"), Some(false));

        let unavailable: Probe<HashMap<String, String>> = Probe::Absent;
        assert_eq!(config_enabled(&unavailable, "CONFIG_FOO"), None);
    }

    #[test]
    fn userns_policy_respects_zero_namespace_limit_even_when_clone_is_enabled() {
        let result =
            evaluate_userns_policy(Probe::Value("1".to_string()), Probe::Value("0".to_string()));
        assert_eq!(result.value(), Some(false));
    }

    #[test]
    fn userns_policy_requires_both_explicit_controls_to_allow_creation() {
        let result = evaluate_userns_policy(
            Probe::Value("1".to_string()),
            Probe::Value("65536".to_string()),
        );
        assert_eq!(result.value(), Some(true));
    }

    #[test]
    fn positive_namespace_quota_alone_does_not_prove_unprivileged_access() {
        let result = evaluate_userns_policy(Probe::Absent, Probe::Value("65536".to_string()));
        assert!(result.is_absent());
    }

    #[test]
    fn zero_clone_policy_overrides_positive_namespace_quota() {
        let result = evaluate_userns_policy(
            Probe::Value("0".to_string()),
            Probe::Value("65536".to_string()),
        );
        assert_eq!(result.value(), Some(false));
    }

    #[test]
    fn proc_self_status_is_readable() {
        let status = read_text("/proc/self/status");
        assert!(status.value().is_some());
    }

    #[test]
    fn sysctl_known_key_is_readable() {
        let value = sysctl("kernel.ostype");
        assert!(value.value().is_some());
    }

    #[test]
    fn first_version_token_extracts_numbers() {
        assert_eq!(
            first_version_token("ldd (Ubuntu GLIBC 2.39-0ubuntu8.3) 2.39").as_deref(),
            Some("2.39-0")
        );
        assert_eq!(
            first_version_token("OpenSSH_9.6p1 Ubuntu-3ubuntu13.5").as_deref(),
            Some("9.6p1")
        );
        assert_eq!(
            first_version_token("Sudo version 1.9.15p5").as_deref(),
            Some("1.9.15p5")
        );
        assert_eq!(
            first_version_token("systemd 249 (249.11-0ubuntu3)").as_deref(),
            Some("249")
        );
    }

    #[test]
    fn setuid_probe_is_readable() {
        let result = is_setuid("/usr/bin/sudo");
        match result {
            Probe::Value(_) => {}
            Probe::Absent => {}
            Probe::Denied => {}
            Probe::Error(_) => {}
        }
    }

    #[test]
    fn mount_presence_probe_works() {
        let result = mount_present("proc");
        assert_eq!(result.value(), Some(true));
    }

    #[test]
    fn missing_device_prefix_is_absent() {
        let result = first_device("rusken-not-a-real-device");
        match result {
            Probe::Absent => {}
            Probe::Value(value) => panic!("unexpected device {value}"),
            Probe::Denied => {}
            Probe::Error(error) => panic!("unexpected error {error}"),
        }
    }

    #[test]
    fn missing_changelog_is_absent() {
        let result = package_changelog("rusken-not-a-real-package");
        match result {
            Probe::Absent => {}
            Probe::Value(text) => panic!("unexpected changelog {}", text.len()),
            Probe::Denied => {}
            Probe::Error(error) => panic!("unexpected error {error}"),
        }
    }

    #[test]
    fn advisory_lookup_does_not_panic() {
        let result = advisory_file_entry("debian", "sudo", "CVE-0000-0000");
        match result {
            Probe::Value(value) => panic!("unexpected advisory {value}"),
            Probe::Absent => {}
            Probe::Denied => {}
            Probe::Error(error) => panic!("unexpected error {error}"),
        }
    }
}
