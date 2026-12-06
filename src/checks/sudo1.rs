use std::fs;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

use crate::cve::Version;
use crate::engine::{Check, ScanContext};
use crate::probe;
use crate::report::{Report, Severity};
use crate::validation::{self, ComponentState, PatchState, Reachability};

use super::cvedb;

pub struct SudoCheck;

impl Check for SudoCheck {
    fn name(&self) -> &'static str {
        return "sudo";
    }

    fn run(&self, context: &ScanContext, report: &mut Report) {
        run(context, report);
    }
}

pub fn run(context: &ScanContext, report: &mut Report) {
    let installed = check_version(context, report);

    if installed == false {
        return;
    }

    check_filesystem(report);
    check_sudoers_syntax(report);
    check_defaults(report);
    check_dangerous_environment(report);
    check_nopasswd(report);
    check_setenv(report);
    check_wildcards(report);
    check_full_root(report);
    check_sudo_listing(report);
    check_sudo_rs(report);
    check_timestamp(report);
}

fn check_version(context: &ScanContext, report: &mut Report) -> bool {
    let output = match Command::new("sudo").arg("-V").output() {
        Ok(output) => output,
        Err(_) => {
            report.info("sudo", "version", "not installed");
            return false;
        }
    };

    let mut text = String::new();
    text.push_str(&String::from_utf8_lossy(&output.stdout));
    text.push_str(&String::from_utf8_lossy(&output.stderr));

    let mut version_text = None;
    for line in text.lines() {
        if line.starts_with("Sudo version") == false {
            continue;
        }
        version_text = line.split_whitespace().last().map(|value| value.to_string());
        break;
    }

    match version_text {
        Some(version) => {
            report.info("sudo", "version", format!("Sudo version {version}"));
            check_cves_for_version(context, &version, report);
        }
        None => {
            report.suspected(
                Severity::Medium,
                "sudo",
                "version",
                "cannot parse sudo -V output",
            );
        }
    }

    let compile_flags = [
        ("PAM authentication", "with PAM"),
        ("LSM support", "with SELinux"),
        ("AppArmor support", "with AppArmor"),
        ("SSSD support", "with SSSD"),
        ("LDAP support", "with LDAP"),
    ];

    for flag in compile_flags {
        if text.contains(flag.1) {
            report.info("sudo", "compile", flag.0);
        }
    }

    check_environment_keep(&text, report);

    let _ = context;
    return true;
}

fn check_environment_keep(text: &str, report: &mut Report) {
    let mut inside = false;

    for line in text.lines() {
        if line.starts_with("Environment variables to keep") {
            inside = true;
            continue;
        }

        if inside == false {
            continue;
        }

        if line.trim().is_empty() {
            break;
        }

        let candidate = line.trim();
        if is_dangerous_environment(candidate) {
            report.suspected(
                Severity::Medium,
                "sudo",
                "env_keep",
                format!("{candidate}; dangerous variable preserved into root context"),
            );
        }
    }
}

fn check_cves_for_version(context: &ScanContext, version: &str, report: &mut Report) {
    let binary = match Version::parse(version) {
        Some(binary) => binary,
        None => {
            report.suspected(
                Severity::Medium,
                "sudo",
                "cve",
                format!("cannot parse version {version}"),
            );
            return;
        }
    };

    let package = probe::package_version("sudo");
    let package_version = match &package {
        probe::Probe::Value(text) => Version::parse(text),
        _ => None,
    };

    let mut version_source = format!("sudo -V {version}");
    match &package {
        probe::Probe::Value(text) => {
            version_source.push_str(&format!("; package {text}"));
        }
        probe::Probe::Denied => {
            version_source.push_str("; package version not readable");
        }
        probe::Probe::Absent => {
            version_source.push_str("; package version unavailable");
        }
        probe::Probe::Error(error) => {
            version_source.push_str(&format!("; package probe error: {error}"));
        }
    }

    let mismatch = match package_version {
        Some(package_version) => package_version != binary,
        None => false,
    };

    let (base_reachability, base_reason) = validation::setuid_reachability(
        &["/usr/bin/sudo", "/bin/sudo"],
        "sudo binary",
    );

    let sudoers = read_sudoers_text();
    let (base_patch, base_patch_reason) = if mismatch {
        (
            PatchState::Unknown,
            String::from("sudo binary and package versions disagree; backport state is unknown"),
        )
    } else {
        validation::vendor_patch_state(context, "sudo")
    };

    for record in cvedb::SUDO_CVES {
        let (reachability, reason) = match record.id {
            "CVE-2019-14287" => {
                negation_reachability(&sudoers, base_reachability, &base_reason)
            }
            "CVE-2023-22809" => {
                sudoedit_reachability(&sudoers, base_reachability, &base_reason)
            }
            _ => (base_reachability, base_reason.clone()),
        };

        let state = ComponentState::new("sudo", Some(binary), version_source.clone())
            .with_reachability(reachability, reason)
            .with_patch(base_patch, base_patch_reason.clone());

        validation::emit_cve(
            report,
            "sudo",
            record,
            &state,
            Severity::High,
            "Update sudo from the vendor and re-check the sudoers policy",
        );
    }

    report.info(
        "sudo",
        "cve",
        "vendor advisories decide whether a distribution build contains a backport",
    );
}

fn read_sudoers_text() -> probe::Probe<String> {
    let mut text = String::new();
    let mut denied = false;

    match probe::read_text("/etc/sudoers") {
        probe::Probe::Value(value) => {
            text.push_str(&value);
            text.push('\n');
        }
        probe::Probe::Denied => {
            denied = true;
        }
        _ => {}
    }

    if let Ok(entries) = fs::read_dir("/etc/sudoers.d") {
        for entry in entries.flatten() {
            let path = entry.path();
            let path_text = path.display().to_string();
            match probe::read_text(&path_text) {
                probe::Probe::Value(value) => {
                    text.push_str(&value);
                    text.push('\n');
                }
                probe::Probe::Denied => {
                    denied = true;
                }
                _ => {}
            }
        }
    }

    if denied {
        return probe::Probe::Denied;
    }

    return probe::Probe::Value(text);
}

fn active_sudoers_text(text: &str) -> String {
    let mut active = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            continue;
        }
        active.push_str(trimmed);
        active.push('\n');
    }
    return active;
}

fn negation_reachability(
    sudoers: &probe::Probe<String>,
    base_reachability: Reachability,
    base_reason: &str,
) -> (Reachability, String) {
    let text = match sudoers {
        probe::Probe::Value(text) => active_sudoers_text(text),
        probe::Probe::Absent => {
            return (
                Reachability::NotReachable,
                String::from("no sudoers file; no !root policy is configured"),
            );
        }
        probe::Probe::Denied => {
            return (
                Reachability::Unknown,
                String::from("sudoers is not readable; !root policy state is unknown"),
            );
        }
        probe::Probe::Error(error) => {
            return (
                Reachability::Unknown,
                format!("sudoers probe error: {error}"),
            );
        }
    };

    if text.contains("!root") || text.contains("!ALL") {
        return (
            Reachability::Reachable,
            String::from("sudoers contains a negation policy that CVE-2019-14287 can target"),
        );
    }

    if base_reachability == Reachability::Unknown {
        return (
            Reachability::Unknown,
            format!("{base_reason}; no !root or !ALL policy found in readable sudoers"),
        );
    }

    return (
        Reachability::NotReachable,
        String::from("no !root or !ALL policy is configured"),
    );
}

fn sudoedit_reachability(
    sudoers: &probe::Probe<String>,
    base_reachability: Reachability,
    base_reason: &str,
) -> (Reachability, String) {
    let text = match sudoers {
        probe::Probe::Value(text) => active_sudoers_text(text),
        probe::Probe::Absent => {
            return (
                Reachability::NotReachable,
                String::from("no sudoers file; sudoedit is not configured"),
            );
        }
        probe::Probe::Denied => {
            return (
                Reachability::Unknown,
                String::from("sudoers is not readable; sudoedit state is unknown"),
            );
        }
        probe::Probe::Error(error) => {
            return (
                Reachability::Unknown,
                format!("sudoers probe error: {error}"),
            );
        }
    };

    if text.contains("sudoedit") || text.contains("ALL") {
        return (
            Reachability::Reachable,
            String::from("sudoers grants sudoedit or ALL"),
        );
    }

    if base_reachability == Reachability::Unknown {
        return (
            Reachability::Unknown,
            format!("{base_reason}; no sudoedit or ALL rule found in readable sudoers"),
        );
    }

    return (
        Reachability::NotReachable,
        String::from("no sudoedit or ALL rule is configured"),
    );
}

fn check_filesystem(report: &mut Report) {
    check_file_permission(report, Path::new("/etc/sudoers"), 0o440, true);

    let directory = Path::new("/etc/sudoers.d");

    if directory.exists() {
        if let Ok(metadata) = fs::metadata(directory) {
            let mode = metadata.permissions().mode() & 0o777;
            let uid = metadata.uid();
            let gid = metadata.gid();
            let bad = (mode & 0o007) != 0 || uid != 0 || gid != 0;

            if bad {
                report.suspected(
                    Severity::Medium,
                    "sudo",
                    "/etc/sudoers.d",
                    format!("mode {mode:o} uid {uid} gid {gid}; expected 0750 root:root"),
                );
            } else {
                report.clean(
                    "sudo",
                    "/etc/sudoers.d",
                    format!("mode {mode:o} uid {uid} gid {gid}"),
                );
            }
        }

        if let Ok(entries) = fs::read_dir(directory) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    check_file_permission(report, &path, 0o440, true);
                }
            }
        }

        if let Ok(entries) = fs::read_dir(directory) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') || name.ends_with('~') {
                    continue;
                }
                if name.ends_with(".conf") {
                    continue;
                }
                report.suspected(
                    Severity::Medium,
                    "sudo",
                    path_text(&entry.path()),
                    format!("{name} does not end with .conf and is ignored by sudo"),
                );
            }
        }
    }
}

fn check_file_permission(
    report: &mut Report,
    path: &Path,
    maximum_mode: u32,
    must_be_root: bool,
) {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(_) => return,
    };

    let mode = metadata.permissions().mode() & 0o777;
    let uid = metadata.uid();
    let gid = metadata.gid();

    let world_clean = (mode & 0o007) == 0;
    let owner_clean = if must_be_root {
        uid == 0 && gid == 0
    } else {
        true
    };
    let mode_clean = (mode & !maximum_mode) == 0;

    if world_clean && owner_clean && mode_clean {
        report.clean(
            "sudo",
            path_text(path),
            format!("mode {mode:o} uid {uid} gid {gid}"),
        );
        return;
    }

    let mut problems: Vec<String> = Vec::new();
    if world_clean == false {
        problems.push(String::from("world-accessible"));
    }
    if owner_clean == false {
        problems.push(format!("uid {uid} gid {gid}; expected root:root"));
    }
    if mode_clean == false {
        problems.push(format!("mode {mode:o}; expected at most {maximum_mode:o}"));
    }

    report.confirmed(
        Severity::High,
        "sudo",
        path_text(path),
        problems.join("; "),
    );
}

fn check_sudoers_syntax(report: &mut Report) {
    let output = match Command::new("visudo").arg("-c").output() {
        Ok(output) => output,
        Err(_) => {
            report.info("sudo", "syntax", "visudo is not available");
            return;
        }
    };

    if output.status.success() {
        report.clean("sudo", "syntax", "visudo -c passed");
        return;
    }

    let error = String::from_utf8_lossy(&output.stderr).trim().to_string();
    report.confirmed(
        Severity::High,
        "sudo",
        "syntax",
        format!("visudo -c failed: {error}"),
    );
}

fn check_defaults(report: &mut Report) {
    let text = read_sudoers_combined();

    if text.is_empty() {
        return;
    }

    let required = [
        ("env_reset", "isolate the environment"),
        ("secure_path", "pin PATH for root commands"),
        ("use_pty", "prevent TTY hijacking"),
        ("timestamp_timeout", "limit credential caching"),
    ];

    for item in required {
        let key = item.0;
        let reason = item.1;
        let present = sudoers_contains_default(&text, key);

        if present {
            report.clean(
                "sudo",
                format!("Defaults {key}"),
                format!("set; {reason}"),
            );
        } else {
            report.suspected(
                Severity::Medium,
                "sudo",
                format!("Defaults {key}"),
                format!("missing; {reason}"),
            );
        }
    }

    let dangerous: &[(&str, Severity, &str)] = &[
        ("!authenticate", Severity::High, "no password is required"),
        ("!env_reset", Severity::Medium, "environment is not reset"),
        ("!use_pty", Severity::Medium, "PTY is not used; TTY hijack risk"),
        ("!requiretty", Severity::Low, "requiretty is off"),
        ("visiblepw", Severity::Medium, "password is echoed to the terminal"),
        ("!logfile", Severity::Medium, "no file log"),
        ("!syslog", Severity::Medium, "syslog is disabled"),
        ("mail_no_user", Severity::Low, "no mail on unknown user"),
        ("fqdn", Severity::Low, "FQDN resolution can hang on broken DNS"),
        ("ignore_dot", Severity::Low, "deprecated directive"),
    ];

    for item in dangerous {
        if text.contains(item.0) {
            report.suspected(item.1, "sudo", format!("Defaults {}", item.0), item.2);
        }
    }

    if let Some(value) = defaults_value(&text, "passwd_tries") {
        if let Ok(number) = value.parse::<u32>() {
            if number > 3 {
                report.suspected(
                    Severity::Medium,
                    "sudo",
                    "passwd_tries",
                    format!("{number}; expected at most 3"),
                );
            } else {
                report.clean("sudo", "passwd_tries", format!("{number}"));
            }
        }
    }

    if let Some(value) = defaults_value(&text, "umask") {
        let mask = value.trim_matches('"');
        if mask == "0022" || mask == "022" {
            report.clean("sudo", "umask", value);
        } else {
            report.suspected(
                Severity::Medium,
                "sudo",
                "umask",
                format!("{value}; expected 0022"),
            );
        }
    }
}

fn sudoers_contains_default(text: &str, key: &str) -> bool {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Defaults") == false {
            continue;
        }
        if trimmed.contains(key) {
            return true;
        }
    }
    return false;
}

fn defaults_value(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Defaults") == false {
            continue;
        }

        let rest = match trimmed.strip_prefix("Defaults") {
            Some(rest) => rest,
            None => continue,
        };

        for token in rest.split_whitespace() {
            let prefix = format!("{key}=");
            if let Some(value) = token.strip_prefix(&prefix) {
                return Some(value.to_string());
            }
        }
    }

    return None;
}

fn check_dangerous_environment(report: &mut Report) {
    let text = read_sudoers_combined();

    if text.is_empty() {
        return;
    }

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.contains("env_keep") == false {
            continue;
        }

        for token in trimmed.split(|character: char| {
            character.is_whitespace() || character == '"'
        }) {
            let candidate = token.trim_matches(|character: char| {
                character == '"' || character == ',' || character == '\\'
            });

            if is_dangerous_environment(candidate) {
                report.confirmed(
                    Severity::High,
                    "sudo",
                    format!("env_keep {candidate}"),
                    "dangerous variable preserved; loader-based privilege escalation",
                );
            }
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

    for candidate in known {
        if name == candidate {
            return true;
        }
    }

    if name.starts_with("LD_") {
        return true;
    }

    return false;
}

fn check_nopasswd(report: &mut Report) {
    let text = read_sudoers_combined();

    if text.is_empty() {
        return;
    }

    let mut hits: Vec<String> = Vec::new();

    for line in sudoers_lines(&text) {
        if line.contains("NOPASSWD") {
            hits.push(line);
        }
    }

    if hits.is_empty() {
        report.clean("sudo", "NOPASSWD", "no NOPASSWD entries found");
        return;
    }

    for line in &hits {
        let dangerous = line.contains("NOPASSWD: ALL")
            || line.contains("NOPASSWD:ALL")
            || line.ends_with("NOPASSWD: /bin/bash")
            || line.ends_with("NOPASSWD: /bin/sh")
            || line.ends_with("NOPASSWD: /usr/bin/bash")
            || line.ends_with("NOPASSWD: /usr/bin/sh");

        if dangerous {
            report.confirmed(
                Severity::High,
                "sudo",
                "NOPASSWD",
                format!("{line}; full root shell without a password"),
            );
        } else {
            report.suspected(
                Severity::Medium,
                "sudo",
                "NOPASSWD",
                line.clone(),
            );
        }
    }
}

fn check_setenv(report: &mut Report) {
    let text = read_sudoers_combined();

    if text.is_empty() {
        return;
    }

    for line in sudoers_lines(&text) {
        if line.contains("SETENV") == false {
            continue;
        }
        if line.trim_start().starts_with('#') {
            continue;
        }
        report.suspected(
            Severity::Medium,
            "sudo",
            "SETENV",
            format!("{line}; user can inject environment variables"),
        );
    }
}

fn check_wildcards(report: &mut Report) {
    let text = read_sudoers_combined();

    if text.is_empty() {
        return;
    }

    for line in sudoers_lines(&text) {
        let trimmed = line.trim();

        if trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with("Defaults") {
            continue;
        }
        if trimmed.contains('*') == false {
            continue;
        }

        let mut command_wildcard = false;
        for token in trimmed.split_whitespace() {
            if token.starts_with('/') && token.contains('*') {
                command_wildcard = true;
                break;
            }
        }

        if command_wildcard {
            report.suspected(
                Severity::Medium,
                "sudo",
                "wildcard",
                format!("{trimmed}; glob expansion can run unintended commands"),
            );
        }

        if trimmed.contains("sudoedit") {
            continue;
        }

        let mut wildcard_count = 0usize;
        for token in trimmed.split_whitespace() {
            if token.contains('*') {
                wildcard_count += 1;
            }
        }

        if wildcard_count > 1 {
            report.suspected(
                Severity::Medium,
                "sudo",
                "multi_wildcard",
                format!("{trimmed}; multiple wildcards increase glob injection surface"),
            );
        }
    }
}

fn check_full_root(report: &mut Report) {
    let text = read_sudoers_combined();

    if text.is_empty() {
        return;
    }

    for line in sudoers_lines(&text) {
        let trimmed = line.trim();

        if trimmed.starts_with('#') {
            continue;
        }

        let compact: String = trimmed
            .chars()
            .filter(|character| character.is_whitespace() == false)
            .collect();

        let full_root = compact.contains("(ALL:ALL)ALL") || compact.contains("(ALL)ALL");

        if full_root == false {
            continue;
        }

        if compact.contains("NOPASSWD") {
            report.confirmed(
                Severity::High,
                "sudo",
                "full_root",
                format!("{trimmed}; unrestricted and passwordless root"),
            );
        } else {
            report.suspected(
                Severity::Medium,
                "sudo",
                "full_root",
                format!("{trimmed}; unrestricted sudo"),
            );
        }
    }
}

fn check_sudo_listing(report: &mut Report) {
    let output = match Command::new("sudo").arg("-n").arg("-l").output() {
        Ok(output) => output,
        Err(_) => return,
    };

    if output.status.success() == false {
        report.info(
            "sudo",
            "sudo -l",
            "requires a password or is not permitted; skipped",
        );
        return;
    }

    let mut text = String::new();
    text.push_str(&String::from_utf8_lossy(&output.stdout));
    text.push_str(&String::from_utf8_lossy(&output.stderr));

    let mut count = 0usize;

    for line in text.lines() {
        let trimmed = line.trim();

        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("Matching Defaults") {
            continue;
        }
        if trimmed.contains("may run the following") {
            continue;
        }
        if trimmed.starts_with("User ") || trimmed.starts_with("(ALL") {
            report.info(
                "sudo",
                "current_user_privilege",
                trimmed.to_string(),
            );
            count += 1;
        }
    }

    if count == 0 {
        report.info(
            "sudo",
            "sudo -l",
            "no explicit privilege entries for the current user",
        );
    }
}

fn check_sudo_rs(report: &mut Report) {
    let primary = Path::new("/usr/bin/sudo-rs").exists();
    let secondary = Path::new("/usr/sbin/sudo-rs").exists();

    if primary || secondary {
        report.info(
            "sudo",
            "implementation",
            "sudo-rs is present alongside or instead of C sudo",
        );
    }
}

fn check_timestamp(report: &mut Report) {
    let text = read_sudoers_combined();

    let value = match defaults_value(&text, "timestamp_timeout") {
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
            format!("{number}; credential cache never expires"),
        );
        return;
    }

    if number == 0 {
        report.clean(
            "sudo",
            "timestamp_timeout",
            "0; password is requested every time",
        );
        return;
    }

    if number <= 5 {
        report.clean(
            "sudo",
            "timestamp_timeout",
            format!("{number} minutes"),
        );
        return;
    }

    report.suspected(
        Severity::Medium,
        "sudo",
        "timestamp_timeout",
        format!("{number} minutes; expected at most 5"),
    );
}

fn read_sudoers_combined() -> String {
    let mut combined = String::new();

    if let Ok(text) = fs::read_to_string("/etc/sudoers") {
        combined.push_str(&text);
        combined.push('\n');
    }

    if let Ok(entries) = fs::read_dir("/etc/sudoers.d") {
        let mut files: Vec<PathBuf> = Vec::new();

        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() == false {
                continue;
            }
            let is_conf = match path.extension() {
                Some(extension) => extension == "conf",
                None => false,
            };
            if is_conf {
                files.push(path);
            }
        }

        files.sort();

        for file in files {
            if let Ok(text) = fs::read_to_string(file) {
                combined.push_str(&text);
                combined.push('\n');
            }
        }
    }

    return combined;
}

fn sudoers_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            continue;
        }
        lines.push(trimmed.to_string());
    }

    return lines;
}

fn path_text(path: &Path) -> String {
    return path.display().to_string();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_ordering() {
        let current = Version::parse("1.9.15p5").unwrap();
        let fixed = Version::parse("1.9.17p1").unwrap();
        assert!(current < fixed);
    }

    #[test]
    fn dangerous_environment_detection() {
        assert!(is_dangerous_environment("LD_PRELOAD"));
        assert!(is_dangerous_environment("LD_LIBRARY_PATH"));
        assert!(is_dangerous_environment("PYTHONPATH"));
        assert!(is_dangerous_environment("BASH_ENV"));
        assert!(!is_dangerous_environment("PATH"));
        assert!(!is_dangerous_environment("HOME"));
        assert!(!is_dangerous_environment("LANG"));
    }

    #[test]
    fn defaults_value_parsing() {
        let text = "Defaults\tenv_reset\nDefaults timestamp_timeout=5\n";
        assert_eq!(
            defaults_value(text, "timestamp_timeout").as_deref(),
            Some("5")
        );
        assert_eq!(defaults_value(text, "missing"), None);
    }

    #[test]
    fn sudoers_lines_skip_comments() {
        let text = "# comment\nDefaults env_reset\n\nroot ALL=(ALL) ALL\n";
        let lines = sudoers_lines(text);
        assert_eq!(lines.len(), 2);
    }

    #[test]
    fn run_does_not_panic() {
        let context = ScanContext::collect();
        let mut report = Report::new();
        run(&context, &mut report);
        assert!(!report.is_empty());
    }
}
