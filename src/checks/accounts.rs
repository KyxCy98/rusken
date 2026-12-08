use std::collections::HashMap;
use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;

use crate::cve::{PackageVersion, Version};
use crate::engine::{Check, ScanContext};
use crate::probe;
use crate::report::{Report, Severity};
use crate::validation::{self, ComponentState, Reachability};

use super::cvedb;

pub struct AccountsCheck;

impl Check for AccountsCheck {
    fn name(&self) -> &'static str {
        return "accounts";
    }

    fn run(&self, context: &ScanContext, report: &mut Report) {
        run(context, report);
    }
}

#[derive(Debug, Clone)]
struct PasswdEntry {
    name: String,
    uid: u32,
    home: String,
    shell: String,
}

#[derive(Debug, Clone)]
struct ShadowEntry {
    name: String,
    hash: String,
    min: Option<u64>,
    max: Option<u64>,
    warn: Option<u64>,
    inactive: Option<u64>,
    expire: Option<u64>,
}

#[derive(Debug, Clone)]
struct GroupEntry {
    name: String,
    gid: u32,
    members: Vec<String>,
}

const UID_SYSTEM_MAX: u32 = 999;
const UID_NOBODY: u32 = 65534;

const NOLOGIN_SHELLS: &[&str] = &[
    "/bin/false",
    "/usr/bin/false",
    "/sbin/nologin",
    "/usr/sbin/nologin",
    "/bin/nologin",
    "/usr/bin/nologin",
    "/bin/sync",
    "/sbin/shutdown",
    "/sbin/halt",
];

const PRIVILEGED_GROUPS: &[&str] = &[
    "root",
    "sudo",
    "wheel",
    "admin",
    "adm",
    "docker",
    "lxd",
    "libvirt",
    "kvm",
    "disk",
];

pub fn run(context: &ScanContext, report: &mut Report) {
    if context.privilege.identity_available == false {
        report.unverified(
            Severity::Low,
            "accounts",
            "privilege",
            "process UID/GID identity could not be validated; privilege-dependent account visibility is unknown",
        );
    } else if context.privilege.is_root() == false {
        report.info(
            "accounts",
            "privilege",
            format!(
                "running as {}; /etc/shadow may be inaccessible",
                context.privilege.describe()
            ),
        );
    }

    check_file_permissions(report);

    let passwd = parse_passwd();
    let shadow = parse_shadow();
    let groups = parse_group();

    let passwd_entries = match &passwd {
        Some(entries) => entries.as_slice(),
        None => {
            report.inaccessible("accounts", "/etc/passwd", "unreadable");
            return;
        }
    };

    let shadow_entries: &[ShadowEntry] = match &shadow {
        Some(entries) => entries.as_slice(),
        None => {
            report.inaccessible(
                "accounts",
                "/etc/shadow",
                "unreadable; run as root for password inspection",
            );
            &[]
        }
    };

    let group_entries: &[GroupEntry] = match &groups {
        Some(entries) => entries.as_slice(),
        None => {
            report.inaccessible("accounts", "/etc/group", "unreadable");
            &[]
        }
    };

    check_uid_zero(passwd_entries, report);
    check_duplicates(passwd_entries, group_entries, report);
    check_orphans(passwd_entries, shadow_entries, report);
    check_password_hashes(shadow_entries, report);
    check_empty_passwords(shadow_entries, report);
    check_account_aging(shadow_entries, report);
    check_system_shells(passwd_entries, report);
    check_uid_ranges(passwd_entries, report);
    check_home_directories(passwd_entries, report);
    check_privileged_groups(group_entries, report);
    check_shell_validity(passwd_entries, report);
    check_password_policy(report);
    check_pam_configuration(report);
    check_lockout_policy(report);
    check_backup_files(report);
    check_ssh_keys(report);
    check_shadow_cves(context, report);
}

fn check_shadow_cves(context: &ScanContext, report: &mut Report) {
    // Native package metadata is authoritative for distribution advisory
    // comparison because it retains the epoch and the full revision. The
    // binary banner is only a fallback when no package database is readable.
    let mut candidates: Vec<(&'static str, probe::Probe<String>)> = Vec::new();
    candidates.push(("package shadow-utils", probe::package_version("shadow-utils")));
    candidates.push(("package passwd", probe::package_version("passwd")));
    candidates.push(("package shadow", probe::package_version("shadow")));
    candidates.push(("passwd --version", probe::binary_version("passwd", &["--version"])));

    let mut version_text: Option<String> = None;
    let mut source = String::new();
    let mut denied = false;
    let mut last_error = String::new();

    for (label, candidate) in candidates {
        match candidate {
            probe::Probe::Value(value) => {
                version_text = Some(value);
                source = String::from(label);
                break;
            }
            probe::Probe::Denied => {
                denied = true;
            }
            probe::Probe::Error(error) => {
                last_error = error;
            }
            probe::Probe::Absent => {}
        }
    }

    let version_text = match version_text {
        Some(value) => value,
        None => {
            if denied {
                report.unverified(
                    Severity::Medium,
                    "accounts",
                    "cve shadow-utils",
                    "shadow-utils version is not readable",
                );
            } else if last_error.is_empty() == false {
                report.unverified(
                    Severity::Medium,
                    "accounts",
                    "cve shadow-utils",
                    format!("shadow-utils version probe failed: {last_error}"),
                );
            } else {
                report.info(
                    "accounts",
                    "cve shadow-utils",
                    "shadow-utils version is unavailable",
                );
            }
            return;
        }
    };

    let version = match Version::parse(&version_text) {
        Some(version) => version,
        None => {
            report.unverified(
                Severity::Medium,
                "accounts",
                "cve shadow-utils",
                format!("cannot parse shadow-utils version {version_text}"),
            );
            return;
        }
    };

    let (reachability, reachability_reason) = subordinate_id_reachability();
    // A binary banner does not carry the native package epoch or revision, so
    // only a probe that explicitly read package metadata may be compared with
    // a distribution advisory.
    let package_version = if source.starts_with("package ") {
        PackageVersion::parse(&version_text)
    } else {
        None
    };
    for record in cvedb::SHADOW_CVES {
        let (patch, patch_reason) = validation::resolve_patch_for(
            context,
            "shadow-utils",
            record.id,
            package_version.as_ref(),
            &["shadow-utils", "passwd", "shadow"],
        );

        let state = ComponentState::new(
            "shadow-utils",
            Some(version),
            format!("{source} reports {version_text}"),
        )
        .with_reachability(reachability, reachability_reason.clone())
        .with_patch(patch, patch_reason)
        .with_package(package_version.clone(), format!("{source} reports {version_text}"))
        .with_context(context);

        validation::emit_cve(
            report,
            "accounts",
            record,
            &state,
            Severity::Medium,
            "Apply the shadow-utils update and review /etc/subuid and /etc/subgid",
        );
    }
}

fn subordinate_id_reachability() -> (Reachability, String) {
    let subuid = probe::read_text("/etc/subuid");
    let subgid = probe::read_text("/etc/subgid");

    let mut readable = false;
    let mut denied = false;
    let mut overlap = false;
    let mut lines = 0usize;

    for source in [&subuid, &subgid] {
        match source {
            probe::Probe::Value(text) => {
                readable = true;
                for line in text.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if trimmed.starts_with('#') {
                        continue;
                    }
                    lines += 1;

                    let fields: Vec<&str> = trimmed.split(':').collect();
                    if fields.len() < 3 {
                        continue;
                    }
                    let start = match fields[1].parse::<u32>() {
                        Ok(start) => start,
                        Err(_) => continue,
                    };
                    let count = match fields[2].parse::<u32>() {
                        Ok(count) => count,
                        Err(_) => continue,
                    };

                    if count > 0 && start <= UID_SYSTEM_MAX {
                        overlap = true;
                    }
                }
            }
            probe::Probe::Denied => {
                denied = true;
            }
            _ => {}
        }
    }

    if denied {
        return (
            Reachability::Unknown,
            String::from("subordinate ID files are not readable"),
        );
    }

    if readable == false || lines == 0 {
        return (
            Reachability::NotReachable,
            String::from("no subordinate UID/GID ranges are configured"),
        );
    }

    if overlap {
        return (
            Reachability::Reachable,
            String::from("a subordinate range overlaps the system UID/GID range"),
        );
    }

    return (
        Reachability::Unknown,
        String::from("subordinate ranges exist but overlap cannot be proven"),
    );
}

fn check_file_permissions(report: &mut Report) {
    // `maximum_mode` is the widest mode a correct installation may use.
    // `/etc/passwd` and `/etc/group` are world-readable by design, so the only
    // dangerous world bit for them is write access. `secret` marks files whose
    // content must stay hidden; for those the maximum mode already excludes
    // world read. The owning group may be `root` or the distro `shadow` group
    // (for example Debian uses `0:42` for `/etc/shadow`).
    let files: &[(&str, u32, bool, Severity)] = &[
        ("/etc/passwd", 0o644, false, Severity::Medium),
        ("/etc/shadow", 0o640, true, Severity::Critical),
        ("/etc/group", 0o644, false, Severity::Medium),
        ("/etc/gshadow", 0o640, true, Severity::High),
        ("/etc/security/opasswd", 0o600, true, Severity::High),
    ];

    let shadow_group = shadow_gid();

    for file in files {
        let path = file.0;
        let maximum_mode = file.1;
        let secret = file.2;
        let severity = file.3;

        let metadata = match fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };

        let mode = metadata.permissions().mode() & 0o777;
        let uid = metadata.uid();
        let gid = metadata.gid();

        let world_writable = (mode & 0o002) != 0;
        let mode_clean = (mode & !maximum_mode) == 0;
        let owner_clean = file_owner_trusted(uid, gid, secret, shadow_group);

        if world_writable == false && mode_clean && owner_clean {
            report.clean(
                "accounts",
                path,
                format!("mode {mode:o} uid {uid} gid {gid}"),
            );
            continue;
        }

        let mut problems: Vec<String> = Vec::new();

        if world_writable {
            problems.push(String::from("world-writable"));
        }
        if mode_clean == false {
            problems.push(format!("mode {mode:o} wider than {maximum_mode:o}"));
        }
        if owner_clean == false {
            let expected = if secret {
                "uid 0 with root or shadow group"
            } else {
                "root:root"
            };
            problems.push(format!("uid {uid} gid {gid}; expected {expected}"));
        }

        report.confirmed(severity, "accounts", path, problems.join("; "));
    }
}

/// Return the numeric GID of the `shadow` group when it exists.
fn shadow_gid() -> Option<u32> {
    let text = fs::read_to_string("/etc/group").ok()?;
    for line in text.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 3 {
            continue;
        }
        if fields[0] != "shadow" {
            continue;
        }
        return fields[2].parse::<u32>().ok();
    }
    return None;
}

/// Ownership is trusted when the file is owned by root and either the group
/// is root or, for secret files, the distribution shadow group.
fn file_owner_trusted(uid: u32, gid: u32, secret: bool, shadow_group: Option<u32>) -> bool {
    if uid != 0 {
        return false;
    }
    if gid == 0 {
        return true;
    }
    if secret == false {
        return false;
    }
    match shadow_group {
        Some(value) => return gid == value,
        None => return false,
    }
}

fn check_uid_zero(passwd: &[PasswdEntry], report: &mut Report) {
    let mut zero_accounts: Vec<&PasswdEntry> = Vec::new();

    for entry in passwd {
        if entry.uid == 0 {
            zero_accounts.push(entry);
        }
    }

    if zero_accounts.is_empty() {
        report.confirmed(
            Severity::Critical,
            "accounts",
            "uid0",
            "no UID 0 account exists; the system is broken",
        );
        return;
    }

    if zero_accounts.len() == 1 && zero_accounts[0].name == "root" {
        report.clean("accounts", "uid0", "only root has UID 0");
        return;
    }

    for entry in zero_accounts {
        if entry.name == "root" {
            continue;
        }
        report.confirmed(
            Severity::Critical,
            "accounts",
            format!("uid0 {}", entry.name),
            "UID 0 grants root privileges; remove the account or reassign its UID",
        );
    }
}

fn check_duplicates(
    passwd: &[PasswdEntry],
    groups: &[GroupEntry],
    report: &mut Report,
) {
    let mut by_name: HashMap<&str, usize> = HashMap::new();
    for entry in passwd {
        *by_name.entry(&entry.name).or_insert(0) += 1;
    }
    for (name, count) in &by_name {
        if *count <= 1 {
            continue;
        }
        report.confirmed(
            Severity::High,
            "accounts",
            format!("dup_name {name}"),
            format!("{count} entries; name resolution is ambiguous"),
        );
    }

    let mut by_uid: HashMap<u32, Vec<&str>> = HashMap::new();
    for entry in passwd {
        by_uid.entry(entry.uid).or_default().push(&entry.name);
    }
    for (uid, names) in &by_uid {
        if names.len() <= 1 {
            continue;
        }
        report.confirmed(
            Severity::High,
            "accounts",
            format!("dup_uid {uid}"),
            format!("{} share UID {uid}; privilege aliasing", names.join(", ")),
        );
    }

    let mut by_gid: HashMap<u32, Vec<&str>> = HashMap::new();
    for group in groups {
        by_gid.entry(group.gid).or_default().push(&group.name);
    }
    for (gid, names) in &by_gid {
        if names.len() <= 1 {
            continue;
        }
        report.suspected(
            Severity::Medium,
            "accounts",
            format!("dup_gid {gid}"),
            format!("{} share GID {gid}", names.join(", ")),
        );
    }
}

fn check_orphans(
    passwd: &[PasswdEntry],
    shadow: &[ShadowEntry],
    report: &mut Report,
) {
    if shadow.is_empty() {
        return;
    }

    let mut passwd_names: HashSet<&str> = HashSet::new();
    for entry in passwd {
        passwd_names.insert(entry.name.as_str());
    }

    let mut shadow_names: HashSet<&str> = HashSet::new();
    for entry in shadow {
        shadow_names.insert(entry.name.as_str());
    }

    let mut shadow_only: Vec<&str> = Vec::new();
    for name in &shadow_names {
        if passwd_names.contains(name) == false {
            shadow_only.push(name);
        }
    }

    let mut passwd_only: Vec<&str> = Vec::new();
    for name in &passwd_names {
        if shadow_names.contains(name) == false {
            passwd_only.push(name);
        }
    }

    if shadow_only.is_empty() == false {
        report.suspected(
            Severity::Medium,
            "accounts",
            "orphan_shadow",
            format!(
                "{} shadow entries have no passwd entry: {}",
                shadow_only.len(),
                shadow_only.join(", ")
            ),
        );
    }

    if passwd_only.is_empty() == false {
        report.info(
            "accounts",
            "orphan_passwd",
            format!(
                "{} passwd entries have no shadow entry: {}",
                passwd_only.len(),
                passwd_only.join(", ")
            ),
        );
    }

    if shadow_only.is_empty() && passwd_only.is_empty() {
        report.clean("accounts", "orphans", "passwd and shadow are consistent");
    }
}

#[derive(Debug)]
enum HashKind {
    Strong(&'static str),
    Weak(&'static str),
    Locked,
    Empty,
}

fn hash_strength(hash: &str) -> HashKind {
    if hash.is_empty() {
        return HashKind::Empty;
    }

    if hash == "*" || hash == "!" || hash == "!!" || hash.starts_with('!') {
        return HashKind::Locked;
    }

    if hash.starts_with('$') == false {
        return HashKind::Weak("legacy DES or plaintext");
    }

    let rest = &hash[1..];
    let end = match rest.find('$') {
        Some(position) => position,
        None => rest.len(),
    };
    let algorithm = &rest[..end];

    match algorithm {
        "y" => return HashKind::Strong("yescrypt"),
        "gy" => return HashKind::Strong("gost-yescrypt"),
        "7" => return HashKind::Strong("scrypt"),
        "6" => return HashKind::Strong("SHA-512"),
        "5" => return HashKind::Strong("SHA-256"),
        "2b" => return HashKind::Strong("bcrypt"),
        "2y" => return HashKind::Strong("bcrypt"),
        "2a" => return HashKind::Strong("bcrypt"),
        "1" => return HashKind::Weak("MD5 crypt"),
        "md5" => return HashKind::Weak("Sun MD5"),
        "3" => return HashKind::Weak("NT hash"),
        _ => return HashKind::Weak("unknown algorithm"),
    }
}

fn check_password_hashes(shadow: &[ShadowEntry], report: &mut Report) {
    if shadow.is_empty() {
        return;
    }

    let mut strong = 0usize;
    let mut locked = 0usize;
    let mut weak: Vec<(String, &'static str)> = Vec::new();

    for entry in shadow {
        match hash_strength(&entry.hash) {
            HashKind::Locked => {
                locked += 1;
            }
            HashKind::Strong(algorithm) => {
                strong += 1;
                let _ = algorithm;
            }
            HashKind::Weak(algorithm) => {
                weak.push((entry.name.clone(), algorithm));
            }
            HashKind::Empty => {}
        }
    }

    for item in &weak {
        report.suspected(
            Severity::Medium,
            "accounts",
            format!("weak_hash {}", item.0),
            format!("{}; upgrade to yescrypt or SHA-512", item.1),
        );
    }

    if weak.is_empty() {
        report.clean(
            "accounts",
            "hashes",
            format!("{strong} strong, {locked} locked, 0 weak"),
        );
        return;
    }

    report.info(
        "accounts",
        "hashes",
        format!("{strong} strong, {locked} locked, {} weak", weak.len()),
    );
}

fn check_empty_passwords(shadow: &[ShadowEntry], report: &mut Report) {
    if shadow.is_empty() {
        return;
    }

    let mut hits = 0usize;

    for entry in shadow {
        if entry.hash.is_empty() == false {
            continue;
        }
        report.confirmed(
            Severity::Critical,
            "accounts",
            format!("empty_pw {}", entry.name),
            "empty password; login is possible without a password",
        );
        hits += 1;
    }

    if hits == 0 {
        report.clean("accounts", "empty_pw", "no empty passwords");
    }
}

fn check_account_aging(shadow: &[ShadowEntry], report: &mut Report) {
    if shadow.is_empty() {
        return;
    }

    let today = today_days();
    let mut never_expires: Vec<&str> = Vec::new();
    let mut expired: Vec<&str> = Vec::new();
    let mut aging_good = 0usize;

    for entry in shadow {
        if let Some(expiration) = entry.expire {
            if expiration < today {
                expired.push(&entry.name);
            }
        }

        match entry.max {
            Some(value) if value > 99998 => never_expires.push(&entry.name),
            Some(value) if value > 365 => never_expires.push(&entry.name),
            None => never_expires.push(&entry.name),
            _ => aging_good += 1,
        }
    }

    if never_expires.is_empty() {
        report.clean(
            "accounts",
            "aging_never_expires",
            format!("{aging_good} accounts have proper password expiry"),
        );
    } else {
        report.suspected(
            Severity::Medium,
            "accounts",
            "aging_never_expires",
            format!(
                "{} accounts never expire or exceed 365 days: {}",
                never_expires.len(),
                never_expires.join(",")
            ),
        );
    }

    if expired.is_empty() == false {
        report.info(
            "accounts",
            "aging_expired",
            format!("{} accounts are expired: {}", expired.len(), expired.join(",")),
        );
    }

    let _ = shadow.iter().map(|entry| entry.min);
    let _ = shadow.iter().map(|entry| entry.warn);
    let _ = shadow.iter().map(|entry| entry.inactive);
}

fn today_days() -> u64 {
    let now = std::time::SystemTime::now();
    let duration = match now.duration_since(std::time::UNIX_EPOCH) {
        Ok(duration) => duration,
        Err(_) => return 0,
    };
    return duration.as_secs() / 86400;
}

fn is_nologin_shell(shell: &str) -> bool {
    for candidate in NOLOGIN_SHELLS {
        if shell == *candidate {
            return true;
        }
    }
    return false;
}

fn check_system_shells(passwd: &[PasswdEntry], report: &mut Report) {
    let mut bad: Vec<&PasswdEntry> = Vec::new();

    for entry in passwd {
        if entry.uid == 0 {
            continue;
        }
        if entry.uid > UID_SYSTEM_MAX {
            continue;
        }
        if entry.uid == UID_NOBODY {
            continue;
        }

        let special = matches!(
            entry.shell.as_str(),
            "/bin/sync"
                | "/sbin/shutdown"
                | "/sbin/halt"
                | "/usr/bin/sync"
                | "/usr/sbin/shutdown"
                | "/usr/sbin/halt"
        );

        if special {
            continue;
        }

        if is_nologin_shell(&entry.shell) == false {
            bad.push(entry);
        }
    }

    for entry in &bad {
        report.suspected(
            Severity::Medium,
            "accounts",
            format!("sys_shell {}", entry.name),
            format!(
                "UID {} system account has login shell {}; use /usr/sbin/nologin",
                entry.uid, entry.shell
            ),
        );
    }

    if bad.is_empty() {
        report.clean("accounts", "sys_shell", "all system accounts use nologin");
    }
}

fn check_uid_ranges(passwd: &[PasswdEntry], report: &mut Report) {
    let mut out_of_range = 0usize;

    for entry in passwd {
        if entry.uid == UID_NOBODY {
            continue;
        }
        if entry.uid == 0 {
            continue;
        }
        if entry.uid > 999 && entry.uid < UID_NOBODY {
            continue;
        }
        if entry.uid > UID_NOBODY {
            continue;
        }
        if entry.uid <= UID_SYSTEM_MAX && is_nologin_shell(&entry.shell) == false {
            continue;
        }
        out_of_range += 1;
    }

    if out_of_range == 0 {
        report.clean("accounts", "uid_ranges", "all UIDs are in valid ranges");
    }
}

fn check_home_directories(passwd: &[PasswdEntry], report: &mut Report) {
    let mut missing: Vec<String> = Vec::new();
    let mut wrong_owner: Vec<String> = Vec::new();

    for entry in passwd {
        if entry.home.is_empty() || entry.home == "/" {
            continue;
        }
        if is_nologin_shell(&entry.shell) {
            continue;
        }
        if entry.uid == UID_NOBODY {
            continue;
        }

        let metadata = match fs::metadata(&entry.home) {
            Ok(metadata) => metadata,
            Err(_) => {
                missing.push(format!("{}({})", entry.name, entry.home));
                continue;
            }
        };

        if metadata.uid() != entry.uid && metadata.uid() != 0 {
            wrong_owner.push(format!(
                "{}({}) owner {} != {}",
                entry.name,
                entry.home,
                metadata.uid(),
                entry.uid
            ));
        }
    }

    for item in &missing {
        report.suspected(
            Severity::Medium,
            "accounts",
            "home_missing",
            item.clone(),
        );
    }

    for item in &wrong_owner {
        report.suspected(
            Severity::Medium,
            "accounts",
            "home_owner",
            item.clone(),
        );
    }

    if missing.is_empty() && wrong_owner.is_empty() {
        report.clean(
            "accounts",
            "home",
            "all login-capable home directories are present and correctly owned",
        );
    }
}

fn check_privileged_groups(groups: &[GroupEntry], report: &mut Report) {
    for group in groups {
        let mut privileged = false;
        for candidate in PRIVILEGED_GROUPS {
            if group.name == *candidate {
                privileged = true;
                break;
            }
        }

        if privileged == false {
            continue;
        }

        if group.members.is_empty() {
            report.clean(
                "accounts",
                format!("group {}", group.name),
                format!("GID {} has no members", group.gid),
            );
            continue;
        }

        let mut non_root: Vec<&str> = Vec::new();
        for member in &group.members {
            if member != "root" {
                non_root.push(member.as_str());
            }
        }

        if group.name == "root" && non_root.is_empty() {
            report.clean("accounts", "group root", "only root is a member");
            continue;
        }

        let severity = match group.name.as_str() {
            "root" => Severity::Medium,
            "sudo" => Severity::Medium,
            "wheel" => Severity::Medium,
            "admin" => Severity::Medium,
            "docker" => Severity::Medium,
            "lxd" => Severity::Medium,
            _ => Severity::Low,
        };

        report.suspected(
            severity,
            "accounts",
            format!("group {}", group.name),
            format!("GID {} members: {}", group.gid, group.members.join(",")),
        );
    }
}

fn check_shell_validity(passwd: &[PasswdEntry], report: &mut Report) {
    let text = match fs::read_to_string("/etc/shells") {
        Ok(text) => text,
        Err(_) => return,
    };

    let mut valid: HashSet<&str> = HashSet::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            continue;
        }
        valid.insert(trimmed);
    }

    if valid.is_empty() {
        report.info("accounts", "shells", "/etc/shells is empty");
        return;
    }

    let mut invalid: Vec<String> = Vec::new();

    for entry in passwd {
        if is_nologin_shell(&entry.shell) {
            continue;
        }
        if entry.shell.is_empty() {
            continue;
        }
        if valid.contains(entry.shell.as_str()) {
            continue;
        }
        invalid.push(format!("{}({})", entry.name, entry.shell));
    }

    if invalid.is_empty() {
        report.clean(
            "accounts",
            "shells",
            format!("all login shells are registered ({} known)", valid.len()),
        );
        return;
    }

    report.suspected(
        Severity::Medium,
        "accounts",
        "shells",
        format!("shells not listed in /etc/shells: {}", invalid.join(", ")),
    );
}

fn check_password_policy(report: &mut Report) {
    let text = match fs::read_to_string("/etc/login.defs") {
        Ok(text) => text,
        Err(_) => return,
    };

    let max_days = login_defs_value(&text, "PASS_MAX_DAYS");
    match max_days.and_then(|value| value.parse::<u64>().ok()) {
        Some(value) if value == 99999 || value > 365 => {
            report.suspected(
                Severity::Medium,
                "accounts",
                "PASS_MAX_DAYS",
                format!("{value}; expected at most 365"),
            );
        }
        Some(value) => {
            report.clean("accounts", "PASS_MAX_DAYS", format!("{value}"));
        }
        None => {
            report.suspected(
                Severity::Medium,
                "accounts",
                "PASS_MAX_DAYS",
                "not set",
            );
        }
    }

    let min_days = login_defs_value(&text, "PASS_MIN_DAYS");
    match min_days.and_then(|value| value.parse::<u64>().ok()) {
        Some(0) => {
            report.suspected(
                Severity::Medium,
                "accounts",
                "PASS_MIN_DAYS",
                "0; users can immediately change back",
            );
        }
        Some(value) => {
            report.clean("accounts", "PASS_MIN_DAYS", format!("{value}"));
        }
        None => {
            report.info("accounts", "PASS_MIN_DAYS", "not set; default is 0");
        }
    }

    let warn_age = login_defs_value(&text, "PASS_WARN_AGE");
    if let Some(value) = warn_age.and_then(|value| value.parse::<u64>().ok()) {
        if value == 0 {
            report.suspected(
                Severity::Medium,
                "accounts",
                "PASS_WARN_AGE",
                "0; no warning is issued",
            );
        } else {
            report.clean(
                "accounts",
                "PASS_WARN_AGE",
                format!("{value} days"),
            );
        }
    }

    let encrypt = login_defs_value(&text, "ENCRYPT_METHOD");
    match encrypt {
        Some(value) if value == "YESCRYPT" || value == "SHA512" => {
            report.clean("accounts", "ENCRYPT_METHOD", value);
        }
        Some(value) => {
            report.suspected(
                Severity::Medium,
                "accounts",
                "ENCRYPT_METHOD",
                format!("{value}; expected YESCRYPT or SHA512"),
            );
        }
        None => {
            report.info(
                "accounts",
                "ENCRYPT_METHOD",
                "not set; using the distribution default",
            );
        }
    }
}

fn login_defs_value(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            continue;
        }

        let mut parts = trimmed.split_whitespace();
        let current = match parts.next() {
            Some(value) => value,
            None => continue,
        };

        if current != key {
            continue;
        }

        return parts.next().map(|value| value.to_string());
    }

    return None;
}

fn check_pam_configuration(report: &mut Report) {
    let paths = ["/etc/pam.d/common-password", "/etc/pam.d/system-auth"];
    let mut found_any = false;

    for path in paths {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(_) => continue,
        };

        found_any = true;

        let has_nullok = active_line_contains(&text, "pam_unix.so", "nullok");
        if has_nullok {
            report.confirmed(
                Severity::High,
                "accounts",
                format!("{path} nullok"),
                "pam_unix.so nullok accepts empty passwords",
            );
        }

        let has_quality = active_line_contains(&text, "pam_pwquality.so", "")
            || active_line_contains(&text, "pam_cracklib.so", "");

        if has_quality {
            report.clean(
                "accounts",
                format!("{path} pwquality"),
                "password quality module is active",
            );
        } else {
            report.suspected(
                Severity::Medium,
                "accounts",
                format!("{path} pwquality"),
                "no pam_pwquality or pam_cracklib; no complexity check",
            );
        }

        let has_history = active_line_contains(&text, "pam_pwhistory.so", "")
            || active_line_contains(&text, "remember=", "");

        if has_history {
            report.clean(
                "accounts",
                format!("{path} pwhistory"),
                "password history is enforced",
            );
        } else {
            report.info(
                "accounts",
                format!("{path} pwhistory"),
                "no password history",
            );
        }

        break;
    }

    if found_any == false {
        report.info("accounts", "pam", "no common-password file found");
        return;
    }

    check_pwquality(report);
}

fn active_line_contains(text: &str, first: &str, second: &str) -> bool {
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        if trimmed.contains(first) == false {
            continue;
        }
        if second.is_empty() {
            return true;
        }
        if trimmed.contains(second) {
            return true;
        }
    }
    return false;
}

fn check_pwquality(report: &mut Report) {
    let text = match fs::read_to_string("/etc/security/pwquality.conf") {
        Ok(text) => text,
        Err(_) => return,
    };

    let minlen = pwquality_value(&text, "minlen");
    if let Some(value) = minlen {
        if let Ok(number) = value.parse::<i64>() {
            if number < 8 {
                report.suspected(
                    Severity::Medium,
                    "accounts",
                    "pwquality minlen",
                    format!("{number}; expected at least 8"),
                );
            }
        }
    }

    let credits = ["dcredit", "ucredit", "lcredit", "ocredit"];
    for key in credits {
        let value = pwquality_value(&text, key);
        if let Some(value) = value {
            if let Ok(number) = value.parse::<i64>() {
                if number >= 0 {
                    report.info(
                        "accounts",
                        format!("pwquality {key}"),
                        format!("{number}; zero or positive means optional"),
                    );
                }
            }
        }
    }
}

fn pwquality_value(text: &str, key: &str) -> Option<String> {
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

        if pair.0.trim() != key {
            continue;
        }

        return Some(pair.1.trim().to_string());
    }

    return None;
}

fn check_lockout_policy(report: &mut Report) {
    let text = match fs::read_to_string("/etc/security/faillock.conf") {
        Ok(text) => text,
        Err(_) => {
            check_lockout_fallback(report);
            return;
        }
    };

    let mut deny = None;
    let mut unlock = None;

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

        match pair.0.trim() {
            "deny" => deny = pair.1.trim().parse::<u64>().ok(),
            "unlock_time" => unlock = pair.1.trim().parse::<u64>().ok(),
            _ => {}
        }
    }

    match deny {
        Some(0) => {
            report.confirmed(
                Severity::High,
                "accounts",
                "faillock deny",
                "0; lockout is disabled and brute force is unbounded",
            );
        }
        Some(value) if value <= 5 => {
            report.clean("accounts", "faillock deny", format!("{value}"));
        }
        Some(value) => {
            report.suspected(
                Severity::Medium,
                "accounts",
                "faillock deny",
                format!("{value}; expected at most 5"),
            );
        }
        None => {
            report.suspected(
                Severity::Medium,
                "accounts",
                "faillock deny",
                "not set; default deny is 0",
            );
        }
    }

    if let Some(value) = unlock {
        report.info(
            "accounts",
            "faillock unlock_time",
            format!("{value}s"),
        );
    }
}

fn check_lockout_fallback(report: &mut Report) {
    let text = match fs::read_to_string("/etc/pam.d/common-auth") {
        Ok(text) => text,
        Err(_) => return,
    };

    let has_tally = active_line_contains(&text, "pam_tally2.so", "")
        || active_line_contains(&text, "pam_faillock.so", "");

    if has_tally {
        report.clean(
            "accounts",
            "lockout",
            "pam_tally2 or pam_faillock is present in common-auth",
        );
        return;
    }

    report.suspected(
        Severity::Medium,
        "accounts",
        "lockout",
        "no faillock or pam_tally; brute force is unbounded",
    );
}

fn check_backup_files(report: &mut Report) {
    // Backup modes mirror their live files: `passwd-`/`group-` are readable by
    // all users on a normal installation, while `shadow-`/`gshadow-` must stay
    // hidden. Only world-write is dangerous for every copy, and a wider mode is
    // already rejected by `maximum_mode`, so world-read is not itself a defect.
    let backups: &[(&str, u32, bool)] = &[
        ("/etc/passwd-", 0o644, false),
        ("/etc/shadow-", 0o640, true),
        ("/etc/group-", 0o644, false),
        ("/etc/gshadow-", 0o640, true),
    ];

    let shadow_group = shadow_gid();

    for backup in backups {
        let path = backup.0;
        let maximum_mode = backup.1;
        let secret = backup.2;

        let metadata = match fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };

        let mode = metadata.permissions().mode() & 0o777;
        let uid = metadata.uid();
        let gid = metadata.gid();

        let world_writable = (mode & 0o002) != 0;
        let mode_clean = (mode & !maximum_mode) == 0;
        let owner_clean = file_owner_trusted(uid, gid, secret, shadow_group);

        if world_writable == false && mode_clean && owner_clean {
            report.clean("accounts", path, format!("mode {mode:o} uid {uid} gid {gid}"));
            continue;
        }

        let mut problems: Vec<String> = Vec::new();

        if world_writable {
            problems.push(String::from("world-writable"));
        }
        if mode_clean == false {
            problems.push(format!("mode {mode:o} wider than {maximum_mode:o}"));
        }
        if owner_clean == false {
            problems.push(format!("uid {uid} gid {gid}; backup is not root-owned"));
        }

        report.confirmed(Severity::High, "accounts", path, problems.join("; "));
    }
}

fn check_ssh_keys(report: &mut Report) {
    let passwd = match fs::read_to_string("/etc/passwd") {
        Ok(text) => text,
        Err(_) => return,
    };

    let mut found = 0usize;
    let mut bad: Vec<String> = Vec::new();

    for line in passwd.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 6 {
            continue;
        }

        let home = fields[5];
        if home.is_empty() {
            continue;
        }

        let path = format!("{home}/.ssh/authorized_keys");
        let metadata = match fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };

        found += 1;
        let mode = metadata.permissions().mode() & 0o777;

        if (mode & 0o022) != 0 {
            bad.push(format!("{path} mode {mode:o}; group or world writable"));
        }
    }

    for item in &bad {
        report.confirmed(
            Severity::High,
            "accounts",
            "ssh_key_perm",
            item.clone(),
        );
    }

    if bad.is_empty() && found > 0 {
        report.clean(
            "accounts",
            "ssh_key_perm",
            format!("{found} authorized_keys files are properly restricted"),
        );
        return;
    }

    if found == 0 {
        report.info("accounts", "ssh_key_perm", "no authorized_keys found");
    }
}

fn parse_passwd() -> Option<Vec<PasswdEntry>> {
    let text = fs::read_to_string("/etc/passwd").ok()?;
    let mut entries = Vec::new();

    for line in text.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 7 {
            continue;
        }

        let uid = match fields[2].parse::<u32>() {
            Ok(uid) => uid,
            Err(_) => continue,
        };

        entries.push(PasswdEntry {
            name: fields[0].to_string(),
            uid,
            home: fields[5].to_string(),
            shell: fields[6].to_string(),
        });
    }

    return Some(entries);
}

fn parse_shadow() -> Option<Vec<ShadowEntry>> {
    let text = fs::read_to_string("/etc/shadow").ok()?;
    let mut entries = Vec::new();

    for line in text.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 9 {
            continue;
        }

        entries.push(ShadowEntry {
            name: fields[0].to_string(),
            hash: fields[1].to_string(),
            min: parse_optional_u64(fields[3]),
            max: parse_optional_u64(fields[4]),
            warn: parse_optional_u64(fields[5]),
            inactive: parse_optional_u64(fields[6]),
            expire: parse_optional_u64(fields[7]),
        });
    }

    return Some(entries);
}

fn parse_optional_u64(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    return trimmed.parse::<u64>().ok();
}

fn parse_group() -> Option<Vec<GroupEntry>> {
    let text = fs::read_to_string("/etc/group").ok()?;
    let mut entries = Vec::new();

    for line in text.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 4 {
            continue;
        }

        let gid = match fields[2].parse::<u32>() {
            Ok(gid) => gid,
            Err(_) => continue,
        };

        let mut members = Vec::new();
        if fields[3].is_empty() == false {
            for member in fields[3].split(',') {
                members.push(member.trim().to_string());
            }
        }

        entries.push(GroupEntry {
            name: fields[0].to_string(),
            gid,
            members,
        });
    }

    return Some(entries);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_classification() {
        assert!(matches!(
            hash_strength("$y$j9T$xyz"),
            HashKind::Strong("yescrypt")
        ));
        assert!(matches!(
            hash_strength("$6$salt$hash"),
            HashKind::Strong("SHA-512")
        ));
        assert!(matches!(
            hash_strength("$1$salt$hash"),
            HashKind::Weak("MD5 crypt")
        ));
        assert!(matches!(hash_strength("!!"), HashKind::Locked));
        assert!(matches!(hash_strength(""), HashKind::Empty));
    }

    #[test]
    fn nologin_detection() {
        assert!(is_nologin_shell("/usr/sbin/nologin"));
        assert!(is_nologin_shell("/bin/false"));
        assert!(!is_nologin_shell("/bin/bash"));
    }

    #[test]
    fn shadow_files_accept_root_and_shadow_group() {
        // Debian installs /etc/shadow as 0:42 (shadow) and /etc/passwd as 0:0.
        assert!(file_owner_trusted(0, 42, true, Some(42)));
        assert!(file_owner_trusted(0, 0, true, Some(42)));
        assert!(file_owner_trusted(0, 0, false, Some(42)));
        // A secret file owned by an unrelated group must be reported.
        assert!(file_owner_trusted(0, 1000, true, Some(42)) == false);
        // A non-secret file must not gain a non-root group exemption.
        assert!(file_owner_trusted(0, 42, false, Some(42)) == false);
        // Anything not owned by root is untrusted.
        assert!(file_owner_trusted(1000, 0, false, Some(42)) == false);
        assert!(file_owner_trusted(1000, 42, true, Some(42)) == false);
        // Without a resolvable shadow group only root ownership is accepted.
        assert!(file_owner_trusted(0, 42, true, None) == false);
    }

    #[test]
    fn optional_number_parsing() {
        assert_eq!(parse_optional_u64(""), None);
        assert_eq!(parse_optional_u64("0"), Some(0));
        assert_eq!(parse_optional_u64("18262"), Some(18262));
        assert_eq!(parse_optional_u64("x"), None);
    }

    #[test]
    fn login_defs_value_parsing() {
        let text = "PASS_MAX_DAYS 90\n# PASS_MIN_DAYS 5\nPASS_MIN_DAYS 1\n";
        assert_eq!(
            login_defs_value(text, "PASS_MAX_DAYS").as_deref(),
            Some("90")
        );
        assert_eq!(
            login_defs_value(text, "PASS_MIN_DAYS").as_deref(),
            Some("1")
        );
        assert_eq!(login_defs_value(text, "MISSING"), None);
    }

    #[test]
    fn passwd_parser_finds_root() {
        let entries = parse_passwd().expect("/etc/passwd should be readable");
        let mut found = false;
        for entry in &entries {
            if entry.name == "root" && entry.uid == 0 {
                found = true;
            }
        }
        assert!(found);
    }

    #[test]
    fn group_parser_finds_root() {
        let entries = parse_group().expect("/etc/group should be readable");
        let mut found = false;
        for entry in &entries {
            if entry.name == "root" && entry.gid == 0 {
                found = true;
            }
        }
        assert!(found);
    }

    #[test]
    fn run_does_not_panic() {
        let context = ScanContext::collect();
        let mut report = Report::new();
        run(&context, &mut report);
        assert!(!report.is_empty());
    }
}
