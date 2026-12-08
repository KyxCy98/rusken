use std::fs;
use std::path::Path;

use crate::checks;
use crate::privilege::Privilege;
use crate::report::Report;
use crate::uname;

/// The shared inspection interface implemented by every detection module.
///
/// Checks receive the same context and the same report type regardless of
/// whether Rusken runs as root or as an unprivileged user.
pub trait Check {
    fn name(&self) -> &'static str;
    fn run(&self, context: &ScanContext, report: &mut Report);
}

#[derive(Clone, Debug)]
pub struct KernelIdentity {
    pub sysname: String,
    pub release: String,
    pub version: String,
    pub machine: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Distro {
    Ubuntu,
    Debian,
    Fedora,
    Arch,
    Other,
}

impl Distro {
    pub fn label(self) -> &'static str {
        match self {
            Distro::Ubuntu => "ubuntu",
            Distro::Debian => "debian",
            Distro::Fedora => "fedora",
            Distro::Arch => "arch",
            Distro::Other => "other",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct OsRelease {
    pub id: String,
    pub version_id: String,
    pub version_codename: String,
    pub pretty_name: String,
    pub id_like: String,
}

/// Everything the detection modules may need to know about the running system.
///
/// Collecting this once keeps individual checks free of duplicated probing and
/// makes root and non-root execution share exactly the same code path.
pub struct ScanContext {
    pub privilege: Privilege,
    pub kernel: Option<KernelIdentity>,
    pub distro: Distro,
    pub os_release: OsRelease,
    pub in_container: bool,
}

impl ScanContext {
    pub fn collect() -> ScanContext {
        let privilege = Privilege::current();
        let kernel = read_kernel_identity();
        let os_release = read_os_release();
        let distro = detect_distro(&os_release);
        let in_container = detect_container();

        return ScanContext {
            privilege,
            kernel,
            distro,
            os_release,
            in_container,
        };
    }

}

/// Run the selected checks against a shared context.
pub fn run(context: &ScanContext, filter: &[String]) -> Report {
    let mut report = Report::new();

    for check in checks::all() {
        if is_wanted(check.name(), filter) == false {
            continue;
        }
        check.run(context, &mut report);
    }

    return report;
}

pub fn is_wanted(name: &str, filter: &[String]) -> bool {
    if filter.is_empty() {
        return true;
    }

    for candidate in filter {
        if candidate.eq_ignore_ascii_case(name) {
            return true;
        }
    }

    return false;
}

pub fn check_names() -> Vec<&'static str> {
    let mut names = Vec::new();
    for check in checks::all() {
        names.push(check.name());
    }
    return names;
}

fn read_kernel_identity() -> Option<KernelIdentity> {
    let result = uname::uname();
    let info = match result {
        Ok(info) => info,
        Err(_) => return None,
    };

    let sysname = uname::to_str(&info.sysname).to_string();
    let release = uname::to_str(&info.release).to_string();
    let version = uname::to_str(&info.version).to_string();
    let machine = uname::to_str(&info.machine).to_string();

    return Some(KernelIdentity {
        sysname,
        release,
        version,
        machine,
    });
}

fn read_os_release() -> OsRelease {
    let text = match fs::read_to_string("/etc/os-release") {
        Ok(text) => text,
        Err(_) => {
            return OsRelease::default();
        }
    };

    let mut release = OsRelease::default();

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

        let key = pair.0.trim();
        let value = pair.1.trim().trim_matches('"').to_string();

        match key {
            "ID" => release.id = value,
            "VERSION_ID" => release.version_id = value,
            "VERSION_CODENAME" => release.version_codename = value,
            // Ubuntu historically also publishes UBUNTU_CODENAME. Prefer the
            // standard field but do not lose the codename when it is absent.
            "UBUNTU_CODENAME" if release.version_codename.is_empty() => {
                release.version_codename = value
            }
            "PRETTY_NAME" => release.pretty_name = value,
            "ID_LIKE" => release.id_like = value,
            _ => {}
        }
    }

    return release;
}

fn detect_distro(release: &OsRelease) -> Distro {
    let id = release.id.to_ascii_lowercase();
    let id_like = release.id_like.to_ascii_lowercase();

    if id == "ubuntu" {
        return Distro::Ubuntu;
    }
    if id == "debian" {
        return Distro::Debian;
    }
    if id == "fedora" {
        return Distro::Fedora;
    }
    if id == "arch" {
        return Distro::Arch;
    }

    if id_like.contains("ubuntu") {
        return Distro::Ubuntu;
    }
    if id_like.contains("debian") {
        return Distro::Debian;
    }
    if id_like.contains("fedora") {
        return Distro::Fedora;
    }
    if id_like.contains("arch") {
        return Distro::Arch;
    }

    if Path::new("/etc/debian_version").exists() {
        return Distro::Debian;
    }
    if Path::new("/etc/fedora-release").exists() {
        return Distro::Fedora;
    }
    if Path::new("/etc/arch-release").exists() {
        return Distro::Arch;
    }

    return Distro::Other;
}

fn detect_container() -> bool {
    if Path::new("/.dockerenv").exists() {
        return true;
    }
    if Path::new("/run/.containerenv").exists() {
        return true;
    }

    let text = match fs::read_to_string("/proc/1/cgroup") {
        Ok(text) => text,
        Err(_) => return false,
    };

    let markers = [
        "docker",
        "lxc",
        "kubepods",
        "containerd",
        "libpod",
        "garden",
        "podman",
    ];

    for marker in markers {
        if text.contains(marker) {
            return true;
        }
    }

    return false;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_filter_wants_everything() {
        assert_eq!(is_wanted("kernel", &[]), true);
    }

    #[test]
    fn filter_is_case_insensitive() {
        let filter = vec!["KeRnEl".to_string()];
        assert_eq!(is_wanted("kernel", &filter), true);
        assert_eq!(is_wanted("mounts", &filter), false);
    }

    #[test]
    fn check_names_are_unique() {
        let names = check_names();
        for (index, name) in names.iter().enumerate() {
            for other in names.iter().skip(index + 1) {
                assert_ne!(name, other);
            }
        }
    }

    #[test]
    fn context_collection_does_not_panic() {
        let context = ScanContext::collect();
        let _ = context.privilege.describe();
        let _ = context.distro.label();
        let _ = context.in_container;
    }

    #[test]
    fn run_with_empty_filter_returns_report() {
        let context = ScanContext::collect();
        let report = run(&context, &[]);
        assert!(report.len() > 0);
    }
}
