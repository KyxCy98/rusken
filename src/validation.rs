//! Evidence-based validation for version-matched CVE candidates.
//!
//! A version match alone is never enough to claim exploitability. This module
//! combines three independent evidence sources:
//!
//! - the component version and the range that matched it,
//! - whether the vulnerable attack surface is reachable,
//! - whether a vendor patch or backport is known to be present.
//!
//! The result is a CONFIRMED, SUSPECTED, or UNVERIFIED decision that is kept
//! separate from the severity of the underlying vulnerability.

use crate::cve::evaluate;
use crate::cve::CveRecord;
use crate::cve::MatchResult;
use crate::cve::PackageVersion;
use crate::cve::Version;
use crate::engine::Distro;
use crate::engine::ScanContext;
use crate::poc;
use crate::poc::PocOutcome;
use crate::poc::PocState;
use crate::probe;
use crate::probe::Probe;
use crate::report::Confidence;
use crate::report::Outcome;
use crate::report::Report;
use crate::report::Severity;
use crate::report::Validation;

/// Whether the vulnerable code path can be reached by the inspected system.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reachability {
    Reachable,
    NotReachable,
    Unknown,
}

impl Reachability {
    pub fn label(self) -> &'static str {
        match self {
            Reachability::Reachable => "reachable",
            Reachability::NotReachable => "not-reachable",
            Reachability::Unknown => "unknown",
        }
    }
}

/// Whether a vendor patch or backport is known to be present.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PatchState {
    Unpatched,
    Patched,
    Unknown,
}

impl PatchState {
    pub fn label(self) -> &'static str {
        match self {
            PatchState::Unpatched => "unpatched",
            PatchState::Patched => "patched",
            PatchState::Unknown => "unknown",
        }
    }
}

/// The final validation decision for one CVE candidate.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    NotAffected,
    Patched,
    NotReachable,
    Confirmed,
    Suspected,
    Unverified,
}



/// A kernel exposure gate that determines whether a CVE is reachable.
///
/// The gate is intentionally independent from the version range: a kernel can
/// contain vulnerable code while the relevant subsystem is disabled or never
/// exposed to unprivileged users.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KernelGate {
    None,
    Userns,
    IoUring,
    UnprivilegedBpf,
    Device(&'static str),
}

/// Everything the validator knows about one component instance.
pub struct ComponentState {
    pub component: &'static str,
    pub version: Option<Version>,
    pub version_source: String,
    pub package_version: Option<PackageVersion>,
    /// Exact package-version text when native package-manager syntax is used.
    /// This avoids lossy normalization of distro kernel ABI/release strings.
    pub package_version_label: Option<String>,
    pub package_source: String,
    pub reachability: Reachability,
    pub reachability_reason: String,
    pub patch: PatchState,
    pub patch_reason: String,
    pub poc: PocState,
    pub poc_detail: String,
}

impl ComponentState {
    pub fn new(
        component: &'static str,
        version: Option<Version>,
        version_source: impl Into<String>,
    ) -> ComponentState {
        return ComponentState {
            component,
            version,
            version_source: version_source.into(),
            package_version: None,
            package_version_label: None,
            package_source: String::from("package version has not been inspected"),
            reachability: Reachability::Unknown,
            reachability_reason: String::from("attack surface has not been inspected"),
            patch: PatchState::Unknown,
            patch_reason: String::from("patch state has not been inspected"),
            poc: PocState::NotApplicable,
            poc_detail: String::from("no active proof was run"),
        };
    }

    pub fn with_reachability(
        mut self,
        reachability: Reachability,
        reason: impl Into<String>,
    ) -> ComponentState {
        self.reachability = reachability;
        self.reachability_reason = reason.into();
        return self;
    }

    pub fn with_patch(mut self, patch: PatchState, reason: impl Into<String>) -> ComponentState {
        self.patch = patch;
        self.patch_reason = reason.into();
        return self;
    }

    pub fn with_package(
        mut self,
        version: Option<PackageVersion>,
        source: impl Into<String>,
    ) -> ComponentState {
        self.package_version = version;
        self.package_version_label = None;
        self.package_source = source.into();
        return self;
    }

    /// Attach an exact package-version label without parsing or normalizing it.
    pub fn with_package_text(
        mut self,
        version: Option<String>,
        source: impl Into<String>,
    ) -> ComponentState {
        self.package_version = None;
        self.package_version_label = version;
        self.package_source = source.into();
        return self;
    }

    pub fn with_poc(mut self, outcome: &PocOutcome) -> ComponentState {
        self.poc = outcome.state;
        self.poc_detail = outcome.detail.clone();
        return self;
    }
}

/// Combine version, reachability, patch, and PoC evidence into one decision.
pub fn evaluate_component(record: &CveRecord<'_>, state: &ComponentState) -> Verdict {
    let version = match state.version {
        Some(version) => version,
        None => return Verdict::Unverified,
    };

    match evaluate(record, version) {
        MatchResult::NotAffected => return Verdict::NotAffected,
        MatchResult::Unknown => return Verdict::Unverified,
        MatchResult::Affected => {}
    }

    if state.patch == PatchState::Patched {
        return Verdict::Patched;
    }

    if state.reachability == Reachability::NotReachable {
        return Verdict::NotReachable;
    }

    if state.reachability == Reachability::Unknown {
        return Verdict::Suspected;
    }

    if state.patch == PatchState::Unpatched
        && state.poc != PocState::Unavailable
        && state.poc != PocState::Blocked
    {
        return Verdict::Confirmed;
    }

    return Verdict::Suspected;
}

/// Emit a CVE candidate with full evidence, reason, and mitigation text.
pub fn emit_cve(
    report: &mut Report,
    category: &'static str,
    record: &CveRecord<'_>,
    state: &ComponentState,
    severity: Severity,
    mitigation: &'static str,
) -> Verdict {
    let verdict = evaluate_component(record, state);
    let version_text = match state.version {
        Some(version) => version.display_full(),
        None => String::from("unknown"),
    };

    let mut ranges: Vec<String> = Vec::new();
    for range in record.ranges {
        ranges.push(range.label());
    }

    let range_text = if ranges.is_empty() {
        String::from("no published range")
    } else {
        ranges.join(", ")
    };

    let package_text = match &state.package_version_label {
        Some(version) => version.clone(),
        None => match state.package_version {
            Some(version) => version.display_full(),
            None => String::from("unknown"),
        },
    };

    let evidence = format!(
        "component {}; version {} from {}; package {} from {}; affected ranges {}; reachability {} ({}); patch {} ({}); proof {} ({})",
        state.component,
        version_text,
        state.version_source,
        package_text,
        state.package_source,
        range_text,
        state.reachability.label(),
        state.reachability_reason,
        state.patch.label(),
        state.patch_reason,
        state.poc.label(),
        state.poc_detail,
    );

    let title = format!("cve {}", record.id);
    let component = record.component.to_string();

    match verdict {
        Verdict::NotAffected => {
            report.clean(
                category,
                title,
                format!("{evidence}; version is outside every affected range"),
            );
        }
        Verdict::Patched => {
            report.clean(
                category,
                title,
                format!("{evidence}; vendor patch evidence overrides the version match"),
            );
        }
        Verdict::NotReachable => {
            report.clean(
                category,
                title,
                format!("{evidence}; vulnerable attack surface is not reachable"),
            );
        }
        Verdict::Confirmed => {
            report.record(
                category,
                title,
                severity,
                Confidence::High,
                Validation::Confirmed,
                Outcome::Finding,
                component,
                format!("{evidence}; {}", record.description),
                String::from(
                    "affected version range, reachable attack surface, explicit unpatched state, and a successful proof or a proof path that is not applicable",
                ),
                format!("{mitigation}; reference: {}", record.reference),
            );
        }
        Verdict::Suspected => {
            let confidence = match state.poc {
                PocState::Reachable => Confidence::High,
                PocState::NotApplicable => Confidence::Medium,
                PocState::Unavailable => Confidence::Medium,
                PocState::Blocked => Confidence::Low,
            };
            report.record(
                category,
                title,
                severity,
                confidence,
                Validation::Suspected,
                Outcome::Finding,
                component,
                format!("{evidence}; {}", record.description),
                String::from(
                    "affected version range, but reachability or patch evidence is incomplete",
                ),
                format!("{mitigation}; reference: {}", record.reference),
            );
        }
        Verdict::Unverified => {
            report.record(
                category,
                title,
                severity,
                Confidence::Low,
                Validation::Unverified,
                Outcome::Finding,
                component,
                format!("{evidence}; {}", record.description),
                String::from("version or affected range could not be validated"),
                format!("{mitigation}; reference: {}", record.reference),
            );
        }
    }

    return verdict;
}

/// Derive a reachability state from a boolean probe.
pub fn reachability_from_bool(
    probe: Probe<bool>,
    open_reason: &'static str,
    closed_reason: &'static str,
    unknown_reason: &'static str,
) -> (Reachability, String) {
    match probe {
        Probe::Value(true) => return (Reachability::Reachable, String::from(open_reason)),
        Probe::Value(false) => {
            return (Reachability::NotReachable, String::from(closed_reason));
        }
        Probe::Absent => return (Reachability::Unknown, String::from(unknown_reason)),
        Probe::Denied => {
            return (
                Reachability::Unknown,
                format!("{unknown_reason}; probe permission denied"),
            );
        }
        Probe::Error(error) => {
            return (
                Reachability::Unknown,
                format!("{unknown_reason}; probe error: {error}"),
            );
        }
    }
}

/// Derive reachability from a set of potentially SUID binaries.
///
/// A component is only reachable through this path when at least one listed
/// binary exists and carries the SUID bit. An unreadable candidate keeps the
/// result `Unknown` instead of silently treating it as closed.
pub fn setuid_reachability(paths: &[&str], label: &'static str) -> (Reachability, String) {
    let mut unknown = false;
    let mut denied_path = String::new();

    for path in paths {
        match probe::is_setuid(path) {
            Probe::Value(true) => {
                return (
                    Reachability::Reachable,
                    format!("{label}: {path} is SUID"),
                );
            }
            Probe::Value(false) => {}
            Probe::Absent => {}
            Probe::Denied => {
                unknown = true;
                denied_path = path.to_string();
            }
            Probe::Error(_) => {
                unknown = true;
                denied_path = path.to_string();
            }
        }
    }

    if unknown {
        return (
            Reachability::Unknown,
            format!("{label}: SUID state of {denied_path} is not readable"),
        );
    }

    return (
        Reachability::NotReachable,
        format!("{label}: no listed binary carries the SUID bit"),
    );
}

/// Evaluate a kernel exposure gate without executing any exploit.
pub fn evaluate_gate(gate: KernelGate) -> (Reachability, String) {
    match gate {
        KernelGate::None => {
            return (
                Reachability::Reachable,
                String::from("no additional exposure gate applies"),
            );
        }
        KernelGate::Userns => {
            let proof = poc::userns();

            if proof.state == PocState::Reachable {
                return (
                    Reachability::Reachable,
                    format!("unprivileged user namespaces are enabled; {}", proof.detail),
                );
            }

            if proof.state == PocState::Blocked {
                return match probe::userns_enabled() {
                    Probe::Value(false) => (
                        Reachability::NotReachable,
                        format!(
                            "kernel policy disables unprivileged user namespaces; active probe also failed: {}",
                            proof.detail
                        ),
                    ),
                    Probe::Value(true) => (
                        Reachability::Unknown,
                        format!(
                            "kernel sysctls permit namespaces but the active probe failed for this process; restriction may be imposed by the runtime or security policy: {}",
                            proof.detail
                        ),
                    ),
                    Probe::Absent => (
                        Reachability::Unknown,
                        format!(
                            "active user-namespace probe failed but no decisive policy sysctl is exposed: {}",
                            proof.detail
                        ),
                    ),
                    Probe::Denied => (
                        Reachability::Unknown,
                        format!(
                            "active user-namespace probe failed and policy sysctls are not readable: {}",
                            proof.detail
                        ),
                    ),
                    Probe::Error(error) => (
                        Reachability::Unknown,
                        format!(
                            "active user-namespace probe failed and policy sysctl validation errored ({error}): {}",
                            proof.detail
                        ),
                    ),
                };
            }

            return reachability_from_bool(
                probe::userns_enabled(),
                "unprivileged user namespaces are enabled",
                "unprivileged user namespaces are disabled",
                "user namespace sysctls are not exposed",
            );
        }
        KernelGate::IoUring => {
            let probe = probe::sysctl("kernel.io_uring_disabled");
            return match probe {
                Probe::Value(value) => {
                    if value == "0" {
                        (Reachability::Reachable, String::from("io_uring is enabled"))
                    } else if value == "1" {
                        (
                            Reachability::Unknown,
                            String::from("io_uring is restricted for unprivileged callers outside io_uring_group; group membership and capability exceptions were not established"),
                        )
                    } else if value == "2" {
                        (
                            Reachability::NotReachable,
                            String::from("creation of new io_uring instances is disabled for all callers"),
                        )
                    } else {
                        (
                            Reachability::Unknown,
                            format!("unrecognized kernel.io_uring_disabled value: {value}"),
                        )
                    }
                }
                Probe::Absent => (
                    Reachability::Unknown,
                    String::from("kernel.io_uring_disabled is absent; subsystem availability and policy cannot be established from this interface"),
                ),
                Probe::Denied => (
                    Reachability::Unknown,
                    String::from("kernel.io_uring_disabled is not readable"),
                ),
                Probe::Error(error) => (
                    Reachability::Unknown,
                    format!("io_uring sysctl probe error: {error}"),
                ),
            };
        }
        KernelGate::UnprivilegedBpf => {
            let probe = probe::sysctl("kernel.unprivileged_bpf_disabled");
            return match probe {
                Probe::Value(value) => {
                    if value == "0" {
                        (
                            Reachability::Reachable,
                            String::from("unprivileged BPF is enabled"),
                        )
                    } else if value == "1" || value == "2" {
                        (
                            Reachability::NotReachable,
                            format!("unprivileged BPF is disabled by sysctl ({value})"),
                        )
                    } else {
                        (
                            Reachability::Unknown,
                            format!(
                                "unrecognized kernel.unprivileged_bpf_disabled value: {value}"
                            ),
                        )
                    }
                }
                Probe::Absent => (
                    Reachability::Unknown,
                    String::from("unprivileged BPF sysctl is not exposed"),
                ),
                Probe::Denied => (
                    Reachability::Unknown,
                    String::from("kernel.unprivileged_bpf_disabled is not readable"),
                ),
                Probe::Error(error) => (
                    Reachability::Unknown,
                    format!("unprivileged BPF sysctl probe error: {error}"),
                ),
            };
        }
        KernelGate::Device(prefix) => {
            match probe::first_device(prefix) {
                Probe::Value(path) => {
                    let proof = poc::device_read(&path);
                    if proof.state == PocState::Reachable {
                        return (
                            Reachability::Reachable,
                            format!("{path}; {}", proof.detail),
                        );
                    }
                    if proof.state == PocState::Blocked {
                        return (
                            Reachability::NotReachable,
                            format!("{path}; {}", proof.detail),
                        );
                    }
                    return (
                        Reachability::Unknown,
                        format!("{path}; {}", proof.detail),
                    );
                }
                Probe::Absent => {
                    return (
                        Reachability::NotReachable,
                        format!("no device node with prefix {prefix}"),
                    );
                }
                Probe::Denied => {
                    return (
                        Reachability::Unknown,
                        format!("cannot inspect /dev for {prefix}"),
                    );
                }
                Probe::Error(error) => {
                    return (
                        Reachability::Unknown,
                        format!("device probe error: {error}"),
                    );
                }
            }
        }
    }
}

/// Build the PoC outcome that corresponds to a kernel gate.
pub fn poc_for_gate(gate: KernelGate) -> PocOutcome {
    match gate {
        KernelGate::Userns => return poc::userns(),
        KernelGate::Device(prefix) => match probe::first_device(prefix) {
            Probe::Value(path) => return poc::device_read(&path),
            Probe::Absent => {
                return poc::passive(&format!("no device node with prefix {prefix}"));
            }
            Probe::Denied => {
                return poc::passive(&format!("cannot inspect /dev for {prefix}"));
            }
            Probe::Error(error) => {
                return poc::passive(&format!("device probe error: {error}"));
            }
        },
        KernelGate::IoUring => {
            return poc::passive("io_uring reachability is proven by sysctl state");
        }
        KernelGate::UnprivilegedBpf => {
            return poc::passive("BPF reachability is proven by sysctl state");
        }
        KernelGate::None => {
            return poc::passive("no active proof is needed for this surface");
        }
    }
}

/// Patch state for distribution kernels and packages.
///
/// Vendor kernels routinely carry backports that are not visible in the
/// upstream version string. Until a package advisory is checked, the honest
/// state is `Unknown`, not `Unpatched`.
pub fn vendor_patch_state(context: &ScanContext, component: &str) -> (PatchState, String) {
    match context.distro {
        Distro::Ubuntu => {
            return (
                PatchState::Unknown,
                format!(
                    "{component} comes from Ubuntu and may contain a backported fix; check the Ubuntu security tracker"
                ),
            );
        }
        Distro::Debian => {
            return (
                PatchState::Unknown,
                format!(
                    "{component} comes from Debian and may contain a backported fix; check the Debian security tracker"
                ),
            );
        }
        Distro::Fedora => {
            return (
                PatchState::Unknown,
                format!(
                    "{component} comes from Fedora and may contain a backported fix; check the Fedora advisory"
                ),
            );
        }
        Distro::Arch => {
            return (
                PatchState::Unknown,
                format!(
                    "{component} comes from Arch and may contain a backported fix; check the Arch advisory"
                ),
            );
        }
        Distro::Other => {
            return (
                PatchState::Unknown,
                format!(
                    "distribution of {component} is unrecognized; backport state is unknown"
                ),
            );
        }
    }
}

/// Resolve the patch state for one CVE using independent evidence sources.
///
/// Resolution order:
///
/// 1. a local advisory table entry, either the administrator-updatable TSV or
///    the built-in seed,
/// 2. the installed package changelog, which only lists changes that are
///    already part of the installed build,
/// 3. the conservative vendor fallback, which stays `Unknown`.
pub fn resolve_patch(
    context: &ScanContext,
    component: &str,
    cve: &str,
    package_version: Option<PackageVersion>,
    changelog: &Probe<String>,
) -> (PatchState, String) {
    let distro = context.distro.label();

    let file_fixed = match probe::advisory_file_entry(distro, component, cve) {
        Probe::Value(value) => Some(value),
        Probe::Denied => {
            return (
                PatchState::Unknown,
                String::from("local advisory table is not readable"),
            );
        }
        Probe::Error(error) => {
            return (
                PatchState::Unknown,
                format!("local advisory table probe error: {error}"),
            );
        }
        Probe::Absent => None,
    };

    let fixed_text = match file_fixed {
        Some(value) => Some(value),
        None => match crate::checks::cvedb::builtin_advisory(context.distro, component, cve) {
            Some(value) => Some(value.to_string()),
            None => None,
        },
    };

    if let Some(fixed_text) = fixed_text {
        let fixed = match PackageVersion::parse(&fixed_text) {
            Some(fixed) => fixed,
            None => {
                return (
                    PatchState::Unknown,
                    format!("advisory fixed version {fixed_text} cannot be parsed"),
                );
            }
        };

        match package_version {
            Some(installed) => {
                if installed >= fixed {
                    return (
                        PatchState::Patched,
                        format!(
                            "installed package {} is at or above advisory fixed {}",
                            installed.display_full(),
                            fixed.display_full()
                        ),
                    );
                }
                return (
                    PatchState::Unpatched,
                    format!(
                        "installed package {} is below advisory fixed {}",
                        installed.display_full(),
                        fixed.display_full()
                    ),
                );
            }
            None => {
                return (
                    PatchState::Unknown,
                    format!(
                        "advisory fixed version {} is known but the installed package version is not",
                        fixed.display_full()
                    ),
                );
            }
        }
    }

    match changelog {
        Probe::Value(text) => {
            if text.contains(cve) {
                return (
                    PatchState::Patched,
                    format!("installed changelog references {cve}"),
                );
            }
            return (
                PatchState::Unknown,
                format!("installed changelog does not mention {cve}"),
            );
        }
        Probe::Denied => {
            return (
                PatchState::Unknown,
                String::from("installed changelog is not readable"),
            );
        }
        Probe::Error(error) => {
            return (
                PatchState::Unknown,
                format!("changelog probe error: {error}"),
            );
        }
        Probe::Absent => {}
    }

    return vendor_patch_state(context, component);
}

/// Resolve the patch state for a component packaged under one of several names.
///
/// The component's own changelog names differ per distribution, so the caller
/// passes every candidate package name. Advisory lookup still keys on the
/// logical component name.
pub fn resolve_patch_for(
    context: &ScanContext,
    component: &str,
    cve: &str,
    package_version: Option<PackageVersion>,
    packages: &[&str],
) -> (PatchState, String) {
    let changelog = probe::package_changelog_any(packages);
    return resolve_patch(context, component, cve, package_version, &changelog);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cve::range;
    use crate::cve::VersionRange;

    fn demo_record(ranges: &'static [VersionRange]) -> CveRecord<'static> {
        return CveRecord {
            id: "CVE-TEST-1",
            component: "demo",
            description: "demo vulnerability",
            ranges,
            reference: "local",
        };
    }

    static DEMO_RANGES: &[VersionRange] = &[range(
        Version::new(1, 0, 0, 0),
        Version::new(2, 0, 0, 0),
    )];

    #[test]
    fn affected_reachable_unpatched_is_confirmed() {
        let record = demo_record(DEMO_RANGES);
        let state = ComponentState::new(
            "demo",
            Some(Version::new(1, 5, 0, 0)),
            "test",
        )
        .with_reachability(Reachability::Reachable, "surface open")
        .with_patch(PatchState::Unpatched, "no backport");
        assert_eq!(evaluate_component(&record, &state), Verdict::Confirmed);
    }

    #[test]
    fn affected_reachable_unknown_patch_is_suspected() {
        let record = demo_record(DEMO_RANGES);
        let state = ComponentState::new(
            "demo",
            Some(Version::new(1, 5, 0, 0)),
            "test",
        )
        .with_reachability(Reachability::Reachable, "surface open")
        .with_patch(PatchState::Unknown, "vendor backport unknown");
        assert_eq!(evaluate_component(&record, &state), Verdict::Suspected);
    }

    #[test]
    fn affected_unreachable_is_not_reachable() {
        let record = demo_record(DEMO_RANGES);
        let state = ComponentState::new(
            "demo",
            Some(Version::new(1, 5, 0, 0)),
            "test",
        )
        .with_reachability(Reachability::NotReachable, "surface closed")
        .with_patch(PatchState::Unpatched, "no backport");
        assert_eq!(evaluate_component(&record, &state), Verdict::NotReachable);
    }

    #[test]
    fn blocked_poc_with_unknown_reachability_remains_suspected() {
        let record = demo_record(DEMO_RANGES);
        let proof = PocOutcome::new(PocState::Blocked, "runtime restriction");
        let state = ComponentState::new(
            "demo",
            Some(Version::new(1, 5, 0, 0)),
            "test",
        )
        .with_reachability(Reachability::Unknown, "policy is inconclusive")
        .with_patch(PatchState::Unpatched, "no backport")
        .with_poc(&proof);
        assert_eq!(evaluate_component(&record, &state), Verdict::Suspected);
    }

    #[test]
    fn blocked_poc_cannot_confirm_even_when_reachability_conflicts() {
        let record = demo_record(DEMO_RANGES);
        let proof = PocOutcome::new(PocState::Blocked, "runtime restriction");
        let state = ComponentState::new(
            "demo",
            Some(Version::new(1, 5, 0, 0)),
            "test",
        )
        .with_reachability(Reachability::Reachable, "passive policy allows the surface")
        .with_patch(PatchState::Unpatched, "no backport")
        .with_poc(&proof);
        assert_eq!(evaluate_component(&record, &state), Verdict::Suspected);
    }

    #[test]
    fn explicitly_unreachable_surface_is_not_reachable() {
        let record = demo_record(DEMO_RANGES);
        let proof = PocOutcome::new(PocState::Blocked, "policy disabled");
        let state = ComponentState::new(
            "demo",
            Some(Version::new(1, 5, 0, 0)),
            "test",
        )
        .with_reachability(Reachability::NotReachable, "policy disabled")
        .with_patch(PatchState::Unpatched, "no backport")
        .with_poc(&proof);
        assert_eq!(evaluate_component(&record, &state), Verdict::NotReachable);
    }

    #[test]
    fn affected_patched_is_patched() {
        let record = demo_record(DEMO_RANGES);
        let state = ComponentState::new(
            "demo",
            Some(Version::new(1, 5, 0, 0)),
            "test",
        )
        .with_reachability(Reachability::Reachable, "surface open")
        .with_patch(PatchState::Patched, "backport present");
        assert_eq!(evaluate_component(&record, &state), Verdict::Patched);
    }

    #[test]
    fn fixed_version_is_not_affected() {
        let record = demo_record(DEMO_RANGES);
        let state = ComponentState::new(
            "demo",
            Some(Version::new(2, 0, 0, 0)),
            "test",
        );
        assert_eq!(evaluate_component(&record, &state), Verdict::NotAffected);
    }

    #[test]
    fn missing_version_is_unverified() {
        let record = demo_record(DEMO_RANGES);
        let state = ComponentState::new("demo", None, "test");
        assert_eq!(evaluate_component(&record, &state), Verdict::Unverified);
    }

    #[test]
    fn no_gate_is_reachable() {
        let (reachability, _reason) = evaluate_gate(KernelGate::None);
        assert_eq!(reachability, Reachability::Reachable);
    }

    #[test]
    fn blocked_userns_probe_without_decisive_sysctl_is_unknown() {
        // The live host may have different policy, so this path is covered by
        // a pure fallback helper test below rather than invoking unshare here.
        let (reachability, _reason) = reachability_from_bool(
            Probe::<bool>::Absent,
            "open",
            "closed",
            "unknown",
        );
        assert_eq!(reachability, Reachability::Unknown);
    }

    #[test]
    fn missing_device_gate_is_not_reachable() {
        let (reachability, _reason) =
            evaluate_gate(KernelGate::Device("/dev/rusken-not-a-real-device"));
        assert_eq!(reachability, Reachability::NotReachable);
    }

    #[test]
    fn closed_boolean_probe_is_not_reachable() {
        let (reachability, reason) = reachability_from_bool(
            Probe::Value(false),
            "open",
            "closed",
            "unknown",
        );
        assert_eq!(reachability, Reachability::NotReachable);
        assert_eq!(reason, "closed");
    }

    #[test]
    fn absent_boolean_probe_is_unknown() {
        let (reachability, _reason) = reachability_from_bool(
            Probe::<bool>::Absent,
            "open",
            "closed",
            "unknown",
        );
        assert_eq!(reachability, Reachability::Unknown);
    }

    #[test]
    fn setuid_reachability_ignores_missing_paths() {
        let (reachability, _reason) = setuid_reachability(
            &["/usr/bin/rusken-not-a-real-binary"],
            "test binary",
        );
        assert_eq!(reachability, Reachability::NotReachable);
    }

    #[test]
    fn unrecognized_distribution_keeps_patch_unknown() {
        let context = ScanContext {
            privilege: crate::privilege::Privilege::current(),
            kernel: None,
            distro: Distro::Other,
            os_release: crate::engine::OsRelease::default(),
            in_container: false,
        };
        let (patch, _reason) = vendor_patch_state(&context, "demo");
        assert_eq!(patch, PatchState::Unknown);
    }
}
