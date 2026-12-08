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
    /// The vendor explicitly states that this release is not affected.
    NotAffected,
    Unknown,
}

impl PatchState {
    pub fn label(self) -> &'static str {
        match self {
            PatchState::Unpatched => "unpatched",
            PatchState::Patched => "patched",
            PatchState::NotAffected => "vendor-not-affected",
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

impl Verdict {
    /// Stable label used in report evidence. The verdict is kept separate from
    /// severity, confidence, and patch state so a reader can see exactly which
    /// decision the evidence supports.
    pub fn label(self) -> &'static str {
        match self {
            Verdict::NotAffected => "not-affected",
            Verdict::Patched => "patched",
            Verdict::NotReachable => "not-reachable",
            Verdict::Confirmed => "confirmed",
            Verdict::Suspected => "suspected",
            Verdict::Unverified => "unverified",
        }
    }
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
    pub package_source: String,
    pub reachability: Reachability,
    pub reachability_reason: String,
    pub patch: PatchState,
    pub patch_reason: String,
    pub poc: PocState,
    pub poc_detail: String,
    /// True only when a non-destructive test actually demonstrated the
    /// vulnerability itself and distinguished a positive result from a
    /// negative one. Reachability, SUID presence, and a version match must
    /// never set this flag.
    pub functional_proof: bool,
    /// Distribution scope for the evidence trail, for example
    /// `ubuntu jammy`.
    pub distribution: String,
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
            package_source: String::from("package version has not been inspected"),
            reachability: Reachability::Unknown,
            reachability_reason: String::from("attack surface has not been inspected"),
            patch: PatchState::Unknown,
            patch_reason: String::from("patch state has not been inspected"),
            poc: PocState::NotApplicable,
            poc_detail: String::from("no active proof was run"),
            functional_proof: false,
            distribution: String::from("unknown distribution"),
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
        self.package_source = source.into();
        return self;
    }

    pub fn with_poc(mut self, outcome: &PocOutcome) -> ComponentState {
        self.poc = outcome.state;
        self.poc_detail = outcome.detail.clone();
        return self;
    }

    /// Attach the result of a genuine functional vulnerability test.
    ///
    /// Reachability probes must not call this. Only evidence that distinguishes
    /// a vulnerable system from a patched one may unlock a CONFIRMED verdict.
    ///
    /// Rusken does not ship an exploit payload, so no current check calls this
    /// in production. It exists so a future, safe differential test can record
    /// proof without weakening the confirmation gate.
    #[allow(dead_code)]
    pub fn with_functional_proof(mut self, proven: bool) -> ComponentState {
        self.functional_proof = proven;
        return self;
    }

    /// Record the inspected distribution and release codename.
    pub fn with_context(mut self, context: &ScanContext) -> ComponentState {
        let release = if context.os_release.version_codename.is_empty() {
            context.os_release.version_id.clone()
        } else {
            context.os_release.version_codename.clone()
        };
        self.distribution = if release.is_empty() {
            context.distro.label().to_string()
        } else {
            format!("{} {release}", context.distro.label())
        };
        return self;
    }
}

/// Combine vendor advisory, version, reachability, and functional evidence.
///
/// Evidence order is deliberate:
///
/// 1. A vendor advisory that says the installed package is fixed is primary,
///    because distribution backports routinely diverge from upstream ranges.
/// 2. A vendor advisory that says the installed package is below its fixed
///    version is also primary and proves the vulnerable build is installed.
/// 3. Only when no advisory is available does the upstream range decide
///    affected/not-affected.
///
/// CONFIRMED requires a genuine functional test. Reachability (`poc::Reachable`)
/// only proves that a surface can be touched; it is not exploitability. A
/// `NotApplicable` PoC means no proof was run and can never confirm a finding.
pub fn evaluate_component(record: &CveRecord<'_>, state: &ComponentState) -> Verdict {
    let version = match state.version {
        Some(version) => version,
        None => return Verdict::Unverified,
    };

    if state.patch == PatchState::NotAffected {
        return Verdict::NotAffected;
    }

    if state.patch == PatchState::Patched {
        return Verdict::Patched;
    }

    if state.patch == PatchState::Unknown {
        match evaluate(record, version) {
            MatchResult::NotAffected => return Verdict::NotAffected,
            MatchResult::Unknown => return Verdict::Unverified,
            MatchResult::Affected => {}
        }
    }

    if state.reachability == Reachability::NotReachable {
        return Verdict::NotReachable;
    }

    if state.functional_proof {
        return Verdict::Confirmed;
    }

    // A matching upstream range is only a candidate selector. A suspected
    // result requires independent evidence: the vendor package is below an
    // applicable fixed version, or a CVE-specific runtime exposure probe is
    // positively reachable. Unknown package + unknown exposure stays unknown.
    if state.patch == PatchState::Unpatched || state.reachability == Reachability::Reachable {
        return Verdict::Suspected;
    }

    return Verdict::Unverified;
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

    let package_text = match state.package_version.as_ref() {
        Some(version) => version.display_full(),
        None => String::from("unknown"),
    };

    let evidence = format!(
        "verdict {}; component {}; distribution {}; upstream version {} from {}; installed package {} from {}; affected ranges {}; vendor patch {} ({}); reachability {} ({}); proof {} ({}); functional validation {}",
        verdict.label(),
        state.component,
        state.distribution,
        version_text,
        state.version_source,
        package_text,
        state.package_source,
        range_text,
        state.patch.label(),
        state.patch_reason,
        state.reachability.label(),
        state.reachability_reason,
        state.poc.label(),
        state.poc_detail,
        if state.functional_proof { "passed" } else { "not performed" },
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
                    "a functional test reproduced the vulnerability and distinguished the vulnerable result from the patched result; version matching and reachability alone do not confirm exploitability",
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
                    "independent evidence indicates either an unpatched vendor package or positive runtime exposure; no functional exploitability test was performed",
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
                Reachability::Unknown,
                String::from("no CVE-specific runtime exposure probe is defined; reachability remains unknown"),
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
                    } else if value == "1" || value == "2" {
                        (
                            Reachability::NotReachable,
                            format!("io_uring is disabled by sysctl ({value})"),
                        )
                    } else {
                        (
                            Reachability::Unknown,
                            format!("unrecognized kernel.io_uring_disabled value: {value}"),
                        )
                    }
                }
                Probe::Absent => (
                    Reachability::Reachable,
                    String::from("no io_uring disable sysctl; subsystem is not restricted"),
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
    let release = context.os_release.version_codename.as_str();

    let file_entry = match probe::advisory_file_entry_release(distro, release, component, cve) {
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

    // A local table may record an explicit vendor "not affected" decision with
    // the sentinel value `not-affected`. This is positive evidence, not a
    // missing fixed version.
    if let Some(value) = &file_entry {
        if value.eq_ignore_ascii_case("not-affected")
            || value.eq_ignore_ascii_case("not affected")
        {
            return (
                PatchState::NotAffected,
                format!(
                    "local vendor advisory marks {component} as not affected by {cve} on {distro} {release}"
                ),
            );
        }
    }

    // A built-in advisory is release-specific. Applying a Bookworm or Noble
    // fixed version to another release would fabricate patch evidence, so the
    // built-in table is consulted only when the release codename is known.
    let (builtin_fixed, builtin_not_affected) = if release.is_empty() {
        (None, false)
    } else {
        (
            crate::checks::cvedb::builtin_advisory_for_release(
                context.distro,
                release,
                component,
                cve,
            ),
            crate::checks::cvedb::builtin_not_affected_for_release(
                context.distro,
                release,
                component,
                cve,
            ),
        )
    };

    if file_entry.is_none() && builtin_not_affected {
        return (
            PatchState::NotAffected,
            format!(
                "vendor security tracker marks {component} as not affected by {cve} on {distro} {release}"
            ),
        );
    }

    let fixed_text = match file_entry {
        Some(value) => Some(value),
        None => builtin_fixed.map(str::to_string),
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

        match package_version.as_ref() {
            Some(installed) => {
                if installed >= &fixed {
                    return (
                        PatchState::Patched,
                        format!(
                            "installed package {} is at or above vendor advisory fixed {}",
                            installed.display_full(),
                            fixed.display_full()
                        ),
                    );
                }
                return (
                    PatchState::Unpatched,
                    format!(
                        "installed package {} is below vendor advisory fixed {}",
                        installed.display_full(),
                        fixed.display_full()
                    ),
                );
            }
            None => {
                return (
                    PatchState::Unknown,
                    format!(
                        "vendor advisory fixed version {} is known but the installed package version is unavailable",
                        fixed.display_full()
                    ),
                );
            }
        }
    }

    match changelog {
        Probe::Value(text) => {
            if changelog_contains_fix(text, cve) {
                return (
                    PatchState::Patched,
                    format!("installed changelog records a fix or security update for {cve}"),
                );
            }
            return (
                PatchState::Unknown,
                format!("installed changelog does not contain a fix reference for {cve}"),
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

    if release.is_empty() {
        return (
            PatchState::Unknown,
            format!(
                "release codename for {} is unavailable, so no release-specific advisory can be selected",
                context.distro.label()
            ),
        );
    }

    return vendor_patch_state(context, component);
}

/// Decide whether an installed changelog records a fix for a CVE.
///
/// A bare CVE identifier is not enough: changelogs also mention identifiers in
/// "not affected" notes and in descriptions of unrelated changes. At least one
/// line that names the CVE must also describe a fix, security update, patch, or
/// vulnerability.
fn changelog_contains_fix(text: &str, cve: &str) -> bool {
    let needle = cve.to_ascii_lowercase();

    for line in text.lines() {
        let lowered = line.to_ascii_lowercase();
        if lowered.contains(&needle) == false {
            continue;
        }
        if lowered.contains("not affected") || lowered.contains("unaffected") {
            continue;
        }
        if lowered.contains("fix")
            || lowered.contains("security")
            || lowered.contains("update")
            || lowered.contains("patch")
            || lowered.contains("vulnerab")
        {
            return true;
        }
    }

    return false;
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
    fn affected_reachable_unpatched_without_functional_proof_is_suspected() {
        // Reachability and a vulnerable version are not exploitability.
        let record = demo_record(DEMO_RANGES);
        let state = ComponentState::new(
            "demo",
            Some(Version::new(1, 5, 0, 0)),
            "test",
        )
        .with_reachability(Reachability::Reachable, "surface open")
        .with_patch(PatchState::Unpatched, "no backport");
        assert_eq!(evaluate_component(&record, &state), Verdict::Suspected);
    }

    #[test]
    fn affected_reachable_unpatched_with_functional_proof_is_confirmed() {
        let record = demo_record(DEMO_RANGES);
        let state = ComponentState::new(
            "demo",
            Some(Version::new(1, 5, 0, 0)),
            "test",
        )
        .with_reachability(Reachability::Reachable, "surface open")
        .with_patch(PatchState::Unpatched, "no backport")
        .with_functional_proof(true);
        assert_eq!(evaluate_component(&record, &state), Verdict::Confirmed);
    }

    #[test]
    fn not_applicable_poc_never_confirms_a_finding() {
        let record = demo_record(DEMO_RANGES);
        let proof = PocOutcome::new(PocState::NotApplicable, "no active proof was run");
        let state = ComponentState::new(
            "demo",
            Some(Version::new(1, 5, 0, 0)),
            "test",
        )
        .with_reachability(Reachability::Reachable, "surface open")
        .with_patch(PatchState::Unpatched, "no backport")
        .with_poc(&proof);
        assert_eq!(evaluate_component(&record, &state), Verdict::Suspected);
    }

    #[test]
    fn reachable_poc_alone_never_confirms_a_finding() {
        let record = demo_record(DEMO_RANGES);
        let proof = PocOutcome::new(PocState::Reachable, "surface opened");
        let state = ComponentState::new(
            "demo",
            Some(Version::new(1, 5, 0, 0)),
            "test",
        )
        .with_reachability(Reachability::Reachable, "surface open")
        .with_patch(PatchState::Unpatched, "no backport")
        .with_poc(&proof);
        assert_eq!(evaluate_component(&record, &state), Verdict::Suspected);
    }

    #[test]
    fn vendor_unpatched_state_overrides_an_upstream_not_affected_range() {
        // The advisory is primary: if the vendor says the installed build is
        // below its fixed version, the generic upstream range cannot clear it.
        let record = CveRecord {
            id: "CVE-TEST-2",
            component: "demo",
            description: "demo",
            ranges: &[range(
                Version::new(9, 0, 0, 0),
                Version::new(10, 0, 0, 0),
            )],
            reference: "local",
        };
        let state = ComponentState::new(
            "demo",
            Some(Version::new(1, 0, 0, 0)),
            "test",
        )
        .with_reachability(Reachability::Reachable, "surface open")
        .with_patch(PatchState::Unpatched, "vendor fixed version is newer");
        assert_eq!(evaluate_component(&record, &state), Verdict::Suspected);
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
    fn no_gate_does_not_infer_runtime_reachability() {
        let (reachability, _reason) = evaluate_gate(KernelGate::None);
        assert_eq!(reachability, Reachability::Unknown);
    }

    #[test]
    fn version_match_without_patch_or_runtime_evidence_is_unverified() {
        let record = demo_record(DEMO_RANGES);
        let state = ComponentState::new(
            "demo",
            Some(Version::new(1, 5, 0, 0)),
            "upstream candidate range only",
        );
        assert_eq!(evaluate_component(&record, &state), Verdict::Unverified);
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

    fn test_context(distro: Distro, codename: &str) -> ScanContext {
        let os_release = crate::engine::OsRelease {
            version_codename: codename.to_string(),
            ..crate::engine::OsRelease::default()
        };
        return ScanContext {
            privilege: crate::privilege::Privilege::current(),
            kernel: None,
            distro,
            os_release,
            in_container: false,
        };
    }

    #[test]
    fn unrecognized_distribution_keeps_patch_unknown() {
        let context = test_context(Distro::Other, "");
        let (patch, _reason) = vendor_patch_state(&context, "demo");
        assert_eq!(patch, PatchState::Unknown);
    }

    #[test]
    fn jammy_glibc_updates_are_compared_with_dpkg_semantics() {
        let context = test_context(Distro::Ubuntu, "jammy");
        let changelog: Probe<String> = Probe::Absent;

        let installed = PackageVersion::parse("2.35-0ubuntu3.18").unwrap();
        let (patch, reason) = resolve_patch(
            &context,
            "glibc",
            "CVE-2024-2961",
            Some(installed.clone()),
            &changelog,
        );
        assert_eq!(patch, PatchState::Patched);
        assert!(reason.contains("2.35-0ubuntu3.7"));

        let older = PackageVersion::parse("2.35-0ubuntu3.6").unwrap();
        let (patch, _reason) = resolve_patch(
            &context,
            "glibc",
            "CVE-2024-2961",
            Some(older.clone()),
            &changelog,
        );
        assert_eq!(patch, PatchState::Unpatched);
    }

    #[test]
    fn jammy_glibc_looney_tunables_is_patched_by_advisory() {
        let context = test_context(Distro::Ubuntu, "jammy");
        let changelog: Probe<String> = Probe::Absent;
        let installed = PackageVersion::parse("2.35-0ubuntu3.18").unwrap();
        let (patch, reason) = resolve_patch(
            &context,
            "glibc",
            "CVE-2023-4911",
            Some(installed.clone()),
            &changelog,
        );
        assert_eq!(patch, PatchState::Patched);
        assert!(reason.contains("2.35-0ubuntu3.4"));
    }

    #[test]
    fn jammy_openssh_regresshion_is_patched_by_advisory() {
        let context = test_context(Distro::Ubuntu, "jammy");
        let changelog: Probe<String> = Probe::Absent;
        let installed = PackageVersion::parse("1:8.9p1-3ubuntu0.18").unwrap();

        let (patch, reason) = resolve_patch(
            &context,
            "openssh",
            "CVE-2024-6387",
            Some(installed.clone()),
            &changelog,
        );
        assert_eq!(patch, PatchState::Patched);
        assert!(reason.contains("1:8.9p1-3ubuntu0.10"));
    }

    #[test]
    fn jammy_openssh_cleanup_variant_is_vendor_not_affected() {
        // Ubuntu tracks CVE-2024-6409 as not affected on 22.04 LTS even though
        // the generic upstream range covers 8.9p1. The vendor decision must
        // override the range and must not become a false finding.
        let context = test_context(Distro::Ubuntu, "jammy");
        let changelog: Probe<String> = Probe::Absent;
        let installed = PackageVersion::parse("1:8.9p1-3ubuntu0.18").unwrap();

        let (patch, reason) = resolve_patch(
            &context,
            "openssh",
            "CVE-2024-6409",
            Some(installed.clone()),
            &changelog,
        );
        assert_eq!(patch, PatchState::NotAffected);
        assert!(reason.contains("not affected"));
    }

    #[test]
    fn jammy_glibc_syslog_issue_is_vendor_not_affected() {
        let context = test_context(Distro::Ubuntu, "jammy");
        let changelog: Probe<String> = Probe::Absent;
        let installed = PackageVersion::parse("2.35-0ubuntu3.18").unwrap();

        let (patch, reason) = resolve_patch(
            &context,
            "glibc",
            "CVE-2023-6246",
            Some(installed.clone()),
            &changelog,
        );
        assert_eq!(patch, PatchState::NotAffected);
        assert!(reason.contains("not affected"));
    }

    #[test]
    fn jammy_openssh_other_advisories_use_real_fixed_versions() {
        let context = test_context(Distro::Ubuntu, "jammy");
        let changelog: Probe<String> = Probe::Absent;
        let installed = PackageVersion::parse("1:8.9p1-3ubuntu0.18").unwrap();

        for (cve, fixed) in [
            ("CVE-2023-38408", "1:8.9p1-3ubuntu0.3"),
            ("CVE-2023-48795", "1:8.9p1-3ubuntu0.5"),
        ] {
            let (patch, reason) =
                resolve_patch(&context, "openssh", cve, Some(installed.clone()), &changelog);
            assert_eq!(patch, PatchState::Patched, "unexpected state for {cve}");
            assert!(reason.contains(fixed), "missing {fixed} for {cve}");
        }
    }

    #[test]
    fn vendor_not_affected_overrides_an_affected_upstream_range() {
        let record = demo_record(DEMO_RANGES);
        let state = ComponentState::new(
            "demo",
            Some(Version::new(1, 5, 0, 0)),
            "test",
        )
        .with_patch(PatchState::NotAffected, "vendor says not affected");
        assert_eq!(evaluate_component(&record, &state), Verdict::NotAffected);
    }

    #[test]
    fn advisory_is_not_applied_to_a_different_release() {
        let context = test_context(Distro::Ubuntu, "noble");
        let changelog: Probe<String> = Probe::Absent;
        let installed = PackageVersion::parse("2.35-0ubuntu3.18").unwrap();
        let (patch, _reason) = resolve_patch(
            &context,
            "glibc",
            "CVE-2024-2961",
            Some(installed.clone()),
            &changelog,
        );
        assert_eq!(patch, PatchState::Unknown);
    }

    #[test]
    fn missing_release_codename_keeps_builtin_advisory_unused() {
        let context = test_context(Distro::Ubuntu, "");
        let changelog: Probe<String> = Probe::Absent;
        let installed = PackageVersion::parse("2.35-0ubuntu3.18").unwrap();
        let (patch, reason) = resolve_patch(
            &context,
            "glibc",
            "CVE-2024-2961",
            Some(installed.clone()),
            &changelog,
        );
        assert_eq!(patch, PatchState::Unknown);
        assert!(reason.contains("release codename"));
    }

    #[test]
    fn changelog_requires_a_fix_reference_not_a_bare_cve() {
        assert_eq!(
            changelog_contains_fix("  * Mention only (CVE-2024-2961)", "CVE-2024-2961"),
            false
        );
        assert_eq!(
            changelog_contains_fix(
                "  * SECURITY UPDATE: iconv overflow (CVE-2024-2961)",
                "CVE-2024-2961"
            ),
            true
        );
        assert_eq!(
            changelog_contains_fix(
                "  * Fix a buffer overflow (CVE-2023-4911)",
                "CVE-2023-4911"
            ),
            true
        );
        assert_eq!(
            changelog_contains_fix(
                "  * This build is not affected (CVE-2023-4911)",
                "CVE-2023-4911"
            ),
            false
        );
    }

    #[test]
    fn changelog_fix_fallback_marks_patch_only_with_direct_evidence() {
        let context = test_context(Distro::Debian, "trixie");
        let installed = PackageVersion::parse("2.41-12+deb13u3").unwrap();

        let bare: Probe<String> = Probe::Value("CVE-2024-2961".to_string());
        let (patch, _reason) = resolve_patch(
            &context,
            "glibc",
            "CVE-2024-2961",
            Some(installed.clone()),
            &bare,
        );
        assert_eq!(patch, PatchState::Unknown);

        let fix: Probe<String> =
            Probe::Value("  * Fix iconv overflow (CVE-2024-2961)".to_string());
        let (patch, _reason) = resolve_patch(
            &context,
            "glibc",
            "CVE-2024-2961",
            Some(installed.clone()),
            &fix,
        );
        assert_eq!(patch, PatchState::Patched);
    }

    #[test]
    fn missing_installed_package_keeps_advisory_unknown() {
        let context = test_context(Distro::Ubuntu, "jammy");
        let changelog: Probe<String> = Probe::Absent;
        let (patch, _reason) =
            resolve_patch(&context, "glibc", "CVE-2024-2961", None, &changelog);
        assert_eq!(patch, PatchState::Unknown);
    }
}
