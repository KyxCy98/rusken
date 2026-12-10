use std::fmt;

/// Severity describes the potential security impact of a finding.
///
/// Severity is intentionally independent from confidence and validation
/// status. A critical issue can still be unverified, and a low issue can be
/// fully confirmed by direct observation.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "Info",
            Severity::Low => "Low",
            Severity::Medium => "Medium",
            Severity::High => "High",
            Severity::Critical => "Critical",
        }
    }

    pub fn color(self) -> &'static str {
        match self {
            Severity::Info => "\x1b[36m",
            Severity::Low => "\x1b[34m",
            Severity::Medium => "\x1b[33m",
            Severity::High => "\x1b[31m",
            Severity::Critical => "\x1b[35m",
        }
    }
}

/// Confidence describes how strongly the available evidence supports the
/// interpretation of a finding. It is not the same as validation status.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Confidence::Low => "low_confidence",
            Confidence::Medium => "medium_confidence",
            Confidence::High => "high_confidence",
        }
    }
}

/// Validation status is defined by the project inspection workflow:
/// CONFIRMED, SUSPECTED, or UNVERIFIED.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Validation {
    Confirmed,
    Suspected,
    Unverified,
}

impl Validation {
    pub fn label(self) -> &'static str {
        match self {
            Validation::Confirmed => "confirmed",
            Validation::Suspected => "suspected",
            Validation::Unverified => "unverified",
        }
    }
}

/// Outcome separates the four possible end states of an inspection target.
///
/// A clean result must never be confused with an inaccessible target, and an
/// informational observation must never be confused with a security finding.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Clean,
    Finding,
    Informational,
    Inaccessible,
}

impl Outcome {
    pub fn label(self) -> &'static str {
        match self {
            Outcome::Clean => "clean",
            Outcome::Finding => "finding",
            Outcome::Informational => "info",
            Outcome::Inaccessible => "inaccessible",
        }
    }
}

/// A single traceable inspection result.
///
/// Every field that is not directly supplied by a helper is still populated
/// with a meaningful default so the report can always be rendered without
/// panicking or losing the evidence trail.
pub struct Finding {
    /// Stable identifier for machine-readable consumers.
    #[allow(dead_code)]
    pub id: String,
    pub category: &'static str,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub validation: Validation,
    pub outcome: Outcome,
    pub component: String,
    pub evidence: String,
    pub reason: String,
    pub mitigation: String,
}

impl Finding {
    pub fn is_security_finding(&self) -> bool {
        if self.outcome != Outcome::Finding {
            return false;
        }
        if self.severity == Severity::Info {
            return false;
        }
        return true;
    }
}

pub struct Report {
    findings: Vec<Finding>,
}

impl Report {
    pub fn new() -> Self {
        Report {
            findings: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.findings.len()
    }

    pub fn is_empty(&self) -> bool {
        self.findings.is_empty()
    }

    pub fn has_findings(&self) -> bool {
        for finding in self.findings() {
            if finding.is_security_finding() {
                return true;
            }
        }
        return false;
    }

    pub fn findings(&self) -> &[Finding] {
        return &self.findings;
    }

    /// Validate the consistency of every structured result before rendering.
    /// The method is intentionally read-only: it reports invalid states rather
    /// than silently rewriting evidence or severity.
    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();

        for (index, finding) in self.findings.iter().enumerate() {
            let position = index + 1;

            if finding.category.trim().is_empty() {
                errors.push(format!("result {position}: category is empty"));
            }
            if finding.title.trim().is_empty() {
                errors.push(format!("result {position}: title is empty"));
            }
            if finding.id != make_id(finding.category, &finding.title) {
                errors.push(format!(
                    "result {position}: stable identifier does not match category/title"
                ));
            }

            match finding.outcome {
                Outcome::Clean => {
                    if finding.severity != Severity::Info
                        || finding.validation != Validation::Confirmed
                        || finding.confidence != Confidence::High
                    {
                        errors.push(format!(
                            "result {position} ({}): clean outcome requires Info severity, confirmed validation, and high confidence",
                            finding.id
                        ));
                    }
                }
                Outcome::Informational => {
                    if finding.severity != Severity::Info
                        || finding.validation != Validation::Unverified
                    {
                        errors.push(format!(
                            "result {position} ({}): informational outcome requires Info severity and unverified validation",
                            finding.id
                        ));
                    }
                }
                Outcome::Inaccessible => {
                    if finding.severity != Severity::Info
                        || finding.validation != Validation::Unverified
                    {
                        errors.push(format!(
                            "result {position} ({}): inaccessible outcome requires Info severity and unverified validation",
                            finding.id
                        ));
                    }
                }
                Outcome::Finding => {
                    if finding.severity == Severity::Info {
                        errors.push(format!(
                            "result {position} ({}): a security finding cannot have Info severity",
                            finding.id
                        ));
                    }
                    match finding.validation {
                        Validation::Confirmed if finding.confidence != Confidence::High => {
                            errors.push(format!(
                                "result {position} ({}): confirmed finding requires high confidence",
                                finding.id
                            ));
                        }
                        Validation::Unverified if finding.confidence != Confidence::Low => {
                            errors.push(format!(
                                "result {position} ({}): unverified finding requires low confidence",
                                finding.id
                            ));
                        }
                        _ => {}
                    }
                }
            }
        }

        return errors;
    }

    /// Count validation states on security findings only.
    pub fn count_validation(&self, validation: Validation) -> usize {
        let mut count = 0;
        for finding in &self.findings {
            if finding.outcome == Outcome::Finding && finding.validation == validation {
                count += 1;
            }
        }
        return count;
    }

    /// Record a clean inspection result.
    pub fn clean(
        &mut self,
        category: &'static str,
        title: impl Into<String>,
        evidence: impl Into<String>,
    ) {
        let title = title.into();
        let evidence = evidence.into();
        self.push(Finding {
            id: make_id(category, &title),
            category,
            title: title.clone(),
            severity: Severity::Info,
            confidence: Confidence::High,
            validation: Validation::Confirmed,
            outcome: Outcome::Clean,
            component: title,
            evidence,
            reason: String::new(),
            mitigation: String::new(),
        });
    }

    /// Record an informational observation that is not itself a finding.
    pub fn info(
        &mut self,
        category: &'static str,
        title: impl Into<String>,
        evidence: impl Into<String>,
    ) {
        let title = title.into();
        let evidence = evidence.into();
        self.push(Finding {
            id: make_id(category, &title),
            category,
            title: title.clone(),
            severity: Severity::Info,
            confidence: Confidence::Medium,
            validation: Validation::Unverified,
            outcome: Outcome::Informational,
            component: title,
            evidence,
            reason: String::new(),
            mitigation: String::new(),
        });
    }

    /// Record a suspected security finding.
    pub fn suspected(
        &mut self,
        severity: Severity,
        category: &'static str,
        title: impl Into<String>,
        evidence: impl Into<String>,
    ) {
        let title = title.into();
        let evidence = evidence.into();
        self.push(Finding {
            id: make_id(category, &title),
            category,
            title: title.clone(),
            severity,
            confidence: Confidence::Medium,
            validation: Validation::Suspected,
            outcome: Outcome::Finding,
            component: title,
            evidence,
            reason: String::new(),
            mitigation: String::new(),
        });
    }

    /// Record a confirmed security finding backed by direct evidence.
    pub fn confirmed(
        &mut self,
        severity: Severity,
        category: &'static str,
        title: impl Into<String>,
        evidence: impl Into<String>,
    ) {
        let title = title.into();
        let evidence = evidence.into();
        self.push(Finding {
            id: make_id(category, &title),
            category,
            title: title.clone(),
            severity,
            confidence: Confidence::High,
            validation: Validation::Confirmed,
            outcome: Outcome::Finding,
            component: title,
            evidence,
            reason: String::new(),
            mitigation: String::new(),
        });
    }

    /// Record a finding whose validation could not be completed.
    pub fn unverified(
        &mut self,
        severity: Severity,
        category: &'static str,
        title: impl Into<String>,
        evidence: impl Into<String>,
    ) {
        let title = title.into();
        let evidence = evidence.into();
        self.push(Finding {
            id: make_id(category, &title),
            category,
            title: title.clone(),
            severity,
            confidence: Confidence::Low,
            validation: Validation::Unverified,
            outcome: Outcome::Finding,
            component: title,
            evidence,
            reason: String::new(),
            mitigation: String::new(),
        });
    }

    /// Record an inspection target that could not be read.
    ///
    /// This must never be presented as a clean result.
    pub fn inaccessible(
        &mut self,
        category: &'static str,
        title: impl Into<String>,
        evidence: impl Into<String>,
    ) {
        let title = title.into();
        let evidence = evidence.into();
        self.push(Finding {
            id: make_id(category, &title),
            category,
            title: title.clone(),
            severity: Severity::Info,
            confidence: Confidence::High,
            validation: Validation::Unverified,
            outcome: Outcome::Inaccessible,
            component: title,
            evidence,
            reason: String::new(),
            mitigation: String::new(),
        });
    }

    pub fn push(&mut self, finding: Finding) {
        self.findings.push(finding);
    }

    /// Record a finding with every evidence field supplied explicitly.
    ///
    /// The convenience helpers above cover the common cases. Validation
    /// results need to preserve the component, the evidence trail, the reason
    /// for the decision, and the mitigation in one entry.
    pub fn record(
        &mut self,
        category: &'static str,
        title: impl Into<String>,
        severity: Severity,
        confidence: Confidence,
        validation: Validation,
        outcome: Outcome,
        component: impl Into<String>,
        evidence: impl Into<String>,
        reason: impl Into<String>,
        mitigation: impl Into<String>,
    ) {
        let title = title.into();
        let component = component.into();
        let evidence = evidence.into();
        let reason = reason.into();
        let mitigation = mitigation.into();

        self.push(Finding {
            id: make_id(category, &title),
            category,
            title: title.clone(),
            severity,
            confidence,
            validation,
            outcome,
            component,
            evidence,
            reason,
            mitigation,
        });
    }

    pub fn count_severity(&self, severity: Severity) -> usize {
        let mut count = 0;
        for finding in &self.findings {
            if finding.outcome == Outcome::Finding && finding.severity == severity {
                count += 1;
            }
        }
        return count;
    }

    pub fn count_outcome(&self, outcome: Outcome) -> usize {
        let mut count = 0;
        for finding in &self.findings {
            if finding.outcome == outcome {
                count += 1;
            }
        }
        return count;
    }

    pub fn print(&self) {
        crate::logger::print_report(self);
    }
}

impl fmt::Debug for Severity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.label())
    }
}

impl fmt::Debug for Confidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.label())
    }
}

impl fmt::Debug for Validation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.label())
    }
}

impl fmt::Debug for Outcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.label())
    }
}

/// Build a stable identifier from the category and title.
///
/// The identifier only needs to be readable and deterministic. It is not used
/// for lookups, so simple normalisation is enough.
fn make_id(category: &str, title: &str) -> String {
    let mut id = String::new();
    append_slug(&mut id, category);
    id.push('.');
    append_slug(&mut id, title);
    return id;
}

fn append_slug(target: &mut String, text: &str) {
    let mut previous_dash = false;
    for character in text.chars() {
        if character.is_ascii_alphanumeric() {
            target.push(character.to_ascii_lowercase());
            previous_dash = false;
            continue;
        }
        if previous_dash {
            continue;
        }
        target.push('-');
        previous_dash = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_result_is_not_a_security_finding() {
        let mut report = Report::new();
        report.clean("kernel", "release", "6.1.0");
        assert_eq!(report.has_findings(), false);
        assert_eq!(report.count_outcome(Outcome::Clean), 1);
    }

    #[test]
    fn suspected_medium_is_a_security_finding() {
        let mut report = Report::new();
        report.suspected(Severity::Medium, "mounts", "/tmp", "noexec missing");
        assert_eq!(report.has_findings(), true);
    }

    #[test]
    fn inaccessible_is_not_reported_as_clean() {
        let mut report = Report::new();
        report.inaccessible("accounts", "/etc/shadow", "permission denied");
        assert_eq!(report.count_outcome(Outcome::Clean), 0);
        assert_eq!(report.count_outcome(Outcome::Inaccessible), 1);
    }

    #[test]
    fn convenience_results_pass_report_validation() {
        let mut report = Report::new();
        report.clean("kernel", "release", "6.1.0");
        report.info("kernel", "machine", "x86_64");
        report.suspected(Severity::Medium, "mounts", "/tmp", "noexec missing");
        report.confirmed(Severity::High, "sudo", "nopasswd", "entry found");
        report.unverified(Severity::Low, "kernel", "version", "not readable");
        report.inaccessible("accounts", "/etc/shadow", "permission denied");
        assert!(report.validate().is_empty());
    }

    #[test]
    fn inconsistent_record_is_rejected_by_report_validation() {
        let mut report = Report::new();
        report.record(
            "kernel",
            "invalid clean",
            Severity::High,
            Confidence::Low,
            Validation::Unverified,
            Outcome::Clean,
            "kernel",
            "evidence",
            "reason",
            "mitigation",
        );
        assert_eq!(report.validate().is_empty(), false);
    }

    #[test]
    fn validation_counts_include_only_security_findings() {
        let mut report = Report::new();
        report.clean("kernel", "release", "6.1.0");
        report.confirmed(Severity::High, "sudo", "nopasswd", "entry found");
        report.suspected(Severity::Low, "mounts", "/tmp", "option missing");
        assert_eq!(report.count_validation(Validation::Confirmed), 1);
        assert_eq!(report.count_validation(Validation::Suspected), 1);
        assert_eq!(report.count_validation(Validation::Unverified), 0);
    }

    #[test]
    fn severity_ordering_is_stable() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
        assert!(Severity::High < Severity::Critical);
    }

    #[test]
    fn identifier_is_deterministic() {
        let first = make_id("Kernel Info", "Release 6.1");
        let second = make_id("Kernel Info", "Release 6.1");
        assert_eq!(first, second);
        assert_eq!(first, "kernel-info.release-6-1");
    }

    #[test]
    fn counts_only_count_findings_for_severity() {
        let mut report = Report::new();
        report.clean("a", "clean", "ok");
        report.confirmed(Severity::High, "a", "bad", "evidence");
        report.suspected(Severity::High, "a", "maybe", "evidence");
        assert_eq!(report.count_severity(Severity::High), 2);
        assert_eq!(report.count_severity(Severity::Info), 0);
    }
}
