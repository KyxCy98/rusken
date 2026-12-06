use std::fmt;
use std::io::IsTerminal;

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
            Confidence::Low => "low-confidence",
            Confidence::Medium => "medium-confidence",
            Confidence::High => "high-confidence",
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
        if self.is_empty() {
            println!("No inspection results.");
            return;
        }

        let use_color = std::io::stdout().is_terminal();
        let mut current_category = "";

        for finding in &self.findings {
            if finding.category != current_category {
                if current_category.is_empty() == false {
                    println!();
                }
                println!("{}", finding.category.to_uppercase());
                current_category = finding.category;
            }

            let tag = format!(
                "{} / {} / {}",
                finding.severity.label(),
                finding.validation.label(),
                finding.confidence.label()
            );

            if use_color {
                println!(
                    "\t{}[{tag}]\x1b[0m {:<30} {}",
                    finding.severity.color(),
                    finding.title,
                    finding.evidence
                );
            } else {
                println!(
                    "\t[{tag}] {:<30} {}",
                    finding.title,
                    finding.evidence
                );
            }

            if finding.component != finding.title {
                println!("\t\tcomponent: {}", finding.component);
            }
            if finding.reason.is_empty() == false {
                println!("\t\treason: {}", finding.reason);
            }
            if finding.mitigation.is_empty() == false {
                println!("\t\tmitigation: {}", finding.mitigation);
            }
        }

        let critical = self.count_severity(Severity::Critical);
        let high = self.count_severity(Severity::High);
        let medium = self.count_severity(Severity::Medium);
        let low = self.count_severity(Severity::Low);
        let clean = self.count_outcome(Outcome::Clean);
        let info = self.count_outcome(Outcome::Informational);
        let inaccessible = self.count_outcome(Outcome::Inaccessible);

        println!();
        println!("Total: {} inspection results", self.len());
        println!(
            "Summary: {critical} critical, {high} high, {medium} medium, {low} low"
        );
        println!(
            "Coverage: {clean} clean, {info} informational, {inaccessible} inaccessible"
        );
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
