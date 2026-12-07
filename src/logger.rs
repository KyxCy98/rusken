use std::io::{self, IsTerminal, Write};

use crate::report::{Outcome, Report, Severity, Validation};

/// Small std-only logger for consistent human-readable scan output.
///
/// Reports are written to stdout; logger failures go to stderr. Colour is
/// enabled only for terminal output unless explicitly overridden in tests.
pub struct Logger {
    color: bool,
}

impl Logger {
    pub fn new() -> Logger {
        return Logger {
            color: io::stdout().is_terminal(),
        };
    }

    pub fn with_color(color: bool) -> Logger {
        return Logger { color };
    }

    pub fn write_report<W: Write>(&self, report: &Report, output: &mut W) -> io::Result<()> {
        if report.is_empty() {
            writeln!(output, "No inspection results.")?;
            return Ok(());
        }

        let mut current_category = "";

        for finding in report.findings() {
            if finding.category != current_category {
                if current_category.is_empty() == false {
                    writeln!(output)?;
                }
                writeln!(output, "{}", finding.category.to_uppercase())?;
                current_category = finding.category;
            }

            let tag = format!(
                "{} / {} / {} / {}",
                finding.severity.label(),
                finding.outcome.label(),
                finding.validation.label(),
                finding.confidence.label()
            );

            if self.color {
                writeln!(
                    output,
                    "\t{}[{tag}]\x1b[0m {:<30} {}  id={}",
                    finding.severity.color(),
                    finding.title,
                    finding.evidence,
                    finding.id
                )?;
            } else {
                writeln!(
                    output,
                    "\t[{tag}] {:<30} {}  id={}",
                    finding.title,
                    finding.evidence,
                    finding.id
                )?;
            }

            if finding.component != finding.title {
                writeln!(output, "\t\tcomponent: {}", finding.component)?;
            }
            if finding.reason.is_empty() == false {
                writeln!(output, "\t\treason: {}", finding.reason)?;
            }
            if finding.mitigation.is_empty() == false {
                writeln!(output, "\t\tmitigation: {}", finding.mitigation)?;
            }
        }

        let critical = report.count_severity(Severity::Critical);
        let high = report.count_severity(Severity::High);
        let medium = report.count_severity(Severity::Medium);
        let low = report.count_severity(Severity::Low);
        let findings = report.count_outcome(Outcome::Finding);
        let confirmed = report.count_validation(Validation::Confirmed);
        let suspected = report.count_validation(Validation::Suspected);
        let unverified = report.count_validation(Validation::Unverified);
        let clean = report.count_outcome(Outcome::Clean);
        let info = report.count_outcome(Outcome::Informational);
        let inaccessible = report.count_outcome(Outcome::Inaccessible);

        writeln!(output)?;
        writeln!(output, "Total: {} inspection results", report.len())?;
        writeln!(
            output,
            "Severity: {critical} critical, {high} high, {medium} medium, {low} low"
        )?;
        writeln!(
            output,
            "Validation: {findings} findings ({confirmed} confirmed, {suspected} suspected, {unverified} unverified)"
        )?;
        writeln!(
            output,
            "Coverage: {clean} clean, {info} informational, {inaccessible} inaccessible"
        )?;

        return Ok(());
    }
}

pub fn print_report(report: &Report) {
    let stdout = io::stdout();
    let mut output = stdout.lock();
    let logger = Logger::new();

    if let Err(error) = logger.write_report(report, &mut output) {
        let stderr = io::stderr();
        let mut error_output = stderr.lock();
        let _ = writeln!(error_output, "[ERROR] failed to write scan report: {error}");
    }
}

pub fn error(message: &str) {
    let stderr = io::stderr();
    let mut output = stderr.lock();
    let _ = writeln!(output, "[ERROR] {message}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_report_has_explicit_output() {
        let report = Report::new();
        let logger = Logger::with_color(false);
        let mut output = Vec::new();
        logger.write_report(&report, &mut output).unwrap();
        assert_eq!(String::from_utf8(output).unwrap(), "No inspection results.\n");
    }

    #[test]
    fn report_output_contains_outcome_validation_and_stable_id() {
        let mut report = Report::new();
        report.suspected(Severity::High, "kernel", "userns", "policy permits creation");
        let logger = Logger::with_color(false);
        let mut output = Vec::new();
        logger.write_report(&report, &mut output).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("finding / suspected / medium-confidence"));
        assert!(output.contains("id=kernel.userns"));
        assert!(output.contains("1 findings (0 confirmed, 1 suspected, 0 unverified)"));
    }

    #[test]
    fn color_can_be_disabled_for_machine_capture() {
        let mut report = Report::new();
        report.confirmed(Severity::Critical, "kernel", "risk", "evidence");
        let logger = Logger::with_color(false);
        let mut output = Vec::new();
        logger.write_report(&report, &mut output).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert_eq!(output.contains("\x1b["), false);
    }
}
