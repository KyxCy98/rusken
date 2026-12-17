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

    /// Construct a logger with an explicit colour decision.
    ///
    /// Used by tests and by embedding callers that render to a captured stream
    /// instead of a terminal.
    #[allow(dead_code)]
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
                "{}::{}::{}::{}",
                finding.severity.label(),
                finding.outcome.label(),
                finding.validation.label(),
                finding.confidence.label()
            );

            let priority =
                finding.severity == Severity::Critical || finding.severity == Severity::High;

            let mut marker = "  ";
            if priority {
                marker = ">>";
            }

            if self.color {
                let mut emphasis = "";
                if priority {
                    emphasis = "\x1b[1m";
                }
                writeln!(
                    output,
                    "\t{emphasis}{}{marker}[{tag}]\x1b[0m {emphasis}{:<30}\x1b[0m {}  id={}",
                    finding.severity.color(),
                    finding.title,
                    finding.evidence,
                    finding.id
                )?;
            } else {
                writeln!(
                    output,
                    "\t{marker}[{tag}] {:<30} {}  id={}",
                    finding.title, finding.evidence, finding.id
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
        writeln!(output, "SUMMARY")?;

        let priority_count = critical + high;
        if priority_count == 0 {
            writeln!(output, "  No Critical or High findings.")?;
        } else {
            writeln!(
                output,
                "  {priority_count} priority finding(s) require review:"
            )?;
            for finding in report.findings() {
                if finding.outcome != Outcome::Finding {
                    continue;
                }
                if finding.severity != Severity::Critical && finding.severity != Severity::High {
                    continue;
                }

                let marker = match finding.severity {
                    Severity::Critical => "!!",
                    _ => "! ",
                };
                let evidence = shorten(&finding.evidence, 88);

                if self.color {
                    writeln!(
                        output,
                        "  \x1b[1m{}[{marker}] {:<8} {:<18} {}\x1b[0m  ({})",
                        finding.severity.color(),
                        finding.severity.label(),
                        finding.title,
                        evidence,
                        finding.id
                    )?;
                } else {
                    writeln!(
                        output,
                        "  [{marker}] {:<8} {:<18} {}  ({})",
                        finding.severity.label(),
                        finding.title,
                        evidence,
                        finding.id
                    )?;
                }
            }
        }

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

/// Shorten long evidence text so summary lines stay readable.
///
/// The cut is character-safe so multi-byte UTF-8 text is never split.
fn shorten(text: &str, limit: usize) -> String {
    let mut result = String::new();

    for (index, character) in text.chars().enumerate() {
        if index >= limit {
            result.push_str("...");
            return result;
        }
        result.push(character);
    }

    return result;
}

pub fn print_report(report: &Report) {
    print_banner();

    let stdout = io::stdout();
    let mut output = stdout.lock();
    let logger = Logger::new();

    if let Err(error) = logger.write_report(report, &mut output) {
        let stderr = io::stderr();
        let mut error_output = stderr.lock();
        let _ = writeln!(error_output, "[ERROR] failed to write scan report: {error}");
    }
}

/// Print the application banner before a scan report.
///
/// The banner is kept out of `write_report` so report rendering stays
/// deterministic for tests and machine-readable captures.
pub fn print_banner() {
    let version = env!("CARGO_PKG_VERSION");
    let color = io::stdout().is_terminal();
    let line = "─".repeat(64);
    let art = r#"





                                                             .--:.
                                                             :-:..


                                                              .:.
                                            :-:.::       -=+++=::-.
                                          +%@@@@%-     =%@@@@@@@#-
                                         .@#..+@@%:   -@@@=.--*@@#:
                                         .@  -+*%@+ :::@@=   ::+@@#
                                          @=   -*#######*=     =@@#
                                          +@%+**+*%%%#+*#%##**%@@*
                                           =*#%%%%%%%%%%%%%%%%%%#=
                                         .+##%%%%%%%%%%%%%%%##+-+*-
                                          +###%%%%%%%%%%%#+=-*%##=    ::
                                          -====*######--=*####*+++:   :----.
                                          +**++*#########**+*%@@@%#:    :--.
                                          +%%#*+=++++++++#%@@@@@@@@%.
                                         .@@@@%#*****##%@@@@@@@@@@@@@.
                                        -@@@@@@@%%%%%@@@@@@@@@@@@@@@@@.
                                       #@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@.
                                     .*@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@.
                                     =#@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@#.
                                    :+*#@@@@@@@@%#%%@@@@@@@@@%##*******%@+
                                   :*#@@@@@@@@@@@@@@@@@@@@@@@@@@@@%%#****%+.  .:.
                                  -#@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@#**#*.    .
                              .  -%@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@%%+.
                             .  +@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@+  ..  :.
                            .  =@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@%-     .:
                              =%@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@*      .
                              #@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@*
                          :  +@@@@@@@@@@@@@@@@#%@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@*
                          :  #@@@@@@@@@@@@@@@@#%@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@#:     :
                          :: %@@@@@@@@@@@@@@@%*%@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@%-    :.
                           :.%@@@@@@@@@@@@@@@%*%@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@%-   :.
                    :*####*- *@@@@@@@@@@@@@@@%*%@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@*  .       .--:
                   =#%%%%%%%#-.#@@@@@@@@@@@@@@#%@@@@@@@@@@@@@@@@@@@@@@@@@@%%%%#=           ..:+-
                 :*#%%%%%%%%%%*. =@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@##%%%%#=           :*%%%#
               .+##%%%%%%%%%%%%#-   +@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@*##%%#*-         .=#%%%%#
        :+*######%%%%%%%%%%%%%%%%#-   .%@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@#+*#%%#*+==-:..:-=*#%%%%%#=
      -#%%%%%%%%%%%%%%%%%%%%%%%%%%#=     -@@@@@@@@@@@@@@@@@@@@@@@@@@@@@#=+##%%##***++***#%%%%%%%%%#
      -#%%%%%%%%%%%%%%%%%%%%%%%%%%%#=      *@@@@@@@@@@@@@@@@@@@@@@@@@@@#=+*#%%%%%%####%%%%%%%%%%%%%%#.
      :*#%%%%%%%%%%%%%%%%%%%%%%%%%%%%*-    :%@@@@@@@@@@@@@@@@@@@@@@@@@@*-=*##%%%%%%%%%%%%%%%%%%%%%%%%%%=
      :*#%%%%%%%%%%%%%%%%%%%%%%%%%%%%%#*.=%@@@@@@@@@@@@@@@@@@@@@@@@@@@+ -=*##%%%%%%%%%%%%%%%%%%%%%%%%%%%%=
      :*%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%##@@@@@@@@@@@@@@@@@@@@@@@@@@@#   -+*#%%%%%%%%%%%%%%%%%%%%%%%%%%%%%#-
      -#%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%#+@@@@@@@@@@@@@@@@@@@@@%+     .=+*#%%%%%%%%%%%%%%%%%%%%%%%%%%%#+:
     .+%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%#*=+#%@@@@@@@@%%%#*:          :=+##%%%%%%%%%%%%%%%%%%%%%%%#*:
     -*%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%#*+-                          -+*##%%%%%%%%%%%%%%%%%%##+-
      .-+******#########%%%%%%%%%%%%%%%##**+-                          -++*##%%%%%%%%%%%###*+-.
            .::--==++++**##############**++=:                          -=++**########***+=-.
                     .::-==+++********++==-.                           .-=++++*****+++=-.
                            .::-=======-:                                :-========-:



    "#;

    if color {
        println!();
        println!("\x1b[1;36m{line}\x1b[0m");
        println!("{art}");
        println!(
            "\x1b[1;36m  RUSKEN\x1b[0m \x1b[2mv{version}\x1b[0m  ·  Linux security & integrity auditor"
        );
        println!("\x1b[2m  evidence-based  ·  non-exploitative  ·  zero dependencies\x1b[0m");
        println!("\x1b[1;36m{line}\x1b[0m");
        println!();
        return;
    }

    println!();
    println!("{line}");
    println!("  RUSKEN v{version}  ·  Linux security & integrity auditor");
    println!("  evidence-based  ·  non-exploitative  ·  zero dependencies");
    println!("{line}");
    println!();
}

pub fn error(message: &str) {
    let stderr = io::stderr();
    let mut output = stderr.lock();
    let _ = writeln!(output, "[ERROR] {message}");
}

/// Verbosity levels for diagnostic logs written to stderr.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Off,
    Error,
    Info,
    Debug,
    Trace,
}

pub fn parse_log_level(value: &str) -> Option<LogLevel> {
    let normalized = value.trim().to_ascii_lowercase();
    return match normalized.as_str() {
        "off" | "none" | "silent" => Some(LogLevel::Off),
        "error" => Some(LogLevel::Error),
        "info" => Some(LogLevel::Info),
        "debug" => Some(LogLevel::Debug),
        "trace" => Some(LogLevel::Trace),
        _ => None,
    };
}

/// Resolve the active diagnostic level from `RUSKEN_LOG`.
///
/// The default is `info` so module progress is visible without configuration.
/// Set `RUSKEN_LOG=off` to silence diagnostic logs.
pub fn configured_log_level() -> LogLevel {
    match std::env::var("RUSKEN_LOG") {
        Ok(value) => match parse_log_level(&value) {
            Some(level) => return level,
            None => return LogLevel::Info,
        },
        Err(_) => return LogLevel::Info,
    }
}

fn log_level_label(level: LogLevel) -> &'static str {
    return match level {
        LogLevel::Off => "OFF",
        LogLevel::Error => "ERROR",
        LogLevel::Info => "INFO",
        LogLevel::Debug => "DEBUG",
        LogLevel::Trace => "TRACE",
    };
}

pub fn log(level: LogLevel, target: &str, message: &str) {
    if level == LogLevel::Off {
        return;
    }
    let configured = configured_log_level();
    if level > configured {
        return;
    }
    let stderr = io::stderr();
    let mut output = stderr.lock();
    let _ = writeln!(
        output,
        "[{}] {}: {}",
        log_level_label(level),
        target,
        message
    );
}

pub fn info(target: &str, message: &str) {
    log(LogLevel::Info, target, message);
}

pub fn debug(target: &str, message: &str) {
    log(LogLevel::Debug, target, message);
}

pub fn trace(target: &str, message: &str) {
    log(LogLevel::Trace, target, message);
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
        assert_eq!(
            String::from_utf8(output).unwrap(),
            "No inspection results.\n"
        );
    }

    #[test]
    fn report_output_contains_outcome_validation_and_stable_id() {
        let mut report = Report::new();
        report.suspected(
            Severity::High,
            "kernel",
            "userns",
            "policy permits creation",
        );
        let logger = Logger::with_color(false);
        let mut output = Vec::new();
        logger.write_report(&report, &mut output).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("High::finding::suspected::medium_confidence"));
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

    #[test]
    fn summary_lists_only_critical_and_high_findings() {
        let mut report = Report::new();
        report.confirmed(
            Severity::Critical,
            "kernel",
            "critical risk",
            "critical evidence",
        );
        report.suspected(Severity::High, "sudo", "high risk", "high evidence");
        report.suspected(Severity::Medium, "mounts", "medium risk", "medium evidence");

        let logger = Logger::with_color(false);
        let mut output = Vec::new();
        logger.write_report(&report, &mut output).unwrap();
        let output = String::from_utf8(output).unwrap();

        let summary = match output.find("SUMMARY") {
            Some(position) => &output[position..],
            None => panic!("summary section is missing"),
        };

        assert!(summary.contains("2 priority finding(s) require review:"));
        assert!(summary.contains("[!!] Critical"));
        assert!(summary.contains("[! ] High"));
        assert!(summary.contains("critical evidence"));
        assert!(summary.contains("high evidence"));
        assert_eq!(summary.contains("medium evidence"), false);
    }

    #[test]
    fn priority_findings_are_highlighted_when_color_is_enabled() {
        let mut report = Report::new();
        report.confirmed(Severity::Critical, "kernel", "risk", "evidence");
        report.suspected(Severity::High, "sudo", "risk", "evidence");
        report.suspected(Severity::Medium, "mounts", "risk", "evidence");

        let logger = Logger::with_color(true);
        let mut output = Vec::new();
        logger.write_report(&report, &mut output).unwrap();
        let output = String::from_utf8(output).unwrap();

        let summary = match output.find("SUMMARY") {
            Some(position) => &output[position..],
            None => panic!("summary section is missing"),
        };

        assert!(summary.contains("\x1b[1m"));
        assert!(summary.contains("Critical"));
        assert!(summary.contains("High"));
        assert_eq!(summary.contains("Medium"), false);
    }

    #[test]
    fn log_levels_parse_and_order() {
        assert_eq!(parse_log_level("off"), Some(LogLevel::Off));
        assert_eq!(parse_log_level("INFO"), Some(LogLevel::Info));
        assert_eq!(parse_log_level(" Debug "), Some(LogLevel::Debug));
        assert_eq!(parse_log_level("trace"), Some(LogLevel::Trace));
        assert_eq!(parse_log_level("invalid"), None);
        assert!(LogLevel::Debug > LogLevel::Info);
        assert!(LogLevel::Info > LogLevel::Off);
    }

    #[test]
    fn long_evidence_is_shortened_in_summary() {
        let mut report = Report::new();
        let evidence = "x".repeat(200);
        report.confirmed(Severity::High, "kernel", "risk", evidence);

        let logger = Logger::with_color(false);
        let mut output = Vec::new();
        logger.write_report(&report, &mut output).unwrap();
        let output = String::from_utf8(output).unwrap();

        assert!(output.contains("xxx..."));
    }
}
