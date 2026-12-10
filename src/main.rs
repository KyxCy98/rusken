// The project deliberately uses explicit, expanded control flow and explicit
// return statements. These style lints would otherwise rewrite the code into
// the compressed form that the project explicitly avoids.
#![allow(clippy::needless_return)]
#![allow(clippy::bool_comparison)]
#![allow(clippy::bool_assert_comparison)]
#![allow(clippy::collapsible_if)]
#![allow(clippy::len_zero)]
#![allow(clippy::vec_init_then_push)]
#![allow(clippy::question_mark)]
#![allow(clippy::if_same_then_else)]
#![allow(clippy::single_match)]
#![allow(clippy::collapsible_match)]
#![allow(clippy::too_many_arguments)]

mod checks;
mod cve;
mod engine;
mod logger;
mod poc;
mod privilege;
mod probe;
mod report;
mod uname;
mod validation;

use engine::ScanContext;

const PROGRAM: &str = "rusken";

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let exit_code = run(&arguments);
    std::process::exit(exit_code);
}

fn run(arguments: &[String]) -> i32 {
    if has_flag(arguments, "--help") {
        print_help();
        return 0;
    }

    if has_flag(arguments, "--version") {
        println!("{} {}", PROGRAM, env!("CARGO_PKG_VERSION"));
        return 0;
    }

    if has_flag(arguments, "--list") {
        print_checks();
        return 0;
    }

    let filter = match parse_filter(arguments) {
        Ok(filter) => filter,
        Err(error) => {
            logger::error(&error);
            return 2;
        }
    };

    let context = ScanContext::collect();
    let report = engine::run(&context, &filter);
    let validation_errors = report.validate();
    report.print();

    if validation_errors.is_empty() == false {
        for error in validation_errors {
            logger::error(&format!("internal report validation failed: {error}"));
        }
        return 2;
    }

    if report.has_findings() {
        return 1;
    }

    return 0;
}

fn parse_filter(arguments: &[String]) -> Result<Vec<String>, String> {
    let available = engine::check_names();
    let mut filter = Vec::new();

    for argument in arguments {
        if argument.starts_with("--") {
            return Err(format!("unknown option: {argument}"));
        }

        let known = available
            .iter()
            .any(|name| name.eq_ignore_ascii_case(argument));
        if known == false {
            return Err(format!(
                "unknown check: {argument}; use --list to view available checks"
            ));
        }

        if filter
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(argument))
            == false
        {
            filter.push(argument.clone());
        }
    }

    return Ok(filter);
}

fn has_flag(arguments: &[String], flag: &str) -> bool {
    for argument in arguments {
        if argument == flag {
            return true;
        }
    }
    return false;
}

fn print_help() {
    println!("{PROGRAM} {}", env!("CARGO_PKG_VERSION"));
    println!("Native Linux system security and integrity auditor.");
    println!();
    println!("Usage:");
    println!("    {PROGRAM} [check ...]");
    println!();
    println!("Options:");
    println!("    --list       List available checks");
    println!("    --help       Show this help");
    println!("    --version    Show the program version");
    println!();
    println!("Without a check name every module runs. Check names are");
    println!("case-insensitive. Exit codes: 0 no findings, 1 security");
    println!("findings present, 2 invalid arguments or report validation error.");
}

fn print_checks() {
    let names = engine::check_names();
    for name in names {
        println!("{name}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_returns_success() {
        let arguments = vec!["--help".to_string()];
        assert_eq!(run(&arguments), 0);
    }

    #[test]
    fn version_returns_success() {
        let arguments = vec!["--version".to_string()];
        assert_eq!(run(&arguments), 0);
    }

    #[test]
    fn list_returns_success() {
        let arguments = vec!["--list".to_string()];
        assert_eq!(run(&arguments), 0);
    }

    #[test]
    fn unknown_check_is_rejected() {
        let arguments = vec!["does-not-exist".to_string()];
        assert!(parse_filter(&arguments).is_err());
    }

    #[test]
    fn unknown_option_is_rejected() {
        let arguments = vec!["--not-supported".to_string()];
        assert!(parse_filter(&arguments).is_err());
    }

    #[test]
    fn filter_is_case_insensitive_and_deduplicated() {
        let arguments = vec!["KeRnEl".to_string(), "kernel".to_string()];
        let filter = parse_filter(&arguments).unwrap();
        assert_eq!(filter.len(), 1);
    }

    #[test]
    fn flag_detection_is_exact() {
        let arguments = vec!["--help".to_string()];
        assert_eq!(has_flag(&arguments, "--help"), true);
        assert_eq!(has_flag(&arguments, "--list"), false);
    }
}
