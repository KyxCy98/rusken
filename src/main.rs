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

    let mut filter = Vec::new();
    for argument in arguments {
        if argument.starts_with("--") {
            continue;
        }
        filter.push(argument.clone());
    }

    let context = ScanContext::collect();
    let report = engine::run(&context, &filter);
    report.print();

    if report.has_findings() {
        return 1;
    }

    return 0;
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
    println!("case-insensitive. The exit code is 1 when at least one");
    println!("security finding is present and 0 otherwise.");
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
    fn flag_detection_is_exact() {
        let arguments = vec!["--help".to_string()];
        assert_eq!(has_flag(&arguments, "--help"), true);
        assert_eq!(has_flag(&arguments, "--list"), false);
    }
}
