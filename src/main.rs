mod uname;
mod report;
mod check;

use report::Report;

fn execute(filter: &[String]) -> Report {
	let r = Report::new();
	for check in checks::all() {
		let wanted = filter.is_empty()
			|| filter.iter().any(|w| w.eq_ignore_asii_case(check.name()));
		if wanted {
			check.run(&mut r);
		}
	}
	r
}

fn run(filter: &[String]) -> i32 {
	let r = execute(filter);
	r.print();
	if r.has_findings() {
		1
	} else {
		0
	}
}

fn main() {
	let filter: Vec<String> = std::env::args().skip(1).collect();
	std::process::exit(run(&filter));
}


#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn run_returns_valid_exit_code() {
        let code = run();
        assert!(code == 0 || code == 1, "exit code aneh: {code}");
    }

    #[test]
    fn ok_label_testing() {
        //		let _ = uname::to_str(b"Linux\0");
        let _ = report::Level::Ok.label();
    }

    #[test]
    fn ok_label_warning() {
    	let _ = report::Level::Warn.label();
    }

    #[test]
    fn ok_label_fail() {
    	let _ = report::Level::Fail.label();
    }

    #[test]
    fn ok_label_info() {
    	let _ = report::Level::Info.label();
    }

    #[test]
    fn addreporting_information() {
    	let mut r = Report::new();
    	r.add(
    		report::Level::Info,
    		"Kernel",
    		"Kernel Fingerprint",
    		"Kernel information collected successfully",
    	);
    }

    #[test]
    fn addreporting_high() {
    	let mut r = Report::new();
    	r.add(
    		report::Level::Warn,
    		"Security",
    		"Securitu configuration warning",
    		"A Security configuration requires further review",
    	);
    }

    #[test]
    fn is_have_a_has_finding() {
    	let r = Report::new();
    	assert!(
    		r.has_findings(),
    		"Report should contain findings"
    	);
    }
}
