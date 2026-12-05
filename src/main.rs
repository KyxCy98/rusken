//mod uname;
mod report;
//mod check;

use report::Report;

fn run() -> i32 {
    // let mut r = Report::new(); // -> kode mutasi
    let r = Report::new(); // kode non mutasi
    //	check::run_all(&mut r);
    r.print();
    if r.has_findings() { 1 } else { 0 }
}

fn main() {
    std::process::exit(run());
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
