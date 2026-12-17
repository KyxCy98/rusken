mod accounts;
mod cronjob;
pub(crate) mod cvedb;
mod dev;
mod hardening;
mod kernel;
mod mounts;
mod sudo;
mod sysctls;

use crate::engine::Check;

/// Build the ordered list of inspection modules.
///
/// The order only affects report grouping. Every module uses the same shared
/// context and the same finding infrastructure.
pub fn all() -> Vec<Box<dyn Check>> {
    let mut checks: Vec<Box<dyn Check>> = Vec::new();

    checks.push(Box::new(kernel::KernelCheck));
    checks.push(Box::new(sysctls::SysctlCheck));
    checks.push(Box::new(mounts::MountsCheck));
    checks.push(Box::new(dev::DevCheck));
    checks.push(Box::new(sudo::SudoCheck));
    checks.push(Box::new(accounts::AccountsCheck));
    checks.push(Box::new(cronjob::CronJobCheck));
    checks.push(Box::new(hardening::HardeningCheck));

    return checks;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_checks_have_names() {
        let checks = all();
        assert!(checks.len() >= 7);
        for check in checks {
            assert_eq!(check.name().is_empty(), false);
        }
    }
}
