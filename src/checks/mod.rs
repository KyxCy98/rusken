mod accounts;
mod dev;
mod hardening;
mod kernel;
mod mounts;
mod sudo;
mod sysctls;

use crate::report::Report;

pub use accounts::AccountCheck;
pub use dev::DevCheck;
pub use hardening::HardeningCheck;
pub use kernel::KernelCheck;
pub use mounts::MountsCheck;
pub use sudo::SudoCheck;
pub use sysctls::SystclCheck;

pub trait Check {
	fn name(&self) -> &'static str;
	fn run(&self, r: &mut Report);
}

pub fn all() -> <Vec<Box<dyn Check>> {
	vec![
		Box::new(KernelCheck),
		Box::new(SysctlCheck),
		Box::new(MountsCheck),
		Box::new(DevCheck),
		Box::new(SudoCheck),
		Box::new(AccountsCheck),
		Box::new(HardeningCheck),
	]
}
