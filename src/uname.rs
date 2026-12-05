use std::arch::asm;

const UTS_LEN: usize = 65;

#[repr(c)]
pub struct Utsname {
	pub sysname:	[u8; UTS_LEN],
	pub nodename:	[u8; UTS_LEN],
	pub release:	[u8; UTS_LEN],
	pub version:	[u8; UTS_LEN],
	pub machine:	[u8; UTS_LEN],
	pub domainname:	[u8; UTS_LEN],
}
