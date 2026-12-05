use std::arch::asm;

const UTS_LEN: usize = 65;

#[repr(C)]
pub struct Utsname {
	pub sysname:	[u8; UTS_LEN],
	pub nodename:	[u8; UTS_LEN],
	pub release:	[u8; UTS_LEN],
	pub version:	[u8; UTS_LEN],
	pub machine:	[u8; UTS_LEN],
	pub domainname:	[u8; UTS_LEN],
}

#[cfg(target_arch = "x86_64")]
pub fn uname() -> std::io::Result<Utsname> {
	let mut buf: Utsname = unsafe {
		std::mem::zeroed()
	};
	let ret: isize;
	unsafe {
		asm!(
			"syscall",
			inlateout("rax") 63isize => ret,
			in("rdi") &mut buf as *mut Utsname as usize,
			lateout("rcx") _, lateout("r11") _,
			options(nostack)
		);
	}
	if ret != 0 {
		return Err(
			std::io::Error::from_raw_os_error(-ret as i32)
		);
	}
	Ok(buf)
}

#[cfg(target_arch = "aarch64")]
pub fn uname() -> std::io::Result<Utsname> {
	let mut buf: Utsname = unsafe {
		std::mem::zeroed()
	};
	let ret: isize;
	unsafe {
		asm!(
			"svc 0",
			inlateout("x8") 160isize => _,
			inlateout(x0) &mut buf as *mut Utsname as usize => ret,
			options(nostack)
		);
	}
	if ret != 0 {
		return Err(
			std::io::Error::from_raw_os_error(-ret as i32)
		);
	}
	Ok(buf)
}

pub fn to_str(bytes: &[u8]) -> &str {
	let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
	std::str::from_utf8(&bytes[..end]).unwrap_or("<invalid>")
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── to_str: pure helper ─────────────────────────────────
    #[test]
    fn to_str_stops_at_nul() {
        let mut buf = [b'a'; UTS_LEN];
        buf[5] = 0;
        assert_eq!(to_str(&buf), "aaaaa");
    }

    #[test]
    fn to_str_full_when_no_nul() {
        let buf = [b'x'; UTS_LEN];
        assert_eq!(to_str(&buf).len(), UTS_LEN);
    }

    #[test]
    fn to_str_empty_string() {
        let buf = [0u8; UTS_LEN];
        assert_eq!(to_str(&buf), "");
    }

    #[test]
    fn to_str_invalid_utf8() {
        let mut buf = [0xFFu8; UTS_LEN];
        buf[3] = 0;
        assert_eq!(to_str(&buf), "<invalid>");
    }

    // ── syscall check ───────────────────────────────────────
    #[test]
    fn uname_succeeds() {
        assert!(uname().is_ok(), "syscall uname gagal");
    }

    #[test]
    fn uname_sysname_is_linux() {
        let u = uname().unwrap();
        assert_eq!(to_str(&u.sysname), "Linux");
    }

    #[test]
    fn uname_release_looks_like_version() {
        let u = uname().unwrap();
        let rel = to_str(&u.release);
        assert!(!rel.is_empty(), "release kosong");
        assert!(
            rel.chars().next().unwrap().is_ascii_digit(),
            "release tidak diawali digit: {rel}"
        );
        assert!(rel.contains('.'), "release tanpa titik: {rel}");
    }

    #[test]
    fn uname_version_and_machine_nonempty() {
        let u = uname().unwrap();
        assert!(!to_str(&u.version).is_empty());
        assert!(!to_str(&u.machine).is_empty());
    }
}
