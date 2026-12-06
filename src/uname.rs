use std::io;

/// Length of every field in the Linux `struct utsname` buffer, including the
/// trailing NUL byte.
pub const UTS_LEN: usize = 65;

#[repr(C)]
pub struct Utsname {
    pub sysname: [u8; UTS_LEN],
    pub nodename: [u8; UTS_LEN],
    pub release: [u8; UTS_LEN],
    pub version: [u8; UTS_LEN],
    pub machine: [u8; UTS_LEN],
    pub domainname: [u8; UTS_LEN],
}

impl Utsname {
    pub fn empty() -> Utsname {
        return Utsname {
            sysname: [0u8; UTS_LEN],
            nodename: [0u8; UTS_LEN],
            release: [0u8; UTS_LEN],
            version: [0u8; UTS_LEN],
            machine: [0u8; UTS_LEN],
            domainname: [0u8; UTS_LEN],
        };
    }
}

/// Invoke the kernel `uname` syscall on x86_64.
///
/// Safety: the buffer is zero-initialised, fully owned by this function, and
/// large enough for the kernel structure. The pointer is valid for the whole
/// syscall and the kernel only writes into it.
#[cfg(target_arch = "x86_64")]
pub fn uname() -> io::Result<Utsname> {
    let mut buffer = Utsname::empty();
    let result: isize;

    unsafe {
        std::arch::asm!(
            "syscall",
            inlateout("rax") 63isize => result,
            in("rdi") &mut buffer as *mut Utsname as usize,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }

    if result != 0 {
        return Err(io::Error::from_raw_os_error(-result as i32));
    }

    return Ok(buffer);
}

/// Invoke the kernel `uname` syscall on aarch64.
///
/// Safety: the same invariants as the x86_64 implementation apply. The syscall
/// number is passed in x8 and the buffer pointer in x0.
#[cfg(target_arch = "aarch64")]
pub fn uname() -> io::Result<Utsname> {
    let mut buffer = Utsname::empty();
    let result: usize;

    unsafe {
        std::arch::asm!(
            "svc 0",
            in("x8") 160usize,
            inlateout("x0") &mut buffer as *mut Utsname as usize => result,
            options(nostack),
        );
    }

    if result != 0 {
        let error = -(result as isize) as i32;
        return Err(io::Error::from_raw_os_error(error));
    }

    return Ok(buffer);
}

/// Portable fallback for architectures without an inline syscall binding.
///
/// The same information is available through /proc, so the rest of the program
/// keeps working without architecture-specific unsafe code.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn uname() -> io::Result<Utsname> {
    let mut buffer = Utsname::empty();

    copy_text(&mut buffer.sysname, &read_proc("ostype")?);
    copy_text(&mut buffer.release, &read_proc("osrelease")?);
    copy_text(&mut buffer.version, &read_proc("version")?);
    copy_text(&mut buffer.nodename, &read_proc("hostname")?);
    copy_text(&mut buffer.domainname, &read_proc("domainname")?);
    copy_text(&mut buffer.machine, std::env::consts::ARCH);

    return Ok(buffer);
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn read_proc(name: &str) -> io::Result<String> {
    let path = format!("/proc/sys/kernel/{name}");
    let text = std::fs::read_to_string(path)?;
    return Ok(text.trim().to_string());
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn copy_text(field: &mut [u8; UTS_LEN], text: &str) {
    let bytes = text.as_bytes();
    let limit = field.len() - 1;
    let count = if bytes.len() < limit {
        bytes.len()
    } else {
        limit
    };

    let mut index = 0usize;
    while index < count {
        field[index] = bytes[index];
        index += 1;
    }
    field[count] = 0;
}

/// Convert a NUL-terminated byte field into a string.
pub fn to_str(bytes: &[u8]) -> &str {
    let mut end = bytes.len();

    for (index, value) in bytes.iter().enumerate() {
        if *value == 0 {
            end = index;
            break;
        }
    }

    match std::str::from_utf8(&bytes[..end]) {
        Ok(text) => return text,
        Err(_) => return "<invalid>",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_str_stops_at_nul() {
        let mut buffer = [b'a'; UTS_LEN];
        buffer[5] = 0;
        assert_eq!(to_str(&buffer), "aaaaa");
    }

    #[test]
    fn to_str_uses_full_buffer_without_nul() {
        let buffer = [b'x'; UTS_LEN];
        assert_eq!(to_str(&buffer).len(), UTS_LEN);
    }

    #[test]
    fn to_str_empty_buffer() {
        let buffer = [0u8; UTS_LEN];
        assert_eq!(to_str(&buffer), "");
    }

    #[test]
    fn to_str_rejects_invalid_utf8() {
        let mut buffer = [0xFFu8; UTS_LEN];
        buffer[3] = 0;
        assert_eq!(to_str(&buffer), "<invalid>");
    }

    #[test]
    fn uname_succeeds() {
        assert!(uname().is_ok());
    }

    #[test]
    fn uname_reports_linux() {
        let info = uname().unwrap();
        assert_eq!(to_str(&info.sysname), "Linux");
    }

    #[test]
    fn uname_release_starts_with_digit() {
        let info = uname().unwrap();
        let release = to_str(&info.release);
        assert_eq!(release.is_empty(), false);
        let first = release.chars().next().unwrap();
        assert!(first.is_ascii_digit());
    }

    #[test]
    fn uname_machine_is_non_empty() {
        let info = uname().unwrap();
        assert_eq!(to_str(&info.machine).is_empty(), false);
    }
}
