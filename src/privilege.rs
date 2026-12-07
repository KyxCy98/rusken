use std::fs;

/// Execution privilege context.
///
/// Rusken uses one shared scanning engine for root and non-root execution.
/// The privilege context only controls which inspection targets are expected
/// to be readable; it never changes detection standards or report format.
#[derive(Clone, Copy, Debug)]
pub struct Privilege {
    pub real_uid: u32,
    pub effective_uid: u32,
    pub real_gid: u32,
    pub effective_gid: u32,
    /// False when /proc/self/status could not be parsed. Unknown identity must
    /// never be represented as UID 0 or silently treated as root.
    pub identity_available: bool,
}

impl Privilege {
    pub fn current() -> Privilege {
        match read_identity() {
            Some(identity) => identity,
            None => Privilege {
                real_uid: u32::MAX,
                effective_uid: u32::MAX,
                real_gid: u32::MAX,
                effective_gid: u32::MAX,
                identity_available: false,
            },
        }
    }

    pub fn is_root(&self) -> bool {
        return self.identity_available && self.effective_uid == 0;
    }

    pub fn label(&self) -> &'static str {
        if self.identity_available == false {
            return "unknown";
        }
        if self.is_root() {
            return "root";
        }
        return "non-root";
    }

    pub fn describe(&self) -> String {
        if self.identity_available == false {
            return String::from("uid/gid identity unavailable (privilege unknown)");
        }

        return format!(
            "ruid={} euid={} rgid={} egid={} ({})",
            self.real_uid,
            self.effective_uid,
            self.real_gid,
            self.effective_gid,
            self.label()
        );
    }
}

/// Read the real and effective identity from /proc/self/status.
///
/// The `Uid:` and `Gid:` lines contain four values each:
/// real, effective, saved set, and filesystem identity.
fn read_identity() -> Option<Privilege> {
    let text = fs::read_to_string("/proc/self/status").ok()?;
    let mut real_uid = None;
    let mut effective_uid = None;
    let mut real_gid = None;
    let mut effective_gid = None;

    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let values: Vec<&str> = rest.split_whitespace().collect();
            if values.len() < 2 {
                continue;
            }
            real_uid = values[0].parse::<u32>().ok();
            effective_uid = values[1].parse::<u32>().ok();
            continue;
        }

        if let Some(rest) = line.strip_prefix("Gid:") {
            let values: Vec<&str> = rest.split_whitespace().collect();
            if values.len() < 2 {
                continue;
            }
            real_gid = values[0].parse::<u32>().ok();
            effective_gid = values[1].parse::<u32>().ok();
            continue;
        }
    }

    let real_uid = real_uid?;
    let effective_uid = effective_uid?;
    let real_gid = real_gid?;
    let effective_gid = effective_gid?;

    return Some(Privilege {
        real_uid,
        effective_uid,
        real_gid,
        effective_gid,
        identity_available: true,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_privilege_is_readable() {
        let privilege = Privilege::current();
        let description = privilege.describe();
        assert!(description.contains("euid="));
    }

    #[test]
    fn root_detection_uses_effective_uid() {
        let privilege = Privilege {
            real_uid: 1000,
            effective_uid: 0,
            real_gid: 1000,
            effective_gid: 0,
            identity_available: true,
        };
        assert_eq!(privilege.is_root(), true);
        assert_eq!(privilege.label(), "root");
    }

    #[test]
    fn unavailable_identity_is_not_misclassified_as_root() {
        let privilege = Privilege {
            real_uid: u32::MAX,
            effective_uid: u32::MAX,
            real_gid: u32::MAX,
            effective_gid: u32::MAX,
            identity_available: false,
        };
        assert_eq!(privilege.is_root(), false);
        assert_eq!(privilege.label(), "unknown");
        assert!(privilege.describe().contains("privilege unknown"));
    }

    #[test]
    fn non_root_label_is_explicit() {
        let privilege = Privilege {
            real_uid: 1000,
            effective_uid: 1000,
            real_gid: 1000,
            effective_gid: 1000,
            identity_available: true,
        };
        assert_eq!(privilege.is_root(), false);
        assert_eq!(privilege.label(), "non-root");
    }
}
