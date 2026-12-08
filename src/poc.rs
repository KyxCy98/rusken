//! Non-exploitative proof-of-reachability probes.
//!
//! A PoC in Rusken never attempts privilege escalation, never writes to the
//! system, and never runs a malicious payload. It performs the smallest safe
//! operation that proves the vulnerable code path can be reached by the current
//! user, or proves that the surface is blocked. The result is used only as
//! validation evidence; it is not an exploit.
//!
//! Two active probes are implemented:
//!
//! - creating a throwaway unprivileged user namespace with `unshare`,
//! - opening a device node read-only.
//!
//! Every other surface is inspected passively and reported as `NotApplicable`
//! so the report never implies an exploit was attempted.

use std::fs::OpenOptions;
use std::io::ErrorKind;
use std::process::Command;

/// The outcome of a safe reachability proof.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PocState {
    Reachable,
    Blocked,
    Unavailable,
    NotApplicable,
}

impl PocState {
    pub fn label(self) -> &'static str {
        match self {
            PocState::Reachable => "poc-reachable",
            PocState::Blocked => "poc-blocked",
            PocState::Unavailable => "poc-unavailable",
            PocState::NotApplicable => "poc-not-applicable",
        }
    }

    /// Convenience predicate retained for callers that consume a `PocState`
    /// directly. The validation layer deliberately does not treat this as
    /// exploitability evidence.
    #[allow(dead_code)]
    pub fn is_reachable(self) -> bool {
        return self == PocState::Reachable;
    }
}

/// A PoC result with a human-readable explanation.
pub struct PocOutcome {
    pub state: PocState,
    pub detail: String,
}

impl PocOutcome {
    pub fn new(state: PocState, detail: impl Into<String>) -> PocOutcome {
        return PocOutcome {
            state,
            detail: detail.into(),
        };
    }
}

/// Prove that an unprivileged user namespace can be created.
///
/// The command runs `true` inside a disposable namespace and exits. It does not
/// escalate privileges on the host and does not leave state behind.
pub fn userns() -> PocOutcome {
    let output = match Command::new("unshare")
        .args(["--user", "--map-root-user", "true"])
        .env("LC_ALL", "C")
        .output()
    {
        Ok(output) => output,
        Err(error) => {
            return match error.kind() {
                ErrorKind::NotFound => PocOutcome::new(
                    PocState::Unavailable,
                    "unshare utility is not installed",
                ),
                ErrorKind::PermissionDenied => PocOutcome::new(
                    PocState::Unavailable,
                    "executing unshare was denied before the namespace operation could be tested",
                ),
                _ => PocOutcome::new(
                    PocState::Unavailable,
                    format!("unshare probe failed: {error}"),
                ),
            };
        }
    };

    if output.status.success() {
        return PocOutcome::new(
            PocState::Reachable,
            "unprivileged user namespace creation succeeded",
        );
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    let message = stderr.trim();

    if message.is_empty() {
        return PocOutcome::new(
            PocState::Blocked,
            "unprivileged user namespace creation was refused",
        );
    }

    return PocOutcome::new(
        PocState::Blocked,
        format!("unprivileged user namespace creation was refused: {message}"),
    );
}

/// Prove that a device node can be opened read-only by the current user.
pub fn device_read(path: &str) -> PocOutcome {
    match OpenOptions::new().read(true).open(path) {
        Ok(_handle) => {
            return PocOutcome::new(
                PocState::Reachable,
                format!("{path} opened read-only"),
            );
        }
        Err(error) => {
            return match error.kind() {
                ErrorKind::NotFound => {
                    PocOutcome::new(PocState::Unavailable, format!("{path} is absent"))
                }
                ErrorKind::PermissionDenied => PocOutcome::new(
                    PocState::Blocked,
                    format!("{path} cannot be opened read-only"),
                ),
                _ => PocOutcome::new(
                    PocState::Unavailable,
                    format!("{path} open probe failed: {error}"),
                ),
            };
        }
    }
}

/// Mark a surface as passively inspected.
///
/// The message explains why no active PoC was run so the report stays honest.
pub fn passive(reason: &str) -> PocOutcome {
    return PocOutcome::new(PocState::NotApplicable, reason.to_string());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passive_is_not_applicable() {
        let outcome = passive("read-only inspection");
        assert_eq!(outcome.state, PocState::NotApplicable);
        assert_eq!(outcome.state.label(), "poc-not-applicable");
    }

    #[test]
    fn absent_device_is_unavailable() {
        let outcome = device_read("/dev/rusken-not-a-real-device");
        assert_eq!(outcome.state, PocState::Unavailable);
    }

    #[test]
    fn userns_probe_does_not_panic() {
        let outcome = userns();
        match outcome.state {
            PocState::Reachable => {}
            PocState::Blocked => {}
            PocState::Unavailable => {}
            PocState::NotApplicable => panic!("userns probe must be active"),
        }
    }
}
