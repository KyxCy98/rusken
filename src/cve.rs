// The record-based API below is the shared matching layer. The detection
// modules already use Version; the full record layer is consumed by the
// validation stage, so unused items are allowed here for now.
#![allow(dead_code)]

use std::cmp::Ordering;
use std::fmt;

/// A comparable software version.
///
/// Rusken only needs ordered comparison, not full package-manager version
/// semantics. The parser therefore extracts up to four numeric components:
/// major, minor, patch, and build. The build component captures suffixes such
/// as `p5` in `1.9.15p5` and `56` in `6.8.0-56`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub build: u32,
}

impl Version {
    /// Build a version at compile time for static CVE range tables.
    pub const fn new(major: u32, minor: u32, patch: u32, build: u32) -> Version {
        return Version {
            major,
            minor,
            patch,
            build,
        };
    }

    pub fn parse(text: &str) -> Option<Version> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return None;
        }

        // Distribution versions may carry an epoch prefix such as `1:4.17.4`.
        // The epoch is a packaging revision, not part of the upstream version,
        // so strip it before comparing against upstream CVE ranges.
        let mut version_text = trimmed;
        if let Some(position) = trimmed.find(':') {
            let prefix = &trimmed[..position];
            if prefix.is_empty() == false && prefix.chars().all(|c| c.is_ascii_digit()) {
                version_text = &trimmed[position + 1..];
            }
        }

        let mut base = version_text;
        let mut build = 0u32;

        if let Some(position) = version_text.find('-') {
            base = &version_text[..position];
            let suffix = &version_text[position + 1..];
            build = leading_number(suffix).unwrap_or(0);
        }

        let mut parts = [0u32; 3];
        let mut index = 0usize;

        for piece in base.split('.') {
            if index >= parts.len() {
                break;
            }
            if let Some((number, suffix)) = split_numeric(piece) {
                parts[index] = number;
                if let Some(patch_suffix) = suffix.strip_prefix('p') {
                    if let Some(extra) = leading_number(patch_suffix) {
                        build = extra;
                    }
                }
            } else {
                return None;
            }
            index += 1;
        }

        if index == 0 {
            return None;
        }

        return Some(Version {
            major: parts[0],
            minor: parts[1],
            patch: parts[2],
            build,
        });
    }

    pub fn display(self) -> String {
        return format!("{}.{}.{}", self.major, self.minor, self.patch);
    }

    /// Render every component, including the build component when present.
    ///
    /// The build component is what distinguishes `1.9.5` from `1.9.5p2` and
    /// `6.8.0` from a distribution ABI such as `6.8.0-56`.
    pub fn display_full(self) -> String {
        if self.build == 0 {
            return self.display();
        }
        return format!(
            "{}.{}.{}.{}",
            self.major, self.minor, self.patch, self.build
        );
    }
}

impl fmt::Display for Version {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        return write!(
            formatter,
            "{}.{}.{}.{}",
            self.major, self.minor, self.patch, self.build
        );
    }
}

/// A distribution package version with full dpkg comparison semantics.
///
/// Debian and Ubuntu package versions have the form
/// `[epoch:]upstream[-revision]`, for example `2.36-9+deb12u7` or
/// `1:9.2p1-2+deb12u3`. dpkg compares the epoch first, then the upstream
/// version, then the revision. The upstream and revision strings are compared
/// with the dpkg character-weight algorithm, where `~` sorts before every
/// other character and digit runs are compared numerically.
///
/// The original strings are preserved instead of being normalised into a fixed
/// numeric tuple. Extracting only leading numbers cannot distinguish
/// `2.35-0ubuntu3.8` from `2.35-0ubuntu3.18`, cannot model epoch changes, and
/// silently discards non-numeric Debian revisions.
#[derive(Clone, Debug)]
pub struct PackageVersion {
    pub epoch: u64,
    pub upstream: String,
    pub revision: String,
    raw: String,
}

impl PackageVersion {
    /// Parse a native Debian/Ubuntu package version.
    ///
    /// Invalid epochs (non-numeric or overflowing), empty components, and
    /// characters that dpkg does not permit in a version are rejected rather
    /// than approximated.
    pub fn parse(text: &str) -> Option<PackageVersion> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return None;
        }
        if trimmed
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
        {
            return None;
        }

        let (epoch, remainder) = match trimmed.find(':') {
            Some(position) => {
                let prefix = &trimmed[..position];
                if prefix.is_empty()
                    || prefix.chars().all(|character| character.is_ascii_digit()) == false
                {
                    return None;
                }
                let epoch = match prefix.parse::<u64>() {
                    Ok(value) => value,
                    Err(_) => return None,
                };
                (epoch, &trimmed[position + 1..])
            }
            None => (0u64, trimmed),
        };

        let (upstream, revision) = match remainder.rfind('-') {
            Some(position) => {
                let upstream = &remainder[..position];
                let revision = &remainder[position + 1..];
                if upstream.is_empty() || revision.is_empty() {
                    return None;
                }
                (upstream, revision)
            }
            None => (remainder, ""),
        };

        if upstream.is_empty() {
            return None;
        }
        if upstream
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || ".+-~".contains(character))
            == false
        {
            return None;
        }
        if revision
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || ".+~".contains(character))
            == false
        {
            return None;
        }

        return Some(PackageVersion {
            epoch,
            upstream: upstream.to_string(),
            revision: revision.to_string(),
            raw: trimmed.to_string(),
        });
    }

    /// The original native package version, unchanged.
    pub fn display_full(&self) -> String {
        return self.raw.clone();
    }

    pub fn raw(&self) -> &str {
        return &self.raw;
    }

    /// Upstream component without the epoch or distribution revision.
    ///
    /// This is the only component that may be compared against an upstream
    /// CVE range; the package revision is compared only against a vendor
    /// advisory fixed version.
    pub fn upstream_text(&self) -> &str {
        return &self.upstream;
    }
}

impl PartialEq for PackageVersion {
    fn eq(&self, other: &Self) -> bool {
        return compare_package_versions(self, other) == Ordering::Equal;
    }
}

impl Eq for PackageVersion {}

impl PartialOrd for PackageVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        return Some(self.cmp(other));
    }
}

impl Ord for PackageVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        return compare_package_versions(self, other);
    }
}

fn compare_package_versions(left: &PackageVersion, right: &PackageVersion) -> Ordering {
    let epoch = left.epoch.cmp(&right.epoch);
    if epoch != Ordering::Equal {
        return epoch;
    }

    let upstream = verrevcmp(left.upstream.as_bytes(), right.upstream.as_bytes());
    if upstream != Ordering::Equal {
        return upstream;
    }

    return verrevcmp(left.revision.as_bytes(), right.revision.as_bytes());
}

/// Character weight used by dpkg's `verrevcmp`.
///
/// Tilde is lower than the empty string, letters compare by their byte value,
/// and every other non-digit sorts above letters.
fn dpkg_order(byte: u8) -> i32 {
    if byte.is_ascii_digit() {
        return 0;
    }
    if byte == b'~' {
        return -1;
    }
    if byte.is_ascii_alphabetic() {
        return byte as i32;
    }
    return byte as i32 + 256;
}

/// Compare two version components exactly as dpkg's `verrevcmp` does.
fn verrevcmp(left: &[u8], right: &[u8]) -> Ordering {
    let mut left_index = 0usize;
    let mut right_index = 0usize;

    while left_index < left.len() || right_index < right.len() {
        while (left_index < left.len() && left[left_index].is_ascii_digit() == false)
            || (right_index < right.len() && right[right_index].is_ascii_digit() == false)
        {
            let left_order =
                if left_index < left.len() && left[left_index].is_ascii_digit() == false {
                    dpkg_order(left[left_index])
                } else {
                    0
                };
            let right_order =
                if right_index < right.len() && right[right_index].is_ascii_digit() == false {
                    dpkg_order(right[right_index])
                } else {
                    0
                };

            if left_order != right_order {
                return left_order.cmp(&right_order);
            }

            if left_index < left.len() && left[left_index].is_ascii_digit() == false {
                left_index += 1;
            }
            if right_index < right.len() && right[right_index].is_ascii_digit() == false {
                right_index += 1;
            }
        }

        while left_index < left.len() && left[left_index] == b'0' {
            left_index += 1;
        }
        while right_index < right.len() && right[right_index] == b'0' {
            right_index += 1;
        }

        let left_start = left_index;
        while left_index < left.len() && left[left_index].is_ascii_digit() {
            left_index += 1;
        }
        let right_start = right_index;
        while right_index < right.len() && right[right_index].is_ascii_digit() {
            right_index += 1;
        }

        let left_length = left_index - left_start;
        let right_length = right_index - right_start;
        if left_length != right_length {
            return left_length.cmp(&right_length);
        }

        let digits = left[left_start..left_index].cmp(&right[right_start..right_index]);
        if digits != Ordering::Equal {
            return digits;
        }
    }

    return Ordering::Equal;
}

/// A half-open affected range: introduced <= version < fixed.
#[derive(Clone, Copy, Debug)]
pub struct VersionRange {
    pub introduced: Version,
    pub fixed: Version,
}

impl VersionRange {
    pub fn contains(&self, version: Version) -> bool {
        if version < self.introduced {
            return false;
        }
        if version >= self.fixed {
            return false;
        }
        return true;
    }

    pub fn label(&self) -> String {
        return format!(
            "[{}, {})",
            self.introduced.display_full(),
            self.fixed.display_full()
        );
    }
}

/// Build a half-open range at compile time for static CVE tables.
pub const fn range(introduced: Version, fixed: Version) -> VersionRange {
    return VersionRange { introduced, fixed };
}

/// The result of matching one component version against one CVE record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MatchResult {
    NotAffected,
    Affected,
    Unknown,
}

impl MatchResult {
    pub fn label(self) -> &'static str {
        match self {
            MatchResult::NotAffected => "not-affected",
            MatchResult::Affected => "affected",
            MatchResult::Unknown => "unknown",
        }
    }
}

/// A single CVE record used by the shared matching engine.
///
/// This is deliberately data-only. Exploitability validation is a separate
/// stage and must never be inferred from a version match alone.
pub struct CveRecord<'a> {
    pub id: &'static str,
    pub component: &'static str,
    pub description: &'static str,
    pub ranges: &'a [VersionRange],
    pub reference: &'static str,
}

/// Evaluate a version against a record without performing any exploitation.
pub fn evaluate(record: &CveRecord<'_>, version: Version) -> MatchResult {
    if record.ranges.is_empty() {
        return MatchResult::Unknown;
    }

    for range in record.ranges {
        if range.contains(version) {
            return MatchResult::Affected;
        }
    }

    return MatchResult::NotAffected;
}

/// Return every record for the component that affects the given version.
pub fn find_affected<'a, 'b>(
    records: &'a [CveRecord<'b>],
    component: &str,
    version: Version,
) -> Vec<&'a CveRecord<'b>> {
    let mut matches = Vec::new();
    for record in records {
        if record.component != component {
            continue;
        }
        if evaluate(record, version) == MatchResult::Affected {
            matches.push(record);
        }
    }
    return matches;
}

fn split_numeric(piece: &str) -> Option<(u32, &str)> {
    let mut end = 0usize;
    for character in piece.chars() {
        if character.is_ascii_digit() {
            end += character.len_utf8();
            continue;
        }
        break;
    }

    if end == 0 {
        return None;
    }

    let number = piece[..end].parse::<u32>().ok()?;
    let suffix = &piece[end..];
    return Some((number, suffix));
}

fn leading_number(text: &str) -> Option<u32> {
    let mut end = 0usize;
    for character in text.chars() {
        if character.is_ascii_digit() {
            end += character.len_utf8();
            continue;
        }
        break;
    }

    if end == 0 {
        return None;
    }

    return text[..end].parse::<u32>().ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_plain_version() {
        let version = Version::parse("1.8.28").unwrap();
        assert_eq!(version.major, 1);
        assert_eq!(version.minor, 8);
        assert_eq!(version.patch, 28);
        assert_eq!(version.build, 0);
    }

    #[test]
    fn parse_patch_suffix() {
        let version = Version::parse("1.9.15p5").unwrap();
        assert_eq!(version.major, 1);
        assert_eq!(version.minor, 9);
        assert_eq!(version.patch, 15);
        assert_eq!(version.build, 5);
    }

    #[test]
    fn parse_kernel_release() {
        let version = Version::parse("6.8.0-56-generic").unwrap();
        assert_eq!(version.major, 6);
        assert_eq!(version.minor, 8);
        assert_eq!(version.patch, 0);
        assert_eq!(version.build, 56);
    }

    #[test]
    fn parse_epoch_prefix_is_stripped() {
        let version = Version::parse("1:4.17.4-2").unwrap();
        assert_eq!(version.major, 4);
        assert_eq!(version.minor, 17);
        assert_eq!(version.patch, 4);
        assert_eq!(version.build, 2);
    }

    #[test]
    fn invalid_version_is_rejected() {
        assert_eq!(Version::parse("garbage"), None);
        assert_eq!(Version::parse(""), None);
    }

    #[test]
    fn version_ordering_includes_build() {
        let older = Version::parse("1.9.5p2").unwrap();
        let newer = Version::parse("1.9.15p5").unwrap();
        assert!(older < newer);
    }

    #[test]
    fn package_version_orders_debian_updates() {
        let older = PackageVersion::parse("2.36-9+deb12u2").unwrap();
        let newer = PackageVersion::parse("2.36-9+deb12u7").unwrap();
        assert!(older < newer);
        assert_eq!(older.upstream, "2.36");
        assert_eq!(older.revision, "9+deb12u2");
        assert_eq!(newer.revision, "9+deb12u7");
    }

    #[test]
    fn package_version_orders_revisions() {
        let older = PackageVersion::parse("1.9.13p2-1").unwrap();
        let newer = PackageVersion::parse("1.9.13p2-2").unwrap();
        assert!(older < newer);
    }

    #[test]
    fn package_version_retains_epoch_upstream_and_revision() {
        let version = PackageVersion::parse("1:9.2p1-2+deb12u3").unwrap();
        assert_eq!(version.epoch, 1);
        assert_eq!(version.upstream, "9.2p1");
        assert_eq!(version.revision, "2+deb12u3");
        assert_eq!(version.display_full(), "1:9.2p1-2+deb12u3");
    }

    #[test]
    fn ubuntu_update_suffix_orders_numerically() {
        // Required audit case: 3.18 must be newer than 3.8. A leading-number
        // parser treats both as revision 0 and wrongly declares them equal.
        let installed = PackageVersion::parse("2.35-0ubuntu3.18").unwrap();
        let fixed = PackageVersion::parse("2.35-0ubuntu3.8").unwrap();
        assert!(installed > fixed);
        assert_eq!(installed.display_full(), "2.35-0ubuntu3.18");
        assert_eq!(fixed.display_full(), "2.35-0ubuntu3.8");
    }

    #[test]
    fn openssh_epoch_and_revision_are_preserved() {
        let installed = PackageVersion::parse("1:8.9p1-3ubuntu0.18").unwrap();
        let older = PackageVersion::parse("1:8.9p1-3ubuntu0.9").unwrap();
        assert_eq!(installed.epoch, 1);
        assert_eq!(installed.upstream, "8.9p1");
        assert_eq!(installed.revision, "3ubuntu0.18");
        assert_eq!(installed.upstream_text(), "8.9p1");
        assert!(installed > older);
    }

    #[test]
    fn epoch_is_compared_before_upstream() {
        let lower_epoch = PackageVersion::parse("9.0-1").unwrap();
        let higher_epoch = PackageVersion::parse("1:1.0-1").unwrap();
        assert!(higher_epoch > lower_epoch);
        assert_eq!(higher_epoch.epoch, 1);
        assert_eq!(lower_epoch.epoch, 0);
    }

    #[test]
    fn tilde_sorts_before_plain_version() {
        let prerelease = PackageVersion::parse("1.0~rc1-1").unwrap();
        let release = PackageVersion::parse("1.0-1").unwrap();
        assert!(prerelease < release);

        let earlier_tilde = PackageVersion::parse("1.0~~-1").unwrap();
        let later_tilde = PackageVersion::parse("1.0~-1").unwrap();
        assert!(earlier_tilde < later_tilde);
    }

    #[test]
    fn identical_package_versions_compare_equal() {
        let first = PackageVersion::parse("2.35-0ubuntu3.18").unwrap();
        let second = PackageVersion::parse("2.35-0ubuntu3.18").unwrap();
        assert_eq!(first, second);
        assert_eq!(first.cmp(&second), Ordering::Equal);
    }

    #[test]
    fn package_version_before_and_after_fixed() {
        let fixed = PackageVersion::parse("2.35-0ubuntu3.8").unwrap();
        let before = PackageVersion::parse("2.35-0ubuntu3.7").unwrap();
        let after = PackageVersion::parse("2.35-0ubuntu3.9").unwrap();
        assert!(before < fixed);
        assert!(after > fixed);

        // Required acceptance case: numeric extraction would compare `3.18`
        // as less than `3.8`, while dpkg compares the digit runs numerically.
        let installed = PackageVersion::parse("2.35-0ubuntu3.18").unwrap();
        assert!(installed > fixed);
        assert_eq!(installed.upstream, "2.35");
        assert_eq!(installed.revision, "0ubuntu3.18");
    }

    #[test]
    fn comparator_matches_system_dpkg_for_curated_versions() {
        // Differential check against the real dpkg implementation. The test is
        // skipped on hosts without dpkg, but on Debian/Ubuntu it validates the
        // epoch, tilde, digit-run, and Ubuntu/Debian revision behaviour.
        let available = std::process::Command::new("dpkg")
            .arg("--version")
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false);
        if available == false {
            return;
        }

        let pairs = [
            ("1.0~rc1-1", "1.0-1"),
            ("1.0~~-1", "1.0~-1"),
            ("2.35-0ubuntu3.18", "2.35-0ubuntu3.8"),
            ("2.35-0ubuntu3.7", "2.35-0ubuntu3.8"),
            ("1:8.9p1-3ubuntu0.18", "1:8.9p1-3ubuntu0.10"),
            ("2.36-9+deb12u2", "2.36-9+deb12u7"),
            ("2.36-9+deb12u10", "2.36-9+deb12u7"),
            ("1.9.13p2-1", "1.9.13p2-2"),
            ("1.0-1ubuntu1", "1.0-1ubuntu2"),
            ("1.0-1~bpo1", "1.0-1"),
            ("0:1.0-1", "1.0-1"),
            ("1.0a-1", "1.0-1"),
            ("1.0+deb12u1-1", "1.0-1"),
        ];

        for (left_text, right_text) in pairs {
            let left = PackageVersion::parse(left_text)
                .unwrap_or_else(|| panic!("cannot parse {left_text}"));
            let right = PackageVersion::parse(right_text)
                .unwrap_or_else(|| panic!("cannot parse {right_text}"));

            let dpkg_order = dpkg_compare(left_text, right_text)
                .unwrap_or_else(|| panic!("dpkg could not compare {left_text} and {right_text}"));
            assert_eq!(
                left.cmp(&right),
                dpkg_order,
                "comparator disagrees with dpkg for {left_text} vs {right_text}"
            );
        }
    }

    fn dpkg_compare(left: &str, right: &str) -> Option<Ordering> {
        for (operator, ordering) in [
            ("lt", Ordering::Less),
            ("eq", Ordering::Equal),
            ("gt", Ordering::Greater),
        ] {
            let status = std::process::Command::new("dpkg")
                .args(["--compare-versions", left, operator, right])
                .status()
                .ok()?;
            if status.success() {
                return Some(ordering);
            }
        }
        return None;
    }

    #[test]
    fn invalid_package_versions_are_rejected() {
        assert_eq!(PackageVersion::parse(""), None);
        assert_eq!(PackageVersion::parse("   "), None);
        assert_eq!(PackageVersion::parse("1.0-"), None);
        assert_eq!(PackageVersion::parse("-1"), None);
        assert_eq!(PackageVersion::parse("1.0 1"), None);
        assert_eq!(PackageVersion::parse("x:1.0-1"), None);
        assert_eq!(PackageVersion::parse(":1.0-1"), None);
        assert_eq!(PackageVersion::parse("1.0-1:2"), None);
        assert_eq!(PackageVersion::parse("1:2:3.0-1"), None);
    }

    #[test]
    fn overflowing_epoch_and_components_are_rejected() {
        assert_eq!(PackageVersion::parse("18446744073709551616:1.0-1"), None);
        assert_eq!(Version::parse("1.4294967296.0"), None);
    }

    #[test]
    fn range_is_half_open() {
        let range = VersionRange {
            introduced: Version::parse("1.0.0").unwrap(),
            fixed: Version::parse("1.2.0").unwrap(),
        };
        assert_eq!(range.contains(Version::parse("0.9.9").unwrap()), false);
        assert_eq!(range.contains(Version::parse("1.0.0").unwrap()), true);
        assert_eq!(range.contains(Version::parse("1.1.9").unwrap()), true);
        assert_eq!(range.contains(Version::parse("1.2.0").unwrap()), false);
    }

    #[test]
    fn evaluate_affected_record() {
        let record = CveRecord {
            id: "TEST-1",
            component: "demo",
            description: "demo",
            ranges: &[VersionRange {
                introduced: Version::parse("1.0.0").unwrap(),
                fixed: Version::parse("2.0.0").unwrap(),
            }],
            reference: "local",
        };
        assert_eq!(
            evaluate(&record, Version::parse("1.5.0").unwrap()),
            MatchResult::Affected
        );
        assert_eq!(
            evaluate(&record, Version::parse("2.0.0").unwrap()),
            MatchResult::NotAffected
        );
        assert_eq!(
            evaluate(&record, Version::parse("0.9.0").unwrap()),
            MatchResult::NotAffected
        );
    }

    #[test]
    fn empty_record_is_unknown() {
        let record = CveRecord {
            id: "TEST-2",
            component: "demo",
            description: "demo",
            ranges: &[],
            reference: "local",
        };
        assert_eq!(
            evaluate(&record, Version::parse("1.0.0").unwrap()),
            MatchResult::Unknown
        );
    }
}
