// The record-based API below is the shared matching layer. The detection
// modules already use Version; the full record layer is consumed by the
// validation stage, so unused items are allowed here for now.
#![allow(dead_code)]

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

/// A distribution package version.
///
/// Debian and Ubuntu append a revision and an update marker to the upstream
/// version, for example `2.36-9+deb12u7` or `1:9.2p1-2+deb12u3`. Comparing the
/// upstream part alone cannot tell `deb12u2` from `deb12u7`, so the revision
/// and update number are kept as separate ordered fields.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct PackageVersion {
    pub upstream: Version,
    pub revision: u32,
    pub update: u32,
}

impl PackageVersion {
    pub fn parse(text: &str) -> Option<PackageVersion> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return None;
        }

        let mut upstream_text = trimmed;
        let mut revision_text = "";

        if let Some(position) = trimmed.find('-') {
            upstream_text = &trimmed[..position];
            revision_text = &trimmed[position + 1..];
        }

        let upstream = match Version::parse(upstream_text) {
            Some(upstream) => upstream,
            None => return None,
        };

        let revision = leading_number(revision_text).unwrap_or(0);
        let update = trailing_update(revision_text);

        return Some(PackageVersion {
            upstream,
            revision,
            update,
        });
    }

    pub fn display_full(self) -> String {
        if self.revision == 0 && self.update == 0 {
            return self.upstream.display_full();
        }
        return format!(
            "{}-{}+u{}",
            self.upstream.display_full(),
            self.revision,
            self.update
        );
    }
}

/// Extract the number after a `u` marker in a distribution revision.
///
/// `9+deb12u7` yields `7`, `2+deb12u3` yields `3`, and a revision without a
/// `u` marker yields `0`.
fn trailing_update(text: &str) -> u32 {
    let bytes = text.as_bytes();
    let mut index = 0usize;

    while index < bytes.len() {
        if bytes[index] == b'u' {
            let mut end = index + 1;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end > index + 1 {
                let number = &text[index + 1..end];
                if let Ok(value) = number.parse::<u32>() {
                    return value;
                }
            }
        }
        index += 1;
    }

    return 0;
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
        assert_eq!(older.revision, 9);
        assert_eq!(newer.update, 7);
    }

    #[test]
    fn package_version_orders_revisions() {
        let older = PackageVersion::parse("1.9.13p2-1").unwrap();
        let newer = PackageVersion::parse("1.9.13p2-2").unwrap();
        assert!(older < newer);
    }

    #[test]
    fn package_version_strips_epoch() {
        let version = PackageVersion::parse("1:9.2p1-2+deb12u3").unwrap();
        assert_eq!(version.upstream.major, 9);
        assert_eq!(version.upstream.minor, 2);
        assert_eq!(version.upstream.build, 1);
        assert_eq!(version.revision, 2);
        assert_eq!(version.update, 3);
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
