use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::engine::{Check, ScanContext};
use crate::logger;
use crate::report::{Report, Severity};

/// Static, read-only auditing of cron configuration and scheduled targets.
///
/// The module never modifies scheduled objects and never attempts to trigger a
/// privilege escalation. Static findings are capped at HIGH severity because
/// exploitability has not been demonstrated by execution.
pub struct CronJobCheck;

impl Check for CronJobCheck {
    fn name(&self) -> &'static str {
        return "cronjob";
    }

    fn run(&self, context: &ScanContext, report: &mut Report) {
        run(context, report);
    }
}

const DEFAULT_PATH: &str = "/usr/bin:/bin";

const LOCATIONS: &[CronLocation] = &[
    CronLocation {
        path: "/etc/crontab",
        kind: LocationKind::SystemCrontab,
    },
    CronLocation {
        path: "/etc/cron.d",
        kind: LocationKind::SystemDirectory,
    },
    CronLocation {
        path: "/etc/cron.hourly",
        kind: LocationKind::PeriodicDirectory("hourly"),
    },
    CronLocation {
        path: "/etc/cron.daily",
        kind: LocationKind::PeriodicDirectory("daily"),
    },
    CronLocation {
        path: "/etc/cron.weekly",
        kind: LocationKind::PeriodicDirectory("weekly"),
    },
    CronLocation {
        path: "/etc/cron.monthly",
        kind: LocationKind::PeriodicDirectory("monthly"),
    },
    CronLocation {
        path: "/etc/anacrontab",
        kind: LocationKind::Anacrontab,
    },
    CronLocation {
        path: "/var/spool/cron",
        kind: LocationKind::UserDirectory,
    },
    CronLocation {
        path: "/var/spool/cron/crontabs",
        kind: LocationKind::UserDirectory,
    },
    CronLocation {
        path: "/etc/cron.allow",
        kind: LocationKind::AccessFile,
    },
    CronLocation {
        path: "/etc/cron.deny",
        kind: LocationKind::AccessFile,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocationKind {
    SystemCrontab,
    SystemDirectory,
    PeriodicDirectory(&'static str),
    Anacrontab,
    UserDirectory,
    AccessFile,
}

struct CronLocation {
    path: &'static str,
    kind: LocationKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CrontabFormat {
    System,
    User,
    Anacron,
}

#[derive(Debug, Clone, PartialEq)]
struct CronEntry {
    schedule: String,
    user: Option<String>,
    command: String,
    raw: String,
}

#[derive(Debug, Clone, PartialEq)]
enum ParsedLine {
    Blank,
    Comment,
    Env { name: String, value: String },
    Entry(CronEntry),
    Malformed { reason: String, line: String },
}

#[derive(Debug, Default)]
struct Coverage {
    locations_present: usize,
    locations_absent: usize,
    locations_inaccessible: usize,
    files_read: usize,
    entries: usize,
    malformed: usize,
    symlinks: usize,
    inaccessible_files: usize,
    read_errors: usize,
}

struct Audit<'a> {
    context: &'a ScanContext,
    report: &'a mut Report,
    coverage: Coverage,
    checked_parents: BTreeSet<String>,
    checked_location_parents: BTreeSet<String>,
    reported_path_dirs: BTreeSet<String>,
}

/// Inspect all configured cron locations in a read-only pass.
pub fn run(context: &ScanContext, report: &mut Report) {
    logger::info(
        "cronjob",
        &format!(
            "run: starting static cron audit locations={} privilege={}",
            LOCATIONS.len(),
            context.privilege.label()
        ),
    );

    if context.in_container {
        report.info(
            "cronjob",
            "container",
            "inside a container; cron daemons and host spool files may not be visible",
        );
    }

    let mut audit = Audit {
        context,
        report,
        coverage: Coverage::default(),
        checked_parents: BTreeSet::new(),
        checked_location_parents: BTreeSet::new(),
        reported_path_dirs: BTreeSet::new(),
    };
    audit.scan();
    audit.finish();
}

impl<'a> Audit<'a> {
    fn scan(&mut self) {
        for location in LOCATIONS {
            logger::debug(
                "cronjob",
                &format!("scan: location={} kind={:?}", location.path, location.kind),
            );
            match location.kind {
                LocationKind::SystemCrontab => {
                    self.scan_crontab_file(location.path, CrontabFormat::System, None, true);
                }
                LocationKind::Anacrontab => {
                    self.scan_crontab_file(location.path, CrontabFormat::Anacron, None, true);
                }
                LocationKind::AccessFile => {
                    self.scan_access_file(location.path);
                }
                LocationKind::SystemDirectory => {
                    self.scan_system_directory(location.path);
                }
                LocationKind::UserDirectory => {
                    self.scan_user_directory(location.path);
                }
                LocationKind::PeriodicDirectory(period) => {
                    self.scan_periodic_directory(location.path, period);
                }
            }
        }
    }

    fn finish(&mut self) {
        let coverage = &self.coverage;
        let complete = coverage.locations_inaccessible == 0
            && coverage.inaccessible_files == 0
            && coverage.read_errors == 0;
        let summary = format!(
            "locations_present={} locations_absent={} locations_inaccessible={} files_read={} entries={} malformed={} symlinks={} inaccessible_files={} directory_entry_errors={}",
            coverage.locations_present,
            coverage.locations_absent,
            coverage.locations_inaccessible,
            coverage.files_read,
            coverage.entries,
            coverage.malformed,
            coverage.symlinks,
            coverage.inaccessible_files,
            coverage.read_errors
        );
        let privilege = self.context.privilege.label();
        logger::info(
            "cronjob",
            &format!("finish: complete={complete} {summary} privilege={privilege}"),
        );
        if complete {
            self.report.info(
                "cronjob",
                "coverage",
                format!(
                    "{summary}; privilege={privilege}; all enumerated locations were accessible; static analysis only, no active exploitation was attempted"
                ),
            );
        } else {
            self.report.info(
                "cronjob",
                "coverage",
                format!(
                    "INCOMPLETE: {summary}; privilege={privilege}; inaccessible evidence prevents a complete coverage claim"
                ),
            );
        }
    }

    fn note_absent(&mut self) {
        self.coverage.locations_absent += 1;
        logger::debug("cronjob", "note_absent: location does not exist");
    }

    fn note_location_inaccessible(&mut self, path: &str, evidence: String) {
        logger::info(
            "cronjob",
            &format!("note_location_inaccessible: {path}: {evidence}"),
        );
        self.coverage.locations_inaccessible += 1;
        self.report
            .inaccessible("cronjob", format!("source {path}"), evidence);
    }

    fn note_file_inaccessible(&mut self, path: &str, evidence: String) {
        logger::info(
            "cronjob",
            &format!("note_file_inaccessible: {path}: {evidence}"),
        );
        self.coverage.inaccessible_files += 1;
        self.report
            .inaccessible("cronjob", format!("source {path}"), evidence);
    }

    fn scan_access_file(&mut self, path: &str) {
        logger::debug("cronjob", &format!("scan_access_file: {path}"));
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                if error.kind() == std::io::ErrorKind::NotFound {
                    self.note_absent();
                    return;
                }
                self.note_location_inaccessible(
                    path,
                    format!("cannot inspect cron access file: {error}"),
                );
                return;
            }
        };

        self.coverage.locations_present += 1;

        if metadata.file_type().is_symlink() {
            self.coverage.symlinks += 1;
            let target = match fs::read_link(path) {
                Ok(target) => target.to_string_lossy().to_string(),
                Err(error) => format!("unreadable ({error})"),
            };
            self.report.info(
                "cronjob",
                format!("symlink {path}"),
                format!("cron access file is a symlink to {target}"),
            );
        }

        let metadata = match fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                self.note_location_inaccessible(
                    path,
                    format!("cannot follow cron access file metadata: {error}"),
                );
                return;
            }
        };

        if metadata.is_file() == false {
            self.report.info(
                "cronjob",
                format!("unexpected type {path}"),
                "expected a regular cron access file",
            );
            return;
        }

        self.audit_path_permissions(path, &metadata, "cron access file", true, false);
        self.audit_location_parent(path, true, "cron access file");

        match fs::read_to_string(path) {
            Ok(text) => {
                self.coverage.files_read += 1;
                let mut lines = 0usize;
                let mut non_empty = 0usize;
                for raw in text.lines() {
                    lines += 1;
                    let trimmed = raw.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    non_empty += 1;
                }
                self.report.clean(
                    "cronjob",
                    format!("access file {path}"),
                    format!("readable, {lines} lines, {non_empty} allow/deny entries"),
                );
                logger::info(
                    "cronjob",
                    &format!("scan_access_file: {path} lines={lines} entries={non_empty}"),
                );
            }
            Err(error) => {
                self.note_file_inaccessible(path, format!("cannot read cron access file: {error}"));
            }
        }
    }

    fn open_directory(
        &mut self,
        path: &str,
        label: &str,
        allow_sticky_group_write: bool,
    ) -> Option<Vec<std::path::PathBuf>> {
        logger::debug("cronjob", &format!("open_directory: {path} label={label}"));
        match fs::metadata(path) {
            Ok(metadata) => {
                if metadata.is_dir() == false {
                    self.report.info(
                        "cronjob",
                        format!("unexpected type {path}"),
                        format!("expected {label} directory"),
                    );
                    return None;
                }
                self.coverage.locations_present += 1;
                self.audit_path_permissions(path, &metadata, label, true, allow_sticky_group_write);
                self.audit_location_parent(path, true, label);
            }
            Err(error) => {
                if error.kind() == std::io::ErrorKind::NotFound {
                    self.note_absent();
                    return None;
                }
                self.note_location_inaccessible(
                    path,
                    format!("cannot inspect {label} directory: {error}"),
                );
                return None;
            }
        }

        let read_dir = match fs::read_dir(path) {
            Ok(read_dir) => read_dir,
            Err(error) => {
                self.note_location_inaccessible(
                    path,
                    format!("cannot enumerate {label} directory: {error}"),
                );
                return None;
            }
        };

        let mut paths = Vec::new();
        for entry in read_dir {
            match entry {
                Ok(entry) => {
                    paths.push(entry.path());
                }
                Err(error) => {
                    self.coverage.read_errors += 1;
                    self.report.inaccessible(
                        "cronjob",
                        format!("directory entry in {path}"),
                        format!("cannot enumerate one entry: {error}"),
                    );
                }
            }
        }
        paths.sort();
        logger::info(
            "cronjob",
            &format!("open_directory: {path} enumerated_entries={}", paths.len()),
        );
        return Some(paths);
    }

    fn scan_system_directory(&mut self, path: &str) {
        logger::info("cronjob", &format!("scan_system_directory: {path}"));
        let paths = match self.open_directory(path, "cron configuration", false) {
            Some(paths) => paths,
            None => return,
        };

        for entry_path in paths {
            let name = match entry_path.file_name().and_then(|value| value.to_str()) {
                Some(name) => name,
                None => {
                    self.report.info(
                        "cronjob",
                        format!("non-utf8 path in {path}"),
                        "cannot decode entry name; skipped static parsing",
                    );
                    continue;
                }
            };
            if name.starts_with('.') {
                continue;
            }
            let path_text = entry_path.to_string_lossy().to_string();
            self.scan_crontab_file(&path_text, CrontabFormat::System, None, true);
        }
    }

    fn scan_user_directory(&mut self, path: &str) {
        logger::info("cronjob", &format!("scan_user_directory: {path}"));
        let paths = match self.open_directory(path, "user crontab spool", true) {
            Some(paths) => paths,
            None => return,
        };

        for entry_path in paths {
            let name = match entry_path.file_name().and_then(|value| value.to_str()) {
                Some(name) => name,
                None => {
                    self.report.info(
                        "cronjob",
                        format!("non-utf8 path in {path}"),
                        "cannot decode spool entry name; skipped static parsing",
                    );
                    continue;
                }
            };
            if name.starts_with('.') {
                continue;
            }
            match fs::metadata(&entry_path) {
                Ok(metadata) if metadata.is_dir() => {
                    continue;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    self.report.info(
                        "cronjob",
                        format!("broken spool entry {}", entry_path.to_string_lossy()),
                        format!("cannot resolve spool entry metadata: {error}"),
                    );
                    continue;
                }
                _ => {}
            }
            let path_text = entry_path.to_string_lossy().to_string();
            self.scan_crontab_file(
                &path_text,
                CrontabFormat::User,
                Some(name.to_string()),
                false,
            );
        }
    }

    fn scan_periodic_directory(&mut self, path: &str, period: &str) {
        logger::info(
            "cronjob",
            &format!("scan_periodic_directory: {path} period={period}"),
        );
        let paths = match self.open_directory(path, "periodic cron", false) {
            Some(paths) => paths,
            None => return,
        };

        for entry_path in paths {
            let name = match entry_path.file_name().and_then(|value| value.to_str()) {
                Some(name) => name,
                None => {
                    self.report.info(
                        "cronjob",
                        format!("non-utf8 path in {path}"),
                        "cannot decode periodic entry name; skipped static analysis",
                    );
                    continue;
                }
            };
            if name.starts_with('.') {
                continue;
            }
            match fs::metadata(&entry_path) {
                Ok(metadata) if metadata.is_dir() => {
                    continue;
                }
                _ => {}
            }
            let path_text = entry_path.to_string_lossy().to_string();
            self.coverage.entries += 1;
            let mode = match fs::metadata(&entry_path) {
                Ok(metadata) => metadata.mode() & 0o7777,
                Err(_) => 0,
            };
            if mode & 0o111 == 0 {
                self.report.info(
                    "cronjob",
                    format!("inactive periodic entry {path_text}"),
                    format!(
                        "periodic/{period} entry is not executable; run-parts style runners usually ignore it"
                    ),
                );
            }
            self.audit_referenced_file(&path_text, true, &format!("periodic/{period} directory"));
        }
    }

    fn scan_crontab_file(
        &mut self,
        path: &str,
        format: CrontabFormat,
        source_user: Option<String>,
        require_root_owner: bool,
    ) {
        logger::debug(
            "cronjob",
            &format!("scan_crontab_file: {path} format={format:?}"),
        );
        let symlink_metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                if error.kind() == std::io::ErrorKind::NotFound {
                    self.note_absent();
                    return;
                }
                self.note_location_inaccessible(path, format!("cannot inspect cron file: {error}"));
                return;
            }
        };

        self.coverage.locations_present += 1;

        if symlink_metadata.file_type().is_symlink() {
            self.coverage.symlinks += 1;
            let target = match fs::read_link(path) {
                Ok(target) => target.to_string_lossy().to_string(),
                Err(error) => format!("unreadable ({error})"),
            };
            self.report.info(
                "cronjob",
                format!("symlink {path}"),
                format!("cron file is a symlink to {target}"),
            );
        }

        let metadata = match fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                self.note_location_inaccessible(
                    path,
                    format!("cannot follow cron file metadata: {error}"),
                );
                return;
            }
        };

        if metadata.is_file() == false {
            self.report.info(
                "cronjob",
                format!("unexpected type {path}"),
                "expected a regular cron file",
            );
            return;
        }

        self.audit_path_permissions(path, &metadata, "cron file", require_root_owner, false);
        self.audit_location_parent(path, true, "cron file");

        match fs::read_to_string(path) {
            Ok(text) => {
                self.coverage.files_read += 1;
                let (entries, malformed) =
                    self.inspect_crontab_text(path, &text, format, source_user.as_deref());
                logger::info(
                    "cronjob",
                    &format!(
                        "scan_crontab_file: {path} lines_read={} entries={entries} malformed={malformed}",
                        text.lines().count()
                    ),
                );
            }
            Err(error) => {
                self.note_file_inaccessible(path, format!("cannot read cron file: {error}"));
            }
        }
    }

    fn inspect_crontab_text(
        &mut self,
        path: &str,
        text: &str,
        format: CrontabFormat,
        source_user: Option<&str>,
    ) -> (usize, usize) {
        let mut current_path = String::from(DEFAULT_PATH);
        let mut entry_count = 0usize;
        let mut malformed_count = 0usize;

        for (index, raw_line) in text.lines().enumerate() {
            let line_number = index + 1;
            let parsed = match format {
                CrontabFormat::System => parse_cron_line(raw_line, true),
                CrontabFormat::User => parse_cron_line(raw_line, false),
                CrontabFormat::Anacron => parse_anacron_line(raw_line),
            };

            match parsed {
                ParsedLine::Blank | ParsedLine::Comment => {}
                ParsedLine::Env { name, value } => {
                    if name == "PATH" {
                        self.audit_path_declaration(
                            path,
                            line_number,
                            &value,
                            format != CrontabFormat::User || source_user == Some("root"),
                        );
                        current_path = value;
                    }
                }
                ParsedLine::Malformed { reason, line } => {
                    self.coverage.malformed += 1;
                    malformed_count += 1;
                    self.report.info(
                        "cronjob",
                        format!("malformed {path} line {line_number}"),
                        format!("{reason}: {line}"),
                    );
                }
                ParsedLine::Entry(entry) => {
                    self.coverage.entries += 1;
                    entry_count += 1;
                    self.audit_entry(path, line_number, &entry, source_user, &current_path);
                }
            }
        }
        return (entry_count, malformed_count);
    }

    fn audit_path_declaration(
        &mut self,
        source: &str,
        line_number: usize,
        path_env: &str,
        root_context: bool,
    ) {
        logger::debug(
            "cronjob",
            &format!(
                "audit_path_declaration: {source}:{line_number} path={path_env} root_context={root_context}"
            ),
        );
        for raw in path_env.split(':') {
            let display = if raw.is_empty() { "." } else { raw };
            if display.starts_with('/') == false {
                let severity = if root_context {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                self.report.suspected(
                    severity,
                    "cronjob",
                    format!("relative PATH entry {source} line {line_number} ({display})"),
                    format!(
                        "PATH declaration contains relative search entry '{display}' (PATH={path_env})"
                    ),
                );
            }
        }
    }

    fn audit_entry(
        &mut self,
        source: &str,
        line_number: usize,
        entry: &CronEntry,
        source_user: Option<&str>,
        path_env: &str,
    ) {
        let user = entry
            .user
            .as_deref()
            .or(source_user)
            .map(|value| value.to_string());
        let runs_as_root = user.as_deref() == Some("root");
        let origin = format!("{source} line {line_number}");
        logger::debug(
            "cronjob",
            &format!(
                "audit_entry: {origin} user={} runs_as_root={runs_as_root} schedule={} command={}",
                user.as_deref().unwrap_or("unknown"),
                entry.schedule,
                entry.command
            ),
        );

        let tokens = match split_command(&entry.command) {
            Ok(tokens) => tokens,
            Err(error) => {
                self.coverage.malformed += 1;
                self.report.info(
                    "cronjob",
                    format!("malformed command {source} line {line_number}"),
                    format!("{error}: {}", entry.command),
                );
                return;
            }
        };

        let mut start = 0usize;
        while start < tokens.len() && is_env_assignment_token(&tokens[start]) {
            start += 1;
        }
        if start >= tokens.len() {
            self.report.info(
                "cronjob",
                format!("empty command {source} line {line_number}"),
                format!("no executable found in command: {}", entry.command),
            );
            return;
        }

        let executable = tokens[start].clone();
        let arguments = &tokens[start + 1..];
        let basename = executable_basename(&executable);

        let wildcards: Vec<&String> = arguments
            .iter()
            .filter(|argument| is_glob_token(argument))
            .collect();
        if wildcards.is_empty() == false {
            let wildcard_list = wildcards
                .iter()
                .map(|value| value.as_str())
                .collect::<Vec<&str>>()
                .join(" ");
            if is_argument_injection_tool(&basename) && runs_as_root {
                self.report.suspected(
                    Severity::Medium,
                    "cronjob",
                    format!("wildcard privileged command {origin} ({executable})"),
                    format!(
                        "command uses argument-parsing tool '{basename}' with wildcard arguments [{wildcard_list}]; static indicator only, no argument injection was attempted"
                    ),
                );
            } else if is_argument_injection_tool(&basename) {
                self.report.info(
                    "cronjob",
                    format!("wildcard command {origin} ({executable})"),
                    format!(
                        "non-root command uses argument-parsing tool '{basename}' with wildcard arguments [{wildcard_list}]"
                    ),
                );
            } else {
                self.report.info(
                    "cronjob",
                    format!("wildcard arguments {origin} ({executable})"),
                    format!(
                        "command contains wildcard arguments [{wildcard_list}] for '{basename}'"
                    ),
                );
            }
        }

        if is_shell_builtin(&basename) {
            return;
        }

        if executable.starts_with('/') {
            self.audit_referenced_file(&executable, runs_as_root, &origin);
            return;
        }

        if executable.contains('/') {
            let severity = if runs_as_root {
                Severity::High
            } else {
                Severity::Medium
            };
            self.report.suspected(
                severity,
                "cronjob",
                format!("relative executable path {origin} ({executable})"),
                format!(
                    "cron entry invokes relative path '{executable}'; execution directory depends on cron implementation and user home; path was not resolved"
                ),
            );
            return;
        }

        let path_dirs = self.build_path_dirs(path_env, &executable);
        let resolution = resolve_command_in_path(&executable, &path_dirs);

        let unsafe_order = match (resolution.resolved_index, resolution.first_writable_index) {
            (Some(resolved_index), Some(writable_index)) => writable_index <= resolved_index,
            (None, Some(_)) => true,
            _ => false,
        };

        if unsafe_order {
            let writable_index = resolution.first_writable_index.unwrap_or(0);
            let writable_dir = &path_dirs[writable_index].path;
            let severity = if runs_as_root {
                Severity::High
            } else {
                Severity::Medium
            };
            let resolved_text = resolution
                .resolved_path
                .clone()
                .unwrap_or_else(|| "unresolved".to_string());
            self.report.suspected(
                severity,
                "cronjob",
                format!("writable PATH directory {origin} ({executable})"),
                format!(
                    "PATH={path_env} contains writable directory '{writable_dir}' before command '{executable}' resolves to '{resolved_text}'"
                ),
            );
        }

        match resolution.resolved_path {
            Some(resolved_path) => {
                self.audit_referenced_file(&resolved_path, runs_as_root, &origin);
            }
            None => {
                self.report.info(
                    "cronjob",
                    format!("unresolved command {origin} ({executable})"),
                    format!(
                        "command '{executable}' was not found as a executable file in PATH={path_env}"
                    ),
                );
            }
        }
    }

    fn build_path_dirs(&mut self, path_env: &str, command: &str) -> Vec<PathDir> {
        let mut dirs = Vec::new();
        for raw in path_env.split(':') {
            let display = if raw.is_empty() { "." } else { raw };
            let relative = display.starts_with('/') == false;
            match fs::metadata(display) {
                Ok(metadata) if metadata.is_dir() => {
                    let writable = Some(is_writable_by_unprivileged(&metadata));
                    let has_executable = fs::metadata(Path::new(display).join(command))
                        .map(|entry| entry.is_file())
                        .unwrap_or(false);
                    dirs.push(PathDir {
                        path: display.to_string(),
                        writable,
                        relative,
                        has_executable,
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                    if self.reported_path_dirs.insert(display.to_string()) {
                        self.report.inaccessible(
                            "cronjob",
                            format!("PATH directory {display}"),
                            format!("cannot inspect PATH directory metadata: {error}"),
                        );
                    }
                    dirs.push(PathDir {
                        path: display.to_string(),
                        writable: None,
                        relative,
                        has_executable: false,
                    });
                }
                _ => {
                    dirs.push(PathDir {
                        path: display.to_string(),
                        writable: None,
                        relative,
                        has_executable: false,
                    });
                }
            }
        }
        logger::trace(
            "cronjob",
            &format!("build_path_dirs: command={command} path={path_env} dirs={dirs:?}"),
        );
        return dirs;
    }

    fn audit_referenced_file(&mut self, path: &str, runs_as_root: bool, origin: &str) {
        logger::debug(
            "cronjob",
            &format!("audit_referenced_file: {path} runs_as_root={runs_as_root} origin={origin}"),
        );
        let symlink_metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                if error.kind() == std::io::ErrorKind::NotFound {
                    self.report.info(
                        "cronjob",
                        format!("missing referenced target {path} ({origin})"),
                        "referenced executable path does not exist",
                    );
                    return;
                }
                if error.kind() == std::io::ErrorKind::PermissionDenied {
                    self.note_file_inaccessible(
                        path,
                        format!(
                            "cannot inspect referenced executable ({origin}): permission denied"
                        ),
                    );
                    return;
                }
                self.report.info(
                    "cronjob",
                    format!("uninspectable referenced target {path} ({origin})"),
                    format!("cannot inspect referenced executable: {error}"),
                );
                return;
            }
        };

        let mut symlink_note = String::new();
        if symlink_metadata.file_type().is_symlink() {
            self.coverage.symlinks += 1;
            match fs::read_link(path) {
                Ok(target) => {
                    symlink_note = format!(" symlink_target={}", target.to_string_lossy());
                }
                Err(error) => {
                    symlink_note = format!(" symlink_target_unreadable={error}");
                }
            }
        }

        let metadata = match fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                self.report.info(
                    "cronjob",
                    format!("broken referenced target {path} ({origin})"),
                    format!("cannot resolve referenced executable: {error}{symlink_note}"),
                );
                return;
            }
        };

        if metadata.is_file() == false {
            self.report.info(
                "cronjob",
                format!("non-regular referenced target {path} ({origin})"),
                format!(
                    "referenced path is not a regular file; mode={:04o} uid={} gid={}{symlink_note}",
                    metadata.mode() & 0o7777,
                    metadata.uid(),
                    metadata.gid()
                ),
            );
            return;
        }

        let mode = metadata.mode() & 0o7777;
        let uid = metadata.uid();
        let gid = metadata.gid();
        let evidence = format!(
            "path={path} mode={mode:04o} uid={uid} gid={gid} origin={origin}{symlink_note}"
        );

        if mode & 0o111 == 0 {
            self.report.info(
                "cronjob",
                format!("non-executable referenced target {path} ({origin})"),
                format!("referenced file has no execute bit; {evidence}"),
            );
        }

        let world_writable = mode & 0o002 != 0;
        let group_writable_non_root = mode & 0o020 != 0 && gid != 0;
        let owner_non_root = uid != 0;

        if runs_as_root {
            if world_writable || group_writable_non_root || owner_non_root {
                let reason = if owner_non_root {
                    "target is not owned by root"
                } else if world_writable {
                    "target is world-writable"
                } else {
                    "target is writable by a non-root group"
                };
                self.report.suspected(
                    Severity::High,
                    "cronjob",
                    format!("privileged cron target {path} ({origin})"),
                    format!("{reason}; {evidence}"),
                );
            }
        } else if world_writable {
            self.report.suspected(
                Severity::Medium,
                "cronjob",
                format!("world-writable cron target {path} ({origin})"),
                evidence.clone(),
            );
        } else if group_writable_non_root {
            self.report.suspected(
                Severity::Medium,
                "cronjob",
                format!("group-writable cron target {path} ({origin})"),
                evidence.clone(),
            );
        }

        if let Some(parent) = Path::new(path).parent() {
            let parent_text = parent.to_string_lossy().to_string();
            if parent_text.is_empty() == false {
                self.audit_target_parent(&parent_text, runs_as_root, origin);
            }
        }
    }

    fn audit_path_permissions(
        &mut self,
        path: &str,
        metadata: &fs::Metadata,
        label: &str,
        require_root_owner: bool,
        allow_sticky_group_write: bool,
    ) {
        logger::debug(
            "cronjob",
            &format!(
                "audit_path_permissions: {label} {path} require_root_owner={require_root_owner}"
            ),
        );
        let mode = metadata.mode() & 0o7777;
        let uid = metadata.uid();
        let gid = metadata.gid();
        let kind = if metadata.is_dir() {
            "directory"
        } else if metadata.is_file() {
            "file"
        } else {
            "other"
        };
        let evidence = format!("path={path} mode={mode:04o} uid={uid} gid={gid} type={kind}");

        let sticky_group_write = mode & 0o020 != 0 && mode & 0o1000 != 0;
        if mode & 0o002 != 0 {
            self.report.suspected(
                Severity::High,
                "cronjob",
                format!("world-writable {label} {path}"),
                evidence,
            );
        } else if mode & 0o020 != 0
            && (sticky_group_write == false || allow_sticky_group_write == false)
        {
            self.report.suspected(
                Severity::Medium,
                "cronjob",
                format!("group-writable {label} {path}"),
                evidence,
            );
        } else if require_root_owner && uid != 0 {
            self.report.suspected(
                Severity::Medium,
                "cronjob",
                format!("non-root-owned {label} {path}"),
                evidence,
            );
        } else {
            self.report
                .clean("cronjob", format!("permissions {label} {path}"), evidence);
        }
    }

    fn audit_location_parent(&mut self, path: &str, runs_as_root: bool, label: &str) {
        let parent = match Path::new(path).parent() {
            Some(parent) => parent.to_string_lossy().to_string(),
            None => return,
        };
        if parent.is_empty() {
            return;
        }
        let key = format!("{parent}|{label}|{}", runs_as_root);
        if self.checked_location_parents.insert(key) == false {
            return;
        }
        self.audit_parent_metadata(&parent, runs_as_root, label);
    }

    fn audit_target_parent(&mut self, parent: &str, runs_as_root: bool, origin: &str) {
        let key = format!("{parent}|{}", runs_as_root);
        if self.checked_parents.insert(key) == false {
            return;
        }
        self.audit_parent_metadata(parent, runs_as_root, origin);
    }

    fn audit_parent_metadata(&mut self, parent: &str, runs_as_root: bool, label: &str) {
        logger::debug(
            "cronjob",
            &format!(
                "audit_parent_metadata: parent={parent} runs_as_root={runs_as_root} label={label}"
            ),
        );
        let metadata = match fs::metadata(parent) {
            Ok(metadata) => metadata,
            Err(error) => {
                if error.kind() == std::io::ErrorKind::PermissionDenied {
                    self.report.inaccessible(
                        "cronjob",
                        format!("parent directory {parent}"),
                        format!("cannot inspect parent metadata ({label}): permission denied"),
                    );
                }
                return;
            }
        };
        if metadata.is_dir() == false {
            return;
        }

        let mode = metadata.mode() & 0o7777;
        let uid = metadata.uid();
        let gid = metadata.gid();
        let evidence =
            format!("parent={parent} mode={mode:04o} uid={uid} gid={gid} context={label}");
        let world_writable = mode & 0o002 != 0;
        let group_writable_non_root = mode & 0o020 != 0 && gid != 0;
        let owner_non_root = uid != 0;

        if world_writable {
            let severity = if runs_as_root {
                Severity::High
            } else {
                Severity::Medium
            };
            self.report.suspected(
                severity,
                "cronjob",
                format!("world-writable parent directory {parent}"),
                evidence,
            );
        } else if group_writable_non_root {
            let severity = if runs_as_root {
                Severity::High
            } else {
                Severity::Medium
            };
            self.report.suspected(
                severity,
                "cronjob",
                format!("group-writable parent directory {parent}"),
                evidence,
            );
        } else if runs_as_root && owner_non_root {
            self.report.suspected(
                Severity::High,
                "cronjob",
                format!("non-root-owned parent directory {parent}"),
                evidence,
            );
        }
    }
}

fn is_writable_by_unprivileged(metadata: &fs::Metadata) -> bool {
    return is_mode_writable_by_unprivileged(
        metadata.mode() & 0o7777,
        metadata.uid(),
        metadata.gid(),
    );
}

fn is_mode_writable_by_unprivileged(mode: u32, uid: u32, gid: u32) -> bool {
    if mode & 0o002 != 0 {
        return true;
    }
    if mode & 0o020 != 0 && gid != 0 {
        return true;
    }
    if uid != 0 && mode & 0o200 != 0 {
        return true;
    }
    return false;
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PathDir {
    path: String,
    writable: Option<bool>,
    relative: bool,
    has_executable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PathResolution {
    resolved_path: Option<String>,
    resolved_index: Option<usize>,
    first_writable_index: Option<usize>,
}

fn resolve_command_in_path(command: &str, dirs: &[PathDir]) -> PathResolution {
    let mut resolved_path = None;
    let mut resolved_index = None;
    for (index, dir) in dirs.iter().enumerate() {
        if dir.has_executable {
            let candidate = if dir.path == "." {
                command.to_string()
            } else {
                format!("{}/{}", dir.path.trim_end_matches('/'), command)
            };
            resolved_path = Some(candidate);
            resolved_index = Some(index);
            break;
        }
    }

    let mut first_writable_index = None;
    for (index, dir) in dirs.iter().enumerate() {
        if dir.writable == Some(true) {
            first_writable_index = Some(index);
            break;
        }
    }

    return PathResolution {
        resolved_path,
        resolved_index,
        first_writable_index,
    };
}

fn parse_anacron_line(raw_line: &str) -> ParsedLine {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return ParsedLine::Blank;
    }
    if trimmed.starts_with('#') {
        return ParsedLine::Comment;
    }
    if let Some((name, value)) = parse_env_assignment(trimmed) {
        return ParsedLine::Env { name, value };
    }

    let (period, rest) = match take_token(trimmed) {
        Some(value) => value,
        None => {
            return ParsedLine::Malformed {
                reason: String::from("empty anacron line"),
                line: trimmed.to_string(),
            };
        }
    };
    let valid_period = period_is_valid(period);
    if valid_period == false {
        return ParsedLine::Malformed {
            reason: format!("invalid anacron period '{period}'"),
            line: trimmed.to_string(),
        };
    }

    let (delay, rest) = match take_token(rest) {
        Some(value) => value,
        None => {
            return ParsedLine::Malformed {
                reason: String::from("anacron entry is missing delay field"),
                line: trimmed.to_string(),
            };
        }
    };
    if delay.parse::<u32>().is_err() {
        return ParsedLine::Malformed {
            reason: format!("invalid anacron delay '{delay}'"),
            line: trimmed.to_string(),
        };
    }

    let (job_id, rest) = match take_token(rest) {
        Some(value) => value,
        None => {
            return ParsedLine::Malformed {
                reason: String::from("anacron entry is missing job identifier"),
                line: trimmed.to_string(),
            };
        }
    };
    if job_id.is_empty() {
        return ParsedLine::Malformed {
            reason: String::from("anacron job identifier is empty"),
            line: trimmed.to_string(),
        };
    }

    let command = rest.trim();
    if command.is_empty() {
        return ParsedLine::Malformed {
            reason: String::from("anacron entry is missing command"),
            line: trimmed.to_string(),
        };
    }

    return ParsedLine::Entry(CronEntry {
        schedule: format!("anacron {period} {delay} {job_id}"),
        user: Some(String::from("root")),
        command: command.to_string(),
        raw: trimmed.to_string(),
    });
}

fn period_is_valid(period: &str) -> bool {
    if period.parse::<u32>().is_ok() {
        return true;
    }
    return is_special_schedule(period);
}

fn parse_cron_line(raw_line: &str, system_format: bool) -> ParsedLine {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return ParsedLine::Blank;
    }
    if trimmed.starts_with('#') {
        return ParsedLine::Comment;
    }
    if let Some((name, value)) = parse_env_assignment(trimmed) {
        return ParsedLine::Env { name, value };
    }

    if trimmed.starts_with('@') {
        let (special, rest) = match take_token(trimmed) {
            Some(value) => value,
            None => {
                return ParsedLine::Malformed {
                    reason: String::from("missing special schedule"),
                    line: trimmed.to_string(),
                };
            }
        };
        if is_special_schedule(special) == false {
            return ParsedLine::Malformed {
                reason: format!("unsupported special schedule '{special}'"),
                line: trimmed.to_string(),
            };
        }
        return finish_entry(special.to_string(), rest, system_format, trimmed);
    }

    let mut rest = trimmed;
    let mut fields: Vec<&str> = Vec::new();
    for _ in 0..5 {
        let (field, remaining) = match take_token(rest) {
            Some(value) => value,
            None => {
                return ParsedLine::Malformed {
                    reason: String::from("fewer than five schedule fields"),
                    line: trimmed.to_string(),
                };
            }
        };
        fields.push(field);
        rest = remaining;
    }

    if validate_cron_field(fields[0], 0, 59, None) == false {
        return ParsedLine::Malformed {
            reason: format!("invalid minute field '{}'", fields[0]),
            line: trimmed.to_string(),
        };
    }
    if validate_cron_field(fields[1], 0, 23, None) == false {
        return ParsedLine::Malformed {
            reason: format!("invalid hour field '{}'", fields[1]),
            line: trimmed.to_string(),
        };
    }
    if validate_cron_field(fields[2], 1, 31, None) == false {
        return ParsedLine::Malformed {
            reason: format!("invalid day-of-month field '{}'", fields[2]),
            line: trimmed.to_string(),
        };
    }
    if validate_cron_field(fields[3], 1, 12, Some(MONTH_NAMES)) == false {
        return ParsedLine::Malformed {
            reason: format!("invalid month field '{}'", fields[3]),
            line: trimmed.to_string(),
        };
    }
    if validate_cron_field(fields[4], 0, 7, Some(WEEKDAY_NAMES)) == false {
        return ParsedLine::Malformed {
            reason: format!("invalid day-of-week field '{}'", fields[4]),
            line: trimmed.to_string(),
        };
    }

    let schedule = fields.join(" ");
    return finish_entry(schedule, rest, system_format, trimmed);
}

fn finish_entry(schedule: String, rest: &str, system_format: bool, original: &str) -> ParsedLine {
    let remaining = rest.trim();
    if remaining.is_empty() {
        return ParsedLine::Malformed {
            reason: String::from("entry is missing command"),
            line: original.to_string(),
        };
    }

    if system_format {
        let (user, command) = match take_token(remaining) {
            Some(value) => value,
            None => {
                return ParsedLine::Malformed {
                    reason: String::from("system cron entry is missing username"),
                    line: original.to_string(),
                };
            }
        };
        let command = command.trim();
        if command.is_empty() {
            return ParsedLine::Malformed {
                reason: String::from("system cron entry is missing command after username"),
                line: original.to_string(),
            };
        }
        return ParsedLine::Entry(CronEntry {
            schedule,
            user: Some(user.to_string()),
            command: command.to_string(),
            raw: original.to_string(),
        });
    }

    return ParsedLine::Entry(CronEntry {
        schedule,
        user: None,
        command: remaining.to_string(),
        raw: original.to_string(),
    });
}

const MONTH_NAMES: &[&str] = &[
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];

const WEEKDAY_NAMES: &[&str] = &["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

fn is_special_schedule(value: &str) -> bool {
    let schedule = value.to_ascii_lowercase();
    return matches!(
        schedule.as_str(),
        "@reboot"
            | "@yearly"
            | "@annually"
            | "@monthly"
            | "@weekly"
            | "@daily"
            | "@midnight"
            | "@hourly"
    );
}

fn validate_cron_field(field: &str, minimum: u32, maximum: u32, names: Option<&[&str]>) -> bool {
    if field.is_empty() {
        return false;
    }
    for part in field.split(',') {
        if validate_cron_part(part, minimum, maximum, names) == false {
            return false;
        }
    }
    return true;
}

fn validate_cron_part(part: &str, minimum: u32, maximum: u32, names: Option<&[&str]>) -> bool {
    if part.is_empty() {
        return false;
    }
    let mut segments = part.split('/');
    let base = match segments.next() {
        Some(base) => base,
        None => return false,
    };
    let step = segments.next();
    if segments.next().is_some() {
        return false;
    }
    if let Some(step_text) = step {
        match step_text.parse::<u32>() {
            Ok(value) if value > 0 => {}
            _ => return false,
        }
    }
    if base == "*" {
        return true;
    }
    if base.contains('*') || base.contains('?') || base.contains('[') {
        return false;
    }
    if base.contains('-') {
        let mut range = base.split('-');
        let low = match range.next() {
            Some(value) => value,
            None => return false,
        };
        let high = match range.next() {
            Some(value) => value,
            None => return false,
        };
        if range.next().is_some() {
            return false;
        }
        let low_value = match parse_cron_value(low, minimum, maximum, names) {
            Some(value) => value,
            None => return false,
        };
        let high_value = match parse_cron_value(high, minimum, maximum, names) {
            Some(value) => value,
            None => return false,
        };
        return low_value <= high_value;
    }
    return parse_cron_value(base, minimum, maximum, names).is_some();
}

fn parse_cron_value(
    value: &str,
    minimum: u32,
    maximum: u32,
    names: Option<&[&str]>,
) -> Option<u32> {
    if let Ok(number) = value.parse::<u32>() {
        if number >= minimum && number <= maximum {
            return Some(number);
        }
        return None;
    }
    if let Some(names) = names {
        let lower = value.to_ascii_lowercase();
        for (index, name) in names.iter().enumerate() {
            if lower == *name {
                let offset = if minimum == 0 { 0 } else { 1 };
                return Some(index as u32 + offset);
            }
        }
    }
    return None;
}

fn take_token(text: &str) -> Option<(&str, &str)> {
    let trimmed = text.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    let mut end = trimmed.len();
    for (index, character) in trimmed.char_indices() {
        if character.is_whitespace() {
            end = index;
            break;
        }
    }
    let token = &trimmed[..end];
    let rest = &trimmed[end..];
    return Some((token, rest));
}

fn parse_env_assignment(line: &str) -> Option<(String, String)> {
    let equals = line.find('=')?;
    let name = line[..equals].trim();
    if name.is_empty() {
        return None;
    }
    let mut characters = name.chars();
    let first = characters.next()?;
    if first.is_ascii_alphabetic() == false && first != '_' {
        return None;
    }
    for character in characters {
        if character.is_ascii_alphanumeric() == false && character != '_' {
            return None;
        }
    }
    let raw_value = line[equals + 1..].trim();
    let value = strip_quotes(raw_value);
    return Some((name.to_string(), value));
}

fn strip_quotes(value: &str) -> String {
    if value.len() >= 2 {
        let bytes = value.as_bytes();
        let first = bytes[0];
        let last = bytes[value.len() - 1];
        if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
            return value[1..value.len() - 1].to_string();
        }
    }
    return value.to_string();
}

fn is_env_assignment_token(token: &str) -> bool {
    return parse_env_assignment(token).is_some();
}

fn split_command(command: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut characters = command.chars().peekable();
    let mut quote: Option<char> = None;

    while let Some(character) = characters.next() {
        match quote {
            Some(active) => {
                if character == active {
                    quote = None;
                    in_token = true;
                    continue;
                }
                if active == '"' && character == '\\' {
                    match characters.next() {
                        Some(escaped) => {
                            current.push(escaped);
                            in_token = true;
                        }
                        None => {
                            return Err(String::from("trailing escape in double-quoted command"));
                        }
                    }
                    continue;
                }
                current.push(character);
                in_token = true;
            }
            None => {
                if character.is_whitespace() {
                    if in_token {
                        tokens.push(current.clone());
                        current.clear();
                        in_token = false;
                    }
                    continue;
                }
                if character == '\'' || character == '"' {
                    quote = Some(character);
                    in_token = true;
                    continue;
                }
                if character == '\\' {
                    match characters.next() {
                        Some(escaped) => {
                            current.push(escaped);
                            in_token = true;
                        }
                        None => {
                            return Err(String::from("trailing escape in command"));
                        }
                    }
                    continue;
                }
                current.push(character);
                in_token = true;
            }
        }
    }

    if quote.is_some() {
        return Err(String::from("unterminated quote in command"));
    }
    if in_token {
        tokens.push(current);
    }
    if tokens.is_empty() {
        return Err(String::from("empty command"));
    }
    return Ok(tokens);
}

fn executable_basename(executable: &str) -> String {
    let trimmed = executable.trim_end_matches('/');
    match trimmed.rsplit('/').next() {
        Some(value) if value.is_empty() == false => return value.to_string(),
        _ => return trimmed.to_string(),
    }
}

fn is_glob_token(argument: &str) -> bool {
    if argument.contains('*') || argument.contains('?') {
        return true;
    }
    if let Some(open) = argument.find('[') {
        if let Some(close_offset) = argument[open + 1..].find(']') {
            if close_offset > 0 {
                return true;
            }
        }
    }
    return false;
}

fn is_shell_builtin(basename: &str) -> bool {
    return matches!(
        basename,
        "cd" | "export"
            | "source"
            | "."
            | ":"
            | "true"
            | "false"
            | "test"
            | "["
            | "eval"
            | "exec"
            | "exit"
            | "unset"
            | "set"
            | "umask"
            | "read"
            | "printf"
            | "echo"
            | "alias"
            | "ulimit"
            | "wait"
            | "trap"
    );
}

fn is_argument_injection_tool(basename: &str) -> bool {
    return matches!(
        basename,
        "tar"
            | "rsync"
            | "chown"
            | "chmod"
            | "chgrp"
            | "cp"
            | "mv"
            | "rm"
            | "find"
            | "zip"
            | "unzip"
            | "7z"
            | "7za"
            | "cpio"
            | "scp"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cron_field_validation_accepts_standard_expressions() {
        assert_eq!(validate_cron_field("*", 0, 59, None), true);
        assert_eq!(validate_cron_field("*/5", 0, 59, None), true);
        assert_eq!(validate_cron_field("1,15,30", 0, 59, None), true);
        assert_eq!(validate_cron_field("1-10", 0, 59, None), true);
        assert_eq!(validate_cron_field("1-10/2", 0, 59, None), true);
        assert_eq!(
            validate_cron_field("mon-fri", 0, 7, Some(WEEKDAY_NAMES)),
            true
        );
        assert_eq!(
            validate_cron_field("jan,dec", 1, 12, Some(MONTH_NAMES)),
            true
        );
        assert_eq!(validate_cron_field("60", 0, 59, None), false);
        assert_eq!(validate_cron_field("*/0", 0, 59, None), false);
        assert_eq!(validate_cron_field("1,,2", 0, 59, None), false);
        assert_eq!(validate_cron_field("5-1", 0, 59, None), false);
        assert_eq!(validate_cron_field("L", 1, 31, None), false);
    }

    #[test]
    fn parser_handles_comments_environment_and_user_entries() {
        assert_eq!(parse_cron_line("", false), ParsedLine::Blank);
        assert_eq!(parse_cron_line("   # comment", false), ParsedLine::Comment);

        match parse_cron_line("PATH = \"/opt/bin:/usr/bin\"", false) {
            ParsedLine::Env { name, value } => {
                assert_eq!(name, "PATH");
                assert_eq!(value, "/opt/bin:/usr/bin");
            }
            other => panic!("expected env, got {other:?}"),
        }

        match parse_cron_line("0 3 * * * /usr/local/bin/backup.sh --quiet", false) {
            ParsedLine::Entry(entry) => {
                assert_eq!(entry.schedule, "0 3 * * *");
                assert_eq!(entry.user, None);
                assert_eq!(entry.command, "/usr/local/bin/backup.sh --quiet");
            }
            other => panic!("expected entry, got {other:?}"),
        }
    }

    #[test]
    fn system_parser_requires_username() {
        match parse_cron_line("0 3 * * * root /usr/bin/true", true) {
            ParsedLine::Entry(entry) => {
                assert_eq!(entry.schedule, "0 3 * * *");
                assert_eq!(entry.user, Some(String::from("root")));
                assert_eq!(entry.command, "/usr/bin/true");
            }
            other => panic!("expected entry, got {other:?}"),
        }

        match parse_cron_line("0 3 * * * root", true) {
            ParsedLine::Malformed { .. } => {}
            other => panic!("expected malformed, got {other:?}"),
        }
    }

    #[test]
    fn special_schedules_are_validated() {
        match parse_cron_line("@reboot /usr/local/bin/boot.sh", false) {
            ParsedLine::Entry(entry) => {
                assert_eq!(entry.schedule, "@reboot");
                assert_eq!(entry.command, "/usr/local/bin/boot.sh");
            }
            other => panic!("expected entry, got {other:?}"),
        }

        match parse_cron_line("@daily root /usr/bin/true", true) {
            ParsedLine::Entry(entry) => {
                assert_eq!(entry.user, Some(String::from("root")));
                assert_eq!(entry.command, "/usr/bin/true");
            }
            other => panic!("expected entry, got {other:?}"),
        }

        match parse_cron_line("@every5 /usr/bin/true", false) {
            ParsedLine::Malformed { .. } => {}
            other => panic!("expected malformed, got {other:?}"),
        }
    }

    #[test]
    fn malformed_entries_do_not_become_valid_entries() {
        let cases = [
            "0 3 * * /usr/bin/true",
            "60 3 * * * /usr/bin/true",
            "0 25 * * * /usr/bin/true",
            "0 3 0 * * /usr/bin/true",
            "0 3 * 13 * /usr/bin/true",
            "0 3 * * 8 /usr/bin/true",
            "0 3 * * * root",
            "0 3 * * *",
        ];
        for line in cases {
            match parse_cron_line(line, true) {
                ParsedLine::Malformed { .. } => {}
                other => panic!("expected malformed for '{line}', got {other:?}"),
            }
        }
    }

    #[test]
    fn anacron_parser_accepts_standard_entries_and_rejects_bad_period() {
        match parse_anacron_line("@daily 5 backup /usr/local/bin/backup") {
            ParsedLine::Entry(entry) => {
                assert_eq!(entry.schedule, "anacron @daily 5 backup");
                assert_eq!(entry.user, Some(String::from("root")));
                assert_eq!(entry.command, "/usr/local/bin/backup");
            }
            other => panic!("expected entry, got {other:?}"),
        }

        match parse_anacron_line("daily 5 backup /usr/local/bin/backup") {
            ParsedLine::Malformed { .. } => {}
            other => panic!("expected malformed, got {other:?}"),
        }
    }

    #[test]
    fn command_tokenizer_handles_quotes_escapes_and_errors() {
        let tokens = split_command("tar -czf '/tmp/a b.tgz' \"$HOME/file\" escaped\\ space")
            .expect("valid command");
        assert_eq!(
            tokens,
            vec![
                String::from("tar"),
                String::from("-czf"),
                String::from("/tmp/a b.tgz"),
                String::from("$HOME/file"),
                String::from("escaped space"),
            ]
        );

        assert!(split_command("echo 'unterminated").is_err());
        assert!(split_command("echo trailing\\").is_err());
        assert!(split_command("   ").is_err());
        assert_eq!(is_env_assignment_token("FOO=bar"), true);
        assert_eq!(is_env_assignment_token("/usr/bin/foo"), false);
    }

    #[test]
    fn path_resolution_detects_writable_directory_before_resolution() {
        let dirs = vec![
            PathDir {
                path: String::from("/tmp"),
                writable: Some(true),
                relative: false,
                has_executable: false,
            },
            PathDir {
                path: String::from("/usr/bin"),
                writable: Some(false),
                relative: false,
                has_executable: true,
            },
        ];
        let resolution = resolve_command_in_path("backup", &dirs);
        assert_eq!(
            resolution.resolved_path,
            Some(String::from("/usr/bin/backup"))
        );
        assert_eq!(resolution.resolved_index, Some(1));
        assert_eq!(resolution.first_writable_index, Some(0));
    }

    #[test]
    fn writable_mode_classification_distinguishes_owners_and_groups() {
        assert_eq!(is_mode_writable_by_unprivileged(0o755, 0, 0), false);
        assert_eq!(is_mode_writable_by_unprivileged(0o777, 0, 0), true);
        assert_eq!(is_mode_writable_by_unprivileged(0o775, 0, 1000), true);
        assert_eq!(is_mode_writable_by_unprivileged(0o775, 0, 0), false);
        assert_eq!(is_mode_writable_by_unprivileged(0o755, 1000, 1000), true);
        assert_eq!(is_mode_writable_by_unprivileged(0o555, 1000, 1000), false);
        assert_eq!(is_mode_writable_by_unprivileged(0o700, 1000, 1000), true);
    }

    #[test]
    fn wildcard_classification_is_contextual() {
        assert_eq!(is_glob_token("*.log"), true);
        assert_eq!(is_glob_token("file?.txt"), true);
        assert_eq!(is_glob_token("[ab].txt"), true);
        assert_eq!(is_glob_token("["), false);
        assert_eq!(is_glob_token("--verbose"), false);
        assert_eq!(is_argument_injection_tool("tar"), true);
        assert_eq!(is_argument_injection_tool("rsync"), true);
        assert_eq!(is_argument_injection_tool("chown"), true);
        assert_eq!(is_argument_injection_tool("curl"), false);
        assert_eq!(executable_basename("/usr/bin/tar"), String::from("tar"));
    }

    #[test]
    fn audit_coverage_tracks_entries_and_keeps_report_valid() {
        let context = ScanContext::collect();
        let mut report = Report::new();
        let path = std::env::temp_dir().join(format!("rusken-cronjob-test-{}", std::process::id()));
        let path_text = path.to_string_lossy().to_string();
        fs::write(
            &path,
            "PATH=/usr/bin:/bin\n0 1 * * * /usr/bin/true\nnot a cron line\n",
        )
        .expect("write temporary crontab");

        {
            let mut audit = Audit {
                context: &context,
                report: &mut report,
                coverage: Coverage::default(),
                checked_parents: BTreeSet::new(),
                checked_location_parents: BTreeSet::new(),
                reported_path_dirs: BTreeSet::new(),
            };
            audit.scan_crontab_file(
                &path_text,
                CrontabFormat::User,
                Some(String::from("root")),
                false,
            );
            assert_eq!(audit.coverage.files_read, 1);
            assert_eq!(audit.coverage.entries, 1);
            assert_eq!(audit.coverage.malformed, 1);
            audit.finish();
        }

        let _ = fs::remove_file(&path);
        assert_eq!(report.validate(), Vec::<String>::new());
        assert_eq!(report.len() > 0, true);
    }
}
