use std::fmt;
use std::io::IsTerminal;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Ok,
    Warn,
    Fail,
    Info,
}

impl Level {
    fn color(&self) -> &'static str {
        match self {
            Level::Ok => "\x1b[32m",
            Level::Warn => "\x1b[33m",
            Level::Fail => "\x1b[31m",
            Level::Info => "\x1b[36m",
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            Level::Ok => "Ok",
            Level::Warn => "Warning",
            Level::Fail => "Failed",
            Level::Info => "Info",
        }
    }
}

pub struct Finding {
    pub level: Level,
    pub category: &'static str,
    pub title: String,
    pub detail: String,
}

pub struct Report {
    findings: Vec<Finding>,
}

impl Report {
    pub fn new() -> Self {
        Self {
            findings: Vec::new(),
        }
    }
    pub fn add(
        &mut self,
        level: Level,
        category: &'static str,
        title: impl Into<String>,
        detail: impl Into<String>,
    ) {
        self.findings.push(Finding {
            level,
            category,
            title: title.into(),
            detail: detail.into(),
        });
    }
    pub fn has_findings(&self) -> bool {
        self.findings
            .iter()
            .any(|f| matches!(f.level, Level::Warn | Level::Fail))
    }
    pub fn print(&self) {
        let color = std::io::stdout().is_terminal();
        let mut current = "";
        for f in &self.findings {
            if f.category != current {
                if !current.is_empty() {
                    println!();
                }
                println!("{}", f.category.to_uppercase());
                current = f.category;
            }
            if color {
                println!(
                    "	{}[{}]\x1b[0m {:<28} {}",
                    f.level.color(),
                    f.level.label(),
                    f.title,
                    f.detail
                );
            } else {
                println!("	[{}] {:<28} {}", f.level.label(), f.title, f.detail)
            }
        }
        let count = |lv: Level| self.findings.iter().filter(|f| f.level == lv).count();
        println!(
            "\nSummary: {} Ok, {} Warning, {} Failed",
            count(Level::Ok),
            count(Level::Warn),
            count(Level::Fail)
        );
    }
}

impl fmt::Debug for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.label())
    }
}
