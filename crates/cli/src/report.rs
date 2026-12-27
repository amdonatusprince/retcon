//! What a rotation did, step by step, and what a scan found after it.

use std::fmt;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use retcon_core::wire::ByName;
use serde::Serialize;

use crate::machine::Repaired;
use crate::scan::Findings;

/// The last one, from which metrics are made.
pub const LAST: &str = "/var/lib/retcon/report.json";

#[derive(Serialize)]
pub struct Report {
    /// The keys, by the start of their hashes.
    pub old: String,
    pub new: String,
    pub secret: String,
    /// Seconds since 1970.
    pub began: u64,
    pub seconds: f64,
    pub steps: Vec<Step>,
    pub machines: ByName<Repaired>,
    /// Each point that had the key, and the one that took its place.
    pub points: ByName<String>,
    /// Whether the operator gave a command that proves the new key.
    pub checked: bool,
    /// Machines a request from outside woke, and the seconds until its answer.
    pub woken: ByName<f64>,
    /// Copies on the drive before anything was done.
    pub on_the_drive: u64,
    /// The scan at the end, of all machines and the drive.
    pub after: Option<Findings>,
    /// What is left to the operator.
    pub problems: Vec<String>,
    #[serde(skip)]
    clock: Instant,
    #[serde(skip)]
    step: Instant,
}

#[derive(Serialize)]
pub struct Step {
    pub name: &'static str,
    pub seconds: f64,
}

impl Report {
    pub fn new(old: String, new: String, checked: bool) -> Self {
        let now = Instant::now();
        Self {
            old,
            new,
            secret: String::new(),
            began: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs()),
            seconds: 0.0,
            steps: Vec::new(),
            machines: ByName::new(),
            points: ByName::new(),
            checked,
            woken: ByName::new(),
            on_the_drive: 0,
            after: None,
            problems: Vec::new(),
            clock: now,
            step: now,
        }
    }

    /// Ends the step before this one.
    pub fn step(&mut self, name: &'static str) {
        self.end();
        self.steps.push(Step { name, seconds: 0.0 });
    }

    pub fn end(&mut self) {
        if let Some(last) = self.steps.last_mut() {
            last.seconds = self.step.elapsed().as_secs_f64();
        }
        self.step = Instant::now();
        self.seconds = self.clock.elapsed().as_secs_f64();
    }

    /// The old key is nowhere, and nothing is left to do.
    pub fn is_done(&self) -> bool {
        self.problems.is_empty() && self.after.as_ref().is_some_and(Findings::is_clean)
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "\n{} -> {} ({})", self.old, self.new, self.secret)?;
        for step in &self.steps {
            writeln!(f, "  {:<36} {:>7.1} s", step.name, step.seconds)?;
        }
        writeln!(f, "  {:<36} {:>7.1} s", "in all", self.seconds)?;
        writeln!(f, "machines repaired: {}", self.machines.len())?;
        writeln!(f, "points replaced:   {}", self.points.len())?;
        if let Some(after) = &self.after {
            writeln!(
                f,
                "copies on the drive: {} before, {} now",
                self.on_the_drive,
                after.pool.copies()
            )?;
        }
        for (machine, seconds) in &self.woken {
            writeln!(
                f,
                "{machine}: woken by a request, which was answered in {seconds:.1} s"
            )?;
        }
        for (machine, done) in &self.machines {
            if done.files.is_none() || self.checked && !done.checked {
                writeln!(f, "{machine}: {done}")?;
            }
        }
        if !self.checked {
            writeln!(
                f,
                "not checked: with no --check, nothing shows that the programs work with the new key"
            )?;
        }
        for problem in &self.problems {
            writeln!(f, "! {problem}")?;
        }
        match self.is_done() {
            true => writeln!(f, "DONE: the old key is nowhere on this worker"),
            false => writeln!(
                f,
                "NOT DONE: see above, and run it again once that is settled"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_done_only_with_a_clean_scan_and_no_problem() {
        let mut report = Report::new("a".into(), "b".into(), true);
        assert!(!report.is_done(), "nothing was scanned yet");
        report.after = Some(Findings::default());
        assert!(report.is_done());
        report.problems.push("a point could not be repaired".into());
        assert!(!report.is_done());
        assert!(report.to_string().contains("NOT DONE"));
    }

    #[test]
    fn steps_are_timed_one_after_another() {
        let mut report = Report::new("a".into(), "b".into(), false);
        report.step("one");
        std::thread::sleep(std::time::Duration::from_millis(20));
        report.step("two");
        report.end();
        assert!(
            report.steps[0].seconds >= 0.02 && report.steps[1].seconds < report.steps[0].seconds
        );
        assert!(report.to_string().contains("not checked"));
    }
}
