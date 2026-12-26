//! What to put back if a rotation is interrupted.
//!
//! Every step of a rotation can be done again, so the next one does not go on
//! where this one stopped: it begins anew, and finds less to do. What it could
//! not find out is how the operator's machines were before Retcon touched them.
//! That is written here first, on disk, and struck out once it is so again.
//! There is no key in it.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use virtax::{Action, Egress, Machine, Phase, Ports, Protocol, Rule};

use crate::machine::arrive;
use crate::point::{LABEL, REPLACES};
use crate::rotate::Rotation;

/// How a machine was before Retcon touched it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Before {
    phase: String,
    /// What each of its nets let out.
    nets: BTreeMap<String, Out>,
}

/// An `Egress`, as it is written to disk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Out {
    Everything,
    Nothing,
    Rules(Vec<Let>),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Let {
    allow: bool,
    to: String,
    protocol: Option<String>,
    /// From, to: both included.
    ports: Vec<(u16, u16)>,
}

impl From<&Egress> for Out {
    fn from(egress: &Egress) -> Self {
        let rule = |rule: &Rule| Let {
            allow: rule.action == Action::Allow,
            to: rule.to.clone(),
            protocol: rule.protocol.map(|protocol| protocol.to_string()),
            ports: rule
                .ports
                .iter()
                .map(|ports| match *ports {
                    Ports::One(port) => (port, port),
                    Ports::Span(from, to) => (from, to),
                })
                .collect(),
        };
        match egress {
            Egress::Everything => Self::Everything,
            Egress::Nothing => Self::Nothing,
            Egress::Rules(rules) => Self::Rules(rules.iter().map(rule).collect()),
        }
    }
}

impl Out {
    fn egress(&self) -> Result<Egress> {
        let rule = |rule: &Let| -> Result<Rule> {
            let mut to = if rule.allow {
                Rule::allow(&rule.to)
            } else {
                Rule::deny(&rule.to)
            };
            if let Some(protocol) = &rule.protocol {
                to = to.protocol(
                    protocol
                        .parse::<Protocol>()
                        .map_err(|error| anyhow!("{error}"))?,
                );
            }
            for (from, until) in &rule.ports {
                to = to.ports(if from == until {
                    Ports::One(*from)
                } else {
                    Ports::Span(*from, *until)
                });
            }
            Ok(to)
        };
        Ok(match self {
            Self::Everything => Egress::Everything,
            Self::Nothing => Egress::Nothing,
            Self::Rules(rules) => Egress::Rules(rules.iter().map(rule).collect::<Result<_>>()?),
        })
    }
}

impl From<&Machine> for Before {
    fn from(machine: &Machine) -> Self {
        let nets = machine
            .shape
            .nets()
            .map(|net| (net.name.clone(), Out::from(&net.egress)));
        Self {
            phase: machine.phase.to_string(),
            nets: nets.collect(),
        }
    }
}

pub struct Journal {
    path: PathBuf,
    machines: Mutex<BTreeMap<String, Before>>,
    /// Held for as long as the rotation goes on: there is one at a time.
    _lock: File,
}

impl Journal {
    pub fn open(path: &Path) -> Result<Self> {
        let directory = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::create_dir_all(directory)
            .with_context(|| format!("making {}", directory.display()))?;
        let lock = File::create(path.with_extension("lock"))?;
        if lock.try_lock().is_err() {
            bail!("another rotation has {}", path.display());
        }
        let machines = match std::fs::read(path) {
            Ok(text) => serde_json::from_slice(&text)
                .with_context(|| format!("reading {}", path.display()))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(error.into()),
        };
        Ok(Self {
            path: path.to_owned(),
            machines: Mutex::new(machines),
            _lock: lock,
        })
    }

    fn change(&self, change: impl FnOnce(&mut BTreeMap<String, Before>) -> bool) -> Result<bool> {
        let mut machines = self.machines.lock().unwrap_or_else(PoisonError::into_inner);
        let changed = change(&mut machines);
        if changed {
            let new = self.path.with_extension("new");
            let mut file = File::create(&new)?;
            file.write_all(&serde_json::to_vec_pretty(&*machines)?)?;
            file.sync_all()?;
            std::fs::rename(&new, &self.path).context("writing the journal")?;
        }
        Ok(changed)
    }

    /// To be called before a machine is changed for a while. False if it was
    /// already: then whoever did so also puts it back.
    pub fn remember(&self, machine: &Machine) -> Result<bool> {
        if machine.labels.contains_key(LABEL) {
            return Ok(false);
        }
        let id = machine.id.to_string();
        self.change(|machines| {
            let new = !machines.contains_key(&id);
            machines.entry(id).or_insert_with(|| Before::from(machine));
            new
        })
    }

    pub fn forget(&self, id: &str) -> Result<()> {
        self.change(|machines| machines.remove(id).is_some())
            .map(drop)
    }

    fn all(&self) -> BTreeMap<String, Before> {
        self.machines
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Rotation {
    /// Puts back what an interrupted rotation left: first the operator's
    /// machines, then away with everything of its own.
    pub async fn recover(&self) -> Result<()> {
        for (id, before) in self.journal.all() {
            match self.put_back(&id, &before).await {
                Ok(true) => println!(
                    "  machine {id}: {} again, as before the interruption",
                    before.phase
                ),
                Ok(false) => println!("  machine {id}: gone since the interruption"),
                Err(error) => {
                    return Err(error).with_context(|| format!("putting machine {id} back"));
                }
            }
            self.journal.forget(&id)?;
        }
        for machine in self.client.machines().list().await? {
            if machine.labels.contains_key(LABEL) {
                self.discard(&machine).await?;
            }
        }
        let points = self.client.points().list().await?;
        for point in &points {
            // A new point whose old one is still there: it is made again.
            let twice = point
                .labels
                .get(REPLACES)
                .is_some_and(|old| points.iter().any(|each| each.id.as_str() == old));
            if point.labels.contains_key(LABEL) || twice {
                self.client.point(&point.id).remove().await?;
            }
        }
        for disk in self.client.disks().list().unused().await? {
            if disk.labels.contains_key(LABEL) && !disk.frozen {
                self.client.disk(&disk.id).remove().await?;
            }
        }
        for network in self.client.networks().list().await? {
            if network.labels.contains_key(LABEL) {
                self.client.network(&network.id).remove().await?;
            }
        }
        Ok(())
    }

    /// False if the machine is gone.
    async fn put_back(&self, id: &str, before: &Before) -> Result<bool> {
        let machines = self.client.machines().list().await?;
        let Some(machine) = machines.iter().find(|machine| machine.id.as_str() == id) else {
            return Ok(false);
        };
        let handle = self.client.machine(machine);
        let wanted: Phase = before.phase.parse().map_err(|error| anyhow!("{error}"))?;
        // A step may still be on its way.
        let mut phase = handle.get().await?.phase;
        for _ in 0..60 {
            if matches!(
                phase,
                Phase::Running | Phase::Paused | Phase::Hibernated | Phase::Stopped
            ) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            phase = handle.get().await?.phase;
        }
        if wanted == Phase::Hibernated && matches!(phase, Phase::Running | Phase::Paused) {
            arrive("hibernating", handle.hibernate().wait()).await?;
        }
        if wanted != Phase::Hibernated && phase == Phase::Hibernated {
            arrive("waking", handle.wake().wait()).await?;
            phase = Phase::Running;
        }
        if wanted == Phase::Running && phase == Phase::Paused {
            arrive("resuming", handle.resume().wait()).await?;
        }
        if wanted == Phase::Paused && phase == Phase::Running {
            arrive("pausing", handle.pause().wait()).await?;
        }
        for (net, out) in &before.nets {
            handle.egress(net, out.egress()?).await?;
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn egress_is_the_same_after_the_disk() {
        let rules = Egress::Rules(vec![
            Rule::allow("10.0.0.0/8")
                .protocol(Protocol::Tcp)
                .ports(Ports::One(443))
                .ports(Ports::Span(8000, 9000)),
            Rule::deny("0.0.0.0/0"),
        ]);
        for egress in [Egress::Everything, Egress::Nothing, rules] {
            let text = serde_json::to_string(&Out::from(&egress)).unwrap();
            assert_eq!(
                serde_json::from_str::<Out>(&text)
                    .unwrap()
                    .egress()
                    .unwrap(),
                egress
            );
        }
    }

    #[test]
    fn a_journal_is_read_again_and_has_one_owner() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("a/journal.json");
        let before = Before {
            phase: "running".into(),
            nets: BTreeMap::from([("eth0".into(), Out::Nothing)]),
        };
        let journal = Journal::open(&path).unwrap();
        journal
            .change(|machines| machines.insert("mch_1".into(), before.clone()).is_none())
            .unwrap();
        assert!(Journal::open(&path).is_err(), "one at a time");
        drop(journal);
        let journal = Journal::open(&path).unwrap();
        assert_eq!(journal.all()["mch_1"], before);
        journal.forget("mch_1").unwrap();
        drop(journal);
        assert!(Journal::open(&path).unwrap().all().is_empty());
    }
}
