//! Which machines, points and disks come from which.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use anyhow::Result;
use virtax::{Client, Machine, Point};

/// A machine or a point, and what it was made from.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Node {
    text: String,
    from: Option<String>,
}

pub struct Map {
    pub machines: Vec<Machine>,
    pub points: Vec<Point>,
    family: Family,
}

/// The tree alone, by id.
#[derive(Default)]
struct Family(BTreeMap<String, Node>);

impl Map {
    pub async fn read(client: &Client) -> Result<Self> {
        let machines = client.machines().list();
        let points = client.points().list();
        let (machines, points) = tokio::try_join!(machines, points)?;
        let mut family = Family::default();
        for machine in &machines {
            let on = machine
                .on
                .as_ref()
                .map(|on| format!(" on {on}"))
                .unwrap_or_default();
            let text = format!(
                "machine {} \"{}\" {}{on}",
                machine.id, machine.name, machine.phase
            );
            family.add(
                machine.id.as_str(),
                text,
                machine.from.as_ref().map(|id| id.as_str()),
            );
        }
        for point in &points {
            let text = format!("point {} \"{}\"", point.id, point.name);
            family.add(point.id.as_str(), text, Some(point.of.as_str()));
        }
        Ok(Self {
            machines,
            points,
            family,
        })
    }

    pub fn tree(&self) -> String {
        self.family.tree()
    }
}

impl Family {
    fn add(&mut self, id: &str, text: String, from: Option<&str>) {
        self.0.insert(
            id.into(),
            Node {
                text,
                from: from.map(Into::into),
            },
        );
    }

    fn tree(&self) -> String {
        let mut children: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        let mut roots = BTreeSet::new();
        for (id, node) in &self.0 {
            match &node.from {
                Some(from) => {
                    children.entry(from).or_default().push(id);
                    if !self.0.contains_key(from) {
                        roots.insert(from.as_str());
                    }
                }
                None => {
                    roots.insert(id);
                }
            }
        }
        let mut out = String::new();
        for root in roots {
            self.branch(root, 0, &children, &mut out);
        }
        out
    }

    fn branch(
        &self,
        id: &str,
        depth: usize,
        children: &BTreeMap<&str, Vec<&str>>,
        out: &mut String,
    ) {
        let text = self
            .0
            .get(id)
            .map_or_else(|| format!("{id} (removed)"), |node| node.text.clone());
        let _ = writeln!(out, "{}{text}", "  ".repeat(depth));
        for child in children.get(id).into_iter().flatten() {
            self.branch(child, depth + 1, children, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn family() -> Family {
        let mut family = Family::default();
        for (id, from) in [
            ("mch_1", None),
            ("pnt_1", Some("mch_1")),
            ("mch_2", Some("pnt_1")),
            ("pnt_2", Some("mch_2")),
            ("pnt_3", Some("mch_gone")),
        ] {
            family.add(id, id.into(), from);
        }
        family
    }

    #[test]
    fn the_tree_shows_what_a_removed_machine_left() {
        assert_eq!(
            family().tree(),
            "mch_1\n  pnt_1\n    mch_2\n      pnt_2\nmch_gone (removed)\n  pnt_3\n"
        );
    }
}
