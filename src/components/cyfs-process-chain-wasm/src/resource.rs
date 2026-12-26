//! Admission is shared by all aliases and modules bound to a host-defined group.
//! Only the dedicated queue's mutex protects dispatch credits and running counts.
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use crate::{FunctionError, Kind};
use serde::{Deserialize, Serialize};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Per-runtime hard limits and relative weight for competing Worker queues.
#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WasmResourceGroup {
    pub max_inflight: usize,
    pub max_running: usize,
    #[serde(default = "unit_weight")]
    pub weight: u16,
}

impl WasmResourceGroup {
    pub(super) fn unrestricted(max: usize) -> Self {
        Self {
            max_inflight: max,
            max_running: max,
            weight: 1,
        }
    }
}

fn unit_weight() -> u16 {
    1
}

pub(crate) const DEFAULT_GROUP: &str = "default";

pub(super) struct Group {
    pub index: usize,
    pub name: String,
    inflight: Arc<Semaphore>,
}

impl Group {
    pub fn acquire(&self) -> Result<OwnedSemaphorePermit, FunctionError> {
        self.inflight.clone().try_acquire_owned().map_err(|_| {
            FunctionError::new(
                Kind::GroupInflight,
                format!("Wasm resource group '{}' max_inflight reached", self.name),
            )
        })
    }
}

pub(super) type Groups = BTreeMap<String, Arc<Group>>;

pub(super) struct GroupQueue<T> {
    pending: VecDeque<T>,
    running: usize,
    max_running: usize,
    weight: i64,
    credit: i64,
}

pub(super) enum Scheduler<T> {
    Fifo(VecDeque<T>),
    Fair {
        lines: Vec<GroupQueue<T>>,
        // Only non-empty queues participate, bounded by global admission.
        active: Vec<usize>,
    },
}

impl<T> Scheduler<T> {
    pub fn new(
        max_concurrent: usize,
        mut config: BTreeMap<String, WasmResourceGroup>,
    ) -> Result<(Groups, Self), String> {
        let mut groups = Groups::new();
        if config.is_empty() {
            return Ok((groups, Self::Fifo(VecDeque::new())));
        }
        config
            .entry(DEFAULT_GROUP.into())
            .or_insert(WasmResourceGroup::unrestricted(max_concurrent));
        let mut lines = Vec::with_capacity(config.len());
        for (name, limits) in config {
            if name.trim().is_empty() || name.trim() != name {
                return Err(format!("invalid Wasm resource group name '{name}'"));
            }
            if !(1..=max_concurrent).contains(&limits.max_inflight) {
                return Err(format!(
                    "Wasm resource group '{name}' max_inflight must be between 1 and {max_concurrent}"
                ));
            }
            if !(1..=limits.max_inflight).contains(&limits.max_running) {
                return Err(format!(
                    "Wasm resource group '{name}' max_running must be between 1 and max_inflight"
                ));
            }
            if limits.weight == 0 {
                return Err(format!(
                    "Wasm resource group '{name}' weight must be positive"
                ));
            }
            groups.insert(
                name.clone(),
                Arc::new(Group {
                    index: lines.len(),
                    name,
                    inflight: Arc::new(Semaphore::new(limits.max_inflight)),
                }),
            );
            lines.push(GroupQueue {
                pending: VecDeque::new(),
                running: 0,
                max_running: limits.max_running,
                weight: i64::from(limits.weight),
                credit: 0,
            });
        }
        Ok((
            groups,
            Self::Fair {
                lines,
                active: Vec::new(),
            },
        ))
    }

    // True if waking an idle worker can make progress.
    pub fn push(&mut self, index: usize, job: T) -> bool {
        match self {
            Self::Fifo(queue) => {
                queue.push_back(job);
                true
            }
            Self::Fair { lines, active } => {
                let line = &mut lines[index];
                if line.pending.is_empty() {
                    active.push(index);
                }
                line.pending.push_back(job);
                line.running < line.max_running
            }
        }
    }

    pub fn remove(&mut self, index: usize, matches: impl Fn(&T) -> bool) -> Option<T> {
        match self {
            Self::Fifo(queue) => queue.remove(queue.iter().position(matches)?),
            Self::Fair { lines, active } => {
                let line = &mut lines[index];
                let job = line.pending.remove(line.pending.iter().position(matches)?);
                if line.pending.is_empty() {
                    active.retain(|&i| i != index);
                }
                job
            }
        }
    }

    /// Smooth weighted round robin over runnable queues. Each selection is
    /// one execution opportunity, independent of guest fuel or wall time.
    /// Empty or saturated groups earn nothing. Keep their signed balances
    /// so refilling a one-job queue does not reset its scheduling debt.
    pub fn pop(&mut self) -> Option<(T, Option<usize>)> {
        match self {
            Self::Fifo(queue) => queue.pop_front().map(|job| (job, None)),
            Self::Fair { lines, active } => {
                let mut best = None;
                let mut highest = i64::MIN;
                let mut total = 0;
                for (pos, &index) in active.iter().enumerate() {
                    let line = &mut lines[index];
                    if line.running >= line.max_running {
                        continue;
                    }
                    total += line.weight;
                    line.credit += line.weight;
                    if line.credit > highest {
                        best = Some(pos);
                        highest = line.credit;
                    }
                }
                let pos = best?;
                let index = active[pos];
                let line = &mut lines[index];
                line.credit -= total;
                line.running += 1;
                let job = line.pending.pop_front().unwrap();
                if line.pending.is_empty() {
                    active.remove(pos);
                }
                Some((job, Some(index)))
            }
        }
    }

    // Inline cannot wait on a worker or jump ahead of its own backlog.
    pub fn try_inline(&mut self, index: usize) -> Result<(), Kind> {
        let Self::Fair { lines, .. } = self else {
            unreachable!()
        };
        let line = &mut lines[index];
        if line.running >= line.max_running {
            return Err(Kind::GroupRunning);
        }
        if !line.pending.is_empty() {
            return Err(Kind::GroupBacklog);
        }
        line.running += 1;
        Ok(())
    }

    pub fn finish(&mut self, index: usize) -> bool {
        let Self::Fair { lines, .. } = self else {
            unreachable!()
        };
        let line = &mut lines[index];
        line.running -= 1;
        !line.pending.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn queues() -> Scheduler<usize> {
        let groups = [("a", 4), ("b", 2), ("c", 1)]
            .map(|(name, weight)| {
                (
                    name.to_owned(),
                    WasmResourceGroup {
                        max_inflight: 32,
                        max_running: 1,
                        weight,
                    },
                )
            })
            .into();
        Scheduler::new(128, groups).unwrap().1
    }

    #[test]
    fn weighted_service_and_fifo_for_backlogged_and_refilled_groups() {
        for depth in [1, 16] {
            let mut scheduler = queues();
            for index in 0..3 {
                for seq in 0..depth {
                    scheduler.push(index, seq);
                }
            }
            let mut counts = [0; 3];
            for cycle in 1..=100 {
                for _ in 0..7 {
                    let (seq, group) = scheduler.pop().unwrap();
                    let i = group.unwrap();
                    assert_eq!(seq, counts[i]);
                    counts[i] += 1;
                    scheduler.finish(i);
                    scheduler.push(i, seq + depth);
                }
                assert_eq!(counts, [4 * cycle, 2 * cycle, cycle]);
            }
        }
    }

    #[test]
    fn skip_saturated_and_removed_groups_and_use_available_capacity() {
        let mut scheduler = queues();
        scheduler.push(0, 11);
        assert_eq!(scheduler.pop(), Some((11, Some(0))));
        assert!(!scheduler.push(0, 12));
        assert_eq!(scheduler.pop(), None);
        for seq in 0..100 {
            assert!(scheduler.push(2, seq));
            assert_eq!(scheduler.pop(), Some((seq, Some(2))));
            assert!(!scheduler.finish(2));
        }
        assert!(scheduler.finish(0));
        assert!(scheduler.push(1, 21));
        assert_eq!(scheduler.try_inline(1), Err(Kind::GroupBacklog));
        assert_eq!(scheduler.remove(1, |&n| n == 21), Some(21));
        assert_eq!(scheduler.pop(), Some((12, Some(0))));
        scheduler.finish(0);
        scheduler.try_inline(1).unwrap();
        assert_eq!(scheduler.pop(), None);
        assert!(!scheduler.finish(1));
    }
}
