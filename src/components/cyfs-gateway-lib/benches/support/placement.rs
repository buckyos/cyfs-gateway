//! Optional CPU placement and boundary counters for the loopback benchmark.
//! Never change the affinity of the caller or the entire process.
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::Duration,
};
use tokio::runtime::{Builder, Handle, Runtime};

#[cfg(target_os = "linux")]
pub fn allowed_cpus() -> Result<Vec<usize>, String> {
    // SAFETY: pid 0 is the calling thread. mask has exactly the size passed to
    // libc and all indices queried are within cpu_set_t.
    unsafe {
        let mut mask: libc::cpu_set_t = std::mem::zeroed();
        if libc::sched_getaffinity(0, size_of_val(&mask), &mut mask) != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok((0..libc::CPU_SETSIZE as usize)
            .filter(|&cpu| libc::CPU_ISSET(cpu, &mask))
            .collect())
    }
}

#[cfg(not(target_os = "linux"))]
pub fn allowed_cpus() -> Result<Vec<usize>, String> {
    Err("CPU placement is only available on Linux".into())
}

pub fn bind(cpus: &[usize]) -> Result<(), String> {
    if cpus.is_empty() {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: cpu_set_t accepts an empty bitset and every CPU index is
        // checked before setting its bit. Only this new thread is affected.
        unsafe {
            let mut mask: libc::cpu_set_t = std::mem::zeroed();
            for &cpu in cpus {
                if cpu >= libc::CPU_SETSIZE as usize {
                    return Err(format!("CPU {cpu} exceeds CPU_SETSIZE"));
                }
                libc::CPU_SET(cpu, &mut mask);
            }
            if libc::sched_setaffinity(0, size_of_val(&mask), &mask) != 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
        }
        // A cpuset can silently narrow the requested mask.
        let actual = allowed_cpus()?;
        if actual.len() != cpus.len() || cpus.iter().any(|cpu| !actual.contains(cpu)) {
            return Err(format!("requested CPUs {cpus:?}, got {actual:?}"));
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    Err("CPU placement is only available on Linux".into())
}

#[derive(Debug, Clone)]
pub struct Placement {
    pub mode: &'static str,
    pub order: Vec<usize>,
}

impl Placement {
    pub fn new(
        mode: &str,
        order: Vec<usize>,
        workers: usize,
        clients: usize,
    ) -> Result<Self, String> {
        let mode = match mode {
            "free" if order.is_empty() => {
                return Ok(Self {
                    mode: "free",
                    order,
                });
            }
            "free" => return Err("--cpu-order needs an explicit --affinity mode".into()),
            "producer" => "producer",
            "group" => "group",
            "worker" => "worker",
            _ => return Err("expected free, producer, group or worker".into()),
        };
        let allowed = allowed_cpus()?;
        let count = workers
            .checked_add(clients)
            .and_then(|v| v.checked_add(1))
            .ok_or("CPU count overflow")?;
        let order = if order.is_empty() {
            allowed.iter().take(count).copied().collect()
        } else {
            order
        };
        if order.len() != count
            || order
                .iter()
                .enumerate()
                .any(|(i, cpu)| !allowed.contains(cpu) || order[..i].contains(cpu))
        {
            return Err(format!(
                "need {count} distinct allowed CPUs in gateway, client, producer order, available {allowed:?}"
            ));
        }
        Ok(Self { mode, order })
    }

    pub fn producer(&self) -> &[usize] {
        self.order.last_chunk::<1>().map_or(&[], |cpu| cpu)
    }

    pub fn mask(&self, first: usize, count: usize, index: usize) -> &[usize] {
        match self.mode {
            "producer" => &self.order[..self.order.len() - 1],
            "group" => &self.order[first..first + count],
            "worker" => &self.order[first + index..first + index + 1],
            _ => &[],
        }
    }
}

#[derive(Default)]
pub struct Workers(Vec<PathBuf>);

impl Workers {
    pub fn start(
        name: &'static str,
        first: usize,
        count: usize,
        placement: &Placement,
        interval: Option<u32>,
    ) -> (Runtime, Self) {
        let placement = placement.clone();
        let next = AtomicUsize::new(0);
        let (tx, rx) = mpsc::channel();
        let mut builder = Builder::new_multi_thread();
        if let Some(n) = interval {
            builder.event_interval(n);
        }
        let runtime = builder
            .worker_threads(count)
            .thread_name(name)
            .on_thread_start(move || {
                let index = next.fetch_add(1, Ordering::Relaxed);
                // Startup finishes before the first spawn_blocking call.
                // The callback also runs for later blocking pool threads.
                if index < count {
                    let status =
                        bind(placement.mask(first, count, index)).map(|_| schedstat_path());
                    let _ = tx.send(status);
                }
            })
            .enable_all()
            .build()
            .unwrap();
        let paths = (0..count)
            .filter_map(|_| {
                rx.recv_timeout(Duration::from_secs(10))
                    .expect("runtime startup timed out")
                    .expect("worker CPU placement failed")
            })
            .collect();
        (runtime, Self(paths))
    }

    pub fn snapshot(&self, handle: &Handle) -> Snapshot {
        let rt = handle.metrics();
        let n = rt.num_workers();
        let scheduler = (self.0.len() == n)
            .then(|| {
                let mut total = [0u64; 2];
                for path in &self.0 {
                    let [cpu, wait] = read_schedstat(path)?;
                    total[0] = total[0].checked_add(cpu)?;
                    total[1] = total[1].checked_add(wait)?;
                }
                Some(total)
            })
            .flatten();
        #[cfg(target_has_atomic = "64")]
        let tokio = Some([
            (0..n)
                .map(|i| rt.worker_total_busy_duration(i).as_nanos() as u64)
                .sum(),
            (0..n).map(|i| rt.worker_park_count(i)).sum(),
        ]);
        #[cfg(not(target_has_atomic = "64"))]
        let tokio = None;
        Snapshot { scheduler, tokio }
    }
}

pub fn schedstat_path() -> Option<PathBuf> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let thread = std::fs::read_link("/proc/thread-self").ok()?;
    Some(Path::new("/proc").join(thread).join("schedstat"))
}

pub fn read_schedstat(path: &Path) -> Option<[u64; 2]> {
    let data = std::fs::read_to_string(path).ok()?;
    let mut fields = data.split_whitespace();
    Some([fields.next()?.parse().ok()?, fields.next()?.parse().ok()?])
}

#[derive(Default)]
pub struct Pools {
    pub gateway: Workers,
    pub client: Workers,
    pub producer: Vec<usize>,
}

pub struct Snapshot {
    // Linux CPU time and runnable wait in nanoseconds, summed over workers.
    pub scheduler: Option<[u64; 2]>,
    // Tokio busy wall time in nanoseconds and total park calls.
    pub tokio: Option<[u64; 2]>,
}

pub fn delta(start: Option<[u64; 2]>, end: Option<[u64; 2]>) -> Option<[u64; 2]> {
    let start = start?;
    let end = end?;
    let first = end[0].checked_sub(start[0])?;
    let second = end[1].checked_sub(start[1])?;
    (first > 0).then_some([first, second])
}

impl Snapshot {
    pub fn since(self, start: Self) -> Self {
        Self {
            scheduler: delta(start.scheduler, self.scheduler),
            tokio: delta(start.tokio, self.tokio),
        }
    }
}
