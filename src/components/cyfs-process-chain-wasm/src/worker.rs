//! Dedicated execution for one WasmRuntime. Each queued/running job owns one
//! of the runtime's permits, so callers cannot build an unbounded backlog.
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use tokio::sync::oneshot;

use crate::resource::{Group, Groups, Scheduler};
use crate::{Admission, FunctionError, Kind, Outcome, WasmResourceGroup, worker_timeout};

struct Job {
    id: u64,
    deadline: Instant,
    permit: Admission,
    run: Box<dyn FnOnce() -> Outcome + Send>,
    reply: oneshot::Sender<Outcome>,
}

impl Job {
    fn execute(mut self, running: Option<Running<'_>>) {
        if self.reply.is_closed() {
            return;
        }
        let result = if Instant::now() >= self.deadline {
            Err(worker_timeout())
        } else {
            let _execution = self.permit.activity.start();
            catch_unwind(AssertUnwindSafe(self.run)).unwrap_or_else(|_| {
                Err(FunctionError::new(
                    Kind::WorkerFailure,
                    "Wasm worker failed: task panicked",
                ))
            })
        };
        // The next call from the same client may arrive immediately after send.
        drop(running);
        drop(self.permit);
        let _ = self.reply.send(result);
    }
}

struct State {
    jobs: Scheduler<Job>,
    // Prefer the most recently idle thread so a serial
    // stream can keep using a warm allocator and cache.
    idle: Vec<usize>,
    next_id: u64,
    closed: bool,
}

struct Queue {
    state: Mutex<State>,
    ready: Vec<Condvar>,
}

impl Queue {
    fn next(&self, index: usize) -> Option<(Job, Option<Running<'_>>)> {
        let mut state = self.state.lock().unwrap();
        loop {
            if let Some((job, group)) = state.jobs.pop() {
                let running = group.map(|group| Running {
                    queue: self,
                    group,
                    inline: false,
                });
                return Some((job, running));
            }
            if state.closed {
                return None;
            }
            state.idle.push(index);
            state = self.ready[index]
                .wait_while(state, |state| !state.closed && state.idle.contains(&index))
                .unwrap();
        }
    }
}

pub(super) struct Running<'a> {
    queue: &'a Queue,
    group: usize,
    inline: bool,
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        let mut state = self.queue.state.lock().unwrap();
        // A finishing worker polls the queue again itself. An Inline caller
        // must wake a sleeper if it just unblocked a queued Worker call.
        let pending = state.jobs.finish(self.group);
        if self.inline
            && pending
            && let Some(index) = state.idle.pop()
        {
            drop(state);
            self.queue.ready[index].notify_one();
        }
    }
}

// Remove an unstarted job promptly on timeout or caller cancellation. If a
// worker won the race, only that worker can release the job's permit.
pub(super) struct Pending<'a> {
    queue: &'a Queue,
    group: usize,
    id: Option<u64>,
    deadline: Instant,
    result: oneshot::Receiver<Outcome>,
}

impl Pending<'_> {
    pub(super) async fn wait(mut self) -> Outcome {
        let outcome = tokio::time::timeout_at(self.deadline.into(), &mut self.result)
            .await
            .map_err(|_| worker_timeout())?;
        self.id = None;
        outcome.map_err(|_| FunctionError::new(Kind::WorkerFailure, "Wasm worker stopped"))?
    }
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            let mut state = self.queue.state.lock().unwrap();
            let job = state.jobs.remove(self.group, |job| job.id == id);
            drop(state);
            drop(job);
        }
    }
}

pub(super) struct WorkerPool {
    queue: Arc<Queue>,
    groups: Groups,
}

// Keep the scheduler lock from the failed Inline check through publication
// at the tail. A new arrival cannot slip into a just-released slot ahead of
// this caller. Neither execution nor an async wait holds this guard.
pub(super) struct Busy<'a> {
    pool: &'a WorkerPool,
    group: &'a Group,
    state: MutexGuard<'a, State>,
    reason: Kind,
}

impl<'a> Busy<'a> {
    pub(super) fn reject(self) -> FunctionError {
        drop(self.state);
        let reason = if self.reason == Kind::GroupRunning {
            "max_running reached"
        } else {
            "worker queued"
        };
        FunctionError::new(
            self.reason,
            format!("Wasm resource group '{}' {reason}", self.group.name),
        )
    }

    pub(super) fn enqueue(
        self,
        mut permit: Admission,
        timeout: Duration,
        run: impl FnOnce() -> Outcome + Send + 'static,
    ) -> Result<Pending<'a>, FunctionError> {
        crate::worker_runtime()?;
        permit.activity.enqueue_fallback(self.reason);
        Ok(self.pool.submit(Some(self.state), permit, timeout, run))
    }
}

impl WorkerPool {
    pub(super) fn new(
        threads: usize,
        max_concurrent: usize,
        config: BTreeMap<String, WasmResourceGroup>,
    ) -> Result<Self, String> {
        let (groups, jobs) = Scheduler::new(max_concurrent, config)?;
        let pool = Self {
            groups,
            queue: Arc::new(Queue {
                state: Mutex::new(State {
                    jobs,
                    idle: Vec::with_capacity(threads),
                    next_id: 0,
                    closed: false,
                }),
                ready: (0..threads).map(|_| Condvar::new()).collect(),
            }),
        };
        for index in 0..threads {
            let queue = pool.queue.clone();
            thread::Builder::new()
                .name(format!("cyfs-wasm-{index}"))
                .spawn(move || {
                    while let Some((job, running)) = queue.next(index) {
                        job.execute(running);
                    }
                })
                .map_err(|e| format!("cannot start Wasm worker: {e}"))?;
        }
        Ok(pool)
    }

    pub(super) fn group(&self, name: &str) -> Option<Arc<Group>> {
        self.groups.get(name).cloned()
    }

    pub(super) fn try_inline<'a>(&'a self, group: &'a Group) -> Result<Running<'a>, Busy<'a>> {
        let mut state = self.queue.state.lock().unwrap();
        if let Err(reason) = state.jobs.try_inline(group.index) {
            return Err(Busy {
                pool: self,
                group,
                state,
                reason,
            });
        }
        Ok(Running {
            queue: &self.queue,
            group: group.index,
            inline: true,
        })
    }

    pub(super) async fn invoke(
        &self,
        permit: Admission,
        timeout: Duration,
        run: impl FnOnce() -> Outcome + Send + 'static,
    ) -> Outcome {
        self.submit(None, permit, timeout, run).wait().await
    }

    fn submit<'a>(
        &'a self,
        locked: Option<MutexGuard<'a, State>>,
        permit: Admission,
        timeout: Duration,
        run: impl FnOnce() -> Outcome + Send + 'static,
    ) -> Pending<'a> {
        let deadline = Instant::now() + timeout;
        let (reply, result) = oneshot::channel();
        let run = Box::new(run);
        let group = permit.group.as_ref().map_or(0, |(index, _)| *index);
        let (id, wake) = {
            let mut state = locked.unwrap_or_else(|| self.queue.state.lock().unwrap());
            let id = state.next_id;
            state.next_id = id.wrapping_add(1);
            let eligible = state.jobs.push(
                group,
                Job {
                    id,
                    deadline,
                    permit,
                    run,
                    reply,
                },
            );
            (id, if eligible { state.idle.pop() } else { None })
        };
        let pending = Pending {
            queue: &self.queue,
            group,
            id: Some(id),
            deadline,
            result,
        };
        if let Some(index) = wake {
            self.queue.ready[index].notify_one();
        }
        pending
    }
}

impl Drop for WorkerPool {
    fn drop(&mut self) {
        // The workers own only the queue. Never join from a Tokio task during
        // a reload, or wait for a cancelled but still fuel-bounded guest.
        self.queue.state.lock().unwrap().closed = true;
        for ready in &self.queue.ready {
            ready.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;

    use super::*;
    use crate::{FunctionResult, FunctionValue, WasmRuntime};

    const LIMIT: Duration = Duration::from_secs(5);

    fn success() -> Outcome {
        Ok(FunctionResult::Success(FunctionValue::Null))
    }

    #[tokio::test]
    async fn serial_stream_reuses_the_most_recent_idle_thread() {
        let runtime = WasmRuntime::with_dedicated_workers(3, 3).unwrap();
        let pool = runtime.workers.as_ref().unwrap();
        let mut last = None;
        for _ in 0..3 {
            // Wait until every thread has parked, including at startup.
            let index = tokio::time::timeout(LIMIT, async {
                loop {
                    {
                        let state = pool.queue.state.lock().unwrap();
                        if state.idle.len() == 3 {
                            break *state.idle.last().unwrap();
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .unwrap();
            assert_eq!(*last.get_or_insert(index), index);
            let permit = runtime.acquire().unwrap();
            pool.invoke(permit, LIMIT, move || {
                assert_eq!(
                    thread::current().name().unwrap(),
                    format!("cyfs-wasm-{index}")
                );
                success()
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn cancellation_and_timeout_unlink_queued_jobs_without_releasing_running_work() {
        let runtime = WasmRuntime::with_dedicated_workers(2, 1).unwrap();
        let (started, ready) = oneshot::channel();
        let (release, wait) = mpsc::channel();
        let first = runtime.clone();
        let running = tokio::spawn(async move {
            first
                .run_worker(first.acquire().unwrap(), LIMIT, move || {
                    started.send(()).unwrap();
                    wait.recv_timeout(LIMIT).unwrap();
                    success()
                })
                .await
        });
        tokio::time::timeout(LIMIT, ready).await.unwrap().unwrap();

        let ran = Arc::new(AtomicBool::new(false));
        let queued = || {
            let flag = ran.clone();
            move || {
                flag.store(true, Ordering::SeqCst);
                success()
            }
        };
        let mut second = Box::pin(runtime.run_worker(runtime.acquire().unwrap(), LIMIT, queued()));
        tokio::select! {
            biased;
            result = &mut second => panic!("queued job finished: {result:?}"),
            _ = std::future::ready(()) => {}
        }
        assert!(runtime.acquire().is_err());
        drop(second);
        assert_eq!(runtime.permits.available_permits(), 1);

        let err = runtime
            .run_worker(
                runtime.acquire().unwrap(),
                Duration::from_millis(5),
                queued(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.kind, Kind::WorkerTimeout);
        assert_eq!(runtime.permits.available_permits(), 1);
        running.abort();
        assert!(running.await.unwrap_err().is_cancelled());
        assert_eq!(runtime.permits.available_permits(), 1);

        release.send(()).unwrap();
        runtime
            .run_worker(runtime.acquire().unwrap(), LIMIT, success)
            .await
            .unwrap();
        assert_eq!(runtime.permits.available_permits(), 2);
        assert!(!ran.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn timed_out_running_work_holds_capacity_until_it_finishes() {
        let group = WasmResourceGroup {
            max_inflight: 1,
            max_running: 1,
            weight: 1,
        };
        let runtime = WasmRuntime::with_resource_groups(2, 1, [("app".into(), group)].into())
            .unwrap()
            .for_group("app")
            .unwrap();
        let (release, wait) = mpsc::channel();
        let (started, ready) = oneshot::channel();
        let job = runtime.run_worker(
            runtime.acquire().unwrap(),
            Duration::from_millis(100),
            move || {
                started.send(()).unwrap();
                wait.recv_timeout(LIMIT).unwrap();
                success()
            },
        );
        let (started, result) = tokio::join!(ready, job);
        started.unwrap();
        assert_eq!(result.unwrap_err().kind, Kind::WorkerTimeout);
        let stats = runtime.metrics().snapshot().totals;
        assert_eq!(
            (stats.inflight, stats.running, stats.execution.count),
            (1, 1, 0)
        );
        assert!(runtime.acquire().is_err());
        assert_eq!(runtime.permits.available_permits(), 1);
        release.send(()).unwrap();
        // A later job from another group can start only after the timed-out
        // job releases the worker. No timing assumptions about permit drop order.
        let other = runtime.for_group("default").unwrap();
        other
            .run_worker(other.acquire().unwrap(), LIMIT, success)
            .await
            .unwrap();
        let stats = runtime.metrics().snapshot();
        let app = &stats.groups["app"].counters;
        assert_eq!((app.inflight, app.running, app.execution.count), (0, 0, 1));
        assert!(app.execution.max_ns > 0);
        runtime
            .run_worker(runtime.acquire().unwrap(), LIMIT, success)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn pool_survives_panics_and_exits_after_its_last_owner() {
        assert!(WasmRuntime::with_dedicated_workers(4, 0).is_err());
        assert!(WasmRuntime::with_dedicated_workers(1, 2).is_err());
        assert!(WasmRuntime::with_dedicated_workers(257, 1).is_err());
        let runtime = WasmRuntime::with_dedicated_workers(3, 3).unwrap();
        let queue = Arc::downgrade(&runtime.workers.as_ref().unwrap().queue);
        let survivor = runtime.clone();
        drop(runtime);
        let error = survivor
            .run_worker(survivor.acquire().unwrap(), LIMIT, || panic!("test panic"))
            .await
            .unwrap_err();
        assert_eq!(error.kind, Kind::WorkerFailure);
        assert!(error.message.contains("panicked"));
        survivor
            .run_worker(survivor.acquire().unwrap(), LIMIT, || {
                assert!(thread::current().name().unwrap().starts_with("cyfs-wasm-"));
                success()
            })
            .await
            .unwrap();

        drop(survivor);
        tokio::time::timeout(LIMIT, async {
            while queue.upgrade().is_some() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
    }
}
