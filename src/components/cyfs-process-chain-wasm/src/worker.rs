//! Dedicated execution for one WasmRuntime. Each queued/running job owns one
//! of the runtime's permits, so callers cannot build an unbounded backlog.
use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use cyfs_process_chain::FunctionResult;
use tokio::sync::{OwnedSemaphorePermit, oneshot};

type Outcome = Result<FunctionResult, String>;

struct Job {
    id: u64,
    deadline: Instant,
    permit: OwnedSemaphorePermit,
    run: Box<dyn FnOnce() -> Outcome + Send>,
    reply: oneshot::Sender<Outcome>,
}

impl Job {
    fn execute(self) {
        if self.reply.is_closed() {
            return;
        }
        let result = if Instant::now() >= self.deadline {
            Err("Wasm worker timed out".into())
        } else {
            catch_unwind(AssertUnwindSafe(self.run))
                .unwrap_or_else(|_| Err("Wasm worker failed: task panicked".into()))
        };
        // The next call from the same client may arrive immediately after send.
        drop(self.permit);
        let _ = self.reply.send(result);
    }
}

#[derive(Default)]
struct State {
    jobs: VecDeque<Job>,
    // Jobs stay FIFO. Prefer the most recently idle thread so a serial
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
    fn next(&self, index: usize) -> Option<Job> {
        let mut state = self.state.lock().unwrap();
        while state.jobs.is_empty() && !state.closed {
            state.idle.push(index);
            state = self.ready[index]
                .wait_while(state, |state| !state.closed && state.idle.contains(&index))
                .unwrap();
        }
        state.jobs.pop_front()
    }
}

// Remove an unstarted job promptly on timeout or caller cancellation. If a
// worker won the race, only that worker can release the job's permit.
struct Pending<'a> {
    queue: &'a Queue,
    id: Option<u64>,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            let mut state = self.queue.state.lock().unwrap();
            if let Some(pos) = state.jobs.iter().position(|job| job.id == id) {
                let job = state.jobs.remove(pos);
                drop(state);
                drop(job);
            }
        }
    }
}

pub(super) struct WorkerPool {
    queue: Arc<Queue>,
}

impl WorkerPool {
    pub(super) fn new(threads: usize) -> Result<Self, String> {
        let pool = Self {
            queue: Arc::new(Queue {
                state: Mutex::default(),
                ready: (0..threads).map(|_| Condvar::new()).collect(),
            }),
        };
        for index in 0..threads {
            let queue = pool.queue.clone();
            thread::Builder::new()
                .name(format!("cyfs-wasm-{index}"))
                .spawn(move || {
                    while let Some(job) = queue.next(index) {
                        job.execute();
                    }
                })
                .map_err(|e| format!("cannot start Wasm worker: {e}"))?;
        }
        Ok(pool)
    }

    pub(super) async fn invoke(
        &self,
        permit: OwnedSemaphorePermit,
        timeout: Duration,
        run: impl FnOnce() -> Outcome + Send + 'static,
    ) -> Outcome {
        let deadline = Instant::now() + timeout;
        let (reply, result) = oneshot::channel();
        let run = Box::new(run);
        let (id, wake) = {
            let mut state = self.queue.state.lock().unwrap();
            let id = state.next_id;
            state.next_id = id.wrapping_add(1);
            state.jobs.push_back(Job {
                id,
                deadline,
                permit,
                run,
                reply,
            });
            (id, state.idle.pop())
        };
        let mut pending = Pending {
            queue: &self.queue,
            id: Some(id),
        };
        if let Some(index) = wake {
            self.queue.ready[index].notify_one();
        }
        let outcome = tokio::time::timeout_at(deadline.into(), result)
            .await
            .map_err(|_| "Wasm worker timed out")?;
        pending.id = None;
        outcome.map_err(|_| "Wasm worker stopped")?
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
    use tokio::sync::Semaphore;

    use super::*;
    use crate::{FunctionValue, WasmRuntime};

    const LIMIT: Duration = Duration::from_secs(5);

    fn success() -> Outcome {
        Ok(FunctionResult::Success(FunctionValue::Null))
    }

    #[tokio::test]
    async fn serial_stream_reuses_the_most_recent_idle_thread() {
        let pool = WorkerPool::new(3).unwrap();
        let permits = Arc::new(Semaphore::new(1));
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
            let permit = permits.clone().try_acquire_owned().unwrap();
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
        assert_eq!(err, "Wasm worker timed out");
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
        let runtime = WasmRuntime::with_dedicated_workers(1, 1).unwrap();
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
        assert_eq!(result.unwrap_err(), "Wasm worker timed out");
        assert!(runtime.acquire().is_err());
        release.send(()).unwrap();
        let permit = tokio::time::timeout(LIMIT, runtime.permits.clone().acquire_owned())
            .await
            .unwrap()
            .unwrap();
        runtime.run_worker(permit, LIMIT, success).await.unwrap();
    }

    #[tokio::test]
    async fn pool_survives_panics_and_exits_after_its_last_owner() {
        assert!(WasmRuntime::with_dedicated_workers(4, 0).is_err());
        assert!(WasmRuntime::with_dedicated_workers(1, 2).is_err());
        assert!(WasmRuntime::with_dedicated_workers(257, 1).is_err());
        let pool = Arc::new(WorkerPool::new(3).unwrap());
        let queue = Arc::downgrade(&pool.queue);
        let permits = Arc::new(Semaphore::new(1));
        let permit = || permits.clone().try_acquire_owned().unwrap();
        let survivor = pool.clone();
        drop(pool);
        let error = survivor
            .invoke(permit(), LIMIT, || panic!("test panic"))
            .await
            .unwrap_err();
        assert!(error.contains("panicked"));
        survivor
            .invoke(permit(), LIMIT, || {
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
