// III-IV
// Copyright 2023 Julio Merino
//
// Licensed under the Apache License, Version 2.0 (the "License"); you may not
// use this file except in compliance with the License.  You may obtain a copy
// of the License at:
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
// WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.  See the
// License for the specific language governing permissions and limitations
// under the License.

//! Background task to extract tasks from the queue and run them.

use crate::db;
use crate::model::{ExecError, ExecResult, RunnableTask, TaskResult};
use futures::channel::mpsc::{self, Sender};
use futures::future::join_all;
use futures::stream::StreamExt;
use futures::{Future, SinkExt};
use iii_iv_core::clocks::Clock;
use iii_iv_core::config::Options;
use iii_iv_core::db::{Db, DbError};
use iii_iv_core::driver::{DriverError, DriverResult};
use log::{info, warn};
use serde::de::DeserializeOwned;
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;

/// Default batch size.
const DEFAULT_BATCH_SIZE: u16 = 1024;

/// Default value for the `consume_all` setting.
const DEFAULT_CONSUME_ALL: bool = true;

/// Default max runs for a task.
const DEFAULT_MAX_RUNS: u8 = 16;

/// Default maximum runtime.  We assume that we run on Azure Functions with the default maximum
/// runtime of the Consumption Plan, which is 5 minutes.
const DEFAULT_MAX_RUNTIME: Duration = Duration::from_secs(5 * 60);

/// Default delay by which to retry a task that asks to be retried with the default delay.
const DEFAULT_RETRY_DELAY: Duration = Duration::from_secs(5 * 60);

/// Configuration options for the queue worker.
#[derive(Clone, Options)]
#[options(prefix = "WORKER")]
pub struct WorkerOptions {
    /// Number of tasks to try to process during each processing cycle.
    #[option(default = DEFAULT_BATCH_SIZE)]
    pub batch_size: u16,

    /// If tasks exist after processing a batch, continue processing the next batch immediately
    /// without waiting for the next notification.  Typically useful for testing only.
    #[option(default = DEFAULT_CONSUME_ALL)]
    pub consume_all: bool,

    /// Number of times a task is allowed to run before being abandoned.
    #[option(default = DEFAULT_MAX_RUNS)]
    pub max_runs: u8,

    /// Maximum amount of time a task is expected to run.
    ///
    /// This is used to compute task timeouts and thus to decide when it is safe to start retrying
    /// a previously-running task.  This time should be longer than a task is ever allowed to run,
    /// which currently relies on the Azure Functions runtime (or some other serverless runtime)
    /// to cancel execution.
    #[option(default = DEFAULT_MAX_RUNTIME)]
    pub max_runtime: Duration,

    /// Default delay to use when retrying tasks that ask to use the default delay, which is often
    /// used for retryable errors.
    #[option(default = DEFAULT_RETRY_DELAY)]
    pub retry_on_error_delay: Duration,
}

#[cfg(any(test, feature = "testutils"))]
impl Default for WorkerOptions {
    fn default() -> Self {
        Self {
            batch_size: DEFAULT_BATCH_SIZE,
            consume_all: DEFAULT_CONSUME_ALL,
            max_runs: DEFAULT_MAX_RUNS,
            max_runtime: DEFAULT_MAX_RUNTIME,
            retry_on_error_delay: DEFAULT_RETRY_DELAY,
        }
    }
}

/// Outcome of an execution or a claim that no longer belongs to this worker.
#[derive(Debug)]
#[cfg_attr(test, derive(Eq, PartialEq))]
enum RunResult {
    /// The current claim recorded its result.
    Completed(TaskResult),
    /// A competing worker or cleanup invalidated this claim.
    LostClaim,
    /// The handler exited without reporting a result.
    #[cfg(test)]
    SimulatedCrash,
}

/// Runs the runnable `task`, recording state transitions in `db` and using `clock` to stamp
/// them.
///
/// If the task has already attempted to run `max_runs` times, the task is marked as abandoned
/// and no further processing is attempted.
///
/// If the task is already running according to its state (a computation that requires knowing
/// `max_runtime`), returns an error.
///
/// `retry_on_error_delay` is used to compute the retry delay for those tasks that failed with
/// a retryable error and ask to be retried with the default configured delay.
///
/// Task errors are recorded within the task's result.  Therefore, this function only returns
/// errors if it encounters problems persisting state to the database.
async fn run_task<Exec, ExecFut, T>(
    task: RunnableTask<T>,
    exec: Exec,
    max_runs: u8,
    max_runtime: Duration,
    retry_on_error_delay: Duration,
    db: Arc<dyn Db + Send + Sync>,
    clock: Arc<dyn Clock + Send + Sync>,
) -> DriverResult<RunResult>
where
    Exec: Fn(T) -> ExecFut,
    ExecFut: Future<Output = ExecResult>,
    T: Send + Sync,
{
    let id = task.id;
    let exhausted = task.runs >= max_runs;

    // This protects against running the same task concurrently more than once if we think it is
    // still running.
    let task = match db::set_task_running(
        &mut db.ex().await?,
        task,
        max_runtime,
        clock.now_utc(),
        max_runs,
    )
    .await
    {
        Ok(task) => task,
        Err(DbError::AlreadyExists | DbError::NotFound) => return Ok(RunResult::LostClaim),
        Err(e) => return Err(e.into()),
    };

    let claim_id = task.claim_id;
    let result = if exhausted {
        TaskResult::Abandoned(format!(
            "Attempted to run {} times, but max_runs is {}",
            task.runs, max_runs
        ))
    } else {
        match task.json_task {
            Ok(task) => match exec(task).await {
                Ok(msg) => TaskResult::Done(msg),

                Err(ExecError::Deferred { retry_at, reason }) => {
                    let now = clock.now_utc();
                    let retry_at = if retry_at <= now {
                        now + retry_on_error_delay.max(Duration::from_secs(1))
                    } else {
                        retry_at
                    };
                    TaskResult::Deferred { retry_at, reason }
                }

                Err(ExecError::Failed(msg)) => TaskResult::Failed(msg),

                Err(ExecError::RetryAfterDelay(only_after, msg)) => {
                    if only_after == Duration::ZERO {
                        TaskResult::Retry(clock.now_utc() + retry_on_error_delay, msg)
                    } else {
                        TaskResult::Retry(clock.now_utc() + only_after, msg)
                    }
                }

                Err(ExecError::RetryAfterTimestamp(only_after, msg)) => {
                    TaskResult::Retry(only_after, msg)
                }

                #[cfg(test)]
                Err(ExecError::SimulatedCrash) => {
                    // If we want to simulate a crash during execution, return now before committing
                    // any result to the database.
                    return Ok(RunResult::SimulatedCrash);
                }
            },
            Err(e) => TaskResult::Abandoned(format!("JSON deserialization failed: {}", e)),
        }
    };

    // A this point, the task has already completed execution and we recorded that it did run in
    // its `runs` counter.  Unfortunately, if we fail to persist the task's result here, the task
    // will be considered for execution again in the future, and thus it is possible for it to
    // run more than once.
    //
    // TODO(jmmv): Consider adding some form of retries here given the criticality of the situation
    // to minimize the chances of this being a problem.  And also expose the `runs` counter to the
    // task so that it can decide whether it actually wants to retry non-idempotent steps.
    if db::set_task_result(&mut db.ex().await?, id, claim_id, &result, clock.now_utc()).await? {
        Ok(RunResult::Completed(result))
    } else {
        Ok(RunResult::LostClaim)
    }
}

/// Performs one cycle to process tasks from the queue until no more runnable tasks are found.
///
/// The loop extracts tasks from `db` according to `opts` and executes each of them with `exec`.
///
/// This returns an error only if there are problems talking to the database.  The caller has to
/// decide if it's worth retrying the cycle or not.
pub(super) async fn loop_once<T, Exec, ExecFut>(
    db: Arc<dyn Db + Send + Sync>,
    clock: Arc<dyn Clock + Send + Sync>,
    opts: &WorkerOptions,
    exec: Exec,
) -> DriverResult<()>
where
    Exec: Fn(T) -> ExecFut + Clone,
    ExecFut: Future<Output = ExecResult>,
    T: DeserializeOwned + Send + Sync,
{
    let mut deferred = Vec::new();
    loop {
        let tasks = db::get_runnable_tasks_excluding::<T>(
            &mut db.ex().await?,
            opts.batch_size,
            opts.max_runtime,
            clock.now_utc(),
            &deferred,
        )
        .await?;

        if tasks.is_empty() {
            // No more tasks at this point.  Terminate cycle.
            break Ok(());
        }

        let mut ids = Vec::with_capacity(tasks.len());
        let mut futures = Vec::with_capacity(tasks.len());
        for task in tasks {
            info!("Task {}: starting", task.id);
            ids.push(task.id);
            futures.push(run_task(
                task,
                exec.clone(),
                opts.max_runs,
                opts.max_runtime,
                opts.retry_on_error_delay,
                db.clone(),
                clock.clone(),
            ));
        }

        let mut failed = 0;
        let results = join_all(futures).await;
        for (id, result) in ids.into_iter().zip(results) {
            match result {
                Ok(RunResult::Completed(result)) => {
                    if matches!(result, TaskResult::Deferred { .. }) {
                        deferred.push(id);
                    }
                    info!("Task {}: finished with {:?}", id, result);
                }

                Ok(RunResult::LostClaim) => {
                    info!("Task {}: claim no longer owned; skipped stale work or result", id);
                }

                #[cfg(test)]
                Ok(RunResult::SimulatedCrash) => {
                    warn!("Task {}: simulated crash", id);
                    failed += 1;
                    break;
                }

                Err(e) => {
                    // There is not much we can do if trying to run a task failed due to
                    // problems talking to the database.  Log the fact and move on.  The task
                    // will be retried later once `max_runtime` has elapsed.
                    warn!("Task {}: failed to persist state: {}", id, e);
                    failed += 1;
                }
            }
        }
        if failed > 0 {
            // If one or more tasks failed, it is likely that we won't be able to process any more
            // right now.  Give up and hope that the next cycle will succeed.
            break Err(DriverError::BackendError(format!("Failed to process {} tasks", failed)));
        }

        if !opts.consume_all {
            // The configuration doesn't allow us to drain the queue.  Exit after just one loop.
            break Ok(());
        }
    }
}

/// The queue worker used to run tasks of type `T` with an `Exec`/`ExecFut` function.
///
/// This driver wraps a single queue worker and offers mechanisms to interact with it in an async
/// manner.
///
/// This worker is clonable to support having multiple call sites interacting with the single
/// worker at once.
pub struct Worker<T>
where
    T: Send + Sync,
{
    /// Background task processing loop.
    _worker: Arc<JoinHandle<()>>,

    /// Communication channel with the `worker` to trigger processing cycles.
    control_tx: Sender<()>,

    /// The type of the tasks handled by this worker.
    _data: PhantomData<T>,
}

impl<T> Clone for Worker<T>
where
    T: Send + Sync,
{
    fn clone(&self) -> Self {
        Self {
            _worker: self._worker.clone(),
            control_tx: self.control_tx.clone(),
            _data: PhantomData,
        }
    }
}

impl<T> Worker<T>
where
    T: DeserializeOwned + Send + Sync,
{
    /// Creates a new driver backed by `db` and a `clock`, configured to handle tasks according
    /// to `opts` and using `exec` to run the tasks.
    pub fn new<Exec, ExecFut>(
        db: Arc<dyn Db + Send + Sync>,
        clock: Arc<dyn Clock + Send + Sync>,
        opts: WorkerOptions,
        exec: Exec,
    ) -> Self
    where
        Exec: Fn(T) -> ExecFut + Clone + Send + Sync + 'static,
        ExecFut: Future<Output = ExecResult> + Send + 'static,
    {
        let (control_tx, mut control_rx) = mpsc::channel(1);
        let worker = tokio::spawn(async move {
            while let Some(()) = control_rx.next().await {
                let result = loop_once(db.clone(), clock.clone(), &opts, exec.clone()).await;
                if let Err(e) = result {
                    warn!("Task processing cycle failed: {}; will retry later", e);
                }
            }
        });
        Self { _worker: Arc::from(worker), control_tx, _data: PhantomData }
    }
}

impl<T> Worker<T>
where
    T: Send + Sync,
{
    /// Triggers execution of a processing cycle in the background.
    pub async fn notify(&mut self) -> DriverResult<()> {
        match self.control_tx.send(()).await {
            Ok(()) => Ok(()),
            Err(e) if e.is_full() => {
                // The worker task loops until all tasks have been processed, so if we fail to
                // enqueue a notification due to capacity issues, it means that the loop was
                // already busy processing tasks and there is a pending notification to retry
                // the loop.  There is no need to insert another.
                Ok(())
            }
            Err(e) => Err(DriverError::BackendError(format!("Cannot awaken worker task: {}", e))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;

    #[tokio::test]
    async fn test_deleted_task_is_not_executed() {
        let db: Arc<dyn Db + Send + Sync> =
            Arc::new(iii_iv_core::db::sqlite::testutils::setup().await);
        db::init_schema(&mut db.ex().await.unwrap()).await.unwrap();
        let clock: Arc<dyn Clock + Send + Sync> =
            Arc::new(iii_iv_core::clocks::testutils::SettableClock::new(
                time::macros::datetime!(2026-01-01 00:00 UTC),
            ));
        let id = db::put_new_task(&mut db.ex().await.unwrap(), &1u8, clock.now_utc(), None)
            .await
            .unwrap();
        let task = db::get_runnable_tasks::<u8>(
            &mut db.ex().await.unwrap(),
            1,
            Duration::from_secs(300),
            clock.now_utc(),
        )
        .await
        .unwrap()
        .pop()
        .unwrap();
        db::delete_task(&mut db.ex().await.unwrap(), id).await.unwrap();
        let result = run_task(
            task,
            |_| async { panic!("Deleted task executed") },
            16,
            Duration::from_secs(300),
            Duration::from_secs(300),
            db.clone(),
            clock,
        )
        .await
        .unwrap();
        assert_eq!(RunResult::LostClaim, result);
        assert!(db::get_tasks::<u8>(&mut db.ex().await.unwrap()).await.unwrap().is_empty());
    }

    /// Creates an isolated queue with manually advanced time and explicit cycle triggers.
    async fn deferred_context()
    -> (Arc<dyn Db + Send + Sync>, Arc<iii_iv_core::clocks::testutils::SettableClock>) {
        let db: Arc<dyn Db + Send + Sync> =
            Arc::new(iii_iv_core::db::sqlite::testutils::setup().await);
        db::init_schema(&mut db.ex().await.unwrap()).await.unwrap();
        let clock = Arc::new(iii_iv_core::clocks::testutils::SettableClock::new(
            time::macros::datetime!(2026-12-01 12:00 UTC),
        ));
        (db, clock)
    }

    #[tokio::test]
    async fn test_deferral_nonfuture_times_and_waits() {
        use crate::driver::Client;
        use futures::poll;
        for default_delay in [Duration::ZERO, Duration::from_secs(60)] {
            for offset in [-1, 0, 1] {
                let (db, clock) = deferred_context().await;
                let now = clock.now_utc();
                let requested = now + time::Duration::seconds(offset);
                let expected = if offset <= 0 {
                    now + default_delay.max(Duration::from_secs(1))
                } else {
                    requested
                };
                let id =
                    db::put_new_task(&mut db.ex().await.unwrap(), &1u8, now, None).await.unwrap();
                let opts = WorkerOptions {
                    max_runs: 1,
                    retry_on_error_delay: default_delay,
                    ..Default::default()
                };
                loop_once::<u8, _, _>(db.clone(), clock.clone(), &opts, |_| async move {
                    Err(ExecError::Deferred { retry_at: requested, reason: "busy".to_owned() })
                })
                .await
                .unwrap();
                let result = TaskResult::Deferred { retry_at: expected, reason: "busy".to_owned() };
                let mut client = Client::<u8>::new(clock.clone());
                assert_eq!(
                    Some(result.clone()),
                    client.poll(&mut db.ex().await.unwrap(), id).await.unwrap()
                );
                assert_eq!(
                    result,
                    client.wait_once(db.clone(), id, Duration::from_millis(1)).await.unwrap()
                );
                let mut other_client = client.clone();
                let mut wait = Box::pin(client.wait(db.clone(), id, Duration::from_millis(1)));
                let ids = [id];
                let mut wait_all = Box::pin(other_client.wait_all(
                    db.clone(),
                    &ids,
                    now,
                    Duration::from_millis(1),
                ));
                assert!(poll!(&mut wait).is_pending());
                assert!(poll!(&mut wait_all).is_pending());
                clock.set(expected);
                let candidates = db::get_runnable_tasks::<u8>(
                    &mut db.ex().await.unwrap(),
                    1,
                    opts.max_runtime,
                    expected,
                )
                .await
                .unwrap();
                assert_eq!(0, candidates[0].runs);
                loop_once::<u8, _, _>(db.clone(), clock.clone(), &opts, |_| async { Ok(None) })
                    .await
                    .unwrap();
                assert_eq!(TaskResult::Done(None), wait.await.unwrap());
                assert_eq!(Some(&TaskResult::Done(None)), wait_all.await.unwrap().get(&id));
            }
        }
    }

    #[tokio::test]
    async fn test_deferral_cycle_exclusions_and_batch_limit() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        for consume_all in [false, true] {
            let (db, clock) = deferred_context().await;
            let now = clock.now_utc();
            for task in 0..7u8 {
                db::put_new_task(
                    &mut db.ex().await.unwrap(),
                    &task,
                    now + Duration::from_millis(u64::from(task)),
                    None,
                )
                .await
                .unwrap();
            }
            let calls = Arc::new(AtomicUsize::new(0));
            let unrelated = Arc::new(AtomicUsize::new(0));
            let opts = WorkerOptions {
                batch_size: 2,
                consume_all,
                retry_on_error_delay: Duration::from_secs(1),
                ..Default::default()
            };
            loop_once::<u8, _, _>(db.clone(), clock.clone(), &opts, {
                let calls = calls.clone();
                let unrelated = unrelated.clone();
                let clock = clock.clone();
                move |task| {
                    let calls = calls.clone();
                    let unrelated = unrelated.clone();
                    let clock = clock.clone();
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        if task == 6 {
                            unrelated.fetch_add(1, Ordering::SeqCst);
                            return Ok(None);
                        }
                        clock.advance(Duration::from_secs(60));
                        Err(ExecError::Deferred {
                            retry_at: clock.now_utc() + Duration::from_secs(1),
                            reason: "busy".to_owned(),
                        })
                    }
                }
            })
            .await
            .unwrap();
            assert_eq!(if consume_all { 7 } else { 2 }, calls.load(Ordering::SeqCst));
            assert_eq!(usize::from(consume_all), unrelated.load(Ordering::SeqCst));
        }
    }

    #[tokio::test]
    async fn test_shared_admission_across_workers() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::sync::Notify;
        let (db, clock) = deferred_context().await;
        let now = clock.now_utc();
        let mut ids = Vec::new();
        for task in 0..7u8 {
            ids.push(
                db::put_new_task(
                    &mut db.ex().await.unwrap(),
                    &task,
                    now + Duration::from_millis(u64::from(task)),
                    None,
                )
                .await
                .unwrap(),
            );
        }
        let occupied = Arc::new(AtomicBool::new(false));
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let admitted = Arc::new(AtomicUsize::new(0));
        let deferred = Arc::new(AtomicUsize::new(0));
        let exec = {
            let occupied = occupied.clone();
            let started = started.clone();
            let release = release.clone();
            let admitted = admitted.clone();
            let deferred = deferred.clone();
            let clock = clock.clone();
            move |task: u8| {
                let occupied = occupied.clone();
                let started = started.clone();
                let release = release.clone();
                let admitted = admitted.clone();
                let deferred = deferred.clone();
                let clock = clock.clone();
                async move {
                    if task == 6 {
                        return Ok(None);
                    }
                    if occupied
                        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                        .is_err()
                    {
                        deferred.fetch_add(1, Ordering::SeqCst);
                        return Err(ExecError::Deferred {
                            retry_at: clock.now_utc() + Duration::from_secs(60),
                            reason: "shared slot occupied".to_owned(),
                        });
                    }
                    if admitted.fetch_add(1, Ordering::SeqCst) == 0 {
                        started.notify_one();
                        release.notified().await;
                    }
                    tokio::task::yield_now().await;
                    assert!(occupied.swap(false, Ordering::SeqCst));
                    Ok(None)
                }
            }
        };
        let opts = WorkerOptions { batch_size: 2, max_runs: 1, ..Default::default() };
        let first = tokio::spawn({
            let db = db.clone();
            let clock = clock.clone();
            let opts = opts.clone();
            let exec = exec.clone();
            async move { loop_once::<u8, _, _>(db, clock, &opts, exec).await }
        });
        started.notified().await;
        let second = tokio::spawn({
            let db = db.clone();
            let clock = clock.clone();
            let opts = opts.clone();
            let exec = exec.clone();
            async move { loop_once::<u8, _, _>(db, clock, &opts, exec).await }
        });
        second.await.unwrap().unwrap();
        assert!(occupied.load(Ordering::SeqCst));
        assert_eq!(5, deferred.load(Ordering::SeqCst));
        assert_eq!(
            Some(TaskResult::Done(None)),
            db::get_result(&mut db.ex().await.unwrap(), ids[6]).await.unwrap()
        );
        release.notify_one();
        first.await.unwrap().unwrap();
        assert_eq!(1, admitted.load(Ordering::SeqCst));
        for _ in 0..6 {
            clock.advance(Duration::from_secs(60));
            loop_once::<u8, _, _>(db.clone(), clock.clone(), &opts, exec.clone()).await.unwrap();
        }
        for id in ids {
            assert_eq!(
                Some(TaskResult::Done(None)),
                db::get_result(&mut db.ex().await.unwrap(), id).await.unwrap()
            );
        }
        assert_eq!(6, admitted.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn test_clone_with_non_clone_task() {
        struct NonClone;

        let (control_tx, _control_rx) = mpsc::channel(1);
        let worker = Worker::<NonClone> {
            _worker: Arc::new(tokio::spawn(async {})),
            control_tx,
            _data: PhantomData,
        };
        let cloned = worker.clone();
        assert!(Arc::ptr_eq(&worker._worker, &cloned._worker));
    }

    #[test]
    #[serial(WORKER)]
    fn test_options_from_env_all_missing() {
        temp_env::with_vars_unset(
            [
                "TEST_WORKER_BATCH_SIZE",
                "TEST_WORKER_CONSUME_ALL",
                "TEST_WORKER_MAX_RUNS",
                "TEST_WORKER_MAX_RUNTIME",
                "TEST_WORKER_RETRY_ON_ERROR_DELAY",
            ],
            || {
                let opts = WorkerOptions::from_env("TEST").unwrap();
                assert_eq!(DEFAULT_BATCH_SIZE, opts.batch_size);
                assert_eq!(DEFAULT_CONSUME_ALL, opts.consume_all);
                assert_eq!(DEFAULT_MAX_RUNS, opts.max_runs);
                assert_eq!(DEFAULT_MAX_RUNTIME, opts.max_runtime);
                assert_eq!(DEFAULT_RETRY_DELAY, opts.retry_on_error_delay);
            },
        );
    }

    #[test]
    #[serial(WORKER)]
    fn test_options_from_env_all_present() {
        temp_env::with_vars(
            [
                ("TEST_WORKER_BATCH_SIZE", Some("10")),
                ("TEST_WORKER_CONSUME_ALL", Some("false")),
                ("TEST_WORKER_MAX_RUNS", Some("20")),
                ("TEST_WORKER_MAX_RUNTIME", Some("30m")),
                ("TEST_WORKER_RETRY_ON_ERROR_DELAY", Some("40m")),
            ],
            || {
                let opts = WorkerOptions::from_env("TEST").unwrap();
                assert_eq!(10, opts.batch_size);
                assert!(!opts.consume_all);
                assert_eq!(20, opts.max_runs);
                assert_eq!(Duration::from_secs(30 * 60), opts.max_runtime);
                assert_eq!(Duration::from_secs(40 * 60), opts.retry_on_error_delay);
            },
        );
    }
}
