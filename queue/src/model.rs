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

//! Generic data types for the queue.
//!
//! State transitions for a task are represented as different types, each with the minimal
//! set of data required to represent the state.  There is no single type that represents
//! the full state of a task as stored in the database because such a type is unnecessary
//! at runtime and introduces the possibility of invalid in-memory states.
//!
//! A consequence of the above is that certain properties of a task that are stored in the
//! database are not accessible from the data model.  For example: the creation time of a
//! task is required only to enqueue a task into the queue and it is useful to keep this
//! detail in the database for troubleshooting purposes---but the consumers of the task
//! have no need for this information.
//!
//! Task execution is decoupled from task representation.  The queue only cares about the
//! ability to serialize and deserialize task definitions, and it must be possible for the
//! clients of the queue to enqueue tasks without knowing how to execute them.  This poses
//! difficulties in mutating in-process state from the tasks, but that's very much
//! intentional because it should not be done.

use iii_iv_core::{db::DbError, driver::DriverError};
use serde_json::Result as SerdeJsonResult;
use std::time::Duration;
use time::OffsetDateTime;
use uuid::Uuid;

/// Describes the completion state of the task.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "testutils"), derive(Clone, Eq, PartialEq))]
pub enum TaskResult {
    /// The task exhausted its execution budget or could not be deserialized.
    Abandoned(String),

    /// No substantive work started; eligibility is delayed without spending an attempt.
    Deferred {
        /// Earliest requested eligibility time.
        retry_at: OffsetDateTime,
        /// Explanation of the unavailable admission capacity.
        reason: String,
    },

    /// The task successfully completed execution.
    Done(Option<String>),

    /// The task finished processing but failed permanently.
    Failed(String),

    /// The task attempted work and asked to retry at the specified time.
    Retry(OffsetDateTime, String),
}

/// Error type returned by the closure used to run tasks.
pub enum ExecError {
    /// Admission was unavailable before substantive work started.
    ///
    /// A successfully recorded deferral refunds this claim's attempt.  Crashes and failed
    /// result writes retain the attempt.  Nonfuture timestamps use the worker's default
    /// retry delay, with a minimum of one second.  Eligibility does not reserve capacity.
    Deferred {
        /// Earliest requested eligibility time.
        retry_at: OffsetDateTime,
        /// Explanation of the unavailable admission capacity.
        reason: String,
    },

    /// Indicates that the task has failed in a controlled manner.
    Failed(String),

    /// Indicates that the task wants to rerun after the specified delay.
    ///
    /// If the delay is zero, the runtime uses a default configurable delay.  This feature is
    /// useful for the automatic conversions from layered error types into this type.
    RetryAfterDelay(Duration, String),

    /// Indicates that the task wants to rerun at the specified time.
    RetryAfterTimestamp(OffsetDateTime, String),

    /// Simulates that the task has caused the worker to crash.
    //
    // TODO(jmmv): It would be nice to trigger an actual crash via a `panic`, but it's not
    // easy to make the code panic-safe and I'm not sure what kind of restrictions that would
    // impose on the execution logic.
    #[cfg(test)]
    SimulatedCrash,
}

impl From<DbError> for ExecError {
    fn from(value: DbError) -> Self {
        let msg = value.to_string();
        match value {
            DbError::AlreadyExists => ExecError::Failed(msg),
            DbError::BackendError(_) => ExecError::RetryAfterDelay(Duration::ZERO, msg),
            DbError::DataIntegrityError(_) => ExecError::Failed(msg),
            DbError::NotFound => ExecError::Failed(msg),
            DbError::Unavailable => ExecError::RetryAfterDelay(Duration::ZERO, msg),
        }
    }
}

impl From<DriverError> for ExecError {
    fn from(value: DriverError) -> Self {
        let msg = value.to_string();
        match value {
            DriverError::AlreadyExists(_) => ExecError::Failed(msg),
            DriverError::BackendError(_) => ExecError::RetryAfterDelay(Duration::ZERO, msg),
            DriverError::Forbidden(_) => ExecError::Failed(msg),
            DriverError::InvalidInput(_) => ExecError::Failed(msg),
            DriverError::NoSpace(_) => ExecError::Failed(msg),
            DriverError::NotActivated => ExecError::Failed(msg),
            DriverError::NotFound(_) => ExecError::Failed(msg),
            DriverError::Unauthenticated => ExecError::Failed(msg),
            DriverError::Unavailable => ExecError::RetryAfterDelay(Duration::ZERO, msg),
        }
    }
}

/// Result type returned by the closue used to run tasks.
pub type ExecResult = Result<Option<String>, ExecError>;

/// Compares two JSON task deserialization results for testing purposes only.
#[cfg(test)]
fn cmp_json_task<T: PartialEq>(lhs: &SerdeJsonResult<T>, rhs: &SerdeJsonResult<T>) -> bool {
    let lhs = lhs.as_ref().map_err(|e| e.to_string());
    let rhs = rhs.as_ref().map_err(|e| e.to_string());
    lhs == rhs
}

/// A runnable task.
///
/// Runnable tasks are those that have never started running or that may have started running
/// in the past but whose worker died prior task completion.
///
/// To distinguish the two cases above, and to prevent a bad task from poisoning execution
/// perpetually, tasks have a `runs` counter that specify how many times they have been
/// attempted.
#[cfg_attr(test, derive(Debug))]
pub struct RunnableTask<T: Send + Sync> {
    /// Unique identifier of the task.
    pub(crate) id: Uuid,

    /// Task description as extracted from the database.
    pub(crate) json_task: SerdeJsonResult<T>,

    /// Number of times the task started to run.
    pub(crate) runs: u8,
}

#[cfg(test)]
impl<T: PartialEq + Send + Sync> PartialEq for RunnableTask<T> {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
            && cmp_json_task(&self.json_task, &other.json_task)
            && self.runs == other.runs
    }
}

impl<T: Send + Sync> RunnableTask<T> {
    /// Creates a new runnable task as extracted from the database.
    pub(crate) fn new(id: Uuid, json_task: SerdeJsonResult<T>, runs: u8) -> Self {
        Self { id, json_task, runs }
    }

    /// Transitions the task into the running state.
    ///
    /// This must be called only after the task has been marked as running in the database,
    /// and the `runs` counter in the database must match the returned handle.  Exhausted tasks
    /// are claimed without charging another attempt so the worker can abandon them.
    pub(crate) fn try_run(self, max_runs: u8) -> RunningTask<T> {
        let runs = if self.runs < max_runs { self.runs + 1 } else { self.runs };
        RunningTask { id: self.id, json_task: self.json_task, runs, claim_id: Uuid::new_v4() }
    }

    /// Extracts the deserialized task in order to inspect it.
    #[cfg(feature = "testutils")]
    pub fn into_json_task(self) -> SerdeJsonResult<T> {
        self.json_task
    }
}

/// A running task.
///
/// This type provides access to the task description and the ability to apply an execution
/// function to produce a task result.
#[cfg_attr(test, derive(Debug))]
pub struct RunningTask<T: Send + Sync> {
    /// Ownership token for this particular execution claim.
    pub(crate) claim_id: Uuid,

    /// Unique identifier of the task.
    pub(crate) id: Uuid,

    /// Task description as extracted from the database.
    pub(crate) json_task: SerdeJsonResult<T>,

    /// Number of times the task started to run.
    pub(crate) runs: u8,
}

#[cfg(test)]
impl<T: PartialEq + Send + Sync> PartialEq for RunningTask<T> {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
            && cmp_json_task(&self.json_task, &other.json_task)
            && self.runs == other.runs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_task_equality() {
        let id = Uuid::new_v4();
        for task in ["1", "invalid", "null"] {
            let lhs = RunnableTask::new(id, serde_json::from_str::<u32>(task), 0);
            let rhs = RunnableTask::new(id, serde_json::from_str::<u32>(task), 0);
            assert_eq!(lhs, rhs);
            assert_eq!(lhs.try_run(u8::MAX), rhs.try_run(u8::MAX));
        }
        for (lhs_task, rhs_task, rhs_id, rhs_runs) in [
            ("1", "2", id, 0),
            ("1", "invalid", id, 0),
            ("invalid", "null", id, 0),
            ("1", "1", Uuid::new_v4(), 0),
            ("1", "1", id, 1),
        ] {
            let lhs = RunnableTask::new(id, serde_json::from_str::<u32>(lhs_task), 0);
            let rhs = RunnableTask::new(rhs_id, serde_json::from_str::<u32>(rhs_task), rhs_runs);
            assert_ne!(lhs, rhs);
            assert_ne!(lhs.try_run(u8::MAX), rhs.try_run(u8::MAX));
        }
    }

    #[test]
    fn test_try_run_checks_attempt_counter() {
        let task = RunnableTask::new(Uuid::new_v4(), Ok(1), 254);
        assert_eq!(255, task.try_run(u8::MAX).runs);

        let task = RunnableTask::new(Uuid::new_v4(), Ok(1), 255);
        assert_eq!(255, task.try_run(u8::MAX).runs);
    }
}
