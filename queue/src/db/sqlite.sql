-- III-IV
-- Copyright 2023 Julio Merino
--
-- Licensed under the Apache License, Version 2.0 (the "License"); you may not
-- use this file except in compliance with the License.  You may obtain a copy
-- of the License at:
--
--     http://www.apache.org/licenses/LICENSE-2.0
--
-- Unless required by applicable law or agreed to in writing, software
-- distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
-- WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.  See the
-- License for the specific language governing permissions and limitations
-- under the License.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS tasks (
    -- Unique identifier for this task.
    id UUID PRIMARY KEY NOT NULL,

    -- JSON-serialized contents of the task.
    json TEXT NOT NULL,

    -- Current status of the task.
    status_code INTEGER NOT NULL,

    -- Reason explaining the current status of the task.  May be NULL depending
    -- on the status_code.
    status_reason TEXT,

    -- Number of times the task attempted to run.
    runs INTEGER NOT NULL,

    -- The time the task was created.  Useful for debugging purposes.
    created_sec INTEGER NOT NULL,
    created_nsec INTEGER NOT NULL,

    -- The time the task was last updated.  Must be initialized as "created" when
    -- the task is first inserted into the queue.
    updated_sec INTEGER NOT NULL,
    updated_nsec INTEGER NOT NULL,

    -- The earliest time the task is allowed to run.
    only_after_sec INTEGER,
    only_after_nsec INTEGER,

    -- Claim ownership and execution history are independent of scheduling updates.
    claim_id UUID,
    claimed_at_sec INTEGER,
    claimed_at_nsec INTEGER,
    last_execution_started_sec INTEGER,
    last_execution_started_nsec INTEGER,
    last_execution_finished_sec INTEGER,
    last_execution_finished_nsec INTEGER,
    last_execution_code INTEGER,
    last_execution_reason TEXT,

    CONSTRAINT tasks_runs_range CHECK (runs BETWEEN 0 AND 255),
    CONSTRAINT tasks_status_code_valid CHECK (status_code IN (1, 2, 3, 4, 5)),
    CONSTRAINT only_after CHECK (
        (only_after_sec IS NULL AND only_after_nsec IS NULL)
        OR (only_after_sec IS NOT NULL AND only_after_nsec IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS tasks_by_runnable_state
    ON tasks (status_code, updated_sec, updated_nsec);
