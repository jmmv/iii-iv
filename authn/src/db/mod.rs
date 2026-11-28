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

//! Database abstraction to manipulate users and authentication.

use crate::model::{AccessToken, Coupon, CouponName, HashedPassword, Session, User};
#[cfg(feature = "postgres")]
use iii_iv_core::db::postgres;
#[cfg(any(feature = "sqlite", test))]
use iii_iv_core::db::sqlite::{self, build_timestamp, unpack_timestamp};
use iii_iv_core::db::{DbError, DbResult, Executor};
use iii_iv_core::model::{EmailAddress, Username};
#[cfg(feature = "postgres")]
use sqlx::postgres::PgRow;
#[cfg(any(feature = "sqlite", test))]
use sqlx::sqlite::SqliteRow;
use sqlx::{AssertSqlSafe, Row};
use time::OffsetDateTime;
use uuid::Uuid;

mod activation;
pub use activation::{
    consume_user_activation, get_user_activation, set_user_activation, set_user_active,
};

mod credential;
pub use credential::{delete_email_credential, get_email_credential, put_email_credential};

mod failures;
pub(crate) use failures::{clear_failures, get_failures, lock_failures, save_failures};

#[cfg(test)]
mod tests;

/// Initializes the database schema.
pub async fn init_schema(ex: &mut Executor) -> DbResult<()> {
    match ex {
        #[cfg(feature = "postgres")]
        Executor::Postgres(ex) => postgres::run_schema(ex, include_str!("postgres.sql")).await,

        #[cfg(any(feature = "sqlite", test))]
        Executor::Sqlite(ex) => sqlite::run_schema(ex, include_str!("sqlite.sql")).await,

        #[allow(unused)]
        _ => unreachable!(),
    }
}

/// Converts a persisted coupon count into its model representation.
fn coupon_count_as_u32(count: i64, field: &str) -> DbResult<u32> {
    u32::try_from(count)
        .map_err(|_| DbError::DataIntegrityError(format!("Coupon {} does not fit in a u32", field)))
}

#[cfg(feature = "postgres")]
impl TryFrom<PgRow> for Coupon {
    type Error = DbError;

    fn try_from(row: PgRow) -> DbResult<Self> {
        let name: String = row.try_get("name").map_err(postgres::map_sqlx_error)?;
        let valid_from: OffsetDateTime =
            row.try_get("valid_from").map_err(postgres::map_sqlx_error)?;
        let valid_until: OffsetDateTime =
            row.try_get("valid_until").map_err(postgres::map_sqlx_error)?;
        let max_usages: i64 = row.try_get("max_usages").map_err(postgres::map_sqlx_error)?;
        let usages: i64 = row.try_get("usages").map_err(postgres::map_sqlx_error)?;

        Ok(Coupon {
            name: CouponName::new(name)?,
            valid_from,
            valid_until,
            max_usages: coupon_count_as_u32(max_usages, "max_usages")?,
            usages: coupon_count_as_u32(usages, "usages")?,
        })
    }
}

#[cfg(any(feature = "sqlite", test))]
impl TryFrom<SqliteRow> for Coupon {
    type Error = DbError;

    fn try_from(row: SqliteRow) -> DbResult<Self> {
        let name: String = row.try_get("name").map_err(sqlite::map_sqlx_error)?;
        let valid_from_secs: i64 =
            row.try_get("valid_from_secs").map_err(sqlite::map_sqlx_error)?;
        let valid_from_nsecs: i64 =
            row.try_get("valid_from_nsecs").map_err(sqlite::map_sqlx_error)?;
        let valid_until_secs: i64 =
            row.try_get("valid_until_secs").map_err(sqlite::map_sqlx_error)?;
        let valid_until_nsecs: i64 =
            row.try_get("valid_until_nsecs").map_err(sqlite::map_sqlx_error)?;
        let max_usages: i64 = row.try_get("max_usages").map_err(sqlite::map_sqlx_error)?;
        let usages: i64 = row.try_get("usages").map_err(sqlite::map_sqlx_error)?;

        Ok(Coupon {
            name: CouponName::new(name)?,
            valid_from: build_timestamp(valid_from_secs, valid_from_nsecs)?,
            valid_until: build_timestamp(valid_until_secs, valid_until_nsecs)?,
            max_usages: coupon_count_as_u32(max_usages, "max_usages")?,
            usages: coupon_count_as_u32(usages, "usages")?,
        })
    }
}

/// Updates administrative privileges for test setup.
#[cfg(test)]
pub(crate) async fn set_user_admin(
    ex: &mut Executor,
    user_id: Uuid,
    is_admin: bool,
) -> DbResult<()> {
    match ex {
        #[cfg(feature = "postgres")]
        Executor::Postgres(ex) => {
            sqlx::query("UPDATE users SET is_admin = $1 WHERE id = $2")
                .bind(is_admin)
                .bind(user_id)
                .execute(ex)
                .await
                .map_err(postgres::map_sqlx_error)?;
        }

        Executor::Sqlite(ex) => {
            sqlx::query("UPDATE users SET is_admin = ? WHERE id = ?")
                .bind(is_admin)
                .bind(user_id)
                .execute(ex)
                .await
                .map_err(sqlite::map_sqlx_error)?;
        }

        #[allow(unused)]
        _ => unreachable!(),
    }
    Ok(())
}

/// Creates a coupon for use by tests of services embedding authn.
#[cfg(any(test, feature = "testutils"))]
pub async fn create_coupon(ex: &mut Executor, coupon: &Coupon) -> DbResult<()> {
    let rows_affected = match ex {
        #[cfg(feature = "postgres")]
        Executor::Postgres(ex) => {
            let query_str = "
                INSERT INTO coupons
                    (name, valid_from, valid_until, max_usages, usages)
                VALUES ($1, $2, $3, $4, $5)";
            sqlx::query(AssertSqlSafe(query_str))
                .bind(coupon.name.as_str())
                .bind(coupon.valid_from)
                .bind(coupon.valid_until)
                .bind(i64::from(coupon.max_usages))
                .bind(i64::from(coupon.usages))
                .execute(ex)
                .await
                .map_err(postgres::map_sqlx_error)?
                .rows_affected()
        }

        #[cfg(any(feature = "sqlite", test))]
        Executor::Sqlite(ex) => {
            let (valid_from_secs, valid_from_nsecs) = unpack_timestamp(coupon.valid_from);
            let (valid_until_secs, valid_until_nsecs) = unpack_timestamp(coupon.valid_until);
            let query_str = "
                INSERT INTO coupons
                    (name, valid_from_secs, valid_from_nsecs,
                     valid_until_secs, valid_until_nsecs, max_usages, usages)
                VALUES (?, ?, ?, ?, ?, ?, ?)";
            sqlx::query(AssertSqlSafe(query_str))
                .bind(coupon.name.as_str())
                .bind(valid_from_secs)
                .bind(valid_from_nsecs)
                .bind(valid_until_secs)
                .bind(valid_until_nsecs)
                .bind(i64::from(coupon.max_usages))
                .bind(i64::from(coupon.usages))
                .execute(ex)
                .await
                .map_err(sqlite::map_sqlx_error)?
                .rows_affected()
        }

        #[allow(unused)]
        _ => unreachable!(),
    };

    if rows_affected == 1 {
        Ok(())
    } else {
        Err(DbError::BackendError("Insertion affected more than one row".to_owned()))
    }
}

/// Gets a coupon by name.
pub(crate) async fn get_coupon(ex: &mut Executor, name: &CouponName) -> DbResult<Coupon> {
    match ex {
        #[cfg(feature = "postgres")]
        Executor::Postgres(ex) => {
            let row = sqlx::query("SELECT * FROM coupons WHERE name = $1")
                .bind(name.as_str())
                .fetch_one(ex)
                .await
                .map_err(postgres::map_sqlx_error)?;
            Coupon::try_from(row)
        }

        #[cfg(any(feature = "sqlite", test))]
        Executor::Sqlite(ex) => {
            let row = sqlx::query("SELECT * FROM coupons WHERE name = ?")
                .bind(name.as_str())
                .fetch_one(ex)
                .await
                .map_err(sqlite::map_sqlx_error)?;
            Coupon::try_from(row)
        }

        #[allow(unused)]
        _ => unreachable!(),
    }
}

/// Atomically consumes one available usage of a coupon.
pub(crate) async fn redeem_coupon(ex: &mut Executor, name: &CouponName) -> DbResult<()> {
    let rows_affected = match ex {
        #[cfg(feature = "postgres")]
        Executor::Postgres(ex) => {
            let query_str = "
                UPDATE coupons SET usages = usages + 1
                WHERE name = $1 AND usages < max_usages";
            sqlx::query(AssertSqlSafe(query_str))
                .bind(name.as_str())
                .execute(ex)
                .await
                .map_err(postgres::map_sqlx_error)?
                .rows_affected()
        }

        #[cfg(any(feature = "sqlite", test))]
        Executor::Sqlite(ex) => {
            let query_str = "
                UPDATE coupons SET usages = usages + 1
                WHERE name = ? AND usages < max_usages";
            sqlx::query(AssertSqlSafe(query_str))
                .bind(name.as_str())
                .execute(ex)
                .await
                .map_err(sqlite::map_sqlx_error)?
                .rows_affected()
        }

        #[allow(unused)]
        _ => unreachable!(),
    };

    match rows_affected {
        0 => Err(DbError::NotFound),
        1 => Ok(()),
        _ => Err(DbError::BackendError("Update affected more than one row".to_owned())),
    }
}

#[cfg(feature = "postgres")]
impl TryFrom<PgRow> for Session {
    type Error = DbError;

    fn try_from(row: PgRow) -> DbResult<Self> {
        let access_token: String = row.try_get("access_token").map_err(postgres::map_sqlx_error)?;
        let user_id: Uuid = row.try_get("user_id").map_err(postgres::map_sqlx_error)?;
        let login_time: OffsetDateTime =
            row.try_get("login_time").map_err(postgres::map_sqlx_error)?;
        let expiration_time: OffsetDateTime =
            row.try_get("expiration_time").map_err(postgres::map_sqlx_error)?;

        let access_token = AccessToken::new(access_token)?;
        Ok(Session::new(access_token, user_id, login_time, expiration_time))
    }
}

#[cfg(feature = "postgres")]
impl TryFrom<PgRow> for User {
    type Error = DbError;

    fn try_from(row: PgRow) -> DbResult<Self> {
        let id: Uuid = row.try_get("id").map_err(postgres::map_sqlx_error)?;
        let username: Option<String> = row.try_get("username").map_err(postgres::map_sqlx_error)?;
        let password: Option<String> = row.try_get("password").map_err(postgres::map_sqlx_error)?;
        let email: String = row.try_get("email").map_err(postgres::map_sqlx_error)?;
        let coupon: Option<String> = row.try_get("coupon").map_err(postgres::map_sqlx_error)?;
        let is_active = row.try_get("is_active").map_err(postgres::map_sqlx_error)?;
        let is_admin = row.try_get("is_admin").map_err(postgres::map_sqlx_error)?;
        let last_login: Option<OffsetDateTime> =
            row.try_get("last_login").map_err(postgres::map_sqlx_error)?;

        let username = username.map(Username::new).transpose()?;
        let mut user = User::new(id, username, EmailAddress::new(email)?);
        user.is_active = is_active;
        user.is_admin = is_admin;
        if let Some(coupon) = coupon {
            user = user.with_coupon(CouponName::new(coupon)?);
        }
        if let Some(password) = password {
            user = user.with_password(HashedPassword::new(password));
        }
        if let Some(last_login) = last_login {
            user = user.with_last_login(last_login);
        }
        Ok(user)
    }
}

#[cfg(any(feature = "sqlite", test))]
impl TryFrom<SqliteRow> for Session {
    type Error = DbError;

    fn try_from(row: SqliteRow) -> DbResult<Self> {
        let access_token: String = row.try_get("access_token").map_err(sqlite::map_sqlx_error)?;
        let user_id: Uuid = row.try_get("user_id").map_err(sqlite::map_sqlx_error)?;
        let login_time_secs: i64 =
            row.try_get("login_time_secs").map_err(sqlite::map_sqlx_error)?;
        let login_time_nsecs: i64 =
            row.try_get("login_time_nsecs").map_err(sqlite::map_sqlx_error)?;
        let expiration_time_secs: i64 =
            row.try_get("expiration_time_secs").map_err(sqlite::map_sqlx_error)?;
        let expiration_time_nsecs: i64 =
            row.try_get("expiration_time_nsecs").map_err(sqlite::map_sqlx_error)?;

        let access_token = AccessToken::new(access_token)?;
        let login_time = build_timestamp(login_time_secs, login_time_nsecs)?;
        let expiration_time = build_timestamp(expiration_time_secs, expiration_time_nsecs)?;

        Ok(Session::new(access_token, user_id, login_time, expiration_time))
    }
}

#[cfg(any(feature = "sqlite", test))]
impl TryFrom<SqliteRow> for User {
    type Error = DbError;

    fn try_from(row: SqliteRow) -> DbResult<Self> {
        let id: Uuid = row.try_get("id").map_err(sqlite::map_sqlx_error)?;
        let username: Option<String> = row.try_get("username").map_err(sqlite::map_sqlx_error)?;
        let password: Option<String> = row.try_get("password").map_err(sqlite::map_sqlx_error)?;
        let email: String = row.try_get("email").map_err(sqlite::map_sqlx_error)?;
        let coupon: Option<String> = row.try_get("coupon").map_err(sqlite::map_sqlx_error)?;
        let is_active = row.try_get("is_active").map_err(sqlite::map_sqlx_error)?;
        let is_admin = row.try_get("is_admin").map_err(sqlite::map_sqlx_error)?;
        let last_login_secs: Option<i64> =
            row.try_get("last_login_secs").map_err(sqlite::map_sqlx_error)?;
        let last_login_nsecs: Option<i64> =
            row.try_get("last_login_nsecs").map_err(sqlite::map_sqlx_error)?;

        let username = username.map(Username::new).transpose()?;
        let mut user = User::new(id, username, EmailAddress::new(email)?);
        user.is_active = is_active;
        user.is_admin = is_admin;
        if let Some(coupon) = coupon {
            user = user.with_coupon(CouponName::new(coupon)?);
        }
        if let Some(password) = password {
            user = user.with_password(HashedPassword::new(password));
        }
        match (last_login_secs, last_login_nsecs) {
            (Some(secs), Some(nsecs)) => user = user.with_last_login(build_timestamp(secs, nsecs)?),
            (None, None) => (),
            (_, _) => {
                return Err(DbError::DataIntegrityError(
                    "Inconsistent values for last_login".to_owned(),
                ));
            }
        }
        Ok(user)
    }
}

/// Persists a user, including their explicit activation status.
pub async fn put_user(ex: &mut Executor, user: &User) -> DbResult<()> {
    let rows_affected = match ex {
        #[cfg(feature = "postgres")]
        Executor::Postgres(ex) => {
            let query_str = "
                INSERT INTO users (
                    id, username, password, email, coupon, last_login, is_active
                ) VALUES ($1, $2, $3, $4, $5, $6, $7)";
            let done = sqlx::query(AssertSqlSafe(query_str))
                .bind(user.id)
                .bind(user.username.as_ref().map(Username::as_str))
                .bind(user.password.as_ref().map(HashedPassword::as_str))
                .bind(user.email.as_str())
                .bind(user.coupon.as_ref().map(CouponName::as_str))
                .bind(user.last_login)
                .bind(user.is_active)
                .execute(ex)
                .await
                .map_err(postgres::map_sqlx_error)?;
            done.rows_affected()
        }

        #[cfg(any(feature = "sqlite", test))]
        Executor::Sqlite(ex) => {
            let (last_login_secs, last_login_nsecs) = user.last_login.map(unpack_timestamp).unzip();
            let query_str = "
                INSERT INTO users (
                    id, username, password, email, coupon,
                    last_login_secs, last_login_nsecs, is_active
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
            let done = sqlx::query(AssertSqlSafe(query_str))
                .bind(user.id)
                .bind(user.username.as_ref().map(Username::as_str))
                .bind(user.password.as_ref().map(HashedPassword::as_str))
                .bind(user.email.as_str())
                .bind(user.coupon.as_ref().map(CouponName::as_str))
                .bind(last_login_secs)
                .bind(last_login_nsecs)
                .bind(user.is_active)
                .execute(ex)
                .await
                .map_err(sqlite::map_sqlx_error)?;
            done.rows_affected()
        }

        #[allow(unused)]
        _ => unreachable!(),
    };

    if rows_affected != 1 {
        return Err(DbError::BackendError("Insertion affected more than one row".to_owned()));
    }
    Ok(())
}

/// Creates a new user with an optional `username`, a hashed `password`, an `email` address,
/// and a `coupon`.
/// The user is created as inactive and as not having logged in.
pub async fn create_user(
    ex: &mut Executor,
    username: Option<Username>,
    password: Option<HashedPassword>,
    email: EmailAddress,
    coupon: Option<CouponName>,
) -> DbResult<User> {
    let mut user = User::new(Uuid::new_v4(), username, email);
    if let Some(password) = password {
        user = user.with_password(password);
    }
    if let Some(coupon) = coupon {
        user = user.with_coupon(coupon);
    }
    put_user(ex, &user).await?;
    Ok(user)
}

/// Gets information about an existing user by stable ID.
pub async fn get_user_by_id(ex: &mut Executor, id: Uuid) -> DbResult<User> {
    match ex {
        #[cfg(feature = "postgres")]
        Executor::Postgres(ex) => {
            let raw_user = sqlx::query(
                "SELECT users.*
                FROM users
                WHERE users.id = $1",
            )
            .bind(id)
            .fetch_one(ex)
            .await
            .map_err(postgres::map_sqlx_error)?;
            User::try_from(raw_user)
        }

        #[cfg(any(feature = "sqlite", test))]
        Executor::Sqlite(ex) => {
            let raw_user = sqlx::query(
                "SELECT users.*
                FROM users
                WHERE users.id = ?",
            )
            .bind(id)
            .fetch_one(ex)
            .await
            .map_err(sqlite::map_sqlx_error)?;
            User::try_from(raw_user)
        }

        #[allow(unused)]
        _ => unreachable!(),
    }
}

/// Gets information about an existing user by email address.
pub async fn get_user_by_email(ex: &mut Executor, email: EmailAddress) -> DbResult<User> {
    match ex {
        #[cfg(feature = "postgres")]
        Executor::Postgres(ex) => {
            let raw_user = sqlx::query(
                "SELECT users.*
                FROM users
                WHERE users.email = $1",
            )
            .bind(email.as_str())
            .fetch_one(ex)
            .await
            .map_err(postgres::map_sqlx_error)?;
            User::try_from(raw_user)
        }

        #[cfg(any(feature = "sqlite", test))]
        Executor::Sqlite(ex) => {
            let raw_user = sqlx::query(
                "SELECT users.*
                FROM users
                WHERE users.email = ?",
            )
            .bind(email.as_str())
            .fetch_one(ex)
            .await
            .map_err(sqlite::map_sqlx_error)?;
            User::try_from(raw_user)
        }

        #[allow(unused)]
        _ => unreachable!(),
    }
}

/// Gets information about an existing user named `username`.
pub async fn get_user_by_username(ex: &mut Executor, username: Username) -> DbResult<User> {
    match ex {
        #[cfg(feature = "postgres")]
        Executor::Postgres(ex) => {
            let query_str = "SELECT users.*
                FROM users
                WHERE users.username = $1";
            let raw_user = sqlx::query(AssertSqlSafe(query_str))
                .bind(username.as_str())
                .fetch_one(ex)
                .await
                .map_err(postgres::map_sqlx_error)?;
            User::try_from(raw_user)
        }

        #[cfg(any(feature = "sqlite", test))]
        Executor::Sqlite(ex) => {
            let query_str = "SELECT users.*
                FROM users
                WHERE users.username = ?";
            let raw_user = sqlx::query(AssertSqlSafe(query_str))
                .bind(username.as_str())
                .fetch_one(ex)
                .await
                .map_err(sqlite::map_sqlx_error)?;
            User::try_from(raw_user)
        }

        #[allow(unused)]
        _ => unreachable!(),
    }
}

/// Gets an account and locks its row until the transaction ends on PostgreSQL.
///
/// Acquire this lock before account-specific locks or writes.  SQLite only reads the account;
/// callers using SQLite must serialize concurrent account operations themselves.
pub async fn lock_user(ex: &mut Executor, id: Uuid) -> DbResult<User> {
    match ex {
        #[cfg(feature = "postgres")]
        Executor::Postgres(ex) => {
            sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
                .bind(id)
                .fetch_one(ex)
                .await
                .map_err(postgres::map_sqlx_error)?;
        }

        #[cfg(any(feature = "sqlite", test))]
        Executor::Sqlite(ex) => {
            sqlx::query("SELECT id FROM users WHERE id = ?")
                .bind(id)
                .fetch_one(ex)
                .await
                .map_err(sqlite::map_sqlx_error)?;
        }

        #[allow(unused)]
        _ => unreachable!(),
    }
    get_user_by_id(ex, id).await
}

/// Physically removes all sessions, including expired and logged-out sessions.
pub(crate) async fn purge_sessions_for_user(ex: &mut Executor, user_id: Uuid) -> DbResult<()> {
    match ex {
        #[cfg(feature = "postgres")]
        Executor::Postgres(ex) => {
            sqlx::query("DELETE FROM sessions WHERE user_id = $1")
                .bind(user_id)
                .execute(ex)
                .await
                .map_err(postgres::map_sqlx_error)?;
        }

        #[cfg(any(feature = "sqlite", test))]
        Executor::Sqlite(ex) => {
            sqlx::query("DELETE FROM sessions WHERE user_id = ?")
                .bind(user_id)
                .execute(ex)
                .await
                .map_err(sqlite::map_sqlx_error)?;
        }

        #[allow(unused)]
        _ => unreachable!(),
    }
    Ok(())
}

/// Deletes a user.
pub async fn delete_user(ex: &mut Executor, id: Uuid) -> DbResult<()> {
    let rows_affected = match ex {
        #[cfg(feature = "postgres")]
        Executor::Postgres(ex) => sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(id)
            .execute(ex)
            .await
            .map_err(postgres::map_sqlx_error)?
            .rows_affected(),

        #[cfg(any(feature = "sqlite", test))]
        Executor::Sqlite(ex) => sqlx::query("DELETE FROM users WHERE id = ?")
            .bind(id)
            .execute(ex)
            .await
            .map_err(sqlite::map_sqlx_error)?
            .rows_affected(),

        #[allow(unused)]
        _ => unreachable!(),
    };

    match rows_affected {
        0 => Err(DbError::NotFound),
        1 => Ok(()),
        _ => Err(DbError::BackendError("Deletion affected more than one row".to_owned())),
    }
}

/// Updates an existing user `id` to have new `last_login` details.
pub async fn update_user(ex: &mut Executor, id: Uuid, last_login: OffsetDateTime) -> DbResult<()> {
    let rows_affected = match ex {
        #[cfg(feature = "postgres")]
        Executor::Postgres(ex) => {
            let query_str = "UPDATE users SET last_login = $1 WHERE id = $2";
            let done = sqlx::query(AssertSqlSafe(query_str))
                .bind(last_login)
                .bind(id)
                .execute(ex)
                .await
                .map_err(postgres::map_sqlx_error)?;
            done.rows_affected()
        }

        #[cfg(any(feature = "sqlite", test))]
        Executor::Sqlite(ex) => {
            let (last_login_secs, last_login_nsecs) = unpack_timestamp(last_login);

            let query_str = "
                UPDATE users SET last_login_secs = ?, last_login_nsecs = ?
                WHERE id = ?";
            let done = sqlx::query(AssertSqlSafe(query_str))
                .bind(last_login_secs)
                .bind(last_login_nsecs)
                .bind(id)
                .execute(ex)
                .await
                .map_err(sqlite::map_sqlx_error)?;
            done.rows_affected()
        }

        #[allow(unused)]
        _ => unreachable!(),
    };

    match rows_affected {
        0 => Err(DbError::NotFound),
        1 => Ok(()),
        _ => Err(DbError::BackendError("Update affected more than one row".to_owned())),
    }
}

/// Updates the password of an existing user, but only if the old password matches.
///
/// Returns `DbError::NotFound` if the user does not exist or if the old password
/// does not match (to avoid leaking information about whether the user exists).
pub(crate) async fn update_user_password(
    ex: &mut Executor,
    user_id: Uuid,
    expected_old_password: &HashedPassword,
    new_password: HashedPassword,
) -> DbResult<()> {
    let rows_affected = match ex {
        #[cfg(feature = "postgres")]
        Executor::Postgres(ex) => {
            let query_str = "UPDATE users SET password = $1 WHERE id = $2 AND password = $3";
            let done = sqlx::query(AssertSqlSafe(query_str))
                .bind(new_password.as_str())
                .bind(user_id)
                .bind(expected_old_password.as_str())
                .execute(ex)
                .await
                .map_err(postgres::map_sqlx_error)?;
            done.rows_affected()
        }

        #[cfg(any(feature = "sqlite", test))]
        Executor::Sqlite(ex) => {
            let query_str = "UPDATE users SET password = ? WHERE id = ? AND password = ?";
            let done = sqlx::query(AssertSqlSafe(query_str))
                .bind(new_password.as_str())
                .bind(user_id)
                .bind(expected_old_password.as_str())
                .execute(ex)
                .await
                .map_err(sqlite::map_sqlx_error)?;
            done.rows_affected()
        }

        #[allow(unused)]
        _ => unreachable!(),
    };

    match rows_affected {
        0 => Err(DbError::NotFound),
        1 => Ok(()),
        _ => Err(DbError::BackendError("Update affected more than one row".to_owned())),
    }
}

/// Gets a session from its access token.  Sessions marked as deleted (logged out) are
/// ignored.
pub async fn get_session(ex: &mut Executor, access_token: &AccessToken) -> DbResult<Session> {
    match ex {
        #[cfg(feature = "postgres")]
        Executor::Postgres(ex) => {
            let query_str = "
                SELECT access_token, user_id, login_time, expiration_time
                FROM sessions
                WHERE access_token = $1 AND logout_time IS NULL";
            let raw_session = sqlx::query(AssertSqlSafe(query_str))
                .bind(access_token.as_str())
                .fetch_one(ex)
                .await
                .map_err(postgres::map_sqlx_error)?;
            Session::try_from(raw_session)
        }

        #[cfg(any(feature = "sqlite", test))]
        Executor::Sqlite(ex) => {
            let query_str = "
                SELECT access_token, user_id, login_time_secs, login_time_nsecs,
                       expiration_time_secs, expiration_time_nsecs
                FROM sessions
                WHERE
                    access_token = ? AND
                    logout_time_secs IS NULL AND
                    logout_time_nsecs IS NULL";
            let raw_session = sqlx::query(AssertSqlSafe(query_str))
                .bind(access_token.as_str())
                .fetch_one(ex)
                .await
                .map_err(sqlite::map_sqlx_error)?;
            Session::try_from(raw_session)
        }

        #[allow(unused)]
        _ => unreachable!(),
    }
}

/// Saves a session.
pub async fn put_session(ex: &mut Executor, session: &Session) -> DbResult<()> {
    let rows_affected = match ex {
        #[cfg(feature = "postgres")]
        Executor::Postgres(ex) => {
            let query_str = "
                INSERT INTO sessions (
                    access_token, user_id, login_time, expiration_time
                )
                VALUES ($1, $2, $3, $4)";

            let done = sqlx::query(AssertSqlSafe(query_str))
                .bind(session.access_token.as_str())
                .bind(session.user_id)
                .bind(session.login_time)
                .bind(session.expiration_time)
                .execute(ex)
                .await
                .map_err(postgres::map_sqlx_error)?;
            done.rows_affected()
        }

        #[cfg(any(feature = "sqlite", test))]
        Executor::Sqlite(ex) => {
            let (login_time_secs, login_time_nsecs) = unpack_timestamp(session.login_time);
            let (expiration_time_secs, expiration_time_nsecs) =
                unpack_timestamp(session.expiration_time);

            let query_str = "
                INSERT INTO sessions (
                    access_token, user_id, login_time_secs, login_time_nsecs,
                    expiration_time_secs, expiration_time_nsecs
                )
                VALUES (?, ?, ?, ?, ?, ?)";
            let done = sqlx::query(AssertSqlSafe(query_str))
                .bind(session.access_token.as_str())
                .bind(session.user_id)
                .bind(login_time_secs)
                .bind(login_time_nsecs)
                .bind(expiration_time_secs)
                .bind(expiration_time_nsecs)
                .execute(ex)
                .await
                .map_err(sqlite::map_sqlx_error)?;
            done.rows_affected()
        }

        #[allow(unused)]
        _ => unreachable!(),
    };

    if rows_affected != 1 {
        return Err(DbError::BackendError("Insertion affected more than one row".to_owned()));
    }
    Ok(())
}

/// Marks a session as deleted.
pub(crate) async fn delete_session(
    ex: &mut Executor,
    session: Session,
    now: OffsetDateTime,
) -> DbResult<()> {
    let rows_affected = match ex {
        #[cfg(feature = "postgres")]
        Executor::Postgres(ex) => {
            let query_str = "UPDATE sessions SET logout_time = $1 WHERE access_token = $2";
            let done = sqlx::query(AssertSqlSafe(query_str))
                .bind(now)
                .bind(session.access_token.as_str())
                .execute(ex)
                .await
                .map_err(postgres::map_sqlx_error)?;
            done.rows_affected()
        }

        #[cfg(any(feature = "sqlite", test))]
        Executor::Sqlite(ex) => {
            let (now_secs, now_nsecs) = unpack_timestamp(now);

            let query_str = "
                UPDATE sessions
                SET logout_time_secs = ?, logout_time_nsecs = ?
                WHERE access_token = ?";
            let done = sqlx::query(AssertSqlSafe(query_str))
                .bind(now_secs)
                .bind(now_nsecs)
                .bind(session.access_token.as_str())
                .execute(ex)
                .await
                .map_err(sqlite::map_sqlx_error)?;
            done.rows_affected()
        }

        #[allow(unused)]
        _ => unreachable!(),
    };

    if rows_affected != 1 {
        return Err(DbError::BackendError("UPDATE affected more than one row".to_owned()));
    }
    Ok(())
}

/// Deletes all sessions for a user.
pub(crate) async fn delete_sessions_for_user(
    ex: &mut Executor,
    user_id: Uuid,
    now: OffsetDateTime,
) -> DbResult<()> {
    match ex {
        #[cfg(feature = "postgres")]
        Executor::Postgres(ex) => {
            let query_str =
                "UPDATE sessions SET logout_time = $1 WHERE user_id = $2 AND logout_time IS NULL";
            sqlx::query(AssertSqlSafe(query_str))
                .bind(now)
                .bind(user_id)
                .execute(ex)
                .await
                .map_err(postgres::map_sqlx_error)?;
            Ok(())
        }

        #[cfg(any(feature = "sqlite", test))]
        Executor::Sqlite(ex) => {
            let (now_secs, now_nsecs) = unpack_timestamp(now);

            let query_str = "
                UPDATE sessions
                SET logout_time_secs = ?, logout_time_nsecs = ?
                WHERE user_id = ? AND logout_time_secs IS NULL AND logout_time_nsecs IS NULL";
            sqlx::query(AssertSqlSafe(query_str))
                .bind(now_secs)
                .bind(now_nsecs)
                .bind(user_id)
                .execute(ex)
                .await
                .map_err(sqlite::map_sqlx_error)?;
            Ok(())
        }

        #[allow(unused)]
        _ => unreachable!(),
    }
}
