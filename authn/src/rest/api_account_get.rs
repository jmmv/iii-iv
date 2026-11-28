// III-IV
// Copyright 2026 Julio Merino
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

//! API to retrieve the authenticated user's profile.

use crate::driver::{AuthnDriver, AuthnHooks};
use crate::model::User;
use crate::rest::get_bearer_auth;
use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use iii_iv_core::db::DbError;
use iii_iv_core::model::EmailAddress;
use iii_iv_core::rest::{EmptyBody, RestError};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// Public profile of the authenticated account.
#[derive(Debug, Deserialize, Serialize)]
pub struct AccountProfile {
    /// Account email address.
    pub email: EmailAddress,
    /// Whether the account has system administrator privileges.
    pub is_admin: bool,
    /// Most recent successful login.
    #[serde(with = "time::serde::rfc3339")]
    pub last_login: OffsetDateTime,
}

impl TryFrom<&User> for AccountProfile {
    type Error = DbError;

    fn try_from(user: &User) -> Result<Self, Self::Error> {
        let last_login = user.last_login.ok_or_else(|| {
            DbError::DataIntegrityError("Authenticated user has no last login timestamp".to_owned())
        })?;
        Ok(Self { email: user.email.clone(), is_admin: user.is_admin, last_login })
    }
}

/// GET /account handler.
pub(crate) async fn handler<H: AuthnHooks>(
    State(driver): State<AuthnDriver<H>>,
    headers: HeaderMap,
    _: EmptyBody,
) -> Result<Json<AccountProfile>, RestError> {
    let realm = driver.realm();
    let token = get_bearer_auth(&headers, realm)?;
    let user = driver.account(token).await.map_err(|error| {
        RestError::from_driver_error(error, || {
            RestError::unauthorized("Bearer", realm, "Invalid session")
        })
    })?;
    Ok(Json(AccountProfile::try_from(user.as_ref()).map_err(RestError::internal)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rest::testutils::TestContextBuilder;
    use http::{Method, StatusCode};
    use iii_iv_core::rest::testutils::OneShotBuilder;
    use time::macros::datetime;
    use uuid::Uuid;

    #[test]
    fn test_account_profile_requires_last_login() {
        let user = User::new(
            Uuid::new_v4(),
            None,
            EmailAddress::new("owner@example.com".to_owned()).unwrap(),
        );
        assert!(matches!(AccountProfile::try_from(&user), Err(DbError::DataIntegrityError(_))));
    }

    #[tokio::test]
    async fn test_account_profile() {
        let mut context = TestContextBuilder::new().build().await;
        context.create_whoami_user().await;
        let token = context.access_token().await;
        let profile = OneShotBuilder::new(context.app(), (Method::GET, "/api/test/account"))
            .with_bearer_auth(token.as_str())
            .send_empty()
            .await
            .expect_json::<AccountProfile>()
            .await;
        assert_eq!("whoami@example.com", profile.email.as_str());
        assert!(!profile.is_admin);
        assert_eq!(datetime!(2023-12-01 05:50:00 UTC), profile.last_login);
        context.advance_clock(std::time::Duration::from_secs(48 * 3600));
        OneShotBuilder::new(context.app(), (Method::GET, "/api/test/account"))
            .with_bearer_auth(token.as_str())
            .send_empty()
            .await
            .expect_status(StatusCode::UNAUTHORIZED)
            .expect_error("Invalid session")
            .await;
    }

    #[tokio::test]
    async fn test_account_requires_authentication() {
        let context = TestContextBuilder::new().build().await;
        OneShotBuilder::new(context.app(), (Method::GET, "/api/test/account"))
            .send_empty()
            .await
            .expect_status(StatusCode::UNAUTHORIZED)
            .expect_error("Missing Authorization header")
            .await;
    }
}
