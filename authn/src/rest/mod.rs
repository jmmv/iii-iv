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

//! REST interface for a generic authentication service.

use crate::driver::{AuthnDriver, AuthnHooks};
use axum::Router;

mod api_account_delete;
mod api_account_get;
mod api_activate_get;
mod api_change_password_put;
mod api_login_post;
mod api_logout_post;
mod api_recovery_post;
mod api_signup_post;
mod httputils;
#[cfg(any(test, feature = "testutils"))]
pub mod testutils;

pub use api_account_delete::DeleteAccountRequest;
pub use api_account_get::AccountProfile;
pub use api_activate_get::{ActivateRequest, ActivationSuccess};
pub use api_change_password_put::ChangePasswordRequest;
pub use api_login_post::LoginResponse;
pub use api_recovery_post::{PasswordRecoveryRequest, PasswordResetRequest};
pub use api_signup_post::SignupRequest;
pub use httputils::{get_basic_auth, get_bearer_auth, has_bearer_auth};

/// Creates the router for the authentication endpoints.
///
/// The `driver` is a configured instance of the `AuthnDriver` to handle accounts.
pub fn app<H: AuthnHooks>(driver: AuthnDriver<H>, activation_success: ActivationSuccess) -> Router {
    use axum::routing::{get, post, put};

    let activate_router = Router::new()
        .route("/users/{user}/activate", get(api_activate_get::handler))
        .with_state((driver.clone(), activation_success));

    Router::new()
        .route("/account", get(api_account_get::handler).delete(api_account_delete::handler))
        .route("/login", post(api_login_post::handler))
        .route("/logout", post(api_logout_post::handler))
        .route("/password", put(api_change_password_put::handler))
        .route("/password/recovery", post(api_recovery_post::request))
        .route("/password/reset", post(api_recovery_post::reset))
        .route("/signup", post(api_signup_post::handler))
        .with_state(driver)
        .merge(activate_router)
}

#[cfg(test)]
mod tests {
    use super::ActivationSuccess;
    use super::api_activate_get::ActivateRequest;
    use super::api_login_post::LoginResponse;
    use super::api_signup_post::SignupRequest;
    use super::testutils::*;
    use crate::model::password;
    use http::{Method, StatusCode};
    use iii_iv_core::model::{email_address, username};
    use iii_iv_core::rest::testutils::*;

    #[tokio::test]
    async fn test_e2e_signup_flow() {
        let mut context = TestContextBuilder::new()
            .with_activation_success(ActivationSuccess::DefaultHtml)
            .with_whoami("the-user")
            .build()
            .await;

        let request = SignupRequest {
            username: Some("the-user".into()),
            password: password!("The1234Password"),
            email: "new@example.com".into(),
            coupon: None,
        };
        OneShotBuilder::new(context.app(), (Method::POST, "/api/test/signup"))
            .send_json(request)
            .await
            .expect_status(StatusCode::ACCEPTED)
            .expect_empty()
            .await;

        OneShotBuilder::new(context.app(), (Method::POST, "/api/test/login"))
            .with_basic_auth("the-user", "the password")
            .send_empty()
            .await
            .expect_status(StatusCode::UNAUTHORIZED)
            .expect_header("WWW-Authenticate", "Basic realm=\"the-realm\"")
            .expect_error("Invalid login credentials")
            .await;

        OneShotBuilder::new(context.app(), (Method::POST, "/api/test/login"))
            .with_basic_auth("the-user", "The1234Password")
            .send_empty()
            .await
            .expect_status(StatusCode::UNAUTHORIZED)
            .expect_header("WWW-Authenticate", "Basic realm=\"the-realm\"")
            .expect_error("Invalid login credentials")
            .await;

        let user_id = context.user_id(&username!("the-user")).await;
        let request = ActivateRequest {
            code: context
                .get_latest_activation_code(&email_address!("new@example.com"), Some(user_id))
                .await
                .unwrap(),
        };
        OneShotBuilder::new(
            context.app(),
            (
                Method::GET,
                format!(
                    "/api/test/users/{}/activate?{}",
                    user_id,
                    serde_urlencoded::to_string(request).unwrap()
                ),
            ),
        )
        .send_empty()
        .await
        .expect_text("successfully activated")
        .await;

        let response = OneShotBuilder::new(context.app(), (Method::POST, "/api/test/login"))
            .with_basic_auth("the-user", "The1234Password")
            .send_empty()
            .await
            .expect_json::<LoginResponse>()
            .await;
        let access_token1 = response.access_token;
        assert!(context.session_exists(&access_token1).await);

        let response = OneShotBuilder::new(context.app(), (Method::POST, "/api/test/login"))
            .with_basic_auth("the-user", "The1234Password")
            .send_empty()
            .await
            .expect_json::<LoginResponse>()
            .await;
        let access_token2 = response.access_token;
        assert!(context.session_exists(&access_token1).await);
        assert!(context.session_exists(&access_token2).await);

        assert_ne!(access_token1, access_token2);

        OneShotBuilder::new(context.app(), (Method::POST, "/api/test/logout"))
            .with_bearer_auth(access_token1.as_str())
            .send_empty()
            .await
            .expect_empty()
            .await;
        assert!(!context.session_exists(&access_token1).await);
        assert!(context.session_exists(&access_token2).await);
    }

    #[tokio::test]
    async fn test_e2e_signup_flow_without_usernames() {
        let mut context = TestContextBuilder::new()
            .with_activation_success(ActivationSuccess::DefaultHtml)
            .with_usernames(false)
            .build()
            .await;
        let email = email_address!("new@example.com");

        let request = SignupRequest {
            username: None,
            password: password!("The1234Password"),
            email: email.clone(),
            coupon: None,
        };
        OneShotBuilder::new(context.app(), (Method::POST, "/api/test/signup"))
            .send_json(request)
            .await
            .expect_status(StatusCode::ACCEPTED)
            .expect_empty()
            .await;

        let user_id = context.user_id_by_email(&email).await;
        let request = ActivateRequest {
            code: context.get_latest_activation_code(&email, Some(user_id)).await.unwrap(),
        };
        OneShotBuilder::new(
            context.app(),
            (
                Method::GET,
                format!(
                    "/api/test/users/{}/activate?{}",
                    user_id,
                    serde_urlencoded::to_string(request).unwrap()
                ),
            ),
        )
        .send_empty()
        .await
        .expect_text("new@example.com, your account has been successfully activated")
        .await;

        let response = OneShotBuilder::new(context.app(), (Method::POST, "/api/test/login"))
            .with_basic_auth(email.as_str(), "The1234Password")
            .send_empty()
            .await
            .expect_json::<LoginResponse>()
            .await;
        assert!(context.session_exists(&response.access_token).await);

        OneShotBuilder::new(context.app(), (Method::POST, "/api/test/logout"))
            .with_bearer_auth(response.access_token.as_str())
            .send_empty()
            .await
            .expect_empty()
            .await;
        assert!(!context.session_exists(&response.access_token).await);
    }
}
