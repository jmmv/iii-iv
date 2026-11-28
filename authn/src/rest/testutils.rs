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

//! Utilities to help testing services that integrate with the `authn` features.

use crate::db;
#[cfg(test)]
use crate::driver::AuthnHooks;
use crate::model::{AccessToken, Password, User};
#[cfg(test)]
use crate::model::{ActivationState, AuthnTask, Coupon, CouponName, EmailToken};
use crate::rest::LoginResponse;
#[cfg(test)]
use async_trait::async_trait;
use axum::Router;
use iii_iv_core::db::Executor;
#[cfg(test)]
use iii_iv_core::db::TxExecutor;
#[cfg(test)]
use iii_iv_core::driver::DriverResult;
use iii_iv_core::model::{EmailAddress, Username};
use iii_iv_core::rest::testutils::OneShotBuilder;
#[cfg(test)]
use serde::Deserialize;
#[cfg(test)]
use serde::Serialize;
use time::OffsetDateTime;

#[cfg(test)]
use {
    crate::driver::email::testutils::{
        get_latest_activation_code, make_test_activation_template, make_test_recovery_template,
    },
    crate::driver::{
        AuthnDriver, AuthnNoHooks, AuthnOptions, AuthnTaskRunner, NO_EXTENSIONS, NoExtensions,
    },
    crate::rest::{ActivationSuccess, app},
    iii_iv_core::clocks::Clock,
    iii_iv_core::clocks::testutils::SettableClock,
    iii_iv_core::db::{Db, DbError},
    iii_iv_core::driver::DriverError,
    iii_iv_core::rest::BaseUrlsOptions,
    iii_iv_queue::driver::Client,
    iii_iv_smtp::driver::testutils::RecorderSmtpMailer,
    std::sync::Arc,
    std::time::Duration,
    time::macros::datetime,
};

/// Creates an active test user by directly modifying the backing database.
pub async fn create_test_user(
    ex: &mut Executor,
    username: Username,
    password: Password,
    email: EmailAddress,
) -> User {
    let password = tokio::task::spawn_blocking(move || password.validate_and_hash(|_| None))
        .await
        .unwrap()
        .unwrap();

    let mut user = db::create_user(ex, Some(username), Some(password), email, None).await.unwrap();
    db::set_user_active(ex, user.id, true).await.unwrap();
    user.is_active = true;
    let last_login = OffsetDateTime::from_unix_timestamp(100100).unwrap();
    db::update_user(ex, user.id, last_login).await.unwrap();
    user.with_last_login(last_login)
}

/// Logs the `username` in with `password` and returns the access token for the session.
///
/// The `router` is a REST router serving the `authn` interface under the `base` prefix.
pub async fn do_test_login(
    app: Router,
    base: &str,
    username: &Username,
    password: &Password,
) -> AccessToken {
    let response = OneShotBuilder::new(app, (http::Method::POST, &format!("{}/login", base)))
        .with_basic_auth(username.as_str(), password.as_str())
        .send_empty()
        .await
        .expect_json::<LoginResponse>()
        .await;
    response.access_token
}

/// State of a running test.
#[cfg(test)]
pub(crate) struct TestContext {
    app: Router,
    db: Arc<dyn Db + Send + Sync>,
    whoami: String,
    whoami_password: Password,
    mailer: Arc<RecorderSmtpMailer>,
    task_runner: AuthnTaskRunner,
    clock: Arc<SettableClock>,
}

#[cfg(test)]
impl TestContext {
    /// Grants administrative privileges to the test account.
    pub(crate) async fn make_whoami_admin(&self) {
        let mut ex = self.db.ex().await.unwrap();
        let Executor::Sqlite(connection) = &mut ex else { unreachable!() };
        sqlx::query("UPDATE users SET is_admin = TRUE").execute(connection).await.unwrap();
    }

    /// Advances the shared authentication clock.
    pub(crate) fn advance_clock(&self, elapsed: Duration) {
        self.clock.advance(elapsed);
    }

    /// Creates the `whoami` user by directly modifying the backing database. The user is marked
    /// as active.
    pub(crate) async fn create_whoami_user(&mut self) -> User {
        create_test_user(
            &mut self.db.ex().await.unwrap(),
            Username::new(self.whoami.clone()).unwrap(),
            self.whoami_password.clone(),
            EmailAddress::new(format!("{}@example.com", self.whoami)).unwrap(),
        )
        .await
    }

    /// Consumes the context and transforms it into the app router.
    pub(crate) fn into_app(self) -> Router {
        self.app
    }

    /// Gets a clone of the app router.
    pub(crate) fn app(&self) -> Router {
        self.app.clone()
    }

    /// Creates the `whoami` user by directly modifying the backing database. The user is marked
    /// as inactive with a pending activation `code`.
    pub(crate) async fn create_inactive_whoami_user(
        &mut self,
        code: impl Into<EmailToken>,
    ) -> User {
        let user = self.create_whoami_user().await;
        assert!(user.is_active);

        db::set_user_activation(
            &mut self.db.ex().await.unwrap(),
            user,
            Some(ActivationState::new(
                code,
                datetime!(2023-12-01 05:50:00 UTC),
                Duration::from_secs(86400),
            )),
        )
        .await
        .unwrap()
    }

    /// Creates the `whoami` user without a password.
    pub(crate) async fn create_password_disabled_whoami_user(&mut self) -> User {
        let mut user = db::create_user(
            &mut self.db.ex().await.unwrap(),
            Some(Username::new(self.whoami.clone()).unwrap()),
            None,
            EmailAddress::new(format!("{}@example.com", self.whoami)).unwrap(),
            None,
        )
        .await
        .unwrap();
        db::set_user_active(&mut self.db.ex().await.unwrap(), user.id, true).await.unwrap();
        user.is_active = true;
        user
    }

    /// Checks if the user with `username` exists by directly querying the backing database.
    pub(crate) async fn user_exists(&mut self, username: &Username) -> bool {
        match db::get_user_by_username(&mut self.db.ex().await.unwrap(), username.clone()).await {
            Ok(_) => true,
            Err(DbError::NotFound) => false,
            Err(e) => panic!("{:?}", e),
        }
    }

    /// Returns the stable ID for the user named `username`.
    pub(crate) async fn user_id(&mut self, username: &Username) -> uuid::Uuid {
        db::get_user_by_username(&mut self.db.ex().await.unwrap(), username.clone())
            .await
            .unwrap()
            .id
    }

    /// Returns the stable ID for the user with `email`.
    pub(crate) async fn user_id_by_email(&mut self, email: &EmailAddress) -> uuid::Uuid {
        db::get_user_by_email(&mut self.db.ex().await.unwrap(), email.clone()).await.unwrap().id
    }

    /// Creates a coupon by directly modifying the backing database.
    pub(crate) async fn create_coupon(&mut self, coupon: &Coupon) {
        db::create_coupon(&mut self.db.ex().await.unwrap(), coupon).await.unwrap();
    }

    /// Returns the coupon attributed to the named user.
    pub(crate) async fn user_coupon(&mut self, username: &Username) -> Option<CouponName> {
        db::get_user_by_username(&mut self.db.ex().await.unwrap(), username.clone())
            .await
            .unwrap()
            .coupon
    }

    /// Returns the number of usages consumed from a coupon.
    pub(crate) async fn coupon_usages(&mut self, name: &CouponName) -> u32 {
        db::get_coupon(&mut self.db.ex().await.unwrap(), name).await.unwrap().usages
    }

    /// Checks if the user with `username` exists and is active by directly querying the backing
    /// database.
    pub(crate) async fn user_is_active(&mut self, username: &Username) -> bool {
        let user = db::get_user_by_username(&mut self.db.ex().await.unwrap(), username.clone())
            .await
            .unwrap();
        user.is_active
    }

    /// Checks if the session with `token` exists by directly querying the backing database.
    pub(crate) async fn session_exists(&mut self, token: &AccessToken) -> bool {
        match db::get_session(&mut self.db.ex().await.unwrap(), token).await {
            Ok(_) => true,
            Err(DbError::NotFound) => false,
            Err(e) => panic!("{:?}", e),
        }
    }

    /// Logs the `whoami` user in and returns its access token.
    pub(crate) async fn access_token(&self) -> AccessToken {
        do_test_login(
            self.app.clone(),
            "/api/test",
            &Username::new(self.whoami.clone()).unwrap(),
            &self.whoami_password,
        )
        .await
    }

    /// Returns the "who am I" identifier of the running test. Panics if this context was built
    /// with an invalid value using the `TestContextBuilder::with_invalid_whoami` method.
    pub(crate) fn whoami(&self) -> Username {
        Username::new(&self.whoami).expect("Cannot query invalid whoami")
    }

    /// Returns the password generated for the "who am I" user of the running test.
    pub(crate) fn whoami_password(&self) -> &Password {
        &self.whoami_password
    }

    /// Executes queued tasks and reads the latest recovery credential.
    pub(crate) async fn get_latest_recovery_token(
        &self,
        email: &EmailAddress,
    ) -> Option<EmailToken> {
        let tasks = iii_iv_queue::db::get_runnable_tasks::<AuthnTask>(
            &mut self.db.ex().await.unwrap(),
            u16::MAX,
            Duration::ZERO,
            self.clock.now_utc(),
        )
        .await
        .unwrap();
        for task in tasks {
            assert!(self.task_runner.run(task.into_json_task().unwrap()).await.is_ok());
        }
        crate::driver::email::testutils::get_latest_recovery_token(&self.mailer, email).await
    }

    /// Gets the latest activation code sent to `email` for `exp_user_id`, if any.
    pub(crate) async fn get_latest_activation_code(
        &self,
        email: &EmailAddress,
        exp_user_id: Option<uuid::Uuid>,
    ) -> Option<EmailToken> {
        let tasks = iii_iv_queue::db::get_runnable_tasks::<AuthnTask>(
            &mut self.db.ex().await.unwrap(),
            u16::MAX,
            Duration::ZERO,
            self.clock.now_utc(),
        )
        .await
        .unwrap();
        for task in tasks {
            assert!(self.task_runner.run(task.into_json_task().unwrap()).await.is_ok());
        }
        get_latest_activation_code(&self.mailer, email, exp_user_id).await
    }
}

/// Builder pattern for the test context.
#[cfg(test)]
#[must_use]
pub(crate) struct TestContextBuilder {
    whoami: String,
    activation_success: ActivationSuccess,
    usernames: bool,
    opts: AuthnOptions,
}

#[cfg(test)]
impl TestContextBuilder {
    /// Initializes a new builder with the default test settings.
    pub(crate) fn new() -> Self {
        Self {
            whoami: "whoami".to_owned(),
            activation_success: ActivationSuccess::DefaultHtml,
            usernames: true,
            opts: AuthnOptions { open_signups: true, ..Default::default() },
        }
    }

    /// Overrides the response returned upon successful account activation.
    pub(crate) fn with_activation_success(mut self, activation_success: ActivationSuccess) -> Self {
        self.activation_success = activation_success;
        self
    }

    /// Overrides the default test user's identifier.  The identifier needn't be valid.
    pub(crate) fn with_whoami<S: Into<String>>(mut self, whoami: S) -> Self {
        self.whoami = whoami.into();
        self
    }

    /// Overrides the default authentication options.
    pub(crate) fn with_opts(mut self, opts: AuthnOptions) -> Self {
        self.opts = opts;
        self
    }

    /// Configures whether the service uses usernames.
    pub(crate) fn with_usernames(mut self, usernames: bool) -> Self {
        self.usernames = usernames;
        self
    }

    /// Sets up the test environment with the configured settings.
    pub(crate) async fn build_with_hooks<H: AuthnHooks>(self, hooks: H) -> TestContext {
        let db = Arc::from(iii_iv_core::db::sqlite::testutils::setup().await);
        db::init_schema(&mut db.ex().await.unwrap()).await.unwrap();
        iii_iv_queue::db::init_schema(&mut db.ex().await.unwrap()).await.unwrap();
        let clock = Arc::from(SettableClock::new(datetime!(2023-12-01 05:50:00 UTC)));
        let mailer = Arc::from(RecorderSmtpMailer::default());

        let base_urls = Arc::from(BaseUrlsOptions::from_strs("http://localhost:1234/", None));
        let task_runner = AuthnTaskRunner::new(
            db.clone(),
            clock.clone(),
            mailer.clone(),
            make_test_activation_template(),
            (
                make_test_recovery_template(),
                "http://frontend.example.com/reset?user_id=%user_id%&token=%token%".to_owned(),
            ),
            base_urls,
            &self.opts,
        );
        let driver = AuthnDriver::new(
            db.clone(),
            clock.clone(),
            Client::<AuthnTask>::new(clock.clone()),
            |task| task,
            "the-realm",
            self.usernames,
            self.opts,
            hooks,
        );
        let app = Router::new().nest("/api/test", app(driver, self.activation_success));

        let whoami_password = Password::new(format!("random-{}", rand::random::<u32>())).unwrap();

        TestContext { app, clock, db, whoami: self.whoami, whoami_password, mailer, task_runner }
    }

    /// Sets up the test environment with the configured settings.
    pub(crate) async fn build(self) -> TestContext {
        self.build_with_hooks(AuthnNoHooks).await
    }
}

#[cfg(test)]
#[derive(Default, Deserialize, Serialize)]
pub(crate) struct SignupTestInput {
    #[serde(default)]
    pub(crate) create_shadow_user: bool,
}

#[cfg(test)]
#[derive(Deserialize, Serialize)]
pub(crate) struct LoginTestOutput {
    pub(crate) welcome_message: String,
}

#[cfg(test)]
#[derive(Clone, Default)]
pub(crate) struct AuthnTestHooks {}

#[cfg(test)]
#[async_trait]
impl AuthnHooks for AuthnTestHooks {
    type LoginOutput = LoginTestOutput;

    async fn login_hook(
        &self,
        _tx: &mut TxExecutor,
        _now: OffsetDateTime,
        user: &User,
    ) -> DriverResult<Self::LoginOutput> {
        Ok(LoginTestOutput {
            welcome_message: format!(
                "Welcome to the test service, {}",
                user.username.as_ref().map(Username::as_str).unwrap_or(user.email.as_str())
            ),
        })
    }

    type SignupInput = SignupTestInput;

    async fn signup_hook(
        &self,
        tx: &mut TxExecutor,
        _now: OffsetDateTime,
        user: &User,
        input: Self::SignupInput,
    ) -> DriverResult<()> {
        if input.create_shadow_user {
            let username = user.username.as_ref().expect("Test hook requires usernames");
            let shadow_username = Username::new(format!("{}-shadow", username.as_str())).unwrap();
            let email =
                EmailAddress::new(format!("{}-shadow@example.com", shadow_username.as_str()))
                    .unwrap();
            db::create_user(tx.ex(), Some(shadow_username), None, email, None).await.unwrap();
        }
        Ok(())
    }
}

#[cfg(test)]
#[derive(Clone, Default)]
pub(crate) struct FailingLoginHook {}

#[cfg(test)]
#[async_trait]
impl AuthnHooks for FailingLoginHook {
    type LoginOutput = NoExtensions;

    async fn login_hook(
        &self,
        _tx: &mut TxExecutor,
        _now: OffsetDateTime,
        _user: &User,
    ) -> DriverResult<Self::LoginOutput> {
        Err(DriverError::InvalidInput("hook-failure-test".into()))
    }

    type SignupInput = NoExtensions;

    async fn signup_hook(
        &self,
        _tx: &mut TxExecutor,
        _now: OffsetDateTime,
        _user: &User,
        _input: Self::SignupInput,
    ) -> DriverResult<()> {
        Ok(())
    }
}

#[cfg(test)]
#[derive(Clone, Default)]
pub(crate) struct FailingSignupHook {}

#[cfg(test)]
#[async_trait]
impl AuthnHooks for FailingSignupHook {
    type LoginOutput = NoExtensions;

    async fn login_hook(
        &self,
        _tx: &mut TxExecutor,
        _now: OffsetDateTime,
        _user: &User,
    ) -> DriverResult<Self::LoginOutput> {
        Ok(NO_EXTENSIONS)
    }

    type SignupInput = NoExtensions;

    async fn signup_hook(
        &self,
        _tx: &mut TxExecutor,
        _now: OffsetDateTime,
        _user: &User,
        _input: Self::SignupInput,
    ) -> DriverResult<()> {
        Err(DriverError::InvalidInput("hook-failure-test".into()))
    }
}
