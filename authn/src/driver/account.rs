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

//! Reads the authenticated account's current profile.

use crate::driver::{AuthnDriver, AuthnHooks};
use crate::model::{AccessToken, User};
use iii_iv_core::driver::DriverResult;
use std::sync::Arc;

impl<H: AuthnHooks> AuthnDriver<H> {
    /// Returns current account data without changing session cache semantics.
    pub(crate) async fn account(self, token: AccessToken) -> DriverResult<Arc<User>> {
        let mut tx = self.db.begin().await?;
        let session = self.get_session_uncached(&mut tx, self.clock.now_utc(), token).await?;
        Ok(session.user)
    }
}

#[cfg(test)]
mod tests {
    use crate::db::set_user_admin;
    use crate::driver::AuthnOptions;
    use crate::driver::testutils::TestContext;
    use iii_iv_core::model::username;

    #[tokio::test]
    async fn test_account_reads_current_privileges() {
        let context = TestContext::setup(AuthnOptions::default()).await;
        let token = context.do_test_login(username!("owner")).await;
        let profile = context.driver().account(token.clone()).await.unwrap();
        assert!(!profile.is_admin);
        for is_admin in [true, false] {
            let mut ex = context.db().ex().await.unwrap();
            set_user_admin(&mut ex, profile.id, is_admin).await.unwrap();
            assert_eq!(is_admin, context.driver().account(token.clone()).await.unwrap().is_admin);
        }
    }
}
