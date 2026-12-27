// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a Google connect must show beyond its account: a login made for it,
//! and an account in a domain the key server lists for Google. And what the
//! page then tells the person to do.

use crate::key_server::email_trust::GoogleDomains;
use crate::key_server::oidc::ConsentClaims;
use crate::personal_accounts::storage::journey::JourneyReason;

/// How far Google's clock may run behind this gateway's, in seconds.
const CLOCK_LEEWAY: u64 = 60;

/// Why a verified Google consent is refused, if it is. `started_at` is when
/// this connect sent the browser to Google.
pub(super) fn refusal(
    claims: &ConsentClaims,
    started_at: Option<u64>,
    domains: &GoogleDomains,
) -> Option<JourneyReason> {
    if let Some(auth_time) = &claims.auth_time {
        let fresh = auth_time
            .as_u64()
            .zip(started_at)
            .is_some_and(|(signed_in, started)| signed_in >= started.saturating_sub(CLOCK_LEEWAY));
        if !fresh {
            return Some(JourneyReason::LoginNotFresh);
        }
    } else {
        tracing::info!("Google sent no sign-in time; the age of this login was not checked");
    }
    (!domains.admit(claims)).then_some(JourneyReason::DomainNotAllowed)
}

/// Whether a refusal for `reason` should also end the access just given:
/// Google granted it, and nobody here will ever use it.
pub(super) fn ends_access(reason: JourneyReason) -> bool {
    matches!(
        reason,
        JourneyReason::IdentityUnverified
            | JourneyReason::LoginNotFresh
            | JourneyReason::DomainNotAllowed
    )
}

/// `text`, then what the person can do about `reason` when this page is the
/// only place that says it.
pub(super) fn with_advice(text: String, reason: JourneyReason) -> String {
    let advice = match reason {
        JourneyReason::LoginNotFresh => {
            "Google says this sign-in is older than your connect request. Sign out of Google in \
             this browser, then connect again and sign in when Google asks."
        }
        JourneyReason::DomainNotAllowed => {
            "This gateway only connects Google accounts from certain domains, and the account you \
             chose is not in one of them. Connect again and choose your work account, or ask the \
             gateway administrator which domains are allowed."
        }
        JourneyReason::AccountMismatch => {
            "You chose a different Google account than the one already connected. To keep using \
             that one, connect again and choose it. The account you just chose may still give \
             this app access: to end that, open myaccount.google.com/connections while signed in \
             to it and remove this app. Anything else here that uses that account then has to \
             sign in again."
        }
        _ => return text,
    };
    let stop = if text.ends_with('.') { "" } else { "." };
    format!("{text}{stop} {advice}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::KeyServerConfig;

    /// The verdict on a login at `auth_time` for a connect started at `started`,
    /// with no domain list, and what was logged.
    fn verdict(auth_time: Option<u64>, started: u64) -> (Option<JourneyReason>, String) {
        let claims = ConsentClaims {
            sub: "alice".to_owned(),
            hd: None,
            email: None,
            email_verified: false,
            auth_time: auth_time.map(serde_json::Value::from),
        };
        let open = GoogleDomains::of(&KeyServerConfig::default());
        crate::test_log_capture::capture_at(tracing::Level::INFO, || {
            refusal(&claims, Some(started), &open)
        })
    }

    #[test]
    fn a_login_sixty_seconds_before_the_connect_is_the_oldest_accepted() {
        let started = 1_800_000_000;
        assert_eq!(verdict(Some(started - 60), started).0, None);
        let older = verdict(Some(started - 61), started).0;
        assert_eq!(older, Some(JourneyReason::LoginNotFresh));
    }

    #[test]
    fn a_login_without_a_sign_in_time_is_accepted_and_logged() {
        let line = "Google sent no sign-in time";
        let (reason, log) = verdict(None, 1_800_000_000);
        assert_eq!(reason, None);
        assert_eq!(log.matches(line).count(), 1, "{log}");
        let (_, log) = verdict(Some(1_800_000_000), 1_800_000_000);
        assert!(!log.contains(line), "only when the time is missing: {log}");
    }
}
