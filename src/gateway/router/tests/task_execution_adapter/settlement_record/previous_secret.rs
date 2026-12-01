// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A task worker's records keep the old-secret flag of the request that
//! created the task.
use super::*;

/// W3c (ROTATE.2w, the flag-route delta): a task created by a request on
/// `key-a`'s old secret, inside the grace of a hand rotation, runs later in a
/// worker, and every record that worker writes for it carries the flag. The
/// twin, the same task created on the current secret, writes none. Each half
/// first requires the worker to have written an API-key record (erratum 3:
/// the claim is about API-key records).
#[tokio::test]
async fn w3c_a_tasks_worker_carries_its_creators_old_secret_flag() {
    let mut rotated = two_principal_auth();
    let entry = rotated
        .api_keys
        .iter_mut()
        .find(|k| k.name == "principal-a")
        .expect("premise: the fixture holds key-a");
    let old = entry.key_sha256.replace(crate::config::api_key_digest_spec(
        b"w3c-key-a-rotated-secret-0123456789",
    ));
    entry.previous_key_sha256 = old;
    entry.previous_expires_at = Some(
        chrono::DateTime::parse_from_rfc3339("2099-01-01T00:00:00Z")
            .expect("a date")
            .into(),
    );
    for (auth, flagged) in [(rotated, true), (two_principal_auth(), false)] {
        let mut setup = Setup::answering(Terminal::Completed(result_naming_cust9("")));
        setup.auth = auth;
        let fx = fixture(setup, Path::Worker).await;
        let (id, _) = fx.settle(Path::Worker, |_| {}).await;
        let records = fx.records();
        // API-key records only: the task's recovery record names its OIDC
        // actor (`AuditWho::from_actor_id`), which has no API key to flag.
        let worker: Vec<&Value> = records
            .iter()
            .filter(|r| r["task_id"] == json!(id) && r["who"]["credential_kind"] == "api_key")
            .collect();
        std::assert!(
            !worker.is_empty(),
            "premise ({flagged}): the worker wrote an API-key record"
        );
        for record in worker {
            std::assert_eq!(
                record["who"].get("previous_secret").is_some(),
                flagged,
                "old secret: {flagged}: {record}"
            );
        }
    }
}
