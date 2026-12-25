// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
use super::OpenApiConverter;
use crate::capability::parse_capability;

/// The credential reference of a one-operation document.
fn key_of(servers: &str, title: &str, scheme: &str) -> String {
    let document = format!(
        r#"{{"openapi":"3.0.0","info":{{"title":"{title}","version":"1"}},"servers":{servers},
            "paths":{{"/a":{{"get":{{"operationId":"a","responses":{{}}}}}}}},
            "components":{{"securitySchemes":{{"auth":{scheme}}}}}}}"#
    );
    let caps = OpenApiConverter::new().convert_string(&document).unwrap();
    parse_capability(&caps[0].yaml).unwrap().auth.key
}

#[test]
fn two_apis_with_the_same_scheme_name_do_not_share_a_key() {
    let harbour = r#"[{"url":"https://api.harbour.fi:8443/v1"}]"#;
    let kivi = r#"[{"url":"https://api.kivi.fi"}]"#;
    for (scheme, first, second) in [
        (
            r#"{"type":"http","scheme":"bearer"}"#,
            "env:API_HARBOUR_FI_AUTH_TOKEN",
            "env:API_KIVI_FI_AUTH_TOKEN",
        ),
        (
            r#"{"type":"http","scheme":"basic"}"#,
            "env:API_HARBOUR_FI_AUTH_TOKEN",
            "env:API_KIVI_FI_AUTH_TOKEN",
        ),
        (
            r#"{"type":"apiKey","in":"header","name":"X-Key"}"#,
            "env:API_HARBOUR_FI_AUTH_TOKEN",
            "env:API_KIVI_FI_AUTH_TOKEN",
        ),
        (
            r#"{"type":"oauth2"}"#,
            "oauth:api_harbour_fi_auth",
            "oauth:api_kivi_fi_auth",
        ),
    ] {
        assert_eq!(key_of(harbour, "T", scheme), first);
        assert_eq!(key_of(kivi, "T", scheme), second);
    }
}

#[test]
fn a_document_without_an_address_names_its_key_after_its_title() {
    let bearer = r#"{"type":"http","scheme":"bearer"}"#;
    assert_eq!(
        key_of("[]", "Kivi Shop", bearer),
        "env:KIVI_SHOP_AUTH_TOKEN"
    );
    let to_fill_in = r#"[{"url":"https://{domain}/v1"}]"#;
    assert_eq!(
        key_of(to_fill_in, "Kivi Shop", bearer),
        "env:KIVI_SHOP_AUTH_TOKEN"
    );
    let relative = r#"[{"url":"/v1"}]"#;
    assert_eq!(
        key_of(relative, "2nd Shop", bearer),
        "env:API_2ND_SHOP_AUTH_TOKEN"
    );
}

#[test]
fn a_key_name_never_holds_the_user_part_of_an_address() {
    let servers = r#"[{"url":"https://me:word@api.kivi.fi/v1"}]"#;
    assert_eq!(
        key_of(servers, "T", r#"{"type":"http","scheme":"bearer"}"#),
        "env:API_KIVI_FI_AUTH_TOKEN"
    );
}
