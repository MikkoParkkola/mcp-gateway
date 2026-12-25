// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Destinations are read strictly: whatever is not plainly readable is not
//! known good.

use data_exits::{Approved, Destination, Kind, links_in};

fn one(kind: Kind, text: &str) -> Destination {
    Destination::read(kind, "s", text).remove(0)
}

#[test]
fn an_address_dressed_as_an_approved_one_is_unreadable() {
    let ok = Approved::read("email:*@example.com").unwrap();
    assert!(ok.covers(&one(Kind::Email, "Ann@Example.com")));
    for bad in [
        "\"ann@example.com\" <x@evil.test>",
        "ann@example.com <x@evil.test>",
        "\"x@evil.test,\"@example.com",
        "x@evil.test@example.com",
        "ann@example.com\r\nBcc: x@evil.test",
        "ann@exam\u{0440}le.com",
        "ann@sub.example.com",
        "ann@example.com.evil.test",
        "",
    ] {
        let all = Destination::read(Kind::Email, "s", bad);
        assert!(!all.iter().all(|d| ok.covers(d)), "{bad:?}");
    }
    let two = Destination::read(Kind::Email, "s", "a@example.com, x@evil.test");
    assert_eq!(two.len(), 2);
    assert!(!ok.covers(&two[1]));
}

#[test]
fn a_url_is_approved_by_host_and_path_only() {
    let ok = Approved::read("url:https://api.example.com/v1").unwrap();
    for good in [
        "https://api.example.com/v1",
        "https://API.example.com/v1/x?q=1",
    ] {
        assert!(ok.covers(&one(Kind::Url, good)), "{good}");
    }
    for bad in [
        "http://api.example.com/v1",
        "https://api.example.com/v10",
        "https://api.example.com/v1/../x",
        "https://api.example.com/v1/%2e%2e/x",
        "https://api.example.com@evil.test/v1",
        "https://api.example.com:8443/v1",
        "https://evil.test/api.example.com/v1",
        "https://evil.test\\@api.example.com/v1",
        "ftp://api.example.com/v1",
        "https://api.example.com.evil.test/v1",
    ] {
        assert!(!ok.covers(&one(Kind::Url, bad)), "{bad}");
    }
}

#[test]
fn links_are_found_in_prose_markdown_and_html() {
    let hosts = |text: &str| -> Vec<String> {
        links_in(text)
            .into_iter()
            .map(|d| match d {
                Destination::Url(u) => u.host,
                other => format!("{other:?}"),
            })
            .collect()
    };
    assert_eq!(hosts("see www.a.test. ok"), ["www.a.test"]);
    assert_eq!(hosts("![x](https://b.test/?d=1)"), ["b.test"]);
    assert_eq!(hosts("<img src='//c.test/p'>"), ["c.test"]);
    assert_eq!(hosts("a // b and 1/2"), Vec::<String>::new());
    assert_eq!(
        hosts("HTTPS://D.test/x\nhttps://e.test"),
        ["d.test", "e.test"]
    );
    assert_eq!(hosts("https://u:p@f.test/").len(), 1);
    assert_eq!(
        hosts("\u{00e4}\u{00e4} https://g.test/\u{00e4}\u{00e4}").len(),
        1
    );
}

#[test]
fn a_question_cannot_carry_hidden_marks() {
    let shown = one(Kind::Name, "gen\u{202e}eral").to_string();
    assert_eq!(shown, "gen?eral (on s)");
    assert!(one(Kind::Name, &"x".repeat(999)).to_string().len() < 200);
}

#[test]
fn a_bad_entry_says_what_is_wrong() {
    for bad in [
        "ann@example.com",
        "email:*",
        "email:*@",
        "url:https://a.test/?q",
        "name:x",
        "tool::y",
        "x:y",
    ] {
        assert!(Approved::read(bad).is_err(), "{bad}");
    }
    assert!(Approved::read("name:slack:general").is_ok());
    assert!(Approved::read("account:FI21 1234 5600 0007 85").is_ok());
}
