// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The shared reader of upgrade entries finds an entry before and after release
//! preparation folds the fragments into the guide.

#[path = "common/upgrading_entry.rs"]
mod upgrading_entry;

use upgrading_entry::{committed, entry, find};

/// Every title in the committed guide and in the fragments on disk has its
/// entry. CI also runs this on a dry run of the fold (`UPGRADING_DOC`), so an
/// entry the fold drops turns it red.
#[test]
fn no_entry_gets_lost() {
    let (guide, fragments) = committed();
    let all = format!("{guide}\n{}", fragments.join("\n"));
    let titles: Vec<&str> = all
        .split("\n\n**Startup:** ")
        .filter_map(|before| before.lines().last()?.strip_prefix("## "))
        .map(|heading| match heading.split_once(". ") {
            Some((n, title)) if n.bytes().all(|b| b.is_ascii_digit()) => title,
            _ => heading,
        })
        .collect();
    assert!(titles.len() > 100, "only {} entries", titles.len());
    for title in titles {
        assert!(entry(title).contains("**Startup:** "), "{title:?}");
    }
}

const GUIDE: &str = "# Guide\n\n| # | Change | Action needed |\n|---|---|---|\n| 1 | One | Do one |\n| 12 | Twelve | Do twelve |\n\n## 1. One\n\nBody one.\n\n## 12. Twelve: a title\n\nBody twelve.\n\n### Detail\n\nMore.\n\n## Walkthrough\n\nSteps.\n";

#[test]
fn a_pending_entry_is_its_fragment() {
    let fragment = "---\nchange: C\naction: A\n---\n## Pending\n\nIts body.\n".to_string();
    let other = "---\nchange: X\naction: Y\n---\n## Pending later\n\nNot this.\n".to_string();
    assert_eq!(
        find(GUIDE, &[other, fragment.clone()], "Pending"),
        Some(fragment)
    );
}

#[test]
fn a_folded_entry_is_its_row_and_its_whole_section_only() {
    let text = find(GUIDE, &[], "Twelve: a title").expect("the numbered entry");
    for part in ["Do twelve", "Body twelve.", "### Detail", "More."] {
        assert!(text.contains(part), "missing {part:?}: {text}");
    }
    for foreign in ["Do one", "Body one.", "Steps."] {
        assert!(!text.contains(foreign), "holds {foreign:?}: {text}");
    }
}

#[test]
fn a_title_nobody_has_is_not_found() {
    assert_eq!(find(GUIDE, &[], "Twelve"), None);
    assert_eq!(find(GUIDE, &[], "Walkthrough"), None);
}
