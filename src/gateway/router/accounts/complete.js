// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// The completion page's only script (design §8.3): a form cannot send DELETE.
"use strict";
for (const button of document.querySelectorAll("button[data-account]")) {
  button.addEventListener("click", async () => {
    button.disabled = true;
    const url = "/accounts/v1/connections/" + encodeURIComponent(button.dataset.account);
    let ok = false;
    let ended = false;
    let why;
    try {
      const answer = await fetch(url, {
        method: "DELETE",
        credentials: "same-origin",
        redirect: "error",
      });
      ok = answer.ok;
      const { local_status, provider_revocation, note } = await answer.json();
      why = note;
      // A 503 whose audit record failed still says the account was disconnected.
      ok ||= local_status === "revoked";
      ended = ["confirmed", "not_applicable"].includes(provider_revocation);
    } catch (_) {}
    button.textContent = ok ? "Disconnected" : "Failed; reload and retry";
    if (ok && !ended) {
      button.after(
        why
          ? " " + why
          : " The gateway gave up its access, but the access may still be active at the provider." +
              " Remove this app in your account settings there" +
              " (Google: myaccount.google.com/connections).",
      );
    }
  });
}
