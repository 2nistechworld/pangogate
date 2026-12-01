// Browser-side Plex sign-in: the sign-in code (PIN) is created by the visitor's
// browser, so plex.tv shows the visitor's IP instead of the server's.
// Without JavaScript, or if anything fails, the link falls back to /login,
// where the server creates the PIN itself.
(function () {
  "use strict";
  var btn = document.getElementById("plex-login");
  if (!btn || !window.fetch || !window.URLSearchParams) return;

  btn.addEventListener("click", function (event) {
    event.preventDefault();
    if (btn.getAttribute("aria-busy") === "true") return;
    btn.setAttribute("aria-busy", "true");
    var label = btn.textContent;
    btn.textContent = "Opening Plex…";

    function fallback() {
      btn.textContent = label;
      btn.removeAttribute("aria-busy");
      window.location.href = btn.getAttribute("href");
    }

    fetch("https://plex.tv/api/v2/pins?strong=true", {
      method: "POST",
      credentials: "omit",
      headers: {
        "Accept": "application/json",
        "X-Plex-Product": btn.dataset.product,
        "X-Plex-Version": "1.0",
        "X-Plex-Client-Identifier": btn.dataset.clientId
      }
    })
      .then(function (r) {
        if (!r.ok) throw new Error("plex.tv " + r.status);
        return r.json();
      })
      .then(function (pin) {
        return fetch("/login/pin", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Accept": "application/json" },
          body: new URLSearchParams({ pin_id: String(pin.id), csrf: btn.dataset.csrf })
        });
      })
      .then(function (r) {
        if (!r.ok) throw new Error("server " + r.status);
        return r.json();
      })
      .then(function (data) {
        if (!data.auth_url || data.auth_url.indexOf("https://app.plex.tv/") !== 0) {
          throw new Error("unexpected sign-in URL");
        }
        window.location.href = data.auth_url;
      })
      .catch(fallback);
  });
})();
