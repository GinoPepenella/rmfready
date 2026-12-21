/* RMF Ready: the folder box (data-path-form). As a path is typed it is checked with the server, which says whether
 * the folder can be opened and why not.
 *
 * No inline script, no eval, no third-party code (CSP script-src 'self').
 */
(function () {
  "use strict";

  function each(selector, fn, root) { Array.prototype.forEach.call((root || document).querySelectorAll(selector), fn); }
  function csrfOf(form) { var field = form && form.querySelector('input[name="csrfmiddlewaretoken"]'); return field ? field.value : ""; }

  each("[data-path-form]", function (form) {
    var input = form.querySelector("[data-path-input]");
    var state = form.querySelector("[data-path-state]");
    var checkUrl = form.getAttribute("data-check-url");
    if (!input) { return; }
    var initial = state ? state.textContent : "";
    var timer = null, asked = 0;

    function say(text, tone) {
      if (!state) { return; }
      state.textContent = text;
      state.className = "path-state small " + (tone ? "tone-" + tone : "faint");
    }
    function check() {
      var value = input.value.trim();
      if (!value) { say(initial, ""); return; }
      if (!checkUrl) { return; }
      var mine = ++asked;
      say("Looking…", "");
      var body = new FormData();
      body.append("path", value);
      fetch(checkUrl, { method: "POST", body: body, credentials: "same-origin", headers: { "X-CSRFToken": csrfOf(form), "X-Requested-With": "fetch" } })
        .then(function (resp) { if (!resp.ok) { throw new Error(String(resp.status)); } return resp.json(); })
        .then(function (data) {
          if (mine !== asked) { return; }          // an answer to what is no longer typed
          if (data.ok) { say((data.kind === "file" ? "One file: " : "Found: ") + data.path, "good"); }
          else { say(data.error, "critical"); }
        })
        .catch(function () { if (mine === asked) { say(initial, ""); } });
    }
    input.addEventListener("input", function () { window.clearTimeout(timer); timer = window.setTimeout(check, 700); });
    input.addEventListener("change", check);
    if (input.value.trim()) { timer = window.setTimeout(check, 300); }

  });
})();
