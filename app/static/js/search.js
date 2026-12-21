// (5.7) Advanced search (templates/search/page.html): the address of a search says only what was chosen, without the
// empty fields, so that it reads well when it is kept or sent; on the results, a filter changed searches again.
// Without this file the form is an ordinary GET form and does the same with a longer address.
(function () {
  "use strict";
  var form = document.querySelector("form.as-form");
  if (!form || !window.URLSearchParams || !window.FormData) { return; }
  function search() {
    var params = new URLSearchParams();
    new FormData(form).forEach(function (value, name) {
      if (String(value).trim() !== "") { params.append(name, value); }
    });
    var query = params.toString();
    window.location.assign(form.getAttribute("action") + (query ? "?" + query : ""));
  }
  form.addEventListener("submit", function (e) { e.preventDefault(); search(); });
  Array.prototype.forEach.call(form.querySelectorAll("select[data-search-filter]"), function (select) {
    select.addEventListener("change", function () { if (form.hasAttribute("data-results")) { search(); } });
  });
})();
