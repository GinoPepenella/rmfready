/* A report's one button: print it (the browser saves it as a PDF). */
(function () {
  "use strict";
  document.addEventListener("click", function (e) {
    if (e.target.closest && e.target.closest('[data-action="print"]')) { window.print(); }
  });
})();
