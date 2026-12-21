/* Applied before first paint so the page never flashes the wrong theme. */
(function () {
  var saved = null;
  try { saved = window.localStorage.getItem("rmfready-theme"); } catch (e) { /* storage disabled */ }
  var dark = saved ? saved === "dark"
    : !!(window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
  var root = document.documentElement;
  root.setAttribute("data-theme", dark ? "dark" : "light");
  // ... and never flashes the sidebar at its full width for somebody who keeps it collapsed to a rail (js/app.js)
  var rail = null;
  try { rail = window.localStorage.getItem("rmfready-nav-rail"); } catch (e) { /* storage disabled */ }
  if (rail === "1") { root.classList.add("nav-rail"); }

  // Paper is white: a page is printed in the light theme whatever the screen shows, and has its own theme back when the
  // printing is over. The print stylesheet's colours are not enough for that: what a script has drawn (the charts) and
  // the rules written for the dark theme alone (the figures on a coloured bar) would print light on a white sheet.
  // This listener is registered first, so the charts are drawn again after it, in the colours for paper.
  var onScreen = null;
  window.addEventListener("beforeprint", function () {
    if (onScreen === null) { onScreen = root.getAttribute("data-theme"); }
    root.setAttribute("data-theme", "light");
  });
  window.addEventListener("afterprint", function () {
    if (onScreen !== null) { root.setAttribute("data-theme", onScreen); onScreen = null; }
  });
})();
