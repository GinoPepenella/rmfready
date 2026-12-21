/* RMF Ready UI behaviour. No frameworks, no inline handlers (strict CSP). */
(function () {
  "use strict";

  // ---- Tooltip (shared by every chart mark) --------------------------------
  var tip = document.createElement("div");
  tip.className = "viz-tip";
  tip.setAttribute("role", "tooltip");
  tip.hidden = true;
  document.body.appendChild(tip);

  function place(x, y) {
    var pad = 14, w = tip.offsetWidth, h = tip.offsetHeight;
    var left = x + pad, top = y + pad;
    if (left + w > window.innerWidth - 8) { left = x - w - pad; }
    if (top + h > window.innerHeight - 8) { top = y - h - pad; }
    tip.style.left = Math.max(8, left) + "px";
    tip.style.top = Math.max(8, top) + "px";
  }

  window.RmfReadyTip = {
    /* content: {title, rows: [{cls, value, name}]} or {title, text}. Labels are data: textContent only. */
    show: function (content, x, y) {
      tip.textContent = "";
      if (content.title) {
        var title = document.createElement("div");
        title.className = "tip-title";
        title.textContent = content.title;
        tip.appendChild(title);
      }
      (content.rows || []).forEach(function (row) {
        var line = document.createElement("div");
        line.className = "tip-row " + (row.cls || "");
        if (row.cls) { var key = document.createElement("span"); key.className = "tip-key"; line.appendChild(key); }
        var value = document.createElement("span"); value.className = "tip-val"; value.textContent = row.value; line.appendChild(value);
        if (row.name) { var name = document.createElement("span"); name.className = "tip-name"; name.textContent = row.name; line.appendChild(name); }
        tip.appendChild(line);
      });
      if (content.text) {
        String(content.text).split("\n").forEach(function (part) {
          var line = document.createElement("div");
          line.textContent = part;
          tip.appendChild(line);
        });
      }
      tip.hidden = false;
      place(x, y);
    },
    hide: function () { tip.hidden = true; }
  };

  function tipTarget(node) {
    return node && node.closest ? node.closest("[data-tip]") : null;
  }
  // What an (i) is about: the words it stands beside ("Open CAT I"), as the heading of its tip.
  function besideOf(target) {
    if (!target.classList.contains("info") || !target.parentElement) { return ""; }
    var said = "", node = target.previousSibling;
    while (node) {
      if (node.nodeType === 3 || (node.nodeType === 1 && !node.matches("svg, input, select, button, .info, .sr-only"))) { said = node.textContent + said; }
      node = node.previousSibling;
    }
    said = said.replace(/\s+/g, " ").trim();
    return said.length <= 60 ? said : "";
  }
  function showTip(target, x, y) {
    window.RmfReadyTip.show({ title: target.getAttribute("data-tip-title") || besideOf(target), text: target.getAttribute("data-tip") }, x, y);
  }
  document.addEventListener("pointermove", function (e) {
    var target = tipTarget(e.target);
    if (target) { showTip(target, e.clientX, e.clientY); }
    else if (!tip.hidden && !(e.target.closest && e.target.closest(".echart"))) { window.RmfReadyTip.hide(); }
  });
  var focused = null;       // the mark whose tip the keyboard is showing
  function showAt(target) {
    var box = target.getBoundingClientRect();
    showTip(target, box.left + box.width / 2, box.bottom);
  }
  document.addEventListener("focusin", function (e) {
    focused = tipTarget(e.target);
    if (focused) { showAt(focused); }
  });
  document.addEventListener("focusout", function (e) { if (tipTarget(e.target)) { focused = null; window.RmfReadyTip.hide(); } });
  // A tip under the pointer goes when the page moves. One shown by the keyboard stays with its mark: moving to a mark
  // that is out of view scrolls the page, and the tip would otherwise be gone before it could be read.
  window.addEventListener("scroll", function () {
    if (focused && document.activeElement === focused && document.contains(focused)) { showAt(focused); } else { window.RmfReadyTip.hide(); }
  }, true);

  // ---- Delegated click actions ------------------------------------------------
  document.addEventListener("click", function (e) {
    var trigger = e.target.closest ? e.target.closest("[data-action]") : null;
    if (!trigger) {
      var row = e.target.closest ? e.target.closest("tr[data-href]") : null;
      if (row && !e.target.closest("a, button, input, select, label")) { window.location.href = row.getAttribute("data-href"); return; }
      // A row with a tick box ticks on a click anywhere in it, except on what has a job of its own and while text is being selected.
      var pickRow = e.target.closest ? e.target.closest("[data-pick-row]") : null;
      if (pickRow && !e.target.closest("a, button, input, select, textarea, label, summary, details") && !String(window.getSelection ? window.getSelection() : "")) {
        var pick = pickRow.querySelector('input[type="checkbox"]:not([disabled])');
        if (pick) { pick.checked = !pick.checked; refreshPicks(pick.form); }
      }
      return;
    }
    var action = trigger.getAttribute("data-action");
    if (action === "toggle-theme") {
      var root = document.documentElement;
      var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { window.localStorage.setItem("rmfready-theme", next); } catch (err) { /* ignore */ }
      document.dispatchEvent(new CustomEvent("rmfready:theme", { detail: { theme: next } }));
    } else if (action === "toggle-nav") {
      document.body.classList.toggle("nav-open");
    } else if (action === "toggle-table") {
      var card = trigger.closest(".card");
      if (!card) { return; }
      var chart = card.querySelector(".chart-view"), table = card.querySelector(".table-view");
      if (!chart || !table) { return; }
      var showTable = table.hidden;
      table.hidden = !showTable;
      chart.hidden = showTable;
      trigger.setAttribute("aria-pressed", showTable ? "true" : "false");
      var label = trigger.querySelector(".lbl");
      if (label) { label.textContent = showTable ? "Chart" : "Table"; }
      if (!showTable) { chart.dispatchEvent(new CustomEvent("rmfready:reveal", { bubbles: true })); }
    } else if (action === "print") {
      // a printed work list shows every fix: open the folds first
      Array.prototype.forEach.call(document.querySelectorAll("details.work-fold"), function (fold) { fold.open = true; });
      window.print();
    } else if (action === "copy") {
      var text = trigger.getAttribute("data-copy") || "";
      var done = function () {
        var label = trigger.lastChild;
        var before = label && label.nodeType === 3 ? label.textContent : null;
        if (before !== null) { label.textContent = "copied"; window.setTimeout(function () { label.textContent = before; }, 1400); }
      };
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(done, function () { /* the browser refused: nothing to do */ });
      } else {
        // plain http (a lab, the demo): the older way
        var area = document.createElement("textarea");
        area.value = text; area.setAttribute("readonly", ""); area.style.cssText = "position:fixed;left:-9999px;top:0";
        document.body.appendChild(area); area.select();
        try { if (document.execCommand("copy")) { done(); } } catch (err) { /* ignore */ }
        area.remove();
      }
    } else if (action === "select-all") {
      var scope = trigger.closest("form") || document;
      Array.prototype.forEach.call(scope.querySelectorAll('input[type="checkbox"][name="' + trigger.getAttribute("data-name") + '"]'),
        function (box) { if (!box.disabled) { box.checked = trigger.checked; } });
      if (scope !== document) { refreshPicks(scope); }
    }
  });

  // ---- Sidebar ----------------------------------------------------------------------------------
  // (5.9) One short list of entries for everybody; an entry's pages are tabs at the top of the page. What is left to do
  // here: collapse the sidebar to a rail (remembered for the browser, js/theme.js), and on a narrow window, where the
  // sidebar is a drawer over the page, put it away on a click beside it or on Escape.
  (function () {
    var nav = document.getElementById("nav");
    var side = document.getElementById("sidebar");
    if (!nav || !side) { return; }
    var root = document.documentElement;
    var collapse = side.querySelector('[data-action="collapse-nav"]');
    function wide() { return !window.matchMedia || window.matchMedia("(min-width: 861px)").matches; }
    function label() {
      if (!collapse) { return; }
      var on = root.classList.contains("nav-rail");
      collapse.setAttribute("aria-expanded", on ? "false" : "true");
      collapse.setAttribute("aria-label", on ? "Show the sidebar" : "Collapse the sidebar");
      collapse.setAttribute("title", on ? "Show the sidebar" : "Collapse the sidebar to a rail");
    }
    label();
    if (collapse) {
      collapse.addEventListener("click", function () {
        if (!wide()) { document.body.classList.remove("nav-open"); return; }
        var on = !root.classList.contains("nav-rail");
        root.classList.toggle("nav-rail", on);
        try { window.localStorage.setItem("rmfready-nav-rail", on ? "1" : "0"); } catch (err) { /* no storage: nothing is remembered */ }
        label();
      });
    }
    document.addEventListener("click", function (e) {
      if (!document.body.classList.contains("nav-open") || wide()) { return; }
      if (side.contains(e.target) || (e.target.closest && e.target.closest('[data-action="toggle-nav"]'))) { return; }
      document.body.classList.remove("nav-open");
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && document.body.classList.contains("nav-open") && !wide()) { document.body.classList.remove("nav-open"); }
    });
    var here = nav.querySelector(".nav-link.active");
    if (here && here.scrollIntoView && here.getClientRects().length) { here.scrollIntoView({ block: "nearest" }); }
  })();

  // ---- Tick boxes: the row shows it is ticked, the action bar counts them ------------------------
  function refreshPicks(form) {
    if (!form || !form.hasAttribute || !form.hasAttribute("data-pick-form")) { return; }
    Array.prototype.forEach.call(form.querySelectorAll("[data-pick-row]"), function (row) {
      var box = row.querySelector('input[type="checkbox"]:not([disabled])');
      row.classList.toggle("picked", !!(box && box.checked));
    });
    Array.prototype.forEach.call(form.querySelectorAll("[data-pick-count]"), function (label) {
      var n = form.querySelectorAll('input[type="checkbox"][name="' + label.getAttribute("data-pick-count") + '"]:checked').length;
      label.textContent = n === 0 ? label.getAttribute("data-none")
        : (n === 1 ? label.getAttribute("data-one") : label.getAttribute("data-many").replace("{n}", String(n)));
      label.classList.remove("attn");
    });
    Array.prototype.forEach.call(form.querySelectorAll('input[data-action="select-all"]'), function (all) {
      var list = form.querySelectorAll('input[type="checkbox"][name="' + all.getAttribute("data-name") + '"]:not([disabled])');
      var on = form.querySelectorAll('input[type="checkbox"][name="' + all.getAttribute("data-name") + '"]:not([disabled]):checked').length;
      all.checked = list.length > 0 && on === list.length;
      all.indeterminate = on > 0 && on < list.length;
    });
  }
  function refreshAllPicks() { Array.prototype.forEach.call(document.querySelectorAll("form[data-pick-form]"), refreshPicks); }
  refreshAllPicks();

  // ---- Forms --------------------------------------------------------------------
  document.addEventListener("change", function (e) {
    if (e.target.matches && e.target.matches("[data-autosubmit]")) { e.target.form.submit(); return; }
    if (e.target.matches && e.target.matches('input[type="checkbox"]') && e.target.form) { refreshPicks(e.target.form); }
  });
  var busyButtons = [];     // {node, was}: buttons relabelled while their form is on its way
  document.addEventListener("submit", function (e) {
    if (e.defaultPrevented || !e.target.getAttribute) { return; }
    // A button that works on the ticked rows says so instead of sending an empty selection.
    var needs = e.submitter && e.submitter.getAttribute("data-needs-pick");
    if (needs && !e.target.querySelector('input[type="checkbox"][name="' + needs + '"]:checked')) {
      e.preventDefault();
      var hint = e.target.querySelector('[data-pick-count="' + needs + '"]');
      if (hint) { hint.classList.remove("attn"); void hint.offsetWidth; hint.classList.add("attn"); }
      var first = e.target.querySelector('input[type="checkbox"][name="' + needs + '"]:not([disabled])');
      if (first) { first.focus(); }
      return;
    }
    var message = (e.submitter && e.submitter.getAttribute("data-confirm")) || e.target.getAttribute("data-confirm");
    if (message && !window.confirm(message)) { e.preventDefault(); return; }
    // A busy button is relabelled, and disabled only after the browser has collected the form's
    // fields (a disabled submit button would leave its own name and value out of the request).
    var button = e.submitter && e.submitter.hasAttribute("data-busy") ? e.submitter : e.target.querySelector("[data-busy]");
    if (button) {
      busyButtons.push({ node: button, was: Array.prototype.map.call(button.childNodes, function (n) { return n.cloneNode(true); }) });
      button.textContent = button.getAttribute("data-busy");
      window.setTimeout(function () { button.disabled = true; }, 0);
    }
    clean = true;
  });
  // A page the browser brings back (Back, Forward, a reload) shows what the server rendered. Browsers put form controls
  // back as they were last left; a box that already shows a choice would then not send it when that choice is made,
  // and a button left saying "Importing…" would stay dead.
  window.addEventListener("pageshow", function (e) {
    Array.prototype.forEach.call(document.querySelectorAll("select[data-autosubmit]"), function (select) {
      var wanted = -1;
      Array.prototype.forEach.call(select.options, function (option, i) { if (option.defaultSelected && wanted < 0) { wanted = i; } });
      if (wanted < 0) { wanted = 0; }
      if (select.selectedIndex !== wanted) { select.selectedIndex = wanted; }
    });
    Array.prototype.forEach.call(document.querySelectorAll('input[type="checkbox"][data-autosubmit]'), function (box) {
      if (box.checked !== box.defaultChecked) { box.checked = box.defaultChecked; }
    });
    if (e.persisted) {
      busyButtons.forEach(function (entry) {
        entry.node.disabled = false;
        entry.node.textContent = "";
        entry.was.forEach(function (n) { entry.node.appendChild(n); });
      });
      busyButtons = [];
    }
    refreshAllPicks();
  });
  // Fields typed into but not yet saved: a page with any is never reloaded underneath its user.
  var clean = true;
  document.addEventListener("input", function (e) {
    var form = e.target.form;
    if (form && (form.getAttribute("method") || "").toLowerCase() === "post" && !e.target.hasAttribute("data-autosubmit")) { clean = false; }
  });

  // ---- Filter a list as you type (capability catalog) -----------------------------
  Array.prototype.forEach.call(document.querySelectorAll("input[data-filter]"), function (input) {
    var root = document.querySelector(input.getAttribute("data-filter"));
    if (!root) { return; }
    var items = root.querySelectorAll(input.getAttribute("data-filter-item"));
    var groups = input.getAttribute("data-filter-group") ? root.querySelectorAll(input.getAttribute("data-filter-group")) : [];
    var none = document.getElementById(root.id.replace(/-catalog$/, "") + "-none");
    function apply() {
      var words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
      var shown = 0;
      Array.prototype.forEach.call(items, function (item) {
        var text = item.getAttribute("data-search") || item.textContent.toLowerCase();
        var hit = words.every(function (w) { return text.indexOf(w) >= 0; });
        item.hidden = !hit;
        if (hit) { shown += 1; }
      });
      Array.prototype.forEach.call(groups, function (group) {
        group.hidden = !group.querySelector(input.getAttribute("data-filter-item") + ":not([hidden])");
      });
      if (none) { none.hidden = shown > 0; }
    }
    input.addEventListener("input", apply);
    input.addEventListener("search", apply);
    if (input.value) { apply(); }
  });

  // ---- Background work: the pill in the top bar, and anything on the page waiting on a job ----
  // An import, an undo and a redo all run as jobs, one at a time. While one runs the top bar says
  // so; when it finishes the page is stale, so it is reloaded (unless that would lose typing).
  (function () {
    var pill = document.querySelector("[data-job-pill]");
    var watchers = Array.prototype.slice.call(document.querySelectorAll("[data-job-watch]"));
    var statusUrl = (pill || watchers[0] || { getAttribute: function () { return null; } }).getAttribute("data-status-url");
    if (!statusUrl) { return; }
    var started = Date.now(), timer = null, finishing = false;
    // When the person has just followed a link or sent a form, that page arrives fresh: reloading this one at that
    // moment would cancel where they are going and leave them on the page they were leaving.
    var leavingAt = 0;
    window.addEventListener("beforeunload", function () { leavingAt = Date.now(); });
    window.addEventListener("pageshow", function () { leavingAt = 0; });

    function finished(url) {
      if (finishing) { return; }
      if (Date.now() - leavingAt < 12000) { window.setTimeout(function () { finished(url); }, 1000); return; }
      finishing = true;
      var busy = !clean || document.querySelector(".upload-row");
      if (!busy) { window.location.replace(url || window.location.href); return; }
      if (pill) {
        pill.hidden = false;
        pill.querySelector("[data-job-text]").textContent = "Finished: reload to see the result";
        pill.querySelector("[data-job-link]").setAttribute("href", window.location.href);
      }
    }
    function ask(id) {
      return fetch(statusUrl + (id ? "?job=" + encodeURIComponent(id) : ""), { credentials: "same-origin", headers: { "X-Requested-With": "fetch" } })
        .then(function (resp) { if (!resp.ok) { throw new Error(String(resp.status)); } return resp.json(); })
        .then(function (data) { return data.job; });
    }
    function describe(job) {
      if (job.status === "queued") { return "Waiting: " + job.label; }
      if (job.phase === "scanning" || job.phase === "copying") { return job.text; }
      return (job.total > 1 ? job.done + " of " + job.total + " · " : "") + job.label;
    }
    var told = {};
    function tell(job) {
      /* A job this page was watching has ended: said once, as an event other scripts may listen for. */
      if (told[job.id]) { return; }
      told[job.id] = true;
      document.dispatchEvent(new CustomEvent("rmfready:job-finished", { detail: job }));
    }
    function tick() {
      if (finishing) { return; }
      if (document.hidden) { schedule(); return; }
      var pending = [];
      if (pill && !pill.hidden) {
        pending.push(ask(null).then(function (job) {
          if (!job) { pill.hidden = true; finished(); return false; }
          pill.querySelector("[data-job-text]").textContent = describe(job);
          pill.querySelector("[data-job-link]").setAttribute("href", "/import/jobs/" + job.id + "/");
          return true;
        }));
      }
      watchers.forEach(function (node) {
        pending.push(ask(node.getAttribute("data-job-watch")).then(function (job) {
          if (!job) { return false; }
          var progress = node.querySelector("[data-job-progress]"), bar = node.querySelector("[data-job-bar]");
          if (progress) { progress.textContent = job.text || (job.done + " of " + job.total + " file" + (job.total === 1 ? "" : "s")); }
          if (bar) {
            bar.style.width = job.percent + "%";
            if (bar.parentNode) {
              bar.parentNode.setAttribute("aria-valuenow", job.percent);
              bar.parentNode.classList.toggle("busy", job.phase === "scanning" || job.phase === "copying");
            }
          }
          if (job.finished) { tell(job); finished(); return false; }
          return true;
        }));
      });
      Promise.all(pending).then(function (alive) {
        if (alive.some(Boolean)) { schedule(); }
      }).catch(function () { schedule(10000); });
    }
    function schedule(delay) {
      window.clearTimeout(timer);
      timer = window.setTimeout(tick, delay || (Date.now() - started < 60000 ? 1500 : 4000));
    }
    if ((pill && !pill.hidden) || watchers.length) { schedule(1200); }
    // upload.js starts a job without a page load: begin watching it.
    document.addEventListener("rmfready:job", function (e) {
      if (!pill) { return; }
      pill.hidden = false;
      pill.querySelector("[data-job-text]").textContent = (e.detail && e.detail.label) || "Importing";
      started = Date.now();
      schedule(1500);
    });
  })();

  // ---- Wide tables: a scroll bar that stays in view -------------------------------------------------
  // A table with more columns than fit scrolls sideways inside its wrapper, whose own bar lies under the last row. The
  // bar made here follows the wrapper and stays at the bottom of the window while the table is on screen.
  function wideTables() {
    Array.prototype.forEach.call(document.querySelectorAll(".table-wrap"), function (wrap) {
      var bar = wrap._bar;
      if (wrap.scrollWidth <= wrap.clientWidth + 1 || !wrap.clientWidth) {
        if (bar) { bar.hidden = true; }
        wrap.classList.remove("is-wide", "is-scrolled");
        return;
      }
      if (!bar) {
        bar = document.createElement("div");
        bar.className = "table-scroll no-print";
        bar.setAttribute("aria-hidden", "true");
        bar.appendChild(document.createElement("div"));
        wrap.insertAdjacentElement("afterend", bar);
        wrap._bar = bar;
        if (!wrap.hasAttribute("tabindex")) { wrap.setAttribute("tabindex", "0"); }      // the arrow keys scroll it
        bar.addEventListener("scroll", function () { if (wrap.scrollLeft !== bar.scrollLeft) { wrap.scrollLeft = bar.scrollLeft; } });
        wrap.addEventListener("scroll", function () {
          if (bar.scrollLeft !== wrap.scrollLeft) { bar.scrollLeft = wrap.scrollLeft; }
          wrap.classList.toggle("is-scrolled", wrap.scrollLeft > 2);
        });
      }
      bar.hidden = false;
      wrap.classList.add("is-wide");
      bar.firstChild.style.width = wrap.scrollWidth + "px";
      bar.scrollLeft = wrap.scrollLeft;
      // a row of buttons that itself stays at the bottom of the window (under a list of tick boxes): the bar stays above it
      var under = bar.nextElementSibling;
      bar.style.bottom = under && getComputedStyle(under).position === "sticky" ? under.offsetHeight + "px" : "";
    });
  }
  wideTables();
  window.addEventListener("resize", wideTables);
  window.addEventListener("load", wideTables);
  document.addEventListener("toggle", function () { window.setTimeout(wideTables, 0); }, true);       // a fold that opens can hold a table

  // ---- (5.7) Column headings that stay in view ----------------------------------------------------------
  // A long table scrolls with the page; once its heading row would pass under the top bar, the row is moved down with
  // the reading (a transform of its cells, so the frame that scrolls the table sideways keeps working), until the last
  // rows go by. A table that scrolls inside a frame of its own (.tall, .edit-table) keeps its heading by CSS alone.
  var pinned = { frame: 0 };
  function pinTop() {
    var bar = document.querySelector(".masthead");
    var top = bar ? Math.max(0, bar.getBoundingClientRect().bottom) : 0;
    var parts = document.querySelector(".page-parts");
    if (parts) {
      var box = parts.getBoundingClientRect();
      if (box.height && box.top <= top + 2) { top = Math.max(top, box.bottom); }
    }
    return top;
  }
  function pinHeads() {
    pinned.frame = 0;
    var top = pinTop();
    Array.prototype.forEach.call(document.querySelectorAll("main table.table"), function (table) {
      var head = table.tHead;
      if (!head || table.classList.contains("edit-table") || table.closest(".table-wrap.tall")) { return; }
      var cells = head.rows.length ? head.rows[0].cells : [];
      var height = head.offsetHeight;
      if (!cells.length || !height) { return; }
      var box = table.getBoundingClientRect();
      var off = 0;
      if (box.top < top && box.bottom > top + height * 2) {
        off = Math.round(Math.min(top - box.top, box.height - height * 2));
      }
      if (off === (table._pinned || 0)) { return; }
      table._pinned = off;
      table.classList.toggle("is-pinned", off > 0);
      Array.prototype.forEach.call(head.querySelectorAll("th, td"), function (cell) {
        cell.style.transform = off > 0 ? "translateY(" + off + "px)" : "";
      });
    });
  }
  function askPin() { if (!pinned.frame) { pinned.frame = window.requestAnimationFrame(pinHeads); } }
  window.addEventListener("scroll", askPin, { passive: true });
  window.addEventListener("resize", askPin);
  window.addEventListener("load", askPin);
  document.addEventListener("toggle", askPin, true);
  window.addEventListener("beforeprint", function () {
    Array.prototype.forEach.call(document.querySelectorAll("table.is-pinned"), function (table) {
      table._pinned = 0;
      table.classList.remove("is-pinned");
      Array.prototype.forEach.call(table.tHead.querySelectorAll("th, td"), function (cell) { cell.style.transform = ""; });
    });
  });

  // ---- Small conveniences --------------------------------------------------------------
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") { document.body.classList.remove("nav-open"); window.RmfReadyTip.hide(); }
  });
  // "Open all" / "Close all": every fold (<details>) inside what data-fold-all names.
  document.addEventListener("click", function (e) {
    var button = e.target.closest ? e.target.closest("[data-fold-all]") : null;
    if (!button) { return; }
    var within = document.querySelector(button.getAttribute("data-fold-all"));
    if (!within) { return; }
    var open = button.getAttribute("data-fold") !== "close";
    Array.prototype.forEach.call(within.querySelectorAll("details"), function (fold) { fold.open = open; });
  });
  // A link to a part of the page that is inside a closed fold opens the fold.
  function openFoldFor(hash) {
    if (!hash || hash.length < 2) { return; }
    var target;
    try { target = document.getElementById(decodeURIComponent(hash.slice(1))); } catch (err) { return; }
    for (var node = target; node; node = node.parentElement) { if (node.tagName === "DETAILS") { node.open = true; } }
  }
  openFoldFor(window.location.hash);
  window.addEventListener("hashchange", function () { openFoldFor(window.location.hash); });

  // A tick box that shows more of the form when it is ticked (data-toggles names what it shows).
  function showMore(box) {
    var more = document.getElementById(box.getAttribute("data-toggles"));
    if (more) { more.hidden = !box.checked; }
  }
  Array.prototype.forEach.call(document.querySelectorAll("input[data-toggles]"), showMore);
  document.addEventListener("change", function (e) {
    if (e.target.matches && e.target.matches("input[data-toggles]")) { showMore(e.target); }
  });
  // A pull from the hosts that is running (collect/): its bar and its line follow it, and the page is read again when it ends.
  Array.prototype.forEach.call(document.querySelectorAll("[data-pull-watch]"), function (box) {
    var url = box.getAttribute("data-status-url") + "?pull=" + encodeURIComponent(box.getAttribute("data-pull-watch"));
    var bar = box.querySelector("[data-pull-bar]"), text = box.querySelector("[data-pull-text]");
    (function look() {
      fetch(url, { headers: { "X-Requested-With": "fetch" }, credentials: "same-origin" }).then(function (r) { return r.ok ? r.json() : null; }).then(function (d) {
        if (!d || !d.pull) { return; }
        if (bar) { bar.style.width = d.pull.percent + "%"; }
        if (text) { text.textContent = d.pull.message || d.pull.label; }
        if (d.pull.finished) { window.location.reload(); } else { setTimeout(look, 1500); }
      }).catch(function () { setTimeout(look, 4000); });
    })();
  });
  // Evidence that is still being read (artifacts/): the page asks what became of the files it shows as waiting, for as
  // long as one still is, and reads itself again when the last is done. A page that shows none asks nothing, and nothing
  // is asked once they are done.
  (function () {
    var waiting = Array.prototype.slice.call(document.querySelectorAll("[data-artifact]"));
    if (!waiting.length || !window.fetch) { return; }
    var url = waiting[0].getAttribute("data-status-url");
    if (!url) { return; }
    var ids = waiting.map(function (node) { return node.getAttribute("data-artifact"); }).slice(0, 200);
    var asked = 0, leaving = false;
    window.addEventListener("beforeunload", function () { leaving = true; });
    (function look() {
      asked += 1;
      fetch(url + "?ids=" + ids.join(","), { headers: { "X-Requested-With": "fetch" }, credentials: "same-origin" })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (found) {
          if (!found || !found.artifacts || leaving) { return; }
          var busy = false;
          found.artifacts.forEach(function (item) {
            var badge = document.querySelector('[data-artifact="' + item.id + '"]');
            if (badge) { badge.textContent = item.label; badge.className = "badge tone-" + item.tone; }
            var line = document.querySelector('[data-artifact-message="' + item.id + '"]');
            if (line && item.message) { line.textContent = item.message; }
            if (item.busy) { busy = true; }
          });
          if (!busy) { window.setTimeout(function () { if (!leaving) { window.location.reload(); } }, 600); return; }
          if (asked < 240) { window.setTimeout(look, asked < 20 ? 1500 : 5000); }
        })
        .catch(function () { if (asked < 240) { window.setTimeout(look, 6000); } });
    })();
  })();
  // A field that belongs to one choice of another: data-shows-for="<id of the select or of a radio group's name>:<value>[,<value>]".
  // It is shown (with its label) only while that choice is made.
  function chosen(source) {
    var el = document.getElementById(source);
    if (el) { return el.value; }
    var radio = document.querySelector('input[type="radio"][name="' + source + '"]:checked');
    return radio ? radio.value : "";
  }
  function showFields() {
    Array.prototype.forEach.call(document.querySelectorAll("[data-shows-for]"), function (el) {
      var parts = el.getAttribute("data-shows-for").split(":");
      var on = parts[1].split(",").indexOf(chosen(parts[0])) !== -1;
      var holder = el.closest(".field") || el;
      holder.hidden = !on;
    });
  }
  // The classification banner (Administration > Settings): what it will look like, as it is chosen. The colour belongs to a
  // marking, so its box is there once a marking is; a colour that is not one is said at the box, before anything is sent.
  (function () {
    var form = document.querySelector("[data-banner-form]");
    if (!form) { return; }
    var level = form.querySelector("#banner-class"), other = form.querySelector("#banner-other"), color = form.querySelector("#banner-color");
    var preview = form.querySelector("[data-banner-preview]"), sample = preview.querySelector(".banner-sample"), said = preview.querySelector("[data-banner-said]");
    function codeOf(text) {
      var typed = text.toLowerCase().replace(/\s+/g, ""), known = form.querySelectorAll("#banner-colors option"), i;
      for (i = 0; i < known.length; i += 1) { if (known[i].value === typed) { return known[i].getAttribute("data-bg"); } }
      if (typed && typed.charAt(0) !== "#") { typed = "#" + typed; }
      return /^#([0-9a-f]{3}|[0-9a-f]{6})$/.test(typed) ? typed : "";
    }
    function standard(text) {          // the colour of the level a marking begins with; the longest name first
      var best = "", bg = "#52514e";
      Array.prototype.forEach.call(level.options, function (option) {
        if (option.getAttribute("data-bg") && text.toUpperCase().indexOf(option.value) === 0 && option.value.length > best.length) { best = option.value; bg = option.getAttribute("data-bg"); }
      });
      return !best && text.toUpperCase().indexOf("CONTROLLED") === 0 ? "#502b85" : bg;
    }
    function readable(code) {
      var hex = code.slice(1);
      if (hex.length === 3) { hex = hex.replace(/./g, "$&$&"); }
      var part = [0, 2, 4].map(function (at) { var c = parseInt(hex.substr(at, 2), 16) / 255; return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4); });
      return 0.2126 * part[0] + 0.7152 * part[1] + 0.0722 * part[2] > 0.179 ? "#000000" : "#ffffff";
    }
    function field(input, on) { input.closest(".field").hidden = !on; input.disabled = !on; }
    function draw() {
      var typed = level.value === "~other", text = (typed ? other.value : level.value).replace(/\s+/g, " ").trim();
      field(other, typed);
      field(color, level.value !== "");
      other.required = typed;
      var wanted = color.value.trim(), code = codeOf(wanted), wrong = wanted && !code && level.value !== "";
      color.setCustomValidity(wrong ? "Type a colour name such as red, or a code such as #c8102e. Leave it empty for the standard colour." : "");
      preview.hidden = !text;
      if (!text) { return; }
      var bg = code || standard(text);
      sample.textContent = text;
      sample.style.background = bg;
      sample.style.color = bg.length === 4 || bg.length === 7 ? (code ? readable(bg) : (/^#(ff8c00|fce83a)$/i.test(bg) ? "#000000" : "#ffffff")) : "";
      said.textContent = wrong ? "“" + wanted + "” is not a colour this page knows. Standard colour:" : "Preview (press Save to put it on every page):";
    }
    form.addEventListener("input", draw);
    form.addEventListener("change", draw);
    // the buttons beside Save do not depend on these boxes
    Array.prototype.forEach.call(form.querySelectorAll('button[name="action"]:not([value="save"])'), function (button) { button.formNoValidate = true; });
    draw();
  })();
  if (document.querySelector("[data-shows-for]")) {
    showFields();
    document.addEventListener("change", showFields);
  }
})();

/* The search box in the top bar (5.5; core/find.py answers). Type part of a name and the panel under the box lists the
 * places that fit, each with the entry it is under ("Systems > Hardware"), and what is on file under that name
 * or number (a control, a Vuln ID, a system, a program). A click goes there; so does Enter, to the row that is marked
 * (the first, until the arrows move the mark). "/" outside a field, or Ctrl+K anywhere, puts the cursor in the box;
 * Escape empties it. */
(function () {
  "use strict";
  var root = document.querySelector("[data-find]");
  if (!root || !window.fetch) { return; }
  var box = root.querySelector("input");
  var panel = root.querySelector(".find-panel");
  var url = root.getAttribute("data-find-url");
  var rows = [], at = -1, timer = null, asked = 0, shown = 0, last = "";
  var answered = "";      // what the answer on show was asked with
  var go = false;         // Enter was pressed before the answer to what is typed had come: open its first line when it does

  function icon(name) {
    var svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", "icon"); svg.setAttribute("aria-hidden", "true");
    var use = document.createElementNS("http://www.w3.org/2000/svg", "use");
    use.setAttribute("href", "#i-" + name);
    svg.appendChild(use);
    return svg;
  }
  function text(tag, cls, value) { var el = document.createElement(tag); el.className = cls; el.textContent = value; return el; }
  function csrf() {
    var field = document.querySelector('input[name="csrfmiddlewaretoken"]');
    return field ? field.value : "";
  }
  function close() {
    // (nothing still on its way is drawn after this: what was asked before now is older than what is "shown")
    window.clearTimeout(timer);
    asked += 1; shown = asked;
    answered = ""; go = false;
    panel.hidden = true;
    root.classList.remove("open");
    box.setAttribute("aria-expanded", "false");
    box.removeAttribute("aria-activedescendant");
    rows = []; at = -1;
  }
  function mark(index) {
    if (!rows.length) { at = -1; return; }
    at = (index + rows.length) % rows.length;
    rows.forEach(function (row, i) {
      row.classList.toggle("on", i === at);
      row.setAttribute("aria-selected", i === at ? "true" : "false");
    });
    box.setAttribute("aria-activedescendant", rows[at].id);
    if (rows[at].scrollIntoView) { rows[at].scrollIntoView({ block: "nearest" }); }
  }
  function row(entry, index) {
    var el;
    if (entry.system) {
      // a program: the same button the program menu has, so that choosing one is recorded the same way
      el = document.createElement("button");
      el.type = "submit"; el.name = "system"; el.value = String(entry.system);
    } else {
      el = document.createElement("a");
      el.href = entry.url;
    }
    el.className = "find-row";
    el.id = "find-row-" + index;
    el.setAttribute("role", "option");
    el.appendChild(icon(entry.icon || "file-text"));
    var words = document.createElement("span");
    words.className = "find-words";
    words.appendChild(text("strong", "find-label", entry.label));
    if (entry.path) { words.appendChild(text("span", "find-path", entry.path)); }
    el.appendChild(words);
    return el;
  }
  function draw(data) {
    panel.textContent = "";
    rows = [];
    var form = document.createElement("form");
    form.method = "post";
    form.action = root.getAttribute("data-scope-url");
    var token = document.createElement("input");
    token.type = "hidden"; token.name = "csrfmiddlewaretoken"; token.value = csrf();
    form.appendChild(token);
    var next = document.createElement("input");
    next.type = "hidden"; next.name = "next"; next.value = window.location.pathname + window.location.search;
    form.appendChild(next);
    if (data.meant) { form.appendChild(text("p", "find-note", "Nothing is called that. Showing “" + data.meant + "”.")); }
    var groups = [["Go to", data.places || []], ["On file", data.things || []]];
    groups.forEach(function (group) {
      if (!group[1].length) { return; }
      form.appendChild(text("h3", "find-head", group[0]));
      group[1].forEach(function (entry) {
        var el = row(entry, rows.length);
        rows.push(el);
        form.appendChild(el);
      });
    });
    if (!rows.length) { form.appendChild(text("p", "find-none", "Nothing found. Try the name of a page, a host, a control (AC-2) or a Vuln ID (V-230221).")); }
    panel.appendChild(form);
    panel.hidden = false;
    root.classList.add("open");
    box.setAttribute("aria-expanded", "true");
    if (rows.length) { mark(0); }
  }
  function ask() {
    var value = box.value.trim();
    if (!value) { last = ""; close(); return; }
    if (value === last && !panel.hidden) { return; }
    last = value;
    var mine = asked += 1;
    window.fetch(url + "?q=" + encodeURIComponent(value), { credentials: "same-origin", headers: { "X-Requested-With": "fetch" } })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (data) {
        // an answer that comes back after a later one is not drawn over it
        if (!data || mine < shown || box.value.trim() !== value) { return; }
        shown = mine;
        answered = value;
        draw(data);
        if (go) { go = false; if (rows.length) { rows[0].click(); } }
      })
      .catch(function () { /* the server did not answer: the box stays as it is */ });
  }
  box.addEventListener("input", function () {
    go = false;
    window.clearTimeout(timer);
    timer = window.setTimeout(ask, 110);
  });
  box.addEventListener("focus", function () { if (box.value.trim()) { last = ""; ask(); } });
  box.addEventListener("keydown", function (e) {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      if (!rows.length) { return; }
      e.preventDefault();
      mark(at + (e.key === "ArrowDown" ? 1 : -1));
    } else if (e.key === "Enter") {
      var typed = box.value.trim();
      if (typed && typed !== answered) {
        // the lines on show answer what was typed a moment ago, not this: ask now, and open the first line of that answer
        e.preventDefault();
        go = true;
        window.clearTimeout(timer);
        ask();
      } else if (at >= 0 && rows[at]) { e.preventDefault(); rows[at].click(); }
    } else if (e.key === "Escape") {
      if (box.value || !panel.hidden) { e.stopPropagation(); box.value = ""; last = ""; close(); } else { box.blur(); }
    }
  });
  panel.addEventListener("mousemove", function (e) {
    var el = e.target.closest ? e.target.closest(".find-row") : null;
    var index = el ? rows.indexOf(el) : -1;
    if (index >= 0 && index !== at) { mark(index); }
  });
  document.addEventListener("click", function (e) { if (!root.contains(e.target)) { close(); } });
  // Tab out of the answers, and they close; Escape on one of them goes back to the box
  root.addEventListener("focusout", function (e) { if (e.relatedTarget && !root.contains(e.relatedTarget)) { close(); } });
  panel.addEventListener("keydown", function (e) { if (e.key === "Escape") { e.stopPropagation(); close(); box.focus(); } });
  document.addEventListener("keydown", function (e) {
    var palette = (e.ctrlKey || e.metaKey) && !e.altKey && (e.key === "k" || e.key === "K");
    if (!palette && (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey)) { return; }
    var target = e.target;
    if (!palette && target && (target.isContentEditable || /^(input|textarea|select)$/i.test(target.tagName || ""))) { return; }
    e.preventDefault();
    box.focus();
    box.select();
  });
})();

/* Menus (the program, the profile): a <details class="menu">. One is open at a time; a click anywhere else, or Escape,
 * closes it; the arrows move through its entries, and a letter goes to the next entry that starts with it. */
(function () {
  "use strict";
  function menus() { return Array.prototype.slice.call(document.querySelectorAll("details.menu")); }
  function closeAll(except) { menus().forEach(function (menu) { if (menu !== except && menu.open) { menu.open = false; } }); }
  document.addEventListener("toggle", function (e) {
    var menu = e.target;
    if (!menu.matches || !menu.matches("details.menu") || !menu.open) { return; }
    closeAll(menu);
    // a panel that would run past the right edge of the window opens leftward instead
    var panel = menu.querySelector(".menu-panel");
    if (panel && panel.getBoundingClientRect) {
      panel.classList.remove("to-left");
      if (panel.getBoundingClientRect().right > document.documentElement.clientWidth - 4) { panel.classList.add("to-left"); }
    }
    var on = menu.querySelector(".menu-item.on");
    if (on && on.scrollIntoView) { on.scrollIntoView({ block: "nearest" }); }
  }, true);
  document.addEventListener("click", function (e) {
    var inside = e.target.closest ? e.target.closest("details.menu") : null;
    closeAll(inside);
    if (inside && e.target.closest('[data-action="print"]')) { inside.open = false; }
  });
  document.addEventListener("keydown", function (e) {
    var open = document.querySelector("details.menu[open]");
    if (!open) { return; }
    var inside = open.contains(e.target);
    if (e.key === "Escape") {
      open.open = false;
      var summary = open.querySelector("summary");
      if (summary && inside) { summary.focus(); }
      return;
    }
    // (5.5) a menu the pointer opened takes no key that is typed somewhere else: in the search box, in a field of the page
    if (!inside && e.target && (e.target.isContentEditable || /^(input|textarea|select)$/i.test(e.target.tagName || ""))) { return; }
    var items = Array.prototype.slice.call(open.querySelectorAll(".menu-item"));
    if (!items.length) { return; }
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      var at = items.indexOf(document.activeElement);
      items[(at + (e.key === "ArrowDown" ? 1 : -1) + items.length) % items.length].focus();
      return;
    }
    if (e.key.length === 1 && /\S/.test(e.key) && !e.ctrlKey && !e.metaKey && !e.altKey) {
      var letter = e.key.toLowerCase();
      var hits = items.filter(function (item) { return (item.getAttribute("data-menu-key") || "").indexOf(letter) === 0; });
      if (hits.length) { hits[(hits.indexOf(document.activeElement) + 1) % hits.length].focus(); }
    }
  });
})();

/* Lists that are filtered and selected from (5.4): the systems an acceptance applies to.
 *   [data-filter-text data-filter-target="#rows"]    typing narrows the rows of #rows to those whose data-filter-row holds every word
 *   [data-filter-attr="os" data-filter-target]       a select narrows them to the rows whose data-os is its value
 *   [data-check-shown="name" data-filter-target]     checks the boxes of that name in the rows that are shown
 *   [data-check-none="name"]                         clears them all
 *   input[type=radio][data-shows="id"]               shows that element and hides the others its group shows */
(function () {
  "use strict";
  function narrow(target) {
    var list = document.querySelector(target);
    if (!list) { return; }
    var words = [], wanted = {};
    Array.prototype.forEach.call(document.querySelectorAll('[data-filter-text][data-filter-target="' + target + '"]'), function (box) {
      words = words.concat(box.value.toLowerCase().split(/\s+/).filter(Boolean));
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-filter-attr][data-filter-target="' + target + '"]'), function (select) {
      if (select.value && !select.closest("[hidden]")) { wanted[select.getAttribute("data-filter-attr")] = select.value; }
    });
    Array.prototype.forEach.call(list.querySelectorAll("[data-filter-row]"), function (row) {
      var text = row.getAttribute("data-filter-row") || "";
      var ok = words.every(function (word) { return text.indexOf(word) >= 0; });
      Object.keys(wanted).forEach(function (key) { if (row.getAttribute("data-" + key) !== wanted[key]) { ok = false; } });
      row.hidden = !ok;
    });
  }
  function fire(form) { if (form) { var box = form.querySelector('input[type="checkbox"]'); if (box) { box.dispatchEvent(new Event("change", { bubbles: true })); } } }
  document.addEventListener("input", function (e) {
    if (e.target.matches && e.target.matches("[data-filter-text]")) { narrow(e.target.getAttribute("data-filter-target")); }
  });
  function shows() {
    Array.prototype.forEach.call(document.querySelectorAll('input[type="radio"][data-shows]'), function (radio) {
      var node = document.getElementById(radio.getAttribute("data-shows"));
      if (node) { node.hidden = !radio.checked; }
    });
    Array.prototype.forEach.call(document.querySelectorAll("[data-filter-attr]"), function (select) { narrow(select.getAttribute("data-filter-target")); });
  }
  document.addEventListener("change", function (e) {
    if (!e.target.matches) { return; }
    if (e.target.matches("[data-filter-attr]")) { narrow(e.target.getAttribute("data-filter-target")); }
    if (e.target.matches('input[type="radio"]')) { shows(); }
  });
  document.addEventListener("click", function (e) {
    var shown = e.target.closest ? e.target.closest("[data-check-shown]") : null;
    var none = e.target.closest ? e.target.closest("[data-check-none]") : null;
    if (shown) {
      var list = document.querySelector(shown.getAttribute("data-filter-target"));
      Array.prototype.forEach.call(list ? list.querySelectorAll('[data-filter-row]:not([hidden]) input[type="checkbox"][name="' + shown.getAttribute("data-check-shown") + '"]') : [],
        function (box) { box.checked = true; });
      fire(shown.form);
    } else if (none) {
      Array.prototype.forEach.call(none.form ? none.form.querySelectorAll('input[type="checkbox"][name="' + none.getAttribute("data-check-none") + '"]') : [], function (box) { box.checked = false; });
      fire(none.form);
    }
  });
  shows();
})();

/* The inspection checklist (5.4): Yes, No or N/A on a row is recorded where the reader is. The page is not opened
 * again, the row does not open by itself, and nothing moves. A row is opened by the reader, for the notes. */
(function () {
  "use strict";
  document.addEventListener("click", function (e) {
    var button = e.target.closest ? e.target.closest(".rl-quick button[name='answer']") : null;
    if (!button || !window.fetch) { return; }
    var form = button.form || document.getElementById(button.getAttribute("form"));
    if (!form) { return; }
    e.preventDefault();                       // (also keeps the row from opening: the button stands in its summary)
    var group = button.closest(".rl-quick");
    var was = group.querySelector("button.on");
    var value = was === button ? "clear" : button.value;        // the answer pressed again takes it back
    var data = new FormData(form);
    data.set("answer", value);
    data.delete("note"); data.delete("evidence");               // what is written in the open row is saved with its own button
    group.classList.add("busy");
    window.fetch(form.action, { method: "POST", body: data, credentials: "same-origin", headers: { "X-Requested-With": "fetch" } })
      .then(function (response) { return response.json().then(function (body) { return { ok: response.ok && body.ok, body: body }; }); })
      .then(function (result) {
        group.classList.remove("busy");
        if (!result.ok) { window.alert(result.body.error || "The answer was not recorded."); return; }
        Array.prototype.forEach.call(group.querySelectorAll("button"), function (other) { other.classList.remove("on", "offered"); });
        if (value !== "clear") { button.classList.add("on"); }
        var item = group.closest(".rl-item");
        if (item) {
          item.classList.toggle("answered", value !== "clear");
          Array.prototype.forEach.call(item.querySelectorAll(".rl-form .rl-a"), function (other) { other.classList.toggle("on", other.value === value); });
        }
      })
      .catch(function () { group.classList.remove("busy"); form.requestSubmit ? form.requestSubmit(button) : form.submit(); });
  });
})();

/* (5.7) A row of a table, or a box that leads to one place, opens on a click anywhere in it, not only on its words.
   The row goes where its first link goes (a cell that spans several rows lends its link to all of them). A row with a
   field to fill in, or with tick boxes (those rows tick on a click), keeps to that. What has a job of its own (a link,
   a button, a field, a summary) keeps it; Ctrl, Cmd or the middle button open the place in a new tab; selecting text
   opens nothing. */
(function () {
  "use strict";
  var OWN = "a, button, input, select, textarea, label, summary, details, [data-action], [data-tip], .echart, svg";
  var FIELDS = 'input:not([type="hidden"]), select, textarea';
  function destination(scope) {
    var links = scope.querySelectorAll("a[href]:not([download])");
    var fallback = null;
    for (var i = 0; i < links.length; i++) {
      var href = links[i].getAttribute("href");
      if (!href || href.indexOf("javascript:") === 0 || links[i].closest("[data-no-go]")) { continue; }
      if (!links[i].classList.contains("btn")) { return links[i]; }
      if (!fallback && !/[?&](format|export)=|\.csv(\?|$)|\/export\//.test(href)) { fallback = links[i]; }
    }
    return fallback;
  }
  function markRows(root) {
    Array.prototype.forEach.call(root.querySelectorAll("table tbody"), function (body) {
      if (body.closest("[data-no-go], .sidebar, .masthead, .viz-table")) { return; }
      var lent = null, left = 0;
      Array.prototype.forEach.call(body.rows, function (tr) {
        var link = null;
        if (!tr.hasAttribute("data-href") && !tr.hasAttribute("data-pick-row") && !tr.hasAttribute("data-no-go") && !tr.querySelector(FIELDS)) {
          link = destination(tr);
          if (link) {
            var cell = link.closest("td, th");
            if (cell && cell.rowSpan > 1) { lent = link.getAttribute("href"); left = cell.rowSpan - 1; } else { left = Math.max(0, left - 1); }
            tr.setAttribute("data-go", link.getAttribute("href"));
            tr.classList.add("go");
            return;
          }
          if (left > 0 && lent) { tr.setAttribute("data-go", lent); tr.classList.add("go"); left -= 1; return; }
        }
        left = Math.max(0, left - 1);
      });
    });
  }
  var BOXES = ".tile, .rp-tile, .wall-tile, .tie-tile, .tk-node, .card, main li";
  function markBoxes(root) {
    Array.prototype.forEach.call(root.querySelectorAll(BOXES), function (box) {
      if (box.tagName === "A" || box.closest("a, [data-go], [data-no-go], nav, .sidebar, .masthead, .crumbs, .prose, .help, .notice, .menu, .viewnav, form, table")) { return; }
      if (box.querySelector("table, form, svg.chart, .echart, canvas, " + FIELDS + ", button") || box.querySelector(BOXES.replace(", main li", ""))) { return; }
      if (box.classList.contains("card") && box.textContent.length > 600) { return; }
      var hrefs = {};
      Array.prototype.forEach.call(box.querySelectorAll("a[href]:not([download])"), function (a) { hrefs[a.getAttribute("href")] = 1; });
      var keys = Object.keys(hrefs);
      if (keys.length !== 1 || keys[0].charAt(0) === "#" && box.tagName === "LI") { return; }
      box.setAttribute("data-go", keys[0]);
      box.classList.add("go", "go-box");
    });
  }
  function mark() { var main = document.querySelector("main") || document.body; markRows(main); markBoxes(main); }
  if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", mark); } else { mark(); }
  document.addEventListener("rmfready:content", function (e) { var root = e.target && e.target.querySelectorAll ? e.target : document; markRows(root); markBoxes(root); });

  function open(e, href, newTab) {
    if (newTab) { window.open(href, "_blank", "noopener"); } else { window.location.href = href; }
  }
  function target(e) {
    var go = e.target.closest ? e.target.closest("[data-go]") : null;
    if (!go || e.defaultPrevented || e.target.closest(OWN)) { return null; }
    if (String(window.getSelection ? window.getSelection() : "")) { return null; }
    return go;
  }
  document.addEventListener("click", function (e) {
    if (e.button !== 0) { return; }
    var go = target(e);
    if (go) { open(e, go.getAttribute("data-go"), e.ctrlKey || e.metaKey || e.shiftKey); }
  });
  document.addEventListener("auxclick", function (e) {
    if (e.button !== 1) { return; }
    var go = target(e);
    if (go) { e.preventDefault(); open(e, go.getAttribute("data-go"), true); }
  });
})();
