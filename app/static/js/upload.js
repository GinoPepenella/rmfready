/* RMF Ready upload: any number of files dropped at once, each sent on its own request with a
 * progress bar, then imported as ONE job (so one Undo reverts the whole upload).
 *
 * Folders need not be zipped: several can be dropped at once, or chosen one after the other (a browser's folder dialog
 * gives one folder at a time). What a folder holds is shown as one line for each folder, which can be taken off again;
 * the files in it that are no evidence (documents, pictures, programs) are left out, as the server's own folder import does.
 *
 *   1. every file is POSTed to data-upload-url with the page's token,
 *   2. data-start-url queues the job,
 *   3. data-status-url is polled until it has finished, then the browser goes to the job's page.
 *
 * Without JavaScript the same form posts its files in one request (the server handles both).
 * No inline script, no eval, no third-party code (CSP script-src 'self').
 */
(function () {
  "use strict";
  var zone = document.querySelector(".dropzone[data-upload-url]");
  if (!zone) { return; }
  var form = zone.closest("form");
  var input = zone.querySelector("[data-pick-files]");
  var folderInput = zone.querySelector("[data-pick-folder]");
  var list = document.getElementById("upload-list");
  var summary = document.getElementById("upload-summary");
  var startBtn = form.querySelector("[data-upload-start]");
  var startLabel = startBtn.textContent;
  var uploadUrl = zone.getAttribute("data-upload-url");
  var startUrl = zone.getAttribute("data-start-url");
  var statusUrl = zone.getAttribute("data-status-url");
  var token = zone.getAttribute("data-token");
  var csrf = (form.querySelector('input[name="csrfmiddlewaretoken"]') || {}).value;
  var maxBytes = parseInt(zone.getAttribute("data-max-mb") || "2048", 10) * 1024 * 1024;
  var queue = [];          // {file, path, row, group, status: ready | uploading | uploaded | failed, tries}
  var running = 0;
  var busy = false;        // an upload is in flight: no more files are accepted until it is over
  var CONCURRENCY = 3;
  var RETRIES = 2;
  var MAX_FILES = 5000;
  var groups = {};         // the folders chosen: name -> {name, row, items, left}
  var EXTENSIONS = (zone.getAttribute("data-extensions") || "").split(" ");      // what the server imports (ingest/pipeline.py)
  var SKIP_DIRS = ["$recycle.bin", "system volume information", "__macosx", "node_modules", "lost+found", "bad_ckl"];

  function importable(name) { var dot = name.lastIndexOf("."); return dot > 0 && EXTENSIONS.indexOf(name.slice(dot)) >= 0; }
  function fmtSize(n) { return n >= 1048576 ? (n / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1024)) + " KB"; }
  function el(tag, cls, text) { var node = document.createElement(tag); if (cls) { node.className = cls; } if (text !== undefined) { node.textContent = text; } return node; }
  function count(state) { return queue.filter(function (q) { return q.status === state; }).length; }
  function say(text) { summary.hidden = !text; summary.textContent = text || ""; }

  function addRow(file, path, text, state) {
    var row = el("li", "upload-row state-" + state);
    row.appendChild(el("span", "upload-name", path));
    row.appendChild(el("span", "upload-size", fmtSize(file.size)));
    var bar = el("span", "upload-bar"); bar.appendChild(el("span", "upload-fill")); row.appendChild(bar);
    row.appendChild(el("span", "upload-status", text));
    list.appendChild(row);
    return row;
  }
  function setRow(item, state, text, pct) {
    item.status = state;
    if (item.group && state === "failed" && !item.row) { item.row = addRow(item.file, item.path, text, state); }   // only what went wrong is listed by itself
    if (item.group) { showGroup(item.group, state === "done"); }
    if (!item.row) { return; }
    item.row.className = "upload-row state-" + state;
    item.row.querySelector(".upload-status").textContent = text;
    if (pct !== undefined) { item.row.querySelector(".upload-fill").style.width = pct + "%"; }
  }

  // ---- Folders: one line for each, whatever it holds ------------------------------------------------
  function tally(group, state) { return group.items.filter(function (q) { return q.status === state; }).length; }
  // "Scans/2026-03/host.nessus" is listed under "Scans/2026-03", and a file that lies in "Scans" itself under "Scans".
  function groupName(path) {
    var parts = path.split("/");
    return parts.length > 2 ? parts[0] + "/" + parts[1] : parts[0];
  }
  function groupOf(path) {
    var name = groupName(path);
    if (Object.prototype.hasOwnProperty.call(groups, name)) { return groups[name]; }
    var group = { name: name, items: [], left: 0, passed: {} };
    var row = el("li", "upload-row upload-folder state-ready");
    row.appendChild(el("span", "upload-name", name + "/"));
    row.appendChild(el("span", "upload-size", ""));
    var bar = el("span", "upload-bar"); bar.appendChild(el("span", "upload-fill")); row.appendChild(bar);
    row.appendChild(el("span", "upload-status", ""));
    var off = el("button", "upload-off", "\u00d7");
    off.type = "button";
    off.title = "Take this folder off the list";
    off.setAttribute("aria-label", "Take " + name + " off the list");
    off.addEventListener("click", function () {
      if (busy) { return; }
      queue = queue.filter(function (q) { return q.group !== group; });
      group.items.forEach(function (q) { if (q.row) { q.row.remove(); } });
      row.remove();
      delete groups[name];
      refresh(0, 0, 0);
    });
    row.appendChild(off);
    list.appendChild(row);
    group.row = row;
    groups[name] = group;
    return group;
  }
  function showGroup(group, imported) {
    var all = group.items.length, sent = tally(group, "uploaded") + tally(group, "done"), failed = tally(group, "failed"), ready = tally(group, "ready");
    var bytes = group.items.reduce(function (a, q) { return a + q.file.size; }, 0);
    var state = !all ? "empty" : ready === all ? "ready" : sent + failed < all ? "uploading" : failed ? "failed" : imported ? "done" : "uploaded";
    var files = all + " file" + (all === 1 ? "" : "s");
    group.row.className = "upload-row upload-folder state-" + state;
    group.row.querySelector(".upload-size").textContent = all ? fmtSize(bytes) : "";
    group.row.querySelector(".upload-fill").style.width = (all ? 100 * (sent + failed) / all : 0) + "%";
    group.row.querySelector(".upload-status").textContent = state === "empty" ? "nothing to import in it"
      : state === "ready" ? files + (group.left ? " · " + group.left + " left out" : "")
      : state === "done" ? files + " imported"
      : sent + " of " + files + " sent" + (failed ? " · " + failed + " failed" : "");
  }

  function addFiles(files) {
    if (busy) { return; }
    var hidden = 0, over = 0, other = 0, touched = [];
    Array.prototype.forEach.call(files, function (file) {
      var path = file.webkitRelativePath || file.name;
      var name = file.name.toLowerCase();
      var inFolder = path.indexOf("/") >= 0;
      if (inFolder && path.toLowerCase().split("/").slice(0, -1).some(function (part, n) { return n && (part.charAt(0) === "." || SKIP_DIRS.indexOf(part) >= 0); })) { hidden += 1; return; }
      if (name.charAt(0) === "." || name.indexOf("~$") === 0 || name === "thumbs.db" || name === "desktop.ini" || file.size === 0) { hidden += 1; return; }
      var group = inFolder ? groupOf(path) : null;
      if (group && touched.indexOf(group) < 0) { touched.push(group); }
      if (group && !importable(name)) { if (!group.passed[path]) { group.passed[path] = true; group.left += 1; } other += 1; return; }
      if (queue.some(function (q) { return q.path === path && q.file.size === file.size; })) { return; }
      if (queue.length >= MAX_FILES) { over += 1; return; }
      if (file.size > maxBytes) { addRow(file, path, "larger than the " + fmtSize(maxBytes) + " limit", "failed"); return; }
      var item = { file: file, path: path, group: group, row: group ? null : addRow(file, path, "ready", "ready"), status: "ready", tries: 0 };
      queue.push(item);
      if (group) { group.items.push(item); }
    });
    touched.forEach(function (group) {
      // a folder that only holds folders is listed by those
      var inner = Object.keys(groups).some(function (name) { return name.indexOf(group.name + "/") === 0; });
      if (!group.items.length && inner) { group.row.remove(); delete groups[group.name]; return; }
      showGroup(group);
    });
    refresh(hidden, over, other);
  }
  function refresh(hidden, over, other) {
    var ready = count("ready");
    var bytes = queue.reduce(function (a, q) { return a + (q.status === "ready" ? q.file.size : 0); }, 0);
    var folders = Object.keys(groups).filter(function (name) { return groups[name].items.length; }).length;
    startBtn.disabled = ready === 0;
    if (!queue.length && !hidden && !over && !other) { say(""); return; }
    say(ready + " file" + (ready === 1 ? "" : "s") + " ready" + (folders ? " from " + folders + " folder" + (folders === 1 ? "" : "s") : "") + " (" + fmtSize(bytes) + ")"
      + (other ? " · " + other + " left out: not a kind of file that is imported" : "")
      + (hidden ? " · " + hidden + " hidden or empty file" + (hidden === 1 ? "" : "s") + " left out" : "")
      + (over ? " · " + over + " over the limit of " + MAX_FILES + " files per upload: put them in a .zip" : ""));
  }

  // A dropped folder: walk its entries.
  function readEntries(entry, prefix, out, done) {
    if (entry.isFile) {
      entry.file(function (file) {
        try { Object.defineProperty(file, "webkitRelativePath", { value: prefix + file.name }); } catch (e) { /* read-only in some browsers */ }
        out.push(file); done();
      }, done);
    } else if (entry.isDirectory) {
      var reader = entry.createReader();
      (function readBatch() {
        reader.readEntries(function (entries) {
          if (!entries.length) { done(); return; }
          var pending = entries.length;
          entries.forEach(function (child) {
            readEntries(child, prefix + entry.name + "/", out, function () { pending -= 1; if (!pending) { readBatch(); } });
          });
        }, done);
      })();
    } else { done(); }
  }

  ["dragenter", "dragover"].forEach(function (name) { zone.addEventListener(name, function (e) { e.preventDefault(); zone.classList.add("over"); }); });
  ["dragleave", "drop"].forEach(function (name) { zone.addEventListener(name, function (e) { e.preventDefault(); zone.classList.remove("over"); }); });
  zone.addEventListener("drop", function (e) {
    var transfer = e.dataTransfer;
    if (!transfer) { return; }
    var entries = [];
    Array.prototype.forEach.call(transfer.items || [], function (item) {
      var entry = item.webkitGetAsEntry && item.webkitGetAsEntry();
      if (entry) { entries.push(entry); }
    });
    if (entries.some(function (entry) { return entry.isDirectory; })) {
      var out = [], pending = entries.length;
      entries.forEach(function (entry) { readEntries(entry, "", out, function () { pending -= 1; if (!pending) { addFiles(out); } }); });
    } else if (transfer.files && transfer.files.length) {
      addFiles(transfer.files);
    }
  });
  input.addEventListener("change", function () { addFiles(input.files); input.value = ""; });
  // With JavaScript the plain file box gives way to two buttons: files, or a folder (where the browser can pick one).
  (function () {
    var canFolder = folderInput && "webkitdirectory" in folderInput;
    input.hidden = true;
    Array.prototype.forEach.call(zone.querySelectorAll("[data-upload-choose]"), function (node) { node.hidden = false; });
    zone.querySelector('[data-choose="files"]').addEventListener("click", function () { if (!busy) { input.click(); } });
    var button = zone.querySelector('[data-choose="folder"]');
    if (!canFolder) { button.hidden = true; return; }
    button.addEventListener("click", function () { if (!busy) { folderInput.click(); } });
    folderInput.addEventListener("change", function () { addFiles(folderInput.files); folderInput.value = ""; });
  })();

  function post(url, data, onProgress) {
    return new Promise(function (resolve) {
      var xhr = new XMLHttpRequest();
      xhr.open("POST", url, true);
      xhr.setRequestHeader("X-CSRFToken", csrf);
      xhr.setRequestHeader("X-Requested-With", "XMLHttpRequest");
      if (onProgress) { xhr.upload.onprogress = function (e) { if (e.lengthComputable) { onProgress(100 * e.loaded / e.total); } }; }
      xhr.onload = function () {
        var body = null;
        try { body = JSON.parse(xhr.responseText); } catch (err) { body = null; }
        resolve({ status: xhr.status, body: body });
      };
      xhr.onerror = function () { resolve({ status: 0, body: null }); };
      xhr.send(data);
    });
  }

  function send(item) {
    var data = new FormData();
    data.append("token", token);
    if (item.group) { data.append("origin", item.path); }
    if (item.file.lastModified) { data.append("modified", String(item.file.lastModified)); }
    data.append("file", item.file, item.file.name);
    item.tries += 1;
    setRow(item, "uploading", "0%", 0);
    post(uploadUrl, data, function (pct) { setRow(item, "uploading", Math.round(pct) + "%", pct); }).then(function (reply) {
      running -= 1;
      if (reply.status >= 200 && reply.status < 300 && reply.body && reply.body.ok) {
        setRow(item, "uploaded", "uploaded", 100);
      } else if ((reply.status === 0 || reply.status >= 500) && item.tries <= RETRIES) {
        setRow(item, "ready", "retrying…", 0);   // a dropped connection or a busy server: try again
      } else {
        var why = (reply.body && reply.body.error) || (reply.status === 0 ? "the connection dropped" : reply.status === 403 ? "not allowed (sign in again)" : "upload failed (" + reply.status + ")");
        setRow(item, "failed", why, 100);
      }
      pump();
    });
  }
  function pump() {
    // the first file goes alone: it opens the import the others are added to
    while (running < (count("uploaded") ? CONCURRENCY : 1)) {
      var next = null;
      for (var i = 0; i < queue.length; i += 1) { if (queue[i].status === "ready") { next = queue[i]; break; } }
      if (!next) { break; }
      running += 1;
      send(next);
    }
    var sent = count("uploaded"), failed = count("failed");
    say("Uploading: " + sent + " of " + queue.length + " sent" + (failed ? " · " + failed + " failed" : ""));
    if (!running && !count("ready")) { begin(); }
  }

  // Every file has arrived (or failed for good): queue the import of what did.
  function begin() {
    var sent = count("uploaded"), failed = count("failed");
    if (!sent) {
      busy = false;
      startBtn.textContent = startLabel;
      say("Nothing could be uploaded. Check the connection and that you are still signed in, then choose the files again.");
      return;
    }
    var data = new FormData();
    data.append("token", token);
    say("Starting the import…");
    post(startUrl, data).then(function (reply) {
      if (!(reply.status >= 200 && reply.status < 300 && reply.body && reply.body.ok)) {
        busy = false;
        startBtn.textContent = startLabel;
        say((reply.body && reply.body.error) || "The import could not be started (" + reply.status + "). The files are uploaded; press Import again.");
        startBtn.disabled = false;
        startBtn.setAttribute("data-restart", "1");
        return;
      }
      queue.forEach(function (q) { if (q.status === "uploaded") { setRow(q, "uploaded", "importing…", 100); } });
      document.dispatchEvent(new CustomEvent("rmfready:job", { detail: { id: reply.body.job, label: "Importing " + sent + " file" + (sent === 1 ? "" : "s") } }));
      watch(reply.body.job, reply.body.url, failed);
    });
  }
  function watch(job, url, failed) {
    var started = Date.now();
    (function poll() {
      fetch(statusUrl + "?job=" + encodeURIComponent(job), { credentials: "same-origin", headers: { "X-Requested-With": "fetch" } })
        .then(function (resp) { if (!resp.ok) { throw new Error(String(resp.status)); } return resp.json(); })
        .then(function (data) {
          var state = data.job;
          if (state && state.finished) {
            // Files that never reached the server stay listed on this page so they can be sent again.
            if (failed) { done(state, url, failed); } else { window.location.assign(url); }
            return;
          }
          say(state && state.status === "running"
            ? "Importing: " + state.done + " of " + state.total + " file" + (state.total === 1 ? "" : "s") + " (" + state.percent + "%)"
            : "Waiting for the import to start…");
          window.setTimeout(poll, Date.now() - started < 60000 ? 1200 : 3000);
        })
        .catch(function () { window.setTimeout(poll, 5000); });
    })();
  }
  function done(state, url, failed) {
    queue.forEach(function (q) { if (q.status === "uploaded") { setRow(q, "done", "imported", 100); } });
    summary.hidden = false;
    summary.textContent = (state.status === "failed" ? "The import failed. " : "Imported. ") + failed + " file" + (failed === 1 ? "" : "s") + " did not upload (marked above): choose " + (failed === 1 ? "it" : "them") + " again to send " + (failed === 1 ? "it" : "them") + ". ";
    var link = el("a", "btn btn-primary btn-sm", "What changed");
    link.href = url;
    summary.appendChild(link);
  }

  form.addEventListener("submit", function (e) {
    e.preventDefault();
    if (busy) { return; }
    if (startBtn.getAttribute("data-restart")) { startBtn.removeAttribute("data-restart"); busy = true; startBtn.disabled = true; begin(); return; }
    if (!count("ready")) { say("Choose the files to import first."); return; }
    busy = true;
    startBtn.disabled = true;
    startBtn.textContent = "Uploading…";
    pump();
  });
  startBtn.removeAttribute("data-busy");   // this form reports its own progress
  startBtn.disabled = true;
  window.addEventListener("beforeunload", function (e) {
    if (busy && (running || count("ready"))) { e.preventDefault(); e.returnValue = ""; }
  });
})();
