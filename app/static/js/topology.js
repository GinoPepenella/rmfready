/* The network map (validation/topology.py): boundaries, subnets, systems and what connects them.
 *
 * This script is sent only to a person who has switched the map on, and only on the map's own page. The page carries
 * no picture: it is asked for here, once the page is open (data-url), drawn as SVG, and made something to look around
 * in: drag to move, scroll to zoom, select a system, a subnet, a boundary or a line for what is known of it, narrow it
 * to what has findings or to what crosses a boundary, find a system by name, and let the systems arrange themselves as
 * a mesh instead of the boxes. Nothing is asked again while the page is open: there is no timer and no polling here.
 * Leaving the page drops the request if it is still out, and the picture with it.
 *
 * Nothing here is taken from the network and nothing is evaluated: every piece of text is set as text.
 */
(function () {
  "use strict";
  var host = document.querySelector("[data-topology]");
  if (!host || !host.getAttribute("data-url") || !window.fetch) { return; }
  var status = host.querySelector("[data-topo-status]");
  var controller = window.AbortController ? new AbortController() : null;
  var live = true;                              // false once the page is being left: nothing is drawn or kept after that

  function say(text, again) {
    if (!status) { return; }
    while (status.firstChild) { status.removeChild(status.firstChild); }
    status.hidden = false;
    status.appendChild(document.createTextNode(text + " "));
    if (again) {
      var button = document.createElement("button");
      button.type = "button"; button.className = "btn btn-sm"; button.textContent = "Try again";
      button.addEventListener("click", function () { say("Working out the map…"); load(); });
      status.appendChild(button);
    }
  }

  function load() {
    host.classList.add("is-loading");
    window.fetch(host.getAttribute("data-url"), { credentials: "same-origin", headers: { "X-Requested-With": "fetch" }, signal: controller ? controller.signal : undefined })
      .then(function (response) {
        if (response.status === 409) { throw { off: true }; }
        if (!response.ok) { throw new Error(String(response.status)); }
        return response.json();
      })
      .then(function (data) {
        if (!live) { return; }
        fill(data);
        host.classList.remove("is-loading");
        if (status) { status.hidden = true; }
        start(data);
      })
      .catch(function (problem) {
        if (!live || (problem && problem.name === "AbortError")) { return; }
        host.classList.remove("is-loading");
        if (problem && problem.off) { say("The network map is switched off. Switch it on at the top of this page to draw it."); return; }
        say("The map could not be loaded.", true);
      });
  }
  // Leaving the page gives back what the map holds: the request, if it is still out, and with the page the picture.
  window.addEventListener("pagehide", function () { live = false; if (controller) { controller.abort(); } });

  // The figures beside the picture and the list under it are part of the same answer: the page asks once.
  function fill(data) {
    var counts = data.counts || {}, evidence = data.evidence || {};
    Array.prototype.forEach.call(document.querySelectorAll("[data-topo-count]"), function (node) {
      var value = counts[node.getAttribute("data-topo-count")] || 0;
      node.textContent = String(value);
      if (node.hasAttribute("data-topo-alert")) { node.classList.toggle("tone-critical-ink", value > 0); }
    });
    Array.prototype.forEach.call(document.querySelectorAll("[data-topo-evidence]"), function (node) {
      node.textContent = String(evidence[node.getAttribute("data-topo-evidence")] || 0);
    });
    Array.prototype.forEach.call(document.querySelectorAll("[data-topo-if]"), function (node) {
      node.hidden = !(counts[node.getAttribute("data-topo-if")] > 0);
    });
    var svgNode = host.querySelector("[data-topo-svg]");
    if (svgNode) {
      svgNode.setAttribute("aria-label", "Network map: " + (counts.nodes || 0) + " systems in " + (counts.boundaries || 0) + " boundaries, " + (counts.edges || 0) + " connections");
    }
    var card = document.querySelector("[data-topo-conflicts]");
    var found = data.conflicts || [];
    if (card && found.length) {
      var list = card.querySelector("ul");
      found.forEach(function (item) {
        var li = document.createElement("li"), who = document.createElement("span"), rest = document.createElement("span");
        who.className = "who";
        if (item.node) {
          var link = document.createElement("a");
          link.href = "#"; link.setAttribute("data-topo-pick", item.node); link.textContent = item.label || "";
          who.appendChild(link);
        } else { who.textContent = item.label || ""; }
        var says = document.createElement("span"), but = document.createElement("span"), text = String(item.says || "");
        says.className = "says"; says.textContent = text.charAt(0).toUpperCase() + text.slice(1) + ";";
        but.className = "but"; but.textContent = String(item.but || "") + ".";
        rest.appendChild(says); rest.appendChild(document.createTextNode(" ")); rest.appendChild(but);
        li.appendChild(who); li.appendChild(rest); list.appendChild(li);
      });
      card.hidden = false;
    }
  }

  load();

  function start(data) {
  var NS = "http://www.w3.org/2000/svg";
  var svg = host.querySelector("[data-topo-svg]");
  var canvas = host.querySelector("[data-topo-canvas]");
  var panel = host.querySelector("[data-topo-panel]");
  var intro = panel.innerHTML;
  var stigUrl = host.getAttribute("data-stig-url") || "";
  var vulnUrl = host.getAttribute("data-vuln-url") || "";
  var R = 19;                                   // the radius of a node
  var view = { x: 0, y: 0, k: 1 };
  var layout = "boundary";
  var selected = null;
  var filters = { findings: false, blocked: false, infra: false, cross: false, assumed: true, logical: false, stale: true, unknown: true, names: false };
  var evidenceUrl = host.getAttribute("data-evidence-url") || "";
  // Where a line comes from, in the order of how much it is believed (validation/correlate.py).
  var BASIS = { stated: ["Entered by a person", "accent"], device: ["From the devices' own output", "good"], seen: ["From what answered on the network", "good"],
                host: ["From host scans", "good"], recorded: ["Recorded in the checklists and the data", "muted"], assumed: ["Assumed: nothing on file says", "muted"] };
  // What one machine or one boundary takes from another, as against what it is cabled to. Drawn all at once these lines
  // run across the whole picture, so they are shown for what is selected, or all of them when asked for.
  var LOGICAL = { manages: true, storage: true, depends: true };
  var found = "";

  // ---- lookups ---------------------------------------------------------------------------------------------------
  var nodes = {}, boundaries = {}, boxes = {};
  data.nodes.forEach(function (n) { n.bx = n.x; n.by = n.y; nodes[n.id] = n; });
  data.boundaries.forEach(function (b) { boundaries[b.id] = b; });
  (data.boxes || []).forEach(function (b) { boxes[b.id] = b; });
  var hue = {};
  data.boundaries.forEach(function (b, i) { hue[b.id] = (205 + i * 47) % 360; });

  function el(name, attrs, text) {
    var node = document.createElementNS(NS, name);
    for (var key in attrs || {}) { if (attrs[key] !== null && attrs[key] !== undefined) { node.setAttribute(key, attrs[key]); } }
    if (text !== undefined) { node.textContent = text; }
    return node;
  }
  function h(name, attrs, text) {
    var node = document.createElement(name);
    for (var key in attrs || {}) { if (attrs[key] !== null && attrs[key] !== undefined) { node.setAttribute(key, attrs[key]); } }
    if (text !== undefined) { node.textContent = text; }
    return node;
  }
  function plural(n, one, many) { return n + " " + (n === 1 ? one : (many || one + "s")); }
  function day(iso) {
    if (!iso) { return ""; }
    var d = new Date(iso);
    return isNaN(d) ? "" : d.toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
  }

  // ---- the scene -------------------------------------------------------------------------------------------------
  var root = el("g", { "class": "topo-root" });
  var gBounds = el("g", { "class": "topo-bounds" }), gBoxes = el("g", { "class": "topo-boxes" });
  var gEdges = el("g", { "class": "topo-edges" }), gNodes = el("g", { "class": "topo-nodes" });
  var gPoint = el("g", { "class": "topo-pointers" });        // the lines of the machine that is selected: its host, its guests, its switch ports
  // A line that begins at a box (a subnet's way to its switch) runs behind the boxes, like a cable behind the racks: it
  // shows between them and does not write over the machines of the subnets it passes. Selected, it comes to the front.
  var gUnder = el("g", { "class": "topo-edges under" });
  [gBounds, gUnder, gBoxes, gEdges, gPoint, gNodes].forEach(function (g) { root.appendChild(g); });
  svg.appendChild(root);

  function center(id) {
    if (nodes[id]) { return { x: nodes[id].x, y: nodes[id].y, r: radius(nodes[id]) + 3 }; }
    var box = (layout === "mesh" && topo && (tiles[id] || regions[id])) || boxes[id] || boundaries[id];
    if (!box) { return null; }
    return { x: box.x + box.w / 2, y: box.y + (boundaries[id] ? 17 : box.h / 2), w: box.w, h: boundaries[id] ? 34 : box.h, box: true, bx: box.x, by: box.y };
  }
  // Where a line that runs from `from` towards `to` leaves `from`: the rim of a node, the edge of a box.
  function leave(from, to) {
    var dx = to.x - from.x, dy = to.y - from.y, len = Math.sqrt(dx * dx + dy * dy) || 1;
    if (!from.box) { return { x: from.x + dx / len * from.r, y: from.y + dy / len * from.r }; }
    var hw = from.w / 2, hh = from.h / 2;
    var scale = Math.min(Math.abs(dx) > 0.001 ? hw / Math.abs(dx) : Infinity, Math.abs(dy) > 0.001 ? hh / Math.abs(dy) : Infinity);
    return { x: from.x + dx * scale, y: from.y + dy * scale };
  }

  // In the mesh every system is tied to the device its subnet (or its boundary) hangs off, so that the picture holds
  // together: those ties are worked out here from the edges the server sent, and drawn only in that layout.
  var meshEdges = [];
  (function () {
    var hub = {};                                 // subnet or boundary id -> the node it is tied to
    data.edges.forEach(function (e) {
      if (!nodes[e.a] && nodes[e.b] && e.kind === "uplink") { hub[e.a] = e.b; }
      if (!nodes[e.b] && nodes[e.a] && e.kind === "uplink") { hub[e.b] = e.a; }
    });
    var first = {};
    data.nodes.forEach(function (n) { if (n.infra && !first[n.ato]) { first[n.ato] = n.id; } });
    data.nodes.forEach(function (n) {
      if (n.infra || n.external) { return; }
      var to = hub[n.subnet] || first[n.ato];
      if (to && to !== n.id) { meshEdges.push({ id: "m" + n.id, a: n.id, b: to, kind: "member", basis: "assumed", mesh: true, label: "", cross: nodes[to].ato !== n.ato,
        why: "In the mesh a system is tied to the device its subnet hangs off (or the first device of its boundary), so the picture holds together. No cabling is on file." }); }
    });
    data.edges.forEach(function (e) {             // a boundary-level edge is carried by the boundary's first device
      if (!nodes[e.a] && boundaries[e.a] && first[e.a]) { e.meshA = first[e.a]; }
      if (!nodes[e.b] && boundaries[e.b] && first[e.b]) { e.meshB = first[e.b]; }
      if (!nodes[e.a] && boxes[e.a] && hub[e.a]) { e.meshA = hub[e.a]; }
      if (!nodes[e.b] && boxes[e.b] && hub[e.b]) { e.meshB = hub[e.b]; }
    });
  })();

  // A machine in a crowded subnet is drawn small (the server says which: validation/topology.py), in the boxes only.
  function radius(n) { return n.small && layout === "boundary" ? 12 : R; }
  var edgeById = {};
  data.edges.concat(meshEdges).forEach(function (e) { edgeById[e.id] = e; });
  function ends(e) {
    if (layout === "mesh") { return [e.meshA || e.a, e.meshB || e.b]; }
    return [e.a, e.b];
  }

  function draw() {
    [gBounds, gUnder, gBoxes, gEdges, gNodes].forEach(function (g) { while (g.firstChild) { g.removeChild(g.firstChild); } });
    host.classList.toggle("is-mesh", layout === "mesh");
    host.classList.toggle("is-topo", layout === "mesh" && !!topo);
    if (layout === "mesh" && topo) { drawTopology(); apply(); return; }
    if (layout === "boundary") {
      data.boundaries.slice().sort(function (a, b) { return a.depth - b.depth; }).forEach(function (b) {
        var g = el("g", { "class": "topo-bound" + (b.domain ? " domain" : "") + (b.id === host.getAttribute("data-selected") ? " current" : ""), "data-id": b.id, tabindex: "0", role: "button",
                          "aria-label": "Boundary " + b.label });
        g.appendChild(el("rect", { x: b.x, y: b.y, width: b.w, height: b.h, rx: 14, style: "--hue: " + hue[b.id] }));
        g.appendChild(el("text", { x: b.x + 14, y: b.y + 22, "class": "topo-bound-label" }, b.label + (b.domain ? "  ·  Domain ATO" : "")));
        var tail = plural(b.counts.systems, "system") + (b.counts.cat1 ? "  ·  " + b.counts.cat1 + " CAT I" : "") + (b.counts.critical ? "  ·  " + b.counts.critical + " critical" : "");
        g.appendChild(el("text", { x: b.x + b.w - 14, y: b.y + 22, "text-anchor": "end", "class": "topo-bound-sub" + (b.counts.cat1 || b.counts.critical ? " bad" : "") }, tail));
        g.appendChild(el("title", {}, b.name + " (" + b.auth + ")"));
        gBounds.appendChild(g);
      });
      (data.boxes || []).forEach(function (b) {
        var g = el("g", { "class": "topo-box zone-" + b.zone + (b.shared ? " shared" : "") + (b.loose ? " loose" : "") + (b.stale ? " stale" : ""), "data-id": b.id, tabindex: "0", role: "button",
                          "aria-label": (b.stale ? "" : "Subnet ") + b.label });
        g.appendChild(el("rect", { x: b.x, y: b.y, width: b.w, height: b.h, rx: 9 }));
        g.appendChild(el("text", { x: b.x + 10, y: b.y + 20, "class": "topo-box-label" }, b.label));
        var sub = [b.cidr, b.vlan ? "VLAN " + b.vlan : "", b.count > 6 ? b.count + " systems" : "", b.above ? plural(b.above, "device") + " in the row above" : ""].filter(Boolean).join("  ·  ");
        if (sub) { g.appendChild(el("text", { x: b.x + b.w - 10, y: b.y + 20, "text-anchor": "end", "class": "topo-box-sub" }, sub)); }
        gBoxes.appendChild(g);
      });
    }
    var all = layout === "mesh" ? data.edges.concat(meshEdges) : data.edges;
    all.forEach(function (e) {
      var pair = ends(e), a = center(pair[0]), b = center(pair[1]);
      if (!a || !b || pair[0] === pair[1]) { return; }
      if (layout === "mesh" && (a.box || b.box)) { return; }
      var p = leave(a, b), q = leave(b, a);
      var g = el("g", { "class": "topo-edge basis-" + e.basis + " kind-" + e.kind + (e.cross ? " cross" : "") + (e.mesh ? " member" : ""), "data-id": e.id, tabindex: e.mesh ? null : "0",
                        role: e.mesh ? null : "button", "aria-label": e.mesh ? null : "Connection" + (e.label ? ": " + e.label : "") });
      var boxed = (a.box ? 1 : 0) + (b.box ? 1 : 0);
      // A line the server gave a path (validation/topology.py `_route`) runs along it: down a lane of its own, over the
      // row of devices, never behind a box. A machine that was dragged somewhere else takes its lines with it, straight.
      var moved = (nodes[pair[0]] && nodes[pair[0]].pinned) || (nodes[pair[1]] && nodes[pair[1]].pinned);
      var routed = layout === "boundary" && e.path && e.path.length > 1 && !moved;
      if (routed) {
        var d = "M" + e.path.map(function (pt) { return pt[0] + " " + pt[1]; }).join(" L");
        g.appendChild(el("path", { d: d, "class": "topo-edge-hit" }));
        g.appendChild(el("path", { d: d, "class": "topo-edge-line" }));
        // where a device drops onto the line its subnet shares with the other devices it hangs off: a dot, as on any diagram
        if (e.dot) { g.appendChild(el("circle", { cx: e.dot[0], cy: e.dot[1], r: 2.6, "class": "topo-edge-dot" })); }
        if (e.label) { g.appendChild(el("text", { x: e.lx, y: e.ly, "text-anchor": e.la || "middle", "class": "topo-edge-label" }, e.label)); }
        if (e.why) { g.appendChild(el("title", {}, (e.label ? e.label + ": " : "") + e.why)); }
        e.under = false;
        gEdges.appendChild(g);
        return;
      }
      g.appendChild(el("line", { x1: p.x, y1: p.y, x2: q.x, y2: q.y, "class": "topo-edge-hit" }));
      g.appendChild(el("line", { x1: p.x, y1: p.y, x2: q.x, y2: q.y, "class": "topo-edge-line" }));
      if (e.label && !e.mesh) {
        // between two machines the label stands in the middle; on a line from a box, near the machine it runs to
        var t = boxed === 1 ? (a.box ? 0.82 : 0.18) : 0.5;
        var mx = p.x + (q.x - p.x) * t, my = p.y + (q.y - p.y) * t;
        var label = el("text", { x: mx, y: my - 4, "text-anchor": "middle", "class": "topo-edge-label" }, e.label);
        g.appendChild(label);
      }
      e.under = (boxed > 0 || !!e.cross) && layout === "boundary";     // (and a line from one ATO into another: it passes the subnets between them)
      (e.under ? gUnder : gEdges).appendChild(g);
    });
    data.nodes.forEach(function (n) { drawNode(n, false); });
    apply();
  }
  function drawNode(n, wide) {
      var r = radius(n), small = r !== R;
      var g = el("g", { "class": "topo-node l" + n.level + (n.shared ? " shared" : "") + (n.infra ? " infra" : "") + (n.external ? " external" : "") +
                                 (n.virtual ? " virtual" : "") + (small ? " small" : "") + (n.stale ? " stale" : "") + (n.unknown ? " unknown" : "") +
                                 (n.unlisted ? " unlisted" : ""), "data-id": n.id,
                        transform: "translate(" + n.x + "," + n.y + ")", tabindex: "0", role: "button",
                        "aria-label": n.label + ", " + n.role_label + (n.cat1 ? ", " + n.cat1 + " open CAT I" : "") + (n.critical ? ", " + n.critical + " critical" : "") });
      if (layout === "mesh" && !wide) { g.appendChild(el("circle", { r: R + 5, "class": "topo-ato-ring", style: "--hue: " + (hue[n.ato] || 210) })); }
      g.appendChild(el("circle", { r: r, "class": "topo-node-disc" }));
      var half = small ? 7 : 11;
      var use = el("use", { href: "#i-" + n.icon, x: -half, y: -half, width: half * 2, height: half * 2, "class": "topo-node-icon" });
      g.appendChild(use);
      if (n.cat1 || n.critical) {
        if (small) { g.appendChild(el("circle", { cx: r - 2, cy: -r + 2, r: 4.5, "class": "topo-count" })); }
        else {
          g.appendChild(el("circle", { cx: R - 3, cy: -R + 3, r: 9, "class": "topo-count" }));
          g.appendChild(el("text", { x: R - 3, y: -R + 6.5, "text-anchor": "middle", "class": "topo-count-text" }, String(Math.min(99, n.cat1 + n.critical))));
        }
      }
      if (n.shared) { g.appendChild(el("circle", { cx: -R + 3, cy: -R + 3, r: 5, "class": "topo-shared-dot" })); }
      if (n.unknown || n.unlisted) { g.appendChild(el("text", { x: r - 3, y: -r + 7, "text-anchor": "middle", "class": "topo-unknown-mark" }, "?")); }
      if (n.guests && !small) { g.appendChild(el("text", { x: -R + 1, y: -R + 5, "text-anchor": "middle", "class": "topo-guests" }, String(n.guests))); }
      var name = small ? (n.tag || n.label) : n.label;
      var room = wide ? 21 : small ? 9 : 13;
      g.appendChild(el("text", { y: r + (small ? 10 : 15), "text-anchor": "middle", "class": "topo-node-label" }, name.length > room ? name.slice(0, room - 1) + "…" : name));
      g.appendChild(el("title", {}, n.label + " · " + (n.unknown ? "on the network, on no list" : (n.function || n.role_label)) + (n.ip ? " · " + n.ip : "") +
                                   (n.virtual && n.host && nodes[n.host] ? " · on " + nodes[n.host].label : "") + (n.stale ? " · not seen since " + day(n.seen) : "")));
      gNodes.appendChild(g);
  }

  // ---- the second layout, as the server placed it (validation/meshlayout.py): enclaves as boundaries, their devices in
  // tiers, a tile for each subnet, and between the enclaves what the routes and rules on file say ------------------
  var tiles = {}, regions = {}, flows = {};
  var topo = data.mesh && data.mesh.regions && data.mesh.regions.length ? data.mesh : null;
  if (topo) {
    topo.tiles.forEach(function (t) { tiles[t.id] = t; });
    topo.regions.forEach(function (r) { regions[r.id] = r; });
    topo.flows.forEach(function (f) { flows[f.id] = f; });
  }
  var FLOW = { permitted: "Permitted", blocked: "Denied", routed: "Routed, rules not on file", none: "No route" };
  function flowWord(f) {
    var a = boundaries[f.a] ? boundaries[f.a].label : f.a, b = boundaries[f.b] ? boundaries[f.b].label : f.b;
    if (f.forward.state === f.back.state) { return FLOW[f.state]; }
    var open = function (x) { return x.state === "permitted" || x.state === "routed"; };
    if (open(f.forward) && !open(f.back)) { return a + " → " + b + " only"; }
    if (open(f.back) && !open(f.forward)) { return b + " → " + a + " only"; }
    return FLOW[f.state];
  }
  function drawTopology() {
    topo.regions.forEach(function (r) {
      var g = el("g", { "class": "topo-bound topo-region" + (r.hub ? " hub" : ""), "data-id": r.id, tabindex: "0", role: "button", "aria-label": "Enclave " + r.label });
      g.appendChild(el("rect", { x: r.x, y: r.y, width: r.w, height: r.h, rx: 16, style: "--hue: " + hue[r.id] }));
      g.appendChild(el("text", { x: r.x + 18, y: r.y + 30, "class": "topo-region-label" }, r.label));
      g.appendChild(el("text", { x: r.x + r.w - 18, y: r.y + 29, "text-anchor": "end", "class": "topo-region-sub" + (r.bad ? " bad" : "") }, r.sub));
      g.appendChild(el("title", {}, r.name));
      gBounds.appendChild(g);
    });
    (topo.lanes || []).forEach(function (lane) { gBounds.appendChild(el("text", { x: lane.x, y: lane.y, "class": "topo-lane" }, lane.label)); });
    topo.flows.forEach(function (f) {
      var g = el("g", { "class": "topo-flow state-" + f.state + (f.direct ? "" : " via"), "data-id": f.id, tabindex: "0", role: "button", "aria-label": "Between enclaves: " + flowWord(f) });
      g.appendChild(el("path", { d: f.d, "class": "topo-edge-hit" }));
      g.appendChild(el("path", { d: f.d, "class": "topo-flow-line" }));
      g.appendChild(el("text", { x: f.lx, y: f.ly, "text-anchor": "middle", "class": "topo-flow-label" }, flowWord(f)));
      gUnder.appendChild(g);
    });
    topo.links.forEach(function (l) {
      var g = el("g", { "class": "topo-edge kind-" + l.kind + " basis-" + l.basis, "data-id": l.id, tabindex: l.kind === "member" ? null : "0", role: l.kind === "member" ? null : "button" });
      g.appendChild(el("path", { d: l.d, "class": "topo-edge-hit" }));
      g.appendChild(el("path", { d: l.d, "class": "topo-edge-line" }));
      gEdges.appendChild(g);
    });
    topo.tiles.forEach(function (t) {
      var g = el("g", { "class": "topo-box mesh-tile zone-" + t.zone, "data-id": t.id, tabindex: "0", role: "button", "aria-label": "Subnet " + t.label + ", " + t.sub });
      g.appendChild(el("rect", { x: t.x, y: t.y, width: t.w, height: t.h, rx: 10 }));
      g.appendChild(el("text", { x: t.x + 12, y: t.y + 25, "class": "topo-box-label" }, t.label));
      g.appendChild(el("text", { x: t.x + 12, y: t.y + 45, "class": "topo-box-sub" }, t.sub));
      gBoxes.appendChild(g);
    });
    data.nodes.forEach(function (n) { if (topo.at[n.id]) { drawNode(n, true); } });
  }
  function flowPanel(id) {
    var f = flows[id];
    if (!f) { clear(); return; }
    var a = boundaries[f.a] ? boundaries[f.a].label : f.a, b = boundaries[f.b] ? boundaries[f.b].label : f.b;
    panel.appendChild(h("p", { "class": "rv-eyebrow" }, "Between enclaves" + (f.cables ? " · " + plural(f.cables, "link") : " · no direct link")));
    panel.appendChild(h("h2", {}, a + " and " + b));
    [[a + " → " + b, f.forward], [b + " → " + a, f.back]].forEach(function (side) {
      var head = h("p", { "class": "topo-flow-side" });
      head.appendChild(h("strong", {}, side[0] + "  "));
      head.appendChild(h("span", { "class": "badge tone-" + ({ permitted: "good", blocked: "critical", routed: "warning", none: "muted" })[side[1].state] }, FLOW[side[1].state]));
      panel.appendChild(head);
      if (side[1].why) { panel.appendChild(h("p", { "class": "small" }, side[1].why)); }
    });
    if (f.ports && f.ports.length) { var dl = h("dl", { "class": "topo-facts" }); row(dl, "Ports", f.ports.join(", "), "mono small"); panel.appendChild(dl); }
    var ul = h("ul", { "class": "topo-links" });
    [f.a, f.b].forEach(function (key) { var li = h("li"); li.appendChild(h("a", { href: "#", "data-topo-pick": key }, boundaries[key] ? boundaries[key].label : key)); ul.appendChild(li); });
    panel.appendChild(ul);
  }
  // Who reaches whom, as a table under the picture: every pair, also the ones with no line.
  (function () {
    var holder = document.querySelector("[data-topo-matrix]");
    if (!holder || !topo || !topo.matrix.order.length) { return; }
    var m = topo.matrix, table = h("table", { "class": "table compact reach-table" }), head = h("tr");
    head.appendChild(h("th", {}, "From ↓  to →"));
    m.order.forEach(function (id) { head.appendChild(h("th", { "class": "center" }, m.labels[id])); });
    var thead = h("thead"); thead.appendChild(head); table.appendChild(thead);
    var body = h("tbody");
    var MARK = { permitted: "Yes", blocked: "Denied", routed: "Routed", none: "No route" };
    var detail = h("div", { "class": "reach-detail", "aria-live": "polite", hidden: "" });
    // (5.4.1) a cell, selected, says how: the devices the traffic passes and the rule that lets it through (or stops it),
    // under the table; and the line between the two enclaves is picked out on the picture, its panel open
    function explain(from, to, button) {
      var cell = m.cells[from + ">" + to];
      Array.prototype.forEach.call(table.querySelectorAll(".reach-cell.on"), function (b) { b.classList.remove("on"); b.setAttribute("aria-pressed", "false"); });
      button.classList.add("on"); button.setAttribute("aria-pressed", "true");
      while (detail.firstChild) { detail.removeChild(detail.firstChild); }
      var head = h("p", { "class": "reach-detail-head" });
      head.appendChild(h("strong", {}, m.labels[from] + " → " + m.labels[to] + "  "));
      head.appendChild(h("span", { "class": "badge tone-" + ({ permitted: "good", blocked: "critical", routed: "warning", none: "muted" })[cell.state] }, FLOW[cell.state]));
      detail.appendChild(head);
      if (cell.path && cell.path.length) {
        var way = h("p", { "class": "reach-way" });
        way.appendChild(h("span", { "class": "reach-way-label" }, cell.state === "none" ? "Devices looked at" : "The way"));
        cell.path.forEach(function (name, index) {
          if (index) { way.appendChild(h("span", { "class": "reach-hop", "aria-hidden": "true" }, "→")); }
          way.appendChild(h("span", { "class": "reach-device" + (name === cell.by ? " decides" : "") }, name));
        });
        detail.appendChild(way);
      }
      if (cell.rule) {
        var rule = h("p", { "class": "reach-rule" });
        rule.appendChild(h("span", { "class": "reach-way-label" }, cell.state === "blocked" ? "Stopped by" : "Let through by"));
        rule.appendChild(h("span", { "class": "mono" }, "“" + cell.rule + "”"));
        if (cell.by) { rule.appendChild(document.createTextNode(" on " + cell.by)); }
        detail.appendChild(rule);
      }
      if (cell.why) { detail.appendChild(h("p", { "class": "small muted" }, cell.why)); }
      var id = flows["f:" + from + ":" + to] ? "f:" + from + ":" + to : (flows["f:" + to + ":" + from] ? "f:" + to + ":" + from : null);
      if (id) {
        show(id);
        var go = h("button", { type: "button", "class": "btn btn-sm btn-ghost" }, "Show the line on the map ↑");
        go.addEventListener("click", function () { var canvas = document.querySelector("[data-topo-canvas]"); if (canvas) { canvas.scrollIntoView({ behavior: "smooth", block: "center" }); } });
        detail.appendChild(go);
      }
      detail.hidden = false;
    }
    m.order.forEach(function (from) {
      var tr = h("tr"); tr.appendChild(h("th", { scope: "row" }, m.labels[from]));
      m.order.forEach(function (to) {
        var cell = from === to ? null : m.cells[from + ">" + to];
        var td = h("td", { "class": "center reach-" + (cell ? cell.state : "self") });
        if (cell) {
          var button = h("button", { type: "button", "class": "reach-cell", title: cell.why || "", "aria-pressed": "false",
                                     "aria-label": m.labels[from] + " to " + m.labels[to] + ": " + FLOW[cell.state] + ". Show the way and the rule" }, MARK[cell.state]);
          button.addEventListener("click", (function (a, b, el) { return function () { explain(a, b, el); }; })(from, to, button));
          td.appendChild(button);
        } else { td.textContent = from === to ? "·" : "–"; }
        tr.appendChild(td);
      });
      body.appendChild(tr);
    });
    table.appendChild(body);
    holder.appendChild(table);
    holder.appendChild(detail);
    var note = document.querySelector("[data-topo-matrix-note]");
    if (note) { note.textContent = m.known ? "Read from the routes of " + m.routers + " devices and the rules of " + m.filters + " that filter. Select a cell for the way and the rule."
                                          : "No device output is on file: bring in the configurations under Device files."; }
    var card = holder.closest("[hidden]"); if (card) { card.hidden = false; }
  })();
  function topology() {
    data.nodes.forEach(function (n) { var at = topo.at[n.id]; n.pinned = false; if (at) { n.x = at[0]; n.y = at[1]; } });
    draw(); fit();
  }

  // ---- what is shown, and what is picked out ----------------------------------------------------------------------
  function passes(n) {
    if (filters.findings && !(n.cat1 || n.critical)) { return false; }
    if (filters.blocked && n.verdict !== "blocked") { return false; }
    if (filters.infra && !(n.infra || n.service || n.shared)) { return false; }
    if (found && n.label.toLowerCase().indexOf(found) < 0 && (n.ip || "").indexOf(found) < 0) { return false; }
    return true;
  }
  // Is this end of a line not drawn at the moment? A machine nothing has seen for three months, and one that is on
  // no list, are shown only when asked for: a line to either is then hidden with it (5.5: it used to stay, and ended
  // on nothing).
  function gone(id) {
    var n = nodes[id];
    if (n) { return (!filters.stale && !!n.stale) || (!filters.unknown && !!n.unknown) || (layout === "mesh" && !!topo && !topo.at[id]); }
    var box = boxes[id];
    return !!box && !filters.stale && !!box.stale && !(layout === "mesh" && topo);
  }
  function apply() {
    var narrowing = filters.findings || filters.blocked || filters.infra || found;
    var touching = {};
    while (gPoint.firstChild) { gPoint.removeChild(gPoint.firstChild); }
    if (selected && nodes[selected]) {
      pointers(nodes[selected]).forEach(function (to) {
        var a = center(selected), b = center(to.id);
        if (!a || !b || gone(to.id) || gone(selected)) { return; }
        touching[to.id] = true;
        var p = leave(a, b), q = leave(b, a);
        gPoint.appendChild(el("line", { x1: p.x, y1: p.y, x2: q.x, y2: q.y, "class": "topo-pointer kind-" + to.kind }));
      });
    }
    if (selected) {
      touching[selected] = true;
      data.edges.concat(layout === "mesh" ? meshEdges : []).forEach(function (e) {
        var pair = ends(e);
        if (pair[0] === selected || pair[1] === selected || e.id === selected) { touching[pair[0]] = touching[pair[1]] = true; touching[e.id] = true; }
      });
      if (boxes[selected] || boundaries[selected]) {
        data.nodes.forEach(function (n) { if (n.subnet === selected || n.ato === selected) { touching[n.id] = true; } });
      }
    }
    Array.prototype.forEach.call(gNodes.children, function (g) {
      var n = nodes[g.getAttribute("data-id")];
      g.classList.toggle("hidden", (!filters.stale && !!n.stale) || (!filters.unknown && !!n.unknown));
      g.classList.toggle("dim", !passes(n) || (!!selected && !touching[n.id]));
      g.classList.toggle("hit", !!found && passes(n));
      g.classList.toggle("on", n.id === selected);
    });
    var mine = {};                                 // the selection, and of a machine the subnet it stands in
    if (selected) {
      mine[selected] = true;
      if (nodes[selected] && nodes[selected].subnet) { mine[nodes[selected].subnet] = true; }
    }
    Array.prototype.slice.call(gEdges.children).concat(Array.prototype.slice.call(gUnder.children)).forEach(function (g) {
      var id = g.getAttribute("data-id");
      var e = edgeById[id];
      if (!e) {                                    // a line between two enclaves (the second layout)
        var flow = flows[id];
        g.classList.toggle("hidden", !!flow && (flow.ends || []).some(function (end) { return gone(end); }));
        g.classList.toggle("on", id === selected);
        g.classList.toggle("dim", !!selected && id !== selected && !(flow && (flow.a === selected || flow.b === selected)));
        return;
      }
      var pair = ends(e);
      var own = !!selected && (id === selected || mine[pair[0]] || mine[pair[1]]);
      var topoLine = layout === "mesh" && !!topo;      // (in the second layout a line's ends are what the server drew it between)
      var hide = (!filters.assumed && e.basis === "assumed" && !e.mesh) || (filters.cross && !e.cross) || (LOGICAL[e.kind] === true && !filters.logical && !own && layout === "boundary") ||
                 (topoLine ? ((nodes[e.a] && gone(e.a)) || (nodes[e.b] && gone(e.b))) : (gone(pair[0]) || gone(pair[1])));
      var front = !e.under || (!!selected && (id === selected || pair[0] === selected || pair[1] === selected));
      if (front !== (g.parentNode === gEdges)) { (front ? gEdges : gUnder).appendChild(g); }
      var dim = !!selected && !touching[id] && !(pair[0] === selected || pair[1] === selected) && !(own && LOGICAL[e.kind]);
      if (narrowing && !hide) {
        var a = nodes[pair[0]], b = nodes[pair[1]];
        if ((a && !passes(a)) || (b && !passes(b))) { dim = true; }
      }
      g.classList.toggle("hidden", hide);
      g.classList.toggle("dim", dim);
      g.classList.toggle("on", id === selected);
      // the name of a line is shown with what is selected (and for every line when asked for): all at once they write over each other
      g.classList.toggle("named", !!selected && !dim && (id === selected || pair[0] === selected || pair[1] === selected || own));
    });
    host.classList.toggle("show-names", !!filters.names);
    Array.prototype.forEach.call(gBoxes.children, function (g) {
      g.classList.toggle("on", g.getAttribute("data-id") === selected);
      g.classList.toggle("hidden", !filters.stale && !!(boxes[g.getAttribute("data-id")] || {}).stale);
    });
    Array.prototype.forEach.call(gBounds.children, function (g) { g.classList.toggle("on", g.getAttribute("data-id") === selected); });
  }

  // What a machine's checklists tie it to one by one, which the picture draws only for the machine that is selected (drawn
  // for all of them at once they would be a few hundred lines): the hypervisor a virtual machine runs on, the virtual
  // machines of a hypervisor, and the switch ports a machine is patched to.
  function pointers(n) {
    var out = [];
    if (n.host && nodes[n.host]) { out.push({ id: n.host, kind: "hosts" }); }
    (n.wired || []).forEach(function (w) { if (nodes[w.id]) { out.push({ id: w.id, kind: "wired" }); } });
    if (n.guests) { data.nodes.forEach(function (m) { if (m.host === n.id) { out.push({ id: m.id, kind: "hosts" }); } }); }
    if (n.role === "switch" || n.role === "network") {
      data.nodes.forEach(function (m) { (m.wired || []).forEach(function (w) { if (w.id === n.id) { out.push({ id: m.id, kind: "wired" }); } }); });
    }
    return out;
  }

  // ---- the details of what was selected ---------------------------------------------------------------------------
  function row(dl, term, value, cls) {
    if (value === "" || value === null || value === undefined) { return; }
    var wrap = h("div"); wrap.appendChild(h("dt", {}, term));
    var dd = h("dd", cls ? { "class": cls } : {});
    if (value instanceof Node) { dd.appendChild(value); } else { dd.textContent = String(value); }
    wrap.appendChild(dd); dl.appendChild(wrap);
  }
  function dot(state) { return h("span", { "class": "check-dot state-" + state }); }
  function connections(id) {
    var list = h("ul", { "class": "topo-links" });
    data.edges.forEach(function (e) {
      if (e.a !== id && e.b !== id) { return; }
      var other = e.a === id ? e.b : e.a;
      var name = nodes[other] ? nodes[other].label : boxes[other] ? boxes[other].label : boundaries[other] ? boundaries[other].label : other;
      var li = h("li");
      var link = h("a", { href: "#", "data-topo-pick": e.id }, name);
      li.appendChild(h("span", { "class": "tk-line " + e.basis + (e.cross ? " cross" : "") }));
      li.appendChild(link);
      li.appendChild(h("span", { "class": "faint" }, " " + (e.label || kindLabel(e.kind)) + (e.cross ? " · crosses a boundary" : "")));
      list.appendChild(li);
    });
    return list.children.length ? list : null;
  }
  function kindLabel(kind) {
    return { uplink: "network link", trunk: "trunk", depends: "depends on", manages: "manages", external: "external connection", member: "member",
             storage: "storage", peer: "pair (high availability)" }[kind] || kind;
  }
  function show(id) {
    selected = id;
    while (panel.firstChild) { panel.removeChild(panel.firstChild); }
    var close = h("button", { type: "button", "class": "icon-btn topo-close", "aria-label": "Close", title: "Close (Esc)" }, "×");
    close.addEventListener("click", function () { clear(); });
    panel.appendChild(close);
    if (nodes[id]) { nodePanel(nodes[id]); }
    else if (boxes[id]) { boxPanel(boxes[id]); }
    else if (boundaries[id]) { boundPanel(boundaries[id]); }
    else if (flows[id]) { flowPanel(id); }
    else { edgePanel(id); }
    apply();
  }
  function clear() { selected = null; panel.innerHTML = intro; apply(); }

  function nodePanel(n) {
    panel.appendChild(h("p", { "class": "rv-eyebrow" }, n.role_label + " · " + n.ato_label));
    panel.appendChild(h("h2", {}, n.label));
    if (n.function && !n.external) { panel.appendChild(h("p", { "class": "muted topo-function" }, n.function)); }
    if (n.external) { panel.appendChild(h("p", { "class": "muted" }, (n.unlisted ? "" : "Named on a link or in a checklist; it is an asset of no ATO on file. ") + (n.function || ""))); }
    else if (n.unknown) {
      var lead = h("p"); lead.appendChild(h("span", { "class": "badge tone-warning" }, "On the network, on no list"));
      panel.appendChild(lead);
      panel.appendChild(h("p", { "class": "muted" }, "Something answers at this address, or a switch has it in its tables, and no ATO on file lists it as an asset."));
    }
    else {
      var badge = h("span", { "class": "badge tone-" + (n.verdict === "ready" ? "good" : n.verdict === "blocked" ? "critical" : "muted") },
                    n.verdict === "ready" ? "Healthy" : n.verdict === "blocked" ? "Needs attention" : "Not verified");
      var line = h("p"); line.appendChild(badge);
      if (n.shared) { line.appendChild(document.createTextNode(" ")); line.appendChild(h("span", { "class": "tag tag-shared" }, "Shared resource")); }
      if (n.service) { line.appendChild(document.createTextNode(" ")); line.appendChild(h("span", { "class": "tag" }, n.service)); }
      if (n.virtual) { line.appendChild(document.createTextNode(" ")); line.appendChild(h("span", { "class": "tag" }, "Virtual machine")); }
      if (n.stale) { line.appendChild(document.createTextNode(" ")); line.appendChild(h("span", { "class": "tag tag-warn" }, "Not seen in " + n.seen_days + " days")); }
      panel.appendChild(line);
      if (n.stale) {
        panel.appendChild(h("p", { "class": "muted small" }, "Nothing on file has seen it since " + day(n.seen) + " (" + n.seen_by + "): no scan, no agent, no switch's table, no checklist. " +
                                                            "It is still on file and in every count; it is drawn apart and nothing in the picture is worked out from it. " +
                                                            "If it is gone, take it off the inventory; if it is there, scan it."));
      }
      if (n.blockers && n.blockers.length) {
        var ul = h("ul", { "class": "topo-blockers" });
        n.blockers.forEach(function (text) { ul.appendChild(h("li", {}, text)); });
        panel.appendChild(ul);
      }
    }
    var dl = h("dl", { "class": "topo-facts" });
    row(dl, "Address", n.ip, "mono");
    var more = (n.addresses || []).filter(function (a) { return a !== n.ip; });
    if (more.length) { row(dl, n.infra ? "Its other addresses" : "Also seen at", more.slice(0, 8).join(", ") + (more.length > 8 ? "…" : ""), "mono small"); }
    if (n.macs && n.macs.length) { row(dl, "MAC address", n.macs.slice(0, 3).join(", ") + (n.vendor ? " (" + n.vendor + ")" : ""), "mono small"); }
    row(dl, n.unknown ? "Most likely" : "Operating system", n.os);
    if (n.seen && !n.unknown) { row(dl, "Last seen", day(n.seen) + (n.seen_by ? " · " + n.seen_by : "")); }
    if (n.subnet && boxes[n.subnet]) { row(dl, "Subnet", boxes[n.subnet].label + (boxes[n.subnet].cidr ? " · " + boxes[n.subnet].cidr : "")); }
    row(dl, "Site", n.site);
    if (n.host && nodes[n.host]) { row(dl, "Runs on", pick(n.host, nodes[n.host].label + (n.cluster ? " (cluster " + n.cluster + ")" : ""))); }
    if (n.guests) { row(dl, "Virtual machines", n.guests + " run on it" + (n.cluster ? " (cluster " + n.cluster + ")" : "")); }
    if (n.attached && nodes[n.attached.switch]) {
      var where = h("span");
      where.appendChild(pick(n.attached.switch, n.attached.switch_label));
      where.appendChild(h("span", { "class": "mono faint" }, " " + n.attached.port + (n.attached.vlan ? " · VLAN " + n.attached.vlan : "")));
      where.appendChild(h("span", { "class": "faint small" }, " (that switch's MAC address table" + (n.attached.when ? ", " + day(n.attached.when) : "") +
                                                                 (n.attached.agrees ? "; its checklists agree" : "") + (n.attached.shared ? "; " + n.attached.shared + " other addresses on that port" : "") + ")"));
      (n.attached.also || []).forEach(function (leg) {
        if (!nodes[leg.switch]) { return; }
        where.appendChild(document.createTextNode(" and "));
        where.appendChild(pick(leg.switch, leg.switch_label));
        where.appendChild(h("span", { "class": "mono faint" }, " " + leg.port));
      });
      row(dl, (n.attached.also || []).length ? "On switch ports" : "On switch port", where);
    }
    var said = (n.wired || []).filter(function (w) { return w.basis !== "device" && nodes[w.id]; });
    if (said.length) {
      var ports = h("span");
      said.forEach(function (w, i) { if (i) { ports.appendChild(document.createTextNode(", ")); } ports.appendChild(pick(w.id, nodes[w.id].label)); if (w.port) { ports.appendChild(h("span", { "class": "mono faint" }, " " + w.port)); } });
      row(dl, "Patched to", ports);
    }
    if (n.unknown && n.ports && n.ports.length) { row(dl, "Open ports", n.ports.map(function (p) { return p.port + (p.service ? " " + p.service : ""); }).join(", "), "mono small"); }
    if (!n.external) {
      var cat = h("span");
      var a1 = h("a", { href: stigUrl + "?asset=" + n.asset + "&cat=1&status=O" }, n.cat1 + " open CAT I"); if (n.cat1) { a1.className = "tone-critical-ink"; }
      var a2 = h("a", { href: vulnUrl + "?asset=" + n.asset + "&severity=4" }, n.critical + " critical"); if (n.critical) { a2.className = "tone-critical-ink"; }
      cat.appendChild(a1); cat.appendChild(document.createTextNode(" · ")); cat.appendChild(a2); cat.appendChild(document.createTextNode(" · " + n.high + " high"));
      row(dl, "Findings", cat);
    }
    if (n.device) {
      row(dl, "Model", [n.device.vendor, n.device.model].filter(Boolean).join(" "));
      row(dl, "Software", n.device.software, "mono");
      row(dl, "Firmware", n.device.firmware, "mono");
    }
    panel.appendChild(dl);
    if (n.unknown && n.why && n.why.length) {
      panel.appendChild(h("h3", { "class": "sub-h" }, "Why it is taken for that"));
      var whys = h("ul", { "class": "topo-sources" });
      n.why.forEach(function (text) { whys.appendChild(h("li", {}, text)); });
      panel.appendChild(whys);
    }
    if (n.output) {
      var o = n.output;
      panel.appendChild(h("h3", { "class": "sub-h" }, "From its own output"));
      panel.appendChild(h("p", { "class": "faint small" }, "Read " + day(o.captured) + (o.captured_known ? "" : " (the day it was brought in: the output gives no date)") + ". Believed before anything written about the device."));
      if (o.interfaces && o.interfaces.length) {
        var ifs = h("ul", { "class": "topo-ifs" });
        o.interfaces.forEach(function (i) {
          var li = h("li");
          li.appendChild(h("span", { "class": "mono" }, i.name));
          li.appendChild(h("span", { "class": "mono faint" }, " " + i.address));
          var tail = [i.vlan ? "VLAN " + i.vlan : "", i.zone ? "zone " + i.zone : "", i.virtual && i.virtual.length ? "answers " + i.virtual.join(", ") : "", i.description].filter(Boolean).join(" · ");
          if (tail) { li.appendChild(h("span", { "class": "faint small" }, " " + tail)); }
          ifs.appendChild(li);
        });
        panel.appendChild(ifs);
      }
      if (o.ports && o.ports.access) {
        panel.appendChild(h("p", { "class": "small" + (o.ports.open ? " tone-critical-ink" : "") },
          plural(o.ports.access, "access port") + ": " + o.ports.up + " connected, " + o.ports.shut + " shut, " + o.ports.secured + " with port security or 802.1X" +
          (o.ports.open ? "; " + o.ports.open + " open with neither" : "")));
      }
      var tally = [o.neighbors ? plural(o.neighbors, "neighbour") : "", o.arp ? o.arp + " ARP entries" : "", o.mac ? o.mac + " MAC table entries" : "", o.vlans ? plural(o.vlans, "VLAN") : ""].filter(Boolean).join(" · ");
      if (tally) { panel.appendChild(h("p", { "class": "faint small" }, tally)); }
      if (o.notes && o.notes.length) {
        var notes = h("ul", { "class": "topo-blockers" });
        o.notes.forEach(function (text) { notes.appendChild(h("li", {}, text)); });
        panel.appendChild(notes);
      }
      if (evidenceUrl) { var ev = h("p"); ev.appendChild(h("a", { "class": "btn btn-sm", href: evidenceUrl + o.evidence + "/" }, "Everything its output says")); panel.appendChild(ev); }
    }
    var keys = Object.keys(n.checks || {});
    if (keys.length) {
      panel.appendChild(h("h3", { "class": "sub-h" }, "Protection"));
      var list = h("ul", { "class": "topo-checks" });
      keys.forEach(function (key) {
        var c = n.checks[key], li = h("li", { title: c.detail + (c.source ? " (from the " + c.source + ")" : "") });
        li.appendChild(dot(c.state));
        li.appendChild(h("span", { "class": "topo-check-label" }, c.label));
        li.appendChild(h("span", { "class": "topo-check-value" }, c.value));
        list.appendChild(li);
      });
      panel.appendChild(list);
    }
    if (n.software && n.software.length) {
      panel.appendChild(h("h3", { "class": "sub-h" }, "Security software"));
      var sw = h("p");
      n.software.forEach(function (s) {
        var chip = h("span", { "class": "chip sw-" + (s.ok === true ? "good" : s.ok === false ? "bad" : "unknown"), title: "From the " + s.source }, s.label + " ");
        chip.appendChild(h("span", { "class": "mono" }, s.version || "installed"));
        sw.appendChild(chip);
      });
      panel.appendChild(sw);
    }
    if (n.placement && n.placement.length) {
      panel.appendChild(h("h3", { "class": "sub-h" }, "As its checklists say"));
      var said = h("dl", { "class": "topo-facts topo-said" });
      n.placement.forEach(function (pair) { row(said, pair[0], pair[1]); });
      panel.appendChild(said);
      if (n.tech_area || n.stated_role) { panel.appendChild(h("p", { "class": "faint small" }, [n.stated_role ? "Role: " + n.stated_role : "", n.tech_area ? "Technology area: " + n.tech_area : ""].filter(Boolean).join(" · "))); }
    }
    if (n.stigs && n.stigs.length) {
      panel.appendChild(h("h3", { "class": "sub-h" }, "Checked against"));
      var st = h("ul", { "class": "topo-sources" });
      n.stigs.forEach(function (title) { st.appendChild(h("li", {}, title.replace(" Security Technical Implementation Guide", ""))); });
      panel.appendChild(st);
    }
    if (n.sources && n.sources.length) {
      panel.appendChild(h("h3", { "class": "sub-h" }, "Known from"));
      var src = h("ul", { "class": "topo-sources" });
      n.sources.forEach(function (s) { var li = h("li", {}, s.label); if (s.when) { li.appendChild(h("span", { "class": "faint" }, " · " + day(s.when))); } src.appendChild(li); });
      panel.appendChild(src);
    } else if (!n.external && !n.unknown) { panel.appendChild(h("p", { "class": "faint small" }, "On file as an asset; no checklist, scan, ePO record or host scan of it is.")); }
    if (n.sightings && n.sightings.length > 1) {
      panel.appendChild(h("h3", { "class": "sub-h" }, "Seen by"));
      var seenBy = h("ul", { "class": "topo-sources" });
      n.sightings.forEach(function (s) { var li = h("li", {}, s.label); if (s.when) { li.appendChild(h("span", { "class": "faint" }, " · " + day(s.when))); } seenBy.appendChild(li); });
      panel.appendChild(seenBy);
    }
    if (n.unknown && evidenceUrl) { var add = h("p"); add.appendChild(h("a", { "class": "btn btn-sm", href: evidenceUrl + "#unknown" }, "Review what is on no list")); panel.appendChild(add); }
    if (n.also && n.also.length) {
      panel.appendChild(h("h3", { "class": "sub-h" }, "Also an asset of"));
      var also = h("p");
      n.also.forEach(function (a) { also.appendChild(h("span", { "class": "chip" }, a.label + (a.cat1 ? " · " + a.cat1 + " CAT I" : ""))); });
      panel.appendChild(also);
    }
    var links = connections(n.id);
    if (links) { panel.appendChild(h("h3", { "class": "sub-h" }, "Connections")); panel.appendChild(links); }
    if (n.url) { var open = h("p"); open.appendChild(h("a", { "class": "btn btn-sm", href: n.url }, "Open the asset")); panel.appendChild(open); }
  }

  function pick(id, text) { return h("a", { href: "#", "data-topo-pick": id }, text); }
  function inside(test) {
    var list = h("ul", { "class": "topo-members" });
    data.nodes.filter(test).sort(function (a, b) { return b.level - a.level || a.label.localeCompare(b.label); }).forEach(function (n) {
      var li = h("li");
      li.appendChild(h("span", { "class": "tk-node l" + n.level }));
      li.appendChild(h("a", { href: "#", "data-topo-pick": n.id }, n.label));
      li.appendChild(h("span", { "class": "faint" }, " " + n.role_label + (n.cat1 ? " · " + n.cat1 + " CAT I" : "") + (n.critical ? " · " + n.critical + " critical" : "")));
      list.appendChild(li);
    });
    return list;
  }
  function boxPanel(b) {
    panel.appendChild(h("p", { "class": "rv-eyebrow" }, (b.loose ? "Systems" : "Subnet") + " · " + (boundaries[b.ato] ? boundaries[b.ato].label : "")));
    panel.appendChild(h("h2", {}, b.label));
    var dl = h("dl", { "class": "topo-facts" });
    row(dl, "Network", b.cidr, "mono"); row(dl, "VLAN", b.vlan); row(dl, "Zone", b.zone_label); row(dl, "Gateway", b.gateway, "mono"); row(dl, "About", b.description);
    if (b.shared) { row(dl, "Shared", "Other ATOs use what is on it"); }
    if (b.stale) { row(dl, "What this is", "The machines of this ATO that nothing on file has seen for three months. They are on file and counted; nothing in the picture is worked out from them."); }
    if (b.learned) { row(dl, "On file", b.origin_label + (b.device ? " (" + b.device + ")" : "")); }
    panel.appendChild(dl);
    panel.appendChild(h("h3", { "class": "sub-h" }, "On it"));
    panel.appendChild(inside(function (n) { return b.stale ? (n.ato === b.ato && n.stale) : b.loose ? (n.ato === b.ato && !n.subnet && !n.infra && !n.stale) : (n.subnet === b.id && !n.stale); }));
    var links = connections(b.id);
    if (links) { panel.appendChild(h("h3", { "class": "sub-h" }, "Connections")); panel.appendChild(links); }
  }
  function boundPanel(b) {
    panel.appendChild(h("p", { "class": "rv-eyebrow" }, b.domain ? "Domain ATO" : (b.parent && boundaries[b.parent] ? "ATO inside " + boundaries[b.parent].label : "ATO")));
    panel.appendChild(h("h2", {}, b.label));
    panel.appendChild(h("p", { "class": "muted" }, b.name));
    var dl = h("dl", { "class": "topo-facts" });
    row(dl, "Authorization", b.auth + (b.atd ? " until " + day(b.atd) : "")); row(dl, "Type", b.type);
    row(dl, "Systems", b.counts.systems + " (" + b.counts.ready + " healthy, " + b.counts.blocked + (b.counts.blocked === 1 ? " needs attention)" : " need attention)"));
    row(dl, "Open CAT I", b.counts.cat1, b.counts.cat1 ? "tone-critical-ink" : ""); row(dl, "Critical", b.counts.critical, b.counts.critical ? "tone-critical-ink" : "");
    row(dl, "Subnets", b.subnets.map(function (s) { return s.label + " " + s.cidr; }).join(", "));
    panel.appendChild(dl);
    var links = connections(b.id);
    if (links) { panel.appendChild(h("h3", { "class": "sub-h" }, "Takes from, and gives to")); panel.appendChild(links); }
    panel.appendChild(h("h3", { "class": "sub-h" }, "Worst first"));
    var list = inside(function (n) { return n.ato === b.id && n.level > 0; });
    panel.appendChild(list.children.length ? list : h("p", { "class": "faint small" }, "Nothing in it needs attention or is unverified."));
  }
  function edgePanel(id) {
    var e = null;
    data.edges.concat(meshEdges).forEach(function (x) { if (x.id === id) { e = x; } });
    if (!e) { clear(); return; }
    function name(key) { return nodes[key] ? nodes[key].label : boxes[key] ? boxes[key].label : boundaries[key] ? boundaries[key].label : key; }
    panel.appendChild(h("p", { "class": "rv-eyebrow" }, "Connection" + (e.cross ? " · crosses a boundary" : "")));
    panel.appendChild(h("h2", {}, name(e.a) + " — " + name(e.b)));
    var badge = h("p");
    var basis = BASIS[e.basis] || [e.basis, "muted"];
    badge.appendChild(h("span", { "class": "badge tone-" + basis[1] }, basis[0]));
    panel.appendChild(badge);
    var dl = h("dl", { "class": "topo-facts" });
    row(dl, "Kind", kindLabel(e.kind)); row(dl, "Carries", e.label); row(dl, "Why it is drawn", e.why);
    if (e.ports && e.ports.length > 1) { row(dl, "Ports", e.ports.map(function (p) { return p[0] + (p[1] ? " ↔ " + p[1] : ""); }).join(", "), "mono small"); }
    panel.appendChild(dl);
    var ul = h("ul", { "class": "topo-links" });
    [e.a, e.b].forEach(function (key) { var li = h("li"); li.appendChild(h("a", { href: "#", "data-topo-pick": key }, name(key))); ul.appendChild(li); });
    panel.appendChild(ul);
  }

  // ---- moving around ----------------------------------------------------------------------------------------------
  function place() { root.setAttribute("transform", "translate(" + view.x + "," + view.y + ") scale(" + view.k + ")"); }
  function extent() {
    if (layout === "boundary") { return { x: 0, y: 0, w: data.width, h: data.height }; }
    if (topo) { return { x: 0, y: 0, w: topo.width, h: topo.height }; }
    var xs = data.nodes.map(function (n) { return n.x; }), ys = data.nodes.map(function (n) { return n.y; });
    var x0 = Math.min.apply(null, xs) - 60, y0 = Math.min.apply(null, ys) - 60;
    return { x: x0, y: y0, w: Math.max.apply(null, xs) + 60 - x0, h: Math.max.apply(null, ys) + 70 - y0 };
  }
  // The whole picture in the window (the button in the bar).
  function fit() {
    var box = canvas.getBoundingClientRect(), ext = extent();
    if (!box.width || !box.height) { return; }
    view.k = Math.min(box.width / ext.w, box.height / ext.h, 1.4);
    view.x = (box.width - ext.w * view.k) / 2 - ext.x * view.k;
    view.y = Math.max(8, (box.height - ext.h * view.k) / 2) - ext.y * view.k;
    place();
  }
  // The view a picture opens in: one in which its words can be read. A picture that is no wider than the window allows
  // at a readable size is shown at its width, from its top, and the reader moves down it; a taller one made to fit
  // would be too small to read. One that is too wide for that (a whole domain) opens as a whole, to be moved into.
  var READABLE = 0.78;
  function open() {
    var box = canvas.getBoundingClientRect(), ext = extent();
    if (!box.width || !box.height) { return; }
    var wide = box.width / ext.w;
    if (layout !== "boundary" || wide < READABLE || ext.h * Math.min(wide, 1.15) <= box.height) { fit(); return; }
    view.k = Math.min(wide, 1.15);
    view.x = (box.width - ext.w * view.k) / 2 - ext.x * view.k;
    view.y = 8 - ext.y * view.k;
    place();
  }
  function zoom(factor, cx, cy) {
    var box = canvas.getBoundingClientRect();
    cx = cx === undefined ? box.width / 2 : cx; cy = cy === undefined ? box.height / 2 : cy;
    var k = Math.max(0.12, Math.min(4, view.k * factor));
    view.x = cx - (cx - view.x) * (k / view.k); view.y = cy - (cy - view.y) * (k / view.k); view.k = k;
    place();
  }
  canvas.addEventListener("wheel", function (e) {
    e.preventDefault();
    var box = canvas.getBoundingClientRect();
    zoom(e.deltaY < 0 ? 1.12 : 1 / 1.12, e.clientX - box.left, e.clientY - box.top);
  }, { passive: false });

  var drag = null;
  canvas.addEventListener("pointerdown", function (e) {
    if (e.button !== 0) { return; }
    var target = e.target.closest ? e.target.closest(".topo-node") : null;
    drag = { x: e.clientX, y: e.clientY, moved: false, node: target ? nodes[target.getAttribute("data-id")] : null, el: target, vx: view.x, vy: view.y };
    if (drag.node) { drag.nx = drag.node.x; drag.ny = drag.node.y; }
    canvas.setPointerCapture(e.pointerId);
  });
  canvas.addEventListener("pointermove", function (e) {
    if (!drag) { return; }
    var dx = e.clientX - drag.x, dy = e.clientY - drag.y;
    if (!drag.moved && Math.abs(dx) + Math.abs(dy) < 4) { return; }
    drag.moved = true;
    canvas.classList.add("dragging");
    if (drag.node) { drag.node.x = drag.nx + dx / view.k; drag.node.y = drag.ny + dy / view.k; drag.node.pinned = true; draw(); }
    else { view.x = drag.vx + dx; view.y = drag.vy + dy; place(); }
  });
  function drop(e) {
    if (!drag) { return; }
    var was = drag; drag = null;
    canvas.classList.remove("dragging");
    try { canvas.releasePointerCapture(e.pointerId); } catch (err) { /* already released */ }
    if (was.moved) { return; }
    var hit = document.elementFromPoint(e.clientX, e.clientY);
    var picked = hit && hit.closest ? hit.closest(".topo-node, .topo-edge:not(.member), .topo-flow, .topo-box, .topo-bound") : null;
    if (picked) { show(picked.getAttribute("data-id")); } else if (selected) { clear(); }
  }
  canvas.addEventListener("pointerup", drop);
  canvas.addEventListener("pointercancel", function () { drag = null; canvas.classList.remove("dragging"); });
  svg.addEventListener("keydown", function (e) {
    if ((e.key === "Enter" || e.key === " ") && e.target.getAttribute && e.target.getAttribute("data-id")) { e.preventDefault(); show(e.target.getAttribute("data-id")); }
  });
  document.addEventListener("keydown", function (e) { if (e.key === "Escape" && selected) { clear(); } });
  panel.addEventListener("click", function (e) {
    var link = e.target.closest ? e.target.closest("[data-topo-pick]") : null;
    if (!link) { return; }
    e.preventDefault();
    var id = link.getAttribute("data-topo-pick");
    show(id);
    if (nodes[id]) { centre(nodes[id]); }
  });
  // a link to something in the picture from elsewhere on the page (the list of what does not agree)
  document.addEventListener("click", function (e) {
    var link = e.target.closest ? e.target.closest("[data-topo-pick]") : null;
    if (!link || panel.contains(link)) { return; }
    e.preventDefault();
    var id = link.getAttribute("data-topo-pick");
    if (!nodes[id] && !boxes[id] && !boundaries[id]) { return; }
    show(id);
    if (nodes[id]) { centre(nodes[id]); }
    host.scrollIntoView({ block: "start" });
  });
  function centre(n) {
    var box = canvas.getBoundingClientRect();
    view.x = box.width / 2 - n.x * view.k; view.y = box.height / 2 - n.y * view.k; place();
  }

  // ---- the bar ----------------------------------------------------------------------------------------------------
  Array.prototype.forEach.call(host.querySelectorAll("[data-topo-zoom]"), function (button) {
    button.addEventListener("click", function () {
      var what = button.getAttribute("data-topo-zoom");
      if (what === "fit") { fit(); } else { zoom(what === "in" ? 1.25 : 0.8); }
    });
  });
  Array.prototype.forEach.call(host.querySelectorAll("[data-topo-filter]"), function (box) {
    box.addEventListener("change", function () { filters[box.getAttribute("data-topo-filter")] = box.checked; apply(); });
  });
  var finder = host.querySelector("[data-topo-find]");
  if (finder) {
    finder.addEventListener("input", function () { found = finder.value.trim().toLowerCase(); apply(); });
    finder.addEventListener("keydown", function (e) {
      if (e.key !== "Enter" || !found) { return; }
      e.preventDefault();
      var first = data.nodes.filter(function (n) { return n.label.toLowerCase().indexOf(found) >= 0 || (n.ip || "").indexOf(found) >= 0; })[0];
      if (first) { show(first.id); if (view.k < 0.7) { view.k = 0.9; } centre(first); }
    });
  }
  Array.prototype.forEach.call(host.querySelectorAll("[data-topo-layout]"), function (link) {
    link.addEventListener("click", function (e) {
      e.preventDefault();
      var wanted = link.getAttribute("data-topo-layout");
      if (wanted === layout) { return; }
      layout = wanted;
      Array.prototype.forEach.call(host.querySelectorAll("[data-topo-layout]"), function (other) { other.classList.toggle("on", other === link); });
      if (layout === "mesh") { if (topo) { topology(); } else { mesh(); } } else { data.nodes.forEach(function (n) { n.x = n.bx; n.y = n.by; n.pinned = false; }); draw(); open(); }
    });
  });

  // ---- the mesh: the systems arrange themselves by what they are connected to --------------------------------------
  function mesh() {
    var list = data.nodes, count = list.length;
    var links = [];
    data.edges.concat(meshEdges).forEach(function (e) {
      var pair = [e.meshA || e.a, e.meshB || e.b];
      if (nodes[pair[0]] && nodes[pair[1]] && pair[0] !== pair[1]) { links.push([nodes[pair[0]], nodes[pair[1]], e.mesh ? 105 : e.cross ? 300 : 130]); }
    });
    // start each boundary's systems around a point of its own, so that the mesh opens up the same way every time
    var order = data.boundaries.map(function (b) { return b.id; });
    var ring = Math.max(260, order.length * 110);
    list.forEach(function (n, i) {
      var at = order.indexOf(n.ato), angle = order.length > 1 ? (2 * Math.PI * at) / order.length : 0;
      var spread = 2 * Math.PI * ((i * 0.6180339887) % 1);
      n.x = (order.length > 1 ? Math.cos(angle) * ring : 0) + Math.cos(spread) * (40 + (i % 9) * 14);
      n.y = (order.length > 1 ? Math.sin(angle) * ring : 0) + Math.sin(spread) * (40 + (i % 9) * 14);
      n.vx = n.vy = 0; n.pinned = false;
    });
    var steps = count > 400 ? 140 : 300, done = 0, SPACE = 2 * R + 20;
    function tick() {
      var alpha = 1 - done / steps, repel = 5200 * alpha + 900;
      for (var i = 0; i < count; i++) {
        var a = list[i];
        for (var j = i + 1; j < count; j++) {
          var b = list[j], dx = a.x - b.x, dy = a.y - b.y, d2 = dx * dx + dy * dy + 0.01;
          if (d2 > 160000) { continue; }
          var f = repel / d2, d = Math.sqrt(d2);
          dx /= d; dy /= d;
          a.vx += dx * f; a.vy += dy * f; b.vx -= dx * f; b.vy -= dy * f;
          if (d < SPACE) {                        // two systems never sit on top of each other
            var push = (SPACE - d) / 2;
            if (!a.pinned) { a.x += dx * push; a.y += dy * push; }
            if (!b.pinned) { b.x -= dx * push; b.y -= dy * push; }
          }
        }
      }
      links.forEach(function (link) {
        var a = link[0], b = link[1], dx = b.x - a.x, dy = b.y - a.y, d = Math.sqrt(dx * dx + dy * dy) || 1, f = (d - link[2]) * 0.045;
        dx /= d; dy /= d;
        a.vx += dx * f; a.vy += dy * f; b.vx -= dx * f; b.vy -= dy * f;
      });
      list.forEach(function (n) {
        if (n.pinned) { n.vx = n.vy = 0; return; }
        n.vx -= n.x * 0.0016; n.vy -= n.y * 0.0016;
        n.vx *= 0.82; n.vy *= 0.82;
        var speed = Math.sqrt(n.vx * n.vx + n.vy * n.vy), cap = 38 * alpha + 4;
        if (speed > cap) { n.vx *= cap / speed; n.vy *= cap / speed; }
        n.x += n.vx; n.y += n.vy;
      });
    }
    var still = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    function frame() {
      if (layout !== "mesh") { return; }
      for (var k = 0; k < 6 && done < steps; k++) { tick(); done++; }
      draw();
      if (done <= 12 || done >= steps) { fit(); }
      if (done < steps) { window.requestAnimationFrame(frame); }
    }
    if (still) { while (done < steps) { tick(); done++; } draw(); fit(); } else { frame(); }
  }

  if (topo) {                                     // the organized picture is the one the map opens on (5.4)
    layout = "mesh";
    Array.prototype.forEach.call(host.querySelectorAll("[data-topo-layout]"), function (other) { other.classList.toggle("on", other.getAttribute("data-topo-layout") === "mesh"); });
    topology();
  } else {
    draw();
    open();
  }
  var sized = canvas.getBoundingClientRect().width;
  window.addEventListener("resize", function () {
    var now = canvas.getBoundingClientRect().width;
    if (!selected && Math.abs(now - sized) > 2) { sized = now; open(); }
  });
  }
})();
