/* RMF Ready charts: initialise every [data-chart] node with the vendored Apache ECharts.
 *
 * Each chart's option is JSON in <script type="application/json" id="..."> written by the
 * {% echart %} template tag (core/charts.py). Strings beginning with "@" are colour tokens
 * resolved here from the stylesheet's custom properties, so the same option renders correctly
 * in the light and dark themes and when printing:
 *
 *   "@s-1".."@s-8"  -> --series-N        "@s-good" etc. -> the .s-* class's --tone
 *   "@seq-N"        -> --seq-N           "@anything"    -> --anything
 *
 * No inline script, no eval, no network: compatible with Content-Security-Policy script-src 'self'.
 */
(function () {
  "use strict";
  if (!window.echarts) { return; }
  var charts = {};          // chart id -> echarts instance
  var observers = {};       // chart id -> ResizeObserver
  var toneCache = {};
  var probe = null;

  function cssVar(name) {
    var value = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return value || null;
  }
  function toneOf(cls) {
    if (!probe) { probe = document.createElement("span"); probe.setAttribute("aria-hidden", "true"); probe.style.cssText = "position:absolute;left:-9999px;width:0;height:0;overflow:hidden"; document.body.appendChild(probe); }
    probe.className = cls;
    var value = getComputedStyle(probe).getPropertyValue("--tone").trim();
    return value || null;
  }
  function resolve(token) {
    if (toneCache[token]) { return toneCache[token]; }
    var name = token.slice(1), value = null;
    if (/^s-\d+$/.test(name)) { value = cssVar("--series-" + name.slice(2)); }
    else if (/^s-/.test(name)) { value = toneOf(name) || cssVar("--" + name.slice(2)); }
    else if (/^seq-\d+$/.test(name)) { value = cssVar("--" + name); }
    else { value = cssVar("--" + name); }
    value = value || cssVar("--neutral") || "#999";
    toneCache[token] = value;
    return value;
  }
  function walk(node) {
    if (typeof node === "string") { return node.charAt(0) === "@" && node.length > 1 && node.indexOf(" ") < 0 ? resolve(node) : node; }
    if (Array.isArray(node)) { return node.map(walk); }
    if (node && typeof node === "object") {
      var out = {};
      for (var key in node) { if (Object.prototype.hasOwnProperty.call(node, key)) { out[key] = walk(node[key]); } }
      return out;
    }
    return node;
  }
  function theme() {
    var ink2 = cssVar("--ink-2"), ink3 = cssVar("--ink-3"), grid = cssVar("--grid"), axis = cssVar("--axis");
    var axisStyle = {
      axisLine: { lineStyle: { color: axis } },
      axisTick: { lineStyle: { color: axis } },
      axisLabel: { color: ink3, fontSize: 11 },
      splitLine: { lineStyle: { color: grid } },
      nameTextStyle: { color: ink3, fontSize: 11 }
    };
    return {
      color: [1, 2, 3, 4, 5, 6, 7, 8].map(function (i) { return cssVar("--series-" + i); }),
      backgroundColor: "transparent",
      textStyle: { color: ink2 },
      legend: { textStyle: { color: ink2, fontSize: 11.5 }, pageTextStyle: { color: ink3 }, pageIconColor: ink2, pageIconInactiveColor: grid },
      tooltip: { backgroundColor: cssVar("--surface-1"), borderColor: cssVar("--border-strong"), borderWidth: 1, textStyle: { color: cssVar("--ink-1"), fontSize: 12 }, extraCssText: "box-shadow: " + (cssVar("--shadow") || "none") + "; border-radius: 6px;" },
      categoryAxis: axisStyle, valueAxis: axisStyle, timeAxis: axisStyle, logAxis: axisStyle,
      visualMap: { textStyle: { color: ink3 } },
      title: { textStyle: { color: cssVar("--ink-1") }, subtextStyle: { color: ink3 } }
    };
  }

  // People who ask the system for less motion get charts that simply appear.
  var still = !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  // Printing: a sheet shows the page as it stands the moment `beforeprint` returns. A chart drawn then is drawn whole
  // (at the first frame of its opening animation it is a frame of empty axes) and PAPER_WIDTH wide, which fits a
  // Letter or A4 sheet at the usual margins whatever the width of the window it is printed from.
  var onPaper = false;
  var PAPER_WIDTH = 640;

  function formatNumber(value, decimals, unit) {
    if (value === null || value === undefined || value === "" || isNaN(value)) { return "–"; }
    return Number(value).toLocaleString("en-US", { minimumFractionDigits: decimals, maximumFractionDigits: decimals }) + (unit || "");
  }

  function prepare(raw) {
    var fmt = raw._fmt || { decimals: 0, unit: "" };
    var option = {};
    for (var key in raw) { if (Object.prototype.hasOwnProperty.call(raw, key) && key.charAt(0) !== "_") { option[key] = raw[key]; } }
    option = walk(option);
    if (option.tooltip && !option.tooltip.formatter) {
      option.tooltip.valueFormatter = function (value) { return formatNumber(value, fmt.decimals, fmt.unit); };
    }
    // Stack totals: the label-only series carries its totals in _totals; show them, keep the bar at 0.
    (option.series || []).forEach(function (s, i) {
      var src = raw.series && raw.series[i];
      if (src && src._totals) {
        s.label.formatter = function (p) { var t = src._totals[p.dataIndex]; return t === null || t === undefined || t === 0 ? "" : formatNumber(t, fmt.decimals, fmt.unit); };
      }
    });
    if (option.legend && option.legend.data) { option.legend.data = option.legend.data.filter(function (n) { return n !== "__total__"; }); }
    // A flow diagram: its tooltip says in words what a link or a node stands for. Names are data, so they are escaped.
    if (raw._flow) {
      var unit = raw._flow.unit || "";
      var names = {};
      ((raw.series[0] || {}).data || []).forEach(function (n) { names[n.name] = n; });
      option.tooltip.formatter = function (p) {
        if (p.dataType === "edge") {
          var from = names[p.data.source] || {}, to = names[p.data.target] || {};
          return esc(from._label || p.data.source) + " \u2192 " + esc(to._label || p.data.target) + "<br><b>" + formatNumber(p.data.value, 0, "") + "</b> " + esc(unit);
        }
        var node = names[p.name] || {};
        return String(node._tip || p.name).split("\n").map(esc).join("<br>");
      };
    }
    return option;
  }
  function esc(text) {
    return String(text).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }
  // The names beside a flow's outer columns stand outside the diagram: they get a share of the width, within limits.
  function fitFlow(raw, option, width) {
    var side = Math.round(Math.max(96, Math.min(raw._flow.side || 220, width * 0.27)));
    option.series[0].left = side;
    option.series[0].right = side;
    var letters = Math.floor((side - 14) / 6.5);        // what fits beside the diagram at this size of type
    (option.series[0].data || []).forEach(function (n) {
      if (!n._outer) { return; }
      n.label.width = side - 14;
      n.label.overflow = "truncate";
      // a name too long for the room is cut here, so that the figure after it is never the part that is lost
      var name = n._short || "", figure = n._figure || "";
      var room = letters - (figure ? figure.length + 2 : 0);
      if (name.length > room) { name = name.slice(0, Math.max(4, room - 1)).replace(/[\s.,·(\u2026]+$/, "") + "\u2026"; }
      n.label.formatter = figure ? name + "  " + figure : name;
    });
    return side;
  }

  function render(node) {
    var id = node.getAttribute("data-chart");
    var source = document.getElementById(id);
    if (!source) { return; }
    var raw;
    try { raw = JSON.parse(source.textContent); } catch (err) { return; }
    if (charts[id]) { charts[id].dispose(); delete charts[id]; }
    var points = 0;
    (raw.series || []).forEach(function (s) { points += (s.data || []).length; });
    var renderer = node.getAttribute("data-renderer") || (points > 5000 ? "canvas" : "svg");
    // The theme is passed as a theme, not merged into the option: as an option its keys would
    // create components (a visualMap on every chart), as a theme they only style the ones a chart has.
    var chart = window.echarts.init(node, theme(), onPaper ? { renderer: renderer, width: PAPER_WIDTH } : { renderer: renderer });
    var option = prepare(raw);
    if (still || onPaper) { option.animation = false; }
    if (raw._flow) { fitFlow(raw, option, onPaper ? PAPER_WIDTH : node.clientWidth); }
    chart.setOption(option, { notMerge: true });
    charts[id] = chart;
    node.setAttribute("data-renderer-used", renderer);

    // Links: bars / slices / nodes with an href navigate on click.
    chart.on("click", function (params) {
      var href = null;
      if (params.data && params.data._href) { href = params.data._href; }
      else if (raw._hrefs && typeof params.dataIndex === "number") { href = raw._hrefs[params.dataIndex]; }
      if (href) { window.location.href = href; }
    });
    if (raw._hrefs) { node.style.cursor = "pointer"; }
    if (raw._flow) {
      chart.on("mouseover", function (params) { node.style.cursor = params.data && params.data._href ? "pointer" : "default"; });
      chart.on("mouseout", function () { node.style.cursor = "default"; });
    }

    // Keyboard: arrow keys walk the categories of axis charts and show the tooltip.
    if (option.xAxis || option.yAxis) {
      var cursor = -1;
      var count = 0;
      (option.series || []).forEach(function (s) { count = Math.max(count, (s.data || []).length); });
      node.addEventListener("keydown", function (e) {
        if (e.key !== "ArrowRight" && e.key !== "ArrowLeft" && e.key !== "Home" && e.key !== "End") { return; }
        e.preventDefault();
        if (e.key === "ArrowRight") { cursor = Math.min(count - 1, cursor + 1); }
        else if (e.key === "ArrowLeft") { cursor = Math.max(0, cursor - 1); }
        else if (e.key === "Home") { cursor = 0; } else { cursor = count - 1; }
        chart.dispatchAction({ type: "showTip", seriesIndex: 0, dataIndex: cursor });
      });
      node.addEventListener("blur", function () { chart.dispatchAction({ type: "hideTip" }); });
    }

    if (window.ResizeObserver && !observers[id]) {
      var drawnAt = node.clientWidth;
      observers[id] = new ResizeObserver(function () {
        if (!charts[id]) { return; }
        // a flow gives its outer names a share of the width: much wider or narrower, it is laid out again
        if (raw._flow && Math.abs(node.clientWidth - drawnAt) > 60) { drawnAt = node.clientWidth; render(node); return; }
        charts[id].resize();
      });
      observers[id].observe(node);
    }
  }

  function renderAll() {
    toneCache = {};
    Array.prototype.forEach.call(document.querySelectorAll(".echart[data-chart]"), render);
  }

  // PNG export: SVG charts are re-rendered on a hidden canvas twin so the image is a real bitmap.
  function toPng(id) {
    var chart = charts[id];
    if (!chart) { return; }
    var node = chart.getDom();
    var bg = cssVar("--surface-1") || "#ffffff";
    var twin = document.createElement("div");
    twin.style.cssText = "position:fixed;left:-10000px;top:0;width:" + Math.max(640, node.clientWidth) + "px;height:" + Math.max(320, node.clientHeight) + "px;";
    document.body.appendChild(twin);
    var canvasChart = window.echarts.init(twin, theme(), { renderer: "canvas" });
    canvasChart.setOption(Object.assign({}, chart.getOption(), { animation: false }), { notMerge: true });
    var url = canvasChart.getDataURL({ type: "png", pixelRatio: 2, backgroundColor: bg });
    canvasChart.dispose();
    twin.remove();
    var a = document.createElement("a");
    a.href = url;
    a.download = (node.getAttribute("aria-label") || "chart").replace(/[^a-z0-9]+/gi, "-").toLowerCase() + ".png";
    document.body.appendChild(a); a.click(); a.remove();
  }
  function toCsv(id, name) {
    var wrap = document.getElementById(id + "-view");
    var table = wrap ? wrap.closest(".echart-wrap").querySelector(".chart-table table") : null;
    if (!table) { return; }
    var lines = [];
    Array.prototype.forEach.call(table.querySelectorAll("tr"), function (tr) {
      var cells = Array.prototype.map.call(tr.querySelectorAll("th, td"), function (cell) {
        var text = cell.textContent.trim().replace(/^[=+\-@]/, "'$&");  // neutralise spreadsheet formulas
        return /[",\n]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text;
      });
      lines.push(cells.join(","));
    });
    var blob = new Blob([lines.join("\r\n") + "\r\n"], { type: "text/csv;charset=utf-8" });
    var a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = (name || "chart") + ".csv";
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
  }

  document.addEventListener("click", function (e) {
    var trigger = e.target.closest ? e.target.closest("[data-action='chart-png'], [data-action='chart-csv']") : null;
    if (!trigger) { return; }
    var id = trigger.getAttribute("data-chart");
    if (trigger.getAttribute("data-action") === "chart-png") { toPng(id); } else { toCsv(id, trigger.getAttribute("data-name")); }
  });
  // The table toggle hides the chart; when it comes back it may have been resized.
  document.addEventListener("rmfready:reveal", function (e) {
    Array.prototype.forEach.call(e.target.querySelectorAll(".echart[data-chart]"), function (node) {
      var chart = charts[node.getAttribute("data-chart")];
      if (chart) { chart.resize(); }
    });
  });
  document.addEventListener("rmfready:theme", renderAll);
  // Before a page is printed its charts are drawn again for paper: in the light theme (theme.js has just set it),
  // whole, and PAPER_WIDTH wide. Each drawing is also given a viewBox, so that the print stylesheet can scale it down
  // where its card is narrower than that (wide margins, two cards side by side). After printing they are drawn for the
  // screen again, without replaying their opening animation; not at once, because the page can still be laid out for
  // the sheet while `afterprint` is handled, and a chart drawn then would take that width and keep it.
  window.addEventListener("beforeprint", function () {
    onPaper = true;
    renderAll();
    Array.prototype.forEach.call(document.querySelectorAll(".echart[data-chart]"), function (node) {
      var svg = node.querySelector("svg");
      var w = svg ? parseFloat(svg.getAttribute("width")) : 0, h = svg ? parseFloat(svg.getAttribute("height")) : 0;
      if (w > 0 && h > 0) { svg.setAttribute("viewBox", "0 0 " + w + " " + h); }
    });
  });
  window.addEventListener("afterprint", function () {
    onPaper = false;
    window.setTimeout(function () {
      var asked = still;
      still = true;
      renderAll();
      still = asked;
    }, 0);
  });
  if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", renderAll); } else { renderAll(); }
  window.RmfReadyCharts = { render: render, renderAll: renderAll, charts: charts };
})();
