/* ReconMatrix Recon — dashboard application.
   Vanilla JS, no dependencies. Renders a single-page dashboard from a small inlined
   boot payload (window.__RF_BOOT) and lazy-loads heavy per-section data from
   data/<key>.js shards on demand. All scan-derived values are written to the DOM as
   textContent (never innerHTML), so hostile titles/headers can't inject markup. */
(function () {
  "use strict";

  var BOOT = window.__RF_BOOT || {};
  var AGG = BOOT.aggregates || {};
  var STATS = BOOT.stats || {};
  var META = BOOT.meta || {};
  var MANIFEST = BOOT.manifest || {};

  // ---- Shard loader -------------------------------------------------------
  var RF = (window.__RF = window.__RF || {});
  RF._data = {};
  RF._pending = {};
  RF.load = function (key, data) {
    RF._data[key] = data;
    var p = RF._pending[key];
    if (p) p.resolve(data);
  };
  function loadSection(key) {
    if (RF._data[key] !== undefined) return Promise.resolve(RF._data[key]);
    if (RF._pending[key]) return RF._pending[key].promise;
    var deferred = {};
    deferred.promise = new Promise(function (res, rej) {
      deferred.resolve = res;
      deferred.reject = rej;
    });
    RF._pending[key] = deferred;
    var s = document.createElement("script");
    s.src = "data/" + key + ".js";
    s.async = true;
    s.onerror = function () {
      deferred.resolve([]);
    };
    document.head.appendChild(s);
    return deferred.promise;
  }

  // ---- DOM helpers --------------------------------------------------------
  function h(tag, attrs) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        if (k === "class") node.className = attrs[k];
        else if (k === "style") node.setAttribute("style", attrs[k]);
        else if (k === "text") node.textContent = attrs[k];
        else if (k.indexOf("on") === 0 && typeof attrs[k] === "function")
          node.addEventListener(k.slice(2), attrs[k]);
        else if (attrs[k] != null) node.setAttribute(k, attrs[k]);
      });
    }
    for (var i = 2; i < arguments.length; i++) {
      var c = arguments[i];
      if (c == null || c === false) continue;
      node.appendChild(typeof c === "object" ? c : document.createTextNode(String(c)));
    }
    return node;
  }
  function svg(tag, attrs) {
    var node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    if (attrs) Object.keys(attrs).forEach(function (k) { node.setAttribute(k, attrs[k]); });
    return node;
  }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
  function fmtNum(n) { return (n == null ? 0 : n).toLocaleString(); }
  function fmtDuration(sec) {
    if (sec == null) return "—";
    sec = Math.round(sec);
    if (sec < 60) return sec + "s";
    var m = Math.floor(sec / 60), s = sec % 60;
    if (m < 60) return m + "m " + s + "s";
    return Math.floor(m / 60) + "h " + (m % 60) + "m";
  }
  function catCountMap(list) {
    var m = {};
    (list || []).forEach(function (x) { m[x.label] = x.count; });
    return m;
  }
  var URLCAT = catCountMap(AGG.url_categories);
  var FINDINGCAT = catCountMap(AGG.finding_types);

  // ---- Tooltip ------------------------------------------------------------
  var tipEl = document.getElementById("rf-tooltip");
  function bindTip(node, text) {
    node.addEventListener("mouseenter", function () { tipEl.textContent = text; tipEl.hidden = false; });
    node.addEventListener("mousemove", function (e) {
      tipEl.style.left = e.clientX + 14 + "px";
      tipEl.style.top = e.clientY + 14 + "px";
    });
    node.addEventListener("mouseleave", function () { tipEl.hidden = true; });
  }

  // ---- Charts -------------------------------------------------------------
  function barList(series, opts) {
    opts = opts || {};
    var wrap = h("div", {});
    if (!series || !series.length) return h("div", { class: "rf-chart-empty" }, "No data yet.");
    var max = Math.max.apply(null, series.map(function (s) { return s.count; })) || 1;
    series.forEach(function (s, i) {
      var pct = Math.max(3, (s.count / max) * 100);
      var color = opts.colors ? opts.colors[i % opts.colors.length] : "var(--accent)";
      var fill = h("div", { class: "rf-bar-fill", style: "width:" + pct + "%;background:" + color });
      var row = h(
        "div", { class: "rf-bar-row" },
        h("div", { class: "rf-bar-label", title: String(s.label) }, String(s.label)),
        h("div", { class: "rf-bar-track" }, fill),
        h("div", { class: "rf-bar-val" }, fmtNum(s.count))
      );
      bindTip(row, s.label + ": " + fmtNum(s.count));
      wrap.appendChild(row);
    });
    return wrap;
  }

  var STATUS_COLORS = { "1xx": "var(--text-muted)", "2xx": "var(--ok)", "3xx": "var(--info)", "4xx": "var(--warn)", "5xx": "var(--crit)" };
  var CAT_COLORS = ["var(--c1)", "var(--c2)", "var(--c3)", "var(--c4)", "var(--c5)", "var(--c6)", "var(--c7)", "var(--c8)"];

  function donut(series, colorFn) {
    var total = (series || []).reduce(function (a, s) { return a + s.count; }, 0);
    var wrap = h("div", { class: "rf-donut-wrap" });
    if (!total) return h("div", { class: "rf-chart-empty" }, "No data yet.");
    var size = 138, r = 54, cx = size / 2, cy = size / 2, C = 2 * Math.PI * r, off = 0;
    var s = svg("svg", { width: size, height: size, viewBox: "0 0 " + size + " " + size });
    var g = svg("g", { transform: "rotate(-90 " + cx + " " + cy + ")" });
    series.forEach(function (seg, i) {
      var len = (seg.count / total) * C;
      var color = colorFn ? colorFn(seg, i) : CAT_COLORS[i % CAT_COLORS.length];
      var circle = svg("circle", {
        cx: cx, cy: cy, r: r, fill: "none", stroke: color, "stroke-width": 18,
        "stroke-dasharray": len + " " + (C - len), "stroke-dashoffset": -off
      });
      bindTip(circle, seg.label + ": " + fmtNum(seg.count) + " (" + Math.round((seg.count / total) * 100) + "%)");
      g.appendChild(circle);
      off += len;
    });
    s.appendChild(g);
    var legend = h("div", { class: "rf-donut-legend" });
    legend.appendChild(h("div", { class: "rf-legend-item" }, h("b", {}, fmtNum(total) + " total")));
    series.forEach(function (seg, i) {
      var color = colorFn ? colorFn(seg, i) : CAT_COLORS[i % CAT_COLORS.length];
      legend.appendChild(h("div", { class: "rf-legend-item" },
        h("span", { class: "rf-legend-swatch", style: "background:" + color }),
        h("span", {}, String(seg.label)),
        h("span", { class: "rf-legend-val" }, fmtNum(seg.count))));
    });
    wrap.appendChild(s);
    wrap.appendChild(legend);
    return wrap;
  }

  // ---- Cell renderers -----------------------------------------------------
  function statusCell(code) {
    if (code == null || code === "") return h("span", { class: "rf-status s0" }, "Unknown");
    var cls = "s" + Math.floor(code / 100);
    return h("span", { class: "rf-status " + cls }, String(code));
  }
  function statusClass(code) {
    if (code == null || code === "") return "Unknown";
    return Math.floor(code / 100) + "xx";
  }
  // Liveness bucket badge (item 5/6 filter set): alive/redirect/unauthorized/forbidden/
  // dead/unknown → a coloured tag so the analyst sees at a glance whether an endpoint is
  // actually reachable, and can facet-filter on it.
  var LIVENESS_TONE = { alive: "ok", redirect: "warn", unauthorized: "warn",
    forbidden: "warn", dead: "miss", unknown: "" };
  function livenessCell(v) {
    var key = String(v || "unknown");
    return h("span", { class: "rf-tag " + (LIVENESS_TONE[key] || "") }, key);
  }
  function tagsCell(arr) {
    var wrap = h("span", { class: "rf-tags" });
    (arr || []).forEach(function (t) { wrap.appendChild(h("span", { class: "rf-tag" }, String(t))); });
    return wrap;
  }
  // Scan data is attacker-influenced (URLs scraped from target pages/JS), so only http(s)
  // values may become links — a collected "javascript:…" or "data:…" string must render as
  // inert text, never as a clickable script URL inside the analyst's local report.
  function safeHref(url) {
    var s = String(url == null ? "" : url).trim();
    return /^https?:\/\//i.test(s) ? s : null;
  }
  function linkCell(url) {
    if (!url) return document.createTextNode("");
    var href = safeHref(url);
    if (!href) return h("span", { class: "mono" }, String(url));
    return h("a", { class: "mono", href: href, target: "_blank", rel: "noopener noreferrer" }, String(url));
  }
  function textCell(v) { return document.createTextNode(v == null ? "" : String(v)); }
  // Compact host+path rendering of a URL for summary lines.
  function shortUrl(url) {
    var s = String(url == null ? "" : url);
    try { var u = new URL(s); return u.hostname + (u.pathname && u.pathname !== "/" ? u.pathname : ""); }
    catch (e) { return s.length > 60 ? s.slice(0, 57) + "…" : s; }
  }
  // Copy arbitrary text to the clipboard with a transient "✓ Copied" affordance on the
  // triggering button. Reused by the secret viewer, per-row copy, and the table export.
  function copyToClipboard(text, btn) {
    var value = String(text == null ? "" : text);
    function done() {
      if (!btn) return;
      var prev = btn.getAttribute("data-label") || btn.textContent;
      btn.setAttribute("data-label", prev);
      btn.textContent = "✓ Copied";
      setTimeout(function () { btn.textContent = prev; }, 1200);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(value).then(done, done);
    } else {
      var ta = h("textarea", { style: "position:fixed;left:-9999px;top:0" });
      ta.value = value;
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand("copy"); } catch (err) { /* ignore */ }
      ta.remove();
      done();
    }
  }
  // A value that may be absent, rendered so the cell is never blank: the value when
  // present, else a muted "Not Detected" (the Cloud section's no-em-dash contract).
  function naCell(v, label) {
    var s = v == null ? "" : String(v).trim();
    if (!s) return h("span", { class: "rf-muted" }, label || "Not Detected");
    return document.createTextNode(s);
  }
  // Bucket/asset visibility as a labelled badge — public reads as critical, private as
  // neutral, unknown/absent as a muted label. Never an empty cell.
  function exposureBadge(exposure, emptyLabel) {
    var e = (exposure == null ? "" : String(exposure)).toLowerCase();
    if (e === "public") return h("span", { class: "rf-tag miss" }, "Public");
    if (e === "private") return h("span", { class: "rf-tag" }, "Private");
    if (e === "unknown") return h("span", { class: "rf-muted" }, "Unknown");
    return h("span", { class: "rf-muted" }, emptyLabel || "Not Detected");
  }

  // ---- Severity (risk-first) ----------------------------------------------
  var SEV_ORDER = ["critical", "high", "medium", "low", "info"];
  var SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };
  function sevClass(s) { return "rf-sev-" + String(s || "info").toLowerCase(); }
  function sevRank(s) { var i = SEV_ORDER.indexOf(String(s || "info").toLowerCase()); return i < 0 ? SEV_ORDER.length : i; }
  function severityCell(s) {
    s = String(s || "info").toLowerCase();
    return h("span", { class: "rf-sev-badge " + sevClass(s) }, SEV_LABEL[s] || s);
  }

  // ---- Noise / false-positive suppression ---------------------------------
  // Low-value HTTP responses that can flood a report. Shown by default; the table filter bar
  // lets the analyst hide them, but never hides a row that also looks interesting (admin/login/api/.git/.env/…).
  var NOISE_STATUS = { 400: 1, 403: 1, 404: 1, 405: 1, 406: 1, 410: 1, 429: 1, 500: 1, 502: 1, 503: 1, 504: 1 };
  var INTERESTING_PATH_RE = /(\.git|\.env|\/admin|\/login|\/api(\/|$|\?)|graphql|swagger|openapi|\/upload|\/download|\/backup|\.sql\b|\.bak\b|\/config|wp-admin|actuator|\.well-known|secret|token|password)/i;
  var INTERESTING_CATS = { admin: 1, login: 1, logout: 1, register: 1, forgot_password: 1, auth: 1, api: 1, rest: 1, graphql: 1, swagger: 1, upload: 1, download: 1, payment: 1, webhook: 1, callback: 1 };
  function urlIsInteresting(u, cats) {
    if (cats) { for (var i = 0; i < cats.length; i++) { if (INTERESTING_CATS[cats[i]]) return true; } }
    return INTERESTING_PATH_RE.test(String(u || ""));
  }
  function isNoiseStatus(code) { return !!NOISE_STATUS[+code]; }
  function noiseStatusLabel(code) {
    if (code == null || code === "") return "no status";
    return NOISE_STATUS[+code] ? String(+code) : statusClass(code);
  }

  // ---- Context-aware copy ---------------------------------------------------
  // Each table copies ONE field — the thing an analyst pastes into the next tool — not the
  // whole table (CSV export covers that). Keyed by the table's exportName. URLs copy their
  // canonical normalized form so the copied list dedupes exactly like the inventory does.
  function urlOf(r) { return r.normalized_url || r.url || r.raw_url; }
  var COPY_FIELDS = {
    subdomains: { label: "subdomains", get: function (r) { return r.name; } },
    dns_records: { label: "values", get: function (r) { return r.value; } },
    ips: { label: "IPs", get: function (r) { return r.address; } },
    live_hosts: { label: "host URLs", get: function (r) { return r.url; } },
    ports: { label: "IP:port", get: function (r) { return r.ip_address && r.port_number != null ? r.ip_address + ":" + r.port_number : null; } },
    technologies: { label: "names", get: function (r) { return r.name; } },
    directories: { label: "paths", get: urlOf },
    urls: { label: "URLs", get: urlOf },
    javascript_files: { label: "JS URLs", get: urlOf },
    js_endpoints: { label: "endpoints", get: function (r) { return r.endpoint; } },
    api_inventory: { label: "API endpoints", get: function (r) { return r.endpoint; } },
    findings: { label: "URLs", get: function (r) { return r.url || r.evidence; } },
    finding_candidates: { label: "URLs", get: function (r) { return r.url || r.evidence; } },
    cloud_buckets: { label: "bucket URLs", get: function (r) { return r.url || r.identifier; } },
    osint: { label: "values", get: function (r) { return r.value; } }
  };
  var PRIMARY_KEYS = ["normalized_url", "url", "raw_url", "endpoint", "name", "address", "value", "host_url", "subdomain"];
  // Fallback for tables without an explicit entry: the first column holding a primary key,
  // else the first column.
  function copySpecFor(opts, columns) {
    if (opts.copy) return opts.copy;
    if (COPY_FIELDS[opts.exportName]) return COPY_FIELDS[opts.exportName];
    var col = null;
    for (var i = 0; i < PRIMARY_KEYS.length && !col; i++) {
      for (var j = 0; j < columns.length; j++) { if (columns[j].key === PRIMARY_KEYS[i]) { col = columns[j]; break; } }
    }
    col = col || columns[0];
    return { label: String(col.label || "values").toLowerCase(), get: function (r) { return col.get ? col.get(r) : r[col.key]; } };
  }
  // One value per line, de-duplicated (first occurrence order kept), arrays flattened, line
  // breaks inside a value collapsed so a record can never span two lines. Exposed on window
  // for the regression test harness.
  function copyValues(rows, get) {
    var seen = Object.create(null), out = [];
    rows.forEach(function (r) {
      var v = get(r);
      (Array.isArray(v) ? v : [v]).forEach(function (x) {
        if (x == null) return;
        var s = String(x).replace(/[\r\n]+/g, " ").trim();
        if (!s || seen[s]) return;
        seen[s] = true; out.push(s);
      });
    });
    return out.join("\n");
  }
  if (typeof window !== "undefined") window.__rfCopyValues = copyValues;

  // ---- Table component (search + facet + sort + pagination + export) ------
  function renderTable(mount, rows, columns, opts) {
    opts = opts || {};
    rows = rows || [];
    var state = { q: "", sortIdx: opts.sortIdx == null ? null : opts.sortIdx, asc: opts.asc !== false, page: 0, pageSize: opts.pageSize || 50, facets: {}, hidden: {}, hideNoise: false };
    var activeRow = -1;

    rows.forEach(function (r) {
      if (r.__s === undefined) {
        var parts = [];
        columns.forEach(function (c) {
          var v = c.get ? c.get(r) : r[c.key];
          if (Array.isArray(v)) v = v.join(" ");
          if (v != null) parts.push(String(v));
        });
        r.__s = parts.join("  ").toLowerCase();
      }
    });

    var facetValues = null;
    if (opts.facet) {
      var counts = {};
      rows.forEach(function (r) {
        (opts.facet.get(r) || []).forEach(function (v) { counts[v] = (counts[v] || 0) + 1; });
      });
      facetValues = Object.keys(counts).sort(function (a, b) { return counts[b] - counts[a]; }).slice(0, 24);
    }

    var toolbar = h("div", { class: "rf-toolbar" });
    var search = h("input", {
      class: "rf-search", type: "search", placeholder: opts.searchPlaceholder || "Search…",
      oninput: function () { state.q = this.value.trim().toLowerCase(); state.page = 0; update(); }
    });
    toolbar.appendChild(search);
    var resultCount = h("span", { class: "rf-result-count" });
    toolbar.appendChild(resultCount);
    toolbar.appendChild(h("div", { class: "rf-spacer" }));
    var pageSel = h("select", {
      onchange: function () { state.pageSize = +this.value; state.page = 0; update(); },
      title: "Rows per page"
    });
    [25, 50, 100, 250, 500].forEach(function (n) {
      var o = h("option", { value: n }, n + " / page");
      if (n === state.pageSize) o.selected = true;
      pageSel.appendChild(o);
    });
    toolbar.appendChild(pageSel);
    toolbar.appendChild(h("button", { class: "rf-btn", onclick: doExport }, "⭳ CSV"));
    var copySpec = copySpecFor(opts, columns);
    toolbar.appendChild(h("button", { class: "rf-btn", onclick: doCopy, title: "Copy the " + copySpec.label + " of the filtered rows, one per line (use CSV for every column)" }, "⧉ Copy " + copySpec.label));
    var colMenu = h("div", { class: "rf-col-menu", hidden: "" });
    columns.forEach(function (c, idx) {
      var cb = h("input", { type: "checkbox" });
      cb.checked = true;
      cb.addEventListener("change", function () { state.hidden[idx] = !cb.checked; applyCols(); });
      colMenu.appendChild(h("label", { class: "rf-col-opt" }, cb, document.createTextNode(" " + c.label)));
    });
    var colBtn = h("button", { class: "rf-btn", onclick: function () { colMenu.hidden = !colMenu.hidden; } }, "▦ Columns");
    toolbar.appendChild(h("div", { class: "rf-col-wrap" }, colBtn, colMenu));
    mount.appendChild(toolbar);

    var chipsBar = null;
    if (facetValues && facetValues.length > 1) {
      chipsBar = h("div", { class: "rf-chips", style: "margin-bottom:12px" });
      facetValues.forEach(function (v) {
        var chip = h("span", { class: "rf-chip", onclick: function () {
          if (state.facets[v]) delete state.facets[v]; else state.facets[v] = true;
          chip.classList.toggle("active");
          state.page = 0; update();
        } }, opts.facet.label ? opts.facet.label(v) : v);
        chipsBar.appendChild(chip);
      });
      mount.appendChild(chipsBar);
    }

    // Optional filter for low-value error responses (403/404/429/5xx …): everything is shown
    // by default — nothing valid is auto-suppressed — and the bar lets the analyst hide them,
    // reporting exactly how many and of which status. Interesting rows are never hidden.
    if (opts.noise) {
      var noiseRows = rows.filter(opts.noise.isNoise);
      if (noiseRows.length) {
        var breakdown = {};
        noiseRows.forEach(function (r) {
          var k = noiseStatusLabel(opts.noise.statusOf(r));
          breakdown[k] = (breakdown[k] || 0) + 1;
        });
        var noiseText = Object.keys(breakdown)
          .sort(function (a, b) { return breakdown[b] - breakdown[a]; })
          .slice(0, 6)
          .map(function (k) { return k + " ×" + fmtNum(breakdown[k]); })
          .join(" · ");
        var noiseBar = h("div", { class: "rf-noise-bar" });
        var relabelNoise = function () {
          clear(noiseBar);
          noiseBar.classList.toggle("open", !state.hideNoise);
          noiseBar.appendChild(h("span", { class: "rf-noise-caret" }, state.hideNoise ? "▸" : "▾"));
          if (state.hideNoise) {
            noiseBar.appendChild(h("span", {},
              h("b", {}, fmtNum(noiseRows.length) + " low-value response" + (noiseRows.length === 1 ? "" : "s")),
              " hidden (" + noiseText + ") — show"));
          } else {
            noiseBar.appendChild(h("span", {}, "Includes " + fmtNum(noiseRows.length) + " error response" + (noiseRows.length === 1 ? "" : "s") + " (" + noiseText + ") — hide them"));
          }
        };
        noiseBar.addEventListener("click", function () {
          state.hideNoise = !state.hideNoise; state.page = 0; relabelNoise(); update();
        });
        relabelNoise();
        mount.appendChild(noiseBar);
      }
    }

    // Progressive disclosure of low-priority fields: when a table declares detailColumns,
    // each row gets a trailing expander that reveals those fields in a detail panel, so the
    // default view stays scannable (objective 4/5). Appended AFTER the real columns so the
    // sort/hide/facet index math over `columns` is untouched.
    var detailCols = opts.detailColumns || null;
    var hasDetail = !!(detailCols && detailCols.length);

    var tableWrap = h("div", { class: "rf-table-wrap" });
    var table = h("table", { class: "rf-table" });
    var thead = h("thead");
    var headRow = h("tr");
    var resizing = false;
    columns.forEach(function (c, idx) {
      var th = h("th", { onclick: function () {
        if (resizing) { resizing = false; return; }  // a resize drag isn't a sort click
        if (state.sortIdx === idx) state.asc = !state.asc; else { state.sortIdx = idx; state.asc = true; }
        update();
      } }, c.label);
      // Column resize handle (item 13): drag the right edge to widen/narrow the column.
      var grip = h("span", { class: "rf-col-resize", title: "Drag to resize column" });
      grip.addEventListener("click", function (e) { e.stopPropagation(); });
      grip.addEventListener("mousedown", function (e) {
        e.preventDefault(); e.stopPropagation();
        resizing = true;
        var startX = e.pageX, startW = th.offsetWidth;
        function move(ev) {
          var w = Math.max(48, startW + (ev.pageX - startX));
          th.style.width = w + "px"; th.style.minWidth = w + "px";
        }
        function up() {
          document.removeEventListener("mousemove", move);
          document.removeEventListener("mouseup", up);
        }
        document.addEventListener("mousemove", move);
        document.addEventListener("mouseup", up);
      });
      th.appendChild(grip);
      c._th = th;
      c._grip = grip;
      headRow.appendChild(th);
    });
    if (hasDetail) headRow.appendChild(h("th", { class: "rf-exp-th", "aria-label": "Details" }));
    thead.appendChild(headRow);
    table.appendChild(thead);
    var tbody = h("tbody");
    table.appendChild(tbody);
    tableWrap.appendChild(table);
    mount.appendChild(tableWrap);

    // Keyboard navigation: focus the table and move a highlighted row with Up/Down arrows.
    table.tabIndex = 0;
    table.addEventListener("keydown", function (e) {
      var trs = Array.prototype.filter.call(tbody.children, function (row) {
        return !row.classList.contains("rf-detail-row");
      });
      if (!trs.length) return;
      if (e.key === "ArrowDown") activeRow = Math.min(trs.length - 1, activeRow + 1);
      else if (e.key === "ArrowUp") activeRow = Math.max(0, activeRow - 1);
      else return;
      e.preventDefault();
      for (var i = 0; i < trs.length; i++) trs[i].classList.toggle("rf-row-active", i === activeRow);
      if (trs[activeRow]) trs[activeRow].scrollIntoView({ block: "nearest" });
    });

    var pager = h("div", { class: "rf-pager" });
    mount.appendChild(pager);

    var filtered = rows;

    function computeFiltered() {
      var activeFacets = Object.keys(state.facets);
      filtered = rows.filter(function (r) {
        if (opts.noise && state.hideNoise && opts.noise.isNoise(r)) return false;
        if (state.q && r.__s.indexOf(state.q) === -1) return false;
        if (activeFacets.length && opts.facet) {
          var vals = opts.facet.get(r) || [];
          var hit = activeFacets.some(function (f) { return vals.indexOf(f) !== -1; });
          if (!hit) return false;
        }
        return true;
      });
      if (state.sortIdx != null) {
        var col = columns[state.sortIdx];
        var dir = state.asc ? 1 : -1;
        filtered = filtered.slice().sort(function (a, b) {
          var av = col.sort ? col.sort(a) : (col.get ? col.get(a) : a[col.key]);
          var bv = col.sort ? col.sort(b) : (col.get ? col.get(b) : b[col.key]);
          if (Array.isArray(av)) av = av.join(",");
          if (Array.isArray(bv)) bv = bv.join(",");
          if (col.num) { av = +av || 0; bv = +bv || 0; return (av - bv) * dir; }
          return String(av == null ? "" : av).localeCompare(String(bv == null ? "" : bv), undefined, { numeric: true }) * dir;
        });
      }
    }

    // The expanded detail: the low-priority fields as a label/value list, reusing each
    // detail column's own get/cell so formatting matches the rest of the report.
    function detailPanel(r) {
      var dl = h("div", { class: "rf-detail-dl" });
      detailCols.forEach(function (c) {
        var v = c.get ? c.get(r) : r[c.key];
        var content = c.cell ? c.cell(v, r) : textCell(v);
        var dd = h("dd", {});
        if (typeof content === "object") {
          dd.appendChild(content);
        } else {
          dd.textContent = (content == null || content === "") ? "—" : String(content);
        }
        dl.appendChild(h("dt", {}, c.label));
        dl.appendChild(dd);
      });
      return dl;
    }

    function renderBody() {
      clear(tbody);
      activeRow = -1;
      var start = state.page * state.pageSize;
      var slice = filtered.slice(start, start + state.pageSize);
      slice.forEach(function (r) {
        var tr = h("tr");
        columns.forEach(function (c, cidx) {
          var td = h("td");
          if (c.wrap) td.className = "rf-cell-wrap";
          if (state.hidden[cidx]) td.style.display = "none";
          var v = c.get ? c.get(r) : r[c.key];
          var content = c.cell ? c.cell(v, r) : textCell(v);
          if (typeof content === "object") td.appendChild(content); else td.textContent = String(content);
          tr.appendChild(td);
        });
        if (hasDetail) {
          var caret = h("span", { class: "rf-exp-caret" }, "▸");
          var expTd = h("td", { class: "rf-exp-cell" }, caret);
          var detailTr = h("tr", { class: "rf-detail-row", hidden: "" });
          var detailTd = h("td", { colspan: columns.length + 1 });
          detailTd.appendChild(detailPanel(r));
          detailTr.appendChild(detailTd);
          var toggle = function () {
            var open = detailTr.hidden;
            detailTr.hidden = !open;
            caret.textContent = open ? "▾" : "▸";
            tr.classList.toggle("rf-row-open", open);
          };
          expTd.addEventListener("click", function (e) { e.stopPropagation(); toggle(); });
          // Clicking a link/button inside the row acts on that control, not the expander.
          tr.addEventListener("click", function (e) {
            if (e.target.closest && e.target.closest("a, button")) return;
            toggle();
          });
          tr.classList.add("rf-row-expandable");
          tr.appendChild(expTd);
          tbody.appendChild(tr);
          tbody.appendChild(detailTr);
        } else {
          tbody.appendChild(tr);
        }
      });
      columns.forEach(function (c, idx) {
        clear(c._th);
        c._th.appendChild(document.createTextNode(c.label));
        if (state.sortIdx === idx) c._th.appendChild(h("span", { class: "rf-sort-ind" }, state.asc ? "▲" : "▼"));
        if (c._grip) c._th.appendChild(c._grip);  // preserve the resize handle across re-render
      });
    }

    function renderPager() {
      clear(pager);
      var total = filtered.length;
      var pages = Math.max(1, Math.ceil(total / state.pageSize));
      if (state.page >= pages) state.page = pages - 1;
      var start = total ? state.page * state.pageSize + 1 : 0;
      var end = Math.min(total, (state.page + 1) * state.pageSize);
      resultCount.textContent = fmtNum(total) + " row" + (total === 1 ? "" : "s");
      if (total <= state.pageSize) return;
      pager.appendChild(h("span", {}, "Showing " + fmtNum(start) + "–" + fmtNum(end) + " of " + fmtNum(total)));
      pager.appendChild(h("button", { class: "rf-btn", disabled: state.page === 0 ? "" : null, onclick: function () { state.page = 0; update(); } }, "«"));
      pager.appendChild(h("button", { class: "rf-btn", disabled: state.page === 0 ? "" : null, onclick: function () { state.page--; update(); } }, "‹"));
      pager.appendChild(h("span", {}, "Page " + (state.page + 1) + " / " + pages));
      pager.appendChild(h("button", { class: "rf-btn", disabled: state.page >= pages - 1 ? "" : null, onclick: function () { state.page++; update(); } }, "›"));
      pager.appendChild(h("button", { class: "rf-btn", disabled: state.page >= pages - 1 ? "" : null, onclick: function () { state.page = pages - 1; update(); } }, "»"));
    }

    function update() { computeFiltered(); renderBody(); renderPager(); }

    function doExport() {
      computeFiltered();
      var head = columns.map(function (c) { return csv(c.label); }).join(",");
      var lines = filtered.map(function (r) {
        return columns.map(function (c) {
          var v = c.get ? c.get(r) : r[c.key];
          if (Array.isArray(v)) v = v.join("|");
          return csv(v == null ? "" : String(v));
        }).join(",");
      });
      download((opts.exportName || "export") + ".csv", head + "\n" + lines.join("\n"));
    }

    function doCopy() {
      computeFiltered();
      copyToClipboard(copyValues(filtered, copySpec.get), this);
    }

    function applyCols() {
      columns.forEach(function (c, idx) { if (c._th) c._th.style.display = state.hidden[idx] ? "none" : ""; });
      renderBody();
    }

    update();
  }

  function csv(s) {
    s = String(s);
    return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  }
  function download(name, text) {
    var blob = new Blob([text], { type: "text/csv;charset=utf-8" });
    var a = h("a", { href: URL.createObjectURL(blob), download: name });
    document.body.appendChild(a); a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 0);
  }

  // ---- View helpers -------------------------------------------------------
  function sectionHead(title, subtitle) {
    return h("div", { class: "rf-section-head" },
      h("h1", {}, title),
      subtitle ? h("p", {}, subtitle) : null);
  }
  function emptyState(msg) { return h("div", { class: "rf-empty" }, msg); }
  function panel(title, body) {
    var p = h("div", { class: "rf-panel" }, h("h3", {}, title));
    if (body) p.appendChild(body);
    return p;
  }
  function ext(path) {
    var base = String(path || "").split("?")[0].split("#")[0].split("/").pop();
    return base.indexOf(".") !== -1 ? base.split(".").pop().toLowerCase() : "";
  }

  // ---- Column definitions per section -------------------------------------
  var COLUMNS = {
    subdomains: [
      { label: "Subdomain", key: "name", wrap: true, cell: function (v) { return h("span", { class: "mono" }, String(v)); } },
      { label: "Sources", key: "source_plugins", cell: tagsCell },
      { label: "Tags", key: "tags", cell: tagsCell }
    ],
    dns: [
      { label: "Subdomain", key: "subdomain", wrap: true, cell: function (v) { return h("span", { class: "mono" }, String(v)); } },
      { label: "Type", key: "record_type" },
      { label: "Value", key: "value", wrap: true, cell: function (v) { return h("span", { class: "mono" }, String(v)); } },
      { label: "TTL", key: "ttl", num: true }
    ],
    ips: [
      { label: "IP Address", key: "address", cell: function (v) { return h("span", { class: "mono" }, String(v)); } },
      { label: "ASN", key: "asn" },
      { label: "Organization", key: "asn_org", wrap: true },
      { label: "Hosting", key: "hosting_provider" },
      { label: "Cloud", key: "cloud_provider" },
      { label: "CDN", get: function (r) { return r.is_cdn ? "yes" : ""; } }
    ],
    hosts: [
      { label: "URL", key: "url", wrap: true, cell: linkCell },
      { label: "Status", key: "status_code", num: true, cell: statusCell },
      { label: "Title", key: "title", wrap: true },
      { label: "IP", key: "ip_address", cell: function (v) { return h("span", { class: "mono" }, String(v || "")); } },
      { label: "Time (ms)", key: "response_time_ms", num: true, get: function (r) { return r.response_time_ms == null ? "" : Math.round(r.response_time_ms); } },
      { label: "Methods", key: "methods", cell: tagsCell }
    ],
    ports: [
      { label: "IP Address", key: "ip_address", cell: function (v) { return h("span", { class: "mono" }, String(v)); } },
      { label: "Port", key: "port_number", num: true },
      { label: "Protocol", key: "protocol" },
      { label: "State", key: "state" },
      { label: "Source", key: "source_plugin", cell: function (v) { return h("span", { class: "rf-tag" }, String(v)); } }
    ],
    services: [
      { label: "Endpoint", get: function (r) { return r.ip_address + ":" + r.port_number; }, cell: function (v) { return h("span", { class: "mono" }, String(v)); } },
      { label: "Service", key: "service_name" },
      { label: "Product", key: "product" },
      { label: "Version", key: "version" },
      { label: "Banner", key: "banner", wrap: true }
    ],
    technologies: [
      { label: "Technology", key: "name" },
      { label: "Category", key: "category" },
      { label: "Version", get: function (r) { return (r.versions || []).join(", "); } },
      { label: "Confidence", key: "confidence", num: true, sort: function (r) { return r.confidence; },
        cell: function (v, r) { return h("span", { class: "rf-conf " + r.confidence_label }, r.confidence_label + " " + r.confidence); } },
      { label: "Detected By", key: "detected_by", cell: function (v, r) { return tagsCell(r.detected_by || r.sources); } },
      { label: "Hosts", key: "host_count", num: true },
      { label: "Sources", key: "sources", cell: tagsCell }
    ],
    waf: [
      { label: "Host", key: "host_url", wrap: true, cell: linkCell },
      { label: "Detected", get: function (r) { return r.detected ? "yes" : "no"; },
        cell: function (v) { return h("span", { class: "rf-tag " + (v === "yes" ? "ok" : "") }, v); } },
      { label: "WAF / Name", key: "name" }
    ],
    directories: [
      { label: "URL", key: "url", wrap: true, cell: linkCell },
      { label: "Status", key: "status_code", num: true, cell: statusCell },
      { label: "Length", key: "content_length", num: true, get: function (r) { return r.content_length == null ? "" : r.content_length; } },
      { label: "Type", get: function (r) { return ext(r.url); } },
      { label: "Source", key: "source_plugin", cell: function (v) { return h("span", { class: "rf-tag" }, String(v)); } }
    ],
    // Default columns kept scannable (objective 5); Content-Type / Technology / Host /
    // Response Time / Redirect / Categories / Sources live in the row-expansion detail
    // (see TABLE_OPTS.urls.detailColumns).
    urls: [
      { label: "URL", key: "raw_url", wrap: true, cell: linkCell },
      { label: "Status", key: "status_code", num: true, cell: statusCell },
      { label: "Title", key: "title", wrap: true },
      { label: "Interesting", sort: function (r) { return urlIsInteresting(r.raw_url, r.categories) ? 1 : 0; },
        get: function (r) { return urlIsInteresting(r.raw_url, r.categories) ? "interesting" : ""; },
        cell: function (v, r) { return urlIsInteresting(r.raw_url, r.categories) ? h("span", { class: "rf-tag miss" }, "Interesting") : document.createTextNode(""); } },
      { label: "Length", key: "content_length", num: true, get: function (r) { return r.content_length == null ? "" : r.content_length; } }
    ],
    javascript_files: [
      { label: "File", key: "filename", cell: function (v) { return h("span", { class: "mono" }, String(v || "")); } },
      { label: "URL", key: "url", wrap: true, cell: linkCell },
      { label: "Status", key: "status_code", num: true, cell: statusCell },
      { label: "Type", key: "content_type" },
      { label: "Size", key: "size", num: true, get: function (r) { return r.size == null ? "" : r.size; } },
      { label: "Technology", key: "technology" },
      { label: "Endpoints", key: "endpoint_count", num: true },
      { label: "Secrets", key: "secret_count", num: true }
    ],
    javascript_endpoints: [
      { label: "Category", key: "category", cell: function (v) { return h("span", { class: "rf-tag" }, String(v)); } },
      { label: "Endpoint", key: "endpoint", wrap: true, cell: function (v) { return h("span", { class: "mono" }, String(v)); } },
      { label: "Source File", key: "source_url", wrap: true, cell: linkCell }
    ],
    // Default columns per objective 4; Confidence / Params / per-source provenance move to
    // the row-expansion detail (see TABLE_OPTS.api_inventory.detailColumns).
    api_inventory: [
      { label: "Method", key: "method", cell: function (v) { return h("span", { class: "rf-tag" }, String(v || "GET")); } },
      { label: "Endpoint", key: "endpoint", wrap: true, cell: function (v) { return h("span", { class: "mono" }, String(v)); } },
      { label: "Category", key: "type" },
      { label: "Status", key: "status_code", num: true, cell: statusCell },
      { label: "Liveness", key: "liveness", cell: livenessCell },
      { label: "Authentication", key: "auth", cell: function (v) { return v === "auth" ? h("span", { class: "rf-tag miss" }, "Auth required") : h("span", { class: "rf-muted" }, "Unknown"); } },
      { label: "Found In", key: "source" }
    ],
    osint: [
      { label: "Type", key: "kind", cell: function (v) { return h("span", { class: "rf-tag" }, String(v)); } },
      { label: "Value", key: "value", wrap: true, cell: function (v) { return /^https?:/.test(String(v)) ? linkCell(v) : h("span", { class: "mono" }, String(v)); } },
      { label: "Handle", key: "handle" },
      { label: "Source", key: "source", wrap: true, cell: linkCell }
    ],
    findings: [
      { label: "Severity", key: "severity", cell: function (v) { return severityCell(v); }, sort: function (r) { return sevRank(r.severity); } },
      { label: "Type", key: "finding_type", cell: function (v) { return h("span", { class: "rf-tag" }, String(v)); } },
      { label: "Evidence", key: "evidence", wrap: true, cell: function (v, r) { return r.url ? linkCell(v) : h("span", { class: "mono" }, String(v)); } },
      { label: "Note", key: "note", wrap: true },
      { label: "Validation", key: "validation_reason", wrap: true },
      { label: "Source", key: "source_plugin" }
    ],
    finding_candidates: [
      { label: "Type", key: "finding_type", cell: function (v) { return h("span", { class: "rf-tag" }, String(v)); } },
      { label: "URL", key: "evidence", wrap: true, cell: function (v, r) { return r.url ? linkCell(r.url) : h("span", { class: "mono" }, String(v)); } },
      { label: "HTTP", key: "status_code", cell: function (v) { return statusCell(v); } },
      { label: "Why not confirmed", key: "validation_reason", wrap: true },
      { label: "Source", key: "source_plugin" }
    ],
    whois: [
      { label: "Domain", key: "domain", cell: function (v) { return h("span", { class: "mono" }, String(v)); } },
      { label: "Registrar", key: "registrar", wrap: true },
      { label: "Created", key: "created_date" },
      { label: "Expires", key: "expiry_date" },
      { label: "Name Servers", key: "name_servers", cell: tagsCell }
    ],
    plugin_runs: [
      { label: "Plugin", key: "plugin_name", cell: function (v) { return h("span", { class: "mono" }, String(v)); } },
      { label: "Stage", key: "stage" },
      { label: "Status", key: "status", cell: function (v) {
        var cls = v === "success" ? "ok" : (v === "skipped" ? "" : "miss");
        return h("span", { class: "rf-tag " + cls }, String(v)); } },
      { label: "Duration", key: "duration_seconds", num: true, get: function (r) { return r.duration_seconds == null ? "" : r.duration_seconds.toFixed(1) + "s"; }, sort: function (r) { return r.duration_seconds || 0; } },
      { label: "Items", key: "output_lines", num: true },
      { label: "Retries", key: "retries", num: true },
      { label: "Note", key: "error_message", wrap: true }
    ]
  };

  var TABLE_OPTS = {
    urls: { pageSize: 100, exportName: "urls", searchPlaceholder: "Search URLs…",
      facet: { get: function (r) { return [statusClass(r.status_code)].concat(r.categories || []); } },
      detailColumns: [
        { label: "Content-Type", key: "content_type" },
        { label: "Technology", key: "technologies", cell: tagsCell },
        { label: "Host", key: "host" },
        { label: "Response Time", key: "response_time_ms", get: function (r) { return r.response_time_ms == null ? "—" : Math.round(r.response_time_ms) + " ms"; } },
        { label: "Redirect", key: "redirect_location", wrap: true, cell: function (v) { return v ? linkCell(v) : document.createTextNode("—"); } },
        { label: "Categories", key: "categories", cell: tagsCell },
        { label: "Sources", key: "source_plugins", cell: tagsCell }
      ],
      noise: { isNoise: function (r) { return isNoiseStatus(r.status_code) && !urlIsInteresting(r.raw_url, r.categories); },
        statusOf: function (r) { return r.status_code; } } },
    directories: { pageSize: 100, exportName: "directories", searchPlaceholder: "Search directories…",
      facet: { get: function (r) { return [statusClass(r.status_code), ext(r.url) || "other"]; } },
      noise: { isNoise: function (r) { return isNoiseStatus(r.status_code) && !urlIsInteresting(r.url, null); },
        statusOf: function (r) { return r.status_code; } } },
    subdomains: { exportName: "subdomains", searchPlaceholder: "Search subdomains…" },
    technologies: { exportName: "technologies", searchPlaceholder: "Search technologies…", sortIdx: 3, asc: false,
      facet: { get: function (r) { return r.category ? [r.category] : []; } } },
    findings: { exportName: "findings", searchPlaceholder: "Search findings…", sortIdx: 0, asc: true,
      facet: { get: function (r) { return r.severity ? [r.severity] : []; }, label: function (v) { return SEV_LABEL[v] || v; } } },
    hosts: { exportName: "live_hosts", searchPlaceholder: "Search hosts…" },
    ports: { exportName: "ports", searchPlaceholder: "Search ports…", sortIdx: 1, asc: true,
      facet: { get: function (r) { return [String(r.port_number)]; } } },
    dns: { exportName: "dns_records", searchPlaceholder: "Search DNS records…",
      facet: { get: function (r) { return [r.record_type]; } } },
    javascript_files: { exportName: "javascript_files", searchPlaceholder: "Search JS files…",
      facet: { get: function (r) { return r.technology ? [r.technology] : []; } } },
    javascript_endpoints: { exportName: "js_endpoints", searchPlaceholder: "Search endpoints…",
      facet: { get: function (r) { return [r.category]; } } },
    api_inventory: { exportName: "api_inventory", searchPlaceholder: "Search API endpoints…",
      facet: { get: function (r) { return [r.liveness || "unknown", r.type]; } },
      detailColumns: [
        { label: "Confidence", key: "confidence", get: function (r) { return (r.confidence == null ? "—" : r.confidence + "%"); } },
        { label: "Parameters", key: "params", cell: tagsCell },
        { label: "Discovered By", key: "sources", cell: tagsCell }
      ] },
    osint: { exportName: "osint", searchPlaceholder: "Search OSINT…",
      facet: { get: function (r) { return [r.kind]; } } },
    plugin_runs: { exportName: "plugin_runs", searchPlaceholder: "Search plugins…", sortIdx: 3, asc: false }
  };

  // Confirmed informational observations share the findings layout.
  COLUMNS.observations = COLUMNS.findings;
  TABLE_OPTS.observations = { exportName: "observations", searchPlaceholder: "Search observations…",
    facet: { get: function (r) { return r.finding_type ? [r.finding_type] : []; } } };
  TABLE_OPTS.finding_candidates = { exportName: "finding_candidates", searchPlaceholder: "Search candidates…",
    facet: { get: function (r) { return r.finding_type ? [r.finding_type] : []; } } };

  // ---- Section renderers --------------------------------------------------
  function tableView(mount, key, title, subtitle, emptyText) {
    mount.appendChild(sectionHead(title, subtitle));
    var body = h("div", {});
    mount.appendChild(body);
    loadSection(key).then(function (rows) {
      if (!rows || !rows.length) { body.appendChild(emptyState(emptyText || ("No " + title.toLowerCase() + " were discovered in this scan."))); return; }
      renderTable(body, rows, COLUMNS[key], TABLE_OPTS[key] || { exportName: key });
    });
  }

  function urlListView(mount, title, categories, subtitle) {
    mount.appendChild(sectionHead(title, subtitle));
    var body = h("div", {});
    mount.appendChild(body);
    loadSection("classified_urls").then(function (map) {
      map = map || {};
      var set = {};
      categories.forEach(function (c) { (map[c] || []).forEach(function (u) { set[u] = true; }); });
      var urls = Object.keys(set).sort();
      if (!urls.length) { body.appendChild(emptyState("No " + title.toLowerCase() + " were identified.")); return; }
      var rows = urls.map(function (u) { return { url: u }; });
      renderTable(body, rows, [{ label: "URL", key: "url", wrap: true, cell: linkCell }],
        { pageSize: 100, exportName: title.toLowerCase().replace(/\s+/g, "_"), searchPlaceholder: "Search…" });
    });
  }

  function findingsView(mount, title, types, subtitle) {
    mount.appendChild(sectionHead(title, subtitle));
    var body = h("div", {});
    mount.appendChild(body);
    // Security-relevant findings plus confirmed informational observations of these types
    // (a normal robots.txt is an INFO observation, still listed here — just never scored).
    Promise.all([loadSection("findings"), loadSection("observations")]).then(function (res) {
      var rows = (res[0] || []).concat(res[1] || []);
      var filtered = rows.filter(function (r) { return types.indexOf(r.finding_type) !== -1; });
      if (!filtered.length) { body.appendChild(emptyState("No validated " + title.toLowerCase() + ".")); return; }
      renderTable(body, filtered, COLUMNS.findings, { exportName: title.toLowerCase().replace(/\s+/g, "_"), copy: COPY_FIELDS.findings });
    });
  }

  function galleryView(mount) {
    mount.appendChild(sectionHead("Screenshots", "Rendered captures of live hosts. Images are referenced by path, never embedded — click to enlarge."));
    var body = h("div", {});
    mount.appendChild(body);
    loadSection("screenshots").then(function (shots) {
      if (!shots || !shots.length) { body.appendChild(emptyState("No screenshots were captured (gowitness not installed or no live hosts).")); return; }
      var grid = h("div", { class: "rf-gallery" });
      shots.forEach(function (s) {
        var img = h("img", { class: "rf-shot-img", loading: "lazy", src: s.report_relative_path || "", alt: s.host_url || "" });
        img.addEventListener("error", function () { img.style.display = "none"; });
        var card = h("div", { class: "rf-shot", onclick: function () { openLightbox(s.report_relative_path, s.host_url); } },
          img,
          h("div", { class: "rf-shot-meta" },
            h("div", { class: "rf-shot-host mono", title: s.host_url }, s.host_url || ""),
            h("div", { class: "rf-shot-sub" }, "status: " + (s.status || "—"))));
        grid.appendChild(card);
      });
      body.appendChild(grid);
    });
  }

  function scoreTone(score) {
    score = score || 0;
    if (score >= 75) return "crit";
    if (score >= 50) return "warn";
    if (score >= 25) return "accent";
    return "";
  }
  function scoreGauge(title, score, label, tone) {
    var pct = Math.max(0, Math.min(100, score || 0));
    return h("div", { class: "rf-score " + (tone || "") },
      h("div", { class: "rf-score-head" },
        h("span", { class: "rf-score-title" }, title),
        h("span", { class: "rf-score-label" }, label || "")),
      h("div", { class: "rf-score-val" }, String(pct), h("span", { class: "rf-score-max" }, " / 100")),
      h("div", { class: "rf-score-track" }, h("div", { class: "rf-score-fill", style: "width:" + pct + "%" })));
  }

  function statCards(defs) {
    var grid = h("div", { class: "rf-cards" });
    defs.forEach(function (d) {
      var card = h("div", { class: "rf-card" + (d.tone ? " " + d.tone : ""), onclick: d.nav ? function () { location.hash = d.nav; } : null },
        h("div", { class: "rf-card-val" }, fmtNum(d.value)),
        h("div", { class: "rf-card-label" }, d.label));
      grid.appendChild(card);
    });
    return grid;
  }

  // ---- Risk-first renderers -----------------------------------------------
  function recList(recs, limit) {
    recs = recs || [];
    if (!recs.length) return h("div", { class: "rf-chart-empty" }, "No action items — no notable exposures were surfaced.");
    var wrap = h("div", { class: "rf-recs" });
    (limit ? recs.slice(0, limit) : recs).forEach(function (r) {
      wrap.appendChild(h("a", { class: "rf-rec " + sevClass(r.severity), href: r.nav || "#" },
        h("span", { class: "rf-sev-chip " + sevClass(r.severity) }, SEV_LABEL[r.severity] || r.severity),
        h("div", {},
          h("div", { class: "rf-rec-title" }, r.title + (r.count ? " (" + fmtNum(r.count) + ")" : "")),
          h("div", { class: "rf-rec-detail" }, r.detail || ""))));
    });
    return wrap;
  }

  function riskKpis(counts) {
    counts = counts || {};
    var row = h("div", { class: "rf-sev-row" });
    SEV_ORDER.forEach(function (s) {
      var n = counts[s] || 0;
      row.appendChild(h("div", { class: "rf-sev-card " + sevClass(s) + (n ? "" : " zero"), onclick: function () { location.hash = "#risk"; } },
        h("div", { class: "rf-sev-count" }, fmtNum(n)),
        h("div", { class: "rf-sev-name" }, SEV_LABEL[s])));
    });
    return row;
  }

  function riskHero(risk) {
    risk = risk || {};
    var counts = risk.counts || {};
    var worst = "info";
    for (var i = 0; i < SEV_ORDER.length; i++) { if (counts[SEV_ORDER[i]]) { worst = SEV_ORDER[i]; break; } }
    var act = risk.actionable || 0;
    var hero = h("div", { class: "rf-hero " + sevClass(worst) },
      h("div", { class: "rf-hero-head" },
        h("div", { class: "rf-hero-title" },
          h("span", { class: "rf-hero-dot " + sevClass(worst) }),
          h("span", {}, "Risk posture "),
          h("b", { class: "rf-hero-posture " + sevClass(worst) }, risk.posture || "Clean")),
        h("div", { class: "rf-hero-sub" }, fmtNum(act) + " actionable finding" + (act === 1 ? "" : "s") + " · risk score " + (risk.score || 0) + "/100")),
      riskKpis(counts));
    return hero;
  }

  function riskDimensions(rd) {
    rd = rd || {};
    var dims = rd.dimensions || [];
    if (!dims.length) return null;
    var COLORS = { Critical: "#e5484d", High: "#f76808", Medium: "#e2a336", Low: "#46a758", None: "#8b8d98" };
    var wrap = h("div", {});
    dims.forEach(function (d) {
      var c = COLORS[d.level] || COLORS.None;
      wrap.appendChild(h("div", { style: "margin:8px 0" },
        h("div", { style: "display:flex;justify-content:space-between;font-size:13px;margin-bottom:3px" },
          h("span", {}, d.name + (d.count ? " (" + fmtNum(d.count) + ")" : "")),
          h("span", { style: "color:" + c }, (d.level || "None") + " · " + (d.score || 0) + "/100")),
        h("div", { style: "height:8px;border-radius:4px;background:rgba(128,128,128,0.15);overflow:hidden" },
          h("div", { style: "height:100%;width:" + (d.score || 0) + "%;background:" + c }))));
    });
    return panel("Exposure by Dimension — " + (rd.posture || "Minimal") + " (" + (rd.exposure_score || 0) + "/100)", wrap);
  }

  function riskPreview(items, limit) {
    items = items || [];
    if (!items.length) return h("div", { class: "rf-chart-empty" }, "No prioritized risks.");
    var wrap = h("div", { class: "rf-risklist" });
    items.slice(0, limit || 8).forEach(function (it) {
      wrap.appendChild(h("div", { class: "rf-risk-item " + sevClass(it.severity) },
        severityCell(it.severity),
        h("span", { class: "rf-risk-title" }, it.title),
        h("span", { class: "rf-risk-ev mono" }, it.evidence || "")));
    });
    return wrap;
  }

  function dashboardView(mount) {
    var scan = META.scan || {};
    var discovered = (STATS.subdomains || 0) + (STATS.urls || 0) + (STATS.live_hosts || 0);
    var rate = scan.duration_seconds ? (discovered / (scan.duration_seconds / 60)) : null;
    mount.appendChild(sectionHead("Dashboard", "Attack-surface overview for " + (scan.target || "target") + "."));

    // Risk-first: lead with posture + severity KPIs + prioritized next steps, then volume.
    mount.appendChild(riskHero(AGG.risk));
    var riskGrid = h("div", { class: "rf-grid" });
    riskGrid.appendChild(panel("Recommended Next Steps", recList(AGG.recommendations, 6)));
    riskGrid.appendChild(panel("Top Risks", riskPreview((AGG.risk || {}).items, 8)));
    mount.appendChild(riskGrid);

    var surface = AGG.attack_surface_score || {};
    var recon = AGG.recon_score || {};
    mount.appendChild(h("div", { class: "rf-scores" },
      scoreGauge("Attack Surface", surface.score, surface.label || "—", scoreTone(surface.score)),
      scoreGauge("Recon Coverage", recon.score, "Grade " + (recon.grade || "—"), "accent")));

    mount.appendChild(statCards([
      { label: "Subdomains", value: STATS.subdomains, nav: "#subdomains" },
      { label: "Live Hosts", value: STATS.live_hosts, nav: "#hosts", tone: "accent" },
      { label: "Open Ports", value: STATS.open_ports, nav: "#ports" },
      { label: "URLs", value: STATS.urls, nav: "#urls" },
      { label: "Directories", value: STATS.directories, nav: "#directories" },
      { label: "JS Files", value: STATS.javascript_files, nav: "#javascript_files" },
      { label: "Technologies", value: STATS.technologies, nav: "#technologies" },
      { label: "API Endpoints", value: STATS.api_endpoints, nav: "#api" },
      { label: "Screenshots", value: STATS.screenshots, nav: "#screenshots" },
      { label: "Cloud Assets", value: STATS.cloud_assets, nav: "#cloud" },
      { label: "Findings", value: STATS.interesting_findings, nav: "#findings", tone: STATS.interesting_findings ? "warn" : "" },
      { label: "Secrets", value: STATS.secrets, nav: "#secrets", tone: STATS.secrets ? "crit" : "" },
      { label: "Takeover Leads", value: STATS.takeover_candidates, nav: "#takeover", tone: STATS.takeover_candidates ? "crit" : "" }
    ]));

    var grid1 = h("div", { class: "rf-grid" });
    grid1.appendChild(panel("Live Host Status", donut(AGG.status_histogram, function (s) { return STATUS_COLORS[s.label] || "var(--text-muted)"; })));
    grid1.appendChild(panel("URL Status Codes", donut(AGG.url_status_histogram, function (s) { return STATUS_COLORS[s.label] || "var(--text-muted)"; })));
    mount.appendChild(grid1);

    var grid2 = h("div", { class: "rf-grid thirds" });
    grid2.appendChild(panel("Top Technologies", barList(AGG.top_technologies)));
    grid2.appendChild(panel("URL Categories", barList(AGG.url_categories)));
    grid2.appendChild(panel("Top Open Ports", barList(AGG.top_ports)));
    grid2.appendChild(panel("Top Content Types", barList(AGG.top_content_types)));
    grid2.appendChild(panel("Top File Extensions", barList(AGG.top_extensions)));
    grid2.appendChild(panel("Findings by Type", barList(AGG.finding_types)));
    grid2.appendChild(panel("URL Response Times", barList(AGG.response_time_distribution)));
    grid2.appendChild(panel("Top Servers", barList(AGG.top_servers)));
    grid2.appendChild(panel("Services", barList(AGG.service_distribution)));
    grid2.appendChild(panel("CMS Platforms", barList((AGG.cms && AGG.cms.breakdown) || [])));
    mount.appendChild(grid2);

    var grid3 = h("div", { class: "rf-grid thirds" });
    // Security posture
    var sec = AGG.security_summary || {};
    var secBody = (sec.missing && sec.missing.length)
      ? barList(sec.missing, { colors: ["var(--warn)"] })
      : h("div", { class: "rf-chart-empty" }, sec.hosts_analyzed ? "All key headers present." : "No header data.");
    grid3.appendChild(panel("Hosts Missing Security Headers", secBody));
    // Email security
    var email = (AGG.email_security && AGG.email_security.checks) || [];
    var emailBody = h("div", {});
    email.forEach(function (c) {
      emailBody.appendChild(h("div", { class: "rf-check-row" },
        h("span", { class: "rf-check-badge " + (c.present ? "present" : "absent") }, c.present ? "✓" : "✕"),
        h("span", { class: "rf-check-name" }, c.name),
        h("span", { class: "rf-check-val" }, c.present ? (c.records[0] || "present") : "not found")));
    });
    grid3.appendChild(panel("Email Security", email.length ? emailBody : h("div", { class: "rf-chart-empty" }, "No DNS data.")));
    // Performance
    var perfBody = h("div", { class: "rf-dl" },
      h("dt", {}, "Scan duration"), h("dd", {}, fmtDuration(scan.duration_seconds)),
      h("dt", {}, "Discovery rate"), h("dd", {}, rate ? Math.round(rate).toLocaleString() + " / min" : "—"),
      h("dt", {}, "Plugins run"), h("dd", {}, fmtNum(STATS.plugin_runs)),
      h("dt", {}, "Status"), h("dd", {}, scan.status || "—"));
    grid3.appendChild(panel("Scan Performance", perfBody));
    mount.appendChild(grid3);
  }

  function riskView(mount) {
    mount.appendChild(sectionHead("Risk Overview", "Every recon exposure ranked by triage severity — the potential impact if confirmed. These are leads, not verdicts: ReconMatrix never validates or exploits anything it surfaces."));
    var risk = AGG.risk || {};
    mount.appendChild(riskHero(risk));
    var rd = riskDimensions(AGG.risk_dimensions);
    if (rd) mount.appendChild(rd);
    var recs = AGG.recommendations || [];
    if (recs.length) mount.appendChild(panel("Recommended Next Steps", recList(recs)));
    var items = risk.items || [];
    if (!items.length) { mount.appendChild(emptyState("No exposures were surfaced — there is nothing to prioritize.")); return; }
    var total = risk.total || items.length;
    var box = h("div", {});
    if (total > items.length) {
      box.appendChild(h("p", { class: "rf-check-val", style: "margin:0 0 10px" },
        "Showing the top " + items.length + " of " + fmtNum(total) + " exposures by severity. See Findings and Secrets for the complete list."));
    }
    var body = h("div", {});
    box.appendChild(body);
    mount.appendChild(panel("Prioritized Exposures", box));
    renderTable(body, items, [
      { label: "Severity", key: "severity", cell: function (v) { return severityCell(v); }, sort: function (r) { return sevRank(r.severity); } },
      { label: "Risk", key: "title", wrap: true },
      { label: "Category", key: "category", cell: function (v) { return h("span", { class: "rf-tag" }, String(v)); } },
      { label: "Evidence", key: "evidence", wrap: true, cell: function (v, r) { return r.url ? linkCell(r.url) : (v ? h("span", { class: "mono" }, String(v)) : textCell("")); } },
      { label: "Detail", key: "detail", wrap: true },
      { label: "Source", key: "source" }
    ], { exportName: "risk", sortIdx: 0, asc: true, searchPlaceholder: "Search risks…",
         facet: { get: function (r) { return [r.severity]; }, label: function (v) { return SEV_LABEL[v] || v; } } });
  }

  function overviewView(mount) {
    var scan = META.scan || {};
    mount.appendChild(sectionHead("Scan Summary", "Metadata and headline metrics for this reconnaissance run."));
    var dl = h("dl", { class: "rf-dl" },
      h("dt", {}, "Target"), h("dd", { class: "mono" }, scan.target || "—"),
      h("dt", {}, "Scan ID"), h("dd", { class: "mono" }, scan.id || "—"),
      h("dt", {}, "Status"), h("dd", {}, scan.status || "—"),
      h("dt", {}, "Started"), h("dd", {}, scan.started_at || "—"),
      h("dt", {}, "Finished"), h("dd", {}, scan.finished_at || "—"),
      h("dt", {}, "Duration"), h("dd", {}, fmtDuration(scan.duration_seconds)),
      h("dt", {}, "Report generated"), h("dd", {}, META.generated_at || "—"));
    mount.appendChild(panel("Scan", dl));
    mount.appendChild(dashboardCardsSummary());
  }

  function dashboardCardsSummary() {
    var order = [
      ["subdomains", "Subdomains"], ["live_hosts", "Live Hosts"], ["ip_addresses", "IP Addresses"],
      ["open_ports", "Open Ports"], ["services", "Services"], ["technologies", "Technologies"],
      ["urls", "URLs"], ["directories", "Directories"], ["javascript_files", "JS Files"],
      ["javascript_endpoints", "JS Endpoints"], ["interesting_findings", "Findings"],
      ["screenshots", "Screenshots"], ["dns_records", "DNS Records"], ["cloud_assets", "Cloud Assets"]
    ];
    return statCards(order.map(function (o) { return { label: o[1], value: STATS[o[0]] }; }));
  }

  // Reusable expandable list: each item renders a clickable summary row; the detail block
  // (built lazily on first expand) is collapsed by default and toggled on click.
  function expandable(mount, items, renderSummary, renderDetail) {
    var wrap = h("div", { class: "rf-exp" });
    items.forEach(function (item) {
      var detail = null;
      var row = h("div", { class: "rf-exp-detail", hidden: true });
      var caret = h("span", { class: "rf-exp-caret" }, "▸");
      var summary = h("button", { class: "rf-exp-row", type: "button" }, caret, renderSummary(item));
      summary.addEventListener("click", function () {
        if (detail === null) { detail = renderDetail(item); row.appendChild(detail); }
        row.hidden = !row.hidden;
        caret.textContent = row.hidden ? "▸" : "▾";
        summary.classList.toggle("open", !row.hidden);
      });
      wrap.appendChild(summary);
      wrap.appendChild(row);
    });
    mount.appendChild(wrap);
  }

  function chips(values, emptyLabel) {
    var wrap = h("div", { class: "rf-tags" });
    (values || []).forEach(function (v) { wrap.appendChild(h("span", { class: "rf-tag" }, String(v))); });
    if (!(values || []).length) wrap.appendChild(h("span", { class: "rf-muted" }, emptyLabel || "—"));
    return wrap;
  }

  function cloudView(mount) {
    mount.appendChild(sectionHead("Cloud & CDN", "Cloud footprint by provider — expand a provider to reveal its IPs, origin hosts, and buckets. IPs are collapsed by default."));
    var cloud = AGG.cloud || {};
    mount.appendChild(statCards([
      { label: "Providers", value: (cloud.provider_inventory || []).length },
      { label: "CDN IPs", value: cloud.cdn_ip_count || 0 },
      { label: "Buckets", value: cloud.bucket_count || 0 },
      { label: "Public Buckets", value: cloud.public_bucket_count || 0, tone: cloud.public_bucket_count ? "crit" : "" }
    ]));

    var inv = cloud.provider_inventory || [];
    var buckets = cloud.storage_buckets || [];
    if (!inv.length && !buckets.length) { mount.appendChild(emptyState("No cloud assets identified.")); return; }

    if (inv.length) {
      var body = h("div", {});
      expandable(body, inv, function (p) {
        return h("span", { class: "rf-exp-summary" },
          h("span", { class: "rf-exp-title" }, String(p.provider).toUpperCase()),
          h("span", { class: "rf-exp-meta" },
            fmtNum(p.assets) + " assets · " + fmtNum(p.cdn_ips) + " CDN · " +
            fmtNum(p.origin_ips) + " origin · " + fmtNum(p.buckets) + " buckets · "),
          exposureBadge(p.exposure, p.buckets ? null : "No buckets"));
      }, function (p) {
        var provBuckets = buckets.filter(function (b) { return b.provider === p.provider; });
        var dl = h("div", { class: "rf-dl" },
          h("dt", {}, "Owner"), h("dd", {}, naCell(p.owner)),
          h("dt", {}, "IPs"), h("dd", {}, chips(p.ips, "Not Detected")),
          h("dt", {}, "Origin Hosts"), h("dd", {}, chips(p.origin_hosts, "Not Detected")),
          h("dt", {}, "Bucket URLs"), h("dd", {}, chips(provBuckets.map(function (b) { return b.url || b.evidence; }), "Not Detected")));
        return dl;
      });
      mount.appendChild(panel("Cloud Providers", body));
    }

    if (buckets.length) {
      var bbody = h("div", {});
      renderTable(bbody, buckets, [
        { label: "Bucket URL", key: "url", wrap: true, cell: function (v, r) { return linkCell(v || r.evidence); } },
        { label: "Provider", key: "provider", cell: function (v) { return naCell(v ? String(v).toUpperCase() : null); } },
        { label: "Region", key: "region", cell: function (v) { return naCell(v); } },
        { label: "Visibility", key: "exposure", cell: function (v) { return exposureBadge(v); } },
        { label: "Status", key: "status_code", cell: function (v) { return statusCell(v); } }
      ], { exportName: "cloud_buckets", facet: { get: function (r) { return r.exposure ? [r.exposure] : []; } } });
      mount.appendChild(panel("Storage Buckets", bbody));
    }

    var unattr = cloud.unattributed_buckets || [];
    if (unattr.length) {
      var ubody = h("div", {});
      ubody.appendChild(h("p", { class: "rf-muted", style: "margin:0 0 10px" },
        "Probed because their names match generic permutations of the target's subdomains, " +
        "but the names are not attributable to the target — almost certainly owned by " +
        "unrelated third parties (name collisions). Listed for completeness; not counted as " +
        "the target's exposure."));
      renderTable(ubody, unattr, [
        { label: "Bucket URL", key: "url", wrap: true, cell: function (v, r) { return linkCell(v || r.evidence); } },
        { label: "Provider", key: "provider", cell: function (v) { return naCell(v ? String(v).toUpperCase() : null); } },
        { label: "Region", key: "region", cell: function (v) { return naCell(v); } },
        { label: "Visibility", key: "exposure", cell: function (v) { return exposureBadge(v); } },
        { label: "Status", key: "status_code", cell: function (v) { return statusCell(v); } }
      ], { exportName: "cloud_buckets_unattributed", facet: { get: function (r) { return r.exposure ? [r.exposure] : []; } } });
      mount.appendChild(panel("Unattributed Buckets (name collisions)", ubody));
    }
  }

  function jsDetailList(title, items, render) {
    if (!items || !items.length) return null;
    var box = h("div", { class: "rf-js-detail" }, h("div", { class: "rf-js-detail-h" }, title + " (" + items.length + ")"));
    var list = h("div", { class: "rf-js-detail-list" });
    items.slice(0, 200).forEach(function (it) { list.appendChild(render(it)); });
    box.appendChild(list);
    return box;
  }

  function jsFilesView(mount) {
    mount.appendChild(sectionHead("JavaScript Files", "Discovered JS assets with metadata — expand a file to reveal its endpoints, secrets, imports, exports, and referenced files."));
    var header = h("div", {}); mount.appendChild(header);
    var body = h("div", {}); mount.appendChild(body);
    loadSection("javascript_files").then(function (rows) {
      rows = rows || [];
      if (!rows.length) { body.appendChild(emptyState("No JavaScript files discovered.")); return; }
      var endpoints = rows.reduce(function (a, r) { return a + (r.endpoint_count || 0); }, 0);
      var secrets = rows.reduce(function (a, r) { return a + (r.secret_count || 0); }, 0);
      header.appendChild(statCards([
        { label: "JS Files", value: rows.length },
        { label: "Endpoints", value: endpoints },
        { label: "Secrets", value: secrets, tone: secrets ? "crit" : "" }
      ]));
      // Files with actionable intel are listed; the rest (no endpoints/secrets/references —
      // bare import/export plumbing doesn't count) stay available behind one toggle instead
      // of thousands of "0 endpoints · 0 secrets" rows, and are only built when opened.
      var intel = rows.filter(function (f) { return f.has_intelligence; });
      var quiet = rows.filter(function (f) { return !f.has_intelligence; });
      var summary = function (f) {
        var meta = [];
        if (f.technology) meta.push(f.technology);
        if (f.size != null) meta.push(Math.round(f.size / 1024) + " KB");
        if (f.endpoint_count) meta.push(fmtNum(f.endpoint_count) + " endpoint" + (f.endpoint_count === 1 ? "" : "s"));
        if (f.secret_count) meta.push(fmtNum(f.secret_count) + " secret" + (f.secret_count === 1 ? "" : "s"));
        if (f.reference_count) meta.push(fmtNum(f.reference_count) + " reference" + (f.reference_count === 1 ? "" : "s"));
        if (f.aliases && f.aliases.length) meta.push("+" + f.aliases.length + " identical alias" + (f.aliases.length === 1 ? "" : "es"));
        return h("span", { class: "rf-exp-summary" },
          statusCell(f.status_code),
          h("span", { class: "rf-exp-title mono" }, String(f.filename || f.url)),
          h("span", { class: "rf-exp-meta" }, meta.join(" · ")));
      };
      if (!intel.length) body.appendChild(emptyState("No JavaScript file yielded endpoints, secrets, or references."));
      var detail = function (f) {
        var d = h("div", { class: "rf-js-details" });
        // Actions: open the raw JS, download it, copy the URL (item 8).
        var actions = h("div", { class: "rf-actions" });
        if (safeHref(f.url)) {
          actions.appendChild(h("a", { class: "rf-btn", href: safeHref(f.url), target: "_blank", rel: "noopener noreferrer" }, "↗ Open source"));
          actions.appendChild(h("a", { class: "rf-btn", href: safeHref(f.url), target: "_blank", rel: "noopener noreferrer", download: "" }, "⬇ Download JS"));
          actions.appendChild(h("button", { class: "rf-btn", type: "button", onclick: function () { copyToClipboard(String(f.url), this); } }, "⧉ Copy URL"));
        }
        d.appendChild(actions);
        // Statistics + framework block.
        d.appendChild(h("div", { class: "rf-dl" },
          h("dt", {}, "Original URL"), h("dd", {}, linkCell(f.url)),
          h("dt", {}, "Framework"), h("dd", {}, f.technology || "—"),
          h("dt", {}, "Status"), h("dd", {}, statusCell(f.status_code)),
          h("dt", {}, "Size"), h("dd", {}, f.size != null ? Math.round(f.size / 1024) + " KB" : "—"),
          h("dt", {}, "Content-Type"), h("dd", {}, f.content_type || "—"),
          h("dt", {}, "Hash"), h("dd", { class: "mono" }, f.hash || "—"),
          h("dt", {}, "Endpoints"), h("dd", {}, fmtNum(f.endpoint_count || 0) + (f.dead_endpoint_count ? " (" + f.dead_endpoint_count + " dead hidden)" : "")),
          h("dt", {}, "Secrets"), h("dd", {}, fmtNum(f.secret_count || 0))));
        // Search-inside filter over the extracted intelligence for this file (item 8).
        var lists = h("div", {});
        var search = h("input", { class: "rf-js-search", type: "search", placeholder: "Search inside this file's endpoints / secrets / strings…" });
        function endpointRow(e) {
          return h("div", { class: "rf-js-row" },
            livenessCell(e.liveness || "unknown"),
            h("span", { class: "rf-tag" }, String(e.category)),
            h("span", { class: "mono" }, String(e.endpoint)));
        }
        function build(term) {
          lists.textContent = "";
          function match(text) { return !term || String(text).toLowerCase().indexOf(term) !== -1; }
          var liveEps = (f.endpoints || []).filter(function (e) { return match(e.endpoint); });
          var deadEps = (f.dead_endpoints || []).filter(function (e) { return match(e.endpoint); });
          var secs = (f.secrets || []).filter(function (e) { return match(e.value) || match(e.category); });
          var imps = (f.imports || []).filter(match);
          var exps = (f.exports || []).filter(match);
          var refs = (f.references || []).filter(match);
          var eps = jsDetailList("Endpoints (alive/unknown)", liveEps, endpointRow);
          var sec = jsDetailList("Secrets", secs, function (e) {
            return h("div", { class: "rf-js-row" }, h("span", { class: "rf-tag miss" }, String(e.category)), h("span", { class: "mono" }, String(e.value))); });
          var imp = jsDetailList("Imports", imps, function (v) { return h("div", { class: "rf-js-row mono" }, String(v)); });
          var exp = jsDetailList("Exports", exps, function (v) { return h("div", { class: "rf-js-row mono" }, String(v)); });
          var ref = jsDetailList("Referenced Files", refs, function (v) { return h("div", { class: "rf-js-row mono" }, String(v)); });
          [eps, sec, imp, exp, ref].forEach(function (x) { if (x) lists.appendChild(x); });
          // "Show Dead" toggle — dead endpoints are hidden by default (item 6).
          if (deadEps.length) {
            var deadBox = h("div", {});
            var shown = false;
            var toggle = h("button", { class: "rf-btn", type: "button" }, "Show Dead (" + deadEps.length + ")");
            toggle.addEventListener("click", function () {
              shown = !shown;
              deadBox.textContent = "";
              toggle.textContent = (shown ? "Hide Dead (" : "Show Dead (") + deadEps.length + ")";
              if (shown) { var dl = jsDetailList("Dead Endpoints", deadEps, endpointRow); if (dl) deadBox.appendChild(dl); }
            });
            lists.appendChild(toggle);
            lists.appendChild(deadBox);
          }
          if (!liveEps.length && !deadEps.length && !secs.length && !imps.length && !exps.length && !refs.length) {
            lists.appendChild(h("div", { class: "rf-muted" }, term ? "No matches in this file." : "No extracted intelligence for this file."));
          }
        }
        search.addEventListener("input", function () { build(this.value.trim().toLowerCase()); });
        d.appendChild(search);
        d.appendChild(lists);
        build("");
        return d;
      };
      if (intel.length) expandable(body, intel, summary, detail);
      if (quiet.length) {
        var quietBox = h("div", {});
        var quietShown = false;
        var quietBtn = h("button", { class: "rf-btn", type: "button" });
        var relabelQuiet = function () {
          quietBtn.textContent = (quietShown ? "Hide " : "Show ") + fmtNum(quiet.length) +
            " file" + (quiet.length === 1 ? "" : "s") + " with no extracted intelligence";
        };
        quietBtn.addEventListener("click", function () {
          quietShown = !quietShown;
          relabelQuiet();
          quietBox.textContent = "";
          if (quietShown) expandable(quietBox, quiet, summary, detail);
        });
        relabelQuiet();
        body.appendChild(h("div", { style: "margin-top:12px" }, quietBtn));
        body.appendChild(quietBox);
      }
    });
  }

  // Cross-plugin asset relationships — a compact summary (node/relation counts) plus a
  // searchable, paged edge table. Full graph lives in the shard + recon_export.json; this
  // deliberately stays modest rather than rendering a giant default section.
  function correlationView(mount) {
    mount.appendChild(sectionHead("Asset Graph",
      "How assets relate across plugins — subdomains to IPs, hosts to URLs, JS files to endpoints, specs to APIs, findings to the assets they affect. Edges come only from recorded evidence, never from a shared CDN or provider."));
    var body = h("div", {}); mount.appendChild(body);
    loadSection("correlation").then(function (graph) {
      graph = graph || {};
      var nodes = graph.nodes || [], edges = graph.edges || [];
      if (!edges.length) { body.appendChild(emptyState("No asset relationships were derived.")); return; }
      var nodeCounts = graph.node_counts || {}, relCounts = graph.relation_counts || {};
      body.appendChild(statCards([
        { label: "Assets", value: nodes.length },
        { label: "Relationships", value: edges.length },
        { label: "Asset types", value: Object.keys(nodeCounts).length }
      ]));
      var chipRow = h("div", { class: "rf-tags", style: "margin:8px 0 16px" });
      Object.keys(relCounts).sort().forEach(function (rel) {
        chipRow.appendChild(h("span", { class: "rf-tag" }, rel + " · " + fmtNum(relCounts[rel])));
      });
      body.appendChild(chipRow);
      var label = {};
      nodes.forEach(function (n) { label[n.id] = n; });
      var rows = edges.map(function (e) {
        var s = label[e.source] || { type: "", label: e.source };
        var t = label[e.target] || { type: "", label: e.target };
        return { from: s.label, from_type: s.type, relation: e.relation,
                 to: t.label, to_type: t.type, evidence: e.evidence, via: e.via };
      });
      renderTable(body, rows, [
        { label: "From", key: "from", wrap: true, cell: function (v) { return h("span", { class: "mono" }, String(v)); } },
        { label: "Type", key: "from_type", cell: function (v) { return h("span", { class: "rf-tag" }, String(v)); } },
        { label: "Relation", key: "relation", cell: function (v) { return h("span", { class: "rf-tag" }, String(v)); } },
        { label: "To", key: "to", wrap: true, cell: function (v) { return h("span", { class: "mono" }, String(v)); } },
        { label: "Type", key: "to_type", cell: function (v) { return h("span", { class: "rf-tag" }, String(v)); } },
        { label: "Evidence", key: "evidence", wrap: true },
        { label: "Via", key: "via" }
      ], { exportName: "asset_graph", searchPlaceholder: "Search relationships…",
           facet: { get: function (r) { return [r.relation]; } } });
    });
  }

  function asnView(mount) {
    mount.appendChild(sectionHead("ASN & Hosting", "Autonomous systems and hosting providers behind the resolved IPs."));
    var body = h("div", {});
    mount.appendChild(body);
    loadSection("ips").then(function (ips) {
      var groups = {};
      (ips || []).forEach(function (ip) {
        var key = (ip.asn ? "AS" + ip.asn : "unknown") + " · " + (ip.asn_org || "unknown");
        (groups[key] = groups[key] || { asn: key, org: ip.asn_org, count: 0, ips: [] });
        groups[key].count++;
        groups[key].ips.push(ip.address);
      });
      var rows = Object.keys(groups).map(function (k) { return groups[k]; }).sort(function (a, b) { return b.count - a.count; });
      if (!rows.length) { body.appendChild(emptyState("No ASN data — IP enrichment did not run.")); return; }
      renderTable(body, rows, [
        { label: "ASN · Organization", key: "asn", wrap: true },
        { label: "IPs", key: "count", num: true },
        { label: "Addresses", get: function (r) { return r.ips; }, cell: function (v) { return h("span", { class: "mono" }, v.slice(0, 8).join(", ") + (v.length > 8 ? " …" : "")); } }
      ], { exportName: "asn", sortIdx: 1, asc: false });
    });
  }

  function takeoverView(mount) {
    mount.appendChild(sectionHead("Subdomain Takeover", "Subdomains whose CNAME points at a third-party service known for dangling-takeover fingerprints. These are leads for manual verification, not confirmations."));
    var rows = AGG.takeover || [];
    var body = h("div", {});
    mount.appendChild(body);
    if (!rows.length) { body.appendChild(emptyState("No takeover fingerprints matched.")); return; }
    renderTable(body, rows, [
      { label: "Subdomain", key: "subdomain", wrap: true, cell: function (v) { return h("span", { class: "mono" }, String(v)); } },
      { label: "CNAME Target", key: "cname", wrap: true, cell: function (v) { return h("span", { class: "mono" }, String(v)); } },
      { label: "Service", key: "service" },
      { label: "Note", key: "note", wrap: true }
    ], { exportName: "takeover_candidates" });
  }

  function emailView(mount) {
    mount.appendChild(sectionHead("Email Security", "SPF, DMARC, DKIM, MX, and CAA posture derived from resolved DNS records."));
    var checks = (AGG.email_security && AGG.email_security.checks) || [];
    var body = h("div", {});
    checks.forEach(function (c) {
      var vals = (c.records || []);
      body.appendChild(h("div", { class: "rf-check-row" },
        h("span", { class: "rf-check-badge " + (c.present ? "present" : "absent") }, c.present ? "PRESENT" : "MISSING"),
        h("span", { class: "rf-check-name" }, c.name),
        h("span", { class: "rf-check-val mono" }, vals.length ? vals.join("  ·  ") : "no record found")));
    });
    mount.appendChild(panel("Records", checks.length ? body : h("div", { class: "rf-chart-empty" }, "No DNS records were resolved.")));
  }

  function securityHeadersView(mount) {
    mount.appendChild(sectionHead("Security Headers", "Per-host presence of key HTTP security headers (HSTS, CSP, X-Frame-Options, and more)."));
    var body = h("div", {});
    mount.appendChild(body);
    loadSection("security_headers").then(function (rows) {
      if (!rows || !rows.length) { body.appendChild(emptyState("No hosts returned headers to analyze.")); return; }
      renderTable(body, rows, [
        { label: "Host", key: "host_url", wrap: true, cell: linkCell },
        { label: "Score", key: "score", num: true, get: function (r) { return r.score + "%"; }, sort: function (r) { return r.score; } },
        { label: "Present", key: "present", cell: function (v) {
          var w = h("span", { class: "rf-tags" }); (v || []).forEach(function (t) { w.appendChild(h("span", { class: "rf-tag ok" }, t)); }); return w; } },
        { label: "Missing", key: "missing", cell: function (v) {
          var w = h("span", { class: "rf-tags" }); (v || []).forEach(function (t) { w.appendChild(h("span", { class: "rf-tag miss" }, t)); }); return w; } }
      ], { exportName: "security_headers", sortIdx: 1, asc: true });
    });
  }

  // Secret viewer (item 7): an expandable, GitHub-style credential viewer. The raw value is
  // never in the report — "Reveal" shows the redacted surrounding-code excerpt, "Copy"
  // copies the masked value, and "Open source" / the line number take the analyst to the
  // real file where the true value lives.
  function secretRow(s) {
    var url = /^https?:/.test(String(s.source || "")) ? String(s.source) : null;
    var head = h("span", { class: "rf-exp-summary" },
      severityCell(s.severity),
      h("span", { class: "rf-exp-title" }, String(s.type || "secret")),
      h("span", { class: "rf-secret-masked mono" }, String(s.masked || s.evidence || "")),
      h("span", { class: "rf-exp-meta" },
        (s.line != null ? "line " + s.line + " · " : "") +
        (url ? shortUrl(url) : String(s.source || ""))));
    return head;
  }
  function secretDetail(s) {
    var url = /^https?:/.test(String(s.source || "")) ? String(s.source) : null;
    var d = h("div", { class: "rf-js-details" });
    var actions = h("div", { class: "rf-actions" });
    actions.appendChild(h("button", { class: "rf-btn", type: "button",
      onclick: function () { copyToClipboard(String(s.masked || s.evidence || ""), this); } }, "⧉ Copy masked"));
    if (url) {
      actions.appendChild(h("a", { class: "rf-btn", href: url, target: "_blank", rel: "noopener noreferrer" }, "↗ Open source"));
      var dl = h("a", { class: "rf-btn", href: url, target: "_blank", rel: "noopener noreferrer", download: "" }, "⬇ Download JS");
      actions.appendChild(dl);
    }
    d.appendChild(actions);
    d.appendChild(h("div", { class: "rf-dl" },
      h("dt", {}, "Type"), h("dd", {}, String(s.type || "—")),
      h("dt", {}, "Masked"), h("dd", { class: "mono" }, String(s.masked || s.evidence || "—")),
      h("dt", {}, "Confidence"), h("dd", {}, (s.confidence != null ? s.confidence + "%" : "—")),
      h("dt", {}, "Found in"), h("dd", {}, url ? linkCell(url) : String(s.source || "—")),
      h("dt", {}, "Line"), h("dd", {}, s.line != null ? String(s.line) : "—")));
    if (s.snippet) {
      d.appendChild(h("div", { class: "rf-js-detail-h" }, "Surrounding code"));
      d.appendChild(h("pre", { class: "rf-code" }, String(s.snippet)));
    } else {
      d.appendChild(h("div", { class: "rf-muted" }, "No surrounding-code excerpt was captured for this secret."));
    }
    return d;
  }
  function secretsView(mount) {
    mount.appendChild(sectionHead("Secrets & Exposures", "Credential-shaped strings and exposed sensitive files (.git/.env/backups/config) surfaced during recon. Expand a secret to see its redacted surrounding code and jump to the source. Leads for manual verification, never confirmations."));
    var s = AGG.secrets || {};
    mount.appendChild(statCards([
      { label: "Secrets / Exposures", value: s.total || 0, tone: s.total ? "crit" : "" },
      { label: "Critical / High", value: s.critical || 0, tone: s.critical ? "crit" : "" }
    ]));
    if ((s.by_type || []).length) mount.appendChild(panel("By Type", barList(s.by_type)));
    var samples = s.samples || [];
    if (!samples.length) { mount.appendChild(emptyState("No secrets or exposures were surfaced.")); return; }
    var body = h("div", {});
    expandable(body, samples, secretRow, secretDetail);
    mount.appendChild(panel("Secrets", body));
  }

  function osintView(mount) {
    mount.appendChild(sectionHead("Employee & Org OSINT", "Publicly published contact info found on live-host pages — emails, social profiles, phones, and company names. Recon leads only."));
    var o = AGG.osint || {};
    if (!o.total) { mount.appendChild(emptyState("No OSINT signals were surfaced.")); return; }
    var profiles = (o.linkedin || []).length + (o.github || []).length + (o.gitlab || []).length + (o.twitter || []).length;
    mount.appendChild(statCards([
      { label: "Total Signals", value: o.total || 0 },
      { label: "People", value: o.people_count || 0 },
      { label: "Emails", value: (o.emails || []).length },
      { label: "Profiles", value: profiles }
    ]));
    if ((o.by_kind || []).length) mount.appendChild(panel("By Type", barList(o.by_kind)));
    if ((o.people || []).length) {
      var pbody = h("div", {});
      o.people.forEach(function (p) {
        var tags = (p.profiles || []).map(function (x) { return x.type; }).join(", ");
        var detail = (p.emails || []).join(", ") + (tags ? " · " + tags : "");
        pbody.appendChild(h("div", { class: "rf-check-row" },
          h("span", { class: "rf-check-name" }, p.identity),
          h("span", { class: "rf-check-val" }, detail)));
      });
      mount.appendChild(panel("Correlated People", pbody));
    }
    var body = h("div", {});
    mount.appendChild(panel("All Signals", body));
    loadSection("osint").then(function (rows) {
      renderTable(body, rows || [], COLUMNS.osint, TABLE_OPTS.osint);
    });
  }

  function cmsView(mount) {
    mount.appendChild(sectionHead("CMS & Frameworks", "Fingerprinted CMS/framework platforms per host, with confidence and version. Fingerprint-only — never exploitation."));
    var cms = AGG.cms || {};
    if ((cms.breakdown || []).length) mount.appendChild(panel("Platforms", barList(cms.breakdown)));
    var wp = AGG.wordpress || {};
    if (wp.hosts) {
      mount.appendChild(panel("WordPress", h("div", { class: "rf-dl" },
        h("dt", {}, "WordPress hosts"), h("dd", {}, fmtNum(wp.hosts)),
        h("dt", {}, "Versions"), h("dd", {}, (wp.versions || []).join(", ") || "—"),
        h("dt", {}, "REST API exposed"), h("dd", {}, fmtNum(wp.rest_api_exposed)),
        h("dt", {}, "XML-RPC enabled"), h("dd", {}, fmtNum(wp.xmlrpc_enabled)))));
      if ((wp.top_plugins || []).length) mount.appendChild(panel("Top WordPress Plugins", barList(wp.top_plugins)));
    }
    var body = h("div", {});
    mount.appendChild(body);
    loadSection("cms").then(function (rows) {
      if (!rows || !rows.length) { body.appendChild(emptyState("No CMS/framework was fingerprinted (cms-detection did not run or nothing matched).")); return; }
      renderTable(body, rows, [
        { label: "Host", key: "host_url", wrap: true, cell: linkCell },
        { label: "CMS", key: "cms_name", cell: function (v) { return h("span", { class: "rf-tag" }, String(v)); } },
        { label: "Version", key: "version" },
        { label: "Confidence", key: "confidence", num: true },
        { label: "Methods", key: "detection_methods", cell: tagsCell }
      ], { exportName: "cms", sortIdx: 3, asc: false, facet: { get: function (r) { return [r.cms_name]; } } });
    });
  }

  function cookiesView(mount) {
    mount.appendChild(sectionHead("Cookie Security", "Cookie posture across live hosts — how many set cookies and how many use the Secure / HttpOnly / SameSite flags."));
    var c = AGG.cookies || {};
    mount.appendChild(panel("Posture", h("div", { class: "rf-dl" },
      h("dt", {}, "Hosts setting cookies"), h("dd", {}, fmtNum(c.hosts_with_cookies)),
      h("dt", {}, "Secure flag"), h("dd", {}, fmtNum(c.secure)),
      h("dt", {}, "HttpOnly flag"), h("dd", {}, fmtNum(c.http_only)),
      h("dt", {}, "SameSite"), h("dd", {}, fmtNum(c.same_site)))));
    if ((c.top_names || []).length) mount.appendChild(panel("Common Cookie Names", barList(c.top_names)));
    else mount.appendChild(emptyState("No Set-Cookie headers were observed."));
  }

  function timelineView(mount) {
    mount.appendChild(sectionHead("Discovery Timeline", "Plugin completions over the scan, with a running total of items collected."));
    var rows = AGG.discovery_timeline || [];
    if (!rows.length) { mount.appendChild(emptyState("No timeline data was recorded.")); return; }
    var body = h("div", {});
    mount.appendChild(body);
    renderTable(body, rows, [
      { label: "Finished", key: "finished_at" },
      { label: "Plugin", key: "plugin", cell: function (v) { return h("span", { class: "mono" }, String(v)); } },
      { label: "Stage", key: "stage" },
      { label: "Items", key: "items", num: true },
      { label: "Cumulative", key: "cumulative", num: true }
    ], { exportName: "discovery_timeline" });
  }

  // ---- Tool Output viewer ------------------------------------------------
  // "Each tool as a clickable card, click to see that tool's raw stdout." Driven by the
  // ``tool_outputs`` shard that generator.py writes: one entry per plugin (plus per-host
  // child logs for fan-out plugins like feroxbuster / nmap). We never load every log into
  // memory — generator.py already trims each to head+tail.
  var TOOL_INDEX = AGG.tool_output_index || [];

  function fmtBytes(n) {
    n = Number(n) || 0;
    if (n < 1024) return n + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
    if (n < 1024 * 1024 * 1024) return (n / (1024 * 1024)).toFixed(1) + " MB";
    return (n / (1024 * 1024 * 1024)).toFixed(2) + " GB";
  }
  function toolStatusClass(status) {
    status = String(status || "").toLowerCase();
    if (status === "failed" || status === "timed_out" || status === "cancelled") return "failed";
    if (status === "success" || status === "ok") return "ok";
    if (status === "skipped") return "skipped";
    return "neutral";
  }
  function renderLogCard(host, card) {
    if (!card) {
      return h("div", { class: "rf-tool-log rf-tool-log--missing" },
        h("div", { class: "rf-tool-log-hd" }, host || "(no log)"),
        h("div", { class: "rf-empty" }, "No log file was recorded for this run."));
    }
    var pre = h("pre", { class: "rf-code rf-tool-log-body" });
    pre.textContent = (card.head || "") +
      (card.tail ? ("\n\n--- trimmed middle, showing tail ---\n\n" + card.tail) : "");
    var copyBtn = h("button", { class: "rf-btn", type: "button" }, "Copy");
    copyBtn.addEventListener("click", function () {
      copyToClipboard(pre.textContent, copyBtn);
    });
    var head = h("div", { class: "rf-tool-log-hd" },
      host ? h("span", { class: "mono" }, host) : h("span", { class: "mono" }, card.name),
      h("span", { class: "rf-tool-log-meta" },
        fmtBytes(card.size_bytes) + " · " + fmtNum(card.line_count) + " lines" +
        (card.truncated ? " · trimmed" : "")));
    var actions = h("div", { class: "rf-tool-log-actions" },
      copyBtn,
      h("a", { class: "rf-btn", href: card.report_relative_path, target: "_blank", rel: "noopener" }, "Open full log"));
    return h("div", { class: "rf-tool-log" }, head, actions, pre);
  }

  function toolDetailView(mount, pluginName) {
    // Breadcrumb / back link — fully keyboard-accessible, keeps the hash-based router.
    var back = h("a", { class: "rf-breadcrumb", href: "#tool-index" },
      h("span", { class: "rf-breadcrumb-caret" }, "←"),
      h("span", {}, "All Tools"));
    mount.appendChild(back);
    mount.appendChild(sectionHead("Tool Output — " + pluginName,
      "Raw stdout/stderr this tool wrote during the scan. Head + tail are embedded here; the full log is on disk and linked below."));
    var body = h("div", {});
    mount.appendChild(body);
    loadSection("tool_outputs").then(function (rows) {
      var group = (rows || []).find(function (g) { return g.plugin === pluginName; });
      if (!group) { body.appendChild(emptyState("No log file was recorded for \"" + pluginName + "\".")); return; }
      var run = group.run || {};
      var statusCls = toolStatusClass(run.status);
      var statCards = h("div", { class: "rf-tool-stats" },
        h("div", { class: "rf-tool-stat" },
          h("span", { class: "rf-tool-stat-label" }, "Status"),
          h("span", { class: "rf-tool-badge " + statusCls }, String(run.status || "unknown"))),
        h("div", { class: "rf-tool-stat" },
          h("span", { class: "rf-tool-stat-label" }, "Duration"),
          h("span", {}, fmtDuration(run.duration_seconds))),
        h("div", { class: "rf-tool-stat" },
          h("span", { class: "rf-tool-stat-label" }, "Log lines"),
          h("span", {}, fmtNum(group.total_line_count))),
        h("div", { class: "rf-tool-stat" },
          h("span", { class: "rf-tool-stat-label" }, "Log size"),
          h("span", {}, fmtBytes(group.total_size_bytes))),
        h("div", { class: "rf-tool-stat" },
          h("span", { class: "rf-tool-stat-label" }, "Retries"),
          h("span", {}, String(run.retries == null ? "—" : run.retries))),
        h("div", { class: "rf-tool-stat" },
          h("span", { class: "rf-tool-stat-label" }, "Exit"),
          h("span", {}, String(run.exit_code == null ? "—" : run.exit_code))));
      body.appendChild(statCards);
      if (run.error_message) {
        body.appendChild(panel("Error", h("div", { class: "rf-tool-err" }, String(run.error_message))));
      }
      if (group.primary_log) {
        body.appendChild(renderLogCard(null, group.primary_log));
      }
      if (group.children && group.children.length) {
        var sub = h("div", { class: "rf-tool-children" });
        sub.appendChild(h("h3", { class: "rf-tool-children-hd" },
          "Per-host sub-logs (" + group.children.length + ")"));
        // Sub-logs stay collapsed by default so a feroxbuster run against 200 hosts
        // doesn't render 200 pre blocks at once — click a row to reveal.
        group.children.forEach(function (c) {
          var open = false;
          var panel = h("div", { class: "rf-tool-child" });
          var meta = h("div", { class: "rf-tool-child-hd" },
            h("span", { class: "mono" }, c.host || c.name),
            h("span", { class: "rf-tool-log-meta" },
              fmtBytes(c.size_bytes) + " · " + fmtNum(c.line_count) + " lines"),
            h("span", { class: "rf-tool-child-caret" }, "▸"));
          var bodyWrap = h("div", { class: "rf-tool-child-body" });
          bodyWrap.style.display = "none";
          meta.addEventListener("click", function () {
            open = !open;
            if (open && !bodyWrap.firstChild) {
              bodyWrap.appendChild(renderLogCard(c.host || c.name, c));
            }
            bodyWrap.style.display = open ? "" : "none";
            meta.lastChild.textContent = open ? "▾" : "▸";
          });
          panel.appendChild(meta);
          panel.appendChild(bodyWrap);
          sub.appendChild(panel);
        });
        body.appendChild(sub);
      } else if (!group.primary_log) {
        body.appendChild(emptyState("This plugin produced no raw log."));
      }
    });
  }

  function toolOutputIndexView(mount) {
    mount.appendChild(sectionHead("Tool Output",
      "Every tool that ran during this scan — click a card to see that tool's raw output on its own."));
    if (!TOOL_INDEX.length) {
      mount.appendChild(emptyState("No tool logs were collected."));
      return;
    }
    // Toolbar: filter by status; filter by name.
    var state = { status: "all", q: "" };
    var toolbar = h("div", { class: "rf-tool-toolbar" });
    var search = h("input", { type: "search", class: "rf-js-search", placeholder: "Filter tools…" });
    search.addEventListener("input", function () { state.q = search.value.toLowerCase(); render(); });
    toolbar.appendChild(search);
    ["all", "failed", "success", "skipped"].forEach(function (s) {
      var btn = h("button", { class: "rf-btn" + (state.status === s ? " rf-btn-primary" : ""), type: "button" },
        s === "all" ? "All" : s.charAt(0).toUpperCase() + s.slice(1));
      btn.addEventListener("click", function () { state.status = s; render(); });
      toolbar.appendChild(btn);
    });
    mount.appendChild(toolbar);
    var grid = h("div", { class: "rf-tool-grid" });
    mount.appendChild(grid);
    function render() {
      clear(grid);
      // Refresh active toolbar button styling.
      Array.prototype.forEach.call(toolbar.querySelectorAll("button"), function (btn, i) {
        var modes = ["all", "failed", "success", "skipped"];
        btn.className = "rf-btn" + (state.status === modes[i] ? " rf-btn-primary" : "");
      });
      var any = false;
      TOOL_INDEX.forEach(function (row) {
        var status = String(row.status || "").toLowerCase();
        if (state.status === "failed" && !(status === "failed" || status === "timed_out" || status === "cancelled")) return;
        if (state.status === "success" && !(status === "success" || status === "ok")) return;
        if (state.status === "skipped" && status !== "skipped") return;
        if (state.q && row.plugin.toLowerCase().indexOf(state.q) === -1) return;
        any = true;
        var card = h("button", { class: "rf-tool-card rf-tool-card--" + toolStatusClass(row.status), type: "button",
          onclick: function () { location.hash = "#tool-" + encodeURIComponent(row.plugin); } },
          h("div", { class: "rf-tool-card-hd" },
            h("span", { class: "rf-tool-card-name mono" }, row.plugin),
            h("span", { class: "rf-tool-badge " + toolStatusClass(row.status) }, String(row.status || "unknown"))),
          h("div", { class: "rf-tool-card-meta" },
            h("span", {}, fmtNum(row.line_count) + " lines"),
            h("span", {}, fmtBytes(row.size_bytes)),
            h("span", {}, fmtDuration(row.duration_seconds)),
            row.has_children ? h("span", {}, row.child_count + " hosts") : null));
        grid.appendChild(card);
      });
      if (!any) grid.appendChild(emptyState("No tools match the current filter."));
    }
    render();
  }

  function performanceView(mount) {
    var scan = META.scan || {};
    mount.appendChild(sectionHead("Performance", "Per-plugin runtime for this scan (slowest first)."));
    mount.appendChild(statCards([
      { label: "Scan Duration", value: fmtDuration(scan.duration_seconds) },
      { label: "Plugins Run", value: STATS.plugin_runs }
    ]));
    var timeline = AGG.timeline || [];
    if (timeline.length) {
      var series = timeline.slice(0, 15).map(function (t) { return { label: t.plugin, count: Math.round((t.duration_seconds || 0) * 10) / 10 }; });
      mount.appendChild(panel("Slowest Plugins (seconds)", barList(series)));
    }
    var body = h("div", {});
    mount.appendChild(body);
    loadSection("plugin_runs").then(function (rows) {
      if (!rows || !rows.length) { body.appendChild(emptyState("No plugin runs were recorded.")); return; }
      renderTable(body, rows, COLUMNS.plugin_runs, TABLE_OPTS.plugin_runs);
    });
  }

  function exportsView(mount) {
    mount.appendChild(sectionHead("Exports", "Machine-readable exports of the full scan dataset, generated alongside this report."));
    var items = [
      { name: "report.json", desc: "Full structured dataset", href: "report.json" },
      { name: "report.csv", desc: "Flat CSV of key records", href: "report.csv" },
      { name: "report.md", desc: "Markdown summary", href: "report.md" },
      { name: "performance.json", desc: "Per-plugin performance", href: "performance.json" }
    ];
    var list = h("div", { class: "rf-export-list" });
    items.forEach(function (it) {
      list.appendChild(h("a", { class: "rf-export-item", href: it.href, target: "_blank", rel: "noopener" },
        h("span", {}, h("b", {}, it.name), h("span", {}, it.desc))));
    });
    mount.appendChild(list);
    mount.appendChild(panel("Per-section CSV", h("p", { class: "rf-check-val" }, "Every table view has its own ⭳ CSV button that exports the current (filtered) rows.")));
  }

  function aboutView(mount) {
    mount.appendChild(sectionHead("About", "ReconMatrix Recon — professional attack-surface discovery."));
    mount.appendChild(panel("About this report", h("div", {},
      h("p", {}, "This report was generated by ReconMatrix Recon, a recon-only attack-surface discovery framework. It performs no vulnerability scanning and no exploitation — every section is passive or discovery-grade reconnaissance intended to accelerate manual testing."),
      h("p", { class: "rf-check-val" }, "Data loads on demand as you navigate; screenshots and raw responses are referenced by path, never embedded, so this HTML file stays small regardless of scan size."))));
  }

  // ---- Lightbox -----------------------------------------------------------
  var lightbox = document.getElementById("rf-lightbox");
  var lightboxImg = document.getElementById("rf-lightbox-img");
  var lightboxCap = document.getElementById("rf-lightbox-cap");
  function openLightbox(src, caption) {
    lightboxImg.src = src || "";
    lightboxCap.textContent = caption || "";
    lightbox.hidden = false;
  }
  function closeLightbox() { lightbox.hidden = true; lightboxImg.src = ""; }
  lightbox.addEventListener("click", function (e) { if (e.target === lightbox || e.target.classList.contains("rf-lightbox-close")) closeLightbox(); });
  document.addEventListener("keydown", function (e) { if (e.key === "Escape") closeLightbox(); });

  // ---- Navigation config --------------------------------------------------
  function secCount(key) { return (MANIFEST[key] || {}).count || 0; }
  var NAV = [
    { group: "Overview", items: [
      { id: "dashboard", label: "Dashboard", render: dashboardView },
      { id: "risk", label: "Risk Overview", count: (AGG.risk || {}).actionable, render: riskView },
      { id: "summary", label: "Summary", render: overviewView }
    ] },
    { group: "Attack Surface", items: [
      { id: "subdomains", label: "Subdomains", count: secCount("subdomains"), render: function (m) { tableView(m, "subdomains", "Subdomains", "Every subdomain discovered, with the tools that found each."); } },
      { id: "dns", label: "DNS Records", count: secCount("dns"), render: function (m) { tableView(m, "dns", "DNS Records", "All resolved DNS records across discovered subdomains."); } },
      { id: "ips", label: "Origin IPs", count: secCount("ips"), render: function (m) { tableView(m, "ips", "Origin IPs", "Resolved IP addresses with ASN, hosting, cloud, and CDN enrichment."); } },
      { id: "asn", label: "ASN", render: asnView },
      { id: "cloud", label: "Cloud", count: STATS.cloud_assets, render: cloudView },
      { id: "hosts", label: "Live Hosts", count: secCount("hosts"), render: function (m) { tableView(m, "hosts", "Live Hosts", "Hosts that responded to HTTP(S) probing, with status, title, and timing."); } },
      { id: "ports", label: "Ports", count: secCount("ports"), render: function (m) { tableView(m, "ports", "Open Ports", "Open ports discovered across resolved IPs."); } },
      { id: "services", label: "Services", count: secCount("services"), render: function (m) { tableView(m, "services", "Services", "Service and version detection on open ports."); } },
      { id: "technologies", label: "Technologies", count: secCount("technologies"), render: function (m) { tableView(m, "technologies", "Technologies", "Detected technologies merged across httpx, WhatWeb, and header inference, with a confidence score."); } },
      { id: "waf", label: "WAF", count: secCount("waf"), render: function (m) { tableView(m, "waf", "WAF Detection", "Web application firewalls detected in front of live hosts."); } },
      { id: "cms", label: "CMS & Frameworks", count: secCount("cms"), render: cmsView }
    ] },
    { group: "Content Discovery", items: [
      { id: "directories", label: "Directories", count: secCount("directories"), render: function (m) { tableView(m, "directories", "Directories", "Directories and files discovered via content discovery. Error responses can be hidden from the filter bar; interesting paths (/admin, /api, /.git, …) are always shown."); } },
      { id: "urls", label: "URLs", count: secCount("urls"), render: function (m) { tableView(m, "urls", "URLs", "Every collected URL, categorized and deduplicated. Error responses (403/404/429/5xx) can be hidden from the filter bar; interesting URLs are always shown."); } },
      { id: "javascript_files", label: "JavaScript Files", count: secCount("javascript_files"), render: jsFilesView },
      { id: "javascript_endpoints", label: "JS Endpoints", count: secCount("javascript_endpoints"), render: function (m) { tableView(m, "javascript_endpoints", "JavaScript Endpoints", "Endpoints, routes, and references extracted from JavaScript."); } },
      { id: "screenshots", label: "Screenshots", count: secCount("screenshots"), render: galleryView }
    ] },
    { group: "Endpoints & Auth", items: [
      { id: "api_inventory", label: "API Inventory", count: secCount("api_inventory"), render: function (m) { tableView(m, "api_inventory", "API Inventory", "Consolidated API surface (REST/GraphQL/Swagger/SOAP) merged across the URL classifier, JavaScript extraction, and crawled OpenAPI/GraphQL specs — with method, auth, params, source, and confidence."); } },
      { id: "correlation", label: "Asset Graph", count: secCount("correlation"), render: correlationView },
      { id: "api", label: "API Endpoints", count: (URLCAT.api || 0) + (URLCAT.rest || 0), render: function (m) { urlListView(m, "API Endpoints", ["api", "rest"], "URLs matching REST/API patterns."); } },
      { id: "graphql", label: "GraphQL", count: URLCAT.graphql || 0, render: function (m) { urlListView(m, "GraphQL", ["graphql"], "GraphQL endpoints."); } },
      { id: "swagger", label: "Swagger / OpenAPI", count: URLCAT.swagger || 0, render: function (m) { urlListView(m, "Swagger / OpenAPI", ["swagger"], "API documentation endpoints (Swagger/OpenAPI/Redoc)."); } },
      { id: "login", label: "Login Pages", count: URLCAT.login || 0, render: function (m) { urlListView(m, "Login Pages", ["login"], "Authentication entry points."); } },
      { id: "admin", label: "Admin Panels", count: URLCAT.admin || 0, render: function (m) { urlListView(m, "Admin Panels", ["admin"], "Administrative interfaces."); } },
      { id: "upload", label: "Upload Pages", count: URLCAT.upload || 0, render: function (m) { urlListView(m, "Upload Pages", ["upload"], "File-upload endpoints."); } }
    ] },
    { group: "Sensitive & Files", items: [
      { id: "findings", label: "Interesting Findings", count: secCount("findings"), render: function (m) { tableView(m, "findings", "Interesting Findings", "Validated, security-relevant recon artifacts — each confirmed by a probe or content check. Triage bands, not vulnerability verdicts.", "No validated findings."); } },
      { id: "observations", label: "Informational", count: secCount("observations"), render: function (m) { tableView(m, "observations", "Informational Observations", "Confirmed, but not security-relevant on their own — standard files (robots.txt, security.txt, app manifests), login entry points. Not scored."); } },
      { id: "candidates", label: "Unvalidated Candidates", count: secCount("finding_candidates"), render: function (m) { tableView(m, "finding_candidates", "Unvalidated Candidates", "Pattern/filename/keyword matches the probe evidence did not confirm (401/403, redirects, soft 404s, unprobed). Inventory for manual review — never scored and never shown as findings."); } },
      { id: "secrets", label: "Secrets & Exposures", count: STATS.secrets, render: secretsView },
      { id: "sensitive", label: "Sensitive Files", render: function (m) { findingsView(m, "Sensitive Files", ["backup_file", "config_exposure", "env_exposure", "git_exposure", "hidden_file", "interesting_extension", "sensitive_file"], "Exposed backups, configs, and other sensitive artifacts."); } },
      { id: "robots", label: "robots.txt", count: URLCAT.robots || 0, render: function (m) { urlListView(m, "robots.txt", ["robots"], "robots.txt files discovered."); } },
      { id: "sitemap", label: "sitemap.xml", count: URLCAT.sitemap || 0, render: function (m) { urlListView(m, "sitemap.xml", ["sitemap"], "XML sitemaps discovered."); } },
      { id: "git", label: "Git Exposure", count: FINDINGCAT.git_exposure || 0, render: function (m) { findingsView(m, "Git Exposure", ["git_exposure"], "Exposed .git directories or artifacts."); } },
      { id: "env", label: "Environment Files", count: FINDINGCAT.env_exposure || 0, render: function (m) { findingsView(m, "Environment Files", ["env_exposure"], "Exposed .env / environment files."); } }
    ] },
    { group: "Intelligence", items: [
      { id: "osint", label: "Employee OSINT", count: STATS.osint_entries, render: osintView },
      { id: "email", label: "Email Security", render: emailView },
      { id: "cookies", label: "Cookie Security", render: cookiesView },
      { id: "security_headers", label: "Security Headers", count: secCount("security_headers"), render: securityHeadersView },
      { id: "takeover", label: "Subdomain Takeover", count: STATS.takeover_candidates, render: takeoverView },
      { id: "whois", label: "WHOIS", count: secCount("whois"), render: function (m) { tableView(m, "whois", "WHOIS", "Domain registration intelligence."); } }
    ] },
    { group: "Operations", items: [
      { id: "plugins", label: "Plugin Status", count: secCount("plugin_runs"), render: function (m) { tableView(m, "plugin_runs", "Plugin Status", "Every plugin run: status, duration, items collected, and errors."); } },
      { id: "timeline", label: "Discovery Timeline", render: timelineView },
      { id: "performance", label: "Performance", render: performanceView },
      { id: "exports", label: "Exports", render: exportsView },
      { id: "about", label: "About Scan", render: aboutView }
    ] },
    // Tool Output: a single sidebar entry that opens the full card grid. Per-tool
    // detail pages are reached by clicking a card (route #tool-<plugin>) — they still
    // exist and are addressable, we just don't enumerate every tool as its own sidebar
    // row (that bloated the sidebar on 90-plugin scans).
    { group: "Tool Output", items: [
      { id: "tool-index", label: "All Tools", count: TOOL_INDEX.length, render: toolOutputIndexView },
    ] }
  ];

  // Per-tool detail routes are built dynamically from TOOL_INDEX so clicking a card
  // (which sets `#tool-<plugin>`) resolves even though these aren't in the visible nav.
  var ROUTES = {};
  NAV.forEach(function (g) { g.items.forEach(function (it) { ROUTES[it.id] = it; }); });
  TOOL_INDEX.forEach(function (row) {
    var pluginName = row.plugin;
    ROUTES["tool-" + pluginName] = {
      id: "tool-" + pluginName,
      label: pluginName,
      render: function (m) { toolDetailView(m, pluginName); },
      _virtual: true,  // not in NAV; no sidebar highlight to toggle
    };
  });

  // ---- Sidebar + router ---------------------------------------------------
  var navEl = document.getElementById("rf-nav");
  var contentEl = document.getElementById("rf-content");
  var appEl = document.getElementById("rf-app");

  function buildNav() {
    clear(navEl);
    NAV.forEach(function (group) {
      navEl.appendChild(h("div", { class: "rf-nav-group-label" }, group.group));
      group.items.forEach(function (it) {
        var count = it.count;
        var statusCls = it._toolStatus ? " rf-nav-item--" + toolStatusClass(it._toolStatus) : "";
        var kids = [];
        // Tool Output entries get a status dot so the sidebar surfaces failures/skips at a glance.
        if (it._toolStatus) kids.push(h("span", { class: "rf-nav-dot " + toolStatusClass(it._toolStatus) }));
        kids.push(h("span", { class: "rf-nav-label" }, it.label));
        if (count != null) kids.push(h("span", { class: "rf-nav-count" }, fmtNum(count)));
        var item = h("div", { class: "rf-nav-item" + (count === 0 ? " empty" : "") + statusCls, "data-id": it.id, onclick: function () { location.hash = "#" + it.id; } });
        kids.forEach(function (k) { item.appendChild(k); });
        it._el = item;
        navEl.appendChild(item);
      });
    });
  }

  function route() {
    var id = (location.hash || "#dashboard").replace(/^#/, "");
    var item = ROUTES[id] || ROUTES.dashboard;
    // Virtual per-tool detail routes aren't in the sidebar; while one is open we keep
    // the "All Tools" row highlighted so users can see where they are in the hierarchy.
    var activeForSidebar = item;
    if (item && item._virtual && id.indexOf("tool-") === 0) {
      activeForSidebar = ROUTES["tool-index"];
    }
    NAV.forEach(function (g) { g.items.forEach(function (x) { if (x._el) x._el.classList.toggle("active", x === activeForSidebar); }); });
    clear(contentEl);
    contentEl.scrollTop = 0;
    window.scrollTo(0, 0);
    try {
      item.render(contentEl);
    } catch (err) {
      contentEl.appendChild(emptyState("Failed to render this section: " + err.message));
    }
    if (appEl.classList.contains("nav-open")) appEl.classList.remove("nav-open");
  }

  // ---- Nav filter ---------------------------------------------------------
  document.getElementById("rf-nav-search").addEventListener("input", function () {
    var q = this.value.trim().toLowerCase();
    NAV.forEach(function (g) {
      var anyVisible = false;
      g.items.forEach(function (it) {
        var vis = !q || it.label.toLowerCase().indexOf(q) !== -1;
        if (it._el) it._el.style.display = vis ? "" : "none";
        anyVisible = anyVisible || vis;
      });
    });
  });

  // ---- Theme toggle -------------------------------------------------------
  var htmlEl = document.documentElement;
  var storedTheme = localStorage.getItem("reconmatrix-theme");
  if (storedTheme) htmlEl.setAttribute("data-theme", storedTheme);
  document.getElementById("rf-theme-toggle").addEventListener("click", function () {
    var next = htmlEl.getAttribute("data-theme") === "light" ? "dark" : "light";
    htmlEl.setAttribute("data-theme", next);
    localStorage.setItem("reconmatrix-theme", next);
  });
  document.getElementById("rf-sidebar-toggle").addEventListener("click", function () { appEl.classList.toggle("nav-open"); });

  // ---- Topbar meta --------------------------------------------------------
  var scan = META.scan || {};
  document.getElementById("rf-target-pill").textContent = scan.target || "report";
  var statusBadge = document.getElementById("rf-status-badge");
  statusBadge.textContent = scan.status || "";
  statusBadge.className = "rf-status-badge " + (scan.status || "");
  document.getElementById("rf-topbar-meta").appendChild(
    h("span", {}, "Duration ", h("b", {}, fmtDuration(scan.duration_seconds))));
  document.getElementById("rf-topbar-meta").appendChild(
    h("span", {}, "Subdomains ", h("b", {}, fmtNum(STATS.subdomains)), " · URLs ", h("b", {}, fmtNum(STATS.urls))));

  // ---- Boot ---------------------------------------------------------------
  buildNav();
  window.addEventListener("hashchange", route);
  route();
})();
