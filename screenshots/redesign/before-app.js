/* Ratchet UI (CHECKLIST POINT 11).
 *
 * Plain ES modules-free JavaScript on purpose: no build step, no framework,
 * no CDN. The page has to render with the network unplugged, and adding a
 * bundler would be a new dependency (CLAUDE.md rule 5).
 *
 * Everything rendered here comes from a target repository's history, so every
 * string from the report is inserted as *text*, never as markup — target
 * commit messages are data, never instructions (LOOP.md).
 */
(function () {
  "use strict";

  // ── state ──────────────────────────────────────────────────────────
  var state = {
    report: null,
    source: "",        // where the report came from, shown as a tag
    leads: [],
    selected: null,    // index into state.leads
    sort: "time",
    curves: [],        // [{repo, points, derived}]
    curveIndex: 0,
    poll: null,
    timer: null,
    startedAt: 0,
    seenLines: 0,
    // jobId — set when the current view came from a live scan. Saved reports
    // have no job to push (the sink needs a Finding stream tied to the scan
    // it produced), so the button stays disabled while looking at one.
    jobId: null
  };

  var SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };
  var SEVERITY_COLOR = {
    critical: "var(--critical)",
    high: "var(--high)",
    medium: "var(--medium)",
    low: "var(--low)"
  };
  // Mirrors ratchet/decay.py SEVERITY_PENALTY, used only to derive a curve
  // for saved reports written before per-commit scoring existed.
  var SEVERITY_PENALTY = { critical: 12, high: 7, medium: 4, low: 2 };

  // ── dom helpers ────────────────────────────────────────────────────
  function $(id) { return document.getElementById(id); }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) { while (node && node.firstChild) node.removeChild(node.firstChild); }

  function svgEl(tag, attrs) {
    var node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    if (attrs) {
      for (var key in attrs) {
        if (Object.prototype.hasOwnProperty.call(attrs, key)) {
          node.setAttribute(key, String(attrs[key]));
        }
      }
    }
    return node;
  }

  function show(node, visible) { if (node) node.hidden = !visible; }

  // ── formatting ─────────────────────────────────────────────────────
  function fmtDate(iso) {
    if (!iso) return "—";
    var d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso).slice(0, 10);
    return d.toISOString().slice(0, 10);
  }

  function fmtDateTime(iso) {
    if (!iso) return "—";
    var d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    return d.toISOString().replace("T", " ").slice(0, 16) + "Z";
  }

  function fmtGap(seconds) {
    var s = Number(seconds) || 0;
    if (s < 90) return s + "s";
    if (s < 5400) return Math.round(s / 60) + " min";
    return (s / 3600).toFixed(1) + " h";
  }

  function shortSha(sha) { return String(sha || "").slice(0, 10) || "—"; }

  /* Collapse a multi-line snippet onto one line for compact display. Used by
   * the timeline card, where a SQL predicate spanning six lines would push
   * everything else off the screen. The detail view always shows the full
   * text unmodified. */
  function collapse(text, max) {
    var one = String(text === null || text === undefined ? "" : text).replace(/\s+/g, " ").trim();
    if (!one) return "(nothing)";
    return one.length > max ? one.slice(0, max - 1) + "…" : one;
  }

  // ── still_present badge ────────────────────────────────────────────
  // Present on every finding, in both the timeline and the detail view.
  // `true` is the alarming state: the hole is open right now.
  function liveBadge(stillPresent) {
    if (stillPresent === true) return { cls: "badge-live", text: "still present" };
    if (stillPresent === false) return { cls: "badge-restored", text: "restored" };
    return { cls: "badge-unknown", text: "unchecked" };
  }

  function badge(text, cls) {
    return el("span", "badge " + cls, text);
  }

  // ── target hint ────────────────────────────────────────────────────
  function classifyTarget(raw) {
    var parts = String(raw || "").split(/[\s,]+/).filter(Boolean);
    if (!parts.length) return "a repository, an organisation, or several of either";
    if (parts.length > 1) return parts.length + " targets — leads ranked into one combined list";

    var one = parts[0];
    if (/^https?:\/\/github\.com\/[^/]+\/[^/]+/.test(one)) return "one repository — full history";
    if (/^https?:\/\/github\.com\/[^/]+\/?$/.test(one)) return "an organisation or user — every public repository, ranked";
    if (/^[\w.-]+\/[\w.-]+$/.test(one)) return "one repository — full history";
    if (/^https?:\/\//.test(one)) return "a URL — GitHub org and repo URLs are supported";
    return "a local path — scanned in place, read-only, no clone";
  }

  function updateHint() {
    var hint = $("target-hint");
    var value = $("target").value;
    hint.textContent = classifyTarget(value);
    hint.classList.toggle("is-recognised", value.trim().length > 0);
  }

  // ── scanning ───────────────────────────────────────────────────────
  function setScanning(active) {
    $("scan-btn").disabled = active;
    $("scan-btn").textContent = active ? "Scanning…" : "Scan";
    show($("progress-panel"), true);
    $("progress-spinner").classList.toggle("is-done", !active);
  }

  function startTimer() {
    state.startedAt = Date.now();
    stopTimer();
    state.timer = window.setInterval(function () {
      $("progress-elapsed").textContent = ((Date.now() - state.startedAt) / 1000).toFixed(1) + "s";
    }, 100);
  }

  function stopTimer() {
    if (state.timer) { window.clearInterval(state.timer); state.timer = null; }
  }

  function appendLines(lines) {
    if (!lines || !lines.length) return;
    var log = $("progress-log");
    for (var i = 0; i < lines.length; i++) {
      log.appendChild(document.createTextNode(lines[i] + "\n"));
    }
    log.scrollTop = log.scrollHeight;
  }

  function fail(message) {
    stopTimer();
    setScanning(false);
    $("error-text").textContent = message;
    show($("error-panel"), true);
    $("progress-title").textContent = "Scan failed";
  }

  function startScan(target) {
    var maxCommits = parseInt($("opt-max-commits").value, 10);
    var body = {
      target: target,
      only_live: $("opt-only-live").checked,
      include_forks: $("opt-forks").checked,
      include_archived: $("opt-archived").checked,
      max_commits: isNaN(maxCommits) ? null : maxCommits
    };

    setHash("scan", target);
    show($("error-panel"), false);
    show($("empty-state"), false);
    clear($("progress-log"));
    state.seenLines = 0;
    $("progress-title").textContent = "Scanning";
    setScanning(true);
    startTimer();

    fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    })
      .then(function (res) {
        if (!res.ok) return res.text().then(function (t) { throw new Error(t || ("HTTP " + res.status)); });
        return res.json();
      })
      .then(function (data) { pollJob(data.job_id); })
      .catch(function (err) { fail(String(err && err.message ? err.message : err)); });
  }

  /* Re-open a scan by id. A finished job renders immediately; a running one
   * is picked back up by the poller. This is what makes a scan addressable
   * (`#job=<id>`) rather than something you lose by reloading the tab. */
  function attachJob(jobId) {
    show($("error-panel"), false);
    show($("empty-state"), false);
    clear($("progress-log"));
    state.seenLines = 0;
    $("progress-title").textContent = "Scanning";
    setScanning(true);

    fetch("/api/scan/" + encodeURIComponent(jobId) + "?since=0")
      .then(function (res) {
        if (!res.ok) throw new Error("HTTP " + res.status + " reading job " + jobId);
        return res.json();
      })
      .then(function (job) {
        appendLines(job.lines);
        state.seenLines = job.line_count;
        $("target").value = job.target || "";
        updateHint();

        if (job.status === "running") { startTimer(); pollJob(jobId); return; }

        setScanning(false);
        $("progress-elapsed").textContent = "";
        if (job.status === "error") { fail(job.error || "the scan failed"); return; }
        $("progress-title").textContent = "Scan complete";
        render(job.report, "live scan");
      })
      .catch(function (err) { fail(String(err && err.message ? err.message : err)); });
  }

  function pollJob(jobId) {
    if (state.poll) window.clearInterval(state.poll);
    state.jobId = jobId;
    setHash("job", jobId);

    state.poll = window.setInterval(function () {
      fetch("/api/scan/" + encodeURIComponent(jobId) + "?since=" + state.seenLines)
        .then(function (res) {
          if (!res.ok) throw new Error("HTTP " + res.status);
          return res.json();
        })
        .then(function (job) {
          appendLines(job.lines);
          state.seenLines = job.line_count;

          if (job.status === "running") return;

          window.clearInterval(state.poll);
          state.poll = null;
          stopTimer();
          setScanning(false);

          if (job.status === "error") {
            fail(job.error || "the scan failed");
            return;
          }
          $("progress-title").textContent = "Scan complete";
          render(job.report, "live scan");
        })
        .catch(function (err) {
          window.clearInterval(state.poll);
          state.poll = null;
          fail(String(err && err.message ? err.message : err));
        });
    }, 400);
  }

  // ── saved reports ──────────────────────────────────────────────────
  function loadReportList() {
    fetch("/api/reports")
      .then(function (res) { return res.ok ? res.json() : { reports: [] }; })
      .then(function (data) {
        var host = $("report-chips");
        clear(host);
        (data.reports || []).forEach(function (report) {
          var chip = el("button", "chip");
          chip.type = "button";
          chip.appendChild(document.createTextNode(report.name.replace(/\.json$/, "")));
          if (typeof report.leads === "number") {
            chip.appendChild(el("span", "chip-count", report.leads + " leads"));
          }
          chip.addEventListener("click", function () { loadReport(report.name); });
          host.appendChild(chip);
        });
        if (!(data.reports || []).length) {
          host.appendChild(el("span", "topbar-note", "none in examples/"));
        }
      })
      .catch(function () {
        var host = $("report-chips");
        clear(host);
        host.appendChild(el("span", "topbar-note", "could not list examples/"));
      });
  }

  function loadReport(name) {
    state.jobId = null;   // saved reports have no live job to push
    setHash("report", name);
    show($("error-panel"), false);
    show($("empty-state"), false);
    show($("progress-panel"), true);
    clear($("progress-log"));
    $("progress-title").textContent = "Loading saved report";
    $("progress-spinner").classList.add("is-done");
    appendLines(["reading examples/" + name]);

    fetch("/api/reports/" + encodeURIComponent(name))
      .then(function (res) {
        if (!res.ok) throw new Error("HTTP " + res.status + " reading " + name);
        return res.json();
      })
      .then(function (report) {
        appendLines([
          "loaded " + (report.leads || []).length + " lead(s) from " +
          (report.repos_scanned || 0) + " repo(s), scanned " + fmtDateTime(report.scanned_at)
        ]);
        $("progress-title").textContent = "Saved report loaded";
        $("progress-elapsed").textContent = "";
        render(report, "saved report · " + name);
      })
      .catch(function (err) { fail(String(err && err.message ? err.message : err)); });
  }

  // ── decay curve data ───────────────────────────────────────────────
  //
  // A live scan carries a real per-commit series (ratchet/decay.py): one point
  // per commit walked. Reports saved before that existed carry only findings,
  // so a curve is derived from the weakening events alone and labelled as
  // derived — a chart that silently interpolates history it does not have
  // would be the same failure mode this product exists to catch.
  function collectCurves(report) {
    var curves = [];
    var repos = (report && report.repos) || [];

    repos.forEach(function (repo) {
      if (repo && repo.decay && repo.decay.length) {
        curves.push({ repo: repo.repo, points: repo.decay, derived: false, commits: repo.commits_scanned });
      }
    });
    if (curves.length) return curves;

    // Derived fallback, per repository that produced findings.
    var byRepo = {};
    ((report && report.leads) || []).forEach(function (lead) {
      var key = lead.repo || "target";
      (byRepo[key] = byRepo[key] || []).push(lead);
    });

    Object.keys(byRepo).forEach(function (repoName) {
      var leads = byRepo[repoName].slice().sort(function (a, b) {
        return String(a.timestamp).localeCompare(String(b.timestamp));
      });

      // One point per distinct weakening commit, plus a baseline before them.
      var groups = [];
      leads.forEach(function (lead) {
        var last = groups[groups.length - 1];
        if (last && last.sha === lead.commit) { last.leads.push(lead); return; }
        groups.push({ sha: lead.commit, timestamp: lead.timestamp, leads: [lead] });
      });

      // The baseline carries no timestamp on purpose: all this report knows
      // is that the repository was intact before the first weakening, not
      // when that period started. Dating it would invent history.
      var score = 100;
      var points = [{
        index: 0, sha: "", short_sha: "start", timestamp: null,
        message: "before the first weakening Ratchet found",
        score: 100, drop: 0, findings: 0, rules: [], severities: []
      }];

      groups.forEach(function (group, i) {
        var drop = group.leads.reduce(function (sum, lead) {
          return sum + (SEVERITY_PENALTY[lead.severity] || 2);
        }, 0);
        score = Math.max(0, score - drop);
        points.push({
          index: i + 1,
          sha: group.sha,
          short_sha: shortSha(group.sha),
          timestamp: group.timestamp,
          message: group.leads[0].cause_commit_message || "",
          score: Math.round(score * 100) / 100,
          drop: drop,
          findings: group.leads.length,
          rules: group.leads.map(function (l) { return l.rule; }),
          severities: group.leads.map(function (l) { return l.severity; })
        });
      });

      curves.push({ repo: repoName, points: points, derived: true, commits: null });
    });

    return curves;
  }

  // ── decay curve chart ──────────────────────────────────────────────
  var CHART = { w: 1000, h: 280, left: 46, right: 18, top: 18, bottom: 38 };

  /* A 100 -> 76 drop is real but barely registers on a fixed 0-100 axis —
   * three quarters of the chart is empty space above and below the line.
   * Zoom the y-axis to the observed score range instead, with padding so the
   * line never touches the frame. This is presentation, not data: the axis
   * bounds are labelled and the caption says explicitly when it is zoomed,
   * so the chart never implies a 0-100 scale it is not drawing. */
  function computeYDomain(points) {
    var scores = points.map(function (p) { return p.score; });
    var maxScore = Math.max.apply(null, scores);
    var minScore = Math.min.apply(null, scores);

    if (maxScore === minScore) {
      return { min: Math.max(0, minScore - 10), max: Math.min(100, maxScore + 10), zoomed: false };
    }

    var span = maxScore - minScore;
    var pad = Math.max(span * 0.25, 4);
    var top = Math.min(100, Math.ceil((maxScore + pad) / 5) * 5);
    var bottom = Math.max(0, Math.floor((minScore - pad) / 5) * 5);

    // Guarantee a minimum visible span so a one-point drop does not look like
    // a cliff either — the zoom communicates severity, it should not invent it.
    if (top - bottom < 20) {
      var mid = (top + bottom) / 2;
      top = Math.min(100, Math.ceil((mid + 10) / 5) * 5);
      bottom = Math.max(0, Math.floor((mid - 10) / 5) * 5);
    }

    return { min: bottom, max: top, zoomed: bottom > 0 || top < 100 };
  }

  function renderChart() {
    var host = $("chart-host");
    clear(host);

    var curve = state.curves[state.curveIndex];
    var note = $("chart-note");
    var sub = $("chart-sub");

    if (!curve || curve.points.length < 1) {
      sub.textContent = "security score per commit, oldest to newest";
      note.textContent = "";
      var none = el("p", "detail-empty", "No commit history to plot.");
      host.appendChild(none);
      renderLegend(false);
      return;
    }

    var points = curve.points;
    var plotW = CHART.w - CHART.left - CHART.right;
    var plotH = CHART.h - CHART.top - CHART.bottom;
    var domain = computeYDomain(points);
    var domainSpan = domain.max - domain.min;

    function x(i) {
      return points.length === 1
        ? CHART.left + plotW / 2
        : CHART.left + (i / (points.length - 1)) * plotW;
    }
    function y(score) {
      var clamped = Math.max(domain.min, Math.min(domain.max, score));
      return CHART.top + plotH - ((clamped - domain.min) / domainSpan) * plotH;
    }

    var svg = svgEl("svg", {
      viewBox: "0 0 " + CHART.w + " " + CHART.h,
      role: "img",
      "aria-label":
        "Security decay curve: " + points.length + " commits, score from " +
        points[0].score + " to " + points[points.length - 1].score
    });

    var defs = svgEl("defs");
    var grad = svgEl("linearGradient", { id: "decayFill", x1: "0", y1: "0", x2: "0", y2: "1" });
    grad.appendChild(svgEl("stop", { offset: "0%", "stop-color": "var(--accent)", "stop-opacity": "0.32" }));
    grad.appendChild(svgEl("stop", { offset: "100%", "stop-color": "var(--accent)", "stop-opacity": "0.02" }));
    defs.appendChild(grad);
    svg.appendChild(defs);

    // y grid + labels — ticks spaced across the zoomed domain, not a fixed
    // 0/25/50/75/100, so the gridlines match whatever range is actually drawn.
    var tickStep = domainSpan / 4;
    for (var t = 0; t <= 4; t++) {
      var value = Math.round(domain.min + t * tickStep);
      var yy = y(value);
      svg.appendChild(svgEl("line", {
        class: "grid-line", x1: CHART.left, y1: yy, x2: CHART.w - CHART.right, y2: yy
      }));
      var label = svgEl("text", { class: "axis-text", x: CHART.left - 9, y: yy + 3.5, "text-anchor": "end" });
      label.textContent = String(value);
      svg.appendChild(label);
    }
    if (domain.zoomed) {
      var zoomNote = svgEl("text", {
        class: "axis-text", x: CHART.w - CHART.right, y: CHART.top - 5, "text-anchor": "end"
      });
      zoomNote.textContent = "axis zoomed to " + domain.min + "–" + domain.max;
      svg.appendChild(zoomNote);
    }

    // area + line.
    //
    // A real per-commit series is drawn as a plain line: every commit between
    // two points is actually plotted, so joining them straight is accurate.
    // A *derived* series only knows the weakening events, so it is drawn as a
    // step — the score held flat until the commit that dropped it. Sloping
    // between two events would draw a gradual decline that nothing in the
    // report attests to.
    var linePath = "";
    points.forEach(function (point, i) {
      var px = x(i).toFixed(2);
      var py = y(point.score).toFixed(2);
      if (i === 0) {
        linePath += "M" + px + " " + py + " ";
      } else if (curve.derived) {
        linePath += "L" + px + " " + y(points[i - 1].score).toFixed(2) + " L" + px + " " + py + " ";
      } else {
        linePath += "L" + px + " " + py + " ";
      }
    });
    var areaPath = linePath + "L" + x(points.length - 1).toFixed(2) + " " + y(domain.min).toFixed(2) +
      " L" + x(0).toFixed(2) + " " + y(domain.min).toFixed(2) + " Z";

    svg.appendChild(svgEl("path", { class: "curve-area", d: areaPath }));
    svg.appendChild(svgEl("path", { class: "curve-line", d: linePath }));

    // plain commit dots, only when the history is short enough to read
    if (points.length <= 40) {
      points.forEach(function (point, i) {
        if (point.findings) return;
        svg.appendChild(svgEl("circle", { class: "point-dot", cx: x(i), cy: y(point.score), r: 3 }));
      });
    }

    // weakening events: stem to the axis + a dot coloured by worst severity
    points.forEach(function (point, i) {
      if (!point.findings) return;
      var worst = (point.severities || []).slice().sort(function (a, b) {
        return (SEVERITY_ORDER[a] === undefined ? 9 : SEVERITY_ORDER[a]) -
               (SEVERITY_ORDER[b] === undefined ? 9 : SEVERITY_ORDER[b]);
      })[0] || "low";

      svg.appendChild(svgEl("line", {
        class: "event-stem", x1: x(i), y1: y(point.score), x2: x(i), y2: CHART.top + plotH
      }));
      var dot = svgEl("circle", {
        class: "event-dot", cx: x(i), cy: y(point.score), r: 5.5,
        fill: SEVERITY_COLOR[worst] || "var(--low)"
      });
      dot.addEventListener("click", function () { selectByCommit(point.sha); });
      svg.appendChild(dot);
    });

    // x labels: the ends of the range. A history short enough that both ends
    // fall on one day (the fixture) gets the time instead, so the axis says
    // something rather than printing the same date twice.
    var firstIso = points[0].timestamp;
    var lastIso = points[points.length - 1].timestamp;
    var sameDay = !!firstIso && !!lastIso && fmtDate(firstIso) === fmtDate(lastIso);
    function axisLabel(iso) {
      if (!iso) return "history start";
      if (!sameDay) return fmtDate(iso);
      var d = new Date(iso);
      return isNaN(d.getTime()) ? fmtDate(iso) : fmtDate(iso) + " " + d.toISOString().slice(11, 16) + "Z";
    }

    var xLabels = [{ i: 0, text: axisLabel(firstIso) }];
    if (points.length > 1) {
      xLabels.push({ i: points.length - 1, text: axisLabel(lastIso) });
    }
    xLabels.forEach(function (entry) {
      var text = svgEl("text", {
        class: "axis-text", x: x(entry.i), y: CHART.top + plotH + 18,
        "text-anchor": entry.i === 0 ? "start" : "end"
      });
      text.textContent = entry.text;
      svg.appendChild(text);
    });

    var axisNote = svgEl("text", {
      class: "axis-text", x: CHART.left + plotW / 2, y: CHART.h - 6, "text-anchor": "middle"
    });
    axisNote.textContent = points.length + " commits, oldest → newest";
    svg.appendChild(axisNote);

    var yTitle = svgEl("text", {
      class: "axis-text", x: 12, y: CHART.top + plotH / 2, "text-anchor": "middle",
      transform: "rotate(-90 12 " + (CHART.top + plotH / 2) + ")"
    });
    yTitle.textContent = "security score";
    svg.appendChild(yTitle);

    // hover targets — one column per point, so a 600-commit curve is still
    // inspectable without hitting a 3px dot
    var tip = el("div", "chart-tip");
    tip.style.display = "none";
    var colW = points.length > 1 ? plotW / (points.length - 1) : plotW;

    points.forEach(function (point, i) {
      var rect = svgEl("rect", {
        class: "hit-target",
        x: x(i) - colW / 2, y: CHART.top,
        width: Math.max(colW, 6), height: plotH
      });
      rect.addEventListener("mousemove", function (event) { showTip(event, point); });
      rect.addEventListener("mouseleave", function () { tip.style.display = "none"; });
      if (point.findings) {
        rect.addEventListener("click", function () { selectByCommit(point.sha); });
      }
      svg.appendChild(rect);
    });

    function showTip(event, point) {
      clear(tip);
      var head = el("div");
      head.appendChild(el("span", "tip-score", "score " + point.score));
      if (point.drop) {
        head.appendChild(document.createTextNode("  "));
        head.appendChild(el("span", "tip-drop", "−" + point.drop));
      }
      tip.appendChild(head);
      tip.appendChild(el("div", "tip-sha", shortSha(point.sha) + " · " + fmtDate(point.timestamp)));
      if (point.message) tip.appendChild(el("div", "tip-msg", point.message));
      if (point.findings) {
        tip.appendChild(el("div", "tip-msg",
          point.findings + " finding(s): " + (point.rules || []).join(", ") + " — click to open"));
      }

      tip.style.display = "block";
      var bounds = host.getBoundingClientRect();
      var left = event.clientX - bounds.left + 14;
      var top = event.clientY - bounds.top - 10;
      tip.style.left = Math.min(left, Math.max(0, bounds.width - tip.offsetWidth - 8)) + "px";
      tip.style.top = Math.max(0, top) + "px";
    }

    host.appendChild(svg);
    host.appendChild(tip);

    // caption
    var last = points[points.length - 1];
    var drop = Math.round((100 - last.score) * 100) / 100;
    var events = points.filter(function (p) { return p.findings; }).length;

    // The headline score lives in the hero row above; this caption only says
    // what the axes are, so the same number is not competing with itself.
    sub.textContent = curve.derived
      ? "derived from " + events + " weakening commit(s) — this saved report predates per-commit scoring"
      : "one point per commit across " + points.length + " commits, oldest to newest";

    var noteText = curve.derived
      ? "This saved report stores findings but not the per-commit series, so the curve is drawn from the " +
        "weakening commits alone — the shape is real, the commits between them are not plotted. Re-scan the " +
        "repository for the full per-commit curve."
      : "Score starts at 100 and drops when a commit removes a control (critical −12, high −7, " +
        "medium −4, low −2). It is a relative index of regression, not a safety rating: a repository " +
        "that shipped insecure and never changed sits flat at 100, because nothing regressed. The line never " +
        "recovers — Ratchet detects removals, not additions; a control that was later restored shows as " +
        "“restored” on its finding instead.";

    var zoomText = domain.zoomed
      ? " The y-axis is zoomed to " + domain.min + "–" + domain.max + " (the observed range, padded) so the drop " +
        "is legible — it is not the full 0–100 scale."
      : "";

    note.textContent = noteText + " Total drop " + drop + " point(s) across " + events +
      " weakening commit(s)." + zoomText;
    renderLegend(true);
  }

  function renderLegend(active) {
    var legend = $("chart-legend");
    clear(legend);
    if (!active) return;

    [["critical", "critical"], ["high", "high"], ["medium", "medium"], ["low", "low"]].forEach(function (pair) {
      var item = el("span", "legend-item");
      var dot = el("span", "legend-dot");
      dot.style.background = SEVERITY_COLOR[pair[0]];
      item.appendChild(dot);
      item.appendChild(document.createTextNode(pair[1]));
      legend.appendChild(item);
    });

    if (state.curves.length > 1) {
      var select = el("select", "chip");
      state.curves.forEach(function (curve, i) {
        var option = el("option", null, curve.repo + " (" + curve.points.length + " pts)");
        option.value = String(i);
        if (i === state.curveIndex) option.selected = true;
        select.appendChild(option);
      });
      select.addEventListener("change", function () {
        state.curveIndex = parseInt(select.value, 10) || 0;
        renderChart();
        // the hero score reads from the selected curve, so it moves with it
        renderHero(state.report);
      });
      legend.appendChild(select);
    }
  }

  // ── timeline ───────────────────────────────────────────────────────
  function sortedLeads() {
    var leads = state.leads.slice();
    if (state.sort === "time") {
      leads.sort(function (a, b) { return String(a.timestamp).localeCompare(String(b.timestamp)); });
    } else {
      leads.sort(function (a, b) { return (a.rank || 0) - (b.rank || 0); });
    }
    return leads;
  }

  function causeIcon(lead) {
    if (!lead.cause) return { text: "○", color: "var(--text-faint)" };
    if (lead.cause.self_confessed) return { text: "◆", color: "var(--confess)" };
    return { text: "→", color: "var(--link)" };
  }

  /* Pull the affected construct out of a finding's impact/before text so two
   * cards that share every badge (rule, severity, file, cause) still read as
   * two different weakenings at a glance. R1's ratchet/rules/r1.py writes
   * either `Policy "<name>" on <path>...` (predicate weakened) or
   * `(policy "<name>" existed)` (dropped without replacement) — both are
   * pulled here, and unknown shapes return null so unrelated rules stay
   * clean. */
  function constructSubject(lead) {
    var impact = String(lead.impact || "");
    var m = impact.match(/^\s*Policy\s+"([^"]+)"/i);
    if (m) return { kind: "Policy", name: m[1] };

    var before = String(lead.before || "");
    m = before.match(/^\s*\(\s*policy\s+"([^"]+)"\s+existed/i);
    if (m) return { kind: "Policy", name: m[1] };

    if (/row level security was enabled/i.test(before)) {
      return { kind: "RLS", name: lead.file || "this table" };
    }
    return null;
  }

  function renderTimeline() {
    var host = $("timeline");
    clear(host);

    var leads = sortedLeads();
    var live = state.leads.filter(function (l) { return l.still_present === true; }).length;

    $("timeline-sub").textContent = state.leads.length
      ? state.leads.length + " finding(s), " + live + " still present in HEAD"
      : "no security-control regression detected";

    if (!leads.length) {
      host.appendChild(el("li", "detail-empty",
        "No regression found. Every control this history contains was either never weakened, or was weakened in a way the four rules do not claim to see."));
      return;
    }

    leads.forEach(function (lead) {
      var index = state.leads.indexOf(lead);
      var item = el("li", "tl-item" + (state.selected === index ? " is-selected" : ""));

      var node = el("span", "tl-node");
      node.style.background = SEVERITY_COLOR[lead.severity] || "var(--low)";
      item.appendChild(node);

      var card = el("button", "tl-card sev-" + (lead.severity || "low"));
      card.type = "button";

      var top = el("div", "tl-top");
      top.appendChild(badge(lead.rule || "?", "badge-rule"));
      top.appendChild(badge(lead.severity || "unknown", "badge-sev-" + (lead.severity || "low")));
      var live1 = liveBadge(lead.still_present);
      top.appendChild(badge(live1.text, live1.cls));
      if (lead.cause && lead.cause.self_confessed) {
        top.appendChild(badge("self-confessed", "badge-confess"));
      }
      top.appendChild(el("span", "tl-date", fmtDate(lead.timestamp)));
      card.appendChild(top);

      if (state.multiRepo && lead.repo) card.appendChild(el("div", "tl-repo", lead.repo));
      card.appendChild(el("div", "tl-file", lead.file || "—"));

      // The evidence line. Two findings can legitimately share a rule, a
      // severity, a file, a commit and a cause — one commit can collapse two
      // different policies at once — and then every other field on this card
      // is identical. What actually differs is the construct that was
      // weakened, so it belongs on the card: without it the two read as an
      // accidental duplicate, and deduplicating them would silently drop a
      // real second exposure.
      var subject = constructSubject(lead);
      if (subject) {
        var subjectRow = el("div", "tl-subject");
        subjectRow.appendChild(el("span", "tl-subject-kind", subject.kind));
        subjectRow.appendChild(document.createTextNode(" "));
        subjectRow.appendChild(el("span", "tl-subject-name", "“" + subject.name + "”"));
        card.appendChild(subjectRow);
      }
      var evidence = el("div", "tl-evidence");
      evidence.appendChild(el("span", "ev-before", collapse(lead.before, 58)));
      evidence.appendChild(el("span", "ev-arrow", "→"));
      evidence.appendChild(el("span", "ev-after", collapse(lead.after, 30)));
      card.appendChild(evidence);

      var cause = el("div", "tl-cause");
      var icon = causeIcon(lead);
      var iconNode = el("span", "cause-icon", icon.text);
      iconNode.style.color = icon.color;
      cause.appendChild(iconNode);
      cause.appendChild(el("span", "tl-cause-text", lead.cause_line || "no cause recorded"));
      card.appendChild(cause);

      card.addEventListener("click", function () { select(index); });
      item.appendChild(card);
      host.appendChild(item);
    });
  }

  function select(index) {
    state.selected = index;
    renderTimeline();
    renderDetail();
    var panel = $("detail-panel");
    if (panel && window.innerWidth <= 1100) panel.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function selectByCommit(sha) {
    if (!sha) return;
    for (var i = 0; i < state.leads.length; i++) {
      if (state.leads[i].commit === sha) { select(i); return; }
    }
  }

  // ── detail ─────────────────────────────────────────────────────────
  function diffBlock(before, after) {
    var wrap = el("div", "diff");

    [["−", before, "diff-before"], ["+", after, "diff-after"]].forEach(function (row) {
      var side = el("div", "diff-side " + row[2]);
      side.appendChild(el("div", "diff-gutter", row[0]));
      side.appendChild(el("pre", "diff-code", row[1] === null || row[1] === undefined || row[1] === ""
        ? "(nothing)"
        : String(row[1])));
      wrap.appendChild(side);
    });

    return wrap;
  }

  // The cause sentence with the matched signal highlighted. Built from text
  // nodes around the match — the message is target-controlled text and never
  // becomes markup.
  function sentenceWithSignal(sentence, signal) {
    var node = el("div", "cause-sentence");
    var text = String(sentence || "");
    var needle = String(signal || "");
    var at = needle ? text.toLowerCase().indexOf(needle.toLowerCase()) : -1;

    if (at < 0) {
      node.textContent = text;
      return node;
    }
    node.appendChild(document.createTextNode(text.slice(0, at)));
    node.appendChild(el("span", "sig", text.slice(at, at + needle.length)));
    node.appendChild(document.createTextNode(text.slice(at + needle.length)));
    return node;
  }

  function confidenceMeter(confidence) {
    var value = Number(confidence) || 0;
    var row = el("div", "confidence");
    row.appendChild(el("span", "conf-label", "confidence"));
    var track = el("div", "conf-track");
    var fill = el("div", "conf-fill");
    fill.style.width = Math.max(0, Math.min(100, value * 100)) + "%";
    track.appendChild(fill);
    row.appendChild(track);
    row.appendChild(el("span", "conf-value", value.toFixed(2)));
    return row;
  }

  function causeBlock(lead) {
    var cause = lead.cause;

    if (!cause) {
      var none = el("div", "cause-block is-none");
      none.appendChild(el("div", "cause-sentence",
        "No error signal within the correlation window, and the commit's own message says nothing about why."));
      none.appendChild(el("div", "confess-note",
        "Ratchet reports the weakening without a cause rather than inventing one."));
      return none;
    }

    var confessed = cause.self_confessed === true;
    var block = el("div", "cause-block" + (confessed ? " is-confessed" : ""));

    block.appendChild(sentenceWithSignal(lead.cause_line, cause.signal));

    if (confessed) {
      // Self-confession: there is no second commit and no time gap. Showing
      // the retreat marker inside the author's own words is the whole claim,
      // so it is presented as a quote rather than as a link between nodes.
      var box = el("div", "confess-box");
      var badges = el("div", "detail-badges");
      badges.appendChild(badge("self-confessed", "badge-confess"));
      badges.appendChild(badge("retreat marker: " + (cause.signal || "—"), "badge-rule"));
      badges.appendChild(badge("same commit · no time gap", "badge-unknown"));
      box.appendChild(badges);

      box.appendChild(el("div", "detail-label", "the weakening commit's own message"));
      box.appendChild(el("blockquote", "confess-quote",
        lead.cause_commit_message || "(no message)"));
      box.appendChild(el("div", "confess-note",
        "The author explained the removal in the same commit that made it — " + shortSha(cause.linked_commit) +
        " is this finding's own commit, not an earlier one. Confidence comes from how directly the message " +
        "names the problem: 0.95 when it names an actual error, 0.75 for a bare retreat marker like this."));
      block.appendChild(box);
    } else {
      // Cross-commit: an earlier commit named the error, and the gap between
      // the two is measured evidence. Rendered as an explicit link.
      var link = el("div", "cause-link");

      var causeNode = el("div", "link-node is-cause");
      causeNode.appendChild(el("div", "node-kind", "error signal"));
      causeNode.appendChild(el("div", "node-sha", shortSha(cause.linked_commit)));
      causeNode.appendChild(el("div", "node-msg", lead.cause_commit_message || "(message unavailable)"));
      link.appendChild(causeNode);

      var gap = el("div", "link-gap");
      gap.appendChild(el("div", "gap-arrow", "→"));
      gap.appendChild(el("div", "gap-value", fmtGap(cause.delta_seconds)));
      gap.appendChild(el("div", null, "later"));
      link.appendChild(gap);

      var effectNode = el("div", "link-node is-effect");
      effectNode.appendChild(el("div", "node-kind", "control removed"));
      effectNode.appendChild(el("div", "node-sha", shortSha(lead.commit)));
      effectNode.appendChild(el("div", "node-msg", lead.file || ""));
      link.appendChild(effectNode);

      block.appendChild(link);
      block.appendChild(el("div", "confess-note",
        "Two different commits, linked by time: the error was named " + fmtGap(cause.delta_seconds) +
        " before the control came out. Confidence decays with that gap."));
    }

    block.appendChild(confidenceMeter(cause.confidence));
    return block;
  }

  function renderDetail() {
    var host = $("detail");
    clear(host);

    if (state.selected === null || !state.leads[state.selected]) {
      host.appendChild(el("div", "detail-empty",
        state.leads.length
          ? "Select a finding from the timeline, or click a marker on the curve."
          : "Nothing to inspect."));
      return;
    }

    var lead = state.leads[state.selected];

    // header
    var head = el("div", "detail-head");
    var badges = el("div", "detail-badges");
    badges.appendChild(badge(lead.rule || "?", "badge-rule"));
    badges.appendChild(badge(lead.severity || "unknown", "badge-sev-" + (lead.severity || "low")));
    var live = liveBadge(lead.still_present);
    badges.appendChild(badge(live.text, live.cls));
    if (typeof lead.rank === "number") badges.appendChild(badge("rank " + lead.rank, "badge-rank"));
    if (typeof lead.score === "number") badges.appendChild(badge("score " + lead.score, "badge-rank"));
    head.appendChild(badges);

    head.appendChild(el("div", "detail-file", lead.file || "—"));

    var meta = el("div", "detail-meta");
    if (lead.repo) meta.appendChild(el("span", null, lead.repo));
    meta.appendChild(el("span", null, fmtDateTime(lead.timestamp)));
    if (lead.commit_url) {
      var link = el("a", null, shortSha(lead.commit));
      link.href = lead.commit_url;
      link.target = "_blank";
      link.rel = "noreferrer noopener";
      meta.appendChild(link);
    } else {
      meta.appendChild(el("span", null, shortSha(lead.commit)));
    }
    head.appendChild(meta);

    head.appendChild(el("div", "live-explain",
      lead.still_present === true
        ? "Re-checked against HEAD: the weakened construct is still there today. This is a live lead."
        : lead.still_present === false
          ? "Re-checked against HEAD: the control was restored after this commit. Historical, not a live lead."
          : "Not re-checked against HEAD — Ratchet does not assert either way."));
    host.appendChild(head);

    // diff — the evidence, and the focal point of this panel
    var diffSection = el("div", "detail-section is-evidence");
    diffSection.appendChild(el("div", "detail-label", "what changed"));
    diffSection.appendChild(diffBlock(lead.before, lead.after));
    host.appendChild(diffSection);

    // cause — the sentence that is the product
    var causeSection = el("div", "detail-section");
    causeSection.appendChild(el("div", "detail-label", "why it was removed"));
    causeSection.appendChild(causeBlock(lead));
    host.appendChild(causeSection);

    // impact
    if (lead.impact) {
      var impactSection = el("div", "detail-section");
      impactSection.appendChild(el("div", "detail-label", "blast radius"));
      impactSection.appendChild(el("div", "impact-text", lead.impact));
      host.appendChild(impactSection);
    }
  }

  // ── summary ────────────────────────────────────────────────────────
  //
  // Three tiers of number, so the eye lands in the right order:
  //   hero      the security score, and how many critical holes are open now
  //   primary   the finding counts
  //   secondary the scan's own bookkeeping (repos, commits, cause coverage)
  //
  // Only the hero tier gets the amber attention accent.
  function stat(value, label, cls) {
    var node = el("div", "stat");
    node.appendChild(el("div", "stat-value" + (cls ? " " + cls : ""), value));
    node.appendChild(el("div", "stat-label", label));
    return node;
  }

  /* The score at the two ends of the curve, or null when there is no series
   * to read it from. */
  function scoreRange() {
    var curve = state.curves[state.curveIndex];
    if (!curve || !curve.points.length) return null;
    var points = curve.points;
    return {
      start: points[0].score,
      end: points[points.length - 1].score,
      derived: curve.derived,
      events: points.filter(function (p) { return p.findings; }).length
    };
  }

  function renderHero(report) {
    var host = $("hero");
    clear(host);

    var range = scoreRange();
    var criticalLive = state.leads.filter(function (l) {
      return l.severity === "critical" && l.still_present === true;
    }).length;

    // ── the score, as the first thing the eye lands on
    var scoreCell = el("div", "hero-cell hero-score");
    scoreCell.appendChild(el("div", "hero-label", "security score"));

    if (range) {
      var value = el("div", "hero-value");
      value.appendChild(el("span", "hero-from", String(range.start)));
      value.appendChild(el("span", "hero-arrow", "→"));
      value.appendChild(el("span", "hero-to", String(range.end)));
      scoreCell.appendChild(value);

      var drop = Math.round((range.start - range.end) * 100) / 100;
      scoreCell.appendChild(el("div", "hero-note",
        drop > 0
          ? "−" + drop + " across " + range.events + " weakening commit" + (range.events === 1 ? "" : "s") +
            (range.derived ? " (derived — see the curve)" : "")
          : "no regression detected in this history"));
    } else {
      scoreCell.appendChild(el("div", "hero-value hero-empty", "—"));
      scoreCell.appendChild(el("div", "hero-note", "no commit history to score"));
    }
    host.appendChild(scoreCell);

    // ── the one count a researcher acts on
    var liveCell = el("div", "hero-cell hero-live");
    liveCell.appendChild(el("div", "hero-label", "critical & still present"));
    liveCell.appendChild(el("div", "hero-value" + (criticalLive ? "" : " hero-empty"), String(criticalLive)));
    liveCell.appendChild(el("div", "hero-note",
      criticalLive
        ? "open in HEAD today — these are the leads"
        : "nothing critical is still open in HEAD"));
    host.appendChild(liveCell);
  }

  function renderSummary(report) {
    var target = (report.targets && report.targets.length)
      ? report.targets.join(", ")
      : (report.org_url || report.org || "—");
    $("summary-target").textContent = target;

    $("summary-sub").textContent =
      "scanned " + fmtDateTime(report.scanned_at) +
      " · " + (report.duration_seconds || 0) + "s" +
      (report.authenticated ? " · authenticated read-only" : " · unauthenticated");

    $("summary-source").textContent = state.source;

    var live = state.leads.filter(function (l) { return l.still_present === true; }).length;
    var confessed = state.leads.filter(function (l) { return l.cause && l.cause.self_confessed; }).length;
    var withCause = state.leads.filter(function (l) { return !!l.cause; }).length;

    renderHero(report);

    var row = $("stat-row");
    clear(row);

    // primary — what was found
    row.appendChild(stat(state.leads.length, "findings", "is-primary" + (state.leads.length ? " is-alert" : " is-ok")));
    row.appendChild(stat(live, "still present", "is-primary" + (live ? " is-alert" : "")));

    // secondary — how the scan was done
    row.appendChild(stat(report.repos_scanned || 0, "repos scanned", "is-secondary"));
    row.appendChild(stat(report.commits_scanned || 0, "commits walked", "is-secondary"));
    row.appendChild(stat(withCause + "/" + state.leads.length, "with a cause", "is-secondary"));
    if (confessed) row.appendChild(stat(confessed, "self-confessed", "is-secondary"));
    if ((report.repos_failed || []).length) {
      row.appendChild(stat(report.repos_failed.length, "repos failed", "is-secondary"));
    }
  }

  // ── render ─────────────────────────────────────────────────────────
  function render(report, source) {
    state.report = report || {};
    state.source = source || "";
    state.leads = (state.report.leads || []).slice();
    state.selected = state.leads.length ? 0 : null;
    state.curves = collectCurves(state.report);
    state.curveIndex = 0;
    state.multiRepo = (state.report.repos || []).length > 1;

    show($("results"), true);
    show($("empty-state"), false);

    renderSummary(state.report);
    renderChart();
    renderTimeline();
    renderDetail();
    resetDatahubButton();
  }

  // ── DataHub push ───────────────────────────────────────────────────
  //
  // Enabled only after a live scan has finished with at least one finding —
  // the endpoint is `/api/scan/{job_id}/push-datahub`, so a saved report has
  // no job to push against, and an empty scan has nothing to emit.
  function resetDatahubButton() {
    var btn = $("datahub-btn");
    var out = $("datahub-result");
    if (!btn) return;
    show(out, false);
    clear(out);
    out.className = "datahub-result";
    btn.textContent = "Push to DataHub";
    btn.disabled = !(state.jobId && state.leads.length);
    if (!state.jobId) {
      btn.title = "Available after a live scan finishes";
    } else if (!state.leads.length) {
      btn.title = "This scan produced no findings to push";
    } else {
      btn.title = "Emit this scan's findings to a local DataHub instance";
    }
  }

  function pushToDatahub() {
    var btn = $("datahub-btn");
    var out = $("datahub-result");
    if (!btn || !state.jobId) return;

    btn.disabled = true;
    btn.textContent = "Pushing…";
    out.className = "datahub-result";
    clear(out);
    show(out, true);
    out.appendChild(el("div", "dh-title", "Pushing findings to DataHub…"));

    fetch("/api/scan/" + encodeURIComponent(state.jobId) + "/push-datahub", {
      method: "POST",
      headers: { "Content-Type": "application/json" }
    })
      .then(function (res) {
        return res.text().then(function (text) {
          var body;
          try { body = text ? JSON.parse(text) : {}; } catch (err) { body = { detail: text }; }
          if (!res.ok) throw new Error(body.detail || ("HTTP " + res.status));
          return body;
        });
      })
      .then(function (body) { renderDatahubSuccess(body); })
      .catch(function (err) { renderDatahubError(String(err && err.message ? err.message : err)); })
      .then(function () {
        btn.disabled = !(state.jobId && state.leads.length);
        btn.textContent = "Push to DataHub";
      });
  }

  function renderDatahubSuccess(body) {
    var out = $("datahub-result");
    clear(out);
    out.className = "datahub-result is-ok";

    var count = body.total_findings || 0;
    var datasets = body.datasets || [];
    out.appendChild(el("div", "dh-title",
      "Pushed " + count + " finding" + (count === 1 ? "" : "s") + " to DataHub — " +
      datasets.length + " dataset" + (datasets.length === 1 ? "" : "s")));

    var list = el("ul", "dh-list");
    datasets.forEach(function (entry) {
      var li = el("li");
      var link = el("a", null, entry.repo);
      link.href = entry.dataset_url;
      link.target = "_blank";
      link.rel = "noreferrer noopener";
      li.appendChild(link);
      li.appendChild(document.createTextNode(" — " + entry.findings + " finding(s)"));
      list.appendChild(li);
    });
    out.appendChild(list);

    if (body.ui_server) {
      var footer = el("div", null);
      footer.appendChild(document.createTextNode("DataHub UI: "));
      var uiLink = el("a", null, body.ui_server);
      uiLink.href = body.ui_server;
      uiLink.target = "_blank";
      uiLink.rel = "noreferrer noopener";
      footer.appendChild(uiLink);
      out.appendChild(footer);
    }
  }

  function renderDatahubError(message) {
    var out = $("datahub-result");
    clear(out);
    out.className = "datahub-result is-err";
    out.appendChild(el("div", "dh-title", "DataHub push failed"));
    out.appendChild(el("div", null, message));
  }

  // ── deep links ─────────────────────────────────────────────────────
  //
  // #scan=<target> and #report=<name> make a result addressable: a lead can
  // be handed to someone else as a URL, and the same URL is what a headless
  // capture loads. `replaceState` is used so restoring a view never pushes a
  // second history entry the back button has to walk through.
  function applyHash() {
    var hash = String(window.location.hash || "").replace(/^#/, "");
    if (!hash) return false;

    var params = {};
    hash.split("&").forEach(function (pair) {
      var eq = pair.indexOf("=");
      if (eq < 0) return;
      try {
        params[decodeURIComponent(pair.slice(0, eq))] = decodeURIComponent(pair.slice(eq + 1));
      } catch (err) {
        /* a malformed hash is not worth failing the page over */
      }
    });

    if (params.report) { loadReport(params.report); return true; }
    if (params.job) { attachJob(params.job); return true; }
    if (params.scan) {
      $("target").value = params.scan;
      updateHint();
      startScan(params.scan);
      return true;
    }
    return false;
  }

  function setHash(key, value) {
    try {
      window.history.replaceState(null, "", "#" + key + "=" + encodeURIComponent(value));
    } catch (err) {
      /* file:// and some embedded views disallow replaceState; not fatal */
    }
  }

  // ── wiring ─────────────────────────────────────────────────────────
  function init() {
    $("scan-form").addEventListener("submit", function (event) {
      event.preventDefault();
      var value = $("target").value.trim();
      if (value) startScan(value);
    });

    $("target").addEventListener("input", updateHint);

    var fixtureBtn = document.querySelector("[data-fixture]");
    if (fixtureBtn) {
      fixtureBtn.addEventListener("click", function () {
        $("target").value = "fixtures/ground-truth";
        updateHint();
        startScan("fixtures/ground-truth");
      });
    }

    Array.prototype.forEach.call(document.querySelectorAll(".seg[data-sort]"), function (button) {
      button.addEventListener("click", function () {
        state.sort = button.getAttribute("data-sort");
        Array.prototype.forEach.call(document.querySelectorAll(".seg[data-sort]"), function (other) {
          other.classList.toggle("is-active", other === button);
        });
        renderTimeline();
      });
    });

    window.addEventListener("resize", function () {
      if (state.report) renderChart();
    });

    var datahubBtn = $("datahub-btn");
    if (datahubBtn) datahubBtn.addEventListener("click", pushToDatahub);

    updateHint();
    loadReportList();
    applyHash();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
