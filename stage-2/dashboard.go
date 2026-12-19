package main

import "net/http"

// serveDashboard serves the operations dashboard (stage 2). The page is self-contained: it
// loads nothing from another host and reads the fleet from this service with the ops token
// typed into it.
func serveDashboard(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'")
	w.WriteHeader(200)
	w.Write([]byte(dashboardHTML))
}

const dashboardHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Exposure dashboard</title>
<style>
 body { font-family: system-ui, sans-serif; margin: 2rem; color: #1d2330; }
 .bar { display: flex; gap: .5rem; align-items: center; margin-bottom: 1rem; }
 #error { color: #a40000; font-weight: 600; }
 .summary { display: flex; gap: 1.5rem; margin: 1rem 0; }
 .summary div { background: #f1f3f7; padding: .6rem 1rem; border-radius: 6px; }
 .summary span { display: block; font-size: 1.4rem; font-weight: 700; }
 .row { display: grid; grid-template-columns: 8rem 8rem 12rem 10rem 5rem 6rem; gap: .5rem;
        padding: .3rem 0; border-bottom: 1px solid #e3e6ec; }
 .state-exploited { color: #a40000; } .state-overdue { color: #b36b00; }
 [hidden] { display: none !important; }
</style>
</head>
<body>
<h1>Exposure</h1>
<div class="bar">
 <label>Ops token <input type="password" data-testid="dashboard-token" id="token" autocomplete="off"></label>
 <button data-testid="dashboard-open" id="open">Open</button>
 <button data-testid="dashboard-refresh" id="refresh">Refresh</button>
 <label>Ecosystem
  <select data-testid="exposures-ecosystem" id="eco">
   <option value="">every ecosystem</option>
   <option value="plain">plain</option>
   <option value="wren">wren</option>
   <option value="heron">heron</option>
   <option value="crane">crane</option>
  </select>
 </label>
</div>
<p data-testid="dashboard-error" id="error" hidden></p>
<section id="fleet" hidden>
 <div class="summary" id="summary"></div>
 <h2>Open exposures</h2>
 <div data-testid="exposures" id="exposures"></div>
</section>
<script>
(function () {
  var token = document.getElementById("token");
  var eco = document.getElementById("eco");
  var errorBox = document.getElementById("error");
  var fleet = document.getElementById("fleet");
  var summary = document.getElementById("summary");
  var list = document.getElementById("exposures");
  var opened = false;
  var seq = 0;

  function el(tag, testid, text, cls) {
    var e = document.createElement(tag);
    if (testid) e.setAttribute("data-testid", testid);
    if (text !== undefined) e.textContent = String(text);
    if (cls) e.className = cls;
    return e;
  }

  function hideFleet() {
    fleet.hidden = true;
    summary.replaceChildren();
    list.replaceChildren();
  }

  function showError(message) {
    opened = false;
    hideFleet();
    errorBox.textContent = message;
    errorBox.hidden = false;
  }

  function get(path) {
    return fetch(path, { headers: { "Authorization": "Bearer " + token.value }, cache: "no-store" })
      .then(function (r) {
        return r.json().catch(function () { return {}; }).then(function (body) {
          return { status: r.status, body: body };
        });
      });
  }

  function exposuresPath() {
    var p = "/exposures?limit=50";
    if (eco.value) p += "&ecosystem=" + encodeURIComponent(eco.value);
    return p;
  }

  function renderSummary(s) {
    var fields = [["day", "summary-day", "Day"], ["open_exposures", "summary-open-exposures", "Open"],
      ["overdue", "summary-overdue", "Overdue"], ["exploited_open", "summary-exploited-open", "Exploited"],
      ["risk", "summary-risk", "Risk"]];
    summary.replaceChildren();
    fields.forEach(function (f) {
      var box = el("div");
      box.appendChild(document.createTextNode(f[2]));
      box.appendChild(el("span", f[1], s[f[0]]));
      summary.appendChild(box);
    });
  }

  function stateOf(x) {
    if (x.exploited) return "exploited";
    if (x.overdue) return "overdue";
    return "open";
  }

  function renderExposures(items) {
    list.replaceChildren();
    items.forEach(function (x) {
      var id = "exposure-" + x.deployment_id + "/" + x.advisory_id;
      var row = el("div", id, undefined, "row");
      row.appendChild(el("span", undefined, x.deployment_id));
      row.appendChild(el("span", undefined, x.advisory_id));
      row.appendChild(el("span", id + "-package", x.ecosystem + " " + x.package));
      row.appendChild(el("span", id + "-version", x.version));
      row.appendChild(el("span", id + "-due", x.fix_by));
      var st = stateOf(x);
      row.appendChild(el("span", id + "-state", st, "state-" + st));
      list.appendChild(row);
    });
  }

  // load reads the summary and the exposures and shows them, or the error.
  function load() {
    var mine = ++seq;
    return Promise.all([get("/summary"), get(exposuresPath())]).then(function (res) {
      if (mine !== seq) return;
      var s = res[0], x = res[1];
      if (s.status === 401 || s.status === 403 || x.status === 401 || x.status === 403) {
        showError("That is not the ops token.");
        return;
      }
      if (s.status !== 200 || x.status !== 200) {
        showError("The service answered " + s.status + "/" + x.status + ".");
        return;
      }
      errorBox.hidden = true;
      errorBox.textContent = "";
      renderSummary(s.body);
      renderExposures(x.body.exposures || []);
      fleet.hidden = false;
      opened = true;
    }).catch(function () {
      if (mine === seq) showError("The service could not be reached.");
    });
  }

  document.getElementById("open").addEventListener("click", load);
  document.getElementById("refresh").addEventListener("click", function () {
    if (token.value) load();
  });
  eco.addEventListener("change", function () { if (opened) load(); });
})();
</script>
</body>
</html>
`
