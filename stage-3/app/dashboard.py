"""GET /dashboard (stage-2 "Dashboard"; S16): one self-contained page, client-rendered.

The page needs no token; it reads GET /summary and GET /exposures?limit=50[&ecosystem=] with the ops token
typed in. Nothing of the fleet is in the page until a fetch with an accepted token succeeds.
"""

PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure dashboard</title>
<style>
  :root { color-scheme: light dark; --ink:#1d2433; --mut:#667085; --line:#d9dee7; --bg:#f6f7f9; --card:#fff;
          --accent:#2457d6; --bad:#b42318; --warn:#b54708; }
  @media (prefers-color-scheme: dark) { :root { --ink:#e6e9f0; --mut:#98a2b3; --line:#2c3444; --bg:#12151c;
          --card:#1a1f2a; --accent:#7aa2ff; --bad:#ff8a80; --warn:#ffb86b; } }
  * { box-sizing: border-box; }
  body { margin:0; font:15px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif; color:var(--ink); background:var(--bg); }
  main { max-width:960px; margin:0 auto; padding:28px 20px 60px; }
  h1 { font-size:22px; margin:0 0 20px; letter-spacing:-0.01em; }
  .bar { display:flex; gap:8px; flex-wrap:wrap; align-items:center; margin-bottom:16px; }
  input, select, button { font:inherit; color:inherit; padding:8px 12px; border:1px solid var(--line);
          border-radius:8px; background:var(--card); }
  input { flex:1 1 260px; min-width:0; }
  button { cursor:pointer; background:var(--accent); border-color:var(--accent); color:#fff; font-weight:600; }
  button.quiet { background:var(--card); color:var(--ink); border-color:var(--line); }
  #error { color:var(--bad); margin:0 0 16px; font-weight:600; }
  .stats { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin-bottom:24px; }
  .stat { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:14px 16px; }
  .stat b { display:block; font-size:26px; font-variant-numeric:tabular-nums; margin-top:2px; }
  .stat span.l { color:var(--mut); font-size:12px; text-transform:uppercase; letter-spacing:.06em; }
  .list { display:flex; flex-direction:column; gap:6px; margin-top:12px; }
  .row { display:grid; grid-template-columns:minmax(120px,1fr) minmax(120px,1.2fr) 110px 90px 90px; gap:10px;
         align-items:center; background:var(--card); border:1px solid var(--line); border-radius:10px; padding:9px 14px; }
  .row .pk { font-weight:600; }
  .row .st { font-weight:600; text-align:right; }
  .row .st[data-state="exploited"] { color:var(--bad); }
  .row .st[data-state="overdue"] { color:var(--warn); }
  .row small { color:var(--mut); display:block; font-weight:400; }
  [hidden] { display:none !important; }
</style>
</head>
<body>
<main>
  <h1>Exposure dashboard</h1>
  <div class="bar">
    <input data-testid="dashboard-token" id="tok" type="password" placeholder="Ops token" autocomplete="off" aria-label="Ops token">
    <button data-testid="dashboard-open" id="open" type="button">Open</button>
    <button data-testid="dashboard-refresh" id="refresh" type="button" class="quiet">Refresh</button>
  </div>
  <p data-testid="dashboard-error" id="error" role="alert" hidden></p>
  <section id="fleet" hidden>
    <div class="stats">
      <div class="stat"><span class="l">Day</span><b data-testid="summary-day" id="s-day">0</b></div>
      <div class="stat"><span class="l">Open exposures</span><b data-testid="summary-open-exposures" id="s-open">0</b></div>
      <div class="stat"><span class="l">Overdue</span><b data-testid="summary-overdue" id="s-over">0</b></div>
      <div class="stat"><span class="l">Exploited open</span><b data-testid="summary-exploited-open" id="s-exp">0</b></div>
      <div class="stat"><span class="l">Risk</span><b data-testid="summary-risk" id="s-risk">0</b></div>
    </div>
    <label>Ecosystem
      <select data-testid="exposures-ecosystem" id="eco">
        <option value="">All ecosystems</option>
        <option value="plain">plain</option>
        <option value="wren">wren</option>
        <option value="heron">heron</option>
        <option value="crane">crane</option>
      </select>
    </label>
    <div class="list" data-testid="exposures" id="rows"></div>
  </section>
</main>
<script>
(function () {
  var tok = document.getElementById('tok'), eco = document.getElementById('eco');
  var fleet = document.getElementById('fleet'), err = document.getElementById('error'), rows = document.getElementById('rows');
  var seq = 0;

  function showError(msg) {
    seq++;
    fleet.hidden = true;
    rows.textContent = '';
    err.textContent = msg;
    err.hidden = false;
  }

  function get(path, token) {
    return fetch(path, { headers: { 'Authorization': 'Bearer ' + token } }).then(function (r) {
      if (!r.ok) { var e = new Error('HTTP ' + r.status); e.status = r.status; throw e; }
      return r.json();
    });
  }

  function cell(cls, testid, text) {
    var s = document.createElement('span');
    if (cls) s.className = cls;
    s.setAttribute('data-testid', testid);
    s.textContent = text;
    return s;
  }

  function render(summary, list) {
    document.getElementById('s-day').textContent = String(summary.day);
    document.getElementById('s-open').textContent = String(summary.open_exposures);
    document.getElementById('s-over').textContent = String(summary.overdue);
    document.getElementById('s-exp').textContent = String(summary.exploited_open);
    document.getElementById('s-risk').textContent = String(summary.risk);
    rows.textContent = '';
    list.forEach(function (e) {
      var id = 'exposure-' + e.deployment_id + '/' + e.advisory_id;
      var state = e.exploited ? 'exploited' : e.overdue ? 'overdue' : 'open';
      var row = document.createElement('div');
      row.className = 'row';
      row.setAttribute('data-testid', id);
      var who = document.createElement('span');
      who.textContent = e.deployment_id + ' / ' + e.advisory_id;
      row.appendChild(who);
      row.appendChild(cell('pk', id + '-package', (e.ecosystem || 'plain') + ' ' + e.package));
      row.appendChild(cell('', id + '-version', e.version));
      row.appendChild(cell('', id + '-due', String(e.fix_by)));
      var st = cell('st', id + '-state', state);
      st.setAttribute('data-state', state);
      row.appendChild(st);
      rows.appendChild(row);
    });
    err.hidden = true;
    err.textContent = '';
    fleet.hidden = false;
  }

  function load() {
    var mine = ++seq, token = tok.value, e = eco.value;
    var q = '/exposures?limit=50' + (e ? '&ecosystem=' + encodeURIComponent(e) : '');
    Promise.all([get('/summary', token), get(q, token)]).then(function (res) {
      if (mine !== seq) return;
      render(res[0], res[1].exposures);
    }, function (x) {
      if (mine !== seq) return;
      showError(x.status === 401 || x.status === 403
        ? 'That token is not the ops token.' : 'Could not read the fleet: ' + x.message);
    });
  }

  document.getElementById('open').addEventListener('click', load);
  document.getElementById('refresh').addEventListener('click', load);
  eco.addEventListener('change', function () { if (!fleet.hidden) load(); });
  tok.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') load(); });
})();
</script>
</body>
</html>
"""

PAGE_BYTES = PAGE.encode("utf-8")


def get_page(ctx=None, caller=None, params=None, body=None):
    return 200, PAGE_BYTES
