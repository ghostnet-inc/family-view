/* Family accounts — a read-only page. It fetches two files of its own (version.json, then
   data.enc.json), opens the data in this browser with the password, and draws it. Nothing is ever sent anywhere: no form, no write, no other
   address. Text goes in with textContent only. */
(function () {
  "use strict";

  /* Constants are written as expressions on purpose: the page's files may hold no run of 3+ digits. */
  var minIter = 6e5;
  var version = 1;
  var keyBits = 8 * 32;
  var fields = ["ct", "iter", "iv", "salt", "v"];
  var dbName = "family-accounts";
  var storeName = "k";
  var badText = "That password didn't work.";
  var missingText = "The page didn't load. Check the internet and reload.";
  var changedText = "The password changed — type the new one.";
  var emptyText = "Type the password to open the page.";
  var emailText = "No email needed — type only the password in the box.";
  var oldText = "This browser is too old to open the page. Please try Chrome, Edge or Safari, updated, or ask Ghost for help.";
  var otherText = "Something went wrong opening the page — please try again, or ask Ghost.";
  var badKey = new Error("bad key");           /* the one error that means a wrong password or a dead key */
  /* the code version this copy of the page was loaded with: index.html asks for app.js?v=<token> */
  var me = document.currentScript;
  var mine = me ? (/[?&]v=([a-p]+)$/.exec(me.getAttribute("src") || "") || [])[1] : undefined;

  /* A framed copy shows nothing (clickjacking): the body stays hidden and we try to break out. */
  if (window.top !== window.self) {
    try { window.top.location = window.self.location.href; } catch (e) { /* cross-origin: stay hidden */ }
    return;
  }
  /* A browser without what opening and drawing the page calls says so here, before the first fetch
     (a missing fetch left the page blank for good), and the box stays off: a right password typed on an
     old computer must never read as a wrong one. */
  function canOpen() {
    var s = window.crypto && window.crypto.subtle;
    return !!(s && s.importKey && s.deriveKey && s.decrypt && window.TextEncoder && window.Response
              && window.fetch && window.Promise && document.body.replaceChildren);
  }
  if (!canOpen()) {
    ["pw", "remember", "open"].forEach(function (id) { document.getElementById(id).disabled = true; });
    document.getElementById("msg").textContent = oldText;
    document.getElementById("msg").hidden = false;
    document.body.classList.remove("locked");
    return;
  }
  /* A phone can reopen a stale cached copy of this page: fresh data, old code. version.json names the
     current code; it is fetched no-store before the password screen shows, and on a mismatch the page
     moves once to ?v=<token> (a new address, so no cached copy can answer it). One move per token
     (a flag in sessionStorage); if storage throws, no move at all. Nothing has been typed yet. */
  var current = fetch("version.json", { cache: "no-store", credentials: "omit" })
    .then(function (r) { if (!r.ok) { throw new Error("no version"); } return r.json(); })
    .then(function (j) {
      var want = j && typeof j.v === "string" && /^[a-p]+$/.test(j.v) ? j.v : null;
      if (!want || want === mine) { return true; }
      try {
        if (window.sessionStorage.getItem("moved") === want) { return true; }
        window.sessionStorage.setItem("moved", want);
      } catch (e) { return true; }
      window.location.replace(window.location.pathname + "?v=" + want);
      return new Promise(function () {});        /* the page is leaving: show and draw nothing */
    }, function () { return true; });
  current.then(function () { document.body.classList.remove("locked"); });

  var $ = function (id) { return document.getElementById(id); };
  var env = null;
  var data = null;
  var remember = false;

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) { e.className = cls; }
    if (text !== undefined && text !== null) { e.textContent = String(text); }
    return e;
  }

  /* The prices line says "today" on the day the page was made; read later, it names that day. */
  function dated(line) {
    var made = new Date(data.made_at);
    if (made.toDateString() === new Date().toDateString()) { return line; }
    return line.replace("from today", "from " + made.toLocaleDateString(undefined, { month: "short", day: "numeric" }));
  }

  function canonical(pw) {
    return pw.toLowerCase().split(/\s+/).filter(Boolean).join(" ");
  }

  function bytes(b64) {
    var s = atob(b64);
    var out = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) { out[i] = s.charCodeAt(i); }
    return out;
  }

  function checkEnv(e) {
    if (!e || typeof e !== "object") { return false; }
    var keys = Object.keys(e).sort();
    if (keys.join(",") !== fields.join(",")) { return false; }
    if (e.v !== version) { return false; }
    if (typeof e.iter !== "number" || !Number.isInteger(e.iter) || e.iter < minIter) { return false; }
    return ["ct", "iv", "salt"].every(function (k) { return typeof e[k] === "string"; });
  }

  function aad(e) {
    return new TextEncoder().encode("family-share|v=" + e.v + "|iter=" + e.iter + "|salt=" + e.salt);
  }

  function deriveKey(pw, e) {
    var raw = new TextEncoder().encode(canonical(pw));
    return crypto.subtle.importKey("raw", raw, { name: "pbkdf2" }, false, ["deriveKey"]).then(function (base) {
      return crypto.subtle.deriveKey(
        { name: "pbkdf2", salt: bytes(e.salt), iterations: e.iter, hash: "sha-" + keyBits },
        base, { name: "aes-gcm", length: keyBits }, false, ["decrypt"]);
    });
  }

  /* Only the decrypt step's own OperationError (the tag check failed) becomes badKey. */
  function open(key, e) {
    return crypto.subtle.decrypt({ name: "aes-gcm", iv: bytes(e.iv), additionalData: aad(e) }, key, bytes(e.ct))
      .then(function (plain) { return new Response(plain).json(); },
        function (err) { throw err && err.name === "OperationError" ? badKey : err; });
  }

  /* ── Remember: a non-extractable key in IndexedDB, keyed to the salt (a new password = a new salt) ── */
  function db() {
    return new Promise(function (resolve, reject) {
      try {
        var req = indexedDB.open(dbName, 1);
        req.onupgradeneeded = function () { req.result.createObjectStore(storeName); };
        req.onsuccess = function () { resolve(req.result); };
        req.onerror = function () { reject(req.error); };
      } catch (err) { reject(err); }
    });
  }

  function store(mode, fn) {
    return db().then(function (d) {
      return new Promise(function (resolve, reject) {
        try {
          var tx = d.transaction(storeName, mode);
          var r = fn(tx.objectStore(storeName));
          tx.oncomplete = function () { d.close(); resolve(r && r.result); };
          tx.onerror = function () { d.close(); reject(tx.error); };
        } catch (err) { d.close(); reject(err); }
      });
    });
  }

  function saved() {
    return store("readonly", function (s) { return s.get("key"); }).catch(function () { return null; });
  }

  function keep(key, salt) {
    return store("readwrite", function (s) { return s.put({ key: key, salt: salt }, "key"); }).catch(function () { return null; });
  }

  function forget() {
    return store("readwrite", function (s) { return s.clear(); }).catch(function () { return null; });
  }

  /* ── drawing: plain words, no badges ── */
  function totalText(t) {
    if (t.kind === "amount") { return t.text; }
    return t.kind === "novalue" ? "No value yet" : "—";
  }

  function rowNode(r) {
    var row = el("div", "row");
    var sym = el("span", "sym", r.symbol);
    if (r.tag) { sym.appendChild(el("span", "tag", " · " + r.tag)); }
    if (r.price !== null) { sym.title = r.price + " each · " + r.price_label; }
    row.appendChild(sym);
    row.appendChild(el("span", "num", r.shares === null ? "" : r.shares));
    row.appendChild(r.value !== null ? el("span", "value", r.value) : el("span", "value hint", r.note || ""));
    return row;
  }

  function cardNode(c) {
    var card = el("article", "card");
    var head = el("div", "card-head");
    var title = el("p", "card-title", c.broker);
    title.appendChild(el("span", "kind", " · " + c.type));
    head.appendChild(title);
    head.appendChild(c.excluded ? el("span", "hint", c.excluded + " — not in totals") : el("span", "card-total", totalText(c.total)));
    card.appendChild(head);
    if (c.banked !== null) {
      var b = el("div", "row cash");
      b.appendChild(el("span", "sym", "Cash"));
      b.appendChild(el("span", "num", ""));
      b.appendChild(el("span", "value" + (c.banked_neg ? " neg" : ""), c.banked));
      card.appendChild(b);
    }
    if (c.subtotals) {
      /* both stocks and crypto: a head + subtotal per kind present, its rows in the card's order */
      sections.forEach(function (s) {
        if (!c.subtotals[s[0]]) { return; }
        var h = el("div", "row section");
        h.appendChild(el("span", "sym", s[1]));            /* spans 2 columns (app.css) — never cut on a phone */
        h.appendChild(el("span", "value", totalText(c.subtotals[s[0]])));
        card.appendChild(h);
        c.rows.forEach(function (r) { if (r.kind === s[0]) { card.appendChild(rowNode(r)); } });
      });
    } else {
      c.rows.forEach(function (r) { card.appendChild(rowNode(r)); });
    }
    if (c.dca && c.dca.length) {
      /* the card's active plans, the dashboard's own words: ticker left, $ per cadence right */
      var buys = el("div", "buys");
      buys.appendChild(el("p", "buys-head", "Regular buys"));
      c.dca.forEach(function (d) {
        var b = el("p", "buy");
        b.appendChild(el("span", "sym", d.ticker));
        b.appendChild(el("span", "value", d.amount + " / " + d.cadence));
        buys.appendChild(b);
      });
      card.appendChild(buys);
    }
    return card;
  }
  var sections = [["stocks", "Stocks & funds"], ["crypto", "Crypto"], ["other", "Cash & other"]];

  /* ── the value chart: the same line as the dashboard, drawn from [label, cents] pairs. The
     change line comes formatted; the hover label formats integer cents by string slicing (no
     division). Sizes are expressions: the page's files may hold no run of 3+ digits. ── */
  var chartW = 60 * 10, chartH = 14 * 10, chartPad = 8;
  var chartData = null, chartKey = null, chartPeople = null;

  function money(cents) {
    var neg = cents < 0;
    var s = String(Math.abs(cents));
    while (s.length < 3) { s = "0" + s; }
    var whole = s.slice(0, -2), out = "";
    while (whole.length > 3) { out = "," + whole.slice(-3) + out; whole = whole.slice(0, -3); }
    return (neg ? "-$" : "$") + whole + out + "." + s.slice(-2);
  }

  function chartRange() {
    var rs = chartData ? chartData.ranges : [];
    for (var k = 0; k < rs.length; k++) { if (rs[k].key === chartKey) { return rs[k]; } }
    return null;
  }

  function xy(r) {
    var vals = r.pts.map(function (p) { return p[1]; });
    var lo = Math.min.apply(null, vals), hi = Math.max.apply(null, vals), n = r.pts.length;
    var y = function (c) { return hi === lo ? chartH / 2 : chartPad + (hi - c) * (chartH - 2 * chartPad) / (hi - lo); };
    return r.pts.map(function (p, i) { return [i * chartW / (n - 1), y(p[1])]; });
  }

  function drawChart() {
    var r = chartRange();
    var tabs = $("chart-tabs").children;
    for (var j = 0; j < tabs.length; j++) { tabs[j].setAttribute("aria-selected", tabs[j].textContent === chartKey ? "true" : "false"); }
    var change = $("chart-change");
    var line = $("chart-line"), base = $("chart-base");
    if (!r || r.pts.length < 2) {
      change.className = "chart-change flat";
      change.textContent = "Not enough history yet.";
      line.setAttribute("points", "");
      base.setAttribute("x2", "0");
      return;
    }
    change.className = "chart-change " + r.dir;
    change.textContent = r.change;
    var pts = xy(r);
    line.setAttribute("class", "chart-line " + r.dir);
    line.setAttribute("points", pts.map(function (p) { return p[0] + "," + p[1]; }).join(" "));
    base.setAttribute("x1", "0");
    base.setAttribute("x2", String(chartW));
    base.setAttribute("y1", String(pts[0][1]));
    base.setAttribute("y2", String(pts[0][1]));
  }

  function setupChart(p) {
    var box = $("chart");
    chartData = p.chart || null;
    if (!chartData) { box.hidden = true; return; }
    chartPeople = p;
    if (!chartKey || !chartData.ranges.some(function (r) { return r.key === chartKey; })) { chartKey = chartData.active; }
    var svg = $("chart-svg");
    svg.setAttribute("viewBox", "0 0 " + chartW + " " + chartH);
    $("chart-cursor").setAttribute("y2", String(chartH));
    var tabs = $("chart-tabs");
    tabs.replaceChildren();
    chartData.ranges.forEach(function (r) {
      var b = el("button", "chart-tab", r.key);
      b.type = "button";
      b.setAttribute("role", "tab");
      b.addEventListener("click", function () { chartKey = r.key; drawChart(); });
      tabs.appendChild(b);
    });
    box.hidden = false;
    drawChart();
  }

  function scrubTo(ev) {
    var r = chartRange();
    var big = document.querySelector("#top .big");
    if (!r || r.pts.length < 2 || !big) { return; }
    var rect = $("chart-svg").getBoundingClientRect();
    if (!rect.width) { return; }
    var x = (ev.clientX - rect.left) / rect.width * chartW;
    var pts = xy(r), best = 0;
    for (var k = 1; k < pts.length; k++) { if (Math.abs(pts[k][0] - x) < Math.abs(pts[best][0] - x)) { best = k; } }
    big.textContent = money(r.pts[best][1]);
    var when = document.querySelector("#top .prices");
    if (!when) { when = $("top").appendChild(el("p", "prices")); }
    when.textContent = r.pts[best][0];
    var cur = $("chart-cursor");
    cur.setAttribute("x1", String(pts[best][0]));
    cur.setAttribute("x2", String(pts[best][0]));
    cur.hidden = false;
  }

  function scrubEnd() {
    $("chart-cursor").hidden = true;
    if (chartPeople) { topNode(chartPeople); }
  }

  (function () {
    var svg = $("chart-svg"), down = false;
    svg.addEventListener("pointermove", function (ev) { if (ev.pointerType === "mouse" || down) { scrubTo(ev); } });
    svg.addEventListener("pointerdown", function (ev) {
      down = true;
      try { svg.setPointerCapture(ev.pointerId); } catch (e) { /* optional */ }
      scrubTo(ev);
    });
    /* not lostpointercapture: a press fires it at once (measured), which ended every drag */
    ["pointerup", "pointercancel", "pointerleave"].forEach(function (t) {
      svg.addEventListener(t, function () { down = false; scrubEnd(); });
    });
  })();

  function select(i) {
    var tabs = $("tabs").children;
    for (var j = 0; j < tabs.length; j++) { tabs[j].setAttribute("aria-current", j === i ? "page" : "false"); }
  }

  function topNode(p) {
    var top = $("top");
    top.hidden = false;
    top.replaceChildren();
    top.appendChild(el("p", "name", p.name));
    top.appendChild(el("span", "big", totalText(p.total)));
    var words = [];
    if (p.prices) { words.push(dated(p.prices)); }
    if (p.without_value) { words.push(p.without_value + (p.without_value === 1 ? " account" : " accounts") + " without a value"); }
    if (p.other_currency) { words.push(p.other_currency + " in another currency, not in the total"); }
    if (words.length) { top.appendChild(el("p", "prices", words.join(" · "))); }
  }

  function show(i) {
    var p = data.people[i];
    select(i);
    $("crash").hidden = true;
    $("cards").hidden = false;
    topNode(p);
    setupChart(p);
    var cards = $("cards");
    cards.replaceChildren();
    if (!p.cards.length) { cards.appendChild(el("p", "empty", "No accounts yet.")); }
    p.cards.forEach(function (c) { cards.appendChild(cardNode(c)); });
  }

  function crashItem(it) {
    if (it.kind === "table") {
      var t = el("table");
      var head = el("tr");
      it.rows[0].forEach(function (h, k) { head.appendChild(el("th", it.numeric[k] ? "n" : null, h)); });
      var thead = el("thead");
      thead.appendChild(head);
      t.appendChild(thead);
      var body = el("tbody");
      it.rows.slice(1).forEach(function (r) {
        var tr = el("tr");
        r.forEach(function (c, k) { tr.appendChild(el("td", it.numeric[k] ? "n" : null, c)); });
        body.appendChild(tr);
      });
      t.appendChild(body);
      return t;
    }
    if (it.kind === "ul") {
      var ul = el("ul");
      it.lines.forEach(function (ln) { ul.appendChild(el("li", null, ln)); });
      return ul;
    }
    if (it.kind === "gap") { return null; }
    var p = el("div");
    it.lines.forEach(function (ln) { p.appendChild(el("p", it.kind === "source" ? "src" : null, ln)); });
    return p;
  }

  function showCrash(i) {
    select(i);
    $("top").hidden = true;
    $("chart").hidden = true;
    $("cards").hidden = true;
    var box = $("crash");
    box.hidden = false;
    box.replaceChildren();
    var c = data.crash;
    if (!c) { box.appendChild(el("p", "empty", "Crash page not available.")); return; }
    box.appendChild(el("h2", null, c.title));
    box.appendChild(el("p", "dateline", c.dateline));
    c.sections.forEach(function (s) {
      var sec = el("section");
      sec.appendChild(el("h3", null, s.heading));
      s.items.forEach(function (it) { var n = crashItem(it); if (n) { sec.appendChild(n); } });
      box.appendChild(sec);
    });
    if (c.closing) { box.appendChild(el("p", "closing", c.closing)); }
  }

  function tab(label, onClick) {
    var t = el("button", "tab", label);
    t.type = "button";
    t.title = label;
    t.addEventListener("click", onClick);
    return t;
  }

  function draw(d, fromMemory) {
    data = d;
    var tabs = $("tabs");
    tabs.replaceChildren();
    d.people.forEach(function (p, i) { tabs.appendChild(tab(p.name, function () { show(i); })); });
    var crashAt = d.people.length;
    tabs.appendChild(tab("Crash", function () { showCrash(crashAt); }));
    $("made").textContent = "Updated " + new Date(d.made_at).toLocaleString();
    $("forget").hidden = !fromMemory && !remember;
    $("gate").hidden = true;
    $("view").hidden = false;
    if (d.people.length) { show(0); } else { showCrash(crashAt); }
  }

  function say(text) {
    $("msg").textContent = text;
    $("msg").hidden = false;
  }

  /* What really went wrong. No data file = the password was never tried. The box comes back
     even when the drawing stopped halfway, or the message would sit on a hidden screen. */
  function fail(err) {
    $("view").hidden = true;
    $("gate").hidden = false;
    say(!env ? missingText : err === badKey ? badText : otherText);
    $("open").disabled = false;
    $("open").textContent = "Open";
  }

  /* A remembered key that no longer opens the page (a new password = a new salt, or a decrypt that
     fails): say the password changed, never "didn't work", and clear the dead key. */
  function changed() {
    return forget().then(function () { say(changedText); });
  }

  /* The data file is fetched once, at load; a password typed before it arrives waits for it (never a
     false "didn't work"). */
  var ready = current.then(function () { return fetch("data.enc.json", { cache: "no-store", credentials: "omit" }); })
    .then(function (r) { if (!r.ok) { throw new Error("no data"); } return r.json(); })
    .then(function (e) { env = e; }, function () { env = null; });

  function tryPassword() {
    var pw = $("pw").value;
    if (!canonical(pw)) { say(emptyText); return; }
    if (pw.indexOf("@") !== -1) { say(emailText); return; }      /* never tried, never taken apart */
    $("msg").hidden = true;
    $("open").disabled = true;
    $("open").textContent = "Opening…";
    ready.then(function () {
      if (!checkEnv(env)) { throw new Error("refused"); }
      return deriveKey(pw, env).then(function (key) {
        return open(key, env).then(function (d) {
          $("pw").value = "";
          var after = remember ? keep(key, env.salt) : Promise.resolve();
          return after.then(function () { draw(d, false); });
        });
      });
    }).catch(fail);
  }

  $("open").addEventListener("click", tryPassword);
  $("pw").addEventListener("keydown", function (e) { if (e.key === "Enter") { tryPassword(); } });
  $("remember").addEventListener("click", function () {
    remember = !remember;
    $("remember").setAttribute("aria-pressed", remember ? "true" : "false");
  });
  $("forget").addEventListener("click", function (e) {
    e.preventDefault();
    forget().then(function () { window.location.reload(); });
  });

  /* The key is dropped only for a new salt or a failed decrypt; any other error keeps it. */
  ready.then(saved).then(function (rec) {
    if (!rec || !rec.key) { return; }
    if (!checkEnv(env)) { throw new Error("refused"); }
    if (rec.salt !== env.salt) { return changed(); }
    return open(rec.key, env).then(function (d) { draw(d, true); });
  }).catch(function (err) { return err === badKey ? changed() : fail(err); });
})();
