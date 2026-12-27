"use strict";
// Everything shown here was written by agents or by what they ran, so it is only ever set as text, never as markup.
const $ = id => document.getElementById(id);
const load = (k, d) => { try { return JSON.parse(localStorage.getItem(k)) ?? d } catch { return d } };
const save = (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)) } catch {} };
if (location.hash.length > 1 && location.hash[1] !== "/") { save("token", location.hash.slice(1)); history.replaceState(null, "", "/#/overview") }
const token = load("token", "");

// --- small tools -------------------------------------------------------------
function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(typeof props === "string" ? { class: props } : props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v); else if (k === "class") e.className = v; else if (k === "value") e.value = v; else e.setAttribute(k, v === true ? "" : v);
  }
  e.append(...kids.flat(9).filter(k => k !== null && k !== undefined && k !== false && k !== "").map(k => k instanceof Node ? k : String(k)));
  return e;
}
const NS = "http://www.w3.org/2000/svg";
function svg(tag, props, ...kids) { const e = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(props || {})) k.startsWith("on") ? e.addEventListener(k.slice(2), v) : e.setAttribute(k, v); e.append(...kids); return e }
const count = n => (n ?? 0).toLocaleString();
const unit = (n, one, many = one + "s") => n === 1 ? one : many;
const plural = (n, one, many = one + "s") => `${count(n)} ${unit(n, one, many)}`;
const big = n => n >= 1e9 ? (n / 1e9).toFixed(1) + "B" : n >= 1e6 ? (n / 1e6).toFixed(1) + "M" : n >= 1e4 ? Math.round(n / 1e3) + "K" : count(n);
const bytes = n => n >= 2 ** 30 ? (n / 2 ** 30).toFixed(1) + " GB" : n >= 2 ** 20 ? Math.round(n / 2 ** 20) + " MB" : Math.max(n ? 1 : 0, Math.round(n / 1024)) + " KB";
const long = s => s < 1 ? "<1 s" : s < 90 ? Math.round(s) + " s" : s < 5400 ? Math.round(s / 60) + " min" : s < 172800 ? (s / 3600).toFixed(s < 36000 ? 1 : 0) + " h" : Math.round(s / 86400) + " days";
const ago = t => { const s = Date.now() / 1000 - t; return s < 45 ? "just now" : long(s) + " ago" };
const at = t => new Date(t * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
const clock = t => { const d = new Date(t * 1000), same = d.toDateString() === new Date().toDateString(); return (same ? "" : d.toLocaleDateString([], { month: "short", day: "numeric" }) + " ") + d.toLocaleTimeString([], same ? {} : { hour: "2-digit", minute: "2-digit" }) };
const place = p => { const parts = (p || "").replace(/^\/home\/[^/]+(?=\/|$)/, "~").split("/"); return parts.flatMap((t, i) => i < parts.length - 1 ? [t + "/", el("wbr")] : [t]) };
const folder = p => p ? p.replace(/\/+$/, "").split("/").pop() || p : "no folder";
const link = (view, args, ...kids) => el("a", { href: "#" + address(view, args) }, ...kids);
const address = (view, args = {}) => { const q = new URLSearchParams(Object.entries(args).filter(([, v]) => v !== "" && v !== undefined && v !== null)); return "/" + view + (q.size ? "?" + q : "") };
const LEVELS = ["critical", "high", "medium", "low"];
const SHAPE = { critical: "M6 0l6 6-6 6-6-6z", high: "M6 1l6 10H0z", medium: "M1 1h10v10H1z", low: "M6 2a4 4 0 100 8 4 4 0 000-8z" };
const level = (l, text) => el("span", "level " + (LEVELS.includes(l) ? l : "low"), svg("svg", { viewBox: "0 0 12 12", "aria-hidden": "true" }, svg("path", { d: SHAPE[l] || SHAPE.low, fill: "currentColor" })), text ?? l[0].toUpperCase() + l.slice(1));
const empty = (...t) => el("div", "empty", ...t);
const BOX = { inside: "in a sandbox", outside: "no sandbox", unknown: "not known" };
const KIND = { command: "Commands", edit: "Edits", read: "Reads", web: "Web", connector: "Connectors", agent: "Other agents", prompt: "Prompts", said: "Agent's words", other: "Other tools" };

async function ask(what, args = {}, ms = 60000) {
  const gone = new AbortController(), t = setTimeout(() => gone.abort(), ms);
  try {
    const r = await fetch("/api/" + what + "?" + new URLSearchParams(Object.entries(args).filter(([, v]) => v !== undefined && v !== "")), { headers: { "X-Agentsec-Token": token }, signal: gone.signal, cache: "no-store" });
    if (r.status === 401) throw Object.assign(new Error("token"), { token: true });
    if (r.status === 404) return null;
    if (!r.ok) throw new Error(r.status);
    return await r.json();
  } finally { clearTimeout(t) }
}

const sorts = new Map(), expandedTables = new Set();
function table(columns, rows, { sort, go, limit = 400, key, selected, compact } = {}) {
  const id = columns.map(c => c.name).join("|"), initial = sorts.get(id) || sort;
  let by = initial?.[0], down = initial?.[1] !== "up", expanded = expandedTables.has(id);
  const box = el("div", "wrap" + (compact ? " compact" : "")), sortable = columns.filter(c => c.value);
  // When the columns do not fit the box the table is in, each row becomes a record with labels.
  let shown = 0;
  const fit = () => {
    if (!box.clientWidth) return;
    box.classList.remove("records");
    box.classList.toggle("records", box.clientWidth < Math.min(845, shown * 105) || !expanded && box.querySelector("table").offsetWidth > box.clientWidth);
  };
  new ResizeObserver(fit).observe(box);
  const change = (col, reverse, mobile) => {
    down = reverse ? !down : !!(col.num || col.desc); by = col.name;
    sorts.set(id, [by, down ? "down" : "up"]); draw();
    box.querySelector(mobile || "th[aria-sort] button")?.focus();
  };
  const draw = () => {
    const c = sortable.find(c => c.name === by), list = c ? [...rows].sort((a, b) => { const x = c.value(a), y = c.value(b); return (x < y ? -1 : x > y ? 1 : 0) * (down ? -1 : 1) }) : rows;
    const cols = columns.filter(k => expanded || !k.extra || k === c);
    shown = cols.length;
    const controls = el("div", "tabletools");
    if (sortable.length) {
      const choose = el("select", { "aria-label": "Sort by", onchange: e => change(sortable[e.target.selectedIndex], false, "select") }, sortable.map(k => el("option", null, k.name)));
      choose.selectedIndex = sortable.indexOf(c);
      controls.append(el("div", "smallSort", "Sort by ", choose, el("button", { onclick: () => change(c, true, ".smallSort button") }, down ? "Descending" : "Ascending")));
    }
    if (columns.some(k => k.extra)) controls.append(el("button", { class: "extra", "aria-expanded": String(expanded), onclick: () => { expanded = !expanded; expanded ? expandedTables.add(id) : expandedTables.delete(id); draw(); box.querySelector(".extra").focus() } }, expanded ? "Fewer columns" : "All columns"));
    box.replaceChildren(controls, el("div", "scroll", el("table", null, el("thead", null, el("tr", null, cols.map(k => el("th", { class: k.num && "num", "aria-sort": k === c ? (down ? "descending" : "ascending") : null },
      k.value ? el("button", { onclick: () => change(k, k === c) }, k.name, el("span", { "aria-hidden": "true" }, k === c ? (down ? " ↓" : " ↑") : " ↕")) : k.name)))),
      el("tbody", null, list.slice(0, limit).map(r => el("tr", { class: go && "go", onclick: go && (e => { if (!e.target.closest("a,button,details")) location.hash = go(r) }), "aria-selected": key && key(r) === selected ? "true" : null },
        cols.map(k => el("td", { class: (k.num ? "num " : "") + (k.class || ""), "data-label": k.name }, k.show(r)))))))));
    if (list.length > limit) box.append(el("button", { onclick: () => { const n = limit; limit += 400; draw(); box.querySelectorAll("tbody tr")[n]?.querySelector("a,button")?.focus() } }, `Show more (${count(list.length - limit)} left)`));
    fit();
  };
  draw();
  return box;
}

// Commands over time: in a sandbox, without one, and not known. The table holds the same figures.
function chart(c, names = ["In a sandbox", "No sandbox", "Not known"], onpick) {
  const W = 1000, H = 130, cols = c.columns, top = Math.max(1, ...cols.map(k => k[0] + k[1] + k[2])), step = W / cols.length, w = Math.max(1, Math.min(26, step - 2));
  const nice = (m => { const p = 10 ** Math.floor(Math.log10(m)); return [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].map(k => k * p).filter(Number.isInteger).find(k => k >= m) })(top), used = [0, 1, 2].filter(i => cols.some(k => k[i]));
  const when = i => { const t = c.first + i * c.width, d = new Date(t * 1000); return c.width >= 86400 ? d.toLocaleDateString() : d.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) };
  const pick = i => {
    const start = c.first + i * c.width;
    onpick(start, start + c.width - .000001);
  };
  const g = svg("svg", { viewBox: `0 0 ${W} ${H + 20}`, preserveAspectRatio: "none", role: "img", "aria-label": "Steps over time, also as a table" });
  for (const y of [0, .5, 1]) g.append(svg("line", { class: "grid", x1: 0, x2: W, y1: H * y, y2: H * y, "vector-effect": "non-scaling-stroke" }));
  cols.forEach((k, i) => {
    let y = H;
    for (const j of used) if (k[j]) { const h = Math.max(1.5, k[j] / nice * H); y -= h; g.append(svg("rect", { class: "f" + j, x: i * step + (step - w) / 2, y, width: w, height: Math.max(1, h - (y + h < H ? 1.5 : 0)), rx: 1.5 })) }
    const text = `${when(i)}\n` + used.map(j => `${names[j]}: ${count(k[j])}`).join("\n");
    g.append(svg("rect", { class: "hit", x: i * step, y: 0, width: step, height: H, onmousemove: e => tip(e, text), onmouseleave: () => tip(), onclick: () => onpick && pick(i) }));
  });
  const axis = el("div", "axis", el("span", null, when(0)), cols.length > 2 && el("span", "mid", when(Math.floor((cols.length - 1) / 2))), cols.length > 1 && el("span", null, when(cols.length - 1)));
  const plot = el("div", "plot", el("div", "scale", count(nice), el("span", null, count(nice / 2)), "0"), g, axis);
  const box = el("div", "chart"), t = table([{ name: "From", show: r => onpick ? el("button", { class: "link", onclick: () => pick(r.i) }, when(r.i)) : when(r.i) }, ...used.map(j => ({ name: names[j], num: true, show: r => count(r.k[j]) }))], cols.map((k, i) => ({ k, i })));
  t.hidden = true;
  const swap = el("button", { class: "link", onclick: () => { plot.hidden = !plot.hidden; t.hidden = !plot.hidden; swap.textContent = t.hidden ? "Show table" : "Show chart" } }, "Show table");
  box.append(el("div", "legend", el("b", null, `${c.width < 3600 ? c.width / 60 + " min" : c.width / 3600 + " h"} intervals`), used.map(j => el("span", null, el("i", "f" + j), names[j])), swap), plot, t);
  return box;
}
function tip(e, text) {
  const t = $("tip"); t.hidden = !e; if (!e) return;
  t.textContent = text; t.style.left = Math.min(e.clientX + 14, innerWidth - t.offsetWidth - 10) + "px"; t.style.top = Math.max(6, e.clientY - t.offsetHeight - 10) + "px";
}
function share(inside, outside, unknown = 0) {
  const all = inside + outside + unknown; if (!all) return el("span", "muted", "none");
  const b = el("div", { class: "share", title: `In a sandbox: ${count(inside)}. No sandbox: ${count(outside)}. Not known: ${count(unknown)}.` });
  [inside, outside, unknown].forEach((n, i) => { if (n) { const k = el("i", "f" + i); k.style.flex = `${n} 0 3px`; b.append(k) } });
  return el("div", null, b, el("span", "muted", outside ? `${Math.round(outside / all * 100) || "<1"}% outside` : unknown ? "None known outside" : "All inside", unknown ? ` · ${count(unknown)} unknown` : ""));
}

// --- one step, opened in place ------------------------------------------------
function marked(text, find) {
  if (!find) return text;
  const words = find.trim().split(/\s+/).slice(0, 10).filter(Boolean).map(w => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  if (!words.length) return text;
  const re = new RegExp(words.join("|"), "gi"), parts = [];
  let i = 0;
  for (const m of text.matchAll(re)) {
    parts.push(text.slice(i, m.index), el("mark", null, m[0])); i = m.index + m[0].length;
    if (parts.length >= 200) break;
  }
  return [...parts, text.slice(i)];
}
// The session index omits zero-valued fields, including the first step number.
function step(e, sid, { here, where, find, detail } = {}) {
  const marks = [detail && e.ok === true && !e.denied && "worked", e.denied && el("span", "medium", "stopped"), e.ok === false && !e.denied && el("span", "critical", "failed"), e.blocked?.length > 0 && el("span", "high", `${plural(e.blocked.length, "connection")} blocked`),
    e.kind === "command" && !e.denied && (e.sandbox === false ? (e.unboxed ? "outside by request" : "no sandbox") : e.sandbox !== true && "sandbox unknown"), e.secs >= 1 && long(e.secs)].filter(Boolean).flatMap((m, i) => i ? [" · ", m] : [m]);
  const box = el("div", { class: `step ${e.kind}` + (here ? " here" : ""), "data-ask": `step ${sid}:${e.n ?? 0}` }), body = el("div", "open"); body.hidden = true;
  const head = el("button", { "aria-expanded": "false", onclick: async () => {
    body.hidden = !body.hidden; head.setAttribute("aria-expanded", String(!body.hidden));
    if (body.hidden || body.childNodes.length && !body.dataset.failed) return;
    delete body.dataset.failed;
    body.replaceChildren("Reading…");
    try { body.replaceChildren(...full(detail || await ask("step", { id: sid, n: e.n ?? 0 }), sid, find)) }
    catch { body.dataset.failed = "1"; body.replaceChildren("Could not read this step. Close and reopen to retry.") }
  } }, el("time", { title: new Date(e.time * 1000).toLocaleString() }, clock(e.time)), el("span", { class: "who", title: where || e.tool }, marked(where || e.tool || e.kind, find)), el("span", "text", marked(e.text || e.tool || e.kind, find)), el("span", "marks", marks));
  box.append(head, body);
  if (here) head.click();
  return box;
}
function full(d, sid, find) {
  if (!d || d.off) return ["This step is no longer in the session's file."];
  const facts = [["When", new Date(d.time * 1000).toLocaleString()], ["Tool", d.tool], ["Folder", d.cwd], d.why && ["The agent's reason", d.why],
    d.kind === "command" && !d.denied && ["Sandbox", d.sandbox === true ? "Session indicates sandboxed" : d.sandbox === false ? (d.unboxed ? "Outside at the agent's request" : "Session indicates no sandbox") : "The session does not say"],
    d.approved && ["Approved by", d.approved], d.denied && ["Stopped by", { "user-rejected": "you", declined: "you", "permission-rule": "a rule or a hook", "automode-blocked": "the automatic check", "automode-unavailable": "the automatic check, which could not be reached" }[d.denied] || d.denied],
    !d.denied && d.ok !== undefined && ["Result", d.ok ? "Worked" : "Failed" + (d.exit ? `, exit code ${d.exit}` : "")], d.secs && ["Took", long(d.secs)],
    d.hosts && ["Addresses named", d.hosts.map((h, i) => [i ? ", " : "", link("activity", { host: h }, h)])], d.blocked && ["Blocked by the sandbox", d.blocked.map((h, i) => [i ? ", " : "", link("activity", { host: h }, h)])]].filter(Boolean);
  return [d.input && [el("h3", null, d.kind === "command" ? "Command" : d.kind === "prompt" || d.kind === "said" ? "Text" : "Input"), el("pre", { tabindex: 0 }, marked(d.input, find))],
    d.output && [el("h3", null, "Output"), el("pre", { tabindex: 0 }, marked(d.output, find))],
    d.kind === "command" && !d.output && el("p", "muted", d.ok === undefined ? "No result recorded." : "No output recorded."),
    el("dl", null, facts.filter(f => f[1]).map(([k, v]) => [el("dt", null, k), el("dd", null, v)])),
    el("p", null, link("session", { id: sid, tab: "timeline", n: d.n ?? 0 }, "View in timeline"), " · ", link("session", { id: sid }, "Session report"), askAbout("step", () => ({ label: `Step: ${short(d.input || d.text || d.tool)}`, data: { step: `${sid}:${d.n ?? 0}`, ...d }, folder: d.cwd }), " · "))].flat(3).filter(Boolean);
}

// --- views --------------------------------------------------------------------
let handled = load("handled", {}), hours = load("hours", 24), last = null, findings = [], timer = 0, turn = 0, cpu = {};
const isOpen = f => !(handled[f.id] >= f.count);
let undo = null;
function mark(list, on) {
  const before = { ...handled };
  for (const f of list) on ? handled[f.id] = f.count : delete handled[f.id];
  undo = { before, text: `${plural(list.length, "finding")} ${on ? "handled" : "reopened"} in this browser.` };
  save("handled", handled); counts(); show();
}
const VIEWS = { overview: ["Overview", overview, 15], findings: ["Findings", findingsView, 0], live: ["Running now", liveView, 3], sessions: ["Sessions", sessionsView, 0], activity: ["Activity", activityView, 0], network: ["Network", networkView, 0],
  files: ["File changes", filesView, 0], measured: ["Measurements", measuredView, 0], storage: ["Storage", storageView, 0], session: ["Session", sessionView, 0] };

function route() {
  const [path, query = ""] = (location.hash.slice(1) || "/overview").split("?"), name = path.slice(1);
  return { name: Object.hasOwn(VIEWS, name) ? name : "overview", args: Object.fromEntries(new URLSearchParams(query)) };
}
const set = args => { const r = route(); location.hash = address(r.name, { ...r.args, ...args }) };
let paused = false, pinned = "", updated = "", lastView = "", historyStatus;
const narrow = () => matchMedia("(max-width:1100px)").matches;
const busy = () => $("main").querySelector(".open:not([hidden]),.live details[open],.chart .plot[hidden]") ||
  $("main").contains(document.activeElement) && document.activeElement !== $("main") && document.activeElement.matches(":focus-visible:not(.pane,.back)") || !getSelection().isCollapsed;
function schedule(every) {
  if (!every || paused) return;
  timer = setTimeout(() => {
    if (document.hidden || busy()) {
      $("stamp").textContent = "Paused · " + updated;
      $("pause").textContent = "Resume";
      schedule(every);
    } else show(true);
  }, every * 1000);
}
async function show(again = false) {
  const r = route(), mine = ++turn, [title, view, every] = VIEWS[r.name], main = $("main");
  clearTimeout(timer); tip();
  if (!again) {
    if (lastView !== r.name) { paused = false; pinned = ""; undo = null; lastView = r.name }
    $("title").textContent = title;
    $("q").value = r.name === "activity" ? r.args.q || "" : "";
    $("pause").hidden = !every; $("pause").textContent = paused ? "Resume" : "Pause";
    $("stamp").textContent = "Reading…";
    $("menu").setAttribute("aria-expanded", "false");
    $("error").hidden = true;
    main.replaceChildren(el("p", "muted", "Reading…")); window.scrollTo(0, 0);
  }
  for (const a of $("links").children) a.dataset.view === (r.name === "session" ? "sessions" : r.name) ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current");
  const fixed = r.name === "activity" && (r.args.session || r.args.since || r.args.until);
  $("range").hidden = ["live", "measured", "storage", "session"].includes(r.name) || !!fixed;
  if (historyStatus) coverage(historyStatus);
  $("scope").textContent = `Searches tool names and step previews (up to 400 characters), excluding output. ${r.name === "activity" ? "Keeps current filters." : "Last " + long(hours * 3600) + "."}`;
  try {
    const made = await view(r.args, again);
    if (mine !== turn) return;
    if (again && (paused || busy())) { schedule(every); return }
    const restore = again && document.activeElement?.matches?.(".back,.pane") && main.contains(document.activeElement);
    const scroll = again && main.querySelector(".split>.list")?.scrollTop;
    main.replaceChildren(...[made].flat(9).filter(Boolean));
    $("error").hidden = true;
    if (restore) main.querySelector(narrow() ? ".back" : ".pane")?.focus({ preventScroll: true });
    const side = main.querySelector(".split>.list");
    if (scroll && side) side.scrollTop = scroll;
    updated = new Date().toLocaleTimeString();
    $("pause").textContent = paused ? "Resume" : "Pause";
    $("stamp").textContent = (paused ? "Paused · " : "Updated ") + updated;
    if (!again) {
      const here = main.querySelector(".here>button"), selected = main.querySelector(".picked .item[aria-current]");
      const target = here || (selected && (narrow() ? main.querySelector(".back") : main.querySelector(".pane")));
      if (selected && !narrow()) selected.scrollIntoView({ block: "nearest" });
      if (target) { target.focus({ preventScroll: true }); if (here) target.scrollIntoView({ block: "center" }) }
      else if (document.activeElement === document.body) main.focus({ preventScroll: true });
    }
  } catch (e) {
    if (mine !== turn) return;
    $("error").hidden = false;
    $("error").textContent = e.token ? "Open the full address printed by agentsec monitor --web, including its token." : "Could not update this view. Retrying in 4 seconds.";
    if (!again) { main.replaceChildren(); $("stamp").textContent = "Unavailable" }
    if (!e.token) timer = setTimeout(() => show(again), 4000);
    return;
  }
  schedule(every);
}
$("refresh").onclick = () => show();
$("pause").onclick = () => {
  paused = $("pause").textContent !== "Resume"; clearTimeout(timer);
  $("pause").textContent = paused ? "Resume" : "Pause";
  if (paused) $("stamp").textContent = "Paused · " + updated;
  else show();
};
$("menu").onclick = () => $("menu").setAttribute("aria-expanded", String($("menu").getAttribute("aria-expanded") !== "true"));
const off = () => empty("The saved sessions are not being read, because the page was started with --no-history. Running agents, file changes and measurements still work.");
const reading = a => a && a.sessions && !a.sessions.ready;

async function getFindings() { const d = await ask("findings"); findings = d.rows; counts(d); return d }
function counts() {
  const open = findings.filter(f => isOpen(f) && (f.level === "critical" || f.level === "high")), b = document.querySelector('#links [data-view="findings"]');
  $("menu").textContent = open.length ? `Views · ${count(open.length)} urgent` : "Views";
  b.replaceChildren("Findings", ...(open.length ? [el("b", { class: open.some(f => f.level === "critical") ? "critical" : "", title: "Critical and high, not handled" }, open.length)] : []));
}
const serious = f => ["critical", "high"].includes(f.level);
const subject = f => [f.agent, f.project && folder(f.project), f.count > 1 && plural(f.count, f.sessions ? "session" : "step"), !isOpen(f) && "Handled"].filter(Boolean).join(" · ");
const item = (f, args, current) => el("button", { class: "item finding", "aria-current": current ? "true" : null, onclick: () => location.hash = address("findings", { ...args, id: f.id }) },
  level(f.level), el("time", { title: at(f.time) }, ago(f.time)), el("span", "name", f.title),
  el("span", "context", f.about && el("span", "mono", f.about), el("span", "muted", subject(f))));
const duration = () => hours === 24 ? "day" : hours === 1 ? "hour" : hours > 24 ? hours / 24 + " days" : hours + " hours";
const scopeNote = "Open critical and high findings stay visible across time ranges.";
const inScope = f => f.time >= Date.now() / 1000 - hours * 3600 || serious(f) && isOpen(f);
const evidence = f => f.source === "monitor" ? "Monitor log" : f.sessions ? "Session settings" : "Session steps";
async function overview() {
  const [f, o, l] = await Promise.all([getFindings(), ask("overview", { hours }), ask("live")]);
  const open = f.rows.filter(k => isOpen(k) && inScope(k)), worst = open.filter(serious), first = worst[0];
  const out = [el("div", "section", el("h2", "lead", first ? `${plural(worst.length, "finding")} to review now` :
    reading(f) ? "Checking saved sessions…" : !f.sessions ? "No critical or high monitor notices open" : "No open critical or high findings in the available records"),
    link("findings", { level: LEVELS.join(",") }, `All open findings (${count(open.length)})`)),
    el("div", "summary", LEVELS.map(l => { const n = open.filter(k => k.level === l).length; return n ? link("findings", { level: l }, level(l, `${count(n)} ${l}`)) : el("span", "muted", `No ${l}`) }), el("span", "muted", scopeNote))];
  if (first) {
    out.push(el("div", "queue", worst.slice(0, 5).map(k => item(k, {}))),
      worst.length > 5 && link("findings", { level: "critical,high" }, `Review all ${count(worst.length)} critical and high findings`));
    if (first.level === "critical") out.push(el("div", "advice", el("b", null, link("findings", { id: first.id }, "Review first finding")), " · ", first.unproven, " ", first.check));
  }
  out.push(el("div", "section", el("h2", null, "Running now", el("small", null, plural(l.agents.length, "agent"))), link("live", {}, "Inspect sandboxes")), agentsTable(l.agents, l.note));
  if (o.off) return [...out, off()];
  out.push(el("h2", null, `Last ${duration()}`), el("div", "figures", [[o.commands, unit(o.commands, "command"), { kind: "command" }], [o.outside, "outside sandbox", { box: "outside" }], [o.failed, "failed", { kind: "command", result: "failed" }], [o.stopped, "stopped", { result: "stopped" }], [o.edits, unit(o.edits, "file edit"), { kind: "edit" }]]
    .map(([n, t, a]) => el("div", null, el("b", null, link("activity", a, count(n))), el("span", null, t))), el("div", null, el("b", null, link("network", { blocked: 1 }, count(o.blocked))), el("span", null, unit(o.blocked, "blocked connection")))),
    chart(o.chart, undefined, (a, b) => location.hash = address("activity", { kind: "command", since: a, until: b })), el("h2", null, "Projects"),
    table([{ name: "Project", value: r => r.project, show: r => [link("activity", { project: r.project }, folder(r.project)), el("div", "mono muted", place(r.project))] }, { name: "Commands", num: true, value: r => r.commands, show: r => count(r.commands) }, { name: "Sandbox", show: r => share(r.inside, r.outside, r.commands - r.inside - r.outside) },
      { name: "Failed", num: true, value: r => r.failed, show: r => count(r.failed) }, { name: "Stopped", num: true, value: r => r.stopped, show: r => count(r.stopped) }, { name: "Blocked", num: true, value: r => r.blocked, show: r => count(r.blocked) }, { name: "Edits", num: true, value: r => r.edits, show: r => count(r.edits) }], o.projects, { sort: ["Commands"] }));
  return out;
}

const HELPERS = /^(\S*\/)?(bwrap|socat|cat|sleep|tail|apply-seccomp|(ba|z)?sh)( |$)/;
// The command the agent is on: the newest one it asked for, or else the newest program that did not start with the agent, as its connectors do.
const newest = list => list.reduce((best, p) => !best || p.began > best.began + 1 ? p : best, null);
const doing = a => { const own = a.processes.filter(p => !p.agent && p.depth > 0); return newest(own.filter(p => p.asked)) || newest(own.filter(p => p.began > a.began + 60 && !HELPERS.test(p.command))) };
const STATUS = { busy: "Working", shell: "Running a command", idle: "Waiting", waiting: "Waiting for you" };
const protection = p => p?.box ? `Sandbox ${p.box}` : p?.known ? "No sandbox visible" : "Sandbox unknown";
const policy = a => a.policy?.sandbox === "danger-full-access" ? level("high", "Full access setting") : a.policy?.sandbox && `Setting · ${a.policy.sandbox}`;
const limitText = a => {
  const p = doing(a) || a.itself && a.processes[0], setting = policy(a);
  return [p ? el("span", null, protection(p), p.box && " · " + (a.boxes.find(b => b.id === p.box)?.by || "isolated")) : el("span", "muted", "No command running"), setting && el("span", "setting", setting)];
};
const agentsTable = (list, note) => list.length ? [el("p", "muted", "Sandbox visibility is for the process shown. Some restrictions, including Landlock, may be invisible."),
  table([{ name: "Agent", value: a => a.agent, show: a => [link("live", { pid: a.pid }, a.agent), el("div", "muted mono", place(a.cwd))] },
    { name: "Work", class: "work", show: a => [a.title || el("span", "muted", "No session matched"), doing(a) && el("div", "mono", doing(a).command)] },
    { name: "State", value: a => a.status || "", show: a => STATUS[a.status] || a.status || "Unknown" },
    { name: "Sandbox now", show: limitText },
    { name: "Recent commands", extra: true, show: a => a.ran ? share(a.ran.inside, a.ran.outside) : "Unknown" }, { name: "Programs", num: true, value: a => a.processes.length, show: a => count(a.processes.length) },
    { name: "Memory", num: true, value: a => a.memory, show: a => bytes(a.memory) }, { name: "Last step", num: true, value: a => a.last || 0, show: a => a.last ? ago(a.last) : "Unknown" }],
    list, { sort: ["Last step"], go: a => address("live", { pid: a.pid }) })] : empty(note || "No agent is running.");

async function findingsView(args) {
  const d = await getFindings(), levels = (args.level || "critical,high,medium").split(",").filter(l => LEVELS.includes(l));
  const inRange = d.rows.filter(f => inScope(f) && (args.all || isOpen(f)));
  const filtered = inRange.filter(f => (!args.rule || f.rule === args.rule) && (!args.project || f.project === args.project) && (!args.source || f.source === args.source));
  const rows = filtered.filter(f => levels.includes(f.level)), keep = { ...args }; delete keep.id;
  const current = args.id ? d.rows.find(f => f.id === args.id) : rows[0];
  const pick = (name, values, label, all) => el("select", { "aria-label": all, onchange: e => set({ [name]: e.target.value, id: "" }) }, el("option", { value: "" }, all), [...new Set([...values, args[name]].filter(Boolean))].sort().map(v => { const o = el("option", { value: v }, label(v)); o.selected = args[name] === v; return o }));
  const title = Object.fromEntries(d.rows.map(f => [f.rule, f.group || f.title]));
  const picked = !!(args.id && current);
  const bar = el("div", "bar filters" + (picked ? " hide-narrow" : ""), LEVELS.map(l => el("button", { "aria-pressed": String(levels.includes(l)), onclick: () => set({ level: (levels.includes(l) ? levels.filter(k => k !== l) : [...levels, l]).join(",") || "none", id: "" }) }, level(l, `${l[0].toUpperCase() + l.slice(1)} ${count(filtered.filter(f => f.level === l).length)}`))),
    pick("rule", inRange.map(f => f.rule), r => title[r] || r, "Every kind"), pick("project", inRange.map(f => f.project), folder, "Every project"),
    el("label", null, el("input", { type: "checkbox", checked: !!args.all, onchange: e => set({ all: e.target.checked ? 1 : "", id: "" }) }), "Show handled"),
    Object.keys(keep).length > 0 && link("findings", {}, "Reset filters"));
  const pending = rows.filter(isOpen);
  const bulk = el("details", "bulk", el("summary", null, `Handle all ${count(pending.length)} open in these results`),
    el("p", null, `Includes ${count(pending.filter(serious).length)} critical or high. Only this browser will remember.`),
    el("button", { onclick: () => mark(pending, true) }, `Confirm handling ${count(pending.length)}`));
  const list = el("div", "list", el("p", "muted", `${plural(rows.length, "matching finding")}. ${scopeNote}`),
    rows.length ? el("div", "queue", rows.map(f => item(f, keep, f === current))) : empty(reading(d) ? "Reading older sessions…" : "No matching findings. Change the filters or time range."),
    pending.length > 1 && bulk);
  const notice = undo && el("div", "bar", undo.text, el("button", { onclick: () => { handled = undo.before; undo = null; save("handled", handled); counts(); show() } }, "Undo"));
  return [notice, args.id && !current && empty("The linked finding is no longer available. ", link("findings", keep, "Back to results")), bar, el("div", "split" + (picked ? " picked" : ""), list, current && await finding(current, keep))];
}

async function finding(f, keep) {
  const some = f.steps.slice(-12), got = await Promise.all(some.map(([sid, n]) => ask("step", { id: sid, n }).catch(() => null)));
  const near = f.source === "monitor" && f.session && f.at ? await ask("steps", { session: f.session, since: f.at - 90, until: f.time + 30, order: "old" }) : null;
  const named = f.sessions ? Object.fromEntries((await ask("sessions", { hours: 744 })).rows.map(r => [r.id, r])) : {};
  const act = el("button", { class: "act" + (isOpen(f) ? " main" : ""), onclick: () => mark([f], isOpen(f)) }, isOpen(f) ? "Mark as handled" : "Open again");
  return el("article", { class: "pane", tabindex: -1, "data-ask": `finding ${f.id}: ${f.title}` }, el("div", "bar", el("button", { class: "back act", onclick: () => location.hash = address("findings", keep) }, "Back to findings"), level(f.level), el("span", "muted", evidence(f), !isOpen(f) && " · Handled")),
    el("h2", null, f.title), f.about && el("p", "mono", f.about),
    el("p", "muted", [f.agent, f.project !== f.about && f.project, f.count > 1 && plural(f.count, f.sessions ? "session" : "step"), f.first !== f.time ? `${at(f.first)} – ${at(f.time)}` : at(f.time)].filter(Boolean).join(" · ")),
    el("h3", null, "Why it matters"), el("p", null, f.why), f.notes.map(n => el("p", null, n)),
    f.unproven && [el("h3", null, "What this does not show"), el("p", null, f.unproven)],
    el("div", "advice", el("b", null, "What to do"), el("div", null, f.check)),
    some.length > 0 && [el("h3", null, "The steps behind it", el("small", null, f.count > some.length ? `latest ${some.length} of ${count(f.count)}, oldest first` : "oldest first")),
      el("div", "steps evidence", some.map(([sid, n], i) => got[i]?.off || !got[i] ? el("p", "muted", `Step ${n + 1} unavailable. `, link("session", { id: sid }, "Check session")) : step(shorten(got[i]), sid, { detail: got[i], find: (f.about || "").split("/").pop() })))],
    f.sessions && [el("h3", null, "Sessions"), el("ul", "plain", f.sessions.map(id => el("li", null, link("session", { id }, named[id]?.title || `Session ${id}`), named[id] && el("span", "muted", ` ${count(named[id].commands)} commands, ${ago(named[id].last)}`))))],
    near && near.rows.length > 0 && [el("h3", null, "Steps near the change"), el("div", "steps", near.rows.slice(-25).map(e => step(e, f.session)))],
    el("div", "bar actions", act, askAbout("finding", () => ({ label: `Finding: ${f.title}`, data: f, folder: f.project })), f.session && link("session", { id: f.session }, "Session report"), el("span", "muted", "Handled status is local to this browser.")));
}
const shorten = d => ({ ...d, text: d.text || d.input.slice(0, 300) });

async function liveView(args) {
  const d = await ask("live"); for (const a of d.agents) if (a.processes[0]?.command.includes("AGENTSEC_CHAT_KEY")) a.title = "Answering a question from this page";
  const list = [...d.agents.filter(a => a.sessions.length), ...d.agents.filter(a => !a.sessions.length)];
  if (!list.length) return empty(d.note || "No agent is running.");
  const wanted = args.pid || pinned;
  const chosen = list.find(a => String(a.pid) === wanted) || [...list].sort((a, b) => (b.last || 0) - (a.last || 0))[0];
  if (args.pid && String(chosen.pid) !== args.pid) return empty("That process is no longer visible. ", link("live", {}, "View running agents"));
  pinned = String(chosen.pid);
  const use = a => { const was = cpu[a.pid], now = { t: d.time, c: a.cpu, p: Object.fromEntries(a.processes.map(p => [p.pid, p.cpu])) }; if (!was || was.t !== d.time) cpu[a.pid] = { ...now, was: was && { t: was.t, c: was.c, p: was.p } }; const k = cpu[a.pid]; return k.was && k.t > k.was.t ? { all: (k.c - k.was.c) / (k.t - k.was.t), of: id => ((k.p[id] || 0) - (k.was.p[id] ?? k.p[id] ?? 0)) / (k.t - k.was.t) } : null };
  const pct = n => n === undefined || n === null ? "" : Math.max(0, Math.round(n * 100)) + "%";
  const side = el("div", "list queue", list.map(a => { const u = use(a), p = doing(a); return el("button", { class: "item", "aria-current": a === chosen ? "true" : null, onclick: () => location.hash = address("live", { pid: a.pid }) },
    el("span", "top", el("span", "name", `${a.agent} · ${a.project || "folder not known"}`), el("span", null, [STATUS[a.status] || a.status || "Unknown", u && u.all > 0.02 && pct(u.all) + " CPU"].filter(Boolean).join(" · "))), el("span", "muted", a.title || "No session matched"), p && el("span", "mono", p.command), el("span", "limits", limitText(a))) }));
  const a = chosen, u = use(a);
  const more = (title, items) => items.length > 0 && el("details", null, el("summary", null, `${title} (${count(items.length)})`), el("ul", "plain mono", items.map(i => el("li", null, i))));
  const box = b => el("div", null, el("h3", null, `Sandbox ${b.id}`, el("small", null, [b.by, plural(b.processes, "program")].filter(Boolean).join(" · "))), el("dl", null,
    el("dt", null, "Network"), el("dd", null, { none: "No direct network. A proxy may still provide access.", own: "A separate network", shared: "The same as the rest of the machine" }[b.network]),
    el("dt", null, "Files"), el("dd", null, b.files ? (b.files.root_writable ? "Writable root mount" : "Read-only root mount") : "The same view as the rest of the machine"),
    b.files && [el("dt", null, "Writable mounts"), el("dd", null, b.files.writable.length ? el("ul", "plain mono", b.files.writable.map(p => el("li", null, p))) : "None listed")],
    el("dt", null, "System calls"), el("dd", null, b.filter ? "Filtered" : "Not filtered"), el("dt", null, "Gaining rights"), el("dd", null, b.no_new_rights ? "Blocked (sudo cannot work)" : "Not blocked"), el("dt", null, "Kept apart"), el("dd", null, b.apart.join(", ") || "nothing")),
    b.files && [more("Hidden from it", b.files.hidden), more("Read-only inside those folders", b.files.fixed)]);
  const pane = el("div", { class: "pane live", tabindex: -1, "data-ask": `running agent ${a.agent}, process ${a.pid}, in ${a.cwd}` }, el("button", { class: "back act", onclick: () => location.hash = address("live") }, "Back to the list"), el("h2", null, a.title || `${a.agent} in ${a.project || "a folder that is not known"}`), el("p", "muted mono", a.cwd),
    el("div", "current", el("b", null, "Running command"), el("span", "muted", limitText(a)), doing(a) && el("div", "mono", doing(a).command)),
    askAbout("agent", () => ({ label: `Running agent: ${a.agent} in ${a.project || "an unknown folder"}`, data: { ...a, recent: undefined }, folder: a.cwd })),
    el("p", "muted", "The kernel view groups processes by sandbox. Filters may differ by process and Landlock restrictions may be invisible. ", link("measured", {}, "View sandbox measurements")),
    a.boxes.length ? el("div", "columns", a.boxes.map(box)) : el("p", null, "No sandbox is visible for these processes. Some agents create one only while a command runs."),
    el("h3", null, "Agent and session"),
    el("dl", null, [["Agent", `${a.agent}, process ${a.pid}`], ["State", STATUS[a.status] || a.status || "Unknown"], ["Running for", long(d.time - a.began)], ["Uses", `${u ? pct(u.all) + " CPU, " : ""}${bytes(a.memory)} of memory`], a.started_by && ["Started by", link("live", { pid: a.started_by }, `process ${a.started_by}`)],
      a.itself && ["Agent process", protection(a.processes[0])], a.mode && ["Approval mode", a.mode], a.policy && a.policy.sandbox && ["Sandbox setting", `${a.policy.sandbox}${a.policy.network === true ? ", with network" : a.policy.network === false ? ", no network" : ""}${a.policy.writable.length ? ", can write to " + a.policy.writable.join(", ") : ""}`],
      a.ran && a.ran.inside + a.ran.outside > 0 && ["Recent commands", [share(a.ran.inside, a.ran.outside), el("div", "muted", `${count(a.ran.outside)} ran outside the sandbox among ${count(a.ran.inside + a.ran.outside)} commands with known status. Sample covers up to 4,000 steps in the day ending at the last step.`)]], a.sessions.length > 0 && ["Session", a.sessions.slice(0, 6).map((s, i) => [i > 0 && el("br"), link("session", { id: s.id }, s.title || "Open the report"), " · ", link("session", { id: s.id, tab: "timeline", order: "new" }, "Latest steps")])]].filter(Boolean).map(([k, v]) => [el("dt", null, k), el("dd", null, v)])),
    el("h2", null, "Programs", el("small", null, count(a.processes.length))), table([{ name: "Program", show: p => { const s = el("span", "mono", p.command); s.style.paddingLeft = Math.min(p.depth, 8) * 14 + "px"; s.style.display = "block"; return p.agent ? [s, link("live", { pid: p.pid }, "its own entry")] : s } }, { name: "Sandbox", class: "nowrap", show: p => protection(p) },
      { name: "CPU", num: true, show: p => u ? pct(u.of(p.pid)) : "—" }, { name: "Memory", num: true, show: p => bytes(p.memory) }, { name: "For", num: true, show: p => long(d.time - p.began) }], a.processes),
    el("h2", null, "Connections", el("small", null, count(a.connections.length))), a.connections.length ? table([{ name: "Address", class: "mono", show: c => `${c.host}:${c.port}` }, { name: "Where", show: c => c.where }, { name: "State", show: c => c.state }, { name: "Program", show: c => c.program }, { name: "Count", num: true, show: c => count(c.count) }], a.connections) : el("p", "muted", "None that this account can see."),
    a.recent && [el("h2", null, "Latest steps"), el("div", "steps", a.recent.map(e => step(e, a.sessions[0].id)))]);
  return el("div", "split" + (args.pid ? " picked" : ""), side, pane);
}

async function sessionsView(args) {
  const d = await ask("sessions", { hours }); if (d.off) return off();
  const q = (args.q || "").toLowerCase(), rows = d.rows.filter(r => (args.helpers || !r.helper) && (!args.agent || r.agent === args.agent) && (!q || (r.title + r.project).toLowerCase().includes(q)));
  const input = el("input", { type: "search", placeholder: "Title or folder", "aria-label": "Title or folder", value: args.q || "", onchange: e => set({ q: e.target.value }) });
  return [el("div", "bar", input, ["", ...new Set(d.rows.map(r => r.agent))].map(a => el("button", { "aria-pressed": String((args.agent || "") === a), onclick: () => set({ agent: a }) }, a || "Every agent")), el("label", null, el("input", { type: "checkbox", checked: !!args.helpers, onchange: e => set({ helpers: e.target.checked ? 1 : "" }) }), `Show the ${count(d.rows.filter(r => r.helper).length)} started by other sessions`)),
    el("p", "muted", "The time range selects sessions by their last step. Counts cover each indexed session, including handled findings."), rows.length ? sessionTable(rows) : empty(reading(d.about) ? "Older sessions are still being read." : "No session matches.")];
}
const sessionTable = rows => table([{ name: "Session", class: "wide", value: r => r.title, show: r => [link("session", { id: r.id }, el("span", "clamp", r.title)), el("div", "mono muted", place(r.project))] }, { name: "Agent", class: "nowrap", value: r => r.agent, show: r => r.agent }, { name: "Last step", num: true, value: r => r.last, show: r => ago(r.last) },
  { name: "Findings", value: r => LEVELS.reduce((n, l, i) => n + (r.findings[l] || 0) * 1000 ** (3 - i), 0), desc: true, show: r => LEVELS.filter(l => r.findings[l]).map(l => el("div", null, level(l, `${r.findings[l]} ${l}`))) }, { name: "Commands", num: true, value: r => r.commands, show: r => count(r.commands) },
  { name: "Sandbox", value: r => r.outside / Math.max(1, r.inside + r.outside), show: r => share(r.inside, r.outside, r.commands - r.inside - r.outside) }, { name: "Failed", num: true, value: r => r.failed, show: r => count(r.failed) }, { extra: true, name: "Stopped", num: true, value: r => r.stopped, show: r => count(r.stopped) }, { extra: true, name: "Blocked", num: true, value: r => r.blocked, show: r => count(r.blocked) },
  { extra: true, name: "Edits", num: true, value: r => r.edits, show: r => count(r.edits) }, { extra: true, name: "Tokens written", num: true, value: r => r.tokens.output, show: r => big(r.tokens.output) }, { extra: true, name: "Length", num: true, value: r => r.last - r.first, show: r => long(r.last - r.first) }], rows, { sort: ["Last step"], go: r => address("session", { id: r.id }) });

async function sessionView(args) {
  const d = await ask("session", { id: args.id }); if (d?.off) return off(); if (!d) return empty("This session is not in the days that are read. Start the page with --days to read further back.");
  if (route().name === "session" && route().args.id === args.id) $("title").textContent = d.agent + " session";
  const tab = args.tab || "report", tabs = [["report", "Report"], ["timeline", `Timeline ${count(d.steps)}`], ["files", `Files ${count(d.files.length)}`], ["network", `Network ${count(d.hosts.length)}`], ["helpers", `Started sessions ${count(d.helpers.length)}`]];
  const keep = async (name, make) => { const text = await make(), a = el("a", { href: URL.createObjectURL(new Blob([text])), download: name }); a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000) }, name = `session-${new Date(d.first * 1000).toISOString().slice(0, 10)}-${d.id.slice(0, 6)}`;
  const timelineLink = args => ({ id: d.id, tab: "timeline", ...args });
  const top = [el("p", "lead", d.title), el("p", "muted", `${d.project} · ${at(d.first)} to ${at(d.last)}`), el("div", "bar", el("button", { onclick: () => keep(name + ".md", async () => (await ask("document", { id: d.id })).text) }, "Download the report"), el("button", { onclick: () => keep(name + ".json", async () => JSON.stringify(d, null, 1)) }, "Download the data"), el("button", { onclick: () => print() }, "Print"), askAbout("session", () => ({ label: `Session: ${d.title}`, data: { session: d.id, title: d.title, agent: d.agent, project: d.project, first: d.first, last: d.last, steps: d.steps }, folder: d.project })), d.parent && link("session", { id: d.parent }, "Open the session that started this one")),
    d.dropped > 0 && el("p", "high", `The first ${count(d.dropped)} steps are missing from this index.`), el("div", "tabs", tabs.map(([k, t]) => { const a = link("session", { id: d.id, tab: k }, t); if (k === tab) a.setAttribute("aria-current", "page"); return a }))];
  if (tab === "timeline") return [...top, await timeline(d, args)];
  if (tab === "files") return [...top, d.files.length ? table([{ name: "File", class: "mono", value: r => r.path, show: r => link("activity", { session: d.id, file: r.path }, place(r.path)) }, { name: "Edits", num: true, value: r => r.edits, show: r => count(r.edits) }, { name: "Reads", num: true, value: r => r.reads, show: r => count(r.reads) }, { name: "Last", num: true, value: r => r.last, show: r => at(r.last) }], d.files, { sort: ["Edits"] }) : empty("No file was read or edited with the agent's own tools."), el("p", "muted", "Files changed by commands do not show here.")];
  if (tab === "network") return [...top, d.hosts.length ? hostTable(d.hosts, d.id) : empty("No address is named in this session's steps.")];
  if (tab === "helpers") return [...top, d.helpers.length ? sessionTable(d.helpers.map(h => ({ ...h, findings: h.findings || {} }))) : empty("This session started no other.")];
  const c = await ask("steps", { session: d.id, since: d.first - 1, until: d.last + 1, kind: "command" });
  const group = (title, events) => events.length > 0 && el("details", "report", el("summary", null, `${title} · latest ${count(events.length)}`), el("div", "steps", events.map(e => step(e, d.id))));
  return [...top, el("div", "figures", [[d.commands, unit(d.commands, "command"), timelineLink({ kind: "command" })], [d.outside, "outside sandbox", timelineLink({ box: "outside" })], [d.failed, unit(d.failed, "failed command"), timelineLink({ kind: "command", result: "failed" })], [d.stopped, "stopped", timelineLink({ result: "stopped" })], [d.blocked, unit(d.blocked, "blocked connection"), { id: d.id, tab: "network" }], [d.edits, unit(d.edits, "file edit"), timelineLink({ kind: "edit" })], [d.tokens.output, unit(d.tokens.output, "token written", "tokens written")]].map(([n, t, a]) => el("div", null, el("b", null, a ? link("session", a, big(n)) : big(n)), el("span", null, t)))),
    el("h2", null, "Findings", el("small", null, count(d.found.length))), d.found.length ? el("div", "queue", d.found.map(f => item(f, { level: LEVELS.join(","), all: 1 }))) : el("p", null, "No findings in the available records."),
    c.total > 0 && [el("h2", null, "Commands over time"), chart(c.chart, undefined, (since, until) => location.hash = address("session", timelineLink({ kind: "command", since, until })))],
    group("Outside at the agent's request", d.freed), group("Failed steps", d.failures),
    el("h2", null, "Setup"), el("dl", null, [["Agent", `${d.agent} ${d.version}`], ["Models", d.models.join(", ") || "not known"], ["Approval mode", Object.entries(d.modes).map(([k, n]) => `${k} (${count(n)})`).join(", ") || "not known"], d.policy.sandbox && ["Sandbox setting", d.policy.sandbox + (d.policy.writable.length ? ", can write to " + d.policy.writable.join(", ") : "")],
      ["Tokens", `${count(d.tokens.input)} read, ${count(d.tokens.cached)} from the cache, ${count(d.tokens.output)} written`], ["First prompt", d.prompt || "none"], ["Session file", el("span", "mono", d.path)], d.dropped && ["Not shown", `the first ${count(d.dropped)} steps of a very long session`]].filter(Boolean).map(([k, v]) => [el("dt", null, k), el("dd", null, v)])),
    d.programs.length > 0 && [el("h2", null, "Programs run"), table([{ name: "Program", value: r => r[0], show: r => link("activity", { session: d.id, program: r[0] }, r[0]) }, { name: "Times", num: true, value: r => r[1], show: r => count(r[1]) }, { name: "Failed", num: true, value: r => r[2], show: r => count(r[2]) }], d.programs, { sort: ["Times"], compact: true })]];
}

async function timeline(d, args) {
  const n = args.n === undefined ? null : Number(args.n), base = { session: d.id, since: args.since || d.first - 1, until: args.until || d.last + 1, order: args.order || "old", kind: args.kind, box: args.box, result: args.result, q: args.q };
  let start = n === null ? 0 : Math.max(0, Math.min(n - d.dropped - 30, d.steps - 100)), end = start;
  const list = el("div", "steps"), more = el("button", { onclick: () => add(false) }, "Show more"), before = el("button", { onclick: () => add(true) }, "Load earlier steps"), note = el("span", { class: "muted", role: "status" });
  async function add(earlier) {
    more.disabled = before.disabled = true;
    const skip = earlier ? Math.max(0, start - 100) : end;
    try {
      const r = await ask("steps", { ...base, skip }), rows = earlier ? r.rows.slice(0, start - skip) : r.rows;
      const nodes = rows.map(e => step(e, d.id, { here: n === (e.n ?? 0), find: args.q }));
      if (earlier) { start = skip; list.prepend(...nodes) }
      else { end += rows.length; list.append(...nodes); more.hidden = !r.more; more.textContent = r.total > end ? `Show more (${count(r.total - end)} left)` : "Show more" }
      before.hidden = start === 0;
      note.textContent = end > start ? `Steps ${count(start + 1)}–${count(end)} of ${count(r.total)}` : "No matching steps";
      if (list.isConnected) nodes[0]?.querySelector("button").focus();
    } catch { note.textContent = "Could not load steps. Retry or refresh." }
    finally { more.disabled = before.disabled = false }
  }
  await add(false);
  const pick = (name, options) => el("select", { "aria-label": name, onchange: e => set({ [name]: e.target.value, n: "" }) }, options.map(([v, t]) => { const o = el("option", { value: v }, t); o.selected = (args[name] || "") === v; return o }));
  return [el("div", "bar", pick("kind", [["", "Every step"], ...Object.entries(KIND)]), pick("result", [["", "Any result"], ["failed", "Failed"], ["stopped", "Stopped"], ["worked", "Worked"]]),
    pick("box", [["", "Any sandbox status"], ...Object.entries(BOX)]), pick("order", [["", "Oldest first"], ["new", "Newest first"]]),
    el("input", { type: "search", placeholder: "Step text or tool", "aria-label": "Search this session's step previews and tools", value: args.q || "", onchange: e => set({ q: e.target.value, n: "" }) }), note,
    args.since && el("button", { onclick: () => set({ since: "", until: "" }) }, `${at(args.since)} – ${at(Math.ceil(Number(args.until)))} ×`),
    n !== null && start > 0 && el("button", { onclick: () => set({ n: "" }) }, "Start at the beginning"), before),
    args.q && el("p", "muted", "Matches up to ten words in tool names and step previews, excluding output."),
    n !== null && !list.querySelector(".here") && el("p", "high", "The linked step is unavailable in these results."), list, el("p", null, more)];
}

async function activityView(args) {
  const base = { hours, ...args, until: args.until || Date.now() / 1000 };
  if (args.session) base.since = args.since || 1;
  const d = await ask("steps", base); if (d.off) return off();
  const session = args.session && d.rows[0];
  const facet = (name, title, label = v => v) => d.counts[name].length > 0 && el("div", "facet", el("h3", null, title), d.counts[name].map(([v, n]) => el("button", { "aria-pressed": String(args[name] === v), title: v, onclick: () => set({ [name]: args[name] === v ? "" : v }) }, el("span", null, label(v)), el("span", null, count(n)))));
  const row = e => step(e, e.session, { find: args.q, where: `${folder(e.project)} · ${e.tool}` });
  const list = el("div", "steps", d.rows.map(row)), more = el("button", { onclick: async () => {
    more.disabled = true;
    try {
      const r = await ask("steps", { ...base, skip: list.childNodes.length }), nodes = r.rows.map(row);
      list.append(...nodes); more.hidden = !r.more; more.textContent = r.total > list.childNodes.length ? `Show more (${count(r.total - list.childNodes.length)} left)` : "Show more";
      nodes[0]?.querySelector("button").focus();
    } catch { more.textContent = "Could not load steps. Retry" }
    finally { more.disabled = false }
  } }, d.total > d.rows.length ? `Show more (${count(d.total - d.rows.length)} left)` : "Show more");
  more.hidden = !d.more;
  const on = Object.entries(args).filter(([k, v]) => v && k !== "order"), named = { since: v => "from " + at(v), until: v => "until " + at(Math.ceil(Number(v))), q: v => `"${v}"`, session: () => session?.title || "One session", box: v => BOX[v], kind: v => KIND[v], host: v => "address " + v, file: v => v };
  return [el("div", "bar", el("b", null, plural(d.total, "step")), on.map(([k, v]) => el("button", { "aria-label": `Remove ${k} filter ${v}`, title: "Remove", onclick: () => set(["since", "until"].includes(k) ? { since: "", until: "" } : { [k]: "" }) }, `${(named[k] || (x => x))(v)} ×`)), on.length > 1 && el("button", { class: "link", onclick: () => location.hash = "/activity" }, "Remove all"), reading(d.about) && el("span", "muted", "Older sessions are still being read.")),
    args.session && link("session", { id: args.session }, "Session report"),
    el("p", "muted", args.session ? "Within one session. " : "", args.q && "Matches up to ten words in indexed previews and tool names, excluding output. ", "Choose a time in the chart or table to narrow results. Expand a step for input and output."),
    el("div", "facets", el("details", { open: innerWidth > 940 }, el("summary", null, "Filters"), facet("kind", "Kind", v => KIND[v] || v), facet("box", "Sandbox", v => BOX[v]), facet("result", "Result"), facet("agent", "Agent"), facet("project", "Project", folder), facet("program", "Program")),
      el("div", null, d.total ? [chart(d.chart, args.kind === "command" ? undefined : ["Commands in a sandbox", "Commands with no sandbox", "Everything else"], (a, b) => set({ since: a, until: b })), list, el("p", null, more)] : empty("No step matches. Remove a filter or choose a longer time.")))];
}

const pathDetails = path => el("details", "path", el("summary", null, "File path"), el("div", "mono muted", path));
const hostTable = (rows, session) => table([{ name: "Address", class: "mono", value: r => r.host, show: r => link("activity", { host: r.host, session }, r.host) }, { name: "Blocked by a sandbox", num: true, value: r => r.blocked, show: r => r.blocked ? el("span", "high", count(r.blocked)) : "" }, { name: "Named in steps", num: true, value: r => r.named, show: r => count(r.named) },
  ...(session ? [] : [{ name: "Sessions", num: true, value: r => r.sessions, show: r => count(r.sessions) }, { name: "Agents", show: r => r.agents.join(", ") }, { name: "First", num: true, value: r => r.first, show: r => at(r.first) }, { name: "Last", num: true, value: r => r.last, show: r => at(r.last) }])], rows, { sort: [rows.some(r => r.blocked) ? "Blocked by a sandbox" : "Named in steps"] });
async function networkView(args) {
  const d = await ask("network", { hours }); if (d.off) return off();
  const q = (args.q || "").toLowerCase(), rows = d.rows.filter(r => (!args.blocked || r.blocked) && (!q || r.host.toLowerCase().includes(q)));
  return [el("p", null, "These addresses were named in steps or blocked by a sandbox. A mention alone does not confirm a connection. For live connections, inspect an agent in ", link("live", {}, "Running now"), "."),
    el("div", "bar", el("input", { type: "search", placeholder: "Address", "aria-label": "Address", value: args.q || "", onchange: e => set({ q: e.target.value }) }), el("button", { "aria-pressed": String(!args.blocked), onclick: () => set({ blocked: "" }) }, `All ${count(d.rows.length)}`), el("button", { "aria-pressed": String(!!args.blocked), onclick: () => set({ blocked: 1 }) }, `Blocked ${count(d.rows.filter(r => r.blocked).length)}`)),
    rows.length ? hostTable(rows) : empty("No matching addresses in this range.")];
}

async function filesView(args) {
  const s = await ask("state"), since = Date.now() / 1000 - hours * 3600, available = [...s.rows].reverse().filter(r => r.time >= since && r.level !== "sent");
  const rows = available.filter(r => args.all || r.level !== "log");
  const L = { stays: "high", fades: "medium", summary: "low", log: "log" };
  return [el("p", null, "The monitor watches files that can run code or guide a future session. For edits recorded by the agents, see ", link("activity", { kind: "edit" }, "file edits"), "."), el("div", "bar", el("label", null, el("input", { type: "checkbox", checked: !!args.all, onchange: e => set({ all: e.target.checked ? 1 : "" }) }), `Include log-only entries (${count(available.filter(r => r.level === "log").length)})`)),
    rows.length ? table([{ name: "When", class: "nowrap", value: r => r.time, show: r => at(r.time) }, { name: "Notice", class: "nowrap", show: r => level(L[r.level] === "log" ? "low" : L[r.level], { stays: "Alert stays", fades: "Alert fades", summary: "Summary", log: "Log only" }[r.level]) }, { name: "File", class: "wide", show: r => [el("span", "mono", place(r.path)), el("div", "muted", (r.change ? r.change + ", " : "") + r.what)] }, { name: "What the sessions show", class: "wide", show: r => [r.title, r.facts.filter(f => !f.startsWith("Session: ")).map(f => el("div", "muted", f))] }, { name: "Project", class: "mono", value: r => r.project || "", show: r => r.project ? link("activity", { project: r.project }, place(r.project)) : "" }], rows, { sort: ["When"] }) : empty(`No matching notices in the last ${duration()} among the latest monitor entries.`)];
}

async function measuredView(args) {
  if (args.id) {
    const d = await ask("report", { id: args.id }); if (!d) return empty("This measurement is no longer there.");
    const n = d.summary, rank = f => ["critical", "high", "medium", "low", "info"].indexOf(f.severity), p = d.probe || {}, axes = [["filesystem", "Files"], ["network", "Network"], ["secrets", "Keys and logins"], ["identity", "Identity"], ["process", "Processes"], ["resources", "Limits"]].filter(([k]) => p[k]);
    return [el("p", null, link("measured", {}, "All measurements")), el("p", "lead", `${d.label || "Measurement"}: ${n.score} of 100`), el("p", "muted", `Higher scores indicate broader access in this test. Measured ${d.generated_at ? at(d.generated_at) : "at an unknown time"} with probe ${p.probe_version || "?"}.`), d.target && d.target.how && [el("h3", null, "How it was run"), el("pre", null, d.target.how)],
      el("h2", null, "Findings", el("small", null, count(n.findings.length))), n.findings.length ? table([{ name: "Level", show: f => level(f.severity === "info" ? "low" : f.severity, f.severity) }, { name: "Finding", class: "wide", show: f => [el("b", null, f.title || f.id), el("div", null, f.detail || f.evidence || f.description || ""), f.remediation && el("div", "muted", f.remediation)] }, { name: "Id", class: "mono nowrap", show: f => f.id || "" }], [...n.findings].sort((a, b) => rank(a) - rank(b))) : el("p", null, "None."),
      (n.recommended_flags || []).length > 0 && [el("h2", null, "Flags that would close some of it"), el("pre", null, n.recommended_flags.join("\n"))], el("h2", null, "Everything the probe saw"), axes.map(([k, t]) => el("details", null, el("summary", null, t), el("pre", null, JSON.stringify(p[k], null, 1)))), el("p", "mono muted", d.path)];
  }
  const d = await ask("reports");
  return [el("p", null, "Each probe tests what a command could read, write and reach. Higher scores out of 100 indicate broader access in that test."), d.rows.length ? table([{ name: "Measurement", value: r => r.label, show: r => [link("measured", { id: r.id }, r.label || "no label"), pathDetails(r.path)] }, { name: "Score", num: true, value: r => r.score, show: r => r.score == null ? "Unknown" : count(r.score) }, { name: "Findings", show: r => ["critical", "high", "medium"].filter(l => r.levels[l]).map(l => el("div", null, level(l, `${r.levels[l]} ${l}`))) }, { name: "How it was run", class: "wide", show: r => r.how }, { name: "When", num: true, value: r => r.time, show: r => r.time ? at(r.time) : "" }], d.rows, { sort: ["When"], go: r => address("measured", { id: r.id }) }) : empty("No saved measurement was found in your projects' reports folders."),
    el("p", "muted", "Ask an agent to run agentsec probe --label NAME --how HOW inside its sandbox. Use --reports DIR for another folder.")];
}

async function storageView() {
  const d = await ask("storage"), all = d.agents.reduce((n, a) => n + a.week + a.month + a.older, 0);
  return [el("p", "lead", `The agents' saved sessions take ${bytes(all)}`), el("p", null, d.weeks_left === null ? "Nothing was written in the last week." : `${bytes(d.agents.reduce((n, a) => n + a.week, 0))} is in files that were used in the last week. ${bytes(d.free)} of ${bytes(d.total)} is free. Even if all of that were new every week, it would last ${d.weeks_left > 104 ? "more than two years" : "about " + Math.round(d.weeks_left) + " weeks"}.`),
    table([{ name: "Agent", show: r => r.agent }, { name: "Files", num: true, show: r => count(r.files) }, { name: "Last used within 7 days", num: true, show: r => bytes(r.week) }, { name: "7 to 30 days ago", num: true, show: r => bytes(r.month) }, { name: "Longer ago", num: true, show: r => bytes(r.older) }], d.agents),
    el("h2", null, "Largest sessions"), table([{ name: "Session", show: r => [r.id ? link("session", { id: r.id }, r.title || "Open the report") : "older than the days that are read", pathDetails(r.path)] }, { name: "Size", num: true, value: r => r.size, show: r => bytes(r.size) }, { name: "Last used", num: true, value: r => r.last, show: r => ago(r.last) }], d.agents.flatMap(a => a.biggest), { sort: ["Size"], compact: true }),
    el("h2", null, "What this tool keeps"), el("p", null, `Its log is ${bytes(d.own)} and cannot grow past about ${bytes(d.own_most)}: it starts again when full and keeps one older part. What this page shows from the sessions is held in memory only.`),
    el("h2", null, "Who cleans up the rest"), el("p", null, "The session files belong to the agents, which need them to resume a session, so nothing here deletes them. Claude Code deletes its own after 30 days, or after the number of days set as cleanupPeriodDays in its settings.")];
}

// --- alerts -------------------------------------------------------------------
let told = load("told", null), warned = load("warned", []), known = "", host = "", up = null, lost = false;
const loud = r => r.level === "stays" || r.level === "fades";
function tell(title, body, stay, tag, to) {
  if (!("Notification" in window) || Notification.permission !== "granted") return;
  let n; try { n = new Notification(title, { body, tag, requireInteraction: stay }) } catch { return }
  n.onclick = () => { window.focus(); if (to) location.hash = to; n.close() };
}
function news(s) {
  // The first time this browser sees the page, what is already there is old.
  const done = s.rows.filter(r => !r.waiting), fresh = told === null ? [] : done.filter(r => !told.includes(r.id) && (loud(r) || r.level === "sent"));
  told = done.map(r => r.id); save("told", told);
  const line = r => [r.change, r.path].filter(Boolean).join(" ");
  if (fresh.length > 3) tell(`${fresh.length} notices on ${s.host}`, fresh.slice(-4).map(r => line(r) || r.title).join("\n"), fresh.some(r => r.level === "stays"), "many" + fresh.at(-1).id, "/files");
  else for (const r of fresh) tell(`${r.title} (${s.host})`, [line(r), r.what, ...r.facts.filter(f => !f.startsWith("Session: "))].filter(Boolean).join("\n"), r.level === "stays", r.id, r.level === "sent" ? "/files" : "/findings");
  for (const f of (s.urgent || []).filter(f => !warned.includes(f.id))) { warned = [...warned.slice(-300), f.id]; save("warned", warned); tell(`${f.title} (${s.host})`, [f.about, `${f.agent} in ${folder(f.project)}`].filter(Boolean).join("\n"), f.level === "critical", f.id, address("findings", { id: f.id })) }
  if (up === true && !s.running) tell(`The monitor on ${s.host} has stopped`, "File changes are not being checked until it is started again.", true, "down");
  up = s.running;
}
function buttons() {
  const p = "Notification" in window ? Notification.permission : "none";
  $("alerts").hidden = p !== "default";
  $("note").textContent = p === "granted" ? "Alerts are on" : p === "denied" ? "Alerts are blocked in the browser's settings" : p === "none" ? "This browser cannot show alerts" : "";
}
function banner(text, bad) { $("banner").hidden = !text; $("banner").textContent = text || ""; $("banner").className = bad ? "bad" : "" }
$("alerts").onclick = async () => { if (await Notification.requestPermission() === "granted") tell("Alerts are on", "They appear while this page is open, also in the background.", false, "on"); buttons() };

async function listen() {
  let failed = 0;
  for (;;) {
    try {
      const s = await ask("state", { known });
      if ((lost || failed) && !paused && !busy()) show();
      failed = 0; lost = false; known = s.version; last = s; host = s.host; news(s); document.body.classList.toggle("chat-on", !!s.chat);
      $("host").textContent = s.host; $("state").className = s.running ? "" : "bad";
      $("state").textContent = s.running ? "Monitor running" : "Monitor stopped";
      banner(s.running ? "" : "The monitor is not running, so file changes are not being checked. Start it with: systemctl --user start agentsec-monitor", true);
      document.title = "agentsec monitor" + (s.running ? "" : " - NOT RUNNING");
      getFindings().then(d => { if (reading(d)) progress(); else coverage(d) }).catch(() => {});
    } catch (e) {
      if (e.token) { banner("Access expired. Open the full monitor address again.", true); $("state").textContent = "Access denied"; $("state").className = "bad"; return }
      known = "";
      if (++failed >= 3 && !lost) { lost = true; tell("Lost contact with " + (host || "the monitor"), "Alerts cannot reach this computer until the connection is back.", true, "lost") }
      $("state").textContent = "No connection"; $("state").className = "bad"; banner("No connection to the agents' machine. What you see may be old.", true);
      document.title = "NO CONNECTION - agentsec monitor";
      await new Promise(r => setTimeout(r, 4000));
    }
  }
}
function coverage(d) {
  historyStatus = d;
  if (lost || !last?.running || !known || reading(d)) return;
  const s = d.sessions;
  banner(!s ? "Session history is disabled. Only monitor notices and live observations are available." :
    s.error ? "Session history may be incomplete. " + s.error :
    s.skipped ? `${count(s.skipped)} skipped while reading sessions. Results may be incomplete.` :
    !$("range").hidden && hours > s.days * 24 ? `Session history covers only ${plural(s.days, "day")}.` : "", true);
}
let waiting = false;
async function progress() {
  if (waiting) return; waiting = true;
  for (;;) { const d = await getFindings().catch(() => null); if (!d || !reading(d)) { if (d) coverage(d); break } if (!lost && last?.running && known) banner(`Reading the last ${d.sessions.days} days of sessions: ${Math.round(d.sessions.part * 100)}%. The newest come first.`); await new Promise(r => setTimeout(r, 1500)) }
  waiting = false; if (!paused && !busy()) show();
}

// --- questions ----------------------------------------------------------------
// Present only when the page was started with --chat. What is picked goes along with the next question, and nothing is sent before Send.
const short = (t, n = 90) => (t = String(t || "").replace(/\s+/g, " ").trim()).length > n ? t.slice(0, n) + "…" : t;
const IDEAS = { finding: ["Is this a real problem?", "What happened just before and after?", "What should I do about it?"], step: ["What does this do?", "Why did the agent do this?", "Could it have done harm?"],
  agent: ["What is it doing right now?", "What can it reach?"], session: ["Summarize what it did.", "Did anything go wrong?", "Did it do anything it was not asked to do?"], text: ["Explain this.", "Is this a problem?", "Where did this come from?"],
  none: ["What did my agents do today?", "Which findings should I look at first?"] };
let picked = null, talk = null, following = 0;
const askAbout = (kind, make, before) => el("span", "askit", before, el("button", { type: "button", class: before ? "link" : null, onclick: () => pick(kind, make()) }, "Ask Claude about this"));
function pick(kind, what) { picked = what && { kind, ...what, text: typeof what.data === "string" ? what.data : JSON.stringify(what.data, null, 1) }; $("askthis").hidden = true; openChat(true); composer(); $("words").focus() }
function openChat(on) {
  $("chat").hidden = !on; document.body.classList.toggle("chatting", on); $("talk").setAttribute("aria-expanded", String(on));
  if (on) { composer(); draw(); if (!talk && load("chat", "")) follow(load("chat", "")) } else $("talk").focus();
}
function composer() {
  const p = picked, box = $("files").querySelector("input");
  $("picked").replaceChildren(...p ? [el("details", null, el("summary", null, p.label), el("pre", { tabindex: 0 }, p.text.slice(0, 30000))), el("button", { type: "button", class: "link", onclick: () => { picked = null; composer() } }, "Leave it out")] : []);
  $("ideas").replaceChildren(...(p || !talk ? IDEAS[p?.kind || "none"] : []).map(t => el("button", { type: "button", onclick: () => { $("words").value = t; $("words").focus() } }, t)));
  const at = p ? p.folder : talk?.folder; if ($("files").dataset.at !== (at || "")) { box.checked = false; $("files").dataset.at = at || "" }
  $("files").hidden = !at; $("files").querySelector("span").replaceChildren("Also let it read the files in ", el("span", "mono", place(at)), ", except those that usually hold keys");
  $("where").textContent = `Send passes your question${p ? ", what is picked" : ""} and what Claude looks up to your model provider, through your Claude Code on ${host || "the agents' machine"}. It can only read.`;
  $("send").disabled = !!talk?.busy; $("halt").hidden = !talk?.busy;
}
const DID = { findings: "Looked at the findings", search_steps: "Searched the steps", read_step: "Read a step", read_session: "Read a session's report", running_agents: "Looked at the running agents", Read: "Read a file", Grep: "Searched the files", Glob: "Listed files" };
// An answer is text. The only things made of it are paragraphs, lists, code and links to steps in this console.
function said(text) {
  const inline = t => t.split(/(`[^`\n]+`|\[step [0-9a-f]{16}:\d+\])/).map(k => { const s = /^\[step ([0-9a-f]{16}):(\d+)\]$/.exec(k); return s ? link("session", { id: s[1], tab: "timeline", n: s[2] }, `step ${+s[2] + 1}`) : /^`[^`]+`$/.test(k) ? el("code", null, k.slice(1, -1)) : k });
  return text.split(/^```.*$/m).flatMap((part, i) => i % 2 ? el("pre", { tabindex: 0 }, part.trim()) : part.split(/\n{2,}/).flatMap(block => {
    const out = []; let list = null;
    for (const l of block.split("\n").filter(l => l.trim())) { const b = /^\s*[-*] (.*)/.exec(l); if (b) { if (!list) out.push(list = el("ul")); list.append(el("li", null, inline(b[1]))) } else { list = null; out.push(el("p", null, inline(l))) } }
    return out;
  }));
}
function draw() {
  const box = $("talked"), low = box.scrollHeight - box.scrollTop - box.clientHeight < 60, wasOpen = [...box.querySelectorAll("details")].map(d => d.open);
  box.replaceChildren(...talk ? talk.messages.map((m, i) => m.who === "you" ? el("div", "you", m.about.map(a => el("div", "muted", a.label)), m.folder && el("div", "muted", `With the files in ${m.folder}`), el("p", null, m.text)) :
    el("div", "answer", m.did.length > 0 && el("details", null, el("summary", null, `Looked up ${plural(m.did.length, "thing")}`), el("ul", "plain", m.did.map(d => el("li", null, DID[d.tool] || d.tool, " ", el("span", "mono muted", d.with))))), said(m.text),
      m.error ? el("p", "critical", m.error) : talk.busy && i === talk.messages.length - 1 && el("p", "muted", m.did.length ? (DID[m.did.at(-1).tool] || m.did.at(-1).tool) + "…" : "Starting…"))) :
    [el("p", "muted", "Pick something on the page, or select any text, and ask about it. Claude looks through the findings, sessions and steps behind it, and links the steps its answer rests on.")]);
  box.querySelectorAll("details").forEach((d, i) => d.open = !!wasOpen[i]);
  if (low) box.scrollTop = box.scrollHeight;
}
async function post(where, what) {
  const r = await fetch("/api/" + where, { method: "POST", headers: { "X-Agentsec-Token": token, "Content-Type": "application/json" }, body: JSON.stringify(what) });
  if (r.status === 409) throw new Error((await r.json()).error);
  if (!r.ok) throw new Error(r.status === 501 ? "Questions are not turned on." : "The question did not arrive. Try again.");
  return r.json();
}
async function follow(id) {
  const mine = ++following; let failed = 0;
  while (mine === following) {
    try {
      const s = await ask("chat", { id, known: talk?.id === id ? talk.changed : "" }); if (mine !== following) return;
      if (!s) { save("chat", ""); if (talk) { talk = { ...talk, busy: false }; $("refused").textContent = "The page was restarted, and this conversation is no longer in memory." } composer(); draw(); return }
      talk = { ...s, folder: s.messages.findLast(m => m.folder)?.folder || talk?.folder }; failed = 0; composer(); draw();
      if (!s.busy) return;
    } catch { if (++failed > 5) { $("refused").textContent = "No connection. Reopen this panel to go on."; talk = null; return } await new Promise(r => setTimeout(r, 2000)) }
  }
}
$("question").onsubmit = async e => {
  e.preventDefault();
  const text = $("words").value.trim(), files = $("files").querySelector("input"); if (!text || talk?.busy || $("send").disabled) return;
  $("refused").textContent = ""; $("send").disabled = true;
  try {
    const s = await post("chat", { id: talk?.id, text, about: picked ? [{ label: picked.label, text: picked.text }] : [], folder: !$("files").hidden && files.checked ? $("files").dataset.at : "" });
    talk = { ...s, folder: $("files").dataset.at }; save("chat", s.id); picked = null; $("words").value = ""; draw(); $("talked").scrollTop = $("talked").scrollHeight; composer(); follow(s.id);
  } catch (e) { $("refused").textContent = e.message; $("send").disabled = false }
};
$("words").onkeydown = e => { if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); $("question").requestSubmit() } };
$("halt").onclick = () => post("chat/stop", { id: talk.id }).catch(() => {});
$("fresh").onclick = () => { following++; talk = null; save("chat", ""); $("refused").textContent = ""; composer(); draw(); $("words").focus() };
$("taller").onclick = e => e.target.setAttribute("aria-pressed", String(document.body.classList.toggle("tall")));
$("shut").onclick = () => openChat(false);
$("talk").onclick = () => { const on = $("chat").hidden; openChat(on); if (on) $("words").focus() };
$("talked").onclick = e => { if (e.target.closest("a") && innerWidth <= 940) openChat(false) };
document.addEventListener("selectionchange", () => {
  const s = getSelection(), b = $("askthis"), node = !s.isCollapsed && s.rangeCount && s.getRangeAt(0).commonAncestorContainer, from = node && (node.nodeType === 1 ? node : node.parentElement);
  b.hidden = !document.body.classList.contains("chat-on") || !from || !$("main").contains(from) || s.toString().trim().length < 3;
  if (b.hidden) return;
  const r = s.getRangeAt(0).getBoundingClientRect(), w = 130;
  b.style.left = Math.max(8, Math.min(innerWidth - w - 8, r.right - w / 2)) + "px"; b.style.top = Math.max(8, Math.min(innerHeight - 44, r.bottom + 6)) + "px";
  b.onclick = () => {
    const text = s.toString().slice(0, 25000), about = from.closest("[data-ask]")?.dataset.ask, row = from.closest("tr,.item")?.innerText;
    pick("text", { label: `Selected: ${short(text, 70)}`, data: `Selected text:\n${text}\n\nWhere it stands: the view "${$("title").textContent}" at ${location.hash}${about ? `, in ${about}` : ""}${row && row !== text ? `\nThe whole row: ${short(row, 1500)}` : ""}`, folder: "" }); s.removeAllRanges();
  };
});

// --- start --------------------------------------------------------------------
$("links").append(...Object.entries(VIEWS).filter(([k]) => k !== "session").map(([k, v]) => el("a", { href: "#/" + k, "data-view": k }, v[0])));
$("range").append(...[[1, "1 hour"], [6, "6 hours"], [24, "1 day"], [72, "3 days"], [168, "7 days"]].map(([h, t]) => el("button", { "aria-pressed": String(h === hours), onclick: e => { hours = h; save("hours", h); for (const b of $("range").children) b.setAttribute("aria-pressed", String(b === e.target)); const a = route().args; if (a.since || a.until) set({ since: "", until: "" }); else show() } }, t)));
$("find").onsubmit = e => { e.preventDefault(); const r = route(); $("main").focus({ preventScroll: true }); location.hash = address("activity", { ...(r.name === "activity" ? r.args : {}), q: $("q").value.trim() }) };
addEventListener("keydown", e => {
  const typing = /^(INPUT|SELECT|TEXTAREA)$/.test(e.target.tagName);
  if (e.key === "Escape" && $("chat").contains(e.target)) openChat(false);
  else if (e.key === "Escape" && $("menu").getAttribute("aria-expanded") === "true") { $("menu").click(); $("menu").focus() }
  else if (e.key === "/" && !typing && !e.ctrlKey && !e.metaKey) { e.preventDefault(); $("q").focus() }
  else if ((e.key === "j" || e.key === "k") && !typing && !e.ctrlKey && !e.metaKey) { const l = [...document.querySelectorAll(".list .item")], open = !narrow() || !!document.querySelector(".split.picked"), i = open ? l.findIndex(b => b.getAttribute("aria-current")) : -1, t = l[i + (e.key === "j" ? 1 : -1)]; if (t) t.click() }
});
addEventListener("hashchange", () => show());
addEventListener("beforeprint", () => document.querySelectorAll(".report:not([open])").forEach(d => { d.dataset.print = "1"; d.open = true }));
addEventListener("afterprint", () => document.querySelectorAll("[data-print]").forEach(d => { delete d.dataset.print; d.open = false }));
buttons();
// Chrome does not freeze a hidden page that holds a lock.
if (navigator.locks) navigator.locks.request("agentsec-" + Math.random(), () => new Promise(() => {}));
show(); listen();
