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
const plural = (n, one, many = one + "s") => `${count(n)} ${n === 1 ? one : many}`;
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
const level = (l, text) => el("span", "level " + l, svg("svg", { viewBox: "0 0 12 12", "aria-hidden": "true" }, svg("path", { d: SHAPE[l] || SHAPE.low, fill: "currentColor" })), text ?? l[0].toUpperCase() + l.slice(1));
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

function table(columns, rows, { sort, go, limit = 400, key, selected } = {}) {
  let by = sort ? sort[0] : null, down = sort ? sort[1] !== "up" : true;
  const box = el("div", "wrap");
  const draw = () => {
    const c = columns.find(c => c.name === by), list = c && c.value ? [...rows].sort((a, b) => { const x = c.value(a), y = c.value(b); return (x < y ? -1 : x > y ? 1 : 0) * (down ? -1 : 1) }) : rows;
    box.replaceChildren(el("table", null, el("thead", null, el("tr", null, columns.map(c => el("th", { class: c.num && "num", "aria-sort": c.name === by ? (down ? "descending" : "ascending") : null },
      c.value ? el("button", { onclick: () => { down = by === c.name ? !down : !!c.num; by = c.name; draw() } }, c.name, c.name === by ? (down ? " ↓" : " ↑") : "") : c.name)))),
      el("tbody", null, list.slice(0, limit).map(r => el("tr", { class: go && "go", onclick: go && (e => { if (!e.target.closest("a,button")) location.hash = go(r) }), "aria-selected": key && key(r) === selected ? "true" : null },
        columns.map(c => el("td", (c.num ? "num " : "") + (c.class || ""), c.show(r))))))));
    if (list.length > limit) box.append(el("div", "empty", `${count(list.length - limit)} more. Narrow the list to see them.`));
  };
  draw();
  return box;
}

// Commands over time: in a sandbox, without one, and not known. The table holds the same figures.
function chart(c, names = ["In a sandbox", "No sandbox", "Not known"], onpick) {
  const W = 1000, H = 130, cols = c.columns, top = Math.max(1, ...cols.map(k => k[0] + k[1] + k[2])), step = W / cols.length, w = Math.max(1, Math.min(26, step - 2));
  const nice = (m => { const p = 10 ** Math.floor(Math.log10(m)); return [1, 2, 5, 10].map(k => k * p).find(k => k >= m) })(top), used = [0, 1, 2].filter(i => cols.some(k => k[i]));
  const when = i => { const t = c.first + i * c.width, d = new Date(t * 1000); return c.width >= 86400 ? d.toLocaleDateString() : d.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) };
  const g = svg("svg", { viewBox: `0 0 ${W} ${H + 20}`, preserveAspectRatio: "none", role: "img", "aria-label": "Steps over time, also as a table" });
  for (const y of [0, .5, 1]) g.append(svg("line", { class: "grid", x1: 0, x2: W, y1: H * y, y2: H * y, "vector-effect": "non-scaling-stroke" }));
  cols.forEach((k, i) => {
    let y = H;
    for (const j of used) if (k[j]) { const h = Math.max(1.5, k[j] / nice * H); y -= h; g.append(svg("rect", { class: "f" + j, x: i * step + (step - w) / 2, y, width: w, height: Math.max(1, h - (y + h < H ? 1.5 : 0)), rx: 1.5 })) }
    const text = `${when(i)}\n` + used.map(j => `${names[j]}: ${count(k[j])}`).join("\n");
    g.append(svg("rect", { class: "hit", x: i * step, y: 0, width: step, height: H, onmousemove: e => tip(e, text), onmouseleave: () => tip(), onclick: () => onpick && onpick(c.first + i * c.width, c.first + (i + 1) * c.width) }));
  });
  const marks = [0, Math.floor((cols.length - 1) / 2), cols.length - 1], axis = el("div", { class: "legend", style: null }, el("span", null, when(0)), cols.length > 2 && el("span", null, when(marks[1])), cols.length > 1 && el("span", null, when(marks[2])));
  axis.style.justifyContent = "space-between";
  const box = el("div", "chart"), t = table([{ name: "From", show: r => when(r.i) }, ...used.map(j => ({ name: names[j], num: true, show: r => count(r.k[j]) }))], cols.map((k, i) => ({ k, i })).filter(r => r.k.some(Boolean)));
  t.hidden = true;
  const swap = el("button", { class: "link", onclick: () => { t.hidden = !t.hidden; g.style.display = axis.style.display = t.hidden ? "" : "none"; swap.textContent = t.hidden ? "Show as a table" : "Show as a chart" } }, "Show as a table");
  box.append(el("div", "legend", used.map(j => el("span", null, el("i", "f" + j), names[j])), el("span", null, `Highest line: ${count(nice)}`), swap), g, axis, t);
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
  return el("div", null, b, el("span", "muted", outside ? `${Math.round(outside / all * 100) || "<1"}% without` : inside ? "all in a sandbox" : "not known"));
}

// --- one step, opened in place ------------------------------------------------
function marked(text, find) {
  const pre = el("pre"), low = text.toLowerCase(), want = (find || "").toLowerCase(); let i = 0;
  if (want.length > 1) for (let k; (k = low.indexOf(want, i)) >= 0 && pre.childNodes.length < 200; i = k + want.length) pre.append(text.slice(i, k), el("mark", null, text.slice(k, k + want.length)));
  pre.append(text.slice(i)); return pre;
}
function step(e, sid, { here, where, find } = {}) {
  const marks = [e.denied && el("span", "medium", "stopped"), e.ok === false && !e.denied && el("span", "critical", "failed"), e.blocked && el("span", "high", `${plural(e.blocked.length, "connection")} blocked`),
    e.kind === "command" && e.sandbox === false && (e.unboxed ? "left the sandbox" : "no sandbox"), e.secs >= 1 && long(e.secs)].filter(Boolean).flatMap((m, i) => i ? [" · ", m] : [m]);
  const box = el("div", `step ${e.kind}` + (here ? " here" : "")), body = el("div", "open"); body.hidden = true;
  const head = el("button", { "aria-expanded": "false", onclick: async () => {
    body.hidden = !body.hidden; head.setAttribute("aria-expanded", String(!body.hidden));
    if (body.childNodes.length) return;
    body.append("Reading…");
    try { body.replaceChildren(...full(await ask("step", { id: sid, n: e.n }), sid, find)); body.querySelector("mark")?.scrollIntoView({ block: "nearest" }) } catch { body.replaceChildren("This step could not be read. Close it and open it again.") ; }
  } }, el("time", { title: new Date(e.time * 1000).toLocaleString() }, clock(e.time)), el("span", { class: "who", title: e.tool }, where || e.tool), el("span", "text", e.text), el("span", "marks", marks));
  box.append(head, body);
  return box;
}
function full(d, sid, find) {
  if (!d) return ["This step is no longer in the session's file."];
  const facts = [["When", new Date(d.time * 1000).toLocaleString()], ["Tool", d.tool], ["Folder", d.cwd], d.why && ["The agent's reason", d.why],
    d.kind === "command" && ["Sandbox", d.sandbox === true ? "Ran in the agent's sandbox" : d.sandbox === false ? (d.unboxed ? "None: the agent asked to run it without" : "None") : "The session does not say"],
    d.approved && ["Approved by", d.approved], d.denied && ["Stopped by", { "user-rejected": "you", declined: "you", "permission-rule": "a rule or a hook", "automode-blocked": "the automatic check", "automode-unavailable": "the automatic check, which could not be reached" }[d.denied] || d.denied],
    d.ok !== undefined && ["Result", d.ok ? "Worked" : "Failed" + (d.exit ? `, exit code ${d.exit}` : "")], d.secs && ["Took", long(d.secs)],
    d.hosts && ["Addresses named", d.hosts.map((h, i) => [i ? ", " : "", link("activity", { host: h }, h)])], d.blocked && ["Blocked by the sandbox", d.blocked.map((h, i) => [i ? ", " : "", link("activity", { host: h }, h)])]].filter(Boolean);
  return [el("dl", null, facts.filter(f => f[1]).map(([k, v]) => [el("dt", null, k), el("dd", null, v)])),
    d.input && [el("h3", null, d.kind === "command" ? "Command" : d.kind === "prompt" || d.kind === "said" ? "Text" : "Asked for"), marked(d.input, find)], d.output && [el("h3", null, "Output"), el("pre", null, d.output)],
    d.kind === "command" && !d.output && el("p", "muted", d.ok === undefined ? "No result is recorded yet." : "It printed nothing."),
    el("p", null, link("session", { id: sid, tab: "timeline", n: d.n }, "See what came before and after"))].flat(3).filter(Boolean);
}

// --- views --------------------------------------------------------------------
let handled = load("handled", {}), hours = load("hours", 24), last = null, findings = [], timer = 0, turn = 0, cpu = {};
const isOpen = f => !(handled[f.id] >= f.count);
const mark = (list, on) => { for (const f of list) on ? handled[f.id] = f.count : delete handled[f.id]; save("handled", handled); counts() };
const VIEWS = { overview: ["Overview", overview, 15], findings: ["Findings", findingsView, 0], live: ["Running now", liveView, 3], sessions: ["Sessions", sessionsView, 0], activity: ["Activity", activityView, 0], network: ["Network", networkView, 0],
  files: ["File changes", filesView, 0], measured: ["Measurements", measuredView, 0], storage: ["Storage", storageView, 0], session: ["Session", sessionView, 0] };

function route() {
  const [path, query = ""] = (location.hash.slice(1) || "/overview").split("?"), name = path.slice(1);
  return { name: VIEWS[name] ? name : "overview", args: Object.fromEntries(new URLSearchParams(query)) };
}
const set = args => { const r = route(); location.hash = address(r.name, { ...r.args, ...args }) };
async function show(again) {
  const r = route(), mine = ++turn, [title, view, every] = VIEWS[r.name], main = $("main");
  clearTimeout(timer);
  if (!again) { $("title").textContent = title; if (r.name !== "activity") $("q").value = ""; main.replaceChildren(el("p", "muted", "Reading…")); window.scrollTo(0, 0) }
  for (const a of $("links").children) a.dataset.view === (r.name === "session" ? "sessions" : r.name) ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current");
  $("range").hidden = ["live", "measured", "storage", "session"].includes(r.name);
  try {
    const made = await view(r.args, again);
    if (mine !== turn) return;
    if (made) main.replaceChildren(...[made].flat(9).filter(Boolean));
    const n = main.querySelector(".here"); if (n && !again) n.scrollIntoView({ block: "center" });
  } catch (e) { if (mine !== turn) return; if (!again) main.replaceChildren(empty(e.token ? "Open the full address that agentsec monitor --web printed. It ends in a token that lets this browser in." : "The agents' machine did not answer. This page tries again by itself.")); if (!e.token) timer = setTimeout(show, 4000); return }
  if (every) timer = setTimeout(() => document.hidden ? document.addEventListener("visibilitychange", () => show(true), { once: true }) : show(true), every * 1000);
}
const off = () => empty("The saved sessions are not being read, because the page was started with --no-history. Running agents, file changes and measurements still work.");
const reading = a => a && a.sessions && !a.sessions.ready;

async function getFindings() { const d = await ask("findings"); findings = d.rows; counts(d); return d }
function counts() {
  const open = findings.filter(f => isOpen(f) && (f.level === "critical" || f.level === "high")), b = document.querySelector('#links [data-view="findings"]');
  b.replaceChildren("Findings", ...(open.length ? [el("b", { class: open.some(f => f.level === "critical") ? "critical" : "", title: "Critical and high, not handled" }, open.length)] : []));
}
const item = (f, args, current) => el("button", { class: "item" + (isOpen(f) ? "" : " done"), "aria-current": current ? "true" : null, onclick: () => location.hash = address("findings", { ...args, id: f.id }) },
  el("span", "top", level(f.level), el("span", null, ago(f.time))), el("span", "name", f.title), f.about && el("span", "mono", f.about), el("span", "muted", [f.agent, f.project && folder(f.project), f.count > 1 && `${count(f.count)} ${f.rule.startsWith("no-") ? "sessions" : "steps"}`, !isOpen(f) && "handled"].filter(Boolean).join(" · ")));

async function overview() {
  const [f, o, l] = await Promise.all([getFindings(), ask("overview", { hours }), ask("live")]);
  const open = f.rows.filter(isOpen), since = Date.now() / 1000 - hours * 3600, worst = open.filter(k => k.level === "critical" || k.level === "high"), recent = worst.filter(k => k.time >= since), show = [...worst, ...open.filter(k => k.level === "medium" && k.time >= since)].slice(0, 7);
  const out = [el("p", "lead", !f.running ? "The monitor is not running, so file changes are not being checked." : worst.length ? `${plural(worst.length, "serious finding")} to look at` : "Nothing serious to look at"),
    el("p", "muted", worst.length ? `${count(recent.length)} from the last ${long(hours * 3600)}. A finding stays here until you mark it as handled.` : reading(f) ? "The older sessions are still being read." : `Nothing critical or high is open in the last ${f.sessions ? f.sessions.days : 7} days of sessions.`)];
  if (show.length) out.push(el("div", "steps", show.map(k => item(k, {}))), el("p", null, link("findings", {}, `All findings (${count(open.filter(k => k.level !== "low").length)} open, and ${count(open.filter(k => k.level === "low").length)} of low level)`)));
  out.push(el("h2", null, "Running now", el("small", null, plural(l.agents.length, "agent"))), agentsTable(l.agents));
  if (o.off) return [...out, off()];
  out.push(el("h2", null, `Last ${long(hours * 3600)}`), el("div", "figures", [[o.commands, "commands", { kind: "command" }], [o.outside, "ran with no sandbox", { box: "outside" }], [o.failed, "failed", { kind: "command", result: "failed" }], [o.stopped, "stopped by a check or you", { result: "stopped" }], [o.edits, "file edits", { kind: "edit" }]]
    .map(([n, t, a]) => el("div", null, el("b", null, link("activity", a, count(n))), el("span", null, t))), el("div", null, el("b", null, link("network", { blocked: 1 }, count(o.blocked))), el("span", null, "connections blocked"))),
    chart(o.chart, undefined, (a, b) => location.hash = address("activity", { kind: "command", since: a, until: b })), el("h2", null, "Projects"),
    table([{ name: "Project", value: r => r.project, show: r => [link("activity", { project: r.project }, folder(r.project)), el("div", "mono muted", place(r.project))] }, { name: "Commands", num: true, value: r => r.commands, show: r => count(r.commands) }, { name: "Sandbox", show: r => share(r.inside, r.outside, r.commands - r.inside - r.outside) },
      { name: "Failed", num: true, value: r => r.failed, show: r => count(r.failed) }, { name: "Stopped", num: true, value: r => r.stopped, show: r => count(r.stopped) }, { name: "Blocked", num: true, value: r => r.blocked, show: r => count(r.blocked) }, { name: "Edits", num: true, value: r => r.edits, show: r => count(r.edits) }], o.projects, { sort: ["Commands"] }));
  return out;
}

const HELPERS = /^(\S*\/)?(bwrap|socat|cat|sleep|tail|apply-seccomp|(ba|z)?sh)( |$)/;
const doing = a => a.processes.filter(p => !p.agent && p.depth > 0 && !HELPERS.test(p.command)).at(-1);
const STATUS = { busy: "working", shell: "running a command", idle: "waiting", waiting: "waiting for you" };
const limitText = a => a.itself ? "The agent itself is in a sandbox" : a.policy && a.policy.sandbox === "danger-full-access" ? "Full access: no sandbox" : a.policy && a.policy.sandbox ? `Codex setting: ${a.policy.sandbox}` : a.ran && a.ran.inside + a.ran.outside ? share(a.ran.inside, a.ran.outside) : a.boxes.length ? "Some of its programs are in a sandbox" : "Not known";
const agentsTable = list => list.length ? table([{ name: "Agent", value: a => a.agent, class: "nowrap", show: a => link("live", { pid: a.pid }, a.agent) }, { name: "Work", show: a => [a.title || el("span", "muted", "no session matched"), el("div", "mono muted", place(a.cwd))] }, { name: "State", class: "nowrap", value: a => a.status || "", show: a => STATUS[a.status] || a.status || "not known" },
  { name: "Commands, last day", show: limitText }, { name: "Programs", num: true, value: a => a.processes.length, show: a => count(a.processes.length) }, { name: "Memory", num: true, value: a => a.memory, show: a => bytes(a.memory) }, { name: "Last step", num: true, value: a => a.last || 0, show: a => a.last ? ago(a.last) : "" }], list, { sort: ["Last step"], go: a => address("live", { pid: a.pid }) }) : empty("No agent is running.");

async function findingsView(args) {
  const d = await getFindings(), since = Date.now() / 1000 - hours * 3600, now = f => f.time >= since || (isOpen(f) && (f.level === "critical" || f.level === "high")), levels = (args.level || "critical,high,medium").split(",");
  const rows = d.rows.filter(f => levels.includes(f.level) && (args.all || isOpen(f) || f.id === args.id) && (now(f) || f.id === args.id) && (!args.rule || f.rule === args.rule) && (!args.project || f.project === args.project) && (!args.source || f.source === args.source));
  const inRange = d.rows.filter(f => now(f) && (args.all || isOpen(f))), pick = (name, values, label, all) => el("select", { "aria-label": all, onchange: e => set({ [name]: e.target.value, id: "" }) }, el("option", { value: "" }, all), values.map(v => { const o = el("option", { value: v }, label(v)); o.selected = args[name] === v; return o }));
  const title = Object.fromEntries(d.rows.map(f => [f.rule, f.title]));
  const bar = el("div", "bar", LEVELS.map(l => el("button", { "aria-pressed": String(levels.includes(l)), onclick: () => set({ level: (levels.includes(l) ? levels.filter(k => k !== l) : [...levels, l]).join(",") || "none", id: "" }) }, `${l[0].toUpperCase() + l.slice(1)} ${count(inRange.filter(f => f.level === l).length)}`)),
    pick("rule", [...new Set([...inRange.map(f => f.rule), ...(args.rule ? [args.rule] : [])])].sort(), r => title[r] || r, "Every kind"), pick("project", [...new Set([...inRange.map(f => f.project), args.project].filter(Boolean))].sort(), folder, "Every project"),
    el("label", null, el("input", { type: "checkbox", checked: !!args.all, onchange: e => set({ all: e.target.checked ? 1 : "" }) }), "Show handled"),
    rows.some(isOpen) && el("button", { class: "end", onclick: () => { mark(rows, true); show() } }, `Mark all ${count(rows.filter(isOpen).length)} shown as handled`));
  const current = d.rows.find(f => f.id === args.id) || (innerWidth > 1100 ? rows[0] : null), keep = { ...args }; delete keep.id;
  const groups = LEVELS.map(l => [l, rows.filter(f => f.level === l)]).filter(g => g[1].length);
  const list = el("div", "list steps", groups.map(([l, fs]) => [el("div", "group", el("span", null, l[0].toUpperCase() + l.slice(1)), el("span", null, count(fs.length))), fs.slice(0, 200).map(f => item(f, keep, current && f.id === current.id)), fs.length > 200 && el("div", "group", `${count(fs.length - 200)} more. Narrow the list to see them.`)]));
  if (!rows.length) return [bar, empty(reading(d) ? "Nothing yet. Older sessions are still being read." : `Nothing open at these levels in the last ${long(hours * 3600)}. Choose a longer time or another level above.`)];
  return [bar, el("div", "split" + (args.id ? " picked" : ""), list, current && await finding(current, keep))];
}

async function finding(f, keep) {
  const some = f.steps.slice(-12).reverse(), got = await Promise.all(some.map(([sid, n]) => ask("step", { id: sid, n }).catch(() => null)));
  const near = f.source === "monitor" && f.session && f.at ? await ask("steps", { session: f.session, since: f.at - 90, until: f.time + 30, order: "old" }) : null;
  const named = f.sessions ? Object.fromEntries((await ask("sessions", { hours: 2400 })).rows.map(r => [r.id, r])) : {};
  const act = el("button", { class: "act" + (isOpen(f) ? " main" : ""), onclick: () => { mark([f], isOpen(f)); show() } }, isOpen(f) ? "Mark as handled" : "Open again");
  return el("div", "pane", el("button", { class: "back act", onclick: () => location.hash = address("findings", keep) }, "Back to the list"), level(f.level), el("h2", null, f.title), f.about && el("p", "mono", f.about),
    el("p", "muted", [f.agent, f.project, f.count > 1 && f.rule.startsWith("no-") ? `${count(f.count)} sessions` : f.count > 1 && `${count(f.count)} steps`, f.first !== f.time ? `${at(f.first)} to ${at(f.time)}` : at(f.time)].filter(Boolean).join(" · ")),
    el("div", "bar", act, f.session && link("session", { id: f.session }, "Open the session's report")),
    el("h3", null, "Why it matters"), el("p", null, f.why), f.notes.map(n => el("p", null, n)), f.unproven && [el("h3", null, "What this does not show"), el("p", null, f.unproven)], el("h3", null, "What to do"), el("p", null, f.check),
    some.length > 0 && [el("h3", null, "What it rests on", el("small", null, f.count > some.length ? `the latest ${some.length} of ${count(f.count)}` : "")), el("div", "steps", some.map(([sid], i) => got[i] && step(shorten(got[i]), sid, { find: (f.about || "").split("/").pop() })))],
    f.sessions && [el("h3", null, "Sessions"), el("ul", "plain", f.sessions.map(id => named[id] && el("li", null, link("session", { id }, named[id].title), el("span", "muted", ` ${count(named[id].commands)} commands, ${ago(named[id].last)}`))))],
    near && near.rows.length > 0 && [el("h3", null, "The agent's steps just before the change"), el("div", "steps", near.rows.slice(-25).map(e => step(e, f.session)))]);
}
const shorten = d => ({ ...d, text: d.text || d.input.slice(0, 300) });

async function liveView(args) {
  const d = await ask("live"), list = [...d.agents.filter(a => a.sessions.length), ...d.agents.filter(a => !a.sessions.length)];
  if (!list.length) return empty(d.note || "No agent is running.");
  const chosen = list.find(a => String(a.pid) === args.pid) || [...list].sort((a, b) => (b.last || 0) - (a.last || 0))[0], held = document.querySelector(".pane"), y = held ? held.scrollTop : 0, opened = new Set([...document.querySelectorAll("details[open]")].map(e => e.dataset.k));
  const use = a => { const was = cpu[a.pid], now = { t: d.time, c: a.cpu, p: Object.fromEntries(a.processes.map(p => [p.pid, p.cpu])) }; if (!was || was.t !== d.time) cpu[a.pid] = { ...now, was: was && { t: was.t, c: was.c, p: was.p } }; const k = cpu[a.pid]; return k.was && k.t > k.was.t ? { all: (k.c - k.was.c) / (k.t - k.was.t), of: id => ((k.p[id] || 0) - (k.was.p[id] ?? k.p[id] ?? 0)) / (k.t - k.was.t) } : null };
  const pct = n => n === undefined || n === null ? "" : Math.max(0, Math.round(n * 100)) + "%";
  const side = el("div", "list steps", list.map(a => { const u = use(a), p = doing(a); return el("button", { class: "item", "aria-current": a === chosen ? "true" : null, onclick: () => location.hash = address("live", { pid: a.pid }) },
    el("span", "top", el("span", "name", `${a.agent} · ${a.project || "folder not known"}`), el("span", null, [STATUS[a.status] || a.status, u && u.all > 0.02 && pct(u.all) + " CPU"].filter(Boolean).join(" · "))), el("span", "muted", a.title || "no session matched"), p && el("span", "mono", p.command)) }));
  const a = chosen, u = use(a);
  const more = (k, title, items) => items.length ? (() => { const e = el("details", { "data-k": k, open: opened.has(k) }, el("summary", null, `${title} (${count(items.length)})`), el("ul", "plain mono", items.map(i => el("li", null, i)))); return e })() : null;
  const box = b => el("div", null, el("h3", null, `Sandbox ${b.id}`, el("small", null, [b.by, plural(b.processes, "program")].filter(Boolean).join(" · "))), el("dl", null,
    el("dt", null, "Network"), el("dd", null, { none: "None of its own. It can only get out through a proxy it is given.", own: "A separate network", shared: "The same as the rest of the machine" }[b.network]),
    el("dt", null, "Files"), el("dd", null, b.files ? [b.files.root_writable ? "The root folder can be written to." : "Read-only, except:", el("ul", "plain mono", b.files.writable.filter(p => p !== "/").map(p => el("li", null, p))), !b.files.writable.length && "nothing can be written"] : "The same view as the rest of the machine"),
    el("dt", null, "System calls"), el("dd", null, b.filter ? "Filtered" : "Not filtered"), el("dt", null, "Gaining rights"), el("dd", null, b.no_new_rights ? "Blocked (sudo cannot work)" : "Not blocked"), el("dt", null, "Kept apart"), el("dd", null, b.apart.join(", ") || "nothing")),
    b.files && [more("h" + b.id, "Hidden from it", b.files.hidden), more("f" + b.id, "Read-only inside those folders", b.files.fixed)]);
  const pane = el("div", "pane", el("button", { class: "back act", onclick: () => location.hash = address("live") }, "Back to the list"), el("h2", null, a.title || `${a.agent} in ${a.project || "a folder that is not known"}`), el("p", "muted mono", a.cwd),
    el("dl", null, [["Agent", `${a.agent}, process ${a.pid}`], ["State", STATUS[a.status] || a.status || "not known"], ["Running for", long(d.time - a.began)], ["Uses", `${u ? pct(u.all) + " CPU, " : ""}${bytes(a.memory)} of memory`], a.started_by && ["Started by", link("live", { pid: a.started_by }, `process ${a.started_by}`)],
      a.mode && ["How it asks", a.mode], a.policy && a.policy.sandbox && ["Codex's sandbox", `${a.policy.sandbox}${a.policy.network === true ? ", with network" : a.policy.network === false ? ", no network" : ""}${a.policy.writable.length ? ", can write to " + a.policy.writable.join(", ") : ""}`],
      a.ran && a.ran.inside + a.ran.outside > 0 && ["Commands, last day", share(a.ran.inside, a.ran.outside)], a.sessions.length > 0 && ["Session", a.sessions.slice(0, 6).map((s, i) => [i > 0 && el("br"), link("session", { id: s.id }, s.title || "Open the report")])]].filter(Boolean).map(([k, v]) => [el("dt", null, k), el("dd", null, v)])),
    el("h2", null, "Sandboxes in use right now"), a.boxes.length ? el("div", "columns", a.boxes.map(box)) : el("p", null, a.itself ? "" : "No program of this agent is in a sandbox that the kernel shows at this moment. Agents usually start one for each command and end it with the command."),
    el("p", "muted", "This is what the kernel shows and not a test. Landlock, which Codex uses, does not show here. To measure what a command can really reach, ask the agent to run: agentsec probe --label NAME --how HOW"),
    el("h2", null, "Programs", el("small", null, count(a.processes.length))), table([{ name: "Program", show: p => { const s = el("span", "mono", p.command); s.style.paddingLeft = Math.min(p.depth, 8) * 14 + "px"; s.style.display = "block"; return p.agent ? [s, link("live", { pid: p.pid }, "its own entry")] : s } }, { name: "Sandbox", class: "nowrap", show: p => p.box ? `Sandbox ${p.box}` : p.known ? el("span", "muted", "none") : el("span", "muted", "not known") },
      { name: "CPU", num: true, show: p => u ? pct(u.of(p.pid)) : "" }, { name: "Memory", num: true, show: p => bytes(p.memory) }, { name: "For", num: true, show: p => long(d.time - p.began) }], a.processes),
    el("h2", null, "Connections", el("small", null, count(a.connections.length))), a.connections.length ? table([{ name: "Address", class: "mono", show: c => `${c.host}:${c.port}` }, { name: "Where", show: c => c.where }, { name: "State", show: c => c.state }, { name: "Program", show: c => c.program }, { name: "Count", num: true, show: c => count(c.count) }], a.connections) : el("p", "muted", "None that this account can see."),
    a.recent && [el("h2", null, "Latest steps"), el("div", "steps", a.recent.map(e => step(e, a.sessions[0].id)))]);
  if (document.querySelector("#main .open:not([hidden])") && route().args.pid === String(a.pid)) return null;    // somebody is reading a step
  setTimeout(() => { pane.scrollTop = y });
  return el("div", "split" + (args.pid ? " picked" : ""), side, (args.pid || innerWidth > 1100) && pane);
}

async function sessionsView(args) {
  const d = await ask("sessions", { hours }); if (d.off) return off();
  const q = (args.q || "").toLowerCase(), rows = d.rows.filter(r => (args.helpers || !r.helper) && (!args.agent || r.agent === args.agent) && (!q || (r.title + r.project).toLowerCase().includes(q)));
  const input = el("input", { type: "search", placeholder: "Title or folder", "aria-label": "Title or folder", value: args.q || "", onchange: e => set({ q: e.target.value }) });
  return [el("div", "bar", input, ["", ...new Set(d.rows.map(r => r.agent))].map(a => el("button", { "aria-pressed": String((args.agent || "") === a), onclick: () => set({ agent: a }) }, a || "Every agent")), el("label", null, el("input", { type: "checkbox", checked: !!args.helpers, onchange: e => set({ helpers: e.target.checked ? 1 : "" }) }), `Show the ${count(d.rows.filter(r => r.helper).length)} started by other sessions`)),
    rows.length ? sessionTable(rows) : empty(reading(d.about) ? "Older sessions are still being read." : "No session matches.")];
}
const sessionTable = rows => table([{ name: "Session", class: "wide", value: r => r.title, show: r => [link("session", { id: r.id }, el("span", "clamp", r.title)), el("div", "mono muted", place(r.project))] }, { name: "Agent", class: "nowrap", value: r => r.agent, show: r => r.agent }, { name: "Last step", num: true, value: r => r.last, show: r => ago(r.last) },
  { name: "Findings", value: r => LEVELS.reduce((n, l, i) => n + (r.findings[l] || 0) * 1000 ** (3 - i), 0), num: true, show: r => LEVELS.filter(l => r.findings[l] && l !== "low").map(l => el("div", null, level(l, `${r.findings[l]} ${l}`))) }, { name: "Commands", num: true, value: r => r.commands, show: r => count(r.commands) },
  { name: "Sandbox", value: r => r.outside / Math.max(1, r.inside + r.outside), show: r => share(r.inside, r.outside, r.commands - r.inside - r.outside) }, { name: "Failed", num: true, value: r => r.failed, show: r => count(r.failed) }, { name: "Stopped", num: true, value: r => r.stopped, show: r => count(r.stopped) }, { name: "Blocked", num: true, value: r => r.blocked, show: r => count(r.blocked) },
  { name: "Edits", num: true, value: r => r.edits, show: r => count(r.edits) }, { name: "Tokens written", num: true, value: r => r.tokens.output, show: r => big(r.tokens.output) }, { name: "Length", num: true, value: r => r.last - r.first, show: r => long(r.last - r.first) }], rows, { sort: ["Last step"], go: r => address("session", { id: r.id }) });

async function sessionView(args) {
  const d = await ask("session", { id: args.id }); if (!d || d.off) return empty("This session is not in the days that are read. Start the page with --days to read further back.");
  $("title").textContent = d.agent + " session";
  const tab = args.tab || "report", tabs = [["report", "Report"], ["timeline", `Timeline ${count(d.steps)}`], ["files", `Files ${count(d.files.length)}`], ["network", `Network ${count(d.hosts.length)}`], ["helpers", `Started sessions ${count(d.helpers.length)}`]];
  const keep = async (name, make) => { const text = await make(), a = el("a", { href: URL.createObjectURL(new Blob([text])), download: name }); a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000) }, name = `session-${new Date(d.first * 1000).toISOString().slice(0, 10)}-${d.id.slice(0, 6)}`;
  const top = [el("p", "lead", d.title), el("p", "muted", `${d.project} · ${at(d.first)} to ${at(d.last)}`), el("div", "bar", el("button", { onclick: () => keep(name + ".md", async () => (await ask("document", { id: d.id })).text) }, "Download the report"), el("button", { onclick: () => keep(name + ".json", async () => JSON.stringify(d, null, 1)) }, "Download the data"), el("button", { onclick: () => print() }, "Print"), d.parent && link("session", { id: d.parent }, "Open the session that started this one")),
    el("div", "tabs", tabs.map(([k, t]) => { const a = link("session", { id: d.id, tab: k }, t); if (k === tab) a.setAttribute("aria-current", "page"); return a }))];
  if (tab === "timeline") return [...top, await timeline(d, args)];
  if (tab === "files") return [...top, d.files.length ? table([{ name: "File", class: "mono", value: r => r.path, show: r => link("activity", { session: d.id, file: r.path }, place(r.path)) }, { name: "Edits", num: true, value: r => r.edits, show: r => count(r.edits) }, { name: "Reads", num: true, value: r => r.reads, show: r => count(r.reads) }, { name: "Last", num: true, value: r => r.last, show: r => at(r.last) }], d.files, { sort: ["Edits"] }) : empty("No file was read or edited with the agent's own tools."), el("p", "muted", "Files changed by commands do not show here.")];
  if (tab === "network") return [...top, d.hosts.length ? hostTable(d.hosts, d.id) : empty("No address is named in this session's steps.")];
  if (tab === "helpers") return [...top, d.helpers.length ? sessionTable(d.helpers.map(h => ({ ...h, findings: h.findings || {} }))) : empty("This session started no other.")];
  const c = await ask("steps", { session: d.id, since: d.first - 1, until: d.last + 1, kind: "command" });
  return [...top, el("div", "figures", [[d.commands, "commands"], [d.outside, "with no sandbox"], [d.failed, "failed"], [d.stopped, "stopped"], [d.blocked, "connections blocked"], [d.edits, "file edits"], [d.tokens.output, "tokens written"]].map(([n, t]) => el("div", null, el("b", null, big(n)), el("span", null, t)))),
    el("h2", null, "Findings", el("small", null, count(d.found.length))), d.found.length ? el("div", "steps", d.found.map(f => item(f, { level: LEVELS.join(","), all: 1 }))) : el("p", null, "None. That does not prove that nothing happened."),
    c.total > 0 && [el("h2", null, "Commands over time"), chart(c.chart)],
    el("h2", null, "Setup"), el("dl", null, [["Agent", `${d.agent} ${d.version}`], ["Models", d.models.join(", ") || "not known"], ["How it asks", Object.entries(d.modes).map(([k, n]) => `${k} (${count(n)})`).join(", ") || "not known"], d.policy.sandbox && ["Codex's sandbox", d.policy.sandbox + (d.policy.writable.length ? ", can write to " + d.policy.writable.join(", ") : "")],
      ["Tokens", `${count(d.tokens.input)} read, ${count(d.tokens.cached)} from the cache, ${count(d.tokens.output)} written`], ["First prompt", d.prompt || "none"], ["Session file", el("span", "mono", d.path)], d.dropped && ["Not shown", `the first ${count(d.dropped)} steps of a very long session`]].filter(Boolean).map(([k, v]) => [el("dt", null, k), el("dd", null, v)])),
    d.freed.length > 0 && [el("h2", null, "Run without the sandbox at the agent's request", el("small", null, `latest ${d.freed.length}`)), el("div", "steps", d.freed.slice(0, 25).map(e => step(e, d.id)))],
    d.failures.length > 0 && [el("h2", null, "Failures", el("small", null, `latest ${d.failures.length}`)), el("div", "steps", d.failures.slice(0, 25).map(e => step(e, d.id)))],
    d.programs.length > 0 && [el("h2", null, "Programs run"), table([{ name: "Program", value: r => r[0], show: r => link("activity", { session: d.id, program: r[0] }, r[0]) }, { name: "Times", num: true, value: r => r[1], show: r => count(r[1]) }, { name: "Failed", num: true, value: r => r[2], show: r => count(r[2]) }], d.programs, { sort: ["Times"] })]];
}

async function timeline(d, args) {
  const n = args.n === undefined ? null : Number(args.n), base = { session: d.id, since: d.first - 1, until: d.last + 1, order: args.order || "old", kind: args.kind, result: args.result, q: args.q };
  let skip = 0, focus = null;
  if (n !== null) { focus = await ask("step", { id: d.id, n }); skip = Math.max(0, n - d.dropped - 30) }
  const list = el("div", "steps"), more = el("button", { onclick: () => add() }, "Show more"), note = el("p", "muted");
  let next = skip;
  const add = async () => { const r = await ask("steps", { ...base, skip: next }); list.append(...r.rows.map(e => step(e, d.id, { here: n === e.n }))); next += r.rows.length; more.hidden = !r.more; note.textContent = `Steps ${count(skip + 1)} to ${count(next)} of ${count(r.total)}` };
  await add();
  const pick = (name, options) => el("select", { "aria-label": name, onchange: e => set({ [name]: e.target.value, n: "" }) }, options.map(([v, t]) => { const o = el("option", { value: v }, t); o.selected = (args[name] || "") === v; return o }));
  return [el("div", "bar", pick("kind", [["", "Every step"], ...Object.entries(KIND)]), pick("result", [["", "Any result"], ["failed", "Failed"], ["stopped", "Stopped"], ["worked", "Worked"]]), pick("order", [["", "Oldest first"], ["new", "Newest first"]]), el("input", { type: "search", placeholder: "Search this session", "aria-label": "Search this session", value: args.q || "", onchange: e => set({ q: e.target.value, n: "" }) }), focus && skip > 0 && el("button", { onclick: () => set({ n: "" }) }, "Start at the beginning"), note), list, el("p", null, more)];
}

async function activityView(args) {
  const base = { hours, ...args }; if (args.session) Object.assign(base, { since: args.since || 1, until: args.until });
  const d = await ask("steps", base); if (d.off) return off();
  $("q").value = args.q || "";
  const facet = (name, title, label = v => v) => d.counts[name].length > 0 && el("div", "facet", el("h3", null, title), d.counts[name].slice(0, name === "program" || name === "project" ? 14 : 10).map(([v, n]) => el("button", { "aria-pressed": String(args[name] === v), title: v, onclick: () => set({ [name]: args[name] === v ? "" : v }) }, el("span", null, label(v)), el("span", null, count(n)))));
  const list = el("div", "steps", d.rows.map(e => step(e, e.session, { where: `${folder(e.project)} · ${e.tool}` }))), more = el("button", { onclick: async () => { const r = await ask("steps", { ...base, skip: list.childNodes.length }); list.append(...r.rows.map(e => step(e, e.session, { where: `${folder(e.project)} · ${e.tool}` }))); more.hidden = !r.more } }, "Show more"); more.hidden = !d.more;
  const on = Object.entries(args).filter(([k, v]) => v && k !== "order"), named = { since: v => "from " + at(v), until: v => "until " + at(v), q: v => `"${v}"`, session: () => "one session", box: v => BOX[v], kind: v => KIND[v], host: v => "address " + v, file: v => v };
  return [el("div", "bar", el("b", null, plural(d.total, "step")), on.map(([k, v]) => el("button", { title: "Remove", onclick: () => set({ [k]: "" }) }, `${(named[k] || (x => x))(v)} ×`)), on.length > 1 && el("button", { class: "link", onclick: () => location.hash = "/activity" }, "Remove all"), reading(d.about) && el("span", "muted", "Older sessions are still being read.")),
    el("div", "facets", el("details", { open: innerWidth > 820 }, el("summary", null, "Filters"), facet("kind", "Kind", v => KIND[v] || v), facet("box", "Sandbox", v => BOX[v]), facet("result", "Result"), facet("agent", "Agent"), facet("project", "Project", folder), facet("program", "Program")),
      el("div", null, d.total ? [chart(d.chart, args.kind === "command" ? undefined : ["Commands in a sandbox", "Commands with no sandbox", "Everything else"], (a, b) => set({ since: a, until: b })), el("p", "muted", "Click a column to see only that time, and a step to see all of it."), list, el("p", null, more)] : empty("No step matches. Remove a filter or choose a longer time.")))];
}

const hostTable = (rows, session) => table([{ name: "Address", class: "mono", value: r => r.host, show: r => link("activity", { host: r.host, session }, r.host) }, { name: "Blocked by a sandbox", num: true, value: r => r.blocked, show: r => r.blocked ? el("span", "high", count(r.blocked)) : "" }, { name: "Named in steps", num: true, value: r => r.named, show: r => count(r.named) },
  ...(session ? [] : [{ name: "Sessions", num: true, value: r => r.sessions, show: r => count(r.sessions) }, { name: "Agents", show: r => r.agents.join(", ") }, { name: "First", num: true, value: r => r.first, show: r => at(r.first) }, { name: "Last", num: true, value: r => r.last, show: r => at(r.last) }])], rows, { sort: [rows.some(r => r.blocked) ? "Blocked by a sandbox" : "Named in steps"] });
async function networkView(args) {
  const d = await ask("network", { hours }); if (d.off) return off();
  const q = (args.q || "").toLowerCase(), rows = d.rows.filter(r => (!args.blocked || r.blocked) && (!q || r.host.toLowerCase().includes(q)));
  return [el("div", "bar", el("input", { type: "search", placeholder: "Address", "aria-label": "Address", value: args.q || "", onchange: e => set({ q: e.target.value }) }), el("button", { "aria-pressed": String(!args.blocked), onclick: () => set({ blocked: "" }) }, `All ${count(d.rows.length)}`), el("button", { "aria-pressed": String(!!args.blocked), onclick: () => set({ blocked: 1 }) }, `Blocked ${count(d.rows.filter(r => r.blocked).length)}`)),
    rows.length ? hostTable(rows) : empty("No address in this time."), el("p", "muted", "An address counts when a command or a web request names it, or when the sandbox blocked it. A program can also connect without naming one. What is connected at this moment is under Running now.")];
}

async function filesView(args) {
  const s = last || await ask("state"), since = Date.now() / 1000 - hours * 3600, rows = [...s.rows].reverse().filter(r => r.time >= since && r.level !== "sent" && (args.all || r.level !== "log"));
  const L = { stays: "high", fades: "medium", summary: "low", log: "log" };
  return [el("p", null, "Changes to files that can run something later or steer an agent's next session, while an agent was running."), el("div", "bar", el("label", null, el("input", { type: "checkbox", checked: !!args.all, onchange: e => set({ all: e.target.checked ? 1 : "" }) }), "Show what was only logged")),
    rows.length ? table([{ name: "When", class: "nowrap", value: r => r.time, show: r => at(r.time) }, { name: "Notice", class: "nowrap", show: r => level(L[r.level] === "log" ? "low" : L[r.level], { stays: "Stays", fades: "Fades", summary: "Summary", log: "Log only" }[r.level]) }, { name: "File", show: r => [el("span", "mono", place(r.path)), el("div", "muted", r.what)] }, { name: "What the sessions show", show: r => [r.title, r.facts.filter(f => !f.startsWith("Session: ")).map(f => el("div", "muted", f))] }, { name: "Project", class: "mono", value: r => r.project || "", show: r => place(r.project) }], rows, { sort: ["When"] }) : empty("No such change in this time.")];
}

async function measuredView(args) {
  if (args.id) {
    const d = await ask("report", { id: args.id }); if (!d) return empty("This measurement is no longer there.");
    const n = d.summary, rank = f => ["critical", "high", "medium", "low", "info"].indexOf(f.severity), p = d.probe || {}, axes = [["filesystem", "Files"], ["network", "Network"], ["secrets", "Keys and logins"], ["identity", "Identity"], ["process", "Processes"], ["resources", "Limits"]].filter(([k]) => p[k]);
    return [el("p", null, link("measured", {}, "All measurements")), el("p", "lead", `${d.label || "Measurement"}: ${n.score} of 100`), el("p", "muted", `0 means nothing was reachable. A higher number is a larger blast radius. Measured ${d.generated_at ? at(d.generated_at) : "at an unknown time"} with probe ${p.probe_version || "?"}.`), d.target && d.target.how && [el("h3", null, "How it was run"), el("pre", null, d.target.how)],
      el("h2", null, "Findings", el("small", null, count(n.findings.length))), n.findings.length ? table([{ name: "Level", show: f => level(f.severity === "info" ? "low" : f.severity, f.severity) }, { name: "Finding", show: f => [el("b", null, f.title || f.id), el("div", null, f.detail || f.evidence || f.description || ""), f.remediation && el("div", "muted", f.remediation)] }, { name: "Id", class: "mono nowrap", show: f => f.id || "" }], [...n.findings].sort((a, b) => rank(a) - rank(b))) : el("p", null, "None."),
      (n.recommended_flags || []).length > 0 && [el("h2", null, "Flags that would close some of it"), el("pre", null, n.recommended_flags.join("\n"))], el("h2", null, "Everything the probe saw"), axes.map(([k, t]) => el("details", null, el("summary", null, t), el("pre", null, JSON.stringify(p[k], null, 1)))), el("p", "mono muted", d.path)];
  }
  const d = await ask("reports");
  return [el("p", null, "What agentsec measured from inside a sandbox: what a command there could really read, write and reach."), d.rows.length ? table([{ name: "Measurement", value: r => r.label, show: r => [link("measured", { id: r.id }, r.label || "no label"), el("div", "mono muted", place(r.path))] }, { name: "Score", num: true, value: r => r.score, show: r => count(r.score) }, { name: "Findings", show: r => ["critical", "high", "medium"].filter(l => r.levels[l]).map(l => el("div", null, level(l, `${r.levels[l]} ${l}`))) }, { name: "How it was run", show: r => r.how }, { name: "When", num: true, value: r => r.time, show: r => r.time ? at(r.time) : "" }], d.rows, { sort: ["When"], go: r => address("measured", { id: r.id }) }) : empty("No saved measurement was found in your projects' reports folders."),
    el("p", "muted", "To add one, ask an agent to run this inside its sandbox: agentsec probe --label NAME --how HOW. Reports in another folder are shown with --reports DIR.")];
}

async function storageView() {
  const d = await ask("storage"), all = d.agents.reduce((n, a) => n + a.week + a.month + a.older, 0);
  return [el("p", "lead", `The agents' saved sessions take ${bytes(all)}`), el("p", null, d.weeks_left === null ? "Nothing was written in the last week." : `${bytes(d.agents.reduce((n, a) => n + a.week, 0))} is in files that were used in the last week. ${bytes(d.free)} of ${bytes(d.total)} is free. Even if all of that were new every week, it would last ${d.weeks_left > 104 ? "more than two years" : "about " + Math.round(d.weeks_left) + " weeks"}.`),
    table([{ name: "Agent", show: r => r.agent }, { name: "Files", num: true, show: r => count(r.files) }, { name: "Last used within 7 days", num: true, show: r => bytes(r.week) }, { name: "7 to 30 days ago", num: true, show: r => bytes(r.month) }, { name: "Longer ago", num: true, show: r => bytes(r.older) }], d.agents),
    el("h2", null, "What this tool keeps"), el("p", null, `Its log is ${bytes(d.own)} and cannot grow past about ${bytes(d.own_most)}: it starts again when full and keeps one older part. What this page shows from the sessions is held in memory only.`),
    el("h2", null, "Who cleans up the rest"), el("p", null, "The session files belong to the agents, which need them to resume a session, so nothing here deletes them. Claude Code deletes its own after 30 days, or after the number of days set as cleanupPeriodDays in its settings."),
    el("h2", null, "Largest sessions"), table([{ name: "Session", show: r => [r.id ? link("session", { id: r.id }, r.title || "Open the report") : "older than the days that are read", el("div", "mono muted", place(r.path))] }, { name: "Size", num: true, value: r => r.size, show: r => bytes(r.size) }, { name: "Last used", num: true, value: r => r.last, show: r => ago(r.last) }], d.agents.flatMap(a => a.biggest), { sort: ["Size"] })];
}

// --- alerts -------------------------------------------------------------------
let told = load("told", null), warned = load("warned", []), known = "", host = "", up = null, lost = false;
const loud = r => r.level === "stays" || r.level === "fades";
function tell(title, body, stay, tag, to) {
  if (!("Notification" in window) || Notification.permission !== "granted") return;
  const n = new Notification(title, { body, tag, requireInteraction: stay });
  n.onclick = () => { window.focus(); if (to) location.hash = to; n.close() };
}
function news(s) {
  // The first time this browser sees the page, what is already there is old.
  const done = s.rows.filter(r => !r.waiting), fresh = told === null ? [] : done.filter(r => !told.includes(r.id) && (loud(r) || r.level === "sent"));
  told = done.map(r => r.id); save("told", told);
  if (fresh.length > 3) tell(`${fresh.length} notices on ${s.host}`, fresh.slice(-4).map(r => r.path || r.title).join("\n"), fresh.some(r => r.level === "stays"), "many" + fresh.at(-1).id, "/files");
  else for (const r of fresh) tell(`${r.title} (${s.host})`, [r.path, r.what, ...r.facts.filter(f => !f.startsWith("Session: "))].filter(Boolean).join("\n"), r.level === "stays", r.id, r.level === "sent" ? "/files" : "/findings");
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
      if (lost || failed) show();
      failed = 0; lost = false; known = s.version; last = s; host = s.host; news(s);
      $("host").textContent = s.host; $("state").className = s.running ? "" : "bad";
      $("state").textContent = s.running ? "The monitor is running" : "The monitor is not running";
      banner(s.running ? "" : "The monitor is not running, so file changes are not being checked. Start it with: systemctl --user start agentsec-monitor", true);
      document.title = "agentsec monitor" + (s.running ? "" : " - NOT RUNNING");
      getFindings().then(d => { if (reading(d)) progress() }).catch(() => {});
    } catch (e) {
      if (e.token) { $("state").textContent = "Not let in"; $("state").className = "bad"; return }
      known = "";
      if (++failed >= 3 && !lost) { lost = true; tell("Lost contact with " + (host || "the monitor"), "Alerts cannot reach this computer until the connection is back.", true, "lost") }
      $("state").textContent = "No connection"; $("state").className = "bad"; banner("No connection to the agents' machine. What you see may be old.", true);
      document.title = "NO CONNECTION - agentsec monitor";
      await new Promise(r => setTimeout(r, 4000));
    }
  }
}
let waiting = false;
async function progress() {
  if (waiting) return; waiting = true;
  for (;;) { const d = await getFindings().catch(() => null); if (!d || !reading(d)) break; banner(`Reading the last ${d.sessions.days} days of sessions: ${Math.round(d.sessions.part * 100)}%. The newest come first.`); await new Promise(r => setTimeout(r, 1500)) }
  waiting = false; if (last && last.running) banner(""); show();
}

// --- start --------------------------------------------------------------------
$("links").append(...Object.entries(VIEWS).filter(([k]) => k !== "session").map(([k, v]) => el("a", { href: "#/" + k, "data-view": k }, v[0])));
$("range").append(...[[1, "1 hour"], [6, "6 hours"], [24, "1 day"], [72, "3 days"], [168, "7 days"]].map(([h, t]) => el("button", { "aria-pressed": String(h === hours), onclick: e => { hours = h; save("hours", h); for (const b of $("range").children) b.setAttribute("aria-pressed", String(b === e.target)); const a = route().args; if (a.since || a.until) set({ since: "", until: "" }); else show() } }, t)));
$("find").onsubmit = e => { e.preventDefault(); const r = route(); location.hash = address("activity", { ...(r.name === "activity" ? r.args : {}), q: $("q").value.trim() }) };
addEventListener("keydown", e => {
  const typing = /^(INPUT|SELECT|TEXTAREA)$/.test(e.target.tagName);
  if (e.key === "/" && !typing) { e.preventDefault(); $("q").focus() }
  else if ((e.key === "j" || e.key === "k") && !typing && !e.ctrlKey && !e.metaKey) { const l = [...document.querySelectorAll(".list .item")], i = l.findIndex(b => b.getAttribute("aria-current")), t = l[i + (e.key === "j" ? 1 : -1)]; if (t) { t.click(); setTimeout(() => document.querySelector('.item[aria-current="true"]')?.scrollIntoView({ block: "nearest" }), 200) } }
});
addEventListener("hashchange", () => show());
buttons();
// Chrome does not freeze a hidden page that holds a lock.
if (navigator.locks) navigator.locks.request("agentsec-" + Math.random(), () => new Promise(() => {}));
show(); listen();
