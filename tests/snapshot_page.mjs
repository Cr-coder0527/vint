// Several scans in a real browser: node tests/snapshot_page.mjs <address of tests/page_server.py>
// The comparison view's indicators, its table, the answer's text and the exports must give the same numbers, all
// taken from the answer's "scan" segment (view()["comparisons"]). Prints one line per check, exits with 1 on a failure.
import {open, sleep} from "../training/browser.mjs";

const TWO_DAYS = `Lundi :
Serveur WEB-01 : 192.168.10.10
22/tcp open ssh
80/tcp open http
443/tcp open https
3306/tcp filtered mysql

Serveur DB-01 : 192.168.10.20
22/tcp open ssh
5432/tcp open postgresql
6379/tcp closed redis

Serveur DNS-01 : 192.168.10.30
53/udp open domain

Mardi :
Serveur WEB-01 : 192.168.10.10
22/tcp open ssh
80/tcp closed http
443/tcp filtered https
3306/tcp open mysql
8080/tcp open http-proxy

Serveur DB-01 : 192.168.10.20
22/tcp open ssh
5432/tcp closed postgresql
6379/tcp open redis

Serveur DNS-01 : 192.168.10.30
53/tcp open domain

Qu'est-ce qui a changé entre lundi et mardi ? Quelle est la variation des ports ouverts en pourcentage ?`;

const THREE = `Scan A
Serveur WEB-01 : 10.0.0.1
22/tcp open ssh
80/tcp open http

Scan B
Serveur WEB-01 : 10.0.0.1
22/tcp open ssh
80/tcp closed http
443/tcp open https

Scan C
Serveur WEB-01 : 10.0.0.1
22/tcp filtered ssh
443/tcp open https

Analyse ces relevés.`;

const p = await open(process.argv[2], {width: 1280, height: 1000});
let bad = 0;
const check = (name, ok, more = "") => { console.log(`${ok ? "ok  " : "FAIL"} ${name}${ok ? "" : " " + JSON.stringify(more)}`); if (!ok) bad++; };
await p.until(() => document.getElementById("modelInfo").textContent.length > 3);
const ask = async q => {
  const n = await p.run(() => document.querySelectorAll(".msg.assistant").length);
  await p.run(q => { input.value = q; submit(); }, q);
  await p.until(n => !busy && document.querySelectorAll(".msg.assistant").length > n, 20000, n);
  await sleep(300);
};
const card = () => p.run(() => {
  const el = document.querySelector(".msg.assistant:last-child .scan");
  return {tiles: Object.fromEntries([...el.querySelectorAll(":scope > .tiles .tile")].map(t => [t.querySelector("span").textContent.trim(), [t.querySelector("b").textContent.trim(), (t.querySelector("small") || {}).textContent || ""]])),
          head: [...el.querySelectorAll("table.cmp thead th")].map(x => x.innerText.trim()), groups: el.querySelectorAll("table.cmp tr.grp").length,
          rows: [...el.querySelectorAll("table.cmp tbody tr:not(.grp)")].filter(r => !r.querySelector(".empty-row")).map(r => [...r.cells].map(x => x.innerText.trim())),
          check: (el.querySelector(":scope > .scan-check") || {}).innerText || "", pair: [...el.querySelectorAll(".scan-pair select")].map(s => s.value)};
});
const pick = (sel, value) => p.run(([sel, value]) => { const s = document.querySelector(`.msg.assistant:last-child .scan ${sel}`); s.value = value; s.dispatchEvent(new Event("change")); }, [sel, value]).then(() => sleep(100));
const click = sel => p.run(sel => document.querySelector(`.msg.assistant:last-child .scan ${sel}`).click(), sel).then(() => sleep(100));

// ------------------------------------------------------------------ two days, three machines
await ask(TWO_DAYS);
await p.until(() => document.querySelector(".scan table.cmp"), 10000);
const seg = await p.run(() => conv().messages.filter(x => x.role === "assistant").pop().segs.find(s => s.scan).scan);
const c = seg.comparisons[seg.pair];
check("the answer carries two scans and their comparison", seg.snapshots.length === 2 && seg.pair === "s1>s2" && c && c.rows.length === 10, {snaps: seg.snapshots, pair: seg.pair});
check("each scan's own counts: lundi 8 ports (6 open), mardi 9 (6 open)", seg.snapshots[0].counts.entries === 8 && seg.snapshots[0].counts.open === 6
  && seg.snapshots[1].counts.entries === 9 && seg.snapshots[1].counts.open === 6, seg.snapshots.map(x => x.counts));
check("no duplicate and no contradiction across the two days", seg.counts.repeats === 0 && seg.counts.clashes === 0 && c.check.ok, {counts: seg.counts, check: c.check});
const k = c.kinds;
check("the segment's transitions: 2 closed, 1 opened, 1 filtered, 1 unfiltered, 2 new, 1 gone, 2 unchanged",
  k.closed === 2 && k.opened === 1 && k.filtered === 1 && k.unfiltered === 1 && k.new === 2 && k.gone === 1 && k.unchanged === 2 && k.unknown === 0, k);
let got = await card();
check("the indicators are the segment's", got.tiles["Ports ouverts"][0] === `${c.variation.open.old} → ${c.variation.open.new}` && /0 \(0 %\)/.test(got.tiles["Ports ouverts"][1])
  && got.tiles["Changements d'état"][0] === "5" && got.tiles["Nouvellement observés"][0] === "2" && got.tiles["Non observés ensuite"][0] === "1" && got.tiles["Inchangés"][0] === "2", got.tiles);
const prose = await p.run(() => [...document.querySelectorAll(".msg.assistant:last-child .prose")].map(x => x.innerText).join("\n"));
check("the text says the same numbers", /5 changements d'état/.test(prose) && /2 ports nouvellement observés/.test(prose) && /1 port non observé dans le second relevé/.test(prose)
  && /Ports ouverts : 6 \(lundi\) → 6 \(mardi\)/.test(prose), prose.slice(0, 600));
check("the text has no duplicate nor contradiction", !/Doublon|Contradiction/.test(prose), prose);
check("the check line: every observation placed once, counts found again", /8 observations \(Lundi\) et 9 \(Mardi\)/.test(got.check) && /comptes de chaque relevé retrouvés/.test(got.check), got.check);
check("grouped by machine: 3 groups, 10 rows, columns Port, Proto., Lundi, Mardi, Changement", got.groups === 3 && got.rows.length === 10
  && JSON.stringify(got.head) === JSON.stringify(["Port", "Proto.", "Lundi", "Mardi", "Changement"]), got);

// filters by change, by machine, and the search
await pick('[data-t="kind"]', "changes");
got = await card();
check("filter « Tous les changements »: 8 rows", got.rows.length === 8, got.rows.length);
await pick('[data-t="kind"]', "closed");
got = await card();
check("filter « ouvert → fermé »: 80/tcp on WEB-01 and 5432/tcp on DB-01", got.rows.length === 2 && got.rows.every(r => r[4] === "ouvert → fermé")
  && got.rows.map(r => r[0]).sort().join() === "5432,80", got.rows);
await pick('[data-t="kind"]', "");
await pick('[data-t="host"]', "web-01");
got = await card();
check("filter by machine: WEB-01's 5 rows", got.rows.length === 5 && got.groups === 1, got);
await pick('[data-t="host"]', "");
await click('[data-t="group"]');
got = await card();
check("ungrouped: Machine and Adresse columns, 10 rows", got.head[0] === "Machine" && got.head[1] === "Adresse" && got.rows.length === 10, got.head);
check("each row keeps its machine and its states", got.rows.some(r => r[0] === "DB-01" && r[2] === "6379" && r[4] === "fermé" && r[5] === "ouvert" && /fermé → ouvert/.test(r[6]))
  && got.rows.some(r => r[0] === "DNS-01" && r[2] === "53" && r[3] === "udp" && r[5] === "non observé"), got.rows);

// the exports: the comparison report
const ex = await p.run(() => {
  const d = conv().messages.filter(x => x.role === "assistant").pop().segs.find(s => s.scan).scan, st = {pair: d.pair, kind: "", host: "", q: ""};
  const csv = cmpExport("csv", d, st).split("\n"), json = JSON.parse(cmpExport("json", d, st)), md = cmpExport("md", d, st);
  const changes = cmpExport("csv", d, {...st, kind: "changes"}).split("\n").length - 1;
  return {csv: csv.length - 1, head: csv[0], json: json.rows.length, variation: json.variation, kinds: json.kinds, md, changes};
});
check("CSV and JSON have the 10 rows; filtered CSV has the 8 changes", ex.csv === 10 && ex.json === 10 && ex.changes === 8, ex);
check("CSV columns: Machine, Adresse, Port, Proto., Lundi, Mardi, Changement", ex.head.startsWith("Machine,Adresse,Port,Proto.,Lundi,Mardi,Changement"), ex.head);
check("JSON carries the segment's variation and transitions", JSON.stringify(ex.variation) === JSON.stringify(c.variation) && JSON.stringify(ex.kinds) === JSON.stringify(c.kinds), ex);
check("Markdown report: the same numbers, a table by machine, the formula", /Ports ouverts : 6 → 6, 0 \(0 %\)/.test(ex.md) && /Changements d'état : 5/.test(ex.md)
  && /\| WEB-01 \| 192\.168\.10\.10 \| 3 \| 3 \|/.test(ex.md) && /Formule/.test(ex.md), ex.md.slice(0, 700));

// each scan on its own
await click('[data-t="mode"][data-v="snap"]');
const snapTiles = () => p.run(() => Object.fromEntries([...document.querySelectorAll(".msg.assistant:last-child .scan-sub .tile")].map(t => [t.querySelector("span").textContent.trim(), +t.querySelector("b").textContent.replace(/\D/g, "")])));
let t = await snapTiles();
check("« Chaque relevé »: Mardi's own card, 9 ports, 6 open", t["Ports lus"] === 9 && t.Ouverts === 6 && t.Machines === 3, t);
await pick('[data-t="snap"]', "s1");
t = await snapTiles();
check("Lundi's own card: 8 ports, 6 open, 1 closed, 1 filtered", t["Ports lus"] === 8 && t.Ouverts === 6 && t["Fermés"] === 1 && t["Filtrés"] === 1, t);
await click('[data-t="mode"][data-v="cmp"]');

// ------------------------------------------------------------------ three scans: the pair is chosen
await ask(THREE);
await p.until(() => document.querySelectorAll(".scan table.cmp").length === 2, 10000);
const seg3 = await p.run(() => conv().messages.filter(x => x.role === "assistant").pop().segs.find(s => s.scan).scan);
got = await card();
check("three scans: the first is compared with the last by default (2 → 1 open, −50 %)", seg3.pair === "s1>s3" && JSON.stringify(got.pair) === '["s1","s3"]'
  && got.tiles["Ports ouverts"][0] === "2 → 1" && /−1 \(−50 %\)/.test(got.tiles["Ports ouverts"][1]), {pair: seg3.pair, got});
await pick('[data-t="b"]', "s2");
got = await card();
check("to scan B: 2 → 2 open, 1 state change, 1 new", JSON.stringify(got.pair) === '["s1","s2"]' && got.tiles["Ports ouverts"][0] === "2 → 2"
  && got.tiles["Changements d'état"][0] === String(seg3.comparisons["s1>s2"].kinds.closed) && got.tiles["Nouvellement observés"][0] === "1", got);
await pick('[data-t="a"]', "s2");
got = await card();
check("from scan B: the second scan moves to C", JSON.stringify(got.pair) === '["s2","s3"]' && got.tiles["Ports ouverts"][0] === "2 → 1", got);
const prose3 = await p.run(() => [...document.querySelectorAll(".msg.assistant:last-child .prose")].map(x => x.innerText).join("\n"));
check("the text reports each step (A → B, B → C)", /Scan A → Scan B/.test(prose3) && /Scan B → Scan C/.test(prose3), prose3.slice(0, 500));
check("no script error", p.errors.length === 0, p.errors);
await p.close();
process.exit(bad ? 1 : 0);
