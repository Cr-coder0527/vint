// Scan results over several machines in a real browser: node tests/scan_page.mjs <address of tests/page_server.py>
// The card's counters, its table, the answer's text and the exports must give the same numbers, all taken from
// the answer's "scan" segment. Prints one line per check and exits with 1 when one fails.
import {open, sleep} from "../training/browser.mjs";

const SCAN = `Serveur WEB-01 : 192.168.10.10
22/tcp open ssh
80/tcp open http
443/tcp open https
8080/tcp open http-proxy
3306/tcp filtered mysql

Serveur DB-01 : 192.168.10.20
22/tcp open ssh
5432/tcp open postgresql
3306/tcp open mysql
6379/tcp closed redis

Serveur DNS-01 : 2001:db8::30
53/udp open domain

Combien de ports sont ouverts au total ? Quel pourcentage des machines a SSH ouvert ? Quelle machine a le moins de ports ouverts ?`;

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
await ask(SCAN);
await p.until(() => document.querySelector(".scan .tiles"), 10000);

const got = await p.run(() => {
  const m = conv().messages.filter(x => x.role === "assistant").pop(), seg = m.segs.find(s => s.scan).scan;
  const card = document.querySelector(".msg.assistant:last-child .scan");
  const tiles = Object.fromEntries([...card.querySelectorAll(".tile")].map(t => [t.querySelector("span").textContent.trim(), +t.querySelector("b").textContent.replace(/\D/g, "")]));
  const prose = [...document.querySelectorAll(".msg.assistant:last-child .prose")].map(x => x.innerText).join("\n");
  return {counts: seg.counts, n: seg.entries.length, tiles, prose, check: card.querySelector(".scan-check").innerText,
          groups: card.querySelectorAll("tr.grp").length, rows: card.querySelectorAll("tbody tr:not(.grp)").length,
          head: [...card.querySelectorAll("thead th")].map(x => x.innerText.trim())};
});
const c = got.counts;
check("the answer carries its data: 3 machines, 10 entries, 8 open, 1 closed, 1 filtered, 0 duplicate, 0 contradiction",
  c.machines === 3 && c.entries === 10 && c.open === 8 && c.closed === 1 && c.filtered === 1 && c.repeats === 0 && c.clashes === 0 && c.complete === true, c);
check("the card's counters are the segment's", got.tiles.Machines === c.machines && got.tiles["Ports lus"] === c.entries && got.tiles.Ouverts === c.open
  && got.tiles["Fermés"] === c.closed && got.tiles["Filtrés"] === c.filtered, got.tiles);
const head = /(\d+) machines, (\d+) ports lus \((\d+) ouverts, (\d+) fermé, (\d+) filtré\)/.exec(got.prose);
check("the text says the same numbers", head && +head[1] === c.machines && +head[2] === c.entries && +head[3] === c.open && +head[4] === c.closed && +head[5] === c.filtered, got.prose.slice(0, 200));
check("the text counts 8 open ports, 66,67 % with SSH, DNS-01 with the fewest",
  /8 ports ouverts/.test(got.prose) && /66,67 %/.test(got.prose) && /DNS-01[^\n]*: 1 port ouvert/.test(got.prose), got.prose);
check("no « Question comprise » or « Vérifié » in the text", !/Question comprise|Vérifié/.test(got.prose));
check("the reading check under the counters", /10 ports lus sur 3 machines/.test(got.check) && /aucun doublon/.test(got.check) && /aucune contradiction/.test(got.check) && /toutes les lignes/.test(got.check), got.check);
check("grouped by machine: 3 groups, 10 rows", got.groups === 3 && got.rows === 10, got);

// ungrouped: a Machine column and an Address column
await p.run(() => document.querySelector(".msg.assistant:last-child .scan [data-s=group]").click()); await sleep(100);
const flat = await p.run(() => { const card = document.querySelector(".msg.assistant:last-child .scan");
  return {head: [...card.querySelectorAll("thead th")].map(x => x.innerText.trim()), rows: [...card.querySelectorAll("tbody tr")].map(r => [...r.cells].map(x => x.innerText.trim()))}; });
check("ungrouped: Machine and Adresse columns, 10 rows", flat.head[0] === "Machine" && flat.head[1] === "Adresse" && flat.rows.length === 10, flat.head);
check("each row keeps its machine and its address", flat.rows.filter(r => r[0] === "DB-01" && r[1] === "192.168.10.20").length === 4
  && flat.rows.filter(r => r[0] === "DNS-01" && r[1] === "2001:db8::30").length === 1 && flat.rows.filter(r => r[0] === "WEB-01").length === 5, flat.rows);

// filter by machine
await p.run(() => { const s = document.querySelector('.msg.assistant:last-child .scan [data-f="host"]'); s.value = "DB-01 (192.168.10.20)"; s.dispatchEvent(new Event("change")); }); await sleep(100);
check("the machine filter keeps DB-01's 4 rows", await p.run(() => document.querySelectorAll(".msg.assistant:last-child .scan tbody tr").length) === 4);
await p.run(() => { const s = document.querySelector('.msg.assistant:last-child .scan [data-f="host"]'); s.value = ""; s.dispatchEvent(new Event("change")); }); await sleep(100);

// the exports: every row, every column, the same counts
const ex = await p.run(() => {
  const m = conv().messages.filter(x => x.role === "assistant").pop(), d = m.segs.find(s => s.scan).scan, S = T.scan;
  const cols = [["name", S.host], ["ip", S.ip], ["port", S.port], ["proto", S.proto], ["state", S.state], ["service", S.service], ["version", S.version]];
  const csv = scanExport("csv", d.entries, cols, d).split("\n"), json = JSON.parse(scanExport("json", d.entries, cols, d)), md = scanExport("md", d.entries, cols, d).split("\n").filter(l => l.startsWith("| ") && !l.startsWith("| Machine"));
  const open = csv.slice(1).filter(l => l.split(",")[4] === "ouvert").length;
  return {csv: csv.length - 1, csvHead: csv[0], csvOpen: open, json: json.entries.length, jsonCounts: json.counts, jsonOpen: json.entries.filter(e => e.counted === "open").length, md: md.length};
});
check("CSV, JSON and Markdown have the 10 entries", ex.csv === 10 && ex.json === 10 && ex.md === 10, ex);
check("CSV has the Machine and Adresse columns", ex.csvHead.startsWith("Machine,Adresse,Port"), ex.csvHead);
check("the exports count 8 open, as the card and the text", ex.csvOpen === c.open && ex.jsonOpen === c.open && JSON.stringify(ex.jsonCounts) === JSON.stringify(c), ex);

// a follow-up on the same data: the table is not drawn twice
await ask("Et combien de ports fermés ?");
const after = await p.run(() => ({cards: document.querySelectorAll(".scan").length, same: !!document.querySelector(".msg.assistant:last-child .scan-same"),
  text: [...document.querySelectorAll(".msg.assistant:last-child .prose")].map(x => x.innerText).join("\n")}));
check("a follow-up on the same data does not repeat the table", after.cards === 1 && after.same, after);
check("the follow-up's answer is right", /1 port fermé/.test(after.text), after.text);

// the details: what was read and checked
await p.run(() => document.querySelectorAll(".msg.assistant")[0].querySelector("[data-details]").click()); await sleep(100);
const det = await p.run(() => document.querySelectorAll(".msg.assistant")[0].querySelector("[data-panel]").innerText);
check("the details say what each of the 3 questions was read as, and that it was checked", /Questions comprises/i.test(det) && /compter les ports ouverts, sur les 3 machines/.test(det)
  && /part des machines qui ont SSH ouvert/.test(det) && /garder le minimum/.test(det) && (det.match(/Vérifié :/g) || []).length === 3, det.slice(0, 600));
check("the details give the reading of the data", /Lecture des données/i.test(det) && /Doublons ignorés\s*0/.test(det) && /toutes les lignes de données lues/.test(det), det.slice(0, 400));
check("the origins name the table instead of printing it raw", /tableau de 3 lignes \(Machine, Adresse, Nombre, Ports\)/.test(det) && !/\|---/.test(det), det.slice(det.indexOf("ORIGINE") - 10, det.indexOf("ORIGINE") + 500));
check("no script error", p.errors.length === 0, p.errors);
await p.close();
process.exit(bad ? 1 : 0);
