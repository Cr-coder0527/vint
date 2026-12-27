/* Vint, the character: the head of the logo come alive, on a small body.

   One rule: it never shows more than the program knows. Every pose comes from an event of the program (a document
   search, a check, a scan) or from the certainty of the answer it just gave (vint/certainty.py); nothing is acted.

   Its three dots say everything:
     arcs         confirmed: computed, then checked another way
     three full   very likely          two full   likely          one full   possible, no more
     three empty  not known, and said so
     one bar      a scan under way: tcpcat's visor
     dashes       asleep

   VintCharacter.svg({state, full, still, title})   the drawing, as text; `full` with the body, `still` without motion
   VintCharacter.companion(host, {full, title})     a living one in `host`: {set(state, ms), look(x, y), rest(), state, el}
   VintCharacter.ofAnswer(status, level, careful)   the pose of an answer
   No dependency, no network. Motion stops with prefers-reduced-motion or data-motion="reduce" on the page. */
(function (root) {
  "use strict";

  const STATES = ["idle", "listening", "reading", "thinking", "searching", "calculating", "writing", "checking", "scanning", "remembering", "waking",
                  "sure", "good", "partly", "barely", "unknown", "ask", "warn", "error", "asleep", "happy"];

  // the logo's own outline (assets/vint-mark.svg), cut in three so that the ears move; at rest it is the logo
  const SKULL = "M13 26 L28.5 17.5 H35.5 L51 26 V43 C51 53 42.5 59 32 59 C21.5 59 13 53 13 43 Z";
  const EAR_L = "M13 26 L17 7 L28.5 17.5 L29 26 L13 34 Z", EAR_R = "M51 26 L47 7 L35.5 17.5 L35 26 L51 34 Z";
  const BODY = "M22 52 C16 58 12.5 66 12.5 74 C12.5 80.5 16 83.5 22 83.5 H42 C48 83.5 51.5 80.5 51.5 74 C51.5 66 48 58 42 52 Z";
  const TAIL = "M45 79.5 C58 81.5 63.5 72 58.6 62";
  const PAW = x => `M${x} 81.5 V79.4 a5.2 5.2 0 0 1 10.4 0 V81.5 a4 4 0 0 1 -4 4 h-2.4 a4 4 0 0 1 -4 -4 Z`;

  const dot = (n, x) => `<g transform="translate(${x} 34.5)"><g class="v-d v-d${n}"><circle class="v-full" r="4"/><circle class="v-ring" r="3.1"/>`
    + `<path class="v-arc" d="M-3 1.6 Q0 -4.2 3 1.6"/><path class="v-dash" d="M-2.6 0 H2.6"/></g></g>`;

  const CSS = `
.v-cat { --v-ink: var(--mark, #0d1626); --v-dot: var(--v-dots, #527DFF); --v-gap: var(--bg, #fff); --v-gx: 0px; --v-gy: 0px; overflow: visible; display: block; }
.v-cat path, .v-cat circle, .v-cat rect { vector-effect: none; }
.v-ink { fill: var(--v-ink); } .v-gap { fill: var(--v-ink); stroke: var(--v-gap); stroke-width: 2.6; stroke-linejoin: round; paint-order: stroke; }
.v-tail path { fill: none; stroke: var(--v-ink); stroke-width: 5.4; stroke-linecap: round; } .v-tip { fill: var(--v-dot); }
.v-full { fill: var(--v-dot); } .v-ring { fill: none; stroke: var(--v-dot); stroke-width: 1.8; }
.v-arc, .v-dash { fill: none; stroke: var(--v-dot); stroke-width: 2.5; stroke-linecap: round; }
.v-visor rect { fill: var(--v-dot); } .v-visor .v-beam { fill: #fff; opacity: .55; }
.v-z path { fill: none; stroke: var(--v-dot); stroke-width: 1.8; stroke-linecap: round; stroke-linejoin: round; }
.v-ring, .v-arc, .v-dash, .v-visor, .v-z { opacity: 0; }
.v-head, .v-ear, .v-face, .v-d, .v-d > *, .v-visor, .v-tail, .v-body, .v-paw { transition: transform .28s cubic-bezier(.3, 1.3, .5, 1), opacity .16s linear, fill .2s linear, stroke .2s linear; }
.v-head { transform-origin: 32px 54px; } .v-ear-l { transform-origin: 20px 27px; } .v-ear-r { transform-origin: 44px 27px; }
.v-tail { transform-origin: 46px 79px; } .v-body { transform-origin: 32px 83px; } .v-visor { transform-origin: 32px 34.5px; } .v-d { transform-origin: 0 0; }
.v-face { transform: translate(var(--v-gx), var(--v-gy)); }

/* the poses: also what is shown when motion is off */
.v-cat:is([data-v="listening"], [data-v="scanning"], [data-v="searching"]) .v-ear-l { transform: rotate(-4deg) scaleY(1.1); }
.v-cat:is([data-v="listening"], [data-v="scanning"], [data-v="searching"]) .v-ear-r { transform: rotate(4deg) scaleY(1.1); }
.v-cat[data-v="listening"] .v-face { transform: translate(var(--v-gx), 4px); }
.v-cat[data-v="writing"] .v-face, .v-cat[data-v="reading"] .v-face { transform: translate(0, 3.5px); }
.v-cat[data-v="thinking"] .v-head { transform: rotate(-4deg); } .v-cat[data-v="thinking"] .v-face { transform: translate(-1.5px, -2.5px); }
.v-cat[data-v="searching"] :is(.v-d1, .v-d3) { transform: scale(.55); } .v-cat[data-v="searching"] .v-d2 { transform: scale(1.75); }
.v-cat[data-v="searching"] .v-d2 .v-full { opacity: 0; } .v-cat[data-v="searching"] .v-d2 .v-ring { opacity: 1; }
.v-cat:is([data-v="checking"], [data-v="partly"], [data-v="barely"]) .v-d3 .v-full, .v-cat[data-v="barely"] .v-d2 .v-full, .v-cat[data-v="unknown"] .v-full { opacity: 0; }
.v-cat:is([data-v="checking"], [data-v="partly"], [data-v="barely"]) .v-d3 .v-ring, .v-cat[data-v="barely"] .v-d2 .v-ring, .v-cat[data-v="unknown"] .v-ring { opacity: 1; }
.v-cat[data-v="calculating"] .v-d1 { transform: translate(3px, -4.5px); } .v-cat[data-v="calculating"] .v-d3 { transform: translate(-3px, 4.5px); }
.v-cat[data-v="scanning"] .v-d1 { transform: translateX(9px); } .v-cat[data-v="scanning"] .v-d3 { transform: translateX(-9px); }
.v-cat[data-v="scanning"] .v-d { opacity: 0; } .v-cat .v-visor { transform: scaleX(.3); } .v-cat[data-v="scanning"] .v-visor { opacity: 1; transform: none; }
.v-cat[data-v="remembering"] .v-d1 { transform: translateX(5px); } .v-cat[data-v="remembering"] .v-d3 { transform: translateX(-5px); }
.v-cat:is([data-v="sure"], [data-v="happy"]) .v-full { opacity: 0; } .v-cat:is([data-v="sure"], [data-v="happy"]) .v-arc { opacity: 1; }
.v-cat[data-v="unknown"] .v-ear-l { transform: rotate(-9deg); } .v-cat[data-v="unknown"] .v-ear-r { transform: rotate(9deg); }
.v-cat[data-v="ask"] .v-head { transform: rotate(9deg); } .v-cat[data-v="ask"] .v-d3 { transform: translateY(-3px) scale(1.2); } .v-cat[data-v="ask"] .v-ear-l { transform: rotate(-10deg); }
.v-cat[data-v="warn"] { --v-dot: var(--warning, #B45309); } .v-cat[data-v="warn"] .v-d { transform: scale(1.12); }
.v-cat[data-v="warn"] .v-ear-l, .v-cat[data-v="error"] .v-ear-l { transform: rotate(-17deg) scaleY(.86); } .v-cat[data-v="warn"] .v-ear-r, .v-cat[data-v="error"] .v-ear-r { transform: rotate(17deg) scaleY(.86); }
.v-cat[data-v="error"] { --v-dot: var(--error, #DC2626); } .v-cat[data-v="error"] .v-full { opacity: 0; } .v-cat[data-v="error"] .v-dash { opacity: 1; }
.v-cat[data-v="error"] .v-d1 { transform: rotate(-30deg); } .v-cat[data-v="error"] .v-d3 { transform: rotate(30deg); }
.v-cat:is([data-v="asleep"], [data-v="waking"]) .v-full { opacity: 0; } .v-cat:is([data-v="asleep"], [data-v="waking"]) .v-dash { opacity: 1; }
.v-cat[data-v="asleep"] .v-head { transform: translateY(5px) rotate(5deg); } .v-cat[data-v="asleep"] .v-z { opacity: 1; } .v-cat[data-v="asleep"] .v-tail { transform: rotate(26deg); }
.v-cat[data-v="asleep"] .v-ear-l { transform: rotate(-8deg); } .v-cat[data-v="asleep"] .v-ear-r { transform: rotate(8deg); }

/* the motion */
.v-cat[data-live] .v-tail { animation: v-sway 4.6s ease-in-out infinite; }
.v-cat[data-live] .v-body { animation: v-breath 4.6s ease-in-out infinite; }
.v-cat[data-live]:is([data-v="idle"], [data-v="listening"], [data-v="good"], [data-v="partly"], [data-v="barely"], [data-v="ask"]) .v-d > * { animation: v-blink 5.4s linear infinite; }
.v-cat[data-live][data-v="reading"] .v-face { animation: v-read 1.5s ease-in-out infinite; }
.v-cat[data-live][data-v="thinking"] .v-d { animation: v-pulse 1.3s ease-in-out infinite; }
.v-cat[data-live][data-v="searching"] .v-face { animation: v-look 1.9s ease-in-out infinite; }
.v-cat[data-live][data-v="calculating"] .v-d1 { animation: v-swap-a 1.1s ease-in-out infinite; } .v-cat[data-live][data-v="calculating"] .v-d3 { animation: v-swap-b 1.1s ease-in-out infinite; }
.v-cat[data-live][data-v="writing"] .v-d { animation: v-hop .9s ease-in-out infinite; } .v-cat[data-live][data-v="writing"] .v-paw { animation: v-tap .45s ease-in-out infinite alternate; }
.v-cat[data-live][data-v="checking"] .v-full { animation: v-on 1.5s steps(1) infinite; } .v-cat[data-live][data-v="checking"] .v-ring { opacity: 1; }
.v-cat[data-live][data-v="scanning"] .v-beam { animation: v-beam 1.25s ease-in-out infinite alternate; }
.v-cat[data-live][data-v="remembering"] .v-d1 { animation: v-in-a 1.5s ease-in-out infinite; } .v-cat[data-live][data-v="remembering"] .v-d3 { animation: v-in-b 1.5s ease-in-out infinite; }
.v-cat[data-live][data-v="waking"] .v-dash { animation: v-pulse 1.8s ease-in-out infinite; }
.v-cat[data-live]:is([data-v="sure"], [data-v="happy"]) .v-head { animation: v-nod .5s ease-out 1; }
.v-cat[data-live][data-v="happy"] .v-tail { animation: v-sway .5s ease-in-out infinite; } .v-cat[data-live][data-v="happy"] .v-ear-l { animation: v-wig .3s ease-in-out 3 alternate; } .v-cat[data-live][data-v="happy"] .v-ear-r { animation: v-wig .3s ease-in-out .08s 3 alternate; }
.v-cat[data-live][data-v="warn"] .v-head { animation: v-shake .42s ease-in-out 1; }
.v-cat[data-live][data-v="asleep"] .v-body { animation-duration: 6.4s; } .v-cat[data-live][data-v="asleep"] .v-tail { animation: none; } .v-cat[data-live][data-v="asleep"] .v-z path { animation: v-z 3.6s linear infinite; }
.v-cat[data-live] .v-d2, .v-cat[data-live] .v-d2 .v-full { animation-delay: .14s; } .v-cat[data-live] .v-d3, .v-cat[data-live] .v-d3 .v-full { animation-delay: .28s; }
.v-cat[data-live][data-v="checking"] .v-d2 .v-full { animation-name: v-on2; animation-delay: 0s; } .v-cat[data-live][data-v="checking"] .v-d3 .v-full { animation-name: v-on3; animation-delay: 0s; }
.v-cat[data-live][data-v="writing"] .v-paw-r { animation-delay: .22s; } .v-cat[data-live] .v-z path + path { animation-delay: 1.8s; }
@keyframes v-sway { 0%, 100% { transform: rotate(-3deg); } 50% { transform: rotate(9deg); } }
@keyframes v-breath { 0%, 100% { transform: none; } 50% { transform: scale(1.012, .985); } }
@keyframes v-blink { 0%, 95%, 100% { transform: none; } 97.5% { transform: scaleY(.08); } }
@keyframes v-read { 0% { transform: translate(-4px, 2.5px); } 80% { transform: translate(4px, 2.5px); } 100% { transform: translate(-4px, 4px); } }
@keyframes v-pulse { 0%, 80%, 100% { opacity: .35; transform: scale(.8); } 40% { opacity: 1; transform: scale(1.05); } }
@keyframes v-look { 0%, 100% { transform: translate(-4.5px, 0); } 50% { transform: translate(4.5px, 1.5px); } }
@keyframes v-swap-a { 0%, 15% { transform: none; } 50% { transform: translate(9px, -7px); } 85%, 100% { transform: translate(18px, 0); } }
@keyframes v-swap-b { 0%, 15% { transform: none; } 50% { transform: translate(-9px, 7px); } 85%, 100% { transform: translate(-18px, 0); } }
@keyframes v-hop { 0%, 60%, 100% { transform: none; } 30% { transform: translateY(-3px); } }
@keyframes v-tap { from { transform: none; } to { transform: translateY(-2.6px); } }
@keyframes v-on { 0% { opacity: 0; } 10%, 92% { opacity: 1; } 93%, 100% { opacity: 0; } }
@keyframes v-on2 { 0% { opacity: 0; } 36%, 92% { opacity: 1; } 93%, 100% { opacity: 0; } }
@keyframes v-on3 { 0% { opacity: 0; } 64%, 92% { opacity: 1; } 93%, 100% { opacity: 0; } }
@keyframes v-beam { from { transform: translateX(0); } to { transform: translateX(19px); } }
@keyframes v-in-a { 0%, 100% { transform: none; } 45%, 65% { transform: translate(9px, 3px) scale(.45); } }
@keyframes v-in-b { 0%, 100% { transform: none; } 45%, 65% { transform: translate(-9px, 3px) scale(.45); } }
@keyframes v-nod { 0%, 100% { transform: none; } 40% { transform: translateY(3px); } }
@keyframes v-shake { 0%, 100% { transform: none; } 25% { transform: rotate(-5deg); } 70% { transform: rotate(4deg); } }
@keyframes v-wig { from { transform: none; } to { transform: rotate(-10deg); } }
@keyframes v-z { 0% { opacity: 0; transform: translate(0, 5px); } 25%, 60% { opacity: 1; } 100% { opacity: 0; transform: translate(3px, -7px); } }
:root[data-motion="reduce"] .v-cat, :root[data-motion="reduce"] .v-cat * { animation: none !important; transition: none !important; }
@media (prefers-reduced-motion: reduce) { :root:not([data-motion="full"]) .v-cat, :root:not([data-motion="full"]) .v-cat * { animation: none !important; transition: none !important; } }
`;

  function svg({state = "idle", full = true, still = false, title = "", cls = "", size = 0} = {}) {
    if (!STATES.includes(state)) state = "idle";
    const box = full ? "4 2 62 86" : "11 3 42 58";
    const dims = size ? ` width="${size}" height="${Math.round(size * (full ? 86 / 62 : 58 / 42))}"` : "";
    const esc = s => String(s).replace(/[&<>"]/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;"}[c]));
    return `<svg xmlns="http://www.w3.org/2000/svg" class="v-cat${cls ? " " + cls : ""}" data-v="${state}"${still ? "" : " data-live"} viewBox="${box}"${dims} ${title ? `role="img"` : `aria-hidden="true"`}>${title ? `<title>${esc(title)}</title>` : ""}`
      + (full ? `<g class="v-tail"><path d="${TAIL}"/><circle class="v-tip" cx="58.3" cy="61.2" r="3.1"/></g><path class="v-ink v-body" d="${BODY}"/>`
        + `<path class="v-gap v-paw v-paw-l" d="${PAW(20.6)}"/><path class="v-gap v-paw v-paw-r" d="${PAW(33)}"/>` : "")
      + `<g class="v-head">${full ? `<path class="v-gap" d="${SKULL}"/>` : ""}<path class="v-ink v-ear v-ear-l" d="${EAR_L}"/><path class="v-ink v-ear v-ear-r" d="${EAR_R}"/><path class="v-ink" d="${SKULL}"/>`
      + `<g class="v-face">${dot(1, 23)}${dot(2, 32)}${dot(3, 41)}<g class="v-visor"><rect x="19" y="31" width="26" height="7" rx="3.5"/><rect class="v-beam" x="20" y="32.2" width="5" height="4.6" rx="2.3"/></g></g></g>`
      + (full ? `<g class="v-z"><path d="M53 20 h5 l-5 6 h5"/><path d="M58 9 h4 l-4 5 h4"/></g>` : "") + `</svg>`;
  }

  function style(doc) {
    if (doc.getElementById("vint-character-css")) return;
    const el = doc.createElement("style");
    el.id = "vint-character-css";
    el.textContent = CSS;
    doc.head.appendChild(el);
  }

  // an answer's pose: its certainty (vint/certainty.py), and what its status says on its own
  function ofAnswer(status, level, careful) {
    if (careful) return "warn";  // a false idea in the question, or commands that could cut the user off
    if (status === "clarify") return "ask";
    return {confirmed: "sure", very_likely: "good", likely: "partly", possible: "barely", insufficient: "unknown", ruled_out: "good"}[level] || "idle";
  }

  function companion(host, {full = true, title = ""} = {}) {
    const doc = host.ownerDocument;
    style(doc);
    host.innerHTML = svg({state: "idle", full, title});
    const el = host.firstElementChild;
    let base = "idle", timer = 0;
    const show = s => { if (el.dataset.v !== s) el.dataset.v = s; };
    return {
      el,
      get state() { return el.dataset.v; },
      /* `ms`: a pose that passes, then back to the one before; without it, the pose stays */
      set(state, ms = 0) {
        clearTimeout(timer);
        show(state);
        if (ms) timer = setTimeout(() => show(base), ms); else base = state;
      },
      /* the dots follow a point of the page, a little */
      look(x, y) {
        const r = el.getBoundingClientRect();
        if (!r.width) return;
        const dx = x - (r.left + r.width / 2), dy = y - (r.top + r.height * .4), d = Math.hypot(dx, dy) || 1, far = Math.min(1, d / 220);
        el.style.setProperty("--v-gx", (dx / d * 4 * far).toFixed(1) + "px");
        el.style.setProperty("--v-gy", (dy / d * 3 * far).toFixed(1) + "px");
      },
      rest() { el.style.setProperty("--v-gx", "0px"); el.style.setProperty("--v-gy", "0px"); },
    };
  }

  root.VintCharacter = {STATES, CSS, svg, style, companion, ofAnswer};
  if (typeof module !== "undefined" && module.exports) module.exports = root.VintCharacter;
})(typeof window !== "undefined" ? window : globalThis);
