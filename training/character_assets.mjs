// Draws the character's still images from its only source, vint/data/character.js: node training/character_assets.mjs
// assets/character/<pose>.svg, and dots-light.svg / dots-dark.svg (the gauge of certainty, in the README).
import {createRequire} from "node:module";
import {mkdirSync, writeFileSync} from "node:fs";
import {fileURLToPath} from "node:url";

const V = createRequire(import.meta.url)("../vint/data/character.js");
const out = fileURLToPath(new URL("../assets/character/", import.meta.url));
mkdirSync(out, {recursive: true});
const INK = {light: "--mark:#111214;--bg:#fff;--v-dots:#527DFF;--warning:#D97706;--error:#DC2626", dark: "--mark:#F3F4F6;--bg:#0d1117;--v-dots:#1f4fd1;--warning:#B45309;--error:#DC2626"};
const alone = (svg, theme) => svg.replace("<svg ", `<svg style="${INK[theme]}" `).replace("4 2 62 86", "0 -2 72 90").replace(/(<svg[^>]*>)/, `$1<style>${V.CSS}</style>`);
for (const state of ["idle", "sure", "good", "partly", "barely", "unknown", "warn", "scanning", "asleep"])
  writeFileSync(`${out}${state}.svg`, alone(V.svg({state, still: true, size: 256}), "light"));

const ROW = [["sure", "Confirmed", "computed twice"], ["good", "Very likely", "every fact fits"], ["partly", "Likely", "backed by sources"], ["barely", "Possible", "not all checked"], ["unknown", "Not known", "and it says so"], ["warn", "Careful", "read this first"]];
for (const theme of ["light", "dark"]) {
  const [ink, soft] = theme === "light" ? ["#111214", "#57606a"] : ["#F3F4F6", "#9198a1"];
  const cells = ROW.map(([state, name, why], i) => `<g transform="translate(${i * 150 + 35} 6)">${V.svg({state, still: true, size: 80}).replace(/^<svg/, '<svg x="0" y="0"')}</g>`
    + `<text x="${i * 150 + 75}" y="146" fill="${ink}" font-weight="600" font-size="15">${name}</text><text x="${i * 150 + 75}" y="166" fill="${soft}" font-size="12.5">${why}</text>`).join("");
  writeFileSync(`${out}dots-${theme}.svg`, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 900 180" width="900" height="180" role="img" aria-label="${ROW.map(r => `${r[1]}: ${r[2]}`).join("; ")}" style="${INK[theme]}" font-family="Inter, -apple-system, 'Segoe UI', sans-serif" text-anchor="middle"><style>${V.CSS}</style>${cells}</svg>\n`);
}
