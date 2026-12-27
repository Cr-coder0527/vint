// Draws the character's still images from its only source, vint/data/character.js and its pictures:
//     node training/character_assets.mjs
// assets/character/<pose>.svg, and dots-light.svg / dots-dark.svg (the gauge of certainty, in the README). Each file
// holds the pictures it needs: a page that shows it as an image loads nothing else.
import {createRequire} from "node:module";
import {mkdirSync, readFileSync, writeFileSync} from "node:fs";
import {fileURLToPath} from "node:url";

const V = createRequire(import.meta.url)("../vint/data/character.js");
const out = fileURLToPath(new URL("../assets/character/", import.meta.url));
mkdirSync(out, {recursive: true});
const parts = theme => V.sprite("", theme).match(/<defs>.*<\/defs>/)[0].replace(/href="(cat-[\w-]+\.webp)"/g,
  (_, file) => `href="data:image/webp;base64,${readFileSync(new URL(`../vint/data/${file}`, import.meta.url)).toString("base64")}"`);
const head = theme => `<style><![CDATA[${V.CSS.replace(/^:root.*v-on-.*$/m, "")}]]></style>${parts(theme)}`;
for (const state of ["idle", "sure", "good", "partly", "barely", "unknown", "warn", "scanning", "asleep", "happy"]) {
  writeFileSync(`${out}${state}.svg`, V.svg({state, still: true, size: 320, theme: "light"}).replace(/<svg[^>]*>/, open => open + head("light")) + "\n");
}
const ROW = [["sure", "Confirmed", "computed twice"], ["good", "Very likely", "every fact fits"], ["partly", "Likely", "backed by sources"], ["barely", "Possible", "not all checked"], ["unknown", "Not known", "and it says so"], ["warn", "Careful", "read this first"]];
for (const theme of ["light", "dark"]) {
  const [ink, soft] = theme === "light" ? ["#1f2328", "#59636e"] : ["#f0f6fc", "#9198a1"];
  const cells = ROW.map(([state, name, why], i) => `<g transform="translate(${i * 150 + 17} 0)">${V.svg({state, still: true, size: 124, theme})}</g>`
    + `<text x="${i * 150 + 75}" y="182" fill="${ink}" font-weight="600" font-size="15">${name}</text><text x="${i * 150 + 75}" y="202" fill="${soft}" font-size="12.5">${why}</text>`).join("");
  writeFileSync(`${out}dots-${theme}.svg`, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 900 214" width="900" height="214" role="img" aria-label="${ROW.map(r => `${r[1]}: ${r[2]}`).join("; ")}" font-family="Inter, -apple-system, 'Segoe UI', sans-serif" text-anchor="middle">${head(theme)}${cells}</svg>\n`);
}
