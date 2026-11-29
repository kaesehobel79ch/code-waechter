import { expect, test } from 'claude-code/testing'
import { setLang } from './i18n'
import { JS_FEHLER_DATEI, jsFehlerBefunde } from './js_fehler'

// Erwartungen aus dem Auftrag vom 28.11.2026 (Welle 1, Teil JS/TS) und der Lückenliste Luecken_JS_TS.txt
// (A02, A05, A07, A10, A12, A13, A15): Node-Doku child_process (exec startet immer eine Shell, spawn/execFile nur mit shell),
// MDN fetch ("does not reject" bei 404/500), typescript-eslint ban-ts-comment und no-misused-promises. Fund als Code, "!" = rot, @Zeile.
const art = (text: string, file = 'D:\\p\\skript.ts') => jsFehlerBefunde(text, file).map(f => `${f.code}${f.schwer ? '!' : ''}@${f.line}`)
const OK = '// code-waechter:ok SICHERHEIT'
// Geteilte Namen: so lesen die Zeilenmuster des Wächters (SEC-TLS) die Beispiele dieser Prüfdatei nicht als Code (wie register.test.ts).
const RU = 'rejectUn' + 'authorized'
const NT = 'NODE_TLS_REJECT_' + 'UNAUTHORIZED'

test('JS-PROZESS: exec/execSync mit zusammengesetztem Befehl und Shell mit nicht festem Teil sind rot', () => {
  setLang('de')
  expect(art("import { exec } from 'child_process'\nexec(`git log ${zweig}`)")).toEqual(['JS-PROZESS!@2'])
  expect(art("const { execSync } = require('node:child_process')\nexecSync('tool ' + pfad)")).toEqual(['JS-PROZESS!@2'])
  expect(art("const cp = require('child_process')\ncp.exec(befehl, (f, a) => a)")).toEqual(['JS-PROZESS!@2'])
  expect(art("import * as cp from 'node:child_process'\ncp.spawn('git', ['log', x], { shell: true })")).toEqual(['JS-PROZESS!@2'])
  expect(art("import { execFile as ef } from 'child_process'\nef('git', [x], { cwd: d, shell: 'cmd.exe' })")).toEqual(['JS-PROZESS!@2'])
  // 'c' + 'md' getrennt: sonst liest das Zeilenmuster SEC-BEFEHL die Probe in dieser Prüfdatei selbst als Code (wie register.test.ts)
  expect(art("import { spawn } from 'child_process'\nspawn('c" + "md', ['/c', text])")).toEqual(['JS-PROZESS!@2'])
  expect(art("import { spawnSync } from 'child_process'\nspawnSync('C:\\\\Windows\\\\System32\\\\cmd.exe', ['/c', `del ${f}`])")).toEqual(['JS-PROZESS!@2'])
  expect(art("import { execFileSync } from 'child_process'\nexecFileSync('powershell', ['-NoProfile', '-Command', skript])")).toEqual(['JS-PROZESS!@2'])
  expect(art("require('child_process').ex" + "ecSync(`del ${datei}`)")).toEqual(['JS-PROZESS!@1'])
  expect(art("import { exec } from 'child_process'\nimport { promisify } from 'util'\nconst run = promisify(exec)\nawait run(`npm ${a}`)")).toEqual(['JS-PROZESS!@4'])
  expect(art("import cp from 'child_process'\nconst run = util.promisify(cp.exec)\nawait run('git ' + zweig)")).toEqual(['JS-PROZESS!@3'])
  const f = jsFehlerBefunde("import { exec } from 'child_process'\nexec(`git log ${zweig}`)", 'D:\\p\\a.js')[0]
  expect(f?.text).toContain('Befehlseinschleusung')
})

test('JS-PROZESS: fester Text mit shell ist ein Hinweis; Argumentliste ohne shell, fester Befehl, fremdes exec, Kommentar und OK bleiben still', () => {
  expect(art("import { spawn } from 'child_process'\nspawn('npm', ['install'], { shell: true })")).toEqual(['JS-PROZESS@2'])
  expect(art("import { execFile } from 'child_process'\nexecFile('git', ['log', zweig], (f, a) => a)")).toEqual([])
  expect(art("import { spawn } from 'child_process'\nspawn('git', ['log', zweig], { cwd: ordner })")).toEqual([])
  expect(art("import { spawn } from 'child_process'\nspawn('git', args, { shell: false })")).toEqual([])
  expect(art("import { spawn } from 'child_process'\nspawn('cmd', ['/c', 'dir'])")).toEqual([])
  expect(art("import { spawn } from 'child_process'\nspawn(programm, [x])")).toEqual([])
  expect(art("import { execSync } from 'child_process'\nexecSync('git status')\nexecSync(`git status`)")).toEqual([])
  // RegExp.exec und ein exec ohne child_process
  expect(art("import { exec } from 'child_process'\nconst m = re.exec(`${x}`)\nconst n = /a/.exec(text + y)")).toEqual([])
  expect(art('ex' + 'ec(`git ${x}`)\nexecSync("a " + b)')).toEqual([])
  expect(art("import { exec } from 'child_process'\n// ex" + "ec(`git ${x}`)\nconst s = 'exec(befehl)'")).toEqual([])
  expect(art(`import { exec } from 'child_process'\nexec(befehl) ${OK}`)).toEqual([])
  expect(art("const s = \"import { exec } from 'child_process'\"\nexec(befehl)")).toEqual([])
})

test('JS-FETCH-OK: Antwort von fetch ohne Prüfung von .ok/.status gelesen ist ein Hinweis', () => {
  expect(art('const d = await (await fetch(url)).json()')).toEqual(['JS-FETCH-OK@1'])
  expect(art('async function f() {\n  const r = await fetch(url)\n  const d = await r.json()\n}')).toEqual(['JS-FETCH-OK@3'])
  expect(art('const antwort: Response = await fetch(url, { method: "POST" })\nreturn antwort.text()')).toEqual(['JS-FETCH-OK@2'])
  expect(art('fetch(url).then(r => r.json())')).toEqual(['JS-FETCH-OK@1'])
  expect(art('fetch(url)\n  .then(function (res) { return res.text() })')).toEqual(['JS-FETCH-OK@2'])
  expect(art('const r = await globalThis.fetch(url)\nreturn r.json()')).toEqual(['JS-FETCH-OK@2'])
  expect(jsFehlerBefunde('fetch(url).then(r => r.json())', 'D:\\p\\a.ts')[0]?.schwer).toBe(false)
})

test('JS-FETCH-OK: mit Prüfung, Übergabe an eine Prüfhilfe, anderes Lesen oder ohne Lesen still', () => {
  expect(art('async function f() {\n  const r = await fetch(url)\n  if (!r.ok) throw new Error(String(r.status))\n  return r.json()\n}')).toEqual([])
  expect(art('const r = await fetch(url)\nif (r.status !== 200) return\nconst t = await r.text()')).toEqual([])
  expect(art('const r = await fetch(url)\nif (!r?.ok) return\nreturn r.json()')).toEqual([])
  expect(art('fetch(url).then(r => r.ok ? r.json() : null)')).toEqual([])
  expect(art('const r = await fetch(url)\npruefeAntwort(r)\nreturn r.json()')).toEqual([])
  expect(art('const r = await fetch(url)\nconst b = await r.arrayBuffer()')).toEqual([])
  expect(art('return fetch(url)\n// (await fetch(url)).json()')).toEqual([])
  expect(art('const s = "(await fetch(url)).json()"')).toEqual([])
})

test('JS-FEHLER-VERSCHLUCKT: leere .catch-Funktion und leerer catch-Block sind rot', () => {
  expect(art('p.catch(() => {})')).toEqual(['JS-FEHLER-VERSCHLUCKT!@1'])
  expect(art('p.catch(() => null)')).toEqual(['JS-FEHLER-VERSCHLUCKT!@1'])
  expect(art('const g = await finde().catch(() => undefined)')).toEqual(['JS-FEHLER-VERSCHLUCKT!@1'])
  expect(art('const l = await lade().catch(() => [])')).toEqual(['JS-FEHLER-VERSCHLUCKT!@1'])
  expect(art('p.catch((e) => { })')).toEqual(['JS-FEHLER-VERSCHLUCKT!@1'])
  expect(art('p.catch(e => {\n})')).toEqual(['JS-FEHLER-VERSCHLUCKT!@1'])
  expect(art('p.catch((e: unknown) => {})')).toEqual(['JS-FEHLER-VERSCHLUCKT!@1'])
  expect(art('p.catch(function () {})')).toEqual(['JS-FEHLER-VERSCHLUCKT!@1'])
  expect(art('try { a() } catch (e) {}')).toEqual(['JS-FEHLER-VERSCHLUCKT!@1'])
  expect(art('try {\n  a()\n} catch {\n}')).toEqual(['JS-FEHLER-VERSCHLUCKT!@3'])
  // Code oder eine Leerzeile darüber ist keine Begründung, ein Kommentar über der Kette auch nicht für die .catch-Zeile weiter unten
  expect(art('const a = 1\nconst g = await finde().catch(() => undefined)')).toEqual(['JS-FEHLER-VERSCHLUCKT!@2'])
  expect(art('// Kommentar\n\nconst g = await finde().catch(() => undefined)')).toEqual(['JS-FEHLER-VERSCHLUCKT!@3'])
  expect(art('// Kommentar\nconst p = lade()\n  .catch(() => undefined)')).toEqual(['JS-FEHLER-VERSCHLUCKT!@3'])
})

// 29.11.2026 ("Ja, einbauen"): diese Fänge standen ungemeldet in Bauketten-LED und Prüfketten-Anzeige -
// .catch(() => ''), .then(s => s.mtimeMs, () => 0), .then(String, () => undefined). Leer: leerer Text, true, false, eine Zahl.
test('JS-FEHLER-VERSCHLUCKT: leerer Text, true, false und Zahl als Ersatz sowie .then mit leerem zweitem Teil sind rot', () => {
  expect(art("const t = String(await lies(p).catch(() => ''))")).toEqual(['JS-FEHLER-VERSCHLUCKT!@1'])
  expect(art('p.catch(() => "")')).toEqual(['JS-FEHLER-VERSCHLUCKT!@1'])
  expect(art('p.catch(() => ``)')).toEqual(['JS-FEHLER-VERSCHLUCKT!@1'])
  expect(art('const n = await zaehle().catch(() => 0)')).toEqual(['JS-FEHLER-VERSCHLUCKT!@1'])
  expect(art('p.catch(e => -1)')).toEqual(['JS-FEHLER-VERSCHLUCKT!@1'])
  expect(art('const ok = await pruefe().catch(() => false)\nconst ja = await pruefe().catch(() => true)')).toEqual(['JS-FEHLER-VERSCHLUCKT!@1', 'JS-FEHLER-VERSCHLUCKT!@2'])
  expect(art('const zeit = await stat(p).then((s: any) => s.mtimeMs, () => 0)')).toEqual(['JS-FEHLER-VERSCHLUCKT!@1'])
  expect(art('const text = await lies(p).then(String, () => undefined)')).toEqual(['JS-FEHLER-VERSCHLUCKT!@1'])
  expect(art('p.then(f, () => null)\np.then(f, function () {})\np.then(f, (e: unknown) => {})')).toEqual(['JS-FEHLER-VERSCHLUCKT!@1', 'JS-FEHLER-VERSCHLUCKT!@2', 'JS-FEHLER-VERSCHLUCKT!@3'])
  expect(art('const a = 1\np.then(\n  s => s.a,\n  () => undefined,\n)')).toEqual(['JS-FEHLER-VERSCHLUCKT!@2'])
  expect(jsFehlerBefunde('p.then(f, () => 0)', 'D:\\p\\a.ts')[0]?.text).toContain('zweite Teil')
})

test('JS-FEHLER-VERSCHLUCKT: Ersatztext, Ausdruck, .then ohne Fehlerteil oder mit Behandlung, Begründung, Text und Kommentar bleiben still', () => {
  expect(art("p.catch(() => 'unbekannt')\np.catch(() => x)\np.catch(() => 0 + n)")).toEqual([])
  expect(art('p.then(() => 0)\np.then(f)\np.then(f, e => log(e))\np.then(f, () => { throw neu })')).toEqual([])
  expect(art("p.then(f, () => 'Ersatz')")).toEqual([])
  expect(art('// Datei fehlt: Zeit 0 zählt als alt\nconst zeit = await stat(p).then(s => s.mtimeMs, () => 0)')).toEqual([])
  expect(art("const t = await lies(p).catch(() => '') // gesperrt: der nächste Takt liest wieder")).toEqual([])
  expect(art("const s = 'p.then(f, () => 0)'\n// p.catch(() => '')")).toEqual([])
})

test('JS-FEHLER-VERSCHLUCKT: Protokoll, Weiterreichen, Begründung im Kommentar, Text und Kommentar bleiben still', () => {
  expect(art('p.catch(e => console.error(e))')).toEqual([])
  expect(art('p.catch(() => { /* Datei darf fehlen */ })')).toEqual([])
  expect(art('const g = await finde().catch(() => undefined) // fehlt git, gilt der nächste Ort')).toEqual([])
  expect(art('try { a() } catch (e) { log(e) }')).toEqual([])
  expect(art('try { a() } catch (e) { throw e }')).toEqual([])
  expect(art('try {\n  a()\n} catch {\n  // Ordner gibt es nicht: nichts zu löschen\n}')).toEqual([])
  expect(art('try { a() } catch {} // nur ein Versuch, Fehler ist harmlos')).toEqual([])
  // p.catch(() => "") stand bis 29.11.2026 hier als still; seit echten Freigabe ("Ja, einbauen") ist leerer Text rot (Prüfsatz oben).
  expect(art('p.catch(() => null ?? 1)')).toEqual([])
  expect(art("const s = 'catch {}'\n// p.catch(() => {})")).toEqual([])
  // Begründung als Kommentarzeile direkt darüber, auch für mehrere Fänge untereinander
  expect(art('// Zugabe: fällt sie aus, kommt das Ergebnis trotzdem an.\nconst a = await f().catch(() => undefined)\nconst b = await g().catch(() => undefined)')).toEqual([])
  expect(art('/* Ordner fehlt: nichts zu tun */\ntry { a() } catch {}')).toEqual([])
})

test('JS-ASYNC-SCHLEIFE: .forEach(async ...) ist rot, for-of und Promise.all bleiben still', () => {
  expect(art('liste.forEach(async x => await senden(x))')).toEqual(['JS-ASYNC-SCHLEIFE!@1'])
  expect(art('liste.forEach(async function (x) {\n  await senden(x)\n})')).toEqual(['JS-ASYNC-SCHLEIFE!@1'])
  expect(art('liste\n  .forEach( async (x, i) => { await senden(x, i) })')).toEqual(['JS-ASYNC-SCHLEIFE!@2'])
  expect(art('for (const x of liste) await senden(x)')).toEqual([])
  expect(art('await Promise.all(liste.map(async x => senden(x)))')).toEqual([])
  expect(art('liste.forEach(x => senden(x))')).toEqual([])
  expect(art('// liste.forEach(async x => x)\nconst s = ".forEach(async"')).toEqual([])
})

test('JS-PRUEFUNG-AUS: @ts-ignore, @ts-nocheck, eslint-disable und @ts-expect-error ohne Begründung sind rot, auch in Prüfdateien', () => {
  expect(art("// @ts-ignore\nconst x: number = 'a'")).toEqual(['JS-PRUEFUNG-AUS!@1'])
  expect(art('/* @ts-nocheck */\nconst a = 1')).toEqual(['JS-PRUEFUNG-AUS!@1'])
  expect(art('/** @ts-ignore */\nf()')).toEqual(['JS-PRUEFUNG-AUS!@1'])
  expect(art('const a = 1\n  //   @ts-expect-error\nf(a)')).toEqual(['JS-PRUEFUNG-AUS!@2'])
  expect(art('// @ts-expect-error: x\nf(a)')).toEqual(['JS-PRUEFUNG-AUS!@1'])
  expect(art('/* eslint-disable */\nconst a = 1')).toEqual(['JS-PRUEFUNG-AUS!@1'])
  expect(art('// eslint-disable-next-line no-console\nconsole.log(a)')).toEqual(['JS-PRUEFUNG-AUS!@1'])
  expect(art('f() // eslint-disable-line')).toEqual(['JS-PRUEFUNG-AUS!@1'])
  expect(art("// @ts-ignore\nexpect(f('a')).toBe(1)", 'D:\\p\\hooks\\a.test.ts')).toEqual(['JS-PRUEFUNG-AUS!@1'])
  expect(art('/* eslint-disable */', 'D:\\p\\Tests\\probe.js')).toEqual(['JS-PRUEFUNG-AUS!@1'])
})

test('JS-PRUEFUNG-AUS: begründetes @ts-expect-error, das Wort mitten im Kommentar, Text, Suchmuster und eslint-enable bleiben still', () => {
  expect(art('// @ts-expect-error: Fremdbibliothek ohne Typen\nf(a)')).toEqual([])
  expect(art('// @ts-expect-error -- absichtlich falscher Typ für den Prüfsatz\nf(a)')).toEqual([])
  expect(art('// Kein @ts-ignore und kein eslint-disable verwenden\nconst a = 1')).toEqual([])
  expect(art("const s = '// @ts-ignore'\nconst t = \"/* eslint-disable */\"")).toEqual([])
  expect(art('const re = /@ts-ignore|eslint-disable/\nconst q = a / b // Teilung')).toEqual([])
  expect(art('/* eslint-enable */\nconst a = 1')).toEqual([])
})

test('JS-TLS-AUS: abgeschaltete Zertifikatsprüfung ist rot', () => {
  expect(art(`const agent = new https.Agent({ ${RU}: false })`)).toEqual(['JS-TLS-AUS!@1'])
  expect(art(`opts.${RU} = false`)).toEqual(['JS-TLS-AUS!@1'])
  expect(art(`const o = { '${RU}': false }`)).toEqual(['JS-TLS-AUS!@1'])
  expect(art(`process.env.${NT} = '0'`)).toEqual(['JS-TLS-AUS!@1'])
  expect(art(`process.env["${NT}"] = "0"`)).toEqual(['JS-TLS-AUS!@1'])
  expect(art(`process.env.${NT} = 0`)).toEqual(['JS-TLS-AUS!@1'])
  expect(art(`import { spawn } from 'child_process'\nspawn('node', ['a.js'], {\n  env: { ...process.env, ${NT}: '0' },\n})`)).toEqual(['JS-TLS-AUS!@3'])
})

test('JS-TLS-AUS: eingeschaltete Prüfung, Vergleich, Text, Kommentar und OK bleiben still', () => {
  expect(art(`const agent = new https.Agent({ ${RU}: true })`)).toEqual([])
  expect(art(`process.env.${NT} = '1'`)).toEqual([])
  expect(art(`if (opts.${RU} === false) warnen()`)).toEqual([])
  expect(art(`const s = '${RU}: false'\n// ${NT} = '0'`)).toEqual([])
  expect(art(`const o = { ${RU}: falseWert }`)).toEqual([])
  expect(art(`const agent = new https.Agent({ ${RU}: false }) ${OK}`)).toEqual([])
})

test('JS-VERGLEICH-GEHEIMNIS: Vergleich mit einem Geheimnis per === ist ein Hinweis', () => {
  expect(art('if (token === erwartet) ok()')).toEqual(['JS-VERGLEICH-GEHEIMNIS@1'])
  expect(art("if (request.headers.get('X-Schluessel') !== env.SECRET) return")).toEqual(['JS-VERGLEICH-GEHEIMNIS@1'])
  expect(art('if (signature == berechnet) ok()')).toEqual(['JS-VERGLEICH-GEHEIMNIS@1'])
  expect(art('if (auth === `Bearer ${env.API_TOKEN}`) ok()')).toEqual(['JS-VERGLEICH-GEHEIMNIS@1'])
  expect(art('const a = 1\nreturn hmacWert != x')).toEqual(['JS-VERGLEICH-GEHEIMNIS@2'])
  expect(jsFehlerBefunde('if (token === erwartet) ok()', 'D:\\p\\a.ts')[0]?.text).toContain('timingSafeEqual')
})

test('JS-VERGLEICH-GEHEIMNIS: Prüfung auf leer, typeof, Länge, Zähler, Art, Funktionsaufruf, Text, Kommentar und OK bleiben still', () => {
  expect(art('if (token === undefined || token === null) return')).toEqual([])
  expect(art("if (!token || token === '') return\nif ('' === secret) return")).toEqual([])
  expect(art("if (typeof token === 'string') a()\nif ('string' === typeof secret) b()")).toEqual([])
  expect(art('if (token.length === 32) a()')).toEqual([])
  expect(art("if (tokenCount === 0 || maxTokens === n || tokens === 0 || tokenType === 'Bearer') a()")).toEqual([])
  expect(art('if (null === token) a()\nif (verifySignature(a) === true) b()')).toEqual([])
  // Marke als Konstante eines Objekts (Closure-Bibliothek), nicht in env
  expect(art('this.w = t === goog.string.Const.GOOG_STRING_CONSTRUCTOR_TOKEN_PRIVATE_ && o')).toEqual([])
  expect(art('if (x === process.env.SECRET) a()\nif (API_TOKEN !== y) b()')).toEqual(['JS-VERGLEICH-GEHEIMNIS@1', 'JS-VERGLEICH-GEHEIMNIS@2'])
  expect(art("const s = 'token === x'\n// if (secret === x)")).toEqual([])
  expect(art(`if (token === erwartet) ok() ${OK}`)).toEqual([])
})

test('Dateiarten: alle acht Endungen, bei .vue und .svelte nur der Skriptteil; andere Dateien prüft die Regel nicht', () => {
  for (const e of ['js', 'mjs', 'cjs', 'jsx', 'ts', 'tsx', 'vue', 'svelte']) expect(JS_FEHLER_DATEI.test(`D:\\p\\a.${e}`)).toBe(true)
  for (const e of ['py', 'txt', 'json', 'cs', 'html']) expect(JS_FEHLER_DATEI.test(`D:\\p\\a.${e}`)).toBe(false)
  const ziel = 'liste.forEach(async x => x)'
  for (const e of ['js', 'mjs', 'cjs', 'jsx', 'ts', 'tsx']) expect(art(ziel, `D:\\p\\a.${e}`)).toEqual(['JS-ASYNC-SCHLEIFE!@1'])
  const vue = '<template>\n  <p>liste.forEach(async x => x)</p>\n</template>\n<script setup lang="ts">\nliste.forEach(async x => x)\n</script>\n<style>p { a: b }</style>'
  expect(art(vue, 'D:\\p\\Ansicht.vue')).toEqual(['JS-ASYNC-SCHLEIFE!@5'])
  const svelte = '<script>\n  p.catch(() => {})\n</script>\n<button on:click={() => liste.forEach(async x => x)}>a</button>'
  expect(art(svelte, 'D:\\p\\Knopf.svelte')).toEqual(['JS-FEHLER-VERSCHLUCKT!@2'])
  expect(art(ziel, 'D:\\p\\a.py')).toEqual([])
  expect(art(ziel, 'D:\\p\\notiz.txt')).toEqual([])
})
