// Fehlerarten in JavaScript/TypeScript, die weder der Übersetzer noch ESLint (recommended) melden (28.11.2026: "Der
// Codewächter muss alle bekannten Arten von Programmierfehlern erkennen. Nicht erst, wenn sie passieren."). Gilt für jede Datei
// .js .mjs .cjs .jsx .ts .tsx und den Skriptteil (<script>) von .vue und .svelte, beim Schreiben und im /scan.
// Lückenliste: Luecken_JS_TS.txt (A01, A02, A05, A07, A10, A12, A13, A15).
//
//   JS-PROZESS              rot      child_process: exec/execSync mit einem Befehl, der kein fester Text ist (Template mit ${},
//                                    +, Variable); spawn/execFile & Co. mit shell und einem nicht festen Teil; spawn/execFile
//                                    von cmd, powershell, pwsh, bash oder sh mit /c, -c oder -Command und einem nicht festen
//                                    Teil. Wie PROCESS-START in C#: nur fester Text mit shell ist ein Hinweis.
//                                    Still: execFile/spawn mit Argumentliste ohne shell. Quelle: CodeQL
//                                    js/command-line-injection, OWASP Node "Do not use dangerous functions".
//   JS-FETCH-OK             Hinweis  Antwort von fetch(...) wird mit .json()/.text() gelesen, ohne dass vorher .ok oder .status
//                                    geprüft wird. MDN fetch: "A fetch() promise does not reject" bei 404/500.
//   JS-FEHLER-VERSCHLUCKT   rot      .catch(() => {}), .catch(() => null / undefined / [] / '' / 0 / false), .catch(function
//                                    () {}), der zweite Teil von .then(ok, () => leer) und ein catch-Block mit leerem Rumpf (mit
//                                    oder ohne (e)). Leer: {} ({}) null undefined [] void 0, leerer Text, true, false, eine Zahl.
//                                    Ein Kommentar im Rumpf, dahinter auf derselben Zeile oder als eigene Zeile direkt darüber
//                                    ist die Begründung (CLAUDE.md, KI-Fehlerart 6) - dann still.
//   JS-ASYNC-SCHLEIFE       rot      .forEach(async ...): forEach wartet die Promises nicht ab, Fehler und Reihenfolge gehen
//                                    verloren. Quelle: typescript-eslint no-misused-promises.
//   JS-PRUEFUNG-AUS         rot      Kommentar, der mit @ts-ignore, @ts-nocheck, eslint-disable (-line, -next-line) beginnt,
//                                    oder @ts-expect-error ohne Begründung (weniger als 3 Zeichen danach). Gilt auch in
//                                    Prüfdateien (Test-Tampering, CLAUDE.md "Integrität von Prüfprogrammen"). Quelle:
//                                    typescript-eslint ban-ts-comment. Nur am Anfang eines Kommentars wirkt die Anweisung, ein
//                                    Wort mitten im Text nicht.
//   JS-TLS-AUS              rot      rejectUnauthorized: false (oder = false), NODE_TLS_REJECT_UNAUTHORIZED = '0' (auch als
//                                    Schlüssel ': "0"' in env). Quelle: CodeQL js/disabling-certificate-validation.
//   JS-VERGLEICH-GEHEIMNIS  Hinweis  ===, !==, ==, != mit einem Namen, der token, secret, signature oder hmac enthält (nicht
//                                    Mehrzahl, nicht ...Count/Type/Length/Name/Id, keine GROSS-Konstante hinter einem Objekt
//                                    ausser env), auch in `...${env.TOKEN}`. Der Vergleich
//                                    bricht beim ersten falschen Zeichen ab (Zeitangriff); crypto.timingSafeEqual bzw.
//                                    crypto.subtle.timingSafeEqual verwenden. Still: Vergleich mit null, undefined, true,
//                                    false, Zahl, leerem Text, typeof. Quelle: Cloudflare Workers best practices.
//
// Text in Zeichenketten und Kommentaren zählt nie als Code (jsBereinigt aus sicherheit.ts). Bewusste Stellen bei JS-PROZESS,
// JS-TLS-AUS und JS-VERGLEICH-GEHEIMNIS: "code-waechter:ok SICHERHEIT" in der Zeile (wie js_worker.ts).

import { t } from './i18n'
import { OK_SICHER, cArgumente, jsBereinigt, zeileVon } from './sicherheit'
import type { SFund } from './sicherheit'

export const JS_FEHLER_DATEI = /\.(?:js|mjs|cjs|jsx|ts|tsx|vue|svelte)$/i

type Stelle = ReturnType<typeof jsBereinigt>['texte'][number]
type Bereich = { von: number; bis: number }

const CP_FUNKTIONEN = ['exec', 'execSync', 'spawn', 'spawnSync', 'execFile', 'execFileSync']
const CP_SHELL_IMMER = new Set(['exec', 'execSync'])
const MODUL = String.raw`['"](?:node:)?child_process['"]`
const IMPORT_CP = new RegExp(String.raw`\bimport\s+(?:([A-Za-z_$][\w$]*)\s*,?\s*)?(?:\*\s*as\s+([A-Za-z_$][\w$]*)\s*)?(?:\{([^}]*)\}\s*)?from\s*${MODUL}`, 'g')
const REQUIRE_CP = new RegExp(String.raw`\b(?:const|let|var)\s+(?:([A-Za-z_$][\w$]*)|\{([^}]*)\})\s*=\s*require\s*\(\s*${MODUL}\s*\)`, 'g')
const REQUIRE_CP_AUFRUF = new RegExp(String.raw`\brequire\s*\(\s*${MODUL}\s*\)\s*\.\s*(${CP_FUNKTIONEN.join('|')})\s*\(`, 'g')
const SHELL_AN = /(?<![\w$])shell\s*:\s*(?!false\b|undefined\b|null\b|0\b)\S/
const SHELL_PROGRAMM = /^(?:cmd|powershell|pwsh|bash|sh)(?:\.exe)?$/i
const SHELL_SCHALTER = /^(?:\/c|\/k|-c|-command|-encodedcommand)$/i
// Ein fester Text: '...', "..." oder `...` ohne ${...} (in bare ist der Inhalt schon Leerzeichen).
const FEST = /^\s*(?:'[^'\n]*'|"[^"\n]*"|`[^`$]*`)\s*$/
const GEHEIM_NAME = /token|secret|signature|hmac/i
const KEIN_GEHEIMNIS = /(?:s|count|type|length|name|id)$/i
const LEERER_WERT = /^\s*(?:null|undefined|true|false|\d[\w.]*|''|""|``|typeof\b)/
const NAME_KETTE = String.raw`[A-Za-z_$][\w$]*(?:\s*\??\.\s*[A-Za-z_$][\w$]*)*`

// Bei .vue und .svelte zählt nur der Skriptteil; alles andere wird Leerzeichen (Zeilen bleiben, damit Zeile und Spalte stimmen).
function skriptTeil(text: string, file: string): string {
  if (!/\.(?:vue|svelte)$/i.test(file)) return text
  const leer = (s: string) => s.replace(/[^\r\n]/g, ' ')
  let aus = ''
  let pos = 0
  for (const m of text.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)) {
    const inhalt = (m.index ?? 0) + m[0].indexOf('>') + 1
    aus += leer(text.slice(pos, inhalt)) + (m[1] ?? '')
    pos = inhalt + (m[1] ?? '').length
  }
  return aus + leer(text.slice(pos))
}

// Kommentare im Code: in bare (jsBereinigt) sind sie samt // bzw. /* Leerzeichen, ein Suchmuster behält seine / am Rand.
function kommentare(text: string, bare: string, texte: Stelle[]): Bereich[] {
  const liste: Bereich[] = []
  const textEnde = new Map<number, number>(texte.map(s => [s.start, s.ende]))
  for (let i = 0; i < text.length; i++) {
    const ende = textEnde.get(i)
    if (ende !== undefined) {
      i = ende - 1
      continue
    }
    if (text[i] !== '/') continue
    if (bare[i] === ' ' && text[i + 1] === '/') {
      const e = text.indexOf('\n', i)
      const bis = e < 0 ? text.length : e
      liste.push({ von: i, bis })
      i = bis
    } else if (bare[i] === ' ' && text[i + 1] === '*') {
      const e = text.indexOf('*/', i + 2)
      const bis = e < 0 ? text.length : e + 2
      liste.push({ von: i, bis })
      i = bis - 1
    } else if (bare[i] === '/' && bare[i + 1] === ' ' && !/\s/.test(text[i + 1] ?? ' ')) {
      // Suchmuster /.../: weiter bis zur schliessenden /
      let k = i + 1
      while (k < text.length && bare[k] !== '/' && text[k] !== '\n') k++
      i = k
    }
  }
  return liste
}

export function jsFehlerBefunde(text: string, file: string): SFund[] {
  if (!JS_FEHLER_DATEI.test(file)) return []
  const quelle = skriptTeil(text, file)
  const { bare, texte } = jsBereinigt(quelle)
  const n = bare.length
  const roh = quelle.split(/\r?\n/)
  const notizen = kommentare(quelle, bare, texte)
  const ohneKommentar = (() => {
    const o = quelle.split('')
    for (const k of notizen) for (let i = k.von; i < k.bis; i++) if (o[i] !== '\n' && o[i] !== '\r') o[i] = ' '
    return o.join('')
  })()
  const beiStart = new Map<number, Stelle>(texte.map(s => [s.start, s]))
  const istCode = (at: number) => bare[at] === quelle[at] && !/\s/.test(bare[at] ?? ' ')

  const funde: SFund[] = []
  const gemeldet = new Set<string>()
  const melden = (at: number, code: string, schwer: boolean, de: string, en: string, okErlaubt = false) => {
    const nr = zeileVon(bare, at)
    if (gemeldet.has(`${code}|${nr}`) || (okErlaubt && OK_SICHER.test(roh[nr - 1] ?? ''))) return
    gemeldet.add(`${code}|${nr}`)
    funde.push({ line: nr, col: at - bare.lastIndexOf('\n', at - 1), code, schwer, scanner: t('Muster', 'pattern'), text: t(de, en) })
  }

  // Block jeder Stelle: die innerste offene { davor und ihre schliessende }.
  const innen = new Int32Array(n + 1).fill(-1)
  const schluss = new Map<number, number>()
  const stapel: number[] = []
  for (let k = 0; k <= n; k++) {
    innen[k] = stapel.length > 0 ? (stapel[stapel.length - 1] ?? -1) : -1
    if (bare[k] === '{') stapel.push(k)
    else if (bare[k] === '}') {
      const o = stapel.pop()
      if (o !== undefined) schluss.set(o, k)
    }
  }
  const blockEnde = (at: number): number => {
    const o = innen[Math.min(Math.max(at, 0), n)] ?? -1
    return o < 0 ? n : (schluss.get(o) ?? n)
  }
  const klammerZu = (offen: number): number => {
    let d = 0
    for (let k = offen; k < n; k++) {
      const c = bare[k]
      if (c === '(' || c === '[' || c === '{') d++
      else if (c === ')' || c === ']' || c === '}') {
        d--
        if (d === 0) return k
      }
    }
    return -1
  }
  const argumente = (offen: number): { text: string; at: number }[] => {
    let at = offen + 1
    return cArgumente(bare, offen).map(x => {
      const r = { text: x, at }
      at += x.length + 1
      return r
    })
  }
  // Begründung eines leeren Fangs: ein Kommentar ab der Stelle bis zum Ende der Zeile, in der "bis" liegt, oder eine reine
  // Kommentarzeile direkt darüber. Mehrere begründete Fänge untereinander teilen sich den Kommentar über dem ersten (gemessen
  // 28.11.2026 in code-waechter\hooks\register.tsx: ein Kommentar erklärt drei .catch(() => undefined) in drei Zeilen darunter).
  const bareZeilen = bare.split(/\r?\n/)
  const kommentarZeile = (nr: number) => (bareZeilen[nr - 1] ?? '').trim() === '' && /^(?:\/\/|\/\*|\*)/.test((roh[nr - 1] ?? '').trim())
  const begruendeteZeilen = new Set<number>()
  const begruendet = (von: number, bis: number): boolean => {
    const e = bare.indexOf('\n', bis)
    const zeilenEnde = e < 0 ? n : e
    const nr = zeileVon(bare, von)
    const ja = notizen.some(k => k.von >= von && k.von < zeilenEnde) || kommentarZeile(nr - 1) || begruendeteZeilen.has(nr - 1)
    if (ja) begruendeteZeilen.add(nr)
    return ja
  }

  // ---- JS-PRUEFUNG-AUS: abgeschaltete Prüfung am Anfang eines Kommentars
  for (const k of notizen) {
    const inhalt = quelle.slice(k.von + 2, quelle[k.von + 1] === '*' ? Math.max(k.von + 2, k.bis - 2) : k.bis)
    const anfang = inhalt.replace(/^[\s*/]*/, '')
    const at = k.von
    const ts = /^@ts-(ignore|nocheck)\b/.exec(anfang)
    const es = /^eslint-disable(?:-next-line|-line)?\b/.exec(anfang)
    const erwartet = /^@ts-expect-error\b(.*)/s.exec(anfang)
    if (ts) {
      melden(at, 'JS-PRUEFUNG-AUS', true, `@ts-${ts[1]} schaltet die Typprüfung ab und versteckt den Fehler (Test-Tampering) - den Fehler im Code beheben.`,
        `@ts-${ts[1]} turns off type checking and hides the error (test tampering) - fix the error in the code.`)
    } else if (es) {
      melden(at, 'JS-PRUEFUNG-AUS', true, `${es[0]} schaltet ESLint-Regeln ab und versteckt den Fehler (Test-Tampering) - den Fehler im Code beheben.`,
        `${es[0]} turns off ESLint rules and hides the error (test tampering) - fix the error in the code.`)
    } else if (erwartet && (erwartet[1] ?? '').replace(/^[\s:-]+/, '').trim().length < 3) {
      melden(at, 'JS-PRUEFUNG-AUS', true, '@ts-expect-error ohne Begründung schaltet die Typprüfung der nächsten Zeile ab - den Fehler beheben oder dahinter begründen, warum er bleiben muss.',
        '@ts-expect-error without a reason turns off type checking for the next line - fix the error or state behind it why it must stay.')
    }
  }

  // ---- JS-ASYNC-SCHLEIFE
  for (const m of bare.matchAll(/\.\s*forEach\s*\(\s*async\b/g)) {
    melden(m.index ?? 0, 'JS-ASYNC-SCHLEIFE', true, '.forEach(async ...) wartet die Promises nicht ab: Fehler gehen verloren, die Reihenfolge stimmt nicht, der Code danach läuft zu früh - for (const x of liste) { await ... } oder await Promise.all(liste.map(async ...)).',
      '.forEach(async ...) does not await the promises: errors are lost, order is wrong, the code after it runs too early - use for (const x of list) { await ... } or await Promise.all(list.map(async ...)).')
  }

  // ---- JS-FEHLER-VERSCHLUCKT
  // Ein leerer Wert als Ersatz für den Fehler. Leerer Text, true, false und Zahlen seit 29.11.2026 ("Ja, einbauen"):
  // .catch(() => '') und .then(ok, () => 0) waren in Bauketten-LED und Prüfketten-Anzeige ungemeldet durchgerutscht. In bare ist
  // der Inhalt eines Textes Leerzeichen, darum trifft '' nur den leeren Text; \x60 ist das Zeichen ` (Vorlagetext).
  const LEER = String.raw`(?:\{\s*\}|\(\s*\{\s*\}\s*\)|null\b|undefined\b|\[\s*\]|void\s+0\b|''|""|\x60\x60|true\b|false\b|-?\d[\w.]*)`
  const PARAM = String.raw`(?:async\s+)?(?:\(\s*(?:[A-Za-z_$][\w$]*\s*(?::\s*[\w$]+\s*)?)?\)|[A-Za-z_$][\w$]*)`
  const LEERER_PFEIL = new RegExp(String.raw`\.\s*catch\s*\(\s*${PARAM}\s*=>\s*${LEER}\s*\)`, 'g')
  const LEERE_FUNKTION = /\.\s*catch\s*\(\s*(?:async\s+)?function\b\s*[\w$]*\s*\([^)]*\)\s*\{\s*\}\s*\)/g
  const LEERER_BLOCK = /(?<![\w$.])catch\s*(?:\(\s*[^()]*\)\s*)?\{\s*\}/g
  // Der zweite Teil von .then(ok, fehler) fängt den Fehler wie .catch: liefert er nur einen leeren Wert, ist er verschluckt.
  const LEERER_ZWEITER = new RegExp(String.raw`^\s*(?:${PARAM}\s*=>\s*${LEER}|(?:async\s+)?function\b\s*[\w$]*\s*\([^)]*\)\s*\{\s*\})\s*$`)
  type Fang = { at: number; len: number; art: 'catch' | 'block' | 'then' }
  const faenge: Fang[] = [
    ...[...bare.matchAll(LEERER_PFEIL), ...bare.matchAll(LEERE_FUNKTION)].map(m => ({ at: m.index ?? 0, len: m[0].length, art: 'catch' as const })),
    ...[...bare.matchAll(LEERER_BLOCK)].map(m => ({ at: m.index ?? 0, len: m[0].length, art: 'block' as const })),
  ]
  for (const m of bare.matchAll(/\.\s*then\s*\(/g)) {
    const at = m.index ?? 0
    const offen = at + m[0].length - 1
    const zweiter = argumente(offen)[1]
    const zu = klammerZu(offen)
    if (zweiter && zu > offen && LEERER_ZWEITER.test(zweiter.text)) faenge.push({ at, len: zu + 1 - at, art: 'then' })
  }
  // Der Reihe nach, damit ein begründeter Fang dem nächsten in der Zeile darunter seine Begründung weitergibt.
  faenge.sort((a, b) => a.at - b.at)
  for (const { at, len, art } of faenge) {
    if (begruendet(at, at + len)) continue
    if (art === 'block') {
      melden(at, 'JS-FEHLER-VERSCHLUCKT', true, 'leerer catch-Block verschluckt den Fehler - protokollieren, weiterreichen oder im Kommentar begründen, warum er keine Rolle spielt.',
        'empty catch block swallows the error - log it, pass it on, or state in a comment why it does not matter.')
    } else if (art === 'then') {
      melden(at, 'JS-FEHLER-VERSCHLUCKT', true, '.then(..., fehler) verschluckt den Fehler: der zweite Teil liefert nur einen leeren Wert, ohne Protokoll und ohne Begründung - protokollieren, weiterreichen oder im Kommentar begründen, warum er keine Rolle spielt.',
        '.then(..., onRejected) swallows the error: the second part only returns an empty value, without logging and without a reason - log it, pass it on, or state in a comment why it does not matter.')
    } else {
      melden(at, 'JS-FEHLER-VERSCHLUCKT', true, '.catch(...) verschluckt den Fehler ohne Protokoll und ohne Begründung - protokollieren, weiterreichen oder im Kommentar begründen, warum er keine Rolle spielt.',
        '.catch(...) swallows the error without logging and without a reason - log it, pass it on, or state in a comment why it does not matter.')
    }
  }

  // ---- JS-TLS-AUS
  const TLS = [
    /(['"]?)\brejectUnauthorized\1\s*(:|=(?!=))\s*false\b/g,
    /(?:\.\s*|\[\s*(['"`])|(['"]?)\b)NODE_TLS_REJECT_UNAUTHORIZED(?:\1\s*\]|\2)\s*(:|=(?!=))\s*(['"`]?)0\4(?![\w.])/g,
  ]
  for (const re of TLS) {
    for (const m of ohneKommentar.matchAll(re)) {
      const at = m.index ?? 0
      const op = at + m[0].search(/[:=]/)
      if (!istCode(op)) continue
      melden(at, 'JS-TLS-AUS', true, 'die Zertifikatsprüfung ist abgeschaltet: jeder kann sich als Gegenstelle ausgeben und mitlesen (Man-in-the-Middle) - Zertifikat prüfen lassen, bei eigenem Zertifikat ca: mitgeben.',
        'certificate validation is turned off: anyone can pose as the server and read along (man-in-the-middle) - keep validation on, pass ca: for an own certificate.', true)
    }
  }

  // ---- JS-PROZESS
  const funktionen = new Map<string, string>()
  const module = new Set<string>()
  const namenListe = (liste: string) => {
    for (const teil of liste.split(',')) {
      const [orig, als] = teil.split(/\s+as\s+|\s*:\s*/).map(x => x.trim())
      if (orig && CP_FUNKTIONEN.includes(orig)) funktionen.set(als || orig, orig)
    }
  }
  for (const m of ohneKommentar.matchAll(IMPORT_CP)) {
    if (!istCode(m.index ?? 0)) continue
    if (m[1]) module.add(m[1])
    if (m[2]) module.add(m[2])
    if (m[3]) namenListe(m[3])
  }
  for (const m of ohneKommentar.matchAll(REQUIRE_CP)) {
    if (!istCode(m.index ?? 0)) continue
    if (m[1]) module.add(m[1])
    if (m[2]) namenListe(m[2])
  }
  // const run = promisify(exec) / util.promisify(cp.execFile)
  for (const m of bare.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:util\s*\.\s*)?promisify\s*\(\s*([A-Za-z_$][\w$]*)(?:\s*\.\s*([A-Za-z_$][\w$]*))?\s*\)/g)) {
    const orig = m[3] ? (module.has(m[2] ?? '') && CP_FUNKTIONEN.includes(m[3]) ? m[3] : undefined) : funktionen.get(m[2] ?? '')
    if (orig) funktionen.set(m[1] ?? '', orig)
  }
  const aufrufe: { at: number; offen: number; art: string }[] = []
  // F29 (Sicherheitsscan 04.12.2026): Namen kommen aus der Datei ("x as <beliebig>"); nur einfache Namen gehen in ein Suchmuster.
  const EINFACH = /^[A-Za-z_$][\w$]*$/
  const esc = (s: string) => s.replace(/\$/g, '\\$')
  for (const [name, orig] of funktionen) {
    if (!EINFACH.test(name)) continue
    for (const m of bare.matchAll(new RegExp(String.raw`(?<![\w$.])${esc(name)}\s*\(`, 'g'))) aufrufe.push({ at: m.index ?? 0, offen: (m.index ?? 0) + m[0].length - 1, art: orig })
  }
  for (const modul of module) {
    if (!EINFACH.test(modul)) continue
    for (const m of bare.matchAll(new RegExp(String.raw`(?<![\w$.])${esc(modul)}\s*\.\s*(${CP_FUNKTIONEN.join('|')})\s*\(`, 'g'))) {
      aufrufe.push({ at: m.index ?? 0, offen: (m.index ?? 0) + m[0].length - 1, art: m[1] ?? '' })
    }
  }
  for (const m of ohneKommentar.matchAll(REQUIRE_CP_AUFRUF)) {
    if (istCode(m.index ?? 0)) aufrufe.push({ at: m.index ?? 0, offen: (m.index ?? 0) + m[0].length - 1, art: m[1] ?? '' })
  }
  // Die Elemente einer Argumentliste [...] mit ihrer Stelle; undefined, wenn das Argument keine Liste ist (z. B. eine Variable).
  const festeListe = (a: { text: string; at: number }): { text: string; at: number }[] | undefined =>
    /^\s*\[/.test(a.text) ? argumente(a.at + a.text.indexOf('[')) : undefined
  const rohText = (a: { text: string; at: number }) => quelle.slice(a.at, a.at + a.text.length).trim().replace(/^['"`]|['"`]$/g, '')
  for (const a of aufrufe) {
    const args = argumente(a.offen)
    const befehl = args[0]
    if (!befehl || !befehl.text.trim()) continue
    const zusammengesetzt = !FEST.test(befehl.text)
    if (CP_SHELL_IMMER.has(a.art)) {
      if (zusammengesetzt) {
        melden(a.at, 'JS-PROZESS', true, `${a.art}(...) startet den Befehl über die Shell, und der Befehlstext ist zusammengesetzt (Template mit \${}, + oder Variable): ein Wert mit & | ; oder " führt fremde Befehle aus (Befehlseinschleusung) - execFile/spawn mit Programm und Argumentliste ohne shell.`,
          `${a.art}(...) runs the command through the shell, and the command text is built (template with \${}, + or variable): a value with & | ; or " runs other commands (command injection) - use execFile/spawn with program and argument list, without shell.`, true)
      }
      continue
    }
    const liste = args[1] ? festeListe(args[1]) : undefined
    const listeFest = !args[1] || /^\s*\{/.test(args[1].text) || (liste !== undefined && liste.every(x => !x.text.trim() || FEST.test(x.text)))
    if (args.some(x => /^\s*\{/.test(x.text) && SHELL_AN.test(x.text))) {
      const fest = !zusammengesetzt && listeFest
      melden(a.at, 'JS-PROZESS', !fest, fest
        ? `${a.art}(...) mit shell: der Befehl läuft über die Shell; heute nur fester Text - sobald ein Wert dazukommt, ist es Befehlseinschleusung. Ohne shell starten, wenn es geht.`
        : `${a.art}(...) mit shell und einem nicht festen Teil: ein Wert mit & | ; oder " führt fremde Befehle aus (Befehlseinschleusung) - ohne shell und mit Argumentliste starten.`,
      fest
        ? `${a.art}(...) with shell: the command runs through the shell; only fixed text today - as soon as a value is added it is command injection. Start without shell if possible.`
        : `${a.art}(...) with shell and a part that is not fixed: a value with & | ; or " runs other commands (command injection) - start without shell and with an argument list.`, true)
      continue
    }
    if (zusammengesetzt || !args[1] || !liste) continue
    const programm = rohText(befehl).split(/[\\/]/).pop() ?? ''
    if (!SHELL_PROGRAMM.test(programm)) continue
    const schalter = liste.some(x => FEST.test(x.text) && SHELL_SCHALTER.test(rohText(x)))
    if (schalter && !listeFest) {
      melden(a.at, 'JS-PROZESS', true, `${a.art}(...) startet ${programm} mit einem Befehlstext, der nicht fest ist: das ist eine Shell, ein Wert mit & | ; oder " führt fremde Befehle aus (Befehlseinschleusung) - das Zielprogramm direkt mit Argumentliste starten.`,
        `${a.art}(...) starts ${programm} with command text that is not fixed: that is a shell, a value with & | ; or " runs other commands (command injection) - start the target program directly with an argument list.`, true)
    }
  }

  // ---- JS-FETCH-OK
  const LESEN = /^\s*\.\s*(json|text)\s*\(/
  for (const m of bare.matchAll(/(?<![\w$.])fetch\s*\(|\b(?:window|globalThis|self)\s*\.\s*fetch\s*\(/g)) {
    const at = m.index ?? 0
    const offen = at + m[0].length - 1
    const zu = klammerZu(offen)
    if (zu < 0) continue
    const danach = bare.slice(zu + 1, zu + 400)
    const davor = bare.slice(Math.max(0, at - 200), at)
    const hinweis = (stelle: number) => melden(stelle, 'JS-FETCH-OK', false, 'die Antwort von fetch wird gelesen, ohne .ok oder .status zu prüfen: fetch wirft bei 404 oder 500 keinen Fehler, die Fehlerseite wird als Daten verarbeitet - vorher if (!antwort.ok) ... prüfen.',
      'the fetch response is read without checking .ok or .status: fetch does not throw on 404 or 500, the error page is processed as data - check if (!response.ok) ... first.')
    // (await fetch(...)).json()
    if (/\(\s*await\s*$/.test(davor)) {
      const r = /^\s*\)/.exec(danach)
      if (r && LESEN.test(danach.slice(r[0].length))) hinweis(at)
      continue
    }
    // fetch(...).then(r => r.json())
    const dann = /^\s*\.\s*then\s*\(\s*(?:async\s+)?(?:\(\s*([A-Za-z_$][\w$]*)[^)]*\)|function\b\s*[\w$]*\s*\(\s*([A-Za-z_$][\w$]*)[^)]*\)|([A-Za-z_$][\w$]*)\s*=>)/.exec(danach)
    if (dann) {
      const p = esc(dann[1] ?? dann[2] ?? dann[3] ?? '')
      const thenOffen = zu + 1 + danach.indexOf('(', danach.indexOf('then'))
      const rumpf = bare.slice(thenOffen, Math.max(thenOffen, klammerZu(thenOffen)))
      const lesen = new RegExp(String.raw`(?<![\w$.])${p}\s*\.\s*(?:json|text)\s*\(`).exec(rumpf)
      if (lesen && !new RegExp(String.raw`(?<![\w$.])${p}\s*\??\.\s*(?:ok|status)\b`).test(rumpf.slice(0, lesen.index))) hinweis(thenOffen + lesen.index)
      continue
    }
    // const antwort = await fetch(...); ... antwort.json()
    const zuw = new RegExp(String.raw`(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?::[^=;\n]+)?=\s*await\s*$`).exec(davor)
    if (!zuw) continue
    const name = esc(zuw[1] ?? '')
    const bereich = bare.slice(zu + 1, blockEnde(at))
    const lesen = new RegExp(String.raw`(?<![\w$.])${name}\s*\.\s*(?:json|text)\s*\(`).exec(bereich)
    if (!lesen) continue
    const vorher = bereich.slice(0, lesen.index)
    if (new RegExp(String.raw`(?<![\w$.])${name}\s*\??\.\s*(?:ok|status)\b|[(,]\s*${name}\s*[,)]`).test(vorher)) continue
    hinweis(zu + 1 + lesen.index)
  }

  // ---- JS-VERGLEICH-GEHEIMNIS
  // Eine Konstante in GROSSBUCHSTABEN hinter einem Objekt (Lib.CONSTRUCTOR_TOKEN_PRIVATE_) ist eine Marke, kein Geheimnis; ein
  // Geheimnis in Grossbuchstaben steht allein oder in env (env.API_TOKEN, process.env.SECRET). Gemessen 28.11.2026 an der
  // Closure-Bibliothek in SteamCMD\siteserverui (t===goog.string.Const.GOOG_STRING_CONSTRUCTOR_TOKEN_PRIVATE_).
  const geheim = (kette: string): boolean => {
    const teile = kette.split(/\??\./).map(x => x.trim())
    const letzter = teile[teile.length - 1] ?? ''
    if (teile.length > 1 && /^[A-Z0-9_]+$/.test(letzter) && teile[teile.length - 2] !== 'env') return false
    return GEHEIM_NAME.test(letzter) && !KEIN_GEHEIMNIS.test(letzter)
  }
  // Ein Template `...${env.TOKEN}` mit einem geheimen Namen in einem ${...}
  const geheimesTemplate = (s: Stelle | undefined): boolean =>
    !!s && s.teile.some(([a, b]) => [...bare.slice(a, b).matchAll(new RegExp(NAME_KETTE, 'g'))].some(k => geheim(k[0])))
  const beiEnde = new Map<number, Stelle>(texte.map(s => [s.ende, s]))
  for (const m of bare.matchAll(/(?<![=!<>])(?:===?|!==?)(?!=)/g)) {
    const op = m.index ?? 0
    const opEnde = op + m[0].length
    const linksEnde = op - (/\s*$/.exec(bare.slice(Math.max(0, op - 200), op))?.[0].length ?? 0)
    const rechtsStart = opEnde + (/^\s*/.exec(bare.slice(opEnde, opEnde + 200))?.[0].length ?? 0)
    const links = new RegExp(String.raw`(typeof\s+)?(${NAME_KETTE})$`).exec(bare.slice(Math.max(0, linksEnde - 200), linksEnde))
    const rechts = new RegExp(String.raw`^(typeof\s+)?(${NAME_KETTE})(?![\w$]|\s*\()`).exec(bare.slice(rechtsStart, rechtsStart + 200))
    const linksRoh = quelle.slice(Math.max(0, linksEnde - 200), linksEnde)
    const rechtsRoh = quelle.slice(rechtsStart, rechtsStart + 200)
    const linksGeheim = (!!links && !links[1] && geheim(links[2] ?? '')) || geheimesTemplate(beiEnde.get(linksEnde))
    const rechtsGeheim = (!!rechts && !rechts[1] && geheim(rechts[2] ?? '')) || geheimesTemplate(beiStart.get(rechtsStart))
    if (!linksGeheim && !rechtsGeheim) continue
    // Vergleich mit null, undefined, true, false, einer Zahl, leerem Text oder typeof prüft kein Geheimnis.
    if (linksGeheim && LEERER_WERT.test(rechtsRoh)) continue
    if (!linksGeheim && (/(?:^|[^\w$.])(?:null|undefined|true|false|\d[\w.]*|''|""|``)$/.test(linksRoh) || !!links?.[1])) continue
    melden(linksEnde - (links?.[0].length ?? 0), 'JS-VERGLEICH-GEHEIMNIS', false, 'Geheimnis wird mit ===/!== verglichen: der Vergleich bricht beim ersten falschen Zeichen ab, über die Zeit lässt es sich erraten (Zeitangriff) - crypto.timingSafeEqual (Node) bzw. crypto.subtle.timingSafeEqual (Worker) nach dem Hashen verwenden.',
      'secret is compared with ===/!==: the comparison stops at the first wrong character, it can be guessed from the timing (timing attack) - use crypto.timingSafeEqual (Node) or crypto.subtle.timingSafeEqual (Worker) after hashing.', true)
  }

  return funde.sort((a, b) => a.line - b.line || a.col - b.col)
}
