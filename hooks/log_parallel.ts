// Log-Einschleusung und Nebenläufigkeit (Lückenliste Welle 3, 29.11.2026: "mach jetzt den Rest und sorg dafür, dass alles
// drin ist"). Gilt für C# (.cs), Python (.py) und JavaScript/TypeScript (.js .mjs .cjs .ts .tsx .jsx), beim Schreiben und im /scan.
// Quellen: Luecken_Uebergreifend.txt L05 (Log-Injektion) und L08 (Nebenläufigkeit), Luecken_CSharp.txt
// (Gleichzeitigkeit ohne Sperre), CWE-117, CWE-362, CWE-367, CWE-543, CWE-609, CWE-667; Vorlagen CodeQL cs/log-forging,
// js/log-injection, py/log-injection, cs/unsafe-double-checked-lock, cs/static-field-written-by-instance; Sonar S2696.
//
//   LOG-EINSCHLEUSUNG          Fehler   Text aus einer Web-Anfrage (C# Request.Query/Form/Headers/Cookies/QueryString, JS req.query/
//                              Hinweis  body/params/headers/cookies, Python request.args/form/values/headers/cookies/json) geht in
//                                       derselben Methode ohne Bereinigung in einen Protokollaufruf (CWE-117): direkt oder über eine
//                                       Variable, die dort daraus gefüllt wird. Nur Hinweis bei Text, den der Benutzer selbst tippt
//                                       (Console.ReadLine, input(), sys.argv) - wie bei den Pfadregeln in sicherheit.ts (der Benutzer
//                                       27.11.2026: Web-Anfrage Fehler, Befehlszeile Hinweis). Protokollaufrufe: logger.*/_logger.Log*,
//                                       Log.*, log.Info/…, console.log/info/warn/error/debug/trace, logging.*, File.AppendAllText/
//                                       AppendAllLines in eine Datei mit "log" im Namen, print nur in Server-Code (Python-Datei mit
//                                       flask, fastapi, django, aiohttp, http.server …). Bereinigt (still) ist der Text nur, wenn \r UND
//                                       \n entfernt werden (Replace/replace je Zeichen, Suchmuster [\r\n] oder \s, ReplaceLineEndings
//                                       mit einem Text ohne Umbruch) oder er maskiert bzw. umgewandelt wird (JSON.stringify,
//                                       encodeURIComponent, JsonSerializer.Serialize, repr, !r, %r, json.dumps, int.Parse, Number,
//                                       int …). Nur \r oder nur \n, ReplaceLineEndings() ohne Text oder mit Environment.NewLine reicht
//                                       nicht - gleiche Vorgabe wie die Semgrep-Probe (Semgrep-Probe, Schlussprüfung
//                                       Befund 8). Steht eine Bereinigung irgendwo im Aufruf, bleibt er still (lieber eine Lücke als
//                                       ein falscher roter Fund). Die ganze Anfrage ohne Feldzugriff (req.query bzw. request.args als
//                                       Ganzes) gibt Objekt bzw. Liste aus, Zeilenumbrüche darin erscheinen maskiert: still.
//                                       Vergleiche (== "x", .Length) zählen nicht.
//   PARALLEL-STATISCH          Hinweis  C#: eine Instanzmethode (auch Konstruktor, Eigenschaft) schreibt ein statisches Feld, das
//                                       nicht readonly/const ist, kein [ThreadStatic] hat und nicht in lock steht (Sonar S2696, CodeQL
//                                       cs/static-field-written-by-instance, CWE-362). Hinweis, weil es in Programmen mit nur einem
//                                       Thread gewollt sein kann (Luecken_CSharp.txt: "S2696 meldet auch gewollte Zähler").
//   PARALLEL-DOPPELT-GESPERRT  Fehler   C#: if (x == null) { lock (…) { if (x == null) x = new …; } } mit einem Feld x, das nicht
//                                       volatile ist (CWE-609, CodeQL cs/unsafe-double-checked-lock). Still: volatile, Volatile.Write,
//                                       Interlocked, Thread.MemoryBarrier im lock.
//   PARALLEL-MONITOR           Fehler   C#: Monitor.Enter/TryEnter in einer Methode ohne finally-Block mit Monitor.Exit: wirft der Code
//                                       dazwischen, bleibt die Sperre für immer belegt (CWE-667, CWE-543).
//   PARALLEL-SLEEP-ASYNC       Hinweis  C#: Thread.Sleep in einer async-Methode bzw. async-Lambda blockiert den Thread, statt zu warten
//                                       (await Task.Delay). Ein nicht-async Lambda darin (Task.Run(() => …)) zählt nicht.
//
// Bewusst NICHT eingebaut:
//   - await in einem lock-Block: meldet schon der C#-Übersetzer als Fehler CS1996 ("Cannot await in the body of a lock statement",
//     learn.microsoft.com, compiler-messages/async-await-errors, gelesen 29.11.2026).
//   - Prüfen-dann-benutzen als ROTE Regel für jeden Pfad: gemessen 29.11.2026 (Entwurf am Nachmittag 317, Neubau am Abend 379 Stellen in
//     echten Code, 277 davon Python in Bauskripten und Probeprogrammen ohne zweiten Prozess). Seit dem Abend 29.11.2026 darum zweistufig
//     (PARALLEL-PRUEFEN-TEMP rot, nur Temp-Ordner: 0 Funde in echten Code, 98 in Juliet CWE378/CWE379; sonst Hinweis), siehe unten.
//
// Kommentare und der Inhalt von Zeichenketten zählen nie (csBereinigt, jsBereinigt, pyBereinigt aus sicherheit.ts; in C# bleiben die
// Löcher {…} interpolierter Texte $"…" als Code stehen, wie bei jsBereinigt). Zeilen der Vorverarbeitung (#if, #region) in C# zählen
// nicht. Prüfdateien (PRUEF_PFAD) bekommen nur Hinweise. Bewusste Stellen: "code-waechter:ok SICHERHEIT" in der Zeile des Fundes.

import { t } from './i18n'
import { OK_SICHER, PRUEF_PFAD, csBereinigt, jsBereinigt, pyBereinigt, teileOben, zeileVon } from './sicherheit'
import type { SFund } from './sicherheit'

export const LOG_PARALLEL_DATEI = /\.(?:cs|py|js|mjs|cjs|ts|tsx|jsx)$/i

type Sprache = 'cs' | 'py' | 'js'
type Quelle = 'web' | 'lokal'
type Block = { auf: number; zu: number; kopf: string; eltern: number }
type PyDef = { von: number; bis: number; eltern: number }
type Ctx = {
  text: string
  code: string
  sprache: Sprache
  paar: Map<number, number>
  zurueck: Map<number, number>
  bloecke: Block[]
  defs: PyDef[]
  funde: SFund[]
  pruef: boolean
  gemeldet: Set<string>
  zeilen: string[]
}

function spracheVon(file: string): Sprache | undefined {
  if (/\.cs$/i.test(file)) return 'cs'
  if (/\.py$/i.test(file)) return 'py'
  if (/\.(?:js|mjs|cjs|ts|tsx|jsx)$/i.test(file)) return 'js'
  return undefined
}

// ---- C#: interpolierte Texte. csBereinigt macht den ganzen Text $"…{x}…" zu Leerzeichen; für den Datenfluss braucht es die Löcher.
type Interpoliert = { von: number; bis: number; loecher: [number, number][] }

// Stelle nach dem C#-Text, der bei i beginnt (text[i] ist "); vorsatz sind die Zeichen $ und @ direkt davor. Die Löcher {…}
// interpolierter Texte kommen nach loecher.
// Sicherheitsscan 04.12.2026 (F39): Texte in Löchern in Texten ($"{$"{…}"}") rufen sich gegenseitig auf; ab MAX_TEXT_TIEFE gilt
// der Rest als ein Text bis zum Dateiende (kein Stapelüberlauf mehr bei präparierten Dateien).
const MAX_TEXT_TIEFE = 64
function csTextEnde(text: string, i: number, vorsatz: string, loecher: [number, number][], stufe = 0): number {
  if (stufe > MAX_TEXT_TIEFE) return text.length
  const interp = vorsatz.includes('$')
  const woertlich = vorsatz.includes('@')
  const dollar = (vorsatz.match(/\$/g) ?? []).length
  let anz = 0
  while (text[i + anz] === '"') anz++
  const roh = anz >= 3
  if (!roh && anz === 2) return i + 2
  let k = i + (roh ? anz : 1)
  while (k < text.length) {
    const ch = text[k]
    if (roh) {
      if (text.startsWith('"'.repeat(anz), k)) return k + anz
    } else if (ch === '"') {
      if (woertlich && text[k + 1] === '"') {
        k += 2
        continue
      }
      return k + 1
    } else if (ch === '\\' && !woertlich) {
      k += 2
      continue
    } else if (ch === '\n' && !woertlich) return k
    if (interp && ch === '{') {
      let m = 0
      while (text[k + m] === '{') m++
      const noetig = roh ? Math.max(dollar, 1) : 1
      if (!roh && m >= 2) {
        k += 2
        continue
      }
      if (m < noetig) {
        k += m
        continue
      }
      const start = k + m
      const ende = csLochEnde(text, start, stufe + 1)
      loecher.push([start, ende])
      k = ende
      while (text[k] === '}') k++
      continue
    }
    k++
  }
  return text.length
}

// Ende eines Lochs {…}: die schliessende } auf oberster Ebene; Texte darin werden übersprungen.
function csLochEnde(text: string, von: number, stufe: number): number {
  let tiefe = 0
  let k = von
  while (k < text.length) {
    const ch = text[k]
    if (ch === '"') {
      const vorsatz = /[$@]*$/.exec(text.slice(Math.max(0, k - 4), k))?.[0] ?? ''
      k = csTextEnde(text, k, vorsatz, [], stufe + 1)
      continue
    }
    if (ch === "'") {
      let j = k + 1
      while (j < text.length && text[j] !== "'" && text[j] !== '\n') j += text[j] === '\\' ? 2 : 1
      k = j + 1
      continue
    }
    if (ch === '{' || ch === '(' || ch === '[') tiefe++
    else if (ch === ')' || ch === ']') tiefe--
    else if (ch === '}') {
      if (tiefe <= 0) return k
      tiefe--
    }
    k++
  }
  return text.length
}

function csInterpolierteTexte(text: string): Interpoliert[] {
  const liste: Interpoliert[] = []
  let i = 0
  while (i < text.length) {
    const c = text[i]
    const d = text[i + 1]
    if (c === '/' && d === '/') {
      const e = text.indexOf('\n', i)
      i = e === -1 ? text.length : e
    } else if (c === '/' && d === '*') {
      const e = text.indexOf('*/', i + 2)
      i = e === -1 ? text.length : e + 2
    } else if (c === "'") {
      let k = i + 1
      while (k < text.length && text[k] !== "'" && text[k] !== '\n') k += text[k] === '\\' ? 2 : 1
      i = k + 1
    } else if (c === '"') {
      const vorsatz = /[$@]*$/.exec(text.slice(Math.max(0, i - 4), i))?.[0] ?? ''
      const loecher: [number, number][] = []
      const ende = csTextEnde(text, i, vorsatz, loecher)
      if (vorsatz.includes('$')) liste.push({ von: i, bis: ende, loecher })
      i = Math.max(ende, i + 1)
    } else i++
  }
  return liste
}

// C#-Code für die Prüfung: csBereinigt, dazu die Löcher interpolierter Texte als Code und ohne Zeilen der Vorverarbeitung.
// Sicherheitsscan 04.12.2026 (F39): jedes Loch wird wieder als Code gelesen (Rekursion je Ebene, 20000 Ebenen: Stapelüberlauf
// nach 26 s, gemessen 04.12.2026). Ab MAX_TEXT_TIEFE bleiben tiefere Löcher leer.
function csCode(text: string, stufe = 0): string {
  const o = csBereinigt(text).split('')
  for (const r of csInterpolierteTexte(text)) {
    for (let k = r.von + 1; k < r.bis && k < o.length; k++) if (o[k] !== '\n' && o[k] !== '\r') o[k] = ' '
    if (text[r.bis - 1] === '"' && r.bis - 1 > r.von) o[r.bis - 1] = '"'
    if (stufe >= MAX_TEXT_TIEFE) continue
    for (const [a, b] of r.loecher) {
      const innen = csCode(text.slice(a, b), stufe + 1)
      for (let k = 0; k < innen.length && a + k < o.length; k++) o[a + k] = innen[k] ?? ' '
    }
  }
  return o.join('').replace(/^[ \t]*#[^\n]*/gm, z => z.replace(/[^\r]/g, ' '))
}

// ---- Klammern und Blöcke
function paareVon(code: string): { paar: Map<number, number>; zurueck: Map<number, number> } {
  const paar = new Map<number, number>()
  const zurueck = new Map<number, number>()
  const stapel: number[] = []
  const gegen: Record<string, string> = { ')': '(', ']': '[', '}': '{' }
  for (let i = 0; i < code.length; i++) {
    const c = code[i] ?? ''
    if (c === '(' || c === '[' || c === '{') stapel.push(i)
    else if (c === ')' || c === ']' || c === '}') {
      let k = stapel.length - 1
      while (k >= 0 && code[stapel[k] ?? -1] !== gegen[c]) k--
      if (k < 0) continue
      const auf = stapel[k] ?? 0
      stapel.length = k
      paar.set(auf, i)
      zurueck.set(i, auf)
    }
  }
  return { paar, zurueck }
}

// Kopf eines Blocks: der Text vor der { bis zum vorigen ; { oder } (Klammern davor werden übersprungen).
function kopfVor(code: string, auf: number, zurueck: Map<number, number>): string {
  let k = auf - 1
  while (k >= 0) {
    const c = code[k]
    if (c === ')' || c === ']') {
      const o = zurueck.get(k)
      if (o === undefined) break
      k = o - 1
      continue
    }
    if (c === '{' || c === '}' || c === ';') break
    k--
  }
  return code.slice(k + 1, auf)
}

function bloeckeVon(code: string, paar: Map<number, number>, zurueck: Map<number, number>): Block[] {
  const auf = [...paar.keys()].filter(a => code[a] === '{').sort((a, b) => a - b)
  const bloecke: Block[] = []
  const stapel: number[] = []
  for (const a of auf) {
    while (stapel.length > 0 && (bloecke[stapel[stapel.length - 1] ?? 0]?.zu ?? 0) < a) stapel.pop()
    const eltern = stapel.length > 0 ? (stapel[stapel.length - 1] ?? -1) : -1
    bloecke.push({ auf: a, zu: paar.get(a) ?? a, kopf: kopfVor(code, a, zurueck), eltern })
    stapel.push(bloecke.length - 1)
  }
  return bloecke
}

// Innerster Block, der die Stelle enthält (-1: keiner).
function blockVon(bl: Block[], pos: number): number {
  let lo = 0
  let hi = bl.length - 1
  let best = -1
  while (lo <= hi) {
    const mid = (lo + hi) >> 1
    if ((bl[mid]?.auf ?? 0) < pos) {
      best = mid
      lo = mid + 1
    } else hi = mid - 1
  }
  let k = best
  while (k >= 0) {
    const b = bl[k]
    if (!b) return -1
    if (pos < b.zu) return k
    k = b.eltern
  }
  return -1
}

function inBlock(bl: Block[], k: number, pos: number): boolean {
  if (k < 0) return true
  const b = bl[k]
  return !!b && b.auf < pos && pos < b.zu
}

function kopfStart(b: Block): number {
  return b.auf - b.kopf.length
}

// ---- Python: Funktionen (def) über den Einzug; Zeilen innerhalb von Klammern zählen nicht.
type PyZeile = { at: number; einzug: number; leer: boolean; tiefe: number; inhalt: string }

function pyZeilenVon(code: string): PyZeile[] {
  const zeilen: PyZeile[] = []
  let tiefe = 0
  let at = 0
  for (const z of code.split('\n')) {
    zeilen.push({ at, einzug: /^[ \t]*/.exec(z)?.[0].length ?? 0, leer: z.trim() === '', tiefe, inhalt: z })
    for (const ch of z) {
      if (ch === '(' || ch === '[' || ch === '{') tiefe++
      else if (ch === ')' || ch === ']' || ch === '}') tiefe = Math.max(0, tiefe - 1)
    }
    at += z.length + 1
  }
  return zeilen
}

function pyDefsVon(code: string, zeilen: PyZeile[]): PyDef[] {
  const defs: PyDef[] = []
  const stapel: number[] = []
  zeilen.forEach((z, n) => {
    if (z.leer || z.tiefe > 0 || !/^[ \t]*(?:async\s+)?def\b/.test(z.inhalt)) return
    let bis = code.length
    for (let k = n + 1; k < zeilen.length; k++) {
      const y = zeilen[k]
      if (!y || y.leer || y.tiefe > 0) continue
      if (y.einzug <= z.einzug) {
        bis = y.at
        break
      }
    }
    while (stapel.length > 0 && (defs[stapel[stapel.length - 1] ?? 0]?.bis ?? 0) <= z.at) stapel.pop()
    defs.push({ von: z.at, bis, eltern: stapel.length > 0 ? (stapel[stapel.length - 1] ?? -1) : -1 })
    stapel.push(defs.length - 1)
  })
  return defs
}

// Innerste Funktion (def), die die Stelle enthält (-1: Modulebene). Die defs sind nach Anfang geordnet und ineinander geschachtelt:
// die letzte, die vor der Stelle beginnt, dann nach aussen - wie blockVon, nicht bei jeder Frage alle defs.
function pyDefVon(defs: PyDef[], pos: number): number {
  let lo = 0
  let hi = defs.length - 1
  let k = -1
  while (lo <= hi) {
    const mid = (lo + hi) >> 1
    if ((defs[mid]?.von ?? 0) <= pos) {
      k = mid
      lo = mid + 1
    } else hi = mid - 1
  }
  while (k >= 0) {
    const d = defs[k]
    if (!d) return -1
    if (pos < d.bis) return k
    k = d.eltern
  }
  return -1
}

// Bereich, in dem eine Variable gilt: C#/JS ein Block {…}, Python die innerste Funktion; -1 = ganze Datei.
function gilt(c: Ctx, bereich: number, pos: number): boolean {
  if (c.sprache === 'py') return pyDefVon(c.defs, pos) === bereich
  return inBlock(c.bloecke, bereich, pos)
}

function melden(c: Ctx, at: number, code: string, schwer: boolean, de: string, en: string): void {
  const line = zeileVon(c.text, at)
  if (OK_SICHER.test(c.zeilen[line - 1] ?? '')) return
  const k = `${code}|${line}`
  if (c.gemeldet.has(k)) return
  c.gemeldet.add(k)
  c.funde.push({
    line,
    col: at - c.text.lastIndexOf('\n', at - 1),
    code,
    schwer: schwer && !c.pruef,
    scanner: t('Muster', 'pattern'),
    text: t(de, en),
  })
}

// ---- C#: Typen, Mitglieder, Deklarationen
const TYP_KOPF = /\b(?:class|struct|interface|record|enum)\s+@?[A-Za-z_]/
// Sicherheitsscan 04.12.2026 (F33): lineare Suche statt /\[[^\]]*\]/g (viele "[" ohne "]" liefen je "[" bis zum Ende: quadratisch).
function ohneAttribute(kopf: string): string {
  const teile: string[] = []
  let i = 0
  for (let auf = kopf.indexOf('['); auf !== -1; auf = kopf.indexOf('[', i)) {
    const zu = kopf.indexOf(']', auf + 1)
    if (zu === -1) break
    teile.push(kopf.slice(i, auf), ' ')
    i = zu + 1
  }
  teile.push(kopf.slice(i))
  return teile.join('')
}
const STEUER = new Set(['if', 'for', 'foreach', 'while', 'switch', 'catch', 'using', 'lock', 'fixed', 'when', 'return', 'nameof', 'typeof', 'sizeof', 'checked', 'unchecked', 'await'])
const KEIN_TYP = new Set(['return', 'throw', 'yield', 'await', 'case', 'else', 'new', 'in', 'out', 'ref', 'is', 'as', 'goto', 'not', 'and', 'or', 'when'])

function istTyp(b: Block | undefined): boolean {
  return !!b && TYP_KOPF.test(ohneAttribute(b.kopf))
}

// Mitglied (Methode, Konstruktor, Eigenschaft) = Block direkt in einem Typ; liefert den Index oder -1.
function mitgliedVon(c: Ctx, pos: number): number {
  let k = blockVon(c.bloecke, pos)
  while (k >= 0) {
    const b = c.bloecke[k]
    if (!b) return -1
    if (!istTyp(b) && istTyp(c.bloecke[b.eltern])) return k
    k = b.eltern
  }
  return -1
}

// Wird name im Text als lokale Variable oder Parameter deklariert (C#: "Typ name =", "Typ name;", "(Typ name)")?
function lokalDeklariert(teil: string, name: string): boolean {
  const re = new RegExp(`(?<![\\w$@.])([A-Za-z_][\\w<>\\[\\],.?]*)\\s+@?${name}\\s*(?=[=;,)]|\\bin\\b)`, 'g')
  for (const m of teil.matchAll(re)) if (!KEIN_TYP.has(m[1] ?? '')) return true
  return false
}

// ---- LOG-EINSCHLEUSUNG
// Quelle mit Feldzugriff (ein einzelner Text) und Quelle als ganzes Objekt (für const { a } = req.query und q = request.args).
const QUELLE_FELD: Record<Sprache, [RegExp, Quelle][]> = {
  cs: [
    [/\b(?:HttpContext\s*\.\s*)?Request\s*\.\s*(?:Query|Form|Headers|Cookies|QueryString)\s*(?:\[|\??\.\s*(?!Count\b|ContainsKey\b|TryGetValue\b|HasValue\b)[A-Za-z_])/g, 'web'],
    [/\bConsole\s*\.\s*ReadLine\s*\(/g, 'lokal'],
  ],
  js: [[/(?<![\w$.])req(?:uest)?\s*\.\s*(?:query|body|params|headers|cookies)\s*(?:\[|\??\.\s*(?!length\b|hasOwnProperty\b|has\b)[A-Za-z_$])/g, 'web']],
  py: [
    [/(?<![\w.])request\s*\.\s*(?:args|form|values|headers|cookies|json)\s*(?:\[|\.\s*get(?:list)?\s*\()/g, 'web'],
    [/(?<![\w.])input\s*\(/g, 'lokal'],
    [/\bsys\s*\.\s*argv\s*\[/g, 'lokal'],
  ],
}
const QUELLE_OBJEKT: Record<Sprache, RegExp> = {
  cs: /\b(?:HttpContext\s*\.\s*)?Request\s*\.\s*(?:Query|Form|Headers|Cookies)\b/,
  js: /(?<![\w$.])req(?:uest)?\s*\.\s*(?:query|body|params|headers|cookies)\b/,
  py: /(?<![\w.])request\s*\.\s*(?:args|form|values|headers|cookies)\b/,
}
// Maskiert oder umgewandelt: danach steht kein roher Zeilenumbruch mehr im Text (gelesen im Originaltext).
const MASKIERT: Record<Sprache, RegExp> = {
  cs: /\b(?:Uri\s*\.\s*EscapeDataString|WebUtility\s*\.\s*(?:UrlEncode|HtmlEncode)|HttpUtility\s*\.\s*(?:UrlEncode|HtmlEncode|JavaScriptStringEncode)|JsonSerializer\s*\.\s*Serialize|JsonConvert\s*\.\s*SerializeObject|(?:int|long|short|double|float|decimal|Guid|DateTime|Int32|Int64)\s*\.\s*(?:Try)?Parse|Convert\s*\.\s*To(?:Int\d+|Double|Decimal|Boolean|Byte|Single))\s*\(/,
  js: /\b(?:encodeURIComponent|encodeURI|JSON\s*\.\s*stringify|Number|parseInt|parseFloat|escape)\s*\(/,
  py: /\brepr\s*\(|!r\s*[}:]|%r|\bjson\s*\.\s*dumps\s*\(|(?<![\w.])(?:int|float|bool)\s*\(|\bquote(?:_plus)?\s*\(|\bescape\s*\(/,
}
// Suchmuster, das \r und \n trifft: \s, Zeichenklasse mit beiden, oder Alternative mit beiden.
const MUSTER_BEIDE = /\\s|\[[^\]]*\\r[^\]]*\\n[^\]]*\]|\[[^\]]*\\n[^\]]*\\r[^\]]*\]|\\r[^|]*\|[^|]*\\n|\\n[^|]*\|[^|]*\\r/

// Inhalt einer Klammer ab von (nach der öffnenden) bis zur schliessenden, mit höchstens einer inneren Klammer ohne weitere darin;
// undefined, wenn die Klammer anders gebaut ist oder nicht schliesst.
function ersteKlammer(text: string, von: number): string | undefined {
  let innen = 0
  let offen = false
  for (let k = von; k < text.length; k++) {
    const ch = text[k]
    if (ch === '(') {
      if (offen || innen > 0) return undefined
      offen = true
      innen++
    } else if (ch === ')') {
      if (!offen) return text.slice(von, k)
      offen = false
    }
  }
  return undefined
}

// Wird im Originaltext \r UND \n entfernt (oder der Text maskiert)? Nur eines von beiden reicht nicht (Semgrep-Probe, Befund 8).
function bereinigt(orig: string, sprache: Sprache): boolean {
  if (MASKIERT[sprache].test(orig)) return true
  // Sicherheitsscan 04.12.2026 (F33): das Argument wird von Hand bis zur schliessenden Klammer gelesen (höchstens eine innere Klammer
  // wie bisher); das Muster mit zwei [^()]* hintereinander lief bei langen Texten ohne ")" quadratisch.
  for (const m of orig.matchAll(/\.ReplaceLineEndings\s*\(/g)) {
    const a = ersteKlammer(orig, (m.index ?? 0) + m[0].length)?.trim()
    if (a !== undefined && a !== '' && !/NewLine|\\[rn]/.test(a)) return true
  }
  let cr = false
  let lf = false
  // Einzelne Zeichen: Replace("\r", …), Replace('\n', …), replace("\n", …), replaceAll("\r", …)
  for (const m of orig.matchAll(/\.(?:Replace|replace|replaceAll)\s*\(\s*[rbuRBU]?(["'`])\\([rn])\1/g)) {
    if (m[2] === 'r') cr = true
    else lf = true
  }
  // JS-Suchmuster: .replace(/[\r\n]/g, …) - ohne g nur der erste Treffer
  for (const m of orig.matchAll(/\.replace(?:All)?\s*\(\s*\/((?:\\.|\[[^\]\n]*\]|[^/\\\n[])+)\/([a-z]*)/g)) {
    const muster = m[1] ?? ''
    if (!(m[2] ?? '').includes('g')) continue
    if (MUSTER_BEIDE.test(muster)) return true
    if (/^\\r$/.test(muster)) cr = true
    if (/^\\n$/.test(muster)) lf = true
  }
  // C# Regex.Replace(…, @"[\r\n]", …) und Python re.sub(r"[\r\n]", …): irgendein Text im Aufruf mit beiden
  for (const m of orig.matchAll(/\b(?:Regex\s*\.\s*Replace|re\s*\.\s*sub)\s*\(([^;\n]*)/g)) {
    for (const s of (m[1] ?? '').matchAll(/(["'])((?:\\.|(?!\1).)*)\1/g)) if (MUSTER_BEIDE.test(s[2] ?? '')) return true
  }
  return cr && lf
}

// Ergibt die rechte Seite einen Wahrheitswert oder eine Zahl (Vergleich, Länge), ist es kein fremder Text mehr.
const WAHRHEIT: Record<Sprache, RegExp> = {
  cs: /==|!=|<=|>=|\bis\b|\.(?:Length|Count|Contains|StartsWith|EndsWith|Equals|Any|IsMatch)\b/,
  js: /==|!=|<=|>=|\binstanceof\b|\.(?:length|includes|startsWith|endsWith|test|has)\b/,
  py: /==|!=|<=|>=|\b(?:is|in|not)\b|\blen\s*\(|\.(?:startswith|endswith|isdigit|isalnum)\b/,
}
const SENKEN: Record<Sprache, RegExp[]> = {
  cs: [
    /(?<!\w)_?[lL]ogger\s*\.\s*(?:Log|Info|Debug|Warn|Error|Fatal|Trace|Verbose|Critical)\w*\s*\(/g,
    /(?<!\w)Log\s*\.\s*[A-Z]\w*\s*\(/g,
    /(?<!\w)_?log\s*\.\s*(?:Info|Debug|Warn|Error|Fatal|Trace|Verbose|Critical|Write)\w*\s*\(/g,
  ],
  js: [
    /\bconsole\s*\.\s*(?:log|info|warn|error|debug|trace)\s*\(/g,
    /(?<![\w$])_?(?:logger|log)\s*\.\s*(?:log|info|warn|warning|error|debug|trace|fatal|verbose)\s*\(/g,
  ],
  py: [
    /\blogging\s*\.\s*(?:debug|info|warning|warn|error|exception|critical|fatal|log)\s*\(/g,
    /(?<!\w)_?(?:logger|log|LOGGER|LOG)\s*\.\s*(?:debug|info|warning|warn|error|exception|critical|fatal|log)\s*\(/g,
  ],
}
const CS_DATEI_LOG = /\bFile\s*\.\s*(?:AppendAllText|AppendAllLines)(?:Async)?\s*\(/g
const PY_DRUCK = /(?<![\w.])print\s*\(/g
const PY_SERVER = /^[ \t]*(?:from|import)[ \t]+(?:flask|fastapi|django|aiohttp|bottle|tornado|starlette|sanic|werkzeug|http\.server|socketserver)\b/m

type Spur = { name: string; bereich: number; at: number; quelle: Quelle | undefined; objekt: boolean }
type Herkunft = { quelle: Quelle | undefined; objekt: Quelle | undefined }
type Zuweisung = { at: number; namen: string[]; von: number; bis: number; zerlegt: boolean; plus: boolean; dekl: boolean }
type Senke = { at: number; von: number; bis: number; name: string }

function schlimmer(a: Quelle | undefined, b: Quelle | undefined): Quelle | undefined {
  return a === 'web' || b === 'web' ? 'web' : (a ?? b)
}

// Spuren, die an der Stelle gelten (je Name die zuletzt zugewiesene).
function aktiv(c: Ctx, spuren: Map<string, Spur>, pos: number): Spur[] {
  const beste = new Map<string, Spur>()
  for (const s of spuren.values()) {
    if (!gilt(c, s.bereich, pos)) continue
    const alt = beste.get(s.name)
    if (!alt || s.at > alt.at) beste.set(s.name, s)
  }
  return [...beste.values()]
}

const escRe = (s: string) => s.replace(/[$]/g, '\\$')

// Fremder Text in code[von, bis): direkt aus einer Quelle oder über eine Spur; objekt: nur das ganze Anfrage-Objekt.
function herkunft(c: Ctx, von: number, bis: number, spuren: Spur[]): Herkunft {
  const teil = c.code.slice(von, bis)
  let quelle: Quelle | undefined
  let objekt: Quelle | undefined
  for (const [re, q] of QUELLE_FELD[c.sprache]) {
    re.lastIndex = 0
    if (re.test(teil)) quelle = schlimmer(quelle, q)
  }
  for (const s of spuren) {
    if (!s.quelle) continue
    const re = new RegExp(`(?<![\\w$@.])${escRe(s.name)}(?![\\w$])(?!\\s*=(?![=>]))`, 'g')
    for (const m of teil.matchAll(re)) {
      const nach = teil.slice((m.index ?? 0) + m[0].length)
      const vor = teil.slice(0, m.index ?? 0)
      if (/^\s*(?:===?|!==?|\??\.\s*(?:Length|Count|length)\b)/.test(nach) || /(?:===?|!==?)\s*$/.test(vor)) continue
      if (s.objekt && !/^\s*(?:\[|\??\.\s*[A-Za-z_$])/.test(nach)) objekt = schlimmer(objekt, s.quelle)
      else quelle = schlimmer(quelle, s.quelle)
    }
  }
  if (QUELLE_OBJEKT[c.sprache].test(teil)) objekt = 'web'
  return { quelle, objekt }
}

// Ende eines Ausdrucks rechts von = (bzw. nach "in" einer Python-for-Schleife bis zum Doppelpunkt).
function rhsEnde(code: string, von: number, sprache: Sprache, doppelpunkt = false): number {
  let d = 0
  for (let k = von; k < code.length; k++) {
    const ch = code[k]
    if (ch === '(' || ch === '[' || ch === '{') d++
    else if (ch === ')' || ch === ']' || ch === '}') {
      if (d === 0) return k
      d--
    } else if (d === 0) {
      if (ch === ';' || (ch === ',' && sprache !== 'py')) return k
      if (doppelpunkt && ch === ':') return k
      if (ch === '\n' && sprache === 'py' && code.slice(von, k).trimEnd().slice(-1) !== '\\') return k
      if (ch === '\n' && sprache === 'js') {
        const vor = code.slice(von, k).trimEnd()
        const nach = /\S/.exec(code.slice(k + 1, k + 400))?.[0] ?? ''
        if (vor !== '' && !/[=+\-*/%&|^!<>?:,(]$/.test(vor) && !/^[.?:+\-*/%&|^]/.test(nach)) return k
      }
    }
  }
  return code.length
}

function zuweisungen(c: Ctx): Zuweisung[] {
  const { code, sprache } = c
  const liste: Zuweisung[] = []
  if (sprache === 'py') {
    for (const z of pyZeilenVon(code)) {
      if (z.leer || z.tiefe > 0) continue
      const m = /^[ \t]*((?:[A-Za-z_]\w*\s*,\s*)*[A-Za-z_]\w*)\s*(?::[^=\n]*)?(\+)?=(?!=)/.exec(z.inhalt)
      if (m) {
        const von = z.at + m[0].length
        liste.push({ at: von - 1, namen: (m[1] ?? '').split(',').map(n => n.trim()), von, bis: rhsEnde(code, von, 'py'), zerlegt: true, plus: !!m[2], dekl: true })
        continue
      }
      const f = /^[ \t]*(?:async\s+)?for\s+((?:[A-Za-z_]\w*\s*,\s*)*[A-Za-z_]\w*)\s+in\s/.exec(z.inhalt)
      if (f) {
        const von = z.at + f[0].length
        liste.push({ at: von, namen: (f[1] ?? '').split(',').map(n => n.trim()), von, bis: rhsEnde(code, von, 'py', true), zerlegt: true, plus: false, dekl: true })
      }
    }
    return liste
  }
  const gesehen = new Set<number>()
  if (sprache === 'js') {
    for (const m of code.matchAll(/\b(?:const|let|var)\s*\{([^{}]*)\}\s*(?::[^=;]*)?=(?![=>])/g)) {
      const at = (m.index ?? 0) + m[0].length - 1
      gesehen.add(at)
      const namen = (m[1] ?? '').split(',').map(s => /^\s*(?:\.\.\.)?([A-Za-z_$][\w$]*)\s*(?::\s*([A-Za-z_$][\w$]*))?/.exec(s)).map(x => x?.[2] ?? x?.[1] ?? '')
      liste.push({ at, namen, von: at + 1, bis: rhsEnde(code, at + 1, sprache), zerlegt: true, plus: false, dekl: true })
    }
    for (const m of code.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*:[^=;\n]*?=(?![=>])/g)) {
      const at = (m.index ?? 0) + m[0].length - 1
      gesehen.add(at)
      liste.push({ at, namen: [m[1] ?? ''], von: at + 1, bis: rhsEnde(code, at + 1, sprache), zerlegt: false, plus: false, dekl: true })
    }
  }
  for (const m of code.matchAll(/(?<![\w$@.])@?([A-Za-z_$][\w$]*)\s*(\+)?=(?![=>])/g)) {
    const at = (m.index ?? 0) + m[0].length - 1
    if (gesehen.has(at)) continue
    const vor = code.slice(Math.max(0, (m.index ?? 0) - 80), m.index ?? 0)
    if (sprache === 'js' && /:\s*$/.test(vor)) continue
    const typ = /([A-Za-z_][\w<>\[\],.?]*)\s+$/.exec(vor)?.[1]
    const dekl = sprache === 'js' ? /\b(?:const|let|var)\s+$/.test(vor) : !!typ && !KEIN_TYP.has(typ) && /[\w>\]?]$/.test(typ)
    liste.push({ at, namen: [m[1] ?? ''], von: at + 1, bis: rhsEnde(code, at + 1, sprache), zerlegt: false, plus: !!m[2], dekl })
  }
  return liste
}

// Gültigkeitsbereich einer Zuweisung ohne Deklaration: der Block, in dem die Variable deklariert ist (Juliet-Muster: string data;
// im Methodenrumpf, data = … in einem inneren Block). C#: sonst das Mitglied (Feld), JS: sonst der innerste Block.
function deklBereich(c: Ctx, at: number, name: string): number {
  const innerster = blockVon(c.bloecke, at)
  let k = innerster
  let mitglied = innerster
  const jsDekl = new RegExp(`\\b(?:let|var|const)\\s+${escRe(name)}(?![\\w$])|[(,]\\s*${escRe(name)}\\s*[,)=:]`)
  while (k >= 0) {
    const b = c.bloecke[k]
    if (!b || istTyp(b)) break
    const teil = c.code.slice(kopfStart(b), at)
    if (c.sprache === 'cs' ? lokalDeklariert(teil, escRe(name)) : jsDekl.test(teil)) return k
    mitglied = k
    k = b.eltern
  }
  return c.sprache === 'cs' ? mitglied : innerster
}

function ersteKomma(code: string, von: number, bis: number): number {
  let d = 0
  for (let k = von; k < bis; k++) {
    const ch = code[k]
    if (ch === '(' || ch === '[' || ch === '{') d++
    else if (ch === ')' || ch === ']' || ch === '}') d--
    else if (ch === ',' && d === 0) return k
  }
  return bis
}

function senken(c: Ctx): Senke[] {
  const { code, text, sprache } = c
  const liste: Senke[] = []
  const dazu = (re: RegExp, beginn: (von: number, bis: number) => number | undefined) => {
    re.lastIndex = 0
    for (const m of code.matchAll(re)) {
      const auf = (m.index ?? 0) + m[0].length - 1
      const bis = c.paar.get(auf)
      if (bis === undefined) continue
      const von = beginn(auf + 1, bis)
      if (von === undefined) continue
      liste.push({ at: m.index ?? 0, von, bis, name: m[0].slice(0, -1).replace(/\s+/g, '') })
    }
  }
  for (const re of SENKEN[sprache]) dazu(re, von => von)
  if (sprache === 'cs') {
    dazu(CS_DATEI_LOG, (von, bis) => {
      const komma = ersteKomma(code, von, bis)
      return komma < bis && /\.log\b|(?<![A-Za-z])log|Log/.test(text.slice(von, komma)) ? komma + 1 : undefined
    })
  }
  if (sprache === 'py' && PY_SERVER.test(code)) dazu(PY_DRUCK, von => von)
  return liste
}

function logEinschleusung(c: Ctx): void {
  const ereignisse: ({ at: number; z: Zuweisung; s?: undefined } | { at: number; s: Senke; z?: undefined })[] = [
    ...zuweisungen(c).map(z => ({ at: z.at, z })),
    ...senken(c).map(s => ({ at: s.at, s })),
  ].sort((a, b) => a.at - b.at)
  const spuren = new Map<string, Spur>()
  for (const e of ereignisse) {
    if (e.z) {
      const z = e.z
      const jetzt = aktiv(c, spuren, z.at)
      let quelle: Quelle | undefined
      let objekt = false
      if (!bereinigt(c.text.slice(z.von, z.bis), c.sprache) && !WAHRHEIT[c.sprache].test(c.code.slice(z.von, z.bis))) {
        const h = herkunft(c, z.von, z.bis, jetzt)
        quelle = h.quelle
        // const { name } = req.query: die Teile sind Texte; q = req.query: q ist das ganze Objekt
        if (!quelle && h.objekt) {
          quelle = h.objekt
          objekt = !(z.zerlegt && c.sprache === 'js')
        }
      }
      for (const name of z.namen) {
        if (!name) continue
        const alt = jetzt.find(s => s.name === name)
        if (!quelle && !alt) continue
        const q = z.plus ? schlimmer(quelle, alt?.quelle) : quelle
        // Fremder Text gilt im ganzen Gültigkeitsbereich der Variable; eine saubere Zuweisung nur in ihrem eigenen Block (sonst
        // löschte data = null; im else-Zweig die Spur aus dem if-Zweig - Juliet CWE117 ReadLine_02).
        const bereich = c.sprache === 'py' ? pyDefVon(c.defs, z.at) : z.dekl || !q ? blockVon(c.bloecke, z.at) : deklBereich(c, z.at, name)
        spuren.set(`${bereich}|${name}`, { name, bereich, at: z.at, quelle: q, objekt: objekt && !(z.plus && alt?.quelle && !alt.objekt) })
      }
      continue
    }
    const s = e.s
    if (!s || bereinigt(c.text.slice(s.von, s.bis), c.sprache)) continue
    const { quelle } = herkunft(c, s.von, s.bis, aktiv(c, spuren, s.at))
    if (!quelle) continue
    const web = quelle === 'web'
    melden(c, s.at, 'LOG-EINSCHLEUSUNG', web,
      `${web ? 'Text aus der Web-Anfrage' : 'Eingabe von Tastatur oder Befehlszeile'} geht ungefiltert ins Protokoll (${s.name}): ein Zeilenumbruch darin erzeugt gefälschte Protokollzeilen (CWE-117). Vorher \\r und \\n entfernen (Replace) oder maskiert ausgeben (JSON.stringify, repr, encodeURIComponent).`,
      `${web ? 'text from the web request' : 'keyboard or command-line input'} goes unfiltered into the log (${s.name}): a line break in it forges log lines (CWE-117). Remove \\r and \\n first (Replace) or log it escaped (JSON.stringify, repr, encodeURIComponent).`)
  }
}

// ---- PARALLEL-STATISCH
function imLock(c: Ctx, pos: number, bis: number): boolean {
  let k = blockVon(c.bloecke, pos)
  while (k >= 0 && k !== bis) {
    const b = c.bloecke[k]
    if (!b) return false
    if (/\block\s*\([\s\S]*\)\s*$/.test(b.kopf)) return true
    k = b.eltern
  }
  return false
}

function parallelStatisch(c: Ctx): void {
  const { code, bloecke } = c
  // Kinder je Block einmal sammeln: je Typ über alle Blöcke zu suchen war quadratisch (20'000 Klassen: 10,6 s, gemessen 29.11.2026).
  const kinderVon = new Map<number, { b: Block; i: number }[]>()
  bloecke.forEach((b, i) => {
    const liste = kinderVon.get(b.eltern)
    if (liste) liste.push({ b, i })
    else kinderVon.set(b.eltern, [{ b, i }])
  })
  bloecke.forEach((typ, ti) => {
    if (!istTyp(typ)) return
    const typName = /\b(?:class|struct|record)\s+@?([A-Za-z_]\w*)/.exec(typ.kopf)?.[1] ?? ''
    const kinder = kinderVon.get(ti) ?? []
    // Text des Typs ohne den Inhalt der Mitglieder: dort stehen die Felder.
    const o = code.slice(typ.auf + 1, typ.zu).split('')
    for (const { b } of kinder) for (let k = b.auf + 1; k < b.zu; k++) o[k - typ.auf - 1] = code[k] === '\n' ? '\n' : ' '
    const felder: string[] = []
    for (const m of o.join('').matchAll(/[^;{}]*[;{}]/g)) {
      if (!m[0].endsWith(';')) continue
      const satz = m[0].slice(0, -1)
      if (/\bThreadStatic\b/.test(satz)) continue
      const s = ohneAttribute(satz)
      const mod = /^\s*((?:(?:public|private|protected|internal|static|readonly|volatile|new|const|unsafe|required)\s+)+)([\s\S]*)$/.exec(s)
      if (!mod || !/\bstatic\b/.test(mod[1] ?? '') || /\b(?:readonly|const)\b/.test(mod[1] ?? '')) continue
      const rest = mod[2] ?? ''
      const gleich = rest.indexOf('=')
      const kopf = gleich < 0 ? rest : rest.slice(0, gleich)
      if (/[()]|\bevent\b|\boperator\b/.test(kopf) || (gleich >= 0 && rest[gleich + 1] === '>')) continue
      const td = /^\s*([\w.]+(?:\s*<[\s\S]*?>)?(?:\s*\?)?(?:\s*\[[\s,]*\])*)\s+([\s\S]+)$/.exec(rest)
      if (!td) continue
      for (const teil of teileOben(td[2] ?? '')) {
        const n = /^\s*@?([A-Za-z_]\w*)\s*(?:=|$)/.exec(teil)?.[1]
        if (n) felder.push(n)
      }
    }
    if (felder.length === 0) return
    for (const { b, i } of kinder) {
      if (istTyp(b)) continue
      if (/\bstatic\b|\boperator\b|\bconst\b/.test(ohneAttribute(b.kopf))) continue
      const teil = code.slice(kopfStart(b), b.zu)
      for (const n of felder) {
        if (lokalDeklariert(teil, n)) continue
        const q = typName ? `(?:${typName}\\s*\\.\\s*)?` : ''
        const re = new RegExp(`(?<![\\w$@.])${q}@?${n}\\s*(?:(?:[+\\-*/%&|^]|<<|>>|\\?\\?)?=(?![=>])|\\+\\+|--)|(?:\\+\\+|--)\\s*${q}${n}(?![\\w$])`, 'g')
        for (const m of code.slice(b.auf, b.zu).matchAll(re)) {
          const at = b.auf + (m.index ?? 0)
          const innen = bloecke[blockVon(bloecke, at)]
          if (innen && innen !== b && /(?:\bnew\b[^;{}]*|=|\bwith)\s*$/.test(innen.kopf)) continue
          if (imLock(c, at, i)) continue
          melden(c, at, 'PARALLEL-STATISCH', false,
            `eine Instanzmethode schreibt das statische Feld «${n}»: alle Objekte teilen es, laufen zwei gleichzeitig (Threads, Tasks, mehrere Fenster), überschreiben sie sich gegenseitig (CWE-362, Sonar S2696). Feld nicht statisch machen oder mit lock bzw. Interlocked schützen.`,
            `an instance method writes the static field «${n}»: all objects share it; when two run at once (threads, tasks, several windows) they overwrite each other (CWE-362, Sonar S2696). Make the field non-static or guard it with lock or Interlocked.`)
          break
        }
      }
    }
  })
}

// ---- PARALLEL-DOPPELT-GESPERRT
// Bedingung eines if, das direkt vor stelle endet (nur Leerraum dazwischen), im Bereich [von, stelle).
function ifBedingungVor(c: Ctx, von: number, stelle: number): string | undefined {
  let letzte: RegExpMatchArray | undefined
  for (const m of c.code.slice(von, stelle).matchAll(/\bif\s*\(/g)) letzte = m
  if (!letzte) return undefined
  const auf = von + (letzte.index ?? 0) + letzte[0].length - 1
  const zu = c.paar.get(auf)
  if (zu === undefined || zu >= stelle || c.code.slice(zu + 1, stelle).trim() !== '') return undefined
  return c.code.slice(auf + 1, zu)
}

function doppeltGesperrt(c: Ctx): void {
  const { code, bloecke } = c
  for (const b of bloecke) {
    const lm = /\block\s*\([\s\S]*\)\s*$/.exec(b.kopf)
    if (!lm) continue
    const lockAt = kopfStart(b) + (lm.index ?? 0)
    let bedingung = ifBedingungVor(c, kopfStart(b), lockAt)
    let ifAt = kopfStart(b)
    if (bedingung === undefined) {
      const p = bloecke[b.eltern]
      if (!p) continue
      bedingung = ifBedingungVor(c, kopfStart(p), p.auf)
      ifAt = kopfStart(p)
    }
    if (bedingung === undefined) continue
    const x = /^\s*(?:this\s*\.\s*)?([A-Za-z_]\w*)\s*(?:==\s*null|is\s+null)\s*$/.exec(bedingung)?.[1] ?? /^\s*null\s*==\s*(?:this\s*\.\s*)?([A-Za-z_]\w*)\s*$/.exec(bedingung)?.[1]
    if (!x) continue
    const innen = code.slice(b.auf, b.zu)
    const pruefung = new RegExp(`\\bif\\s*\\(\\s*(?:(?:this\\s*\\.\\s*)?${x}\\s*(?:==\\s*null|is\\s+null)|null\\s*==\\s*(?:this\\s*\\.\\s*)?${x})\\s*\\)`)
    const zuweisung = new RegExp(`(?<![\\w$@.])(?:this\\s*\\.\\s*)?${x}\\s*=(?![=>])`)
    const beides = new RegExp(`(?<![\\w$@.])(?:this\\s*\\.\\s*)?${x}\\s*\\?\\?=`)
    if (!((pruefung.test(innen) && zuweisung.test(innen)) || beides.test(innen))) continue
    if (new RegExp(`\\bvolatile\\b[^;{}()]*\\b${x}\\b`).test(code)) continue
    if (/\bVolatile\s*\.\s*Write\b|\bInterlocked\s*\.|\bThread\s*\.\s*MemoryBarrier\b/.test(innen)) continue
    const mb = bloecke[mitgliedVon(c, b.auf)]
    if (mb && lokalDeklariert(code.slice(kopfStart(mb), b.auf), x)) continue
    const at = ifAt + (/\S/.exec(code.slice(ifAt))?.index ?? 0)
    melden(c, at, 'PARALLEL-DOPPELT-GESPERRT', true,
      `doppelt geprüfte Sperre auf «${x}», das nicht volatile ist: ein anderer Thread kann «${x}» schon sehen, bevor das Objekt fertig gebaut ist (CWE-609). Lazy<T> nehmen oder das Feld volatile machen.`,
      `double-checked locking on «${x}», which is not volatile: another thread can see «${x}» before the object is fully constructed (CWE-609). Use Lazy<T> or make the field volatile.`)
  }
}

// ---- PARALLEL-MONITOR
function monitorOhneFinally(c: Ctx): void {
  const { code, bloecke } = c
  for (const m of code.matchAll(/\bMonitor\s*\.\s*(?:Try)?Enter\s*\(/g)) {
    const at = m.index ?? 0
    const mi = mitgliedVon(c, at)
    const bis = bloecke[mi]?.zu ?? code.length
    // Blöcke sind nach Anfang geordnet: die Blöcke im Mitglied folgen direkt darauf (nicht bei jedem Aufruf alle Blöcke der Datei).
    let geschuetzt = false
    for (let k = mi + 1; k < bloecke.length && (bloecke[k]?.auf ?? bis) < bis; k++) {
      const b = bloecke[k]
      if (b && /\bfinally\s*$/.test(b.kopf) && /\bMonitor\s*\.\s*Exit\s*\(/.test(code.slice(b.auf, b.zu))) geschuetzt = true
    }
    if (geschuetzt) continue
    melden(c, at, 'PARALLEL-MONITOR', true,
      'Monitor.Enter ohne finally-Block mit Monitor.Exit: wirft der Code dazwischen, bleibt die Sperre für immer belegt und andere Threads warten ewig (CWE-667). lock (…) { } nehmen oder Monitor.Exit in finally.',
      'Monitor.Enter without a finally block containing Monitor.Exit: if the code in between throws, the lock stays held forever and other threads wait endlessly (CWE-667). Use lock (…) { } or call Monitor.Exit in finally.')
  }
}

// ---- PARALLEL-SLEEP-ASYNC
// Ist die Lambda mit dem Pfeil => an der Stelle async?
function lambdaAsync(c: Ctx, pfeil: number): boolean {
  let k = pfeil - 1
  while (k >= 0 && /\s/.test(c.code[k] ?? '')) k--
  if (c.code[k] === ')') {
    const o = c.zurueck.get(k)
    if (o === undefined) return false
    return /\basync\s*$/.test(c.code.slice(Math.max(0, o - 30), o))
  }
  return /\basync\s+@?[A-Za-z_]\w*$/.test(c.code.slice(Math.max(0, k - 80), k + 1))
}

// Liegt die Stelle in einer async-Methode, async-Lambda oder async-Funktion (die innerste zählt)?
function inAsync(c: Ctx, pos: number): boolean {
  const { code, bloecke } = c
  let s = pos
  while (s > 0 && !';{}'.includes(code[s - 1] ?? ';')) s--
  const pfeil = code.slice(s, pos).lastIndexOf('=>')
  if (pfeil >= 0) return lambdaAsync(c, s + pfeil)
  let k = blockVon(bloecke, pos)
  while (k >= 0) {
    const b = bloecke[k]
    if (!b || istTyp(b)) return false
    const kopf = ohneAttribute(b.kopf).trimEnd()
    if (istTyp(bloecke[b.eltern])) return /\basync\b/.test(kopf)
    if (kopf.endsWith('=>')) return lambdaAsync(c, kopfStart(b) + kopf.length - 2)
    if (kopf.endsWith(')')) {
      const o = c.zurueck.get(kopfStart(b) + kopf.length - 1)
      if (o !== undefined) {
        const vor = code.slice(kopfStart(b), o).trimEnd()
        const name = /@?([A-Za-z_]\w*)\s*(?:<[^<>()]*>)?$/.exec(vor)
        if (name && !STEUER.has(name[1] ?? '') && !/\bnew\s+[\w.<>]*$/.test(vor) && /[\w>\]?]\s+@?[A-Za-z_]\w*\s*(?:<[^<>()]*>)?$/.test(vor)) {
          return /\basync\b/.test(vor)
        }
      }
    }
    k = b.eltern
  }
  return false
}

function sleepInAsync(c: Ctx): void {
  for (const m of c.code.matchAll(/\bThread\s*\.\s*Sleep\s*\(/g)) {
    const at = m.index ?? 0
    if (!inAsync(c, at)) continue
    melden(c, at, 'PARALLEL-SLEEP-ASYNC', false,
      'Thread.Sleep in einer async-Methode blockiert den ganzen Thread (bei einer Oberfläche friert das Fenster ein), statt nur zu warten. await Task.Delay(…) nehmen.',
      'Thread.Sleep in an async method blocks the whole thread (a UI window freezes) instead of just waiting. Use await Task.Delay(…).')
  }
}

// ---- PARALLEL-PRUEFEN-TEMP / PARALLEL-PRUEFEN-DANN-BENUTZEN (CWE-367 TOCTOU, CWE-377; CERT FIO45-C; 29.11.2026: "wieso fehlt
// das noch", neu gebaut und enger gefasst als der Entwurf vom Nachmittag, der 313 Hinweise in Bauskripten gab):
//   Fehler   Ein Pfad aus dem Temp-Ordner (GetTempPath, TEMP/TMP, tempfile.gettempdir, os.tmpdir, /tmp/) wird erst auf Vorhandensein
//            geprüft und danach geöffnet, geschrieben, gelöscht oder verschoben: dazwischen kann jedes andere Programm dort eine Datei
//            oder Verknüpfung unterschieben. Still nur mit exklusivem Anlegen (FileMode.CreateNew, open(…, 'x'), 'wx', O_EXCL).
//   Hinweis  Sonst: geprüft, dann benutzt, ohne try um die Benutzung - verschwindet die Datei dazwischen, stürzt es ab.
// Gleicher Pfad heisst: dieselbe Variable bzw. derselbe Ausdruck aus Namen und Punkten im Prüf- und im Benutzungsaufruf, im selben Block
// (C#/JS) bzw. in derselben Funktion (Python), nach der Prüfung. Prüfdateien (PRUEF_PFAD) nur Hinweis.
const PRUEF_AUFRUF: Record<Sprache, RegExp> = {
  cs: /\bFile\s*\.\s*Exists\s*\(\s*(@?[A-Za-z_][\w.]*)\s*\)/g,
  py: /\bos\s*\.\s*path\s*\.\s*(?:exists|isfile|lexists)\s*\(\s*([A-Za-z_][\w.]*)\s*\)|(?<![\w.])([A-Za-z_][\w.]*)\s*\.\s*(?:exists|is_file)\s*\(\s*\)|\bos\s*\.\s*access\s*\(\s*([A-Za-z_][\w.]*)\s*,/g,
  js: /\bfs\s*\.\s*(?:existsSync|accessSync)\s*\(\s*([A-Za-z_$][\w.$]*)\s*[,)]/g,
}
const BENUTZEN: Record<Sprache, (x: string) => RegExp> = {
  cs: x => new RegExp(`\\bFile\\s*\\.\\s*(?:Open|OpenRead|OpenWrite|OpenText|ReadAllText|ReadAllBytes|ReadAllLines|ReadLines|WriteAllText|WriteAllBytes|WriteAllLines|AppendAllText|AppendAllLines|Delete|Move|Copy|Create|CreateText|Replace)(?:Async)?\\s*\\(\\s*${x}\\s*[,)]|\\bnew\\s+(?:FileStream|StreamReader|StreamWriter)\\s*\\(\\s*${x}\\s*[,)]`, 'g'),
  py: x => new RegExp(`(?<![\\w.])open\\s*\\(\\s*${x}\\s*[,)]|\\bos\\s*\\.\\s*(?:remove|unlink|rename|replace)\\s*\\(\\s*${x}\\s*[,)]|\\bshutil\\s*\\.\\s*(?:move|copy|copy2|copyfile)\\s*\\(\\s*${x}\\s*[,)]|(?<![\\w.])${x}\\s*\\.\\s*(?:open|read_text|read_bytes|write_text|write_bytes|unlink|rename|replace)\\s*\\(`, 'g'),
  js: x => new RegExp(`\\bfs\\s*\\.\\s*(?:readFileSync|writeFileSync|appendFileSync|unlinkSync|renameSync|openSync|copyFileSync|readFile|writeFile|appendFile|unlink|rename|open|copyFile|createReadStream|createWriteStream)\\s*\\(\\s*${x}\\s*[,)]`, 'g'),
}
// Exklusiv angelegt, je Sprache (ein Text "x" als Inhalt ist kein Modus: gemessen 29.11.2026, File.WriteAllText(p, "x") galt sonst als
// exklusiv). Python: der Modus von open/Path.open ist das zweite bzw. erste Argument oder mode=.
const EXKLUSIV: Record<Sprache, RegExp> = {
  cs: /\bFileMode\s*\.\s*CreateNew\b/,
  py: /\bO_EXCL\b|^open\s*\(\s*[^,()]+,\s*(?:mode\s*=\s*)?['"][^'"]*x[^'"]*['"]|\.\s*open\s*\(\s*(?:mode\s*=\s*)?['"][^'"]*x[^'"]*['"]|\bmode\s*=\s*['"][^'"]*x[^'"]*['"]/,
  js: /\bO_EXCL\b|\bflags?\s*:\s*['"]wx\+?['"]|,\s*['"]wx\+?['"]\s*\)/,
}
const TEMP_QUELLE = /\bGetTempPath\b|\bGetTempFileName\b|["'](?:TEMP|TMP|TMPDIR)["']|\$env:(?:TEMP|TMP)\b|%TEMP%|%TMP%|\btempfile\s*\.\s*(?:gettempdirb?|mktemp)\b|\bos\s*\.\s*tmpdir\b|\bprocess\s*\.\s*env\s*\.\s*(?:TEMP|TMP|TMPDIR)\b|["'`]\/tmp\/|\bSpecialFolder\s*\.\s*InternetCache\b/

// Liegt die Stelle in einem try-Block (C#/JS) bzw. unter einem try: (Python, nach Einrückung)?
function inTry(c: Ctx, pos: number): boolean {
  if (c.sprache === 'py') {
    const zeilen = c.code.slice(0, pos).split('\n')
    let einr = (/^[ \t]*/.exec(zeilen[zeilen.length - 1] ?? '')?.[0].length) ?? 0
    for (let i = zeilen.length - 2; i >= 0; i--) {
      const z = zeilen[i] ?? ''
      if (z.trim() === '') continue
      const e = /^[ \t]*/.exec(z)?.[0].length ?? 0
      if (e >= einr) continue
      if (/^\s*try\s*:/.test(z)) return true
      if (/^\s*(?:async\s+)?(?:def|class)\b/.test(z)) return false
      einr = e
    }
    return false
  }
  let k = blockVon(c.bloecke, pos)
  while (k >= 0) {
    const b = c.bloecke[k]
    if (!b) return false
    if (/\btry\s*$/.test(b.kopf)) return true
    k = b.eltern
  }
  return false
}

// Anfang der Funktion bzw. Methode, in der die Stelle liegt (C#: das Mitglied; JS: der innerste Block, dessen Kopf eine Funktion ist;
// Python: die innerste def); ohne Funktion der Anfang der Datei. Gegenprüfung 30.11.2026: eine Zuweisung in einer ANDEREN Methode
// machte den gleichnamigen Parameter zum Temp-Pfad.
const JS_FUNKTION = /(?:\bfunction\b[^{]*|=>\s*|^\s*(?:(?:async|static|get|set|public|private|protected)\s+)*(?!(?:if|for|while|switch|catch|with|else)\b)[A-Za-z_$][\w$]*\s*\([^()]*\)\s*(?::\s*[^{}]*)?)$/
function funktionsAnfang(c: Ctx, pos: number): number {
  if (c.sprache === 'py') return c.defs[pyDefVon(c.defs, pos)]?.von ?? 0
  if (c.sprache === 'cs') {
    const b = c.bloecke[mitgliedVon(c, pos)]
    return b ? kopfStart(b) : 0
  }
  let k = blockVon(c.bloecke, pos)
  while (k >= 0) {
    const b = c.bloecke[k]
    if (!b) break
    if (JS_FUNKTION.test(b.kopf)) return kopfStart(b)
    k = b.eltern
  }
  return 0
}

// Ende des Suchbereichs: der innerste Block bzw. die def; steht die Prüfung in einem Ausdruck mit => (Methode oder Pfeilfunktion ohne
// {}), nur diese Anweisung (Gegenprüfung 30.11.2026: sonst zählte das Benutzen in der nächsten Methode).
function suchEnde(c: Ctx, at: number): number {
  if (c.sprache === 'py') return c.defs[pyDefVon(c.defs, at)]?.bis ?? c.code.length
  let s = at
  while (s > 0 && !';{}'.includes(c.code[s - 1] ?? ';')) s--
  if (c.code.slice(s, at).includes('=>')) return rhsEnde(c.code, at, c.sprache)
  return c.bloecke[blockVon(c.bloecke, at)]?.zu ?? c.code.length
}

// Rechte Seite ohne Kommentar dahinter (Python #, sonst // und /*); Texte in Anführungszeichen bleiben (Gegenprüfung 30.11.2026:
// p = os.path.join(ordner, "a")  # nicht nach %TEMP%  galt als Temp-Pfad).
function ohneKommentar(s: string, sprache: Sprache): string {
  let q = ''
  for (let i = 0; i < s.length; i++) {
    const ch = s[i]
    if (q !== '') {
      if (ch === '\\') i++
      else if (ch === q) q = ''
      continue
    }
    if (ch === '"' || ch === "'" || (ch === '`' && sprache === 'js')) q = ch
    else if (sprache === 'py' ? ch === '#' : ch === '/' && (s[i + 1] === '/' || s[i + 1] === '*')) return s.slice(0, i)
  }
  return s
}

// Herkunft aus dem Temp-Ordner: die letzte Zuweisung an den Namen davor in derselben Funktion (auch mit Typangabe: TypeScript
// p: string = …, Python p: str = …), und von dort bis zu drei Zwischenvariablen weiter (dir = Path.GetTempPath(); p = Path.Combine(dir,
// …)). Gesucht im Originaltext, weil die Quellen Texte sind ("TEMP", "/tmp/").
// Ein eigener, zufällig benannter Unterordner bzw. eine so angelegte Datei ist die sichere Lösung (gemessen 30.11.2026: einem Programm
// UpdateDienst legt Path.Combine(Path.GetTempPath(), "…", Path.GetRandomFileName()) an und galt sonst als rot).
const ZUFALL = /\bGetRandomFileName\b|\bGuid\s*\.\s*NewGuid\b|\bCreateTempSubdirectory\b|\bmkdtemp(?:Sync)?\b|\btempfile\s*\.\s*(?:mkdtemp|mkstemp|TemporaryDirectory|NamedTemporaryFile)\b|\brandomUUID\b|\buuid\s*\.\s*uuid4\b/

function ausTemp(c: Ctx, name: string, vor: number, tiefe = 0): boolean {
  if (tiefe > 3) return false
  const n = name.replace(/[.$]/g, '\\$&')
  const von = funktionsAnfang(c, vor)
  let rhs = ''
  let rhsCode = ''
  for (const m of c.code.slice(von, vor).matchAll(new RegExp(`(?<![\\w.$])${n}\\s*(?::\\s*[^=;\\n(){}]+?)?=(?![=>])`, 'g'))) {
    const ab = von + (m.index ?? 0) + m[0].length
    const ende = rhsEnde(c.code, ab, c.sprache)
    rhs = ohneKommentar(c.text.slice(ab, ende), c.sprache)
    rhsCode = c.code.slice(ab, ende)
  }
  if (ZUFALL.test(rhs)) return false
  if (TEMP_QUELLE.test(rhs)) return true
  for (const w of new Set(rhsCode.match(/[A-Za-z_$][\w$]*/g) ?? [])) if (w !== name && ausTemp(c, w, vor, tiefe + 1)) return true
  return false
}

function pruefenDannBenutzen(c: Ctx): void {
  for (const m of c.code.matchAll(PRUEF_AUFRUF[c.sprache])) {
    const name = m[1] ?? m[2] ?? m[3]
    if (name === undefined) continue
    const at = m.index ?? 0
    const ende = suchEnde(c, at)
    const x = name.replace(/[.$]/g, '\\$&')
    for (const u of c.code.slice(at + m[0].length, ende).matchAll(BENUTZEN[c.sprache](x))) {
      const wo = at + m[0].length + (u.index ?? 0)
      const satzEnde = rhsEnde(c.code, wo, c.sprache)
      if (EXKLUSIV[c.sprache].test(c.text.slice(wo, satzEnde))) continue
      if (ausTemp(c, name, at)) {
        melden(c, wo, 'PARALLEL-PRUEFEN-TEMP', true,
          `«${name}» liegt im Temp-Ordner, wird erst auf Vorhandensein geprüft und danach benutzt: dazwischen kann jedes andere Programm dort eine Datei oder Verknüpfung unterschieben (CWE-367). Exklusiv anlegen (FileMode.CreateNew, open(…, 'x'), 'wx') oder einen eigenen, zufälligen Unterordner nehmen.`,
          `«${name}» is in the temp folder, is checked for existence and used afterwards: any other program can plant a file or link there in between (CWE-367). Create it exclusively (FileMode.CreateNew, open(…, 'x'), 'wx') or use an own random subfolder.`)
      } else if (!inTry(c, wo)) {
        melden(c, wo, 'PARALLEL-PRUEFEN-DANN-BENUTZEN', false,
          `«${name}» wird erst auf Vorhandensein geprüft und danach ohne try benutzt: verschwindet die Datei dazwischen (anderes Programm, Virenscanner), bricht es ab. Direkt öffnen und den Fehler abfangen.`,
          `«${name}» is checked for existence and then used without try: if the file vanishes in between (another program, a virus scanner), it fails. Open it directly and catch the error.`)
      }
    }
  }
}

export function logParallelBefunde(text: string, file: string): SFund[] {
  const sprache = spracheVon(file)
  if (!sprache) return []
  const code = sprache === 'cs' ? csCode(text) : sprache === 'py' ? pyBereinigt(text) : jsBereinigt(text).bare
  const { paar, zurueck } = paareVon(code)
  const c: Ctx = {
    text,
    code,
    sprache,
    paar,
    zurueck,
    bloecke: sprache === 'py' ? [] : bloeckeVon(code, paar, zurueck),
    defs: sprache === 'py' ? pyDefsVon(code, pyZeilenVon(code)) : [],
    funde: [],
    pruef: PRUEF_PFAD.test(file),
    gemeldet: new Set(),
    zeilen: text.split('\n'),
  }
  logEinschleusung(c)
  pruefenDannBenutzen(c)
  if (sprache === 'cs') {
    parallelStatisch(c)
    doppeltGesperrt(c)
    monitorOhneFinally(c)
    sleepInAsync(c)
  }
  return c.funde.sort((a, b) => a.line - b.line || a.col - b.col)
}
