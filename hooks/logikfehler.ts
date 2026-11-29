// Logikfehler, die Bau, Typprüfung und die übrigen Scanner nicht melden (Bauauftrag Welle 1, 28.11.2026, der Benutzer: "Der Codewächter
// muss alle bekannten Arten von Programmierfehlern erkennen. Nicht erst, wenn sie passieren."). Gilt für C# (.cs), Python (.py),
// JavaScript/TypeScript (.js .mjs .cjs .ts .tsx .jsx) und C/C++ (.c .cpp .cc .cxx .h .hpp), beim Schreiben und im /scan.
// Quellen: Luecken_Uebergreifend.txt L02, L11, L12, L13 und Luecken_CSharp.txt.
//
//   LOGIK-SELBSTVERGLEICH  Fehler   gleicher Ausdruck links und rechts von == != === !== < > <= >= && || - / (bei Python auch
//                                   and/or): a == a, x.y - x.y. Vorlage CodeQL comparison-of-identical-expressions, Sonar S1764,
//                                   ruff PLR0124, CWE-480. Ausdrücke mit Aufruf oder ++/-- zählen nicht (zwei Aufrufe dürfen
//                                   Verschiedenes liefern), feste Zahlen (5 == 5, gewollt "immer wahr") und spitze Klammern eines
//                                   Typs (List<List<T>>) auch nicht. Hinweis statt Fehler: == != === !== bei einem einfachen Namen
//                                   (x != x, die übliche Prüfung auf NaN) oder mit "NaN" im Kommentar bzw. Text der Zeile.
//   LOGIK-SELBSTZUWEISUNG  Fehler   x = x; this.a = this.a; (Sonar S1656, ESLint no-self-assign, ruff PLW0127, CS1717). Still:
//                                   C#-Objekt-Initialisierer new T { A = A } und with { A = A } (links ist das neue Objekt), Python
//                                   x = x im Klassenrumpf (holt den äusseren Wert in die Klasse), Python-Schlüsselwort f(x=x).
//   LOGIK-GLEICHE-ZWEIGE   Fehler   if/else mit gleichem Rumpf in beiden Zweigen, c ? a : a, Python a if c else a, und dieselbe
//                                   Bedingung zweimal in einer if/else-if- bzw. if/elif-Kette (Sonar S1871/S3923, ESLint
//                                   no-dupe-else-if, ruff SIM114).
//   LOGIK-ENDLOS           Fehler   while(true)/while(1)/for(;;)/do…while(true), Python while True/while 1 ohne break, return,
//                                   throw/raise, goto, yield oder Programmende (exit, abort, FailFast, ThrowIfCancellationRequested…)
//                                   im Rumpf (CWE-835, Sonar S2190). break in einer inneren Schleife oder einem switch und return in
//                                   einer inneren Funktion zählen nicht.
//   LOGIK-REKURSION        Hinweis  Funktion, Methode oder Eigenschaft ruft sich selbst auf, ohne dass vorher im Rumpf eine
//                                   Bedingung (if, ?:, &&, ||, Schleife, return …) steht (CWE-674, Sonar S2190, CA2011): get => Wert,
//                                   set { Name = value; }, def f(x): return f(x), @property mit self.name. C#/C++: nur wenn der Aufruf
//                                   die eigenen Parameter unverändert weitergibt (sonst ist es meist eine Überladung).
//   LOGIK-GRENZE           Hinweis  for (… i <= x.Length / .length / .Count / .size() …) bzw. Python range(len(x) + 1) und
//                                   while i <= len(x) mit Zugriff x[i] im Rumpf: der letzte Durchlauf liest hinter dem Ende (CWE-193,
//                                   CodeQL cs-index-out-of-bounds).
//
// Kommentare und der Inhalt von Zeichenketten zählen nie (csBereinigt, jsBereinigt, pyBereinigt aus sicherheit.ts; für C/C++ cBereinigt
// hier, mit rohen Texten R"(...)" und Zifferntrennern 1'000). Zeilen der Vorverarbeitung (#if, #define) in C# und C/C++ zählen nicht.
// Bewusste Stellen: "code-waechter:ok SICHERHEIT" in der Zeile.
// Fehlalarm-Messung an echten Dateien: siehe Bericht des Bauauftrags (Code-Waechter\Lueckenanalyse).

import { t } from './i18n'
import { OK_SICHER, csBereinigt, daten, jsBereinigt, pyBereinigt } from './sicherheit'
import type { SFund } from './sicherheit'

export const LOGIKFEHLER_DATEI = /\.(?:cs|py|js|mjs|cjs|ts|tsx|jsx|c|cpp|cc|cxx|h|hpp)$/i

type Sprache = 'cs' | 'js' | 'py' | 'c'
type Tok = { s: string; at: number; end: number; art: 'id' | 'zahl' | 'text' | 'op' | 'nl' }
type Spanne = { von: number; bis: number }
type Operand = Spanne & { ruf: boolean }
type Ctx = {
  text: string
  bare: string
  sprache: Sprache
  tk: Tok[]
  paar: number[]
  starts: number[]
  vv: boolean[]
  schleifen: Spanne[]
  funktionen: Spanne[]
  funde: SFund[]
}

function spracheVon(file: string): Sprache | undefined {
  if (/\.cs$/i.test(file)) return 'cs'
  if (/\.py$/i.test(file)) return 'py'
  if (/\.(?:js|mjs|cjs|ts|tsx|jsx)$/i.test(file)) return 'js'
  if (/\.(?:c|cpp|cc|cxx|h|hpp)$/i.test(file)) return 'c'
  return undefined
}

// C/C++-Text für die Strukturprüfung: Kommentare und der Inhalt von Zeichenketten und Zeichen werden Leerzeichen (Zeilen, Längen und
// Anführungszeichen bleiben). Kennt rohe Texte R"trenn(...)trenn" (auch u8R, LR, uR, UR) und Zifferntrenner 1'000'000.
export function cBereinigt(text: string): string {
  const o = text.split('')
  const leer = (a: number, b: number) => {
    for (let k = a; k < b && k < o.length; k++) if (o[k] !== '\n' && o[k] !== '\r') o[k] = ' '
  }
  let i = 0
  while (i < text.length) {
    const c = text[i]
    const d = text[i + 1]
    if (c === '/' && d === '/') {
      const e = text.indexOf('\n', i)
      const s = e === -1 ? text.length : e
      leer(i, s)
      i = s
    } else if (c === '/' && d === '*') {
      const e = text.indexOf('*/', i + 2)
      const s = e === -1 ? text.length : e + 2
      leer(i, s)
      i = s
    } else if (c === '"') {
      if (/(?:^|[^\w])(?:u8|[uUL])?R$/.test(text.slice(Math.max(0, i - 4), i))) {
        const auf = text.indexOf('(', i + 1)
        const trenn = auf === -1 ? '' : text.slice(i + 1, auf)
        if (auf !== -1 && trenn.length <= 16 && !/[\s\\()"]/.test(trenn)) {
          const zu = text.indexOf(`)${trenn}"`, auf + 1)
          const ende = zu === -1 ? text.length : zu + trenn.length + 1
          leer(i + 1, ende)
          i = ende + 1
          continue
        }
      }
      let k = i + 1
      while (k < text.length && text[k] !== '"' && text[k] !== '\n') k += text[k] === '\\' ? 2 : 1
      leer(i + 1, k)
      i = k + 1
    } else if (c === "'") {
      const wort = /[\w']*$/.exec(text.slice(Math.max(0, i - 40), i))?.[0] ?? ''
      if (/^\d/.test(wort)) {
        i++
        continue
      }
      let k = i + 1
      while (k < text.length && text[k] !== "'" && text[k] !== '\n') k += text[k] === '\\' ? 2 : 1
      leer(i + 1, k)
      i = k + 1
    } else i++
  }
  return o.join('')
}

// ---- Zerlegen in Wörter, Zahlen, Texte und Zeichen (auf dem bereinigten Text; Python bekommt Zeilenenden auf oberster Ebene)
const OPS = ['>>>=', '<<=', '>>=', '===', '!==', '**=', '//=', '...', '<=>', '??=', '?.', '??', '++', '--', '->', '::', '=>', '==', '!=',
  '<=', '>=', '&&', '||', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '<<', '**', '//', ':='].sort((a, b) => b.length - a.length)
const SUCHMUSTER_DAVOR = new Set(['return', 'typeof', 'case', 'in', 'of', 'new', 'delete', 'void', 'throw', 'await', 'yield', 'instanceof', 'else', 'do'])
const TEXT_VORSATZ =/^(?:[rRbBuUfF]{1,2}|\$|@|\$@|@\$|u8R?|[uUL]R?|R)$/

function zerlegen(bare: string, sprache: Sprache): Tok[] {
  const tk: Tok[] = []
  const idStart = sprache === 'cs' ? /[A-Za-z_$@À-￿]/ : /[A-Za-z_$À-￿]/
  const idWeiter = /[\w$À-￿]/
  let tiefe = 0
  let i = 0
  const n = bare.length
  while (i < n) {
    const c = bare[i] ?? ''
    if (c === '\n') {
      if (sprache === 'py' && tiefe <= 0) {
        let k = i - 1
        while (k >= 0 && (bare[k] === ' ' || bare[k] === '\t' || bare[k] === '\r')) k--
        const letztes = tk[tk.length - 1]
        if (bare[k] !== '\\' && letztes && letztes.art !== 'nl') tk.push({ s: '\n', at: i, end: i + 1, art: 'nl' })
      }
      i++
      continue
    }
    if (/\s/.test(c) || c === '\\') {
      i++
      continue
    }
    if (idStart.test(c)) {
      let k = i + 1
      while (k < n && idWeiter.test(bare[k] ?? '')) k++
      tk.push({ s: bare.slice(i, k), at: i, end: k, art: 'id' })
      i = k
      continue
    }
    if (/\d/.test(c) || (c === '.' && /\d/.test(bare[i + 1] ?? ''))) {
      let k = i + 1
      while (k < n) {
        const z = bare[k] ?? ''
        if (/[\w.]/.test(z) || (z === "'" && sprache === 'c' && /\w/.test(bare[k + 1] ?? ''))) k++
        else if ((z === '+' || z === '-') && /[eE]/.test(bare[k - 1] ?? '') && !/^0[xX]/.test(bare.slice(i, k))) k++
        else break
      }
      tk.push({ s: bare.slice(i, k), at: i, end: k, art: 'zahl' })
      i = k
      continue
    }
    if (c === '"' || c === "'" || c === '`') {
      let k = bare.indexOf(c, i + 1)
      if (k === -1) k = n - 1
      const vor = tk[tk.length - 1]
      if (vor && vor.end === i && (vor.art === 'id' || vor.s === '@') && TEXT_VORSATZ.test(vor.s)) {
        vor.s = bare.slice(vor.at, k + 1)
        vor.end = k + 1
        vor.art = 'text'
      } else tk.push({ s: bare.slice(i, k + 1), at: i, end: k + 1, art: 'text' })
      i = k + 1
      continue
    }
    // JS: Suchmuster /…/flags als ein Text (der Inhalt ist im bereinigten Text leer, verglichen wird der Originaltext); ein / nach
    // einem Wert, einer ) oder ] ist eine Division
    const davor = tk[tk.length - 1]
    if (sprache === 'js' && c === '/' && bare[i + 1] !== '/' && bare[i + 1] !== '=' &&
      !(davor && ((davor.art === 'id' && !SUCHMUSTER_DAVOR.has(davor.s)) || davor.art === 'zahl' || davor.art === 'text' || davor.s === ')' || davor.s === ']'))) {
      let k = i + 1
      while (k < n && bare[k] !== '/' && bare[k] !== '\n') k++
      if (bare[k] === '/') {
        k++
        while (k < n && /[a-z]/.test(bare[k] ?? '')) k++
        tk.push({ s: bare.slice(i, k), at: i, end: k, art: 'text' })
        i = k
        continue
      }
    }
    const op = OPS.find(o => bare.startsWith(o, i)) ?? c
    if (op === '(' || op === '[' || op === '{') tiefe++
    else if (op === ')' || op === ']' || op === '}') tiefe--
    tk.push({ s: op, at: i, end: i + op.length, art: 'op' })
    i += op.length
  }
  return tk
}

function paaren(tk: Tok[]): number[] {
  const p: number[] = new Array<number>(tk.length).fill(-1)
  const st: number[] = []
  const auf: Record<string, string> = { ')': '(', ']': '[', '}': '{' }
  for (let k = 0; k < tk.length; k++) {
    const s = tk[k]?.s ?? ''
    if (s === '(' || s === '[' || s === '{') st.push(k)
    else if (auf[s]) {
      const oben = st[st.length - 1]
      if (oben !== undefined && tk[oben]?.s === auf[s]) {
        st.pop()
        p[oben] = k
        p[k] = oben
      }
    }
  }
  return p
}

// ---- Rang der Operatoren (höher bindet stärker); undefined = kein Operator
const ZUWEISUNG = new Set(['=', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '<<=', '>>=', '>>>=', '**=', '//=', '??=', ':='])
const RANG_C: Record<string, number> = {
  '*': 13, '/': 13, '%': 13, '+': 12, '-': 12, '<<': 11, '<': 10, '>': 10, '<=': 10, '>=': 10, '<=>': 9.5, '==': 9, '!=': 9,
  '===': 9, '!==': 9, '&': 8, '^': 7, '|': 6, '&&': 5, '||': 4, '??': 3, '?': 2, ':': 2, '=>': 1,
}
const RANG_WORT: Record<Sprache, Record<string, number>> = {
  cs: { is: 10, as: 10 },
  js: { in: 10, instanceof: 10 },
  c: {},
  py: {},
}
const RANG_PY: Record<string, number> = {
  '**': 14, '*': 13, '/': 13, '//': 13, '%': 13, '@': 13, '+': 12, '-': 12, '<<': 11, '&': 8, '^': 7, '|': 6, '==': 9, '!=': 9,
  '<': 9, '>': 9, '<=': 9, '>=': 9, in: 9, is: 9, not: 4.8, and: 5, or: 4, if: 2, else: 2, for: 1, lambda: 1, ':': 1, ',': 0,
}

function rang(c: Ctx, x: Tok | undefined): number | undefined {
  if (!x) return undefined
  if (ZUWEISUNG.has(x.s)) return 0.5
  if (c.sprache === 'py') return RANG_PY[x.s]
  if (x.art === 'id') return RANG_WORT[c.sprache][x.s]
  return RANG_C[x.s]
}

// Wörter, die nie ein Operand sind
const SCHLUESSEL = new Set(['return', 'if', 'else', 'elif', 'while', 'for', 'foreach', 'do', 'switch', 'case', 'new', 'typeof', 'sizeof',
  'await', 'yield', 'throw', 'raise', 'in', 'is', 'as', 'not', 'and', 'or', 'var', 'let', 'const', 'function', 'class', 'struct', 'def',
  'lambda', 'async', 'static', 'public', 'private', 'protected', 'internal', 'out', 'ref', 'params', 'delete', 'void', 'instanceof', 'of',
  'using', 'namespace', 'import', 'from', 'export', 'default', 'goto', 'break', 'continue', 'try', 'catch', 'finally', 'except', 'int',
  'long', 'short', 'byte', 'char', 'bool', 'float', 'double', 'string', 'object', 'decimal', 'uint', 'ulong', 'ushort', 'sbyte',
  'unsigned', 'signed', 'auto', 'operator', 'template', 'typename', 'readonly', 'volatile', 'extern', 'override', 'virtual', 'abstract',
  'sealed', 'unsafe', 'fixed', 'lock', 'checked', 'unchecked', 'stackalloc', 'nameof', 'del', 'assert', 'global', 'nonlocal', 'pass',
  'with', 'when', 'where', 'select', 'get', 'set', 'init', 'type', 'interface', 'enum', 'declare', 'keyof', 'infer', 'satisfies'])
const STEUER = new Set(['if', 'while', 'for', 'foreach', 'switch', 'using', 'lock', 'fixed', 'catch', 'when', 'with', 'elif', 'return',
  'until', 'do', 'else', 'sizeof', 'typeof', 'nameof', 'await', 'yield', 'throw', 'new', 'delete', 'checked', 'unchecked', 'default'])
const GRENZ_WORT = new Set(['return', 'if', 'while', 'elif', 'assert', 'case', 'yield', 'when', 'throw', 'else', 'until'])

const T = (c: Ctx, i: number): Tok | undefined => c.tk[i]
const istOperandWort = (x: Tok | undefined): boolean =>
  !!x && ((x.art === 'id' && !SCHLUESSEL.has(x.s)) || x.art === 'zahl' || x.art === 'text')
const ZUGRIFF = new Set(['.', '?.', '->', '::'])

// Ausdruck als Vergleichstext: die Wörter und Zeichen im Originaltext, ohne Leerraum und Kommentare dazwischen (Texte bleiben genau
// so, wie sie sind: " " und "" sind verschieden)
function roh(c: Ctx, von: number, bis: number): string {
  if (bis < von || !T(c, von) || !T(c, bis)) return ''
  const teile: string[] = []
  for (let i = von; i <= bis; i++) {
    const x = T(c, i)
    if (x && x.art !== 'nl') teile.push(c.text.slice(x.at, x.end))
  }
  return teile.join(' ')
}

// dasselbe für einen Zeichenbereich [a, b)
function rohZeichen(c: Ctx, a: number, b: number): string {
  let lo = 0
  let hi = c.tk.length
  while (lo < hi) {
    const m = (lo + hi) >> 1
    if ((T(c, m)?.at ?? 0) < a) lo = m + 1
    else hi = m
  }
  let bis = lo - 1
  while ((T(c, bis + 1)?.end ?? Infinity) <= b) bis++
  return roh(c, lo, bis)
}

function zeileBei(c: Ctx, at: number): number {
  let lo = 0
  let hi = c.starts.length - 1
  while (lo < hi) {
    const m = (lo + hi + 1) >> 1
    if ((c.starts[m] ?? 0) <= at) lo = m
    else hi = m - 1
  }
  return lo
}

function melden(c: Ctx, at: number, code: string, schwer: boolean, de: string, en: string): void {
  const z = zeileBei(c, at)
  const start = c.starts[z] ?? 0
  const ende = c.text.indexOf('\n', start)
  if (OK_SICHER.test(c.text.slice(start, ende === -1 ? c.text.length : ende))) return
  const col = at - start + 1
  if (c.funde.some(f => f.line === z + 1 && f.col === col && f.code === code)) return
  c.funde.push({ line: z + 1, col, code, schwer, scanner: t('Logik', 'logic'), text: t(de, en) })
}

// Operand ab Stelle k nach rechts: Wort/Zahl/Text oder (…), danach .x ?.x ->x ::x […] (…)
function rechtsOperand(c: Ctx, k: number): Operand | undefined {
  let i = k
  let ruf = false
  const t0 = T(c, i)
  if (!t0) return undefined
  if (t0.s === '(') {
    const z = c.paar[i] ?? -1
    if (z < 0) return undefined
    i = z + 1
  } else if (istOperandWort(t0)) i++
  else return undefined
  for (;;) {
    const x = T(c, i)
    if (!x) break
    if (ZUGRIFF.has(x.s) && T(c, i + 1)?.art === 'id') i += 2
    else if (x.s === '?.' && T(c, i + 1)?.s === '[') i++
    else if (x.s === '[' || x.s === '(') {
      const z = c.paar[i] ?? -1
      if (z < 0) return undefined
      if (x.s === '(') ruf = true
      i = z + 1
    } else if (x.s === '++' || x.s === '--') {
      ruf = true
      i++
    } else break
  }
  return { von: k, bis: i - 1, ruf }
}

// Operand, der bei Stelle k endet, nach links
function linksOperand(c: Ctx, k: number): Operand | undefined {
  let i = k
  let ruf = false
  for (let schutz = 0; schutz < 200; schutz++) {
    const x = T(c, i)
    if (!x) return undefined
    let von: number
    if (x.s === ']') {
      const o = c.paar[i] ?? -1
      if (o < 1) return undefined
      i = o - 1
      continue
    }
    if (x.s === ')') {
      const o = c.paar[i] ?? -1
      if (o < 0) return undefined
      const v = T(c, o - 1)
      if (v && ((v.art === 'id' && !SCHLUESSEL.has(v.s)) || v.s === ')' || v.s === ']' || v.s === '>')) {
        ruf = true
        i = o - 1
        continue
      }
      von = o
    } else if (istOperandWort(x)) von = i
    else return undefined
    const p = T(c, von - 1)
    if (p && ZUGRIFF.has(p.s)) {
      i = von - 2
      continue
    }
    return { von, bis: k, ruf }
  }
  return undefined
}

// ) schliesst den Kopf von if/while/for/…
function istKopfKlammer(c: Ctx, idx: number): boolean {
  const o = c.paar[idx] ?? -1
  if (o < 1) return false
  const v = T(c, o - 1)
  return !!v && v.art === 'id' && ['if', 'while', 'for', 'foreach', 'using', 'lock', 'fixed'].includes(v.s)
}

function linksGrenzeOk(c: Ctx, idx: number, r: number): boolean {
  const p = T(c, idx)
  if (!p || p.art === 'nl') return true
  if (['(', '[', '{', ',', ';', '}'].includes(p.s)) return true
  if (p.s === ')') return istKopfKlammer(c, idx)
  const q = rang(c, p)
  if (q !== undefined) return q < r
  return p.art === 'id' && GRENZ_WORT.has(p.s)
}

function rechtsGrenzeOk(c: Ctx, idx: number, r: number): boolean {
  const p = T(c, idx)
  if (!p || p.art === 'nl') return true
  if ([')', ']', '}', ',', ';'].includes(p.s)) return true
  // Python: "not in" ist ein Vergleich (bindet stärker als and/or)
  const q = c.sprache === 'py' && p.s === 'not' && T(c, idx + 1)?.s === 'in' ? 9 : rang(c, p)
  return q !== undefined && q <= r
}

// Ein Rumpf ab k: {…} oder eine einzelne Anweisung bis ; (ohne innere Steueranweisung)
function rumpf(c: Ctx, k: number): (Spanne & { block: boolean }) | undefined {
  const x = T(c, k)
  if (!x) return undefined
  if (x.s === '{') {
    const z = c.paar[k] ?? -1
    return z < 0 ? undefined : { von: k, bis: z, block: true }
  }
  if (x.art === 'id' && ['if', 'for', 'foreach', 'while', 'do', 'switch', 'try', 'else', 'case', 'default'].includes(x.s)) return undefined
  let i = k
  while (i < c.tk.length) {
    const y = T(c, i)
    if (!y) return undefined
    if (y.s === ';') return { von: k, bis: i, block: false }
    if (y.s === 'else' && y.art === 'id') return i > k ? { von: k, bis: i - 1, block: false } : undefined
    if (y.s === '(' || y.s === '[' || y.s === '{') {
      const z = c.paar[i] ?? -1
      if (z < 0) return undefined
      i = z + 1
      continue
    }
    if (y.s === ')' || y.s === ']' || y.s === '}') return undefined
    i++
  }
  return undefined
}

// Inhalt eines Rumpfs für den Vergleich: bei {…} ohne die Klammern
function rumpfText(c: Ctx, r: Spanne & { block: boolean }): string {
  return r.block ? roh(c, r.von + 1, r.bis - 1) : roh(c, r.von, r.bis)
}

// ---- Funktionsrümpfe und Schleifenrümpfe (für "break/return einer inneren Schleife/Funktion zählt nicht")
const QUALI = new Set(['const', 'noexcept', 'override', 'mutable', 'final', 'volatile', 'sealed', 'async'])

// Stelle der ) vor dem { einer Funktion (auch mit const/noexcept, TS-Rückgabetyp ": T" oder C++ "-> T"), sonst -1
function kopfKlammer(c: Ctx, k: number): number {
  let j = k - 1
  while (j >= 0 && T(c, j)?.art === 'id' && QUALI.has(T(c, j)?.s ?? '')) j--
  if (T(c, j)?.s === ')') return j
  for (let m = j; m >= 0 && k - m < 24; m--) {
    const x = T(c, m)
    if (!x) return -1
    if (x.s === ':' || x.s === '->') return T(c, m - 1)?.s === ')' ? m - 1 : -1
    if (x.art === 'id' || x.art === 'text' || x.art === 'zahl' || ['.', '<', '>', '[', ']', '|', '&', ',', '?', '*', '::'].includes(x.s)) continue
    return -1
  }
  return -1
}

// Wort vor der ( einer Parameterliste; überspringt <T> bei generischen Methoden
function nameVorKlammer(c: Ctx, o: number): number {
  let n = o - 1
  if (T(c, n)?.s === '>') {
    let d = 0
    for (; n >= 0; n--) {
      const s = T(c, n)?.s
      if (s === '>') d++
      else if (s === '<' && --d === 0) break
      else if (s === ';' || s === '{' || s === '}') return -1
    }
    n--
  }
  return n
}

function istFunktionsKlammer(c: Ctx, k: number): boolean {
  const p = T(c, k - 1)
  if (!p) return false
  if (p.s === '=>') return true
  if (p.art === 'id' && ['get', 'set', 'init', 'add', 'remove'].includes(p.s) && c.sprache === 'cs') return true
  const z = kopfKlammer(c, k)
  if (z < 0) return false
  const o = c.paar[z] ?? -1
  if (o < 1) return false
  const v = T(c, o - 1)
  if (!v) return false
  if (v.s === ']' || v.s === '>') return true
  return v.art === 'id' && !STEUER.has(v.s)
}

function bereiche(c: Ctx): void {
  for (let k = 0; k < c.tk.length; k++) {
    const x = T(c, k)
    if (!x || c.vv[k]) continue
    if (x.art === 'id' && ['for', 'while', 'foreach', 'switch'].includes(x.s) && T(c, k + 1)?.s === '(') {
      const z = c.paar[k + 1] ?? -1
      if (z < 0) continue
      const r = rumpf(c, z + 1)
      if (r) c.schleifen.push({ von: r.von, bis: r.bis })
    } else if (x.art === 'id' && x.s === 'do') {
      const r = rumpf(c, k + 1)
      if (r) c.schleifen.push({ von: r.von, bis: r.bis })
    } else if (x.s === '{' && istFunktionsKlammer(c, k)) {
      const z = c.paar[k] ?? -1
      if (z > k) c.funktionen.push({ von: k, bis: z })
    }
  }
}

const innen = (b: Spanne, aussen: Spanne, e: number): boolean =>
  b.von > aussen.von && b.bis <= aussen.bis && b.von <= e && e <= b.bis
const inFunktion = (c: Ctx, aussen: Spanne, e: number): boolean => c.funktionen.some(b => innen(b, aussen, e))
const inSchleife = (c: Ctx, aussen: Spanne, e: number): boolean => c.schleifen.some(b => innen(b, aussen, e))

// ---- LOGIK-SELBSTVERGLEICH
const SPITZ = ['<', '>']
const VERGLEICH = new Set(['==', '!=', '===', '!==', '<', '>', '<=', '>=', '&&', '||', '-', '/'])
const ERGEBNIS: Record<string, [string, string]> = {
  '==': ['fast immer wahr', 'almost always true'], '===': ['fast immer wahr', 'almost always true'],
  '<=': ['fast immer wahr', 'almost always true'], '>=': ['fast immer wahr', 'almost always true'],
  '!=': ['fast immer falsch', 'almost always false'], '!==': ['fast immer falsch', 'almost always false'],
  '<': ['immer falsch', 'always false'], '>': ['immer falsch', 'always false'],
  '&&': ['gleich dem Ausdruck selbst', 'the same as the expression itself'], '||': ['gleich dem Ausdruck selbst', 'the same as the expression itself'],
  and: ['gleich dem Ausdruck selbst', 'the same as the expression itself'], or: ['gleich dem Ausdruck selbst', 'the same as the expression itself'],
  '-': ['immer 0', 'always 0'], '/': ['immer 1', 'always 1'],
}

function nanKommentar(c: Ctx, at: number): boolean {
  const z = zeileBei(c, at)
  for (const zz of [z, z - 1]) {
    const a = c.starts[zz]
    if (a === undefined) continue
    const e = c.text.indexOf('\n', a)
    const b = e === -1 ? c.text.length : e
    for (const m of c.text.slice(a, b).matchAll(/nan/gi)) if (c.bare[a + (m.index ?? 0)] === ' ') return true
  }
  return false
}

function selbstVergleich(c: Ctx): void {
  for (let k = 1; k < c.tk.length; k++) {
    const x = T(c, k)
    if (!x || c.vv[k]) continue
    const istOp = c.sprache === 'py' ? (x.art === 'op' && VERGLEICH.has(x.s) && x.s !== '&&' && x.s !== '||') || (x.art === 'id' && (x.s === 'and' || x.s === 'or'))
      : x.art === 'op' && VERGLEICH.has(x.s)
    if (!istOp) continue
    const r = rang(c, x)
    if (r === undefined) continue
    const L = linksOperand(c, k - 1)
    const R = rechtsOperand(c, k + 1)
    if (!L || !R || L.ruf || R.ruf) continue
    if (!linksGrenzeOk(c, L.von - 1, r) || !rechtsGrenzeOk(c, R.bis + 1, r)) continue
    // List<List<T>>, Action<Action>, list<list<int> >: spitze Klammern eines Typs, kein Vergleich
    if (c.sprache !== 'py' && SPITZ.includes(x.s) && (SPITZ.includes(T(c, R.bis + 1)?.s ?? '') || SPITZ.includes(T(c, L.von - 1)?.s ?? ''))) continue
    // 5 == 5, 1 == 1: feste Zahlen, gewollt als "immer wahr" (so in der Juliet-Prüfsammlung), kein vergessenes Umbenennen
    if (L.von === L.bis && T(c, L.von)?.art === 'zahl') continue
    const a = roh(c, L.von, L.bis)
    if (!a || a !== roh(c, R.von, R.bis)) continue
    const zeigen = daten(c.text.slice(T(c, L.von)?.at ?? 0, T(c, L.bis)?.end ?? 0), 80)
    const at = T(c, L.von)?.at ?? x.at
    // Gleichheit mit sich selbst bei einem einfachen Namen (x != x, e !== e): so prüft man auf NaN. Gemessen 29.11.2026: alle 21 Stellen
    // dieser Form in echten Ordnern waren NaN-Prüfungen (Object.is-Ersatz in fremden Bibliotheken), keine ein Kopierfehler.
    const gleichheit = ['==', '!=', '===', '!=='].includes(x.s)
    const einfach = L.von === L.bis && T(c, L.von)?.art === 'id'
    if (gleichheit && (einfach || nanKommentar(c, x.at))) {
      melden(c, at, 'LOGIK-SELBSTVERGLEICH', false,
        `${zeigen} ${x.s} ${zeigen} ist eine Prüfung auf NaN oder ein Kopierfehler. Für NaN deutlicher: double.IsNaN / float.IsNaN, Number.isNaN, math.isnan bzw. std::isnan.`,
        `${zeigen} ${x.s} ${zeigen} is a NaN check or a copy-paste error. For NaN clearer: double.IsNaN / float.IsNaN, Number.isNaN, math.isnan or std::isnan.`)
      continue
    }
    const erg = ERGEBNIS[x.s] ?? ['immer gleich', 'always the same']
    melden(c, at, 'LOGIK-SELBSTVERGLEICH', true,
      `gleicher Ausdruck ${zeigen} links und rechts von ${x.s}: das Ergebnis ist ${erg[0]} - meist ein Kopierfehler, eine Seite sollte etwas anderes sein (z. B. b statt a, Y statt X).`,
      `identical expression ${zeigen} on both sides of ${x.s}: the result is ${erg[1]} - usually a copy-paste error, one side should be something else (e.g. b instead of a, Y instead of X).`)
  }
}

// ---- LOGIK-SELBSTZUWEISUNG
// { öffnet einen Codeblock (nicht einen Objekt-Initialisierer new T { … }, with { … }, ein Objekt oder eine Liste)
function blockKlammer(c: Ctx, idx: number): boolean {
  const q = T(c, idx - 1)
  if (!q) return true
  if (q.s === ')') {
    const o = c.paar[idx - 1] ?? -1
    const n = nameVorKlammer(c, o)
    return !(o >= 0 && T(c, n)?.art === 'id' && T(c, n - 1)?.s === 'new')
  }
  if (['=>', '{', '}', ';'].includes(q.s)) return true
  if (q.art === 'id' && ['else', 'try', 'finally', 'do', 'get', 'set', 'init', 'add', 'remove', 'unsafe', 'checked', 'unchecked'].includes(q.s)) return true
  return q.s === ':' && c.sprache !== 'js'
}

function zeilenwechselZwischen(c: Ctx, a: Tok | undefined, b: Tok | undefined): boolean {
  return !!a && !!b && c.text.slice(a.end, b.at).includes('\n')
}

function anweisungsAnfang(c: Ctx, idx: number): boolean {
  const p = T(c, idx)
  if (!p) return true
  if (p.s === ';' || p.s === '}') return true
  if (p.s === '{') return blockKlammer(c, idx)
  if (p.s === ')') return istKopfKlammer(c, idx)
  if (p.art === 'id' && (p.s === 'else' || p.s === 'do')) return true
  return c.sprache === 'js' && zeilenwechselZwischen(c, p, T(c, idx + 1)) && (istOperandWort(p) || p.s === ')' || p.s === ']')
}

function selbstZuweisungC(c: Ctx): void {
  for (let k = 1; k < c.tk.length; k++) {
    const x = T(c, k)
    if (!x || x.s !== '=' || c.vv[k]) continue
    const L = linksOperand(c, k - 1)
    if (!L || L.ruf || T(c, L.von)?.art !== 'id') continue
    if (!anweisungsAnfang(c, L.von - 1)) continue
    const R = rechtsOperand(c, k + 1)
    if (!R || R.ruf) continue
    const n = T(c, R.bis + 1)
    const ende = !n || n.s === ';' || n.s === '}' || (c.sprache === 'js' && zeilenwechselZwischen(c, T(c, R.bis), n))
    if (!ende) continue
    const a = roh(c, L.von, L.bis)
    if (!a || a !== roh(c, R.von, R.bis)) continue
    zuweisungMelden(c, T(c, L.von)?.at ?? x.at, c.text.slice(T(c, L.von)?.at ?? 0, T(c, L.bis)?.end ?? 0))
  }
}

function zuweisungMelden(c: Ctx, at: number, ausdruck: string): void {
  const z = daten(ausdruck, 80)
  melden(c, at, 'LOGIK-SELBSTZUWEISUNG', true,
    `${z} wird sich selbst zugewiesen: das ändert nichts - meist ein Kopier- oder Tippfehler (gemeint war z. B. this.x = x, ein anderer Name oder ein anderer Wert).`,
    `${z} is assigned to itself: this changes nothing - usually a copy-paste or typing error (meant was e.g. this.x = x, another name or another value).`)
}

// ---- LOGIK-GLEICHE-ZWEIGE (C#, JS/TS, C/C++)
function zweigeMeldenRumpf(c: Ctx, at: number): void {
  melden(c, at, 'LOGIK-GLEICHE-ZWEIGE', true,
    'beide Zweige tun genau dasselbe: die Bedingung spielt keine Rolle - meist wurde ein Zweig kopiert und nicht angepasst.',
    'both branches do exactly the same: the condition does not matter - usually one branch was copied and not adjusted.')
}

function zweigeMeldenBedingung(c: Ctx, at: number, bed: string): void {
  const z = daten(bed, 80)
  melden(c, at, 'LOGIK-GLEICHE-ZWEIGE', true,
    `die Bedingung ${z} steht in dieser Kette schon weiter oben: dieser Zweig wird nie erreicht - meist ein Kopierfehler.`,
    `the condition ${z} already appears earlier in this chain: this branch is never reached - usually a copy-paste error.`)
}

function gleicheZweigeC(c: Ctx): void {
  for (let k = 0; k < c.tk.length; k++) {
    const x = T(c, k)
    if (!x || x.art !== 'id' || x.s !== 'if' || c.vv[k] || T(c, k - 1)?.s === 'else') continue
    const bedingungen: string[] = []
    let i = k
    for (let schutz = 0; schutz < 500; schutz++) {
      if (T(c, i + 1)?.s !== '(') break
      const z = c.paar[i + 1] ?? -1
      if (z < 0) break
      const bed = roh(c, i + 2, z - 1)
      if (bed && bedingungen.includes(bed)) zweigeMeldenBedingung(c, T(c, i + 2)?.at ?? 0, c.text.slice(T(c, i + 2)?.at ?? 0, T(c, z - 1)?.end ?? 0))
      bedingungen.push(bed)
      const r = rumpf(c, z + 1)
      if (!r) break
      const j = r.bis + 1
      const e = T(c, j)
      if (e?.art !== 'id' || e.s !== 'else') break
      if (T(c, j + 1)?.s === 'if') {
        i = j + 1
        continue
      }
      const s = rumpf(c, j + 1)
      const a = rumpfText(c, r)
      if (s && a && a === rumpfText(c, s)) zweigeMeldenRumpf(c, e.at)
      break
    }
  }
}

function ternaerC(c: Ctx): void {
  for (let k = 1; k < c.tk.length; k++) {
    const x = T(c, k)
    if (!x || x.s !== '?' || c.vv[k]) continue
    const p = T(c, k - 1)
    if (!p || !(istOperandWort(p) || p.s === ')' || p.s === ']')) continue
    let i = k + 1
    let doppel = -1
    for (; i < c.tk.length; i++) {
      const y = T(c, i)
      if (!y) break
      if (y.s === '(' || y.s === '[' || y.s === '{') {
        const z = c.paar[i] ?? -1
        if (z < 0) break
        i = z
        continue
      }
      if (y.s === ':') {
        doppel = i
        break
      }
      if (['?', ';', '{', '}', ')', ']', ',', '=>'].includes(y.s) || ZUWEISUNG.has(y.s)) break
    }
    if (doppel <= k + 1) continue
    let e = doppel + 1
    let ok = false
    for (; e < c.tk.length; e++) {
      const y = T(c, e)
      if (!y) {
        ok = true
        break
      }
      if (y.s === '(' || y.s === '[' || y.s === '{') {
        const z = c.paar[e] ?? -1
        if (z < 0) break
        e = z
        continue
      }
      if ([';', ',', ')', ']', '}', ':'].includes(y.s)) {
        ok = true
        break
      }
      if (y.s === '?' || y.s === '=>' || ZUWEISUNG.has(y.s)) break
    }
    if (!ok || e <= doppel + 1) continue
    const a = roh(c, k + 1, doppel - 1)
    if (a && a === roh(c, doppel + 1, e - 1)) zweigeMeldenRumpf(c, x.at)
  }
}

// ---- LOGIK-ENDLOS (C#, JS/TS, C/C++)
const AUSGANG = new Set(['return', 'yield', 'throw', 'goto', 'co_return', 'co_yield'])
const AUSGANG_RUF = new Set(['exit', '_exit', '_Exit', 'quick_exit', 'abort', 'terminate', 'ExitProcess', 'ExitThread', 'FailFast', 'Exit',
  'ThrowIfCancellationRequested', 'longjmp'])

function hatAusgang(c: Ctx, b: Spanne): boolean {
  for (let e = b.von; e <= b.bis; e++) {
    const x = T(c, e)
    if (!x || x.art !== 'id') continue
    let art: 'break' | 'fn' | undefined
    // JS: break marke; verlässt die äussere, markierte Schleife
    if (x.s === 'break') art = c.sprache === 'js' && T(c, e + 1)?.art === 'id' && !zeilenwechselZwischen(c, x, T(c, e + 1)) ? 'fn' : 'break'
    else if (AUSGANG.has(x.s) || (AUSGANG_RUF.has(x.s) && T(c, e + 1)?.s === '(')) art = 'fn'
    if (!art) continue
    if (inFunktion(c, b, e)) continue
    if (art === 'break' && inSchleife(c, b, e)) continue
    return true
  }
  return false
}

function endlosMelden(c: Ctx, at: number): void {
  melden(c, at, 'LOGIK-ENDLOS', true,
    'Endlosschleife: im Rumpf steht kein break, return, throw/raise, goto, yield und kein Programmende - die Schleife hört nie auf, das Programm hängt.',
    'infinite loop: the body has no break, return, throw/raise, goto, yield and no program exit - the loop never ends, the program hangs.')
}

function endlosC(c: Ctx): void {
  for (let k = 0; k < c.tk.length; k++) {
    const x = T(c, k)
    if (!x || x.art !== 'id' || (x.s !== 'while' && x.s !== 'for') || c.vv[k] || T(c, k + 1)?.s !== '(') continue
    const z = c.paar[k + 1] ?? -1
    if (z < 0) continue
    let endlos = false
    if (x.s === 'while') {
      const w = z === k + 3 ? T(c, k + 2)?.s : undefined
      endlos = w === 'true' || w === '1' || w === 'TRUE'
    } else {
      const semi: number[] = []
      for (let i = k + 2; i < z; i++) {
        const y = T(c, i)
        if (y && (y.s === '(' || y.s === '[' || y.s === '{')) i = Math.max(i, c.paar[i] ?? i)
        else if (y?.s === ';') semi.push(i)
      }
      endlos = semi.length === 2 && semi[1] === (semi[0] ?? -9) + 1
    }
    if (!endlos) continue
    let b: Spanne | undefined
    let at = x.at
    const vor = T(c, k - 1)
    if (x.s === 'while' && vor?.s === '}') {
      const o = c.paar[k - 1] ?? -1
      if (o > 0 && T(c, o - 1)?.s === 'do') {
        b = { von: o, bis: k - 1 }
        at = T(c, o - 1)?.at ?? at
      }
    }
    if (!b) {
      const r = rumpf(c, z + 1)
      if (!r) continue
      b = { von: r.von, bis: r.bis }
    }
    if (!hatAusgang(c, b)) endlosMelden(c, at)
  }
}

// ---- LOGIK-GRENZE (C#, JS/TS, C/C++)
function grenzeMelden(c: Ctx, at: number, i: string, x: string): void {
  const zi = daten(i, 40)
  const zx = daten(x, 80)
  melden(c, at, 'LOGIK-GRENZE', false,
    `die Schleife läuft mit ${zi} bis einschliesslich zur Länge von ${zx} und liest ${zx}[${i}]: im letzten Durchlauf liegt der Index hinter dem Ende (eins zu viel). Meist ist < statt <= gemeint.`,
    `the loop runs ${zi} up to and including the length of ${zx} and reads ${zx}[${i}]: in the last pass the index is past the end (off by one). Usually < instead of <= is meant.`)
}

function grenzeC(c: Ctx): void {
  for (let k = 0; k < c.tk.length; k++) {
    const x = T(c, k)
    if (!x || x.art !== 'id' || x.s !== 'for' || c.vv[k] || T(c, k + 1)?.s !== '(') continue
    const z = c.paar[k + 1] ?? -1
    if (z < 0) continue
    const semi: number[] = []
    for (let i = k + 2; i < z; i++) {
      const y = T(c, i)
      if (y && (y.s === '(' || y.s === '[' || y.s === '{')) i = Math.max(i, c.paar[i] ?? i)
      else if (y?.s === ';') semi.push(i)
    }
    const s1 = semi[0]
    const s2 = semi[1]
    if (semi.length !== 2 || s1 === undefined || s2 === undefined) continue
    const v = T(c, s1 + 1)
    if (v?.art !== 'id' || T(c, s1 + 2)?.s !== '<=') continue
    let ende = s2 - 1
    if (T(c, ende)?.s === ')' && T(c, ende - 1)?.s === '(' && ['size', 'Count'].includes(T(c, ende - 2)?.s ?? '')) ende -= 2
    else if (!['Length', 'length', 'Count'].includes(T(c, ende)?.s ?? '')) continue
    const punkt = ende - 1
    if (!ZUGRIFF.has(T(c, punkt)?.s ?? '') || punkt <= s1 + 3) continue
    let kette = true
    for (let i = s1 + 3; i < punkt; i++) {
      const y = T(c, i)
      if (!y || !(y.art === 'id' || ZUGRIFF.has(y.s))) kette = false
    }
    if (!kette || T(c, s1 + 3)?.art !== 'id') continue
    const xs = roh(c, s1 + 3, punkt - 1)
    const r = rumpf(c, z + 1)
    if (!r) continue
    // Rumpf prüft die Länge selbst (i < x.Length ? x[i] : …, k === x.length): gewollter Durchlauf bis hinter das Ende
    const laenge = roh(c, s1 + 3, s2 - 1)
    const breite = s2 - 1 - (s1 + 3)
    let selbstGeprueft = false
    for (let j = r.von; j <= r.bis && !selbstGeprueft; j++) selbstGeprueft = roh(c, j, j + breite) === laenge
    if (selbstGeprueft) continue
    for (let j = r.von; j <= r.bis; j++) {
      if (T(c, j)?.s !== '[' || T(c, j + 1)?.s !== v.s || T(c, j + 2)?.s !== ']') continue
      const L = linksOperand(c, j - 1)
      if (!L || L.ruf || roh(c, L.von, L.bis) !== xs) continue
      grenzeMelden(c, T(c, s1 + 1)?.at ?? x.at, v.s, c.text.slice(T(c, s1 + 3)?.at ?? 0, T(c, punkt - 1)?.end ?? 0))
      break
    }
  }
}

// ---- LOGIK-REKURSION (C#, JS/TS, C/C++)
type Art = 'funktion' | 'methode' | 'get' | 'set'
const WAECHTER = new Set(['if', 'else', 'switch', 'case', 'while', 'for', 'foreach', 'do', 'try', 'catch', '?', '&&', '||', '??', 'throw',
  'yield', 'goto', 'break', 'continue', 'when', 'default', 'return', '?.', 'co_return', 'co_yield'])

function bewacht(c: Ctx, von: number, e: number): boolean {
  let s = e
  while (s > von + 1 && ![';', '{', '}'].includes(T(c, s - 1)?.s ?? '')) s--
  for (let i = von + 1; i < e; i++) {
    const x = T(c, i)
    if (!x || !WAECHTER.has(x.s)) continue
    if (x.s === 'return' && i === s) continue
    return true
  }
  return false
}

function teile(c: Ctx, von: number, bis: number): Spanne[] {
  const out: Spanne[] = []
  let a = von
  for (let i = von; i <= bis; i++) {
    const y = T(c, i)
    if (y && (y.s === '(' || y.s === '[' || y.s === '{')) i = Math.max(i, c.paar[i] ?? i)
    else if (y?.s === ',') {
      out.push({ von: a, bis: i - 1 })
      a = i + 1
    }
  }
  if (bis >= von) out.push({ von: a, bis })
  return out
}

// Namen der Parameter einer Liste (zwischen den Klammern); undefined, wenn einer ohne Namen ist
function paramNamen(c: Ctx, von: number, bis: number): string[] | undefined {
  if (bis < von) return []
  if (bis === von && T(c, von)?.s === 'void') return []
  const namen: string[] = []
  for (const p of teile(c, von, bis)) {
    let ende = p.bis
    for (let i = p.von; i <= p.bis; i++) if (T(c, i)?.s === '=') {
      ende = i - 1
      break
    }
    let name: string | undefined
    for (let i = ende; i >= p.von; i--) {
      const y = T(c, i)
      if (y?.art === 'id') {
        name = y.s
        break
      }
    }
    if (!name || SCHLUESSEL.has(name) || p.von === ende) return undefined
    namen.push(name)
  }
  return namen
}

// Ein Parameter heisst wie die Funktion selbst (function e(e) { e(…) }): der Aufruf meint den Parameter, nicht die Funktion
function hatParameter(c: Ctx, von: number, bis: number, name: string): boolean {
  for (let i = von; i <= bis; i++) if (T(c, i)?.art === 'id' && T(c, i)?.s === name) return true
  return false
}

function gleicheArgumente(c: Ctx, offen: number, namen: string[] | undefined): boolean {
  if (!namen) return false
  const z = c.paar[offen] ?? -1
  if (z < 0) return false
  const args = z === offen + 1 ? [] : teile(c, offen + 1, z - 1)
  if (args.length !== namen.length) return false
  return args.every((a, i) => {
    let v = a.von
    if (['ref', 'out', 'in'].includes(T(c, v)?.s ?? '')) v++
    return v === a.bis && T(c, v)?.s === namen[i]
  })
}

function rekursionMelden(c: Ctx, at: number, name: string, eigenschaft: boolean): void {
  const z = daten(name, 60)
  if (eigenschaft) {
    melden(c, at, 'LOGIK-REKURSION', false,
      `die Eigenschaft ${z} liest bzw. setzt sich in ihrem eigenen get/set selbst: das ruft sich ohne Ende selbst auf (Stapelüberlauf). Gemeint ist meist das Feld dahinter (z. B. _wert).`,
      `the property ${z} reads or sets itself in its own get/set: it calls itself endlessly (stack overflow). Usually the backing field (e.g. _value) is meant.`)
  } else {
    melden(c, at, 'LOGIK-REKURSION', false,
      `${z} ruft sich selbst auf, ohne dass vorher eine Bedingung steht: ohne Abbruch endet das im Stapelüberlauf. Abbruchbedingung prüfen (oder war eine andere Funktion bzw. Überladung gemeint?).`,
      `${z} calls itself without a condition before the call: without a stop this ends in a stack overflow. Check the stop condition (or was another function or overload meant?).`)
  }
}

// Stelle e liegt im Ausdrucks-Rumpf eines inneren Lambdas (k => walk(k)): ein Rückruf, kein unbedingter Eigenaufruf
function inLambda(c: Ctx, b: Spanne, e: number): boolean {
  for (let i = e - 1; i > b.von; i--) if (T(c, i)?.s === '=>' && T(c, i + 1)?.s !== '{' && ausdruckEnde(c, i + 1) >= e) return true
  return false
}

function pruefeRekursion(c: Ctx, name: string, art: Art, b: Spanne, namen: string[] | undefined, typ?: string): void {
  for (let e = b.von; e <= b.bis; e++) {
    const x = T(c, e)
    if (!x || x.art !== 'id' || x.s !== name) continue
    if (inFunktion(c, b, e) || inLambda(c, b, e)) continue
    const vor = T(c, e - 1)
    const nach = T(c, e + 1)
    const selbstObj = !!vor && (vor.s === '.' || vor.s === '->') && ['this', 'self'].includes(T(c, e - 2)?.s ?? '')
    const ohneObj = !(vor && ZUGRIFF.has(vor.s)) && vor?.s !== 'new' && vor?.s !== 'function'
    const eigen = c.sprache === 'js' ? selbstObj : ohneObj || selbstObj
    let treffer = false
    if (art === 'funktion') treffer = ohneObj && nach?.s === '('
    else if (art === 'methode') treffer = eigen && nach?.s === '('
    else {
      const nameof = vor?.s === '(' && T(c, e - 2)?.s === 'nameof'
      const typZugriff = typ === name && nach?.s === '.'
      // gleichnamiger Typ: Version v, Version? v, is Version, new Version(…), typeof(Version), <Version>
      const alsTyp = nach?.art === 'id' || (nach?.s === '?' && T(c, e + 2)?.art === 'id') || ['is', 'as', 'new', 'typeof', '<', ':'].includes(vor?.s ?? '')
      treffer = eigen && nach?.s !== '(' && !nameof && !typZugriff && !alsTyp && (art === 'get' || ZUWEISUNG.has(nach?.s ?? ''))
    }
    if (!treffer) continue
    if ((art === 'funktion' || art === 'methode') && c.sprache !== 'js' && !gleicheArgumente(c, e + 1, namen)) continue
    if (bewacht(c, b.von, e)) return
    rekursionMelden(c, x.at, name, art === 'get' || art === 'set')
    return
  }
}

// Ende eines Ausdrucks-Rumpfs nach => (bis ; auf derselben Ebene; bei JS auch Zeilenende)
function ausdruckEnde(c: Ctx, k: number): number {
  for (let i = k; i < c.tk.length; i++) {
    const y = T(c, i)
    if (!y) return i - 1
    if (y.s === '(' || y.s === '[' || y.s === '{') {
      const z = c.paar[i] ?? -1
      if (z < 0) return -1
      i = z
      continue
    }
    if (y.s === ';' || y.s === ',' || y.s === ')' || y.s === ']' || y.s === '}') return i - 1
    // JS ohne Semikolon: eine neue Zeile, die mit einem Wort beginnt, ist eine neue Anweisung
    if (c.sprache === 'js' && i > k && zeilenwechselZwischen(c, T(c, i - 1), y) && (y.art === 'id' || y.art === 'zahl' || y.art === 'text')) return i - 1
  }
  return c.tk.length - 1
}

const MODIFIKATOR = new Set(['public', 'private', 'protected', 'internal', 'static', 'override', 'virtual', 'sealed', 'abstract', 'new',
  'unsafe', 'extern', 'required'])

function typVor(c: Ctx, idx: number): boolean {
  const v = T(c, idx)
  return !!v && ((v.art === 'id' && !STEUER.has(v.s) && v.s !== 'var' && v.s !== 'let' && v.s !== 'const') || ['>', ']', '?', '*', '&'].includes(v.s))
}

function rekursionC(c: Ctx): void {
  for (let k = 0; k < c.tk.length; k++) {
    const x = T(c, k)
    if (!x || c.vv[k]) continue
    // Funktion oder Methode mit Block: name(…) {
    if (x.s === '{') {
      const z = kopfKlammer(c, k)
      if (z < 0) continue
      const o = c.paar[z] ?? -1
      if (o < 1) continue
      const n = nameVorKlammer(c, o)
      const nt = T(c, n)
      if (!nt || nt.art !== 'id' || STEUER.has(nt.s) || SCHLUESSEL.has(nt.s) || ['base', 'this', 'constructor', 'function'].includes(nt.s)) {
        // JS: const f = function (…) { / const f = async (…) => { kommen unten
        continue
      }
      const vor = T(c, n - 1)
      if (vor && (vor.s === 'new' || ZUGRIFF.has(vor.s) || vor.s === '=' || vor.s === '(' || vor.s === ',')) continue
      let art: Art = 'methode'
      if (c.sprache === 'js') art = vor?.s === 'function' ? 'funktion' : vor?.s === 'get' ? 'get' : vor?.s === 'set' ? 'set' : 'methode'
      else if (!typVor(c, n - 1) && vor?.s !== '::') continue
      const b = { von: k, bis: c.paar[k] ?? -1 }
      if (b.bis < 0) continue
      if (hatParameter(c, o + 1, z - 1, nt.s)) continue
      pruefeRekursion(c, nt.s, art, b, paramNamen(c, o + 1, z - 1))
      continue
    }
    // C#: Methode mit Ausdrucks-Rumpf  Typ Name(…) => …;
    if (x.s === '=>' && c.sprache === 'cs' && T(c, k - 1)?.s === ')') {
      const o = c.paar[k - 1] ?? -1
      const n = nameVorKlammer(c, o)
      const nt = T(c, n)
      if (!nt || nt.art !== 'id' || STEUER.has(nt.s) || SCHLUESSEL.has(nt.s) || !typVor(c, n - 1)) continue
      const e = ausdruckEnde(c, k + 1)
      if (e <= k) continue
      pruefeRekursion(c, nt.s, 'methode', { von: k, bis: e }, paramNamen(c, o + 1, k - 2))
      continue
    }
    // C#: Eigenschaft  Typ Name { get … set … }  oder  modifikator Typ Name => …;
    if (c.sprache === 'cs' && x.art === 'id' && !SCHLUESSEL.has(x.s) && typVor(c, k - 1)) {
      const typ = T(c, k - 1)?.s
      const nach = T(c, k + 1)
      if (nach?.s === '{') {
        const z = c.paar[k + 1] ?? -1
        if (z < 0) continue
        for (let i = k + 2; i < z; i++) {
          const w = T(c, i)
          if (!w || w.art !== 'id' || !['get', 'set', 'init'].includes(w.s)) {
            if (w && (w.s === '[' || w.s === '(' || w.s === '{')) i = Math.max(i, c.paar[i] ?? i)
            continue
          }
          const art: Art = w.s === 'get' ? 'get' : 'set'
          const f = T(c, i + 1)
          if (f?.s === '{') {
            const e = c.paar[i + 1] ?? -1
            if (e > 0) pruefeRekursion(c, x.s, art, { von: i + 1, bis: e }, undefined, typ)
            i = Math.max(i, e)
          } else if (f?.s === '=>') {
            const e = ausdruckEnde(c, i + 2)
            if (e > i) pruefeRekursion(c, x.s, art, { von: i + 1, bis: e }, undefined, typ)
          }
        }
      } else if (nach?.s === '=>') {
        let mod = false
        for (let i = k - 2; i >= Math.max(0, k - 8); i--) {
          const w = T(c, i)
          if (!w || [';', '{', '}', ']'].includes(w.s)) break
          if (MODIFIKATOR.has(w.s)) mod = true
        }
        if (!mod) continue
        const e = ausdruckEnde(c, k + 2)
        if (e > k + 1) pruefeRekursion(c, x.s, 'get', { von: k + 1, bis: e }, undefined, typ)
      }
      continue
    }
    // JS: const name = function (…) { … } / const name = (…) => … / const name = x => …
    if (c.sprache === 'js' && x.art === 'id' && ['const', 'let', 'var'].includes(x.s) && T(c, k + 1)?.art === 'id' && T(c, k + 2)?.s === '=') {
      const name = T(c, k + 1)?.s ?? ''
      let j = k + 3
      if (T(c, j)?.s === 'async') j++
      let pfeil = -1
      if (T(c, j)?.s === 'function') {
        if (T(c, j + 1)?.art === 'id') j++
        const z = T(c, j + 1)?.s === '(' ? c.paar[j + 1] ?? -1 : -1
        if (z < 0) continue
        let w = z + 1
        if (T(c, w)?.s === ':') while (w < c.tk.length && T(c, w)?.s !== '{') w++
        const e = T(c, w)?.s === '{' ? c.paar[w] ?? -1 : -1
        if (e > w) pruefeRekursion(c, name, 'funktion', { von: w, bis: e }, undefined)
        continue
      }
      if (T(c, j)?.s === '(') {
        const z = c.paar[j] ?? -1
        if (z < 0 || hatParameter(c, j + 1, z - 1, name)) continue
        pfeil = z + 1
        if (T(c, pfeil)?.s === ':') while (pfeil < c.tk.length && T(c, pfeil)?.s !== '=>' && pfeil - z < 24) pfeil++
      } else if (T(c, j)?.art === 'id') pfeil = j + 1
      if (T(c, pfeil)?.s !== '=>') continue
      if (T(c, pfeil + 1)?.s === '{') {
        const e = c.paar[pfeil + 1] ?? -1
        if (e > pfeil) pruefeRekursion(c, name, 'funktion', { von: pfeil + 1, bis: e }, undefined)
      } else {
        const e = ausdruckEnde(c, pfeil + 1)
        if (e > pfeil) pruefeRekursion(c, name, 'funktion', { von: pfeil, bis: e }, undefined)
      }
    }
  }
}

// ---- Python (zeilenweise: logische Zeilen mit Einzug)
type PyZeile = { von: number; bis: number; einzug: number }

function pyZeilen(bare: string): PyZeile[] {
  const out: PyZeile[] = []
  let tiefe = 0
  let i = 0
  let weiter = false
  let aktuell: PyZeile | undefined
  while (i <= bare.length) {
    let e = bare.indexOf('\n', i)
    if (e === -1) e = bare.length
    const zeile = bare.slice(i, e)
    const anfang = tiefe <= 0 && !weiter
    if (anfang) {
      if (aktuell) out.push(aktuell)
      aktuell = undefined
      if (zeile.trim() !== '') aktuell = { von: i, bis: e, einzug: (/^[ \t]*/.exec(zeile)?.[0] ?? '').replace(/\t/g, '        ').length }
    } else if (aktuell) aktuell.bis = e
    for (const ch of zeile) {
      if (ch === '(' || ch === '[' || ch === '{') tiefe++
      else if (ch === ')' || ch === ']' || ch === '}') tiefe = Math.max(0, tiefe - 1)
    }
    weiter = /\\\s*$/.test(zeile)
    i = e + 1
  }
  if (aktuell) out.push(aktuell)
  return out
}

type PyKopf = { wort: string; bed: Spanne; rest: Spanne }

// Kopf einer Python-Anweisung mit Doppelpunkt: Wort, Bedingung und was nach dem : auf der Zeile steht
function pyKopf(bare: string, z: PyZeile): PyKopf | undefined {
  const s = bare.slice(z.von, z.bis)
  const m = /^[ \t]*(if|elif|else|while|for|def|class|try|except|finally|with|async[ \t]+def|async[ \t]+for|async[ \t]+with)\b/.exec(s)
  if (!m) return undefined
  let tiefe = 0
  for (let i = m[0].length; i < s.length; i++) {
    const ch = s[i]
    if (ch === '(' || ch === '[' || ch === '{') tiefe++
    else if (ch === ')' || ch === ']' || ch === '}') tiefe--
    else if (ch === ':' && tiefe === 0 && s[i + 1] !== '=') {
      if (/\blambda\b/.test(s.slice(m[0].length, i))) return undefined
      return { wort: (m[1] ?? '').replace(/[ \t]+/, ' '), bed: { von: z.von + m[0].length, bis: z.von + i }, rest: { von: z.von + i + 1, bis: z.bis } }
    }
  }
  return undefined
}

// Rumpf eines Kopfs: der Rest der Zeile oder die eingerückten Zeilen danach (Indizes in zs)
function pyRumpf(bare: string, zs: PyZeile[], idx: number, kopf: PyKopf): { inline: boolean; von: number; bis: number; zeilen: number[] } {
  const z = zs[idx]
  if (bare.slice(kopf.rest.von, kopf.rest.bis).trim() !== '') return { inline: true, von: kopf.rest.von, bis: kopf.rest.bis, zeilen: [] }
  const zeilen: number[] = []
  for (let j = idx + 1; j < zs.length; j++) {
    const y = zs[j]
    if (!y || !z || y.einzug <= z.einzug) break
    zeilen.push(j)
  }
  const erste = zs[zeilen[0] ?? -1]
  const letzte = zs[zeilen[zeilen.length - 1] ?? -1]
  return { inline: false, von: erste?.von ?? kopf.rest.bis, bis: letzte?.bis ?? kopf.rest.bis, zeilen }
}

function pythonPruefen(c: Ctx): void {
  const zs = pyZeilen(c.bare)
  const bareVon = (z: PyZeile | undefined): string => (z ? c.bare.slice(z.von, z.bis) : '')
  const umgebend = (idx: number): number => {
    const z = zs[idx]
    for (let j = idx - 1; j >= 0; j--) if ((zs[j]?.einzug ?? 0) < (z?.einzug ?? 0)) return j
    return -1
  }

  for (let idx = 0; idx < zs.length; idx++) {
    const z = zs[idx]
    if (!z) continue
    const s = bareVon(z)
    const kopf = pyKopf(c.bare, z)

    // LOGIK-SELBSTZUWEISUNG
    const zw = /^([ \t]*)([A-Za-z_]\w*(?:[ \t]*\.[ \t]*[A-Za-z_]\w*)*(?:[ \t]*\[[^[\]()\n]*\])?)[ \t]*=(?!=)[ \t]*([A-Za-z_]\w*(?:[ \t]*\.[ \t]*[A-Za-z_]\w*)*(?:[ \t]*\[[^[\]()\n]*\])?)[ \t;]*$/.exec(s)
    if (zw) {
      const lv = z.von + (zw[1] ?? '').length
      const links = c.text.slice(lv, lv + (zw[2] ?? '').length)
      const rv = z.von + s.lastIndexOf(zw[3] ?? '')
      const rechts = c.text.slice(rv, rv + (zw[3] ?? '').length)
      const u = umgebend(idx)
      const imKlassenrumpf = u >= 0 && /^[ \t]*class\b/.test(bareVon(zs[u]))
      const ra = rohZeichen(c, lv, lv + links.length)
      if (ra && ra === rohZeichen(c, rv, rv + rechts.length) && !imKlassenrumpf) zuweisungMelden(c, lv, links)
    }

    if (!kopf) continue

    // LOGIK-GLEICHE-ZWEIGE: if/elif-Kette
    if (kopf.wort === 'if') {
      const bedingungen: string[] = []
      let j = idx
      let k: PyKopf | undefined = kopf
      let vorher: { inline: boolean; von: number; bis: number; zeilen: number[] } | undefined
      for (let schutz = 0; schutz < 500 && k; schutz++) {
        const bed = rohZeichen(c, k.bed.von, k.bed.bis)
        if (k.wort !== 'else') {
          if (bed && bedingungen.includes(bed)) zweigeMeldenBedingung(c, k.bed.von + (/^\s*/.exec(c.text.slice(k.bed.von, k.bed.bis))?.[0].length ?? 0), c.text.slice(k.bed.von, k.bed.bis))
          bedingungen.push(bed)
        }
        const r = pyRumpf(c.bare, zs, j, k)
        if (k.wort === 'else') {
          const a = vorher ? rohZeichen(c, vorher.von, vorher.bis) : ''
          if (a && a === rohZeichen(c, r.von, r.bis)) zweigeMeldenRumpf(c, (zs[j]?.von ?? 0) + (zs[j]?.einzug ?? 0))
          break
        }
        vorher = r
        const naechst = r.inline ? j + 1 : (r.zeilen[r.zeilen.length - 1] ?? j) + 1
        const n = zs[naechst]
        if (!n || n.einzug !== z.einzug) break
        const nk = pyKopf(c.bare, n)
        if (!nk || (nk.wort !== 'elif' && nk.wort !== 'else')) break
        j = naechst
        k = nk
      }
    }

    // LOGIK-ENDLOS: while True / while 1
    if (kopf.wort === 'while' && /^\s*(?:True|1)\s*$/.test(c.bare.slice(kopf.bed.von, kopf.bed.bis))) {
      const r = pyRumpf(c.bare, zs, idx, kopf)
      if (!pyAusgang(c, zs, r)) endlosMelden(c, z.von + z.einzug)
    }

    // LOGIK-GRENZE: for i in range(len(x) + 1) / while i <= len(x)
    const gf = /^[ \t]*for[ \t]+([A-Za-z_]\w*)[ \t]+in[ \t]+range[ \t]*\([ \t]*(?:[^,()]+,[ \t]*)?len[ \t]*\([ \t]*([A-Za-z_][\w.]*)[ \t]*\)[ \t]*\+[ \t]*1[ \t]*\)[ \t]*:/.exec(s)
      ?? /^[ \t]*while[ \t]+([A-Za-z_]\w*)[ \t]*<=[ \t]*len[ \t]*\([ \t]*([A-Za-z_][\w.]*)[ \t]*\)[ \t]*:/.exec(s)
    if (gf) {
      const iName = gf[1] ?? ''
      const xName = gf[2] ?? ''
      const r = pyRumpf(c.bare, zs, idx, kopf)
      const zugriff = new RegExp(`(?<![\\w.])${xName.replace(/\./g, '\\s*\\.\\s*')}\\s*\\[\\s*${iName}\\s*\\]`)
      if (zugriff.test(c.bare.slice(r.von, r.bis))) grenzeMelden(c, z.von + s.indexOf(iName, z.einzug + 3), iName, xName)
    }

    // LOGIK-REKURSION: def name(…):
    const d = /^[ \t]*(?:async[ \t]+)?def[ \t]+([A-Za-z_]\w*)/.exec(s)
    if (d && kopf.wort.endsWith('def')) {
      const name = d[1] ?? ''
      const u = umgebend(idx)
      const methode = u >= 0 && /^[ \t]*class\b/.test(bareVon(zs[u]))
      const deko: string[] = []
      for (let j = idx - 1; j >= 0 && zs[j]?.einzug === z.einzug && /^[ \t]*@/.test(bareVon(zs[j])); j--) deko.push(bareVon(zs[j]).trim())
      const getter = methode && deko.some(x => /^@(?:property|(?:functools\s*\.\s*)?cached_property)\b/.test(x))
      const setter = methode && deko.some(x => new RegExp(`^@${name}\\s*\\.\\s*(?:setter|deleter)\\b`).test(x))
      const muster = getter ? new RegExp(`\\bself\\s*\\.\\s*${name}\\b(?!\\s*\\()`, 'g')
        : setter ? new RegExp(`\\bself\\s*\\.\\s*${name}\\s*=(?!=)`, 'g')
          : methode ? new RegExp(`\\b(?:self|cls)\\s*\\.\\s*${name}\\s*\\(`, 'g')
            : new RegExp(`(?<![\\w.])${name}\\s*\\(`, 'g')
      const r = pyRumpf(c.bare, zs, idx, kopf)
      pyRekursion(c, zs, r, muster, name, getter || setter)
    }
  }
  pyTernaer(c)
  selbstVergleich(c)
}

const PY_AUSGANG = /\b(?:break|return|raise|yield)\b|(?<![\w.])(?:exit|quit)\s*\(|\b(?:sys|os)\s*\.\s*(?:exit|_exit|abort)\s*\(/g

// Schutzschichten im Rumpf: innere Schleifen (für break) und innere Funktionen/Klassen (für alles)
function pySchichten(c: Ctx, zs: PyZeile[], zeilen: number[], jede: (zeile: PyZeile, schicht: { schleife: boolean; funktion: boolean }) => boolean): boolean {
  const stapel: { einzug: number; art: 'schleife' | 'funktion' }[] = []
  for (const j of zeilen) {
    const z = zs[j]
    if (!z) continue
    while (stapel.length && (stapel[stapel.length - 1]?.einzug ?? 0) >= z.einzug) stapel.pop()
    const schleife = stapel.some(x => x.art === 'schleife')
    const funktion = stapel.some(x => x.art === 'funktion')
    const kopf = pyKopf(c.bare, z)
    const art = kopf ? (/def$|^class$/.test(kopf.wort) ? 'funktion' : /for$|^while$/.test(kopf.wort) ? 'schleife' : undefined) : undefined
    if (kopf && art) {
      const inline = c.bare.slice(kopf.rest.von, kopf.rest.bis).trim() !== ''
      if (jede({ von: z.von, bis: kopf.rest.von, einzug: z.einzug }, { schleife, funktion })) return true
      if (inline) {
        if (jede({ von: kopf.rest.von, bis: z.bis, einzug: z.einzug }, { schleife: schleife || art === 'schleife', funktion: funktion || art === 'funktion' })) return true
      } else stapel.push({ einzug: z.einzug, art })
      continue
    }
    if (jede(z, { schleife, funktion })) return true
  }
  return false
}

function pyAusgang(c: Ctx, zs: PyZeile[], r: { inline: boolean; von: number; bis: number; zeilen: number[] }): boolean {
  const pruefe = (z: PyZeile, schicht: { schleife: boolean; funktion: boolean }): boolean => {
    if (schicht.funktion) return false
    for (const m of c.bare.slice(z.von, z.bis).matchAll(PY_AUSGANG)) if (!(m[0] === 'break' && schicht.schleife)) return true
    return false
  }
  if (r.inline) return pruefe({ von: r.von, bis: r.bis, einzug: 0 }, { schleife: false, funktion: false })
  return pySchichten(c, zs, r.zeilen, pruefe)
}

const PY_WAECHTER = /\b(?:if|elif|else|while|for|try|except|and|or|raise|yield|assert|lambda|match|case|break|continue)\b/

function pyRekursion(c: Ctx, zs: PyZeile[], r: { inline: boolean; von: number; bis: number; zeilen: number[] }, muster: RegExp,
  name: string, eigenschaft: boolean): void {
  let gefunden = -1
  let zeileVonTreffer: PyZeile | undefined
  const suche = (z: PyZeile, schicht: { schleife: boolean; funktion: boolean }): boolean => {
    if (schicht.funktion) return false
    muster.lastIndex = 0
    const m = muster.exec(c.bare.slice(z.von, z.bis))
    if (!m) return false
    gefunden = z.von + m.index
    zeileVonTreffer = z
    return true
  }
  if (r.inline) suche({ von: r.von, bis: r.bis, einzug: 0 }, { schleife: false, funktion: false })
  else pySchichten(c, zs, r.zeilen, suche)
  const tz = zeileVonTreffer as PyZeile | undefined
  if (gefunden < 0 || !tz) return
  const davor = c.bare.slice(r.von, tz.von)
  const zeileDavor = c.bare.slice(tz.von, gefunden)
  const zeileDanach = c.bare.slice(gefunden, tz.bis)
  if (PY_WAECHTER.test(davor) || /\breturn\b/.test(davor)) return
  if (PY_WAECHTER.test(zeileDavor) || /\bif\b/.test(zeileDanach)) return
  if (/\breturn\b/.test(zeileDavor.replace(/^\s*return\b/, ''))) return
  rekursionMelden(c, gefunden, name, eigenschaft)
}

// Python: a if c else a
function pyTernaer(c: Ctx): void {
  const STOP_L = new Set(['(', '[', '{', ',', ':', 'return', 'yield', 'lambda', 'else', 'in', 'assert', 'del', 'print'])
  for (let k = 1; k < c.tk.length; k++) {
    const x = T(c, k)
    if (!x || x.art !== 'id' || x.s !== 'if') continue
    const p = T(c, k - 1)
    if (!p || !(istOperandWort(p) || p.s === ')' || p.s === ']' || p.s === '}')) continue
    // else auf derselben Ebene
    let el = -1
    for (let i = k + 1; i < c.tk.length; i++) {
      const y = T(c, i)
      if (!y || y.art === 'nl' || [')', ']', '}', ',', ':'].includes(y.s) || (y.art === 'id' && (y.s === 'for' || y.s === 'if'))) break
      if (y.s === '(' || y.s === '[' || y.s === '{') {
        const z = c.paar[i] ?? -1
        if (z < 0) break
        i = z
        continue
      }
      if (y.art === 'id' && y.s === 'else') {
        el = i
        break
      }
    }
    if (el <= k + 1) continue
    let a = k - 1
    for (; a >= 0; a--) {
      const y = T(c, a)
      if (!y || y.art === 'nl' || STOP_L.has(y.s) || ZUWEISUNG.has(y.s)) break
      if (y.s === ')' || y.s === ']' || y.s === '}') {
        const o = c.paar[a] ?? -1
        if (o < 0) break
        a = o
      }
    }
    let b = el + 1
    for (; b < c.tk.length; b++) {
      const y = T(c, b)
      if (!y || y.art === 'nl' || [')', ']', '}', ',', ':'].includes(y.s) || ZUWEISUNG.has(y.s) || (y.art === 'id' && ['for', 'if', 'else'].includes(y.s))) break
      if (y.s === '(' || y.s === '[' || y.s === '{') {
        const z = c.paar[b] ?? -1
        if (z < 0) break
        b = z
      }
    }
    if (T(c, b)?.art === 'id' && T(c, b)?.s === 'if') continue
    const links = roh(c, a + 1, k - 1)
    if (links && links === roh(c, el + 1, b - 1)) zweigeMeldenRumpf(c, x.at)
  }
}

export function logikfehlerBefunde(text: string, file: string): SFund[] {
  const sprache = spracheVon(file)
  if (!sprache) return []
  const bare = sprache === 'cs' ? csBereinigt(text) : sprache === 'js' ? jsBereinigt(text).bare : sprache === 'py' ? pyBereinigt(text) : cBereinigt(text)
  const tk = zerlegen(bare, sprache)
  const starts = [0]
  for (let i = 0; i < text.length; i++) if (text[i] === '\n') starts.push(i + 1)
  const c: Ctx = { text, bare, sprache, tk, paar: paaren(tk), starts, vv: [], schleifen: [], funktionen: [], funde: [] }
  if (sprache === 'cs' || sprache === 'c') {
    const vvZeile = starts.map((a, i) => /^[ \t]*#/.test(bare.slice(a, starts[i + 1] ?? bare.length)))
    c.vv = tk.map(x => vvZeile[zeileBei(c, x.at)] === true)
  } else c.vv = tk.map(() => false)
  if (sprache === 'py') pythonPruefen(c)
  else {
    bereiche(c)
    selbstVergleich(c)
    selbstZuweisungC(c)
    gleicheZweigeC(c)
    ternaerC(c)
    endlosC(c)
    grenzeC(c)
    rekursionC(c)
  }
  return c.funde.sort((a, b) => a.line - b.line || a.col - b.col)
}
