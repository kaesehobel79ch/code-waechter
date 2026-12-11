// Weitere C/C++-Muster (Bauauftrag Welle 1 vom 28.11.2026, freigegeben von der Benutzer: "Beides ja"; Lückenliste
// Luecken_C_Cpp.txt, Einträge L04, L05, L07, L08, L10). Gilt für .c .cpp .cc .cxx .h .hpp .hxx .inl.
// Ergänzt C-UEBERLAUF und C-FORMAT aus sicherheit.ts mit eigenen Codes; was C-UEBERLAUF schon meldet (gets, strcpy, strcat, sprintf,
// vsprintf, wcscpy, wcscat, _mbscpy, _mbscat, _tcscpy, _tcscat, lstrcpy(A/W), lstrcat(A/W), StrCpy(A/W), StrCat(A/W)), meldet diese
// Datei nicht noch einmal.
//
//   C-UEBERLAUF2        Fehler   scanf, sscanf, fscanf (auch w-, _t- und v-Fassungen) mit %s, %S oder %[ ohne Breite: liest
//                                beliebig viel in einen Puffer fester Grösse. Quellen: SEI CERT STR31-C; Microsoft "Banned
//                                Functions" (Warnung C28719, learn.microsoft.com/windows-hardware/drivers/devtest/28719-banned-api-
//                                usage-use-updated-function-replacement: _tscanf "No bounds checking for outputs"). %*s (nichts
//                                gespeichert) und %20s bleiben still.
//                       Hinweis  strncpy, wcsncpy, _tcsncpy: schreibt keine Endnull, wenn die Quelle so lang ist wie die Grenze
//                                (C28719: strncpy "Limited error detection"). Still, wenn die Funktion danach ziel[...] = 0 setzt.
//   C-PROCESS-START     Fehler   system, _wsystem, _tsystem, popen, _popen, _wpopen, _tpopen, WinExec, ShellExecute(A/W),
//                                ShellExecuteEx(A/W), CreateProcess(A/W) mit einem Befehl, der kein fester Text ist: mit +
//                                zusammengesetzt, std::format/to_string, ein Puffer, den sprintf & Co. mit Werten füllt, ein Parameter
//                                der Funktion oder eine Variable, die daraus gefüllt wird. CWE-78; CERT ENV33-C (system), WIN02-C.
//                       Hinweis  derselbe Aufruf mit festem Text oder einem Wert, dessen Herkunft die Regel nicht sieht.
//   C-HANDLE-VERGLEICH  Fehler   Ergebnis von CreateFile(A/W) oder FindFirstFile(A/W/Ex) wird mit NULL, nullptr oder 0 verglichen
//                                (auch !h und if (h)). Laut Microsoft-Doku (CreateFileW und FindFirstFileW, Abschnitt "Return value",
//                                gelesen 28.11.2026) ist die Rückgabe bei Fehler INVALID_HANDLE_VALUE - die Prüfung greift nie.
//   C-RUECKGABE         Fehler   p = realloc(p, n): schlägt realloc fehl, kommt NULL zurück, der alte Block bleibt bestehen und ist
//                                verloren (Microsoft C6308 REALLOCLEAK, learn.microsoft.com/cpp/code-quality/c6308, gelesen 28.11.2026).
//                       Hinweis  Rückgabe von malloc, calloc, realloc wird in derselben Funktion verwendet, bevor sie auf NULL geprüft
//                                ist (CERT ERR33-C, MEM32-C nicht nachgeschlagen: nur ERR33-C aus der Lückenliste). Rückgabe an den
//                                Aufrufer (return p) und free(p) zählen nicht als Verwendung.
//   C-HANDLE-LECK       Hinweis  CreateFile(A/W), OpenProcess, RegOpenKeyEx(A/W), CreateEvent(A/W/Ex) in eine lokale Variable, aber
//                                kein CloseHandle bzw. RegCloseKey dieser Variable in derselben Funktion. Still, wenn der Handle
//                                zurückgegeben, weitergegeben (= h, std::move, reset, Attach) oder direkt in ein Feld, ein Argument
//                                oder eine Hülle geschrieben wird. CERT FIO42-C; Microsoft C6335 (nur Prozess-Handles).
//   C-PRUEFEN-TEMP      Fehler   Ein Pfad aus dem Temp-Ordner (GetTempPath, GetTempFileName, getenv("TEMP"/"TMP"/"TMPDIR"),
//                                std::filesystem::temp_directory_path, "/tmp/") wird erst auf Vorhandensein geprüft (access,
//                                _access, PathFileExists, GetFileAttributes, stat, std::filesystem::exists) und danach geöffnet,
//                                gelöscht oder verschoben (fopen, CreateFile, DeleteFile, MoveFile, CopyFile, remove, rename, open):
//                                dazwischen kann ein anderes Programm dort eine Datei oder Verknüpfung unterschieben. CERT FIO45-C,
//                                CWE-367, Lückenliste L18 (29.11.2026). Still mit exklusivem Anlegen (CREATE_NEW, O_EXCL,
//                                fopen-Modus mit x).
//                       Hinweis  derselbe Ablauf mit einem anderen Pfad.
//   C-GROESSE-RECHNUNG  Hinweis  malloc(a * b) oder new T[a * b], wenn ein Faktor keine Konstante ist und die Funktion vorher keine
//                                Überlaufprüfung macht (Vergleich mit einer Division, SIZE_MAX, numeric_limits, SizeTMult,
//                                __builtin_mul_overflow ...). CWE-190; CERT INT30-C; Microsoft C26831.
//
// Kommentare, der Inhalt von Zeichenketten und Zeichen (auch R"(...)") und Code in #if 0 zählen nie. Bewusste Stellen:
// "code-waechter:ok SICHERHEIT" in der Zeile des Fundes (wie C-UEBERLAUF/C-FORMAT).
// Die Regeln sehen nur eine Funktion auf einmal und folgen keinem Aufruf in eine andere Funktion.
// Messung 28.11.2026 an allen C/C++-Dateien der Ordner aus dem Bauauftrag: 105'735 Dateien, alle im NIST-Prüfsatz
// Code-Waechter\Juliet (eigene C/C++-Dateien gibt es dort keine); 12,5 s für alle. Rot nur C-RUECKGABE (391, jede ein echtes
// p = realloc(p, n), dessen alter Wert nicht sichtbar NULL ist); C-UEBERLAUF2-, C-PROCESS-START- und C-HANDLE-VERGLEICH-Rot: 0.

import { t } from './i18n'
import { OK_SICHER, zeileVon } from './sicherheit'
import type { SFund } from './sicherheit'

export const CMUSTER_DATEI = /\.(?:c|cpp|cc|cxx|h|hpp|hxx|inl)$/i

// ---- Bereinigen: Kommentare, Inhalt von Zeichenketten/Zeichen und #if-0-Blöcke durch Leerzeichen ersetzen. Anführungszeichen,
// Zeilen und Längen bleiben: jede Stelle im bereinigten Text ist dieselbe Stelle im Original.
export function cmBereinigt(text: string): string {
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
    } else if (c === '"' && text[i - 1] === 'R' && !/[\w]/.test(text[i - 2] ?? '') || c === '"' && text[i - 1] === 'R' && /^(?:u8|[LuU])$/.test(vorWort(text, i - 1))) {
      // roher Text R"trenn(...)trenn"
      const auf = text.indexOf('(', i + 1)
      const trenn = auf === -1 ? '' : text.slice(i + 1, auf)
      if (auf === -1 || trenn.length > 16 || /[\s\\)]/.test(trenn)) {
        i++
        continue
      }
      const zu = text.indexOf(`)${trenn}"`, auf + 1)
      const s = zu === -1 ? text.length : zu + trenn.length + 1
      leer(i + 1, s)
      i = s + 1
    } else if (c === "'" && ziffernTrenner(text, i)) {
      i++
    } else if (c === '"' || c === "'") {
      let k = i + 1
      while (k < text.length && text[k] !== c && text[k] !== '\n') k += text[k] === '\\' ? 2 : 1
      leer(i + 1, k)
      i = k + 1
    } else i++
  }
  return ohneIf0(o.join(''))
}

// Das Wort direkt vor einer Stelle (für die Vorsilben u8R, LR, uR, UR).
function vorWort(text: string, bis: number): string {
  let k = bis
  while (k > 0 && /\w/.test(text[k - 1] ?? '')) k--
  return text.slice(k, bis)
}

// 1'000'000 (C++14): das ' gehört zu einer Zahl, wenn das Wort davor mit einer Ziffer beginnt.
function ziffernTrenner(text: string, i: number): boolean {
  if (!/[0-9a-fA-F]/.test(text[i - 1] ?? '') || !/[0-9a-fA-F]/.test(text[i + 1] ?? '')) return false
  let k = i
  while (k > 0 && /[\w']/.test(text[k - 1] ?? '')) k--
  return /[0-9]/.test(text[k] ?? '')
}

// #if 0 ... (#else | #elif | #endif) leeren, verschachtelte #if mitgezählt. Der #else-Zweig bleibt.
function ohneIf0(code: string): string {
  const zeilen = code.split('\n')
  let tot = 0 // Tiefe innerhalb eines #if 0; 0 = lebendiger Code
  for (let n = 0; n < zeilen.length; n++) {
    const z = zeilen[n] ?? ''
    const p = /^\s*#\s*(\w+)(.*)$/.exec(z)
    const wort = p?.[1] ?? ''
    if (tot === 0) {
      if (wort === 'if' && /^\s*\(?\s*0\s*\)?\s*$/.test(p?.[2] ?? '')) tot = 1
      continue
    }
    if (wort === 'if' || wort === 'ifdef' || wort === 'ifndef') tot++
    else if (wort === 'endif') tot--
    else if ((wort === 'else' || wort === 'elif') && tot === 1) {
      tot = 0
      continue
    }
    if (tot > 0 || wort === 'endif') zeilen[n] = z.replace(/[^\r]/g, ' ')
  }
  return zeilen.join('\n')
}

// ---- Klammerpaare ( ) [ ] { } des bereinigten Texts; -1, wenn keine passende Klammer da ist.
function klammerPaare(code: string): Int32Array {
  const paar = new Int32Array(code.length).fill(-1)
  const stapel: number[] = []
  const gegen: Record<string, string> = { ')': '(', ']': '[', '}': '{' }
  for (let k = 0; k < code.length; k++) {
    const c = code[k] ?? ''
    if (c === '(' || c === '[' || c === '{') stapel.push(k)
    else if (c === ')' || c === ']' || c === '}') {
      // Bis zur passenden Öffnung zurück; fehlt sie (Makro-Tricks), bleibt die Klammer ohne Paar.
      let s = stapel.length - 1
      while (s >= 0 && code[stapel[s] ?? 0] !== gegen[c]) s--
      if (s < 0) continue
      const auf = stapel[s] ?? 0
      stapel.length = s
      paar[auf] = k
      paar[k] = auf
    }
  }
  return paar
}

type Arg = { t: string; at: number }

// Argumente eines Aufrufs ab der öffnenden Klammer, mit Stelle (cArgumente aus sicherheit.ts liefert keine Stellen).
function argumente(code: string, paar: Int32Array, offen: number): Arg[] {
  const zu = paar[offen] ?? -1
  if (zu < 0) return []
  const out: Arg[] = []
  let start = offen + 1
  for (let k = offen + 1; k < zu; k++) {
    const c = code[k]
    if ((c === '(' || c === '[' || c === '{') && (paar[k] ?? -1) > k) k = paar[k] ?? k
    else if (c === ',') {
      out.push({ t: code.slice(start, k), at: start })
      start = k + 1
    }
  }
  const letzter = code.slice(start, zu)
  if (out.length > 0 || letzter.trim() !== '') out.push({ t: letzter, at: start })
  return out
}

// ---- Funktionen: Körper { ... } mit Namen und Parametern.
type Fn = { start: number; ende: number; params: Set<string> }

const KEIN_NAME = new Set(['if', 'for', 'while', 'switch', 'catch', 'return', 'sizeof', 'decltype', 'alignas', 'alignof',
  '__declspec', 'defined', 'typeid', 'static_assert', 'noexcept', 'throw', '__attribute__'])
const NACHSATZ = new Set(['const', 'override', 'final', 'mutable', 'volatile', 'noexcept'])

const vor = (code: string, k: number): number => {
  let j = k
  while (j >= 0 && /\s/.test(code[j] ?? '')) j--
  return j
}

// Bezeichner (mit :: und ~), der an Stelle j endet: [Anfang, Wort]; Anfang = j + 1 und Wort leer, wenn keiner da ist.
function wortBis(code: string, j: number): [number, string] {
  let k = j
  while (k >= 0 && /[\w:~]/.test(code[k] ?? '')) k--
  return [k + 1, code.slice(k + 1, j + 1)]
}

function funktionen(code: string, paar: Int32Array): Fn[] {
  const out: Fn[] = []
  for (let k = 0; k < code.length; k++) {
    if (code[k] !== '{') continue
    const ende = paar[k] ?? -1
    if (ende < 0) continue
    const kopf = kopfVor(code, paar, k)
    if (!kopf) continue
    out.push({ start: k, ende, params: parameterNamen(code.slice(kopf + 1, paar[kopf] ?? kopf)) })
  }
  return out
}

// Öffnende Klammer der Parameterliste vor einem Körper-{, oder undefined (kein Funktionskörper: if, struct, Initialisierer ...).
function kopfVor(code: string, paar: Int32Array, auf: number): number | undefined {
  const nachsatz = (von: number): number => {
    let j = vor(code, von)
    for (let n = 0; n < 8; n++) {
      if (code[j] === ')') {
        const o = paar[j] ?? -1
        const [ws, w] = wortBis(code, vor(code, o - 1))
        if (o >= 0 && (w === 'noexcept' || w === 'throw')) {
          j = vor(code, ws - 1)
          continue
        }
        return j
      }
      if (code[j] === '&') {
        j = vor(code, j - 1)
        continue
      }
      const [ws, w] = wortBis(code, j)
      if (NACHSATZ.has(w)) {
        j = vor(code, ws - 1)
        continue
      }
      return j
    }
    return j
  }
  let j = nachsatz(auf - 1)
  for (let n = 0; n < 64; n++) {
    if (code[j] !== ')' && code[j] !== '}') return undefined
    const o = paar[j] ?? -1
    if (o < 0) return undefined
    const vorO = vor(code, o - 1)
    if (code[j] === ')' && code[vorO] === ']') return o // Lambda [..](..) {
    const [ws, name] = wortBis(code, vorO)
    if (name === '' || /^\d/.test(name)) return undefined
    const davor = vor(code, ws - 1)
    // Initialisierungsliste eines Konstruktors: X(int a) : m(a), n{0} { ... }
    if (code[davor] === ',') {
      j = vor(code, davor - 1)
      continue
    }
    if (code[davor] === ':' && code[davor - 1] !== ':' && !/^(?:public|private|protected)$/.test(wortBis(code, vor(code, davor - 1))[1])) {
      j = nachsatz(davor - 1)
      continue
    }
    if (code[j] !== ')') return undefined
    const letzter = name.split('::').pop() ?? name
    if (KEIN_NAME.has(letzter)) return undefined
    return o
  }
  return undefined
}

function parameterNamen(liste: string): Set<string> {
  const namen = new Set<string>()
  let tiefe = 0
  let start = 0
  const teile: string[] = []
  for (let k = 0; k < liste.length; k++) {
    const c = liste[k]
    if (c === '(' || c === '[' || c === '{' || c === '<') tiefe++
    else if (c === ')' || c === ']' || c === '}' || c === '>') tiefe--
    else if (c === ',' && tiefe === 0) {
      teile.push(liste.slice(start, k))
      start = k + 1
    }
  }
  teile.push(liste.slice(start))
  for (const teil of teile) {
    const ohne = teil.replace(/=[\s\S]*$/, '').replace(/\[[^\]]*\]/g, '').trim()
    const m = /([A-Za-z_]\w*)\s*$/.exec(ohne)
    // Ein einzelnes Wort ist ein Typ ohne Namen (void, int); ein Name braucht einen Typ davor.
    if (m?.[1] && ohne.slice(0, m.index).trim() !== '' && m[1] !== 'void') namen.add(m[1])
  }
  return namen
}

function fnBei(fns: Fn[], at: number): Fn | undefined {
  let best: Fn | undefined
  for (const f of fns) if (f.start < at && at < f.ende && (!best || f.start > best.start)) best = f
  return best
}

// Ein freier Aufruf: nicht obj.f(, obj->f(, Teil eines Namens oder ns::f( (ausser ::f und std::f).
function freierAufruf(code: string, at: number): boolean {
  const c = code[at - 1] ?? ''
  if (/[\w.$]/.test(c)) return false
  if (c === '>' && code[at - 2] === '-') return false
  if (c === ':' && code[at - 2] === ':') {
    const [, w] = wortBis(code, at - 3)
    return w === '' || w === 'std'
  }
  return true
}

const esc = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

// ---- Herkunft eines Ausdrucks
type Herkunft = { art: 'fest' | 'zusammen' | 'parameter' | 'puffer' | 'unbekannt'; name?: string }
const DYNAMISCH = new Set(['zusammen', 'parameter', 'puffer'])

const LITERAL = /^(?:(?:(?:L|u8|u|U)?R?"[^"]*"|(?:_T|TEXT|__T|_TEXT)\s*\(\s*(?:L|u8)?"[^"]*"\s*\))\s*)+$/
const GROESSE = /^(?:\d[\w.']*|sizeof\b[\s\S]*|_countof\b[\s\S]*|ARRAYSIZE\b[\s\S]*|(?:std::)?size\s*\([\s\S]*|[A-Z][A-Z0-9_]*)$/

// Hüllen weg: (x), C-Casts, *_cast<..>(x), .c_str(), .data(), .str(), &x[0], GetBuffer() ...
function schaelen(a: string): string {
  let s = a.trim()
  for (let n = 0; n < 12; n++) {
    const vorher = s
    s = s.replace(/^\(\s*(?:const\s+)?[A-Za-z_][\w\s:]*(?:<[^<>]*>)?[\s*&]*\)\s*(?=[\w(&*])/, '').trim()
    s = s.replace(/^(?:const_cast|static_cast|reinterpret_cast)\s*<[^<>]*(?:<[^<>]*>[^<>]*)*>\s*\(([\s\S]*)\)$/, '$1').trim()
    s = s.replace(/\s*(?:\.|->)\s*(?:c_str|data|str|GetBuffer|GetString|get)\s*\(\s*\)$/, '').trim()
    s = s.replace(/^&\s*([A-Za-z_]\w*)\s*\[\s*0\s*\]$/, '$1').trim()
    if (/^\(([\s\S]*)\)$/.test(s) && klammerAussen(s)) s = s.slice(1, -1).trim()
    if (s === vorher) break
  }
  return s
}

// Umschliesst die erste Klammer den ganzen Text? "(a)+(b)" nein, "((a)+b)" ja.
function klammerAussen(s: string): boolean {
  let tiefe = 0
  for (let k = 0; k < s.length; k++) {
    if (s[k] === '(') tiefe++
    else if (s[k] === ')') {
      tiefe--
      if (tiefe === 0 && k < s.length - 1) return false
    }
  }
  return true
}

// Ein + auf oberster Ebene (nicht ++, nicht +=).
function plusOben(s: string): boolean {
  let tiefe = 0
  for (let k = 0; k < s.length; k++) {
    const c = s[k]
    if (c === '(' || c === '[' || c === '{') tiefe++
    else if (c === ')' || c === ']' || c === '}') tiefe--
    else if (c === '+' && tiefe === 0 && s[k + 1] !== '+' && s[k - 1] !== '+' && s[k + 1] !== '=') return true
  }
  return false
}

// Funktionen, die ihren ersten Argument-Puffer mit Text füllen; format: die übrigen Argumente sind Werte für ein Format.
const SCHREIBER: Record<string, 'format' | 'kopie' | 'anhang'> = {}
for (const f of ['sprintf', 'swprintf', '_stprintf', '_swprintf', 'snprintf', '_snprintf', '_snwprintf', '_sntprintf', 'sprintf_s',
  'swprintf_s', '_stprintf_s', '_snprintf_s', '_snwprintf_s', '_sntprintf_s', 'wsprintf', 'wsprintfA', 'wsprintfW', 'StringCchPrintf',
  'StringCchPrintfA', 'StringCchPrintfW', 'StringCbPrintf', 'StringCbPrintfA', 'StringCbPrintfW', 'StringCchPrintfEx', 'StringCchPrintfExA',
  'StringCchPrintfExW', 'StringCbPrintfEx', 'StringCbPrintfExA', 'StringCbPrintfExW', 'vsprintf', 'vswprintf', 'vsnprintf', '_vsnprintf',
  '_vsnwprintf', 'vsprintf_s', 'vswprintf_s']) SCHREIBER[f] = 'format'
for (const f of ['strcpy', 'wcscpy', '_tcscpy', 'strcpy_s', 'wcscpy_s', '_tcscpy_s', 'strncpy', 'wcsncpy', '_tcsncpy', 'strncpy_s',
  'wcsncpy_s', '_tcsncpy_s', 'lstrcpy', 'lstrcpyA', 'lstrcpyW', 'lstrcpyn', 'lstrcpynA', 'lstrcpynW', 'StringCchCopy', 'StringCchCopyA',
  'StringCchCopyW', 'StringCbCopy', 'StringCbCopyA', 'StringCbCopyW', 'StrCpy', 'StrCpyW', 'StrCpyA']) SCHREIBER[f] = 'kopie'
for (const f of ['strcat', 'wcscat', '_tcscat', 'strcat_s', 'wcscat_s', '_tcscat_s', 'strncat', 'wcsncat', 'strncat_s', 'wcsncat_s',
  'lstrcat', 'lstrcatA', 'lstrcatW', 'StringCchCat', 'StringCchCatA', 'StringCchCatW', 'StringCbCat', 'StringCbCatA', 'StringCbCatW',
  'StrCat', 'StrCatW', 'StrCatA', 'PathAppend', 'PathAppendA', 'PathAppendW', 'PathCombine', 'PathCombineA', 'PathCombineW',
  'PathCchAppend', 'PathCchCombine']) SCHREIBER[f] = 'anhang'
const SCHREIBER_RE = new RegExp(`\\b(${Object.keys(SCHREIBER).join('|')})\\s*\\(`, 'g')

type Kontext = { code: string; paar: Int32Array; fns: Fn[] }

// Sicherheitsscan 04.12.2026 (F35) und Gegenprüfung (G14): Die Herkunft eines Namens hängt von der Stelle nur über "was steht davor"
// ab. Darum je Funktion, Name und Stufe EINMAL alle Ereignisse vorberechnet (Schreiber-Aufrufe, Anhängen, Zuweisungen, je mit
// Endstelle und Ergebnis); eine Abfrage vergleicht dann nur noch Stellen. Vorher las jede Abfrage den Körper bis zur Stelle
// (20000 Mal strcpy + system: 144 s, gemessen 04.12.2026).
type HPlan = {
  schreiberErst: number // Ende des ersten Schreibers in den Puffer (Infinity: keiner)
  schreiberDyn: { ende: number; h: Herkunft } | undefined // erster Schreiber mit fremdem Wert
  zusammenEnde: number // Ende des ersten Anhängens (+=, <<, .append ...)
  zuwErst: number // Ende der ersten Zuweisung mit Wert
  zuwEntscheid: { ende: number; h: Herkunft } | undefined // erste Zuweisung mit fremdem oder unbekanntem Wert
}
const planGemerkt = new WeakMap<Kontext, Map<string, HPlan>>()

function herkunft(ausdruck: string, ctx: Kontext, at: number, tiefe = 0): Herkunft {
  const a = schaelen(ausdruck)
  if (a === '' || /^(?:NULL|nullptr|0)$/.test(a)) return { art: 'fest' }
  if (LITERAL.test(a)) return { art: 'fest' }
  if (plusOben(a)) return { art: 'zusammen' }
  if (/\b(?:std::)?(?:format|to_string|to_wstring)\s*\(|\bfmt::format\s*\(/.test(a)) return { art: 'zusammen' }
  if (!/^[A-Za-z_]\w*$/.test(a)) return { art: 'unbekannt' }
  const fn = fnBei(ctx.fns, at)
  if (!fn) return { art: 'unbekannt' }
  if (fn.params.has(a)) return { art: 'parameter', name: a }
  if (tiefe >= 3) return { art: 'unbekannt' }
  let plaene = planGemerkt.get(ctx)
  if (!plaene) planGemerkt.set(ctx, (plaene = new Map()))
  const schluessel = `${fn.start}|${tiefe}|${a}`
  let plan = plaene.get(schluessel)
  if (!plan) plaene.set(schluessel, (plan = herkunftPlan(a, ctx, fn, tiefe)))
  // Reihenfolge wie bisher: Schreiber, Anhängen, Zuweisungen; gezählt wird nur, was vor der Stelle ganz steht.
  if (plan.schreiberDyn && plan.schreiberDyn.ende <= at) return plan.schreiberDyn.h
  if (plan.zusammenEnde <= at) return { art: 'zusammen' }
  if (plan.zuwEntscheid && plan.zuwEntscheid.ende <= at) return plan.zuwEntscheid.h
  return plan.schreiberErst <= at || plan.zuwErst <= at ? { art: 'fest' } : { art: 'unbekannt' }
}

// Zweite Gegenprüfung 04.12.2026: Bei vielen verschiedenen Puffernamen las jeder Plan den ganzen Körper (quadratisch). Darum je
// Funktion einmal alle Schreiber-Aufrufe nach ihrem Ziel geordnet; Anhängen und Zuweisungen prüft der Plan nur an den Stellen
// des Namens (Verzeichnis stellenVon).
type SchreiberAufruf = { ende: number; art: string; args: Arg[] }
const schreiberGemerkt = new WeakMap<Fn, Map<string, SchreiberAufruf[]>>()
function schreiberVon(ctx: Kontext, fn: Fn, ziel: string): SchreiberAufruf[] {
  let karte = schreiberGemerkt.get(fn)
  if (!karte) {
    karte = new Map()
    for (const m of ctx.code.slice(fn.start, fn.ende).matchAll(SCHREIBER_RE)) {
      const pos = fn.start + (m.index ?? 0)
      const ende = pos + m[0].length
      if (!freierAufruf(ctx.code, pos)) continue
      const args = argumente(ctx.code, ctx.paar, ende - 1)
      const z = schaelen(args[0]?.t ?? '')
      const liste = karte.get(z)
      const eintrag = { ende, art: SCHREIBER[m[1] ?? ''] ?? '', args }
      if (liste) liste.push(eintrag)
      else karte.set(z, [eintrag])
    }
    schreiberGemerkt.set(fn, karte)
  }
  return karte.get(ziel) ?? []
}
const ANHANG_NACH = /\s*(?:\+=|<<|\.\s*(?:append|insert|replace|Format|AppendFormat|Append)\s*\()/y
const ZUW_NACH = /\s*(?:\[[^\]]{0,500}\]\s*)?(?:=(?!=)|(?=[({]))/y

function herkunftPlan(a: string, ctx: Kontext, fn: Fn, tiefe: number): HPlan {
  const plan: HPlan = { schreiberErst: Infinity, schreiberDyn: undefined, zusammenEnde: Infinity, zuwErst: Infinity, zuwEntscheid: undefined }
  // Schreiber, die den Puffer füllen
  for (const { ende, art, args } of schreiberVon(ctx, fn, a)) {
    plan.schreiberErst = Math.min(plan.schreiberErst, ende)
    if (plan.schreiberDyn) continue
    for (const r of args.slice(1)) {
      const s = schaelen(r.t)
      if (s === '' || LITERAL.test(s) || GROESSE.test(s) || /^(?:NULL|nullptr)$/.test(s)) continue
      if (art === 'format' || art === 'anhang') {
        plan.schreiberDyn = { ende, h: { art: 'puffer', name: a } }
        break
      }
      const h = herkunft(r.t, ctx, r.at, tiefe + 1)
      if (DYNAMISCH.has(h.art)) {
        plan.schreiberDyn = { ende, h }
        break
      }
    }
  }
  const stellen = stellenVon(ctx.code, fn, a)
  // Anhängen: a += x;  a << x;  a.append(x) ...
  for (const p of stellen) {
    ANHANG_NACH.lastIndex = p + a.length
    if (!ANHANG_NACH.exec(ctx.code)) continue
    plan.zusammenEnde = ANHANG_NACH.lastIndex
    break
  }
  // Zuweisungen und Anfangswerte: a = x;  T a = x;  T a(x);  T a{x};
  for (const stelle of stellen) {
    if (plan.zuwEntscheid) break
    ZUW_NACH.lastIndex = stelle + a.length
    if (!ZUW_NACH.exec(ctx.code)) continue
    const pos = ZUW_NACH.lastIndex
    // vorher galt die Zuweisung nur, wenn sie samt "(" bzw. "=" vor der Stelle stand
    const ende = ctx.code[pos] === '(' || ctx.code[pos] === '{' ? pos + 1 : pos
    let wert: Arg | undefined
    if (ctx.code[pos] === '(' || ctx.code[pos] === '{') {
      // T a(x) ist eine Erklärung nur mit einem Typ davor (sonst ist es ein Aufruf a(x))
      const [, typ] = wortBis(ctx.code, vor(ctx.code, stelle - 1))
      if (typ === '' || KEIN_NAME.has(typ) || typ === 'return') continue
      const args = argumente(ctx.code, ctx.paar, pos)
      wert = args[0] ? { t: args.map(x => x.t).join(','), at: args[0].at } : undefined
    } else {
      let k = pos
      let tf = 0
      while (k < ctx.code.length) {
        const c = ctx.code[k]
        if (c === '(' || c === '[' || c === '{') tf++
        else if (c === ')' || c === ']' || c === '}') {
          if (tf === 0) break
          tf--
        } else if ((c === ';' || c === ',') && tf === 0) break
        k++
      }
      wert = { t: ctx.code.slice(pos, k), at: pos }
    }
    if (!wert) continue
    plan.zuwErst = Math.min(plan.zuwErst, ende)
    const w = wert.t.trim()
    if (/^\{[\s\S]*\}$/.test(w)) {
      const innen = w.slice(1, -1).trim()
      if (innen === '' || LITERAL.test(innen) || /^0$/.test(innen)) continue
    }
    const h = herkunft(wert.t, ctx, wert.at, tiefe + 1)
    if (DYNAMISCH.has(h.art)) plan.zuwEntscheid = { ende, h: h.art === 'parameter' ? h : { art: h.art, name: h.name ?? a } }
    else if (h.art === 'unbekannt') plan.zuwEntscheid = { ende, h: { art: 'unbekannt' } }
  }
  return plan
}

// ---- Die Regeln

const SCANF: Record<string, number> = { scanf: 0, wscanf: 0, _tscanf: 0, vscanf: 0, vwscanf: 0, sscanf: 1, swscanf: 1, _stscanf: 1,
  fscanf: 1, fwscanf: 1, _ftscanf: 1, vsscanf: 1, vswscanf: 1, vfscanf: 1, vfwscanf: 1 }
const SCANF_RE = new RegExp(`\\b(${Object.keys(SCANF).join('|')})\\s*\\(`, 'g')
const STRNCPY_RE = /\b(strncpy|wcsncpy|_tcsncpy)\s*\(/g

// Erste Umwandlung %s, %S oder %[ ohne Breite und ohne * im Format; undefined, wenn keine da ist.
function scanfOhneBreite(fmt: string): string | undefined {
  for (let k = 0; k < fmt.length; k++) {
    if (fmt[k] !== '%') continue
    if (fmt[k + 1] === '%') {
      k++
      continue
    }
    const m = /^%(\*?)(\d*)(hh|h|ll|l|L|w|I64|I32|I|j|z|t)?([A-Za-z[])/.exec(fmt.slice(k))
    if (!m) continue
    const umw = m[4] ?? ''
    if ((umw === 's' || umw === 'S' || umw === '[') && m[1] === '' && m[2] === '') return m[0]
    k += m[0].length - 1
  }
  return undefined
}

// Inhalt aller Zeichenketten eines Arguments aus dem Original (der bereinigte Text hat dort Leerzeichen).
function literalInhalt(code: string, text: string, arg: Arg): string | undefined {
  if (!LITERAL.test(arg.t.trim())) return undefined
  let out = ''
  let offen = -1
  for (let k = arg.at; k < arg.at + arg.t.length; k++) {
    if (code[k] !== '"') continue
    if (offen < 0) offen = k
    else {
      out += text.slice(offen + 1, k)
      offen = -1
    }
  }
  return out
}

const PROZESS: Record<string, number[]> = { system: [0], _wsystem: [0], _tsystem: [0], popen: [0], _popen: [0], _wpopen: [0],
  _tpopen: [0], WinExec: [0], ShellExecute: [2, 3], ShellExecuteA: [2, 3], ShellExecuteW: [2, 3], CreateProcess: [0, 1],
  CreateProcessA: [0, 1], CreateProcessW: [0, 1], ShellExecuteEx: [], ShellExecuteExA: [], ShellExecuteExW: [] }
const PROZESS_RE = new RegExp(`\\b(${Object.keys(PROZESS).join('|')})\\s*\\(`, 'g')

const HANDLE_FN = /\b(CreateFile|CreateFileA|CreateFileW|FindFirstFile|FindFirstFileA|FindFirstFileW|FindFirstFileEx|FindFirstFileExA|FindFirstFileExW)\s*\(/g
const ALLOC_RE = /\b(malloc|calloc|realloc)\s*\(/g
const LECK_FN: Record<string, 'CloseHandle' | 'RegCloseKey'> = { CreateFile: 'CloseHandle', CreateFileA: 'CloseHandle',
  CreateFileW: 'CloseHandle', OpenProcess: 'CloseHandle', CreateEvent: 'CloseHandle', CreateEventA: 'CloseHandle',
  CreateEventW: 'CloseHandle', CreateEventEx: 'CloseHandle', CreateEventExA: 'CloseHandle', CreateEventExW: 'CloseHandle',
  RegOpenKeyEx: 'RegCloseKey', RegOpenKeyExA: 'RegCloseKey', RegOpenKeyExW: 'RegCloseKey' }
const LECK_RE = new RegExp(`\\b(${Object.keys(LECK_FN).join('|')})\\s*\\(`, 'g')
const UEBERLAUF_PRUEFUNG = /\bSIZE_MAX\b|numeric_limits|\bSize[Tt]Mult\b|\bSIZETMult\b|\bU?Long(?:Long)?Mult\b|\bUIntMult\b|\bDWordMult\b|_mul_overflow|\bckd_mul\b|\bsafe_mul/

// Name links vom = vor einer Stelle (h = f(...), HANDLE h = (HANDLE)f(...), p = static_cast<T*>(malloc(...))); auch T h(f(...)).
function zielVor(code: string, at: number): string | undefined {
  const davor = code.slice(Math.max(0, at - 200), at).replace(/::\s*$/, '')
  const m = /([A-Za-z_]\w*(?:\s*(?:\.|->)\s*[A-Za-z_]\w*)*)\s*(?:\[[^\]]*\]\s*)?=(?![=])\s*(?:\(\s*(?:const\s+)?[A-Za-z_][\w\s:]*[\s*&]*\)\s*|(?:static_cast|reinterpret_cast)\s*<[^<>]*>\s*\(\s*)?$/.exec(davor)
  if (m?.[1]) return m[1].replace(/\s+/g, '')
  const d = /\b(?:HANDLE|HKEY|auto)\s+([A-Za-z_]\w*)\s*[({]\s*$/.exec(davor)
  return d?.[1]
}

// Übergabe an eine andere Funktion: der Name ist das einzige Argument eines Aufrufs f(name), f ist keine Funktion der C-Laufzeit
// oder von Windows, die den Inhalt sofort benutzt. Die Prüfung bzw. das Schliessen liegt dann beim Empfänger (gemessen 28.11.2026
// im Juliet-Prüfsatz: die "Sink"-Funktionen prüfen und schliessen selbst).
const BENUTZT_SOFORT = /^(?:mem\w*|str\w*|wcs\w*|_?mbs\w*|_?tcs\w*|w?printf|puts|fputs|fgets|fgetws|fread|fwrite|\w*ZeroMemory|\w*CopyMemory|\w*FillMemory|\w*MoveMemory|StringC\w+|lstr\w+|printLine|printWLine|SetEvent|ResetEvent|PulseEvent|FlushFileBuffers|SetEndOfFile|GetFileType|CancelIo|sizeof|_msize)$/
function uebergabe(code: string, p: number, laenge: number): boolean {
  // erst die billige Bedingung danach (zweite Gegenprüfung 04.12.2026: g(h,h,...) mit 500000 Stellen las je Stelle 80 Zeichen);
  // ohne Textstück und Suchmuster je Stelle (11.12.2026: in der Laufzeit von Claude Code 2.1.345 sonst über 2 s für 700000 Stellen)
  if (!klammerZuBald(code, p + laenge)) return false
  const davor = /([A-Za-z_]\w*)\s*\(\s*&?\s*$/.exec(code.slice(Math.max(0, p - 80), p))
  return !(!davor?.[1] || KEIN_NAME.has(davor[1]) || BENUTZT_SOFORT.test(davor[1]))
}
// Steht ab p nach Leerraum eine ")" innerhalb von 20 Zeichen (wie /^\s*\)/ auf code.slice(p, p + 20))?
function klammerZuBald(code: string, p: number): boolean {
  const halt = Math.min(code.length, p + 20)
  let k = p
  while (k < halt && istLeer(code.charCodeAt(k))) k++
  return k < halt && code.charCodeAt(k) === 41
}
// Wie /\s/ für ein einzelnes Zeichen (Zeichencode), ohne Suchmuster für die üblichen Zeichen.
function istLeer(c: number): boolean {
  if (c < 128) return c === 32 || (c >= 9 && c <= 13)
  return /\s/.test(String.fromCharCode(c))
}

// Hat «name» vor der Stelle zuletzt NULL bekommen (p = NULL; ... p = realloc(p, n))? Dann ist realloc(NULL, n) wie malloc und
// verliert keinen Block (gemessen 28.11.2026 im Juliet-Prüfsatz: 2'736 von 3'127 roten Stellen waren so). Ein &p dazwischen kann p
// ändern: dann nicht.
function vorherNull(code: string, fn: Fn | undefined, name: string, at: number): boolean {
  if (!fn) return false
  const n = esc(name).replace(/(\\\.|->)/g, '\\s*$1\\s*')
  const vorher = code.slice(fn.start, anweisungsAnfang(code, at))
  let letzte: RegExpExecArray | undefined
  for (const m of vorher.matchAll(new RegExp(`(?<![\\w.>])${n}\\s*=(?!=)\\s*([^;]*);`, 'g'))) letzte = m
  if (!letzte || !/^\s*(?:NULL|nullptr|0)\s*$/.test(letzte[1] ?? '')) return false
  return !new RegExp(`&\\s*${n}(?![\\w])`).test(vorher.slice((letzte.index ?? 0) + letzte[0].length))
}

function anweisungsAnfang(code: string, at: number): number {
  let k = at - 1
  while (k >= 0 && code[k] !== ';' && code[k] !== '{' && code[k] !== '}') k--
  return k + 1
}

// C-HANDLE-LECK, Sicherheitsscan 04.12.2026 (F35) und Gegenprüfung (G14): je Funktion einmal ein Verzeichnis, wo jeder Name steht
// (nicht nach . oder ->), und je Name die Prüfungen nur einmal. Vorher liefen je Handle drei Muster über den ganzen Körper (20000
// Handles: 38 s, gemessen 04.12.2026). Die Umgebung einer Stelle wird höchstens VORLAUF Zeichen zurück gelesen.
const VORLAUF = 2000
// C-HANDLE-VERGLEICH an einer Stelle p des Namens (Länge laenge): Anfang des NULL-Vergleichs, der die Stelle enthält, sonst -1.
// Formen: if (h) / while (h && ...), NULL == h, !h, h == NULL. Zweite Gegenprüfung 04.12.2026: vorher lief je Stelle ein Suchmuster
// über 400 Zeichen (g(h,h,...) mit 500000 Stellen: 0,5 s nur dafür); jetzt nur die Zeichen direkt vor und nach der Stelle.
const NACH_NULL = /\s*(?:==|!=)\s*(?:NULL|nullptr|0)\b/y
const NACH_BEDINGUNG = /\s*(?:\)|&&|\|\|)/y
const NACH_FELD_ODER_AUFRUF = /[.[(]|\s*->/y
const NACH_FELD = /\.|->/y
const NACH_ZUWEISUNG = /\s*(?:=(?!=)|[({])/y
function trifftAb(re: RegExp, code: string, at: number): boolean {
  re.lastIndex = at
  return re.test(code)
}
function vergleichBei(code: string, start: number, p: number, laenge: number): number {
  const e = p + laenge
  const k = vorZeichen(code, start, p)
  const c = k < 0 ? '' : code[k]
  if (c === '(' && trifftAb(NACH_BEDINGUNG, code, e)) {
    const w = vorZeichen(code, start, k)
    const [anfang, wort] = w < 0 ? [-1, ''] : wortBis(code, w)
    if (wort === 'if' || wort === 'while') return anfang
  }
  if (c === '=' && (code[k - 1] === '=' || code[k - 1] === '!') && k - 1 > start && !trifftAb(NACH_FELD, code, e)) {
    const w = vorZeichen(code, start, k - 1)
    const wort = w < 0 ? '' : wortBis(code, w)[1]
    const m = /(?:^|:)(NULL|nullptr|0)$/.exec(wort)
    if (m?.[1]) return w - m[1].length + 1
  }
  if (c === '!' && !trifftAb(NACH_FELD_ODER_AUFRUF, code, e)) return k
  return trifftAb(NACH_NULL, code, e) ? p : -1
}
// Index der ersten Stelle in der aufsteigenden Liste, die nach grenze liegt.
function ersteNach(stellen: number[], grenze: number): number {
  let lo = 0
  let hi = stellen.length
  while (lo < hi) {
    const mitte = (lo + hi) >> 1
    if ((stellen[mitte] ?? 0) <= grenze) lo = mitte + 1
    else hi = mitte
  }
  return lo
}
type Leck = { erklaert: number; geschlossen: boolean; entkommt: boolean; weiter: boolean }
const namenGemerkt = new WeakMap<Fn, Map<string, number[]>>()
const leckGemerkt = new WeakMap<Fn, Map<string, Leck>>()
function stellenVon(code: string, fn: Fn, name: string): number[] {
  let karte = namenGemerkt.get(fn)
  if (!karte) {
    karte = new Map()
    for (const m of code.slice(fn.start, fn.ende).matchAll(/[A-Za-z_]\w*/g)) {
      const p = fn.start + (m.index ?? 0)
      if (p > 0 && wortOderFeld(code.charCodeAt(p - 1))) continue
      const liste = karte.get(m[0])
      if (liste) liste.push(p)
      else karte.set(m[0], [p])
    }
    namenGemerkt.set(fn, karte)
  }
  return karte.get(name) ?? []
}
// Zweite Gegenprüfung 04.12.2026: Je Stelle las leckBild bis VORLAUF Zeichen zurück (g(h,h,...) mit 500000 Stellen: Milliarden
// Schritte). Darum je Funktion einmal vorberechnet, wo vor jeder Stelle die letzte Grenze bzw. das letzte Schlüsselwort beginnt;
// eine Abfrage sucht dann nur noch binär in zwei Trefferlisten.
type LeckKarte = { satzA: Treffer; satzB: Treffer; typWort: Treffer; rueckgabe: Treffer; huelle: Treffer }
const leckKarten = new WeakMap<Fn, LeckKarte>()
// Wie /[\w.>]/ für ein einzelnes Zeichen (Zeichencode).
function wortOderFeld(c: number): boolean {
  return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 46 || c === 62
}
// Die Treffer von re in der Funktion, aufsteigend: ende relativ zu fn.start, anfang absolut. Vorher eine Tabelle mit einem Eintrag
// je Zeichen der Funktion (11.12.2026: fünf Tabellen über 1,4 Millionen Zeichen kosteten in der Laufzeit von Claude Code 2.1.345
// den grössten Teil von H11); die Treffer folgen ohne Überlappung aufeinander, darum genügt die binäre Suche in letzterBis.
type Treffer = { ende: number[]; anfang: number[] }
function letzteVor(code: string, fn: Fn, re: RegExp): Treffer {
  const ende: number[] = []
  const anfang: number[] = []
  for (const m of code.slice(fn.start, fn.ende).matchAll(re)) {
    ende.push((m.index ?? 0) + m[0].length)
    anfang.push(fn.start + (m.index ?? 0))
  }
  return { ende, anfang }
}
// Beginn des letzten Treffers, der bis fn.start + i ganz steht, sonst -1.
function letzterBis(tr: Treffer, i: number): number {
  let lo = 0
  let hi = tr.ende.length
  while (lo < hi) {
    const mitte = (lo + hi) >> 1
    if ((tr.ende[mitte] ?? 0) <= i) lo = mitte + 1
    else hi = mitte
  }
  return lo === 0 ? -1 : (tr.anfang[lo - 1] ?? -1)
}
function leckKarte(code: string, fn: Fn): LeckKarte {
  let k = leckKarten.get(fn)
  if (!k) {
    k = {
      satzA: letzteVor(code, fn, /[;{}()=]/g),
      satzB: letzteVor(code, fn, /;/g),
      typWort: letzteVor(code, fn, /\b(?:HANDLE|HKEY|auto|PHANDLE)\b/g),
      rueckgabe: letzteVor(code, fn, /\breturn\b/g),
      huelle: letzteVor(code, fn, /\b(?:unique_handle|unique_hkey|unique_hfile|unique_event|CHandle|CRegKey|unique_ptr)\b/g),
    }
    leckKarten.set(fn, k)
  }
  return k
}
// Steht im Satz vor p (ab der letzten Grenze, höchstens VORLAUF Zeichen zurück) ein Treffer der Liste wort?
function imSatz(fn: Fn, p: number, grenze: Treffer, wort: Treffer): boolean {
  const i = p - fn.start
  const w = letzterBis(wort, i)
  if (w < 0) return false
  return w >= Math.max(fn.start, p - VORLAUF, letzterBis(grenze, i) + 1)
}
// Letztes Zeichen vor p, das kein Leerraum ist (Index, sonst -1), höchstens VORLAUF zurück.
function vorZeichen(code: string, start: number, p: number): number {
  let k = p - 1
  const halt = Math.max(start, p - VORLAUF)
  while (k >= halt && istLeer(code.charCodeAt(k))) k--
  return k >= halt ? k : -1
}
// Erstes Zeichen ab p, das kein Leerraum ist (sonst Leertext), höchstens VORLAUF weit.
function nachZeichen(code: string, p: number): string {
  let k = p
  const halt = Math.min(code.length, p + VORLAUF)
  while (k < halt && istLeer(code.charCodeAt(k))) k++
  return k < halt ? (code[k] ?? '') : ''
}
// Wort direkt vor der Klammer bei klammer (ohne Leerraum dazwischen), z. B. "CloseHandle" in "CloseHandle (".
function wortVorKlammer(code: string, start: number, klammer: number): string {
  const k = vorZeichen(code, start, klammer)
  return k < 0 ? '' : wortBis(code, k)[1]
}
function leckBild(code: string, fn: Fn, name: string, schliesser: string): Leck {
  let karte = leckGemerkt.get(fn)
  if (!karte) leckGemerkt.set(fn, (karte = new Map()))
  const schluessel = `${schliesser}|${name}`
  const alt = karte.get(schluessel)
  if (alt) return alt
  const b: Leck = { erklaert: Infinity, geschlossen: false, entkommt: false, weiter: false }
  const lk = leckKarte(code, fn)
  const mitBereich = `::${schliesser}`
  for (const p of stellenVon(code, fn, name)) {
    const vk = vorZeichen(code, fn.start, p)
    const vorC = vk < 0 ? '' : (code[vk] ?? '')
    const vorWort = vorC === '(' ? wortVorKlammer(code, fn.start, vk) : ''
    const nachC = nachZeichen(code, p + name.length)
    const imSchliesser = vorWort === schliesser || vorWort.endsWith(mitBereich)
    if (b.erklaert === Infinity && imSatz(fn, p, lk.satzA, lk.typWort)) b.erklaert = p
    const zu = nachC === ')'
    if (zu && imSchliesser) b.geschlossen = true
    if (imSatz(fn, p, lk.satzB, lk.rueckgabe) || (vorC === '=' && ';,)'.includes(nachC) && nachC !== '') ||
      (zu && /(?:^|::)(?:std::move|reset|Attach|attach)$/.test(vorWort)) ||
      (vorC === '(' && (nachC === ',' || nachC === ')') && imSatz(fn, p, lk.satzB, lk.huelle))) b.entkommt = true
    if (!b.weiter && uebergabe(code, p, name.length) && !imSchliesser) b.weiter = true
  }
  karte.set(schluessel, b)
  return b
}

export function cmusterBefunde(text: string, file: string): SFund[] {
  if (!CMUSTER_DATEI.test(file)) return []
  const code = cmBereinigt(text)
  const paar = klammerPaare(code)
  const fns = funktionen(code, paar)
  const ctx: Kontext = { code, paar, fns }
  const roh = text.split(/\r?\n/)
  const funde: SFund[] = []
  const gemeldet = new Set<string>()
  const melden = (at: number, kode: string, schwer: boolean, de: string, en: string) => {
    const nr = zeileVon(code, at)
    if (OK_SICHER.test(roh[nr - 1] ?? '')) return
    const schluessel = `${kode}@${nr}`
    if (gemeldet.has(schluessel)) return
    gemeldet.add(schluessel)
    funde.push({ line: nr, col: at - code.lastIndexOf('\n', at - 1), code: kode, schwer, scanner: t('Muster', 'pattern'), text: t(de, en) })
  }

  // C-UEBERLAUF2: scanf-Familie mit %s/%[ ohne Breite
  for (const m of code.matchAll(SCANF_RE)) {
    const at = m.index ?? 0
    if (!freierAufruf(code, at)) continue
    const args = argumente(code, paar, at + m[0].length - 1)
    const fmtArg = args[SCANF[m[1] ?? ''] ?? 0]
    if (!fmtArg) continue
    const fmt = literalInhalt(code, text, fmtArg)
    const umw = fmt === undefined ? undefined : scanfOhneBreite(fmt)
    if (!umw) continue
    melden(at, 'C-UEBERLAUF2', true,
      `${m[1]}() mit «${umw}» ohne Breite liest beliebig viele Zeichen in den Puffer - ein zu langer Eintrag überschreibt Speicher. Breite angeben (z. B. %63s bei char puffer[64]) oder ${m[1]}_s mit Puffergrösse verwenden.`,
      `${m[1]}() with «${umw}» without a width reads any number of characters into the buffer - a long input overwrites memory. Give a width (e.g. %63s for char buffer[64]) or use ${m[1]}_s with the buffer size.`)
  }
  // C-UEBERLAUF2 (Hinweis): strncpy ohne Endnull
  for (const m of code.matchAll(STRNCPY_RE)) {
    const at = m.index ?? 0
    if (!freierAufruf(code, at)) continue
    const args = argumente(code, paar, at + m[0].length - 1)
    const ziel = schaelen(args[0]?.t ?? '')
    const fn = fnBei(fns, at)
    const nachher = code.slice(paar[at + m[0].length - 1] ?? at, fn ? fn.ende : code.length)
    if (/^[A-Za-z_]\w*(?:(?:\.|->)\w+)*$/.test(ziel) &&
      new RegExp(`(?<![\\w.>])${esc(ziel)}\\s*\\[[^\\]]*\\]\\s*=\\s*(?:0\\b|(?:L|u8|u|U)?'\\s*')`).test(nachher)) continue
    // Grenze strlen(quelle) + 1: die Endnull der Quelle wird mitkopiert
    const quelle = schaelen(args[1]?.t ?? '')
    if (/^[A-Za-z_]\w*$/.test(quelle) && new RegExp(`^(?:strlen|wcslen|_tcslen)\\s*\\(\\s*${quelle}\\s*\\)\\s*\\+\\s*1$`).test((args[2]?.t ?? '').trim())) continue
    melden(at, 'C-UEBERLAUF2', false,
      `${m[1]}() schreibt keine Endnull, wenn die Quelle die Grenze erreicht - der Text läuft danach in fremden Speicher. ${m[1] === 'strncpy' ? 'strncpy_s' : `${m[1]}_s`} oder StringCchCopy verwenden, oder danach ziel[grösse - 1] = 0 setzen.`,
      `${m[1]}() writes no terminating null when the source reaches the limit - the text then runs into foreign memory. Use ${m[1] === 'strncpy' ? 'strncpy_s' : `${m[1]}_s`} or StringCchCopy, or set target[size - 1] = 0 afterwards.`)
  }

  // C-PROCESS-START
  for (const m of code.matchAll(PROZESS_RE)) {
    const at = m.index ?? 0
    const fnName = m[1] ?? ''
    if (!freierAufruf(code, at)) continue
    const args = argumente(code, paar, at + m[0].length - 1)
    if (args.length === 0) continue
    let gefunden: Herkunft | undefined
    if (/^ShellExecuteEx/.test(fnName)) {
      // ShellExecuteEx(&sei): die Felder lpFile und lpParameters der Struktur in derselben Funktion
      const s = /^&?\s*([A-Za-z_]\w*)$/.exec(schaelen(args[0]?.t ?? ''))
      const fn = fnBei(fns, at)
      if (s?.[1] && fn) {
        const feld = new RegExp(`(?<![\\w.>])${esc(s[1])}\\s*(?:\\.|->)\\s*(?:lpFile|lpParameters)\\s*=(?!=)`, 'g')
        for (const f of code.slice(fn.start, at).matchAll(feld)) {
          const pos = fn.start + (f.index ?? 0) + f[0].length
          const wert = code.slice(pos, code.indexOf(';', pos) < 0 ? pos : code.indexOf(';', pos))
          const h = herkunft(wert, ctx, pos)
          if (DYNAMISCH.has(h.art)) {
            gefunden = h
            break
          }
        }
      }
    } else {
      for (const i of PROZESS[fnName] ?? []) {
        const arg = args[i]
        if (!arg) continue
        const h = herkunft(arg.t, ctx, arg.at)
        if (DYNAMISCH.has(h.art)) {
          gefunden = h
          break
        }
      }
    }
    if (gefunden) {
      const grund = gefunden.art === 'parameter'
        ? t(`mit dem Parameter «${gefunden.name}» als Befehl - Text des Aufrufers wird so zum Befehl`, `with the parameter «${gefunden.name}» as command - the caller's text becomes a command`)
        : gefunden.art === 'puffer'
          ? t(`mit einem Puffer${gefunden.name ? ` «${gefunden.name}»` : ''}, den sprintf & Co. mit Werten füllt - Text von aussen wird so zum Befehl`, `with a buffer${gefunden.name ? ` «${gefunden.name}»` : ''} filled with values by sprintf & co. - outside text becomes a command`)
          : t('mit zusammengesetztem Text als Befehl - Text von aussen wird so zum Befehl', 'with concatenated text as command - outside text becomes a command')
      melden(at, 'C-PROCESS-START', true,
        `${fnName}() startet ein Programm ${grund}. Programmpfad fest, Argumente einzeln prüfen und in Anführungszeichen setzen; statt system/popen besser CreateProcessW mit festem lpApplicationName.`,
        `${fnName}() starts a program ${grund}. Fixed program path, check each argument and quote it; instead of system/popen prefer CreateProcessW with a fixed lpApplicationName.`)
    } else {
      melden(at, 'C-PROCESS-START', false,
        `${fnName}() startet ein Programm. Der Befehl ist fester Text oder seine Herkunft ist hier nicht sichtbar: prüfen, dass kein Text von aussen hineinkommt und Pfade mit Leerzeichen in Anführungszeichen stehen.`,
        `${fnName}() starts a program. The command is fixed text or its origin is not visible here: check that no outside text gets in and that paths with spaces are quoted.`)
    }
  }

  // C-HANDLE-VERGLEICH
  const vergleich = (at: number, fnName: string) => melden(at, 'C-HANDLE-VERGLEICH', true,
    `Das Ergebnis von ${fnName}() wird mit NULL/0 geprüft - bei einem Fehler gibt ${fnName}() aber INVALID_HANDLE_VALUE zurück, die Prüfung greift nie und das Programm arbeitet mit einem ungültigen Handle weiter. Mit == INVALID_HANDLE_VALUE prüfen.`,
    `The result of ${fnName}() is checked against NULL/0 - on failure ${fnName}() returns INVALID_HANDLE_VALUE, so the check never fires and the program continues with an invalid handle. Check with == INVALID_HANDLE_VALUE.`)
  for (const m of code.matchAll(HANDLE_FN)) {
    const at = m.index ?? 0
    const fnName = m[1] ?? ''
    if (!freierAufruf(code, at)) continue
    const zu = paar[at + m[0].length - 1] ?? -1
    if (zu < 0) continue
    // direkt: CreateFile(...) == NULL, (h = CreateFile(...)) == NULL, !CreateFile(...)
    if (/^\s*\)?\s*(?:==|!=)\s*(?:NULL|nullptr|0)\b/.test(code.slice(zu + 1, zu + 40)) ||
      /(?:\b(?:NULL|nullptr|0)\s*(?:==|!=)\s*\(?\s*|!\s*\(?\s*)$/.test(code.slice(Math.max(0, at - 40), at).replace(/[A-Za-z_]\w*(?:(?:\.|->)\w+)*\s*=(?!=)\s*$/, ''))) {
      vergleich(at, fnName)
      continue
    }
    const name = zielVor(code, at)
    if (!name) continue
    const fn = fnBei(fns, at)
    const n = esc(name).replace(/(\\\.|->)/g, '\\s*$1\\s*')
    const muster = new RegExp(`(?<![\\w.>])${n}\\s*(?:==|!=)\\s*(?:NULL|nullptr|0)\\b|\\b(?:NULL|nullptr|0)\\s*(?:==|!=)\\s*${n}(?![\\w.]|->)|!\\s*${n}(?![\\w.\\[(]|\\s*->)|\\b(?:if|while)\\s*\\(\\s*${n}\\s*(?:\\)|&&|\\|\\|)`, 'g')
    if (fn && /^[A-Za-z_]\w*$/.test(name)) {
      // Gegenprüfung 04.12.2026 (G14): nur die Stellen des Namens prüfen (Verzeichnis je Funktion), nicht je Handle den ganzen
      // Rest der Funktion (20000 Handles: 24 s, gemessen 04.12.2026). Schluss bei der nächsten Zuweisung an den Namen.
      const stellen = stellenVon(code, fn, name)
      for (let i = ersteNach(stellen, zu); i < stellen.length; i++) {
        const p = stellen[i] ?? 0
        if (trifftAb(NACH_ZUWEISUNG, code, p + name.length)) break
        const a = vergleichBei(code, zu + 1, p, name.length)
        if (a > zu) vergleich(a, fnName)
      }
      continue
    }
    let bereich = code.slice(zu + 1, fn ? fn.ende : code.length)
    const neu = new RegExp(`(?<![\\w.>])${n}\\s*=(?!=)`).exec(bereich)
    if (neu) bereich = bereich.slice(0, neu.index)
    for (const v of bereich.matchAll(muster)) vergleich(zu + 1 + (v.index ?? 0), fnName)
  }

  // C-RUECKGABE
  for (const m of code.matchAll(ALLOC_RE)) {
    const at = m.index ?? 0
    const fnName = m[1] ?? ''
    if (!freierAufruf(code, at)) continue
    const offen = at + m[0].length - 1
    const zu = paar[offen] ?? -1
    if (zu < 0) continue
    const name = zielVor(code, at)
    if (!name) continue
    const args = argumente(code, paar, offen)
    if (fnName === 'realloc' && schaelen(args[0]?.t ?? '').replace(/\s+/g, '') === name && !vorherNull(code, fnBei(fns, at), name, at)) {
      melden(at, 'C-RUECKGABE', true,
        `«${name}» = realloc(${name}, ...): schlägt realloc fehl, kommt NULL zurück und überschreibt «${name}» - der alte Speicherblock ist verloren (Leck). Erst in eine eigene Variable, auf NULL prüfen, dann zuweisen.`,
        `«${name}» = realloc(${name}, ...): if realloc fails it returns NULL and overwrites «${name}» - the old memory block is lost (leak). Assign to a separate variable first, check for NULL, then assign.`)
      continue
    }
    // In derselben Anweisung geprüft: if ((p = malloc(n)) == NULL), if (!(p = malloc(n)))
    const anfang = anweisungsAnfang(code, at)
    let ende = zu
    while (ende < code.length && code[ende] !== ';' && code[ende] !== '{') ende++
    const anweisung = code.slice(anfang, ende)
    if (/\b(?:NULL|nullptr)\b|[=!]=\s*0\b|!\s*\(/.test(anweisung)) continue
    const fn = fnBei(fns, at)
    if (!fn) continue
    const n = esc(name).replace(/(\\\.|->)/g, '\\s*$1\\s*')
    const naechste = new RegExp(`(?<![\\w.>])${n}(?![\\w]|\\s*::)`).exec(code.slice(ende, fn.ende))
    if (!naechste) continue
    const p = ende + naechste.index
    const davor = code.slice(Math.max(fn.start, p - 60), p)
    const danach = code.slice(p + naechste[0].length, p + naechste[0].length + 40)
    const geprueft = /!\s*\(?\s*$/.test(davor) || /^\s*(?:==|!=)\s*(?:NULL|nullptr|0)\b/.test(danach) ||
      /\b(?:NULL|nullptr|0)\s*(?:==|!=)\s*$/.test(davor) ||
      (/(?:\b(?:if|while)\s*\(|&&|\|\|)\s*\(?\s*$/.test(davor) && /^\s*(?:\)|&&|\|\||\?)/.test(danach)) || /^\s*\?/.test(danach) ||
      /\breturn\s*$/.test(davor) || /\bfree\s*\(\s*$/.test(davor) || uebergabe(code, p, naechste[0].length) ||
      (/(?<![=!<>])=\s*$/.test(davor) && /^\s*;/.test(danach)) // Kopie in eine andere Variable (q = p;): die Prüfung folgt dort
    if (geprueft) continue
    melden(at, 'C-RUECKGABE', false,
      `Die Rückgabe von ${fnName}() in «${name}» wird verwendet, ohne vorher auf NULL geprüft zu sein - fehlt Speicher, stürzt das Programm ab. Direkt danach prüfen: if (${name} == NULL) { ... }.`,
      `The return value of ${fnName}() in «${name}» is used without a NULL check first - when memory runs out, the program crashes. Check right after: if (${name} == NULL) { ... }.`)
  }

  // C-HANDLE-LECK
  for (const m of code.matchAll(LECK_RE)) {
    const at = m.index ?? 0
    const fnName = m[1] ?? ''
    if (!freierAufruf(code, at)) continue
    const fn = fnBei(fns, at)
    if (!fn) continue
    let name: string | undefined
    if (LECK_FN[fnName] === 'RegCloseKey') {
      const args = argumente(code, paar, at + m[0].length - 1)
      const a = /^&\s*([A-Za-z_]\w*)$/.exec((args[4]?.t ?? '').trim())
      name = a?.[1]
    } else {
      name = zielVor(code, at)
    }
    if (!name || !/^[A-Za-z_]\w*$/.test(name) || /^m_/.test(name) || fn.params.has(name)) continue
    const schliesser = LECK_FN[fnName] ?? 'CloseHandle'
    const b = leckBild(code, fn, name, schliesser)
    // nur lokale Variablen (sonst ist es ein Feld oder ein globaler Wert): eine Erklärung HANDLE/HKEY/auto ... name bis zur Stelle
    if (b.erklaert + name.length > at + 1) continue
    if (b.geschlossen || b.entkommt || b.weiter) continue
    melden(at, 'C-HANDLE-LECK', false,
      `${fnName}() öffnet «${name}», aber diese Funktion schliesst es nie mit ${schliesser}(${name}) - jeder Aufruf lässt einen Handle offen (Datei bleibt gesperrt, Handles gehen aus). ${schliesser} auf jedem Weg aufrufen oder eine Hülle wie wil::unique_handle nehmen.`,
      `${fnName}() opens «${name}», but this function never closes it with ${schliesser}(${name}) - every call leaks a handle (file stays locked, handles run out). Call ${schliesser} on every path or use a wrapper such as wil::unique_handle.`)
  }

  // C-GROESSE-RECHNUNG
  const groesse = (at: number, ausdruck: string, wo: string) => {
    const faktoren = faktorenOben(ausdruck)
    if (faktoren.length < 2) return
    const fn = fnBei(fns, at)
    const vorher = code.slice(fn ? fn.start : 0, at)
    const offen = faktoren.filter(f => !konstante(f, code, vorher))
    if (offen.length === 0) return
    if (UEBERLAUF_PRUEFUNG.test(vorher)) return
    for (const f of offen) {
      const n = esc(f)
      if (/^[A-Za-z_]\w*$/.test(f) && new RegExp(`(?<![\\w.>])${n}\\b[^;{}]*[<>]=?[^;{}]*\\/|\\/[^;{}]*[<>]=?[^;{}]*(?<![\\w.>])${n}\\b`).test(vorher)) return
      // Obergrenze mit einer Konstanten vorher (if (n > MAX) return; if (n < 100) ...)
      // (n > 0 ist keine Obergrenze und zählt nicht; n > MAX nur mit Abbruch return/throw/exit/goto danach)
      const k = '(?:\\d[\\w.]*|[A-Z_][A-Z0-9_]*\\b)'
      if (/^[A-Za-z_]\w*$/.test(f) && new RegExp(`(?<![\\w.>])${n}\\s*<=?\\s*${k}|\\b${k}\\s*>=?\\s*${n}\\b|(?<![\\w.>])${n}\\s*>=?\\s*${k}[^;{}]*\\)\\s*\\{?\\s*(?:return|throw|exit|goto|abort)\\b`).test(vorher)) return
    }
    melden(at, 'C-GROESSE-RECHNUNG', false,
      `${wo}: die Grösse «${ausdruck.trim().replace(/\s+/g, ' ')}» wird multipliziert, ohne vorher auf Überlauf zu prüfen - bei grossen Werten läuft die Zahl über, es wird zu wenig Speicher geholt und danach darüber hinaus geschrieben. Vorher prüfen (z. B. if (n > SIZE_MAX / sizeof(T))) oder calloc(n, grösse) nehmen.`,
      `${wo}: the size «${ausdruck.trim().replace(/\s+/g, ' ')}» is multiplied without an overflow check - with large values the number wraps, too little memory is allocated and later overwritten. Check first (e.g. if (n > SIZE_MAX / sizeof(T))) or use calloc(n, size).`)
  }
  for (const m of code.matchAll(/\bmalloc\s*\(/g)) {
    const at = m.index ?? 0
    if (!freierAufruf(code, at)) continue
    const args = argumente(code, paar, at + m[0].length - 1)
    if (args.length === 1 && args[0]) groesse(at, args[0].t, 'malloc')
  }
  for (const m of code.matchAll(/\bnew\b\s*(?:\(\s*std::nothrow\s*\)\s*)?[A-Za-z_][\w:]*(?:\s*<[^;{}()]*?>)?[\s*]*\[/g)) {
    const at = m.index ?? 0
    const auf = at + m[0].length - 1
    const zu = paar[auf] ?? -1
    if (zu < 0) continue
    groesse(at, code.slice(auf + 1, zu), 'new[]')
  }

  // C-PRUEFEN-TEMP / C-PRUEFEN-DANN-BENUTZEN: erst geprüft, dann benutzt (CERT FIO45-C)
  for (const m of code.matchAll(C_PRUEF_RE)) {
    const at = m.index ?? 0
    if (!m[0].includes('::') && !freierAufruf(code, at)) continue
    const args = argumente(code, paar, at + m[0].length - 1)
    const name = schaelen(args[0]?.t ?? '')
    if (!/^[A-Za-z_]\w*(?:(?:\.|->)\w+)*$/.test(name)) continue
    const fn = fnBei(fns, at)
    const bis = fn ? fn.ende : code.length
    const temp = cTempNamen(text, code, paar, fn ? fn.start : 0, at).has(name)
    for (const u of code.slice(at + m[0].length, bis).matchAll(C_BENUTZ_RE)) {
      const wo = at + m[0].length + (u.index ?? 0)
      if (!u[0].includes('::') && !freierAufruf(code, wo)) continue
      const ua = argumente(code, paar, wo + u[0].length - 1)
      const pfadArg = ua[/^fopen_s$|^_wfopen_s$|^_tfopen_s$/.test(u[1] ?? '') ? 1 : 0]
      if (!pfadArg || schaelen(pfadArg.t) !== name) continue
      const alle = ua.map(a => a.t).join(',')
      const modus = /fopen/.test(u[1] ?? '') ? literalInhalt(code, text, ua[/_s$/.test(u[1] ?? '') ? 2 : 1] ?? { t: '', at: 0 }) : undefined
      if (/\bCREATE_NEW\b|\bO_EXCL\b/.test(alle) || (modus !== undefined && modus.includes('x'))) continue
      if (temp) {
        melden(wo, 'C-PRUEFEN-TEMP', true,
          `«${name}» liegt im Temp-Ordner, wird erst auf Vorhandensein geprüft und danach mit ${u[1]}() benutzt: dazwischen kann ein anderes Programm dort eine Datei oder Verknüpfung unterschieben (CERT FIO45-C, CWE-367). Exklusiv anlegen (CREATE_NEW, O_EXCL, fopen-Modus "wx") oder einen eigenen, zufälligen Unterordner nehmen.`,
          `«${name}» is in the temp folder, is checked for existence and then used with ${u[1]}(): another program can plant a file or link there in between (CERT FIO45-C, CWE-367). Create it exclusively (CREATE_NEW, O_EXCL, fopen mode "wx") or use an own random subfolder.`)
      } else {
        melden(wo, 'C-PRUEFEN-DANN-BENUTZEN', false,
          `«${name}» wird erst auf Vorhandensein geprüft und danach mit ${u[1]}() benutzt: dazwischen kann die Datei verschwinden oder ersetzt werden (CERT FIO45-C). Direkt öffnen und den Rückgabewert prüfen.`,
          `«${name}» is checked for existence and then used with ${u[1]}(): the file can vanish or be replaced in between (CERT FIO45-C). Open it directly and check the return value.`)
      }
    }
  }

  return funde.sort((a, b) => a.line - b.line || a.col - b.col)
}

// ---- C-PRUEFEN-*: Prüfaufrufe, Benutzungen und Pfade aus dem Temp-Ordner
const C_PRUEF_RE = /\b(access|_access|_waccess|_access_s|_waccess_s|_taccess|PathFileExists|PathFileExistsA|PathFileExistsW|GetFileAttributes|GetFileAttributesA|GetFileAttributesW|stat|_stat|_stat64|_wstat|_wstat64|lstat)\s*\(|\b(?:std\s*::\s*)?filesystem\s*::\s*(exists)\s*\(|\bfs\s*::\s*(exists)\s*\(/g
const C_BENUTZ_RE = /\b(fopen|_wfopen|_tfopen|fopen_s|_wfopen_s|_tfopen_s|freopen|CreateFile|CreateFileA|CreateFileW|DeleteFile|DeleteFileA|DeleteFileW|MoveFile|MoveFileA|MoveFileW|MoveFileEx|MoveFileExA|MoveFileExW|CopyFile|CopyFileA|CopyFileW|remove|_wremove|_tremove|unlink|_unlink|_wunlink|rename|_wrename|open|_open|_wopen|_topen)\s*\(/g
const C_TEMP = /\bGetTempPath[AW]?\b|\bGetTempPath2[AW]?\b|\bGetTempFileName[AW]?\b|\b_?w?getenv(?:_s)?\s*\(\s*(?:L|u8)?"(?:TEMP|TMP|TMPDIR)"|\b_tgetenv\s*\(\s*_T\s*\(\s*"(?:TEMP|TMP)"|\btemp_directory_path\b|"\/tmp\//

// Namen, die in der Funktion vor der Prüfung aus dem Temp-Ordner gefüllt werden. Markiert wird nur das ZIEL: die linke Seite einer
// Zuweisung (char *t = getenv("TMP"), auto p = temp_directory_path() / "a") bzw. der Puffer, den eine Füllfunktion beschreibt
// (GetTempPath(n, puffer): 2. Argument; GetTempFileName(…, ziel): 4.; strcpy, strcat, sprintf, PathCombine, StringCch… : 1.), wenn
// die Quelle eine Temp-Quelle oder ein schon markierter Name ist (auch t.c_str(), t.data()). Zwei Runden für Ketten. Gegenprüfung
// 30.11.2026: vorher markierte ein Satz alle seine Wörter (MAX_PATH, char …) und machte so fremde Pfade zu Temp-Pfaden.
// Im Originaltext gesucht, weil die Temp-Quellen Texte sind ("TEMP", "/tmp/"); cmBereinigt lässt Längen und Zeilen gleich.
const C_FUELLER: Record<string, number> = {
  strcpy: 0, strcpy_s: 0, strncpy: 0, strncpy_s: 0, strcat: 0, strcat_s: 0, strncat: 0, strncat_s: 0, wcscpy: 0, wcscpy_s: 0,
  wcscat: 0, wcscat_s: 0, _tcscpy: 0, _tcscpy_s: 0, _tcscat: 0, _tcscat_s: 0, lstrcpy: 0, lstrcpyA: 0, lstrcpyW: 0, lstrcat: 0,
  lstrcatA: 0, lstrcatW: 0, sprintf: 0, sprintf_s: 0, snprintf: 0, _snprintf: 0, swprintf: 0, swprintf_s: 0, _stprintf: 0,
  _stprintf_s: 0, StringCchCopy: 0, StringCchCopyA: 0, StringCchCopyW: 0, StringCchCat: 0, StringCchCatA: 0, StringCchCatW: 0,
  StringCchPrintf: 0, StringCchPrintfA: 0, StringCchPrintfW: 0, PathCombine: 0, PathCombineA: 0, PathCombineW: 0, PathCchCombine: 0,
  memcpy: 0, wmemcpy: 0, GetTempPath: 1, GetTempPathA: 1, GetTempPathW: 1, GetTempPath2: 1, GetTempPath2A: 1, GetTempPath2W: 1,
  GetTempFileName: 3, GetTempFileNameA: 3, GetTempFileNameW: 3,
}
const C_FUELLER_RE = new RegExp(`\\b(${Object.keys(C_FUELLER).join('|')})\\s*\\(`, 'g')

function cTempNamen(text: string, code: string, paar: Int32Array, von: number, bis: number): Set<string> {
  const namen = new Set<string>()
  const enthaelt = (a: number, b: number): boolean =>
    C_TEMP.test(text.slice(a, b)) || [...code.slice(a, b).matchAll(/[A-Za-z_]\w*/g)].some(w => namen.has(w[0]))
  for (let runde = 0; runde < 2; runde++) {
    for (const m of code.slice(von, bis).matchAll(C_FUELLER_RE)) {
      const at = von + (m.index ?? 0)
      if (!freierAufruf(code, at)) continue
      const args = argumente(code, paar, at + m[0].length - 1)
      const zi = C_FUELLER[m[1] ?? ''] ?? 0
      const ziel = schaelen(args[zi]?.t ?? '')
      if (!/^[A-Za-z_]\w*$/.test(ziel)) continue
      if ((/^GetTempPath/.test(m[1] ?? '')) || args.some((a, k) => k !== zi && enthaelt(a.at, a.at + a.t.length))) namen.add(ziel)
    }
    for (const m of code.slice(von, bis).matchAll(/([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)?=(?!=)([^;{}]*)/g)) {
      const rhs = m[2] ?? ''
      const rhsAt = von + (m.index ?? 0) + m[0].length - rhs.length
      if (enthaelt(rhsAt, rhsAt + rhs.length)) namen.add(m[1] ?? '')
    }
  }
  return namen
}

// Faktoren eines Ausdrucks an binären * auf oberster Ebene; ein Ausdruck ohne * gibt einen Faktor.
function faktorenOben(s: string): string[] {
  const out: string[] = []
  let tiefe = 0
  let start = 0
  for (let k = 0; k < s.length; k++) {
    const c = s[k]
    if (c === '(' || c === '[' || c === '{') tiefe++
    else if (c === ')' || c === ']' || c === '}') tiefe--
    else if (c === '-' && s[k + 1] === '>') k++
    else if (c === '*' && tiefe === 0 && s[k + 1] !== '=') {
      const j = vor(s, k - 1)
      if (j >= 0 && /[\w)\]]/.test(s[j] ?? '')) {
        out.push(s.slice(start, k).trim())
        start = k + 1
      }
    } else if ((c === '+' || c === '-' || c === '<' || c === '>' || c === '?' || c === '/') && tiefe === 0) {
      // eine Summe oder ein Vergleich oben: kein reines Produkt, die Regel bleibt still
      return [s.trim()]
    }
  }
  out.push(s.slice(start).trim())
  return out
}

// Konstant: Zahl, sizeof, _countof, ARRAYSIZE, GROSS_GESCHRIEBENER Name, ein Ausdruck nur daraus ((10+1)), eine const/constexpr- oder
// #define-Konstante der Datei, oder eine Variable, die in der Funktion zuletzt vor der Stelle eine Zahl bekam (n = 20; ... n * 4).
function konstante(f: string, code: string, vorher: string): boolean {
  const s = f.replace(/^\(\s*([\s\S]*?)\s*\)$/, '$1').trim()
  const rest = s.replace(/\bsizeof\s*\([^()]*\)|\b(?:_countof|ARRAYSIZE)\s*\([^()]*\)|\bsizeof\s+\w+|\b\d[\w.']*|\b[A-Z][A-Z0-9_]*\b/g, '')
  if (/^[\s+\-*/%()]*$/.test(rest)) return true
  if (!/^[A-Za-z_]\w*$/.test(s)) return false
  if (new RegExp(`\\b(?:constexpr|const)\\b[^;=()]*\\b${s}\\s*=\\s*[\\d(]|#\\s*define\\s+${s}\\b`).test(code)) return true
  let letzte: string | undefined
  for (const m of vorher.matchAll(new RegExp(`(?<![\\w.>])${s}\\s*=(?!=)\\s*([^;]*);`, 'g'))) letzte = m[1]
  return letzte !== undefined && /^\s*\d[\w.']*\s*$/.test(letzte)
}
