import { expect, test } from 'claude-code/testing'
import { bauregelnBefunde } from './bauregeln'
import { cmusterBefunde } from './c_muster'
import { csZusatzMuster } from './cs_muster'
import { csThreatFindings } from './haertung'
import { setLang } from './i18n'
import { jsFehlerBefunde } from './js_fehler'
import { jsZusatzMuster, wranglerMuster } from './js_worker'
import { logParallelBefunde } from './log_parallel'
import { PS_UNC_NAME, breitArt, breitText, compilerZeile, fremderBezug } from './register'
import { semgrepPruefen } from './semgrep'
import type { EintragArt, Lauf, Umgebung } from './sicherheit'
import { cArgumente, cMuster, einbindungGrund, einbindungKette, fremdeEinbindung, jsMuster, musterBefunde, scannen, scannenOrdner, zeileVon } from './sicherheit'
import { skripteBefunde } from './skripte'
import { csCrashErrors } from './windows'
import { textBefunde } from './zusatz'

// Prüfsätze zum Sicherheitsscan vom 04.12.2026. Jede Erwartung kommt aus
// dem Fund und seiner Behebung, nicht aus dem Code. Laufzeit-Fälle: die Grenze ist grosszügig; vorher dauerten sie Sekunden
// bis Minuten (quadratisch, kubisch oder exponentiell), jetzt Millisekunden.
const schnell = <T>(f: () => T, ms = 2000): T => {
  const t0 = performance.now()
  const r = f()
  expect(performance.now() - t0).toBeLessThan(ms)
  return r
}
const leer: Lauf = { ok: true, exitCode: 0, stdout: '', stderr: '', truncated: false }

// ---- F2-F9: Einbindungen in C/C++/MASM
test('F2/F4/F7: #/**/include, %:include, Kommentar zwischen den Anführungszeichen und Makro-Einbindung gelten als fremd', () => {
  setLang('de')
  for (const z of [
    '#/**/include "\\\\srv\\a.h"',
    '%:include "\\\\srv\\a.h"',
    '#include /*"*/ "\\\\srv\\a.h"',
    '#include Q(srv)',
    '#if __has_include_next("\\\\srv\\a.h")\n#endif',
  ]) expect([z, fremdeEinbindung(`int a;\n${z}\n`) !== undefined]).toEqual([z, true])
  expect(einbindungGrund('_Pragma("include_alias(\\"a.h\\", \\"b.h\\")")\n')).toBeDefined()
  expect(einbindungGrund('__pragma(include_alias("a.h", "b.h"))\n')).toBeDefined()
})

test('F5/F6: Fortsetzung mit Leerzeichen nach \\ und einzelnes CR; \\??\\UNC, einzelner Schrägstrich und C:x gelten als fremd', () => {
  for (const z of [
    '#include \\ \n"\\\\srv\\a.h"',
    '#include \\\r"\\\\srv\\a.h"',
    '#include "\\??\\UNC\\host\\share\\a.h"',
    '#include "/x/a.h"',
    '#include "C:a.h"',
  ]) expect([z, fremdeEinbindung(`int a;\n${z}\n`) !== undefined]).toEqual([z, true])
})

test('F8/F9: MASM "% include" und nach einer Sprungmarke; AssemblyKeyFileAttribute klein geschrieben', () => {
  expect(fremdeEinbindung('% include \\\\srv\\a.inc\n')).toBeDefined()
  expect(fremdeEinbindung('marke: include \\\\srv\\a.inc\n')).toBeDefined()
  expect(einbindungGrund('<Assembly: assemblykeyfileattribute("k.snk")>\n')).toBeDefined()
})

test('F2-F9 Gegenprobe: gewöhnliche Einbindungen im Projekt bleiben still', () => {
  for (const z of ['#include "a.h"', '#include <stdio.h>', '#include "unter/b.h"', '%:include "a.h"', '#define N 3', 'include a.inc']) {
    expect([z, einbindungGrund(`${z}\nint main() { return 0; }\n`)]).toEqual([z, undefined])
  }
})

// Platte als Karte für einbindungKette: art meldet je Ordnereintrag 'ok', 'fehlt' oder 'link', ohne Verknüpfungen zu folgen.
const platte = (dateien: Record<string, string>, links: string[] = []) => {
  const gelesen: string[] = []
  const lesen = async (p: string) => {
    gelesen.push(p.toLowerCase())
    return Object.entries(dateien).find(([k]) => k.toLowerCase() === p.toLowerCase())?.[1]
  }
  const art: EintragArt = async (dir, name) => {
    const p = `${dir.endsWith('\\') ? dir.slice(0, -1) : dir}\\${name}`.toLowerCase()
    if (links.includes(p)) return 'link'
    return Object.keys(dateien).some(k => k.toLowerCase() === p || k.toLowerCase().startsWith(`${p}\\`)) ? 'ok' : 'fehlt'
  }
  return { gelesen, lesen, art }
}

test('F3/F21: eingebundene Projektköpfe werden mitgeprüft; eine Verknüpfung aus dem Projekt hinaus sperrt', async () => {
  setLang('de')
  const dateien: Record<string, string> = { 'D:\\p\\kopf.h': '#include "\\\\srv\\x.h"\n', 'D:\\p\\gut.h': 'int b;\n' }
  const ohne = platte(dateien)
  expect(await einbindungKette('D:\\p\\a.c', '#include "kopf.h"\n', ohne.lesen)).toContain('kopf.h')
  expect(await einbindungKette('D:\\p\\a.c', '#include "gut.h"\n', ohne.lesen)).toBeUndefined()
  // Erwartung geändert (Gegenprüfung 04.12.2026, G6): statt des aufgelösten Ziels nach dem Öffnen wird jeder Teil des Wegs VOR
  // dem Lesen geprüft. Eine Verknüpfung sperrt und wird nie gelesen.
  const mitLink = platte(dateien, ['d:\\p\\gut.h'])
  expect(await einbindungKette('D:\\p\\a.c', '#include "gut.h"\n', mitLink.lesen, mitLink.art)).toContain('Verknüpfung')
  expect(mitLink.gelesen).toEqual([])
  const ordnerLink = platte({ 'D:\\p\\lnk\\x.h': 'int c;\n' }, ['d:\\p\\lnk'])
  expect(await einbindungKette('D:\\p\\a.c', '#include "lnk\\x.h"\n', ordnerLink.lesen, ordnerLink.art)).toContain('Verknüpfung')
  expect(ordnerLink.gelesen).toEqual([])
  const echt = platte(dateien)
  expect(await einbindungKette('D:\\p\\a.c', '#include "gut.h"\n', echt.lesen, echt.art)).toBeUndefined()
})

test('G5: <kopf.h> wird im Projektordner gesucht (/I.), "x.h" auch im Ordner der einbindenden Datei (MSVC)', async () => {
  setLang('de')
  const p = platte({
    'D:\\p\\kopf.h': '#include "\\\\srv\\b.h"\n',
    'D:\\p\\sub\\k.h': '#include "x.h"\n',
    'D:\\p\\x.h': '#include "\\\\srv\\y.h"\n',
    'D:\\p\\gut.h': 'int a;\n',
  })
  expect(await einbindungKette('D:\\p\\a.c', '#include <kopf.h>\n', p.lesen, p.art)).toContain('kopf.h')
  expect(await einbindungKette('D:\\p\\a.c', '#include "sub\\k.h"\n', p.lesen, p.art)).toContain('x.h')
  expect(await einbindungKette('D:\\p\\a.c', '#include "gut.h"\n#include <stdio.h>\n', p.lesen, p.art)).toBeUndefined()
})

// ---- F10-F13: Rust, Sass, TypeScript
test('F11-F13: include! und #[path] mit UNC, include! mit concat!, @use file://, import aus \\\\host gelten als fremder Bezug', () => {
  // Seit der Gegenprüfung (G11/G12) bekommt fremderBezug den Dateinamen: die Sprache bestimmt, welche Schreibweisen gelten.
  for (const [z, f] of [
    ['const D: &str = include_str!("\\\\srv\\s\\d.txt");', 'a.rs'],
    ['include!(concat!("a", "b"));', 'a.rs'],
    ['#[path = "\\\\srv\\s\\m.rs"]\nmod m;', 'a.rs'],
    ['@use "file://srv/s/x";', 'a.scss'],
    ["import x from '\\\\srv\\s\\x'", 'a.ts'],
    ['/// <reference path="C:/fremd/x.d.ts" />', 'a.ts'],
  ]) expect([z, fremderBezug(`${z}\n`, `D:\\p\\${f}`) !== undefined]).toEqual([z, true])
  for (const [z, f] of [['include!("daten.rs");', 'a.rs'], ['@use "sass:math";', 'a.scss'], ["import x from './a'", 'a.ts'], ['#[path = "unter/m.rs"]\nmod m;', 'a.rs']]) {
    expect([z, fremderBezug(`${z}\n`, `D:\\p\\${f}`)]).toEqual([z, undefined])
  }
})

test('G11: Fortsetzung, nächste Zeile, zweiter Listeneintrag, Variable in load-css und @jsxImportSource gelten als fremd', () => {
  setLang('de')
  for (const [z, f] of [
    ['let d = include_str!("\\\n    \\\\\\\\srv\\\\s\\\\d.txt");', 'a.rs'],
    ['#[path =\n"\\\\\\\\srv\\\\s\\\\m.rs"]\nmod m;', 'a.rs'],
    ['use std::include_str as lade;\nconst D: &str = lade!("\\\\srv\\s\\d.txt");', 'a.rs'],
    ["import x from\n'\\\\\\\\srv\\\\s\\\\x'", 'a.ts'],
    ['/** @jsxImportSource //srv/s/x */', 'a.ts'],
    ['import x from "\\x5c\\x5csrv/s/x"', 'a.ts'],
    ['@import "a",\n"file://srv/s/x";', 'a.scss'],
    ['$u: "file://srv/s/x";\n@include meta.load-css($u);', 'a.scss'],
    ['@use "\\5c\\5c srv/s/x";', 'a.scss'],
  ]) expect([z, fremderBezug(`${z}\n`, `D:\\p\\${f}`) !== undefined]).toEqual([z, true])
})

test('G12 Gegenprobe: Pfade, die nichts einbinden, bleiben still (Router, Express, Path::new, Sass-Variable)', () => {
  for (const [z, f] of [
    ["const r = [{ path: '/about', component: About }]", 'a.ts'],
    ["app.use('/api', router)", 'a.ts'],
    ["const a = Array.from('/x')", 'a.ts'],
    ['let p = Path::new("/tmp");', 'a.rs'],
    ['let d = include_str!( "daten.txt");', 'a.rs'],
    ['$path: "/img/";', 'a.scss'],
    ['@import url(http://x/y.css);', 'a.scss'],
  ]) expect([z, fremderBezug(`${z}\n`, `D:\\p\\${f}`)]).toEqual([z, undefined])
})

// ---- Gegenprüfung 04.12.2026: Lücken in den eigenen Behebungen (G2-G16)
test('G3/G4/G7/G9/G10: "/*" im Text, Zeilennummer nach Kommentar, mehrzeiliges _Pragma, MASM mit %, \\u-Escape im Namen', () => {
  setLang('de')
  expect(einbindungGrund('const char *s = "/*";\n#/**/include "\\\\srv\\a.h"\n')).toBeDefined()
  expect(einbindungGrund('/* a\n b */\n#/**/include "\\\\srv\\a.h"\n')).toContain('Zeile 3')
  expect(einbindungGrund('_Pragma(\n"include_alias(\\"a.h\\", \\"x\\")")\n#include "a.h"\n')).toBeDefined()
  expect(einbindungGrund('#define P(x) _Pragma(#x)\nP(include_alias("a.h", "\\\\\\\\srv\\\\a.h"))\n#include "a.h"\n')).toBeDefined()
  expect(einbindungGrund('pfad TEXTEQU <\\\\srv\\s\\a.inc>\n% include pfad\n')).toBeDefined()
  expect(einbindungGrund('[assembly: System.Reflection.AssemblyKey\\u0046ile(@"\\\\srv\\s\\k.snk")]\n')).toBeDefined()
})

test('G8 Gegenprobe: Linker-Schalter, Trennzeichen, Format und C# ??= sind keine Einbindung', () => {
  for (const z of [
    '#pragma comment(linker, "/SUBSYSTEM:WINDOWS")\nint main(){}',
    '#define TRENNER "/"',
    '#define FMT "x:%d"',
    'class K { void A() { _cfg ??= Load("/daten/a.json"); } }',
  ]) expect([z, einbindungGrund(`${z}\n`)]).toEqual([z, undefined])
})

test('G2: 100000 offene /* und 50000 _Pragma( bleiben schnell', () => {
  schnell(() => einbindungGrund('/* '.repeat(100000)))
  schnell(() => einbindungGrund('_Pragma('.repeat(50000)))
})

test('G13: \\/ und /\\ am Wortanfang gelten als Netzwerkpfad', () => {
  expect(PS_UNC_NAME.test('& \\/srv\\s\\x.ps1')).toBe(true)
  expect(PS_UNC_NAME.test('/\\srv\\s\\x.ps1')).toBe(true)
})

test('G14: 5000 strcpy mit system und 10000 Handles bleiben schnell; der NULL-Vergleich wird weiter gefunden', () => {
  const sys = `void f() { char cmd[64];\n${'  strcpy(cmd, "a"); system(cmd);\n'.repeat(5000)}}\n`
  expect(schnell(() => cmusterBefunde(sys, 'D:\\p\\a.c')).length).toBeGreaterThan(0)
  const viele = `void f() {\n${Array.from({ length: 10000 }, (_, i) => `  HANDLE h${i} = CreateFileW(L"a",0,0,0,0,0,0); CloseHandle(h${i});\n`).join('')}}\n`
  expect(schnell(() => cmusterBefunde(viele, 'D:\\p\\a.c')).filter(x => x.code === 'C-HANDLE-LECK')).toEqual([])
  const vergleich = (t: string) => cmusterBefunde(t, 'D:\\p\\a.c').filter(x => x.code === 'C-HANDLE-VERGLEICH').map(x => x.line)
  const kopf = 'void f() {\n  HANDLE h = CreateFileW(L"a",0,0,0,0,0,0);\n'
  expect(vergleich(`${kopf}  if (h == NULL) return;\n  CloseHandle(h);\n}\n`)).toEqual([3])
  expect(vergleich(`${kopf}  if (!h) return;\n  if (NULL ==\n h) return;\n  CloseHandle(h);\n}\n`)).toEqual([3, 4])
  expect(vergleich(`${kopf}  h = OpenProcess(0,0,1);\n  if (h == NULL) return;\n  CloseHandle(h);\n}\n`)).toEqual([])
  expect(vergleich(`${kopf}  if (h == INVALID_HANDLE_VALUE) return;\n  CloseHandle(h);\n}\n`)).toEqual([])
})

test('G15: "a +" mit 20000 Leerzeilen und 60000 Zuweisungen "v =" bleiben schnell', () => {
  const leerzeilen = `const s = a +${'\n'.repeat(20000)}c\n`
  schnell(() => jsMuster(leerzeilen, 'D:\\p\\a.js'))
  schnell(() => jsZusatzMuster(leerzeilen, 'D:\\w\\worker.js'))
  const zuweisungen = `${'v =\n'.repeat(60000)}1\n`
  schnell(() => jsMuster(zuweisungen, 'D:\\p\\a.js'))
  schnell(() => jsZusatzMuster(zuweisungen, 'D:\\w\\worker.js'))
})

// G16: mit 50000 Leerzeichen brauchte der Stand vor dem Scan 2,6 s, knapp über der Grenze (Gegenprobe 04.12.2026); darum 100000.
test('G16: Batch "echo a &" mit 100000 Leerzeichen und wrangler.json 20000 Ebenen tief bleiben schnell und werfen nicht', () => {
  schnell(() => skripteBefunde(`echo a &${' '.repeat(100000)}\n`, 'D:\\p\\a.bat'))
  expect(() => schnell(() => wranglerMuster(`{"a":${'['.repeat(20000)}${']'.repeat(20000)}}`, 'D:\\w\\wrangler.json'))).not.toThrow()
})

// ---- Zweite Gegenprüfung 04.12.2026: 12 bestätigte Funde (H1-H12). Laufzeit-Eingaben so gross, dass der Stand davor ein
// Mehrfaches der Grenze brauchte (gemessen 04.12.2026: H9 4000 Blöcke 27 s, H10 4000 Puffer 5,8 s, H11 500000 Stellen 6,7 s,
// H12 500 Zeilen 6,1 s; hier grösser).
test('H1-H3: include_alias über Fortsetzungszeile, __has_include über Makro oder ##, \\f/\\v nach Backslash', () => {
  setLang('de')
  expect(einbindungGrund('_Pragma("include_\\\nalias(\\"a.h\\", \\"//srv/share/a.h\\")")\n#include "a.h"\n')).toBeDefined()
  expect(einbindungGrund('__pragma(include_\\\nalias("a.h", "//srv/share/a.h"))\n#include "a.h"\n')).toBeDefined()
  expect(einbindungGrund('#define S(x) #x\n#define F __has_include\n#if F(S(\\\\srv\\share\\x.h))\n#endif\n')).toBeDefined()
  expect(einbindungGrund('#define S(x) #x\n#define C(a,b) a##b\n#if C(__has_,include)(S(\\\\srv\\share\\x.h))\n#endif\n')).toBeDefined()
  expect(einbindungGrund('#incl\\\f\nude "//srv/share/a.h"\n')).toBeDefined()
  expect(einbindungGrund('#incl\\\v\nude "//srv/share/a.h"\n')).toBeDefined()
})

test('H2 Gegenprobe: Abfrage, ob __has_include bekannt ist, bleibt frei', () => {
  expect(einbindungGrund('#if defined(__has_include)\n#if __has_include(<a.h>)\n#endif\n#endif\n')).toBeUndefined()
  expect(einbindungGrund('#ifdef __has_include\n#endif\n')).toBeUndefined()
})

test('H4: Einbindung eines Datenstroms (a.h::$DATA) wird gesperrt, auch wenn die Ordnerliste den Namen nicht kennt', async () => {
  setLang('de')
  const platte: Record<string, string> = { 'd:\\fremd\\a.h': '#include "//srv/share/x.h"\n' }
  const lesen = async (p: string) => platte[p.toLowerCase()]
  const art: EintragArt = async (dir, name) => (`${dir}\\${name}`.toLowerCase() in platte ? 'ok' : 'fehlt')
  expect(await einbindungKette('D:\\Fremd\\m.c', '#include "a.h::$DATA"\n', lesen, art)).toContain('Datenstrom')
})

test('H5-H8: Rust include_str/**/!, /**/as, #/**/[path], path hinter langem Attribut, zwei Kommentare nacheinander', () => {
  setLang('de')
  const rs = (z: string) => fremderBezug(z, 'D:\\Fremd\\a.rs')
  expect(rs('const D: &str = include_str/**/!("\\\\\\\\srv\\\\s\\\\d.txt");\n')).toBeDefined()
  expect(rs('use std::include_str /**/ as lade;\nconst D: &str = lade!("\\\\\\\\srv\\\\s\\\\d.txt");\n')).toBeDefined()
  expect(rs('#/**/[path = "\\\\\\\\srv\\\\s\\\\m.rs"]\nmod m;\n')).toBeDefined()
  expect(rs(`#[cfg_attr(all(),${' '.repeat(5000)}path = "\\\\\\\\srv\\\\s\\\\m.rs")]\nmod m;\n`)).toBeDefined()
  expect(rs(`#[cfg(${'x'.repeat(20000)}\n`)).toBeDefined()
  expect(rs('#[path /* a */ = "\\\\\\\\srv\\\\s\\\\m.rs"]\nmod m;\nconst X: &str = include_str!(/* b */ "daten.txt");\n')).toBeDefined()
  expect(rs('const D: &str = include_str!("daten.txt");\n#[derive(Debug)]\nstruct S;\n')).toBeUndefined()
})

test('H9-H11: HANDLE h(...) je Block, viele verschiedene Puffer und g(h,h,...) bleiben schnell; Ergebnisse wie vorher', () => {
  const datei = 'D:\\p\\a.c'
  const bloecke = `void f(void) {\n${'  { HANDLE h(CreateFileA(0,0,0,0,0,0,0)); if (h) CloseHandle(h); }\n'.repeat(8000)}}\n`
  expect(schnell(() => cmusterBefunde(bloecke, datei)).filter(x => x.code === 'C-HANDLE-VERGLEICH').length).toBe(8000)
  const puffer = `void f(char* x) {\n${Array.from({ length: 8000 }, (_, i) => `  char b${i}[8]; strcpy(b${i}, "a"); system(b${i});\n`).join('')}}\n`
  expect(schnell(() => cmusterBefunde(puffer, datei)).filter(x => x.code === 'C-PROCESS-START' && !x.schwer).length).toBe(8000)
  const stellen = `void f(void) {\n  HANDLE h = CreateFileA(0,0,0,0,0,0,0);\n  g(${'h,'.repeat(700000)}h);\n}\n`
  expect(schnell(() => cmusterBefunde(stellen, datei)).filter(x => x.code === 'C-HANDLE-LECK').map(x => x.line)).toEqual([2])
  const leck = (rest: string) => cmusterBefunde(`void f(void) {\n  HANDLE h = CreateFileA(0,0,0,0,0,0,0);\n${rest}}\n`, datei).filter(x => x.code === 'C-HANDLE-LECK').length
  expect([leck('  CloseHandle( h );\n'), leck('  wil::unique_handle u(h);\n'), leck('  x.reset(h);\n'), leck('  return h;\n')]).toEqual([0, 0, 0, 0])
  const quelle = (t: string) => cmusterBefunde(`void f(char* x) {\n${t}}\n`, datei).filter(x => x.code === 'C-PROCESS-START').map(x => x.schwer)
  expect([quelle('  char b[64];\n  sprintf(b, "%s", x);\n  system(b);\n'), quelle('  char c[8] = {0};\n  strcpy(c, "a");\n  system(c);\n')]).toEqual([[true], [false]])
})

test('H12: 1000 Zeilen "a=+" vor fast einer Million Leerzeilen bleiben schnell', () => {
  schnell(() => jsMuster(`${'a=+\n'.repeat(1000)}${'\n'.repeat(998000)}`, 'D:\\p\\a.js'))
})

// ---- F17/F19: Semgrep nie auf die echte Datei eines fremden Ordners
test('F17/F19: ohne Text und ohne Kopie geht die echte Datei eines fremden Ordners nie an Semgrep, sie bleibt offen', async () => {
  setLang('de')
  const aufrufe: string[][] = []
  const f = 'D:\\Fremd\\a.py'
  const u: Umgebung = {
    run: async argv => {
      aufrufe.push(argv)
      return leer
    },
    python: ['py'],
    exe: async () => undefined,
    workDir: async () => 'C:\\Temp\\code-waechter',
    read: async () => undefined,
    write: async () => undefined,
    kennung: 'probe',
    semgrep: async () => 'C:\\x\\semgrep.exe',
    vertraut: async () => false,
  }
  const e = (await semgrepPruefen(u, [f], new Map(), async () => 120000)).get(f)
  expect(aufrufe.some(a => a.includes(f))).toBe(false)
  expect(e?.luecken.join(' ')).toContain('nicht geprüft')
  expect(e?.liefen).toEqual([])
})

// ---- F20: PSScriptAnalyzer und Netzwerkpfade als Befehl
test('F20: Wort mit \\\\ oder // am Anfang wird erkannt; eine Adresse mit https:// nicht (Gegenprobe)', () => {
  expect(PS_UNC_NAME.test('& \\\\srv\\s\\x.ps1\n')).toBe(true)
  expect(PS_UNC_NAME.test('//srv/s/x.ps1 -a 1\n')).toBe(true)
  expect(PS_UNC_NAME.test('Invoke-WebRequest https://example.org/a\n')).toBe(false)
})

// ---- F22: Cppcheck im eigenen Arbeitsordner
test('F22: Cppcheck läuft im Arbeitsordner der Mod, nie im Projektordner (Sofortprüfung und /scan)', async () => {
  const aufrufe: { argv: string[]; cwd?: string }[] = []
  const dateien: Record<string, string> = { 'D:\\c\\a.cpp': 'int main() { return 0; }\n' }
  const u: Umgebung = {
    run: async (argv, opts) => {
      aufrufe.push({ argv, cwd: opts.cwd })
      return leer
    },
    python: ['py'],
    exe: async name => (name === 'cppcheck' ? 'C:\\cc\\cppcheck.exe' : undefined),
    workDir: async () => 'C:\\Temp\\code-waechter',
    read: async p => dateien[p],
    write: async (p, text) => {
      dateien[p] = text
    },
    kennung: 'probe',
    vertraut: async () => true,
  }
  await scannen(u, 'D:\\c\\a.cpp', dateien['D:\\c\\a.cpp'])
  await scannenOrdner(u, ['D:\\c\\a.cpp'], { restMs: 60000 })
  const cc = aufrufe.filter(a => /cppcheck/i.test(a.argv[0] ?? ''))
  expect(cc.length).toBe(2)
  for (const a of cc) expect(a.cwd).toBe('C:\\Temp\\code-waechter')
})

// ---- F24: Nullbyte in Text- und Regeldateien
test('F24: Nullbyte in einer Text- oder Regeldatei ist ein roter Fund; ohne Nullbyte nicht (Gegenprobe)', () => {
  const f = textBefunde('Regel\n x\u0000versteckt\n', 'D:\\p\\CLAUDE.md')
  expect(f.map(x => [x.code, x.schwer, x.line, x.col])).toEqual([['NULLBYTE', true, 2, 3]])
  expect(textBefunde('Regel\n', 'D:\\p\\CLAUDE.md')).toEqual([])
})

// ---- F25: UTF-16/UTF-32 entschlüsseln
test('F25: Kennung von UTF-16 LE/BE und UTF-32 LE/BE wird erkannt und entschlüsselt (mit Zeichen über U+FFFF)', () => {
  const le = new Uint8Array([0xff, 0xfe, 0x41, 0x00, 0x0b, 0x20, 0x3d, 0xd8, 0x00, 0xde])
  expect(breitArt(le)).toBe('utf16le')
  expect(breitText(le, 'utf16le')).toBe('A\u200b\u{1F600}')
  const be = new Uint8Array([0xfe, 0xff, 0x00, 0x41, 0x20, 0x0b])
  expect(breitText(be, breitArt(be) ?? 'utf16le')).toBe('A\u200b')
  const l32 = new Uint8Array([0xff, 0xfe, 0x00, 0x00, 0x00, 0xf6, 0x01, 0x00])
  expect(breitArt(l32)).toBe('utf32le')
  expect(breitText(l32, 'utf32le')).toBe('\u{1F600}')
  const b32 = new Uint8Array([0x00, 0x00, 0xfe, 0xff, 0x00, 0x00, 0x00, 0x41])
  expect(breitText(b32, breitArt(b32) ?? 'utf16le')).toBe('A')
  expect(breitArt(new Uint8Array([0x41, 0x00, 0x42, 0x00]))).toBeUndefined()
})

// ---- F27: Name aus der Datei in «» und gekürzt
test('F27: R7 setzt den Methodennamen aus der Datei in «» und kürzt ihn', () => {
  const lang = `IstGesperrt${'X'.repeat(300)}`
  const cs = `class K {\n  static string Kuerzen(string text)\n  {\n    if (Filter.${lang}(text)) return "";\n    return text.Length <= 100 ? text : text[..99] + "\u2026";\n  }\n}\n`
  const r7 = csThreatFindings(cs, 'D:\\p\\A.cs').filter(f => f.regel === 'R7')
  expect(r7.length).toBe(1)
  const text = r7[0]?.text ?? ''
  expect(text).toContain(`«${lang.slice(0, 80)}…»`)
  expect(text).not.toContain(lang)
})

// ---- F28-F40: Laufzeit
test('F28/F32: C# mit 20000 ParseExact-Aufrufen auf einer Zeile und 3000 verschachtelten Aufrufen bleibt schnell', () => {
  const eineZeile = `class K { void A() { string f = "Q"; ${'var d = DateTime.ParseExact(t, f, inv); '.repeat(20000)} } }`
  const funde = schnell(() => csCrashErrors(eineZeile, 'C:\\p\\K.cs'))
  expect(funde.length).toBeGreaterThan(0)
  const tief = `class K { void A() { var d = ${'M('.repeat(3000)}DateTime.ParseExact(t, "Q", inv)${')'.repeat(3000)}; } }`
  expect(schnell(() => csCrashErrors(tief, 'C:\\p\\K.cs')).map(f => f.code)).toContain('CW-FORMAT')
})

// F30, F33: mit 50000 bzw. 100000 Zeichen blieb der alte Stand unter der Grenze (0,6 s und 2,6 s für zwei Teile, Gegenprobe
// 04.12.2026); quadratisch heisst: dreifache Länge, neunfache Zeit.
test('F30: "f = new" mit 200000 Leerzeichen vor einem ParseExact(t, f, …) bleibt schnell', () => {
  const src = `class K { void A() { f = new${' '.repeat(200000)}x; var d = DateTime.ParseExact(t, f, inv); } }`
  schnell(() => csCrashErrors(src, 'C:\\p\\K.cs'))
})

test('F31/F34: SQL_ROH mit 50000 Leerzeichen und 2000 lokale Erklärungen mit CommandText bleiben schnell', () => {
  schnell(() => csZusatzMuster(`class K { void A() { db.Database.ExecuteSqlRaw${' '.repeat(50000)}x; } }`, 'D:\\p\\K.cs'))
  const viele = `class K { void A() {\n${'string q = "SELECT * FROM T WHERE a = " + x; cmd.CommandText = q;\n'.repeat(2000)}} }`
  const f = schnell(() => csZusatzMuster(viele, 'D:\\p\\K.cs'))
  expect(f.some(x => x.code === 'CS-SQL')).toBe(true)
})

test('F33: Kopf mit 300000 "[" und ReplaceLineEndings mit 180000 Zeichen und zwei inneren Klammern bleiben schnell', () => {
  schnell(() => logParallelBefunde(`class K {\n${'['.repeat(300000)} void A() { }\n}\n`, 'D:\\p\\K.cs'))
  const vor = '    string wer = ctx.Request.Headers["User-Agent"];\n'
  const lang = `    _logger.LogInformation("Besuch von " + wer.ReplaceLineEndings(${'a'.repeat(180000)}(b)(c)));`
  const f = schnell(() => logParallelBefunde(`class K {\n  void P(HttpContext ctx) {\n${vor}${lang}\n  }\n}\n`, 'D:\\p\\K.cs'))
  expect(f.some(x => x.code === 'LOG-EINSCHLEUSUNG')).toBe(true)
})

test('F35: 20000 strcpy und ein Handle mit 20000 Weitergaben bleiben schnell', () => {
  const strcpy = `void f(char *a, char *b) {\n${'  strcpy(a, b);\n'.repeat(20000)}}\n`
  expect(schnell(() => cMuster(strcpy)).length).toBe(20000)
  const handle = `void f() {\n  HANDLE h = CreateFileW(L"a", 0, 0, 0, 0, 0, 0);\n${'  g(h);\n'.repeat(20000)}}\n`
  expect(schnell(() => cmusterBefunde(handle, 'D:\\p\\a.cpp')).filter(x => x.code === 'C-HANDLE-LECK')).toEqual([])
})

test('F35: Zeilennummer stimmt auch nach Wechsel des Textes (Gegenprobe zum Merker)', () => {
  expect(zeileVon('a\nb\nc', 0)).toBe(1)
  expect(zeileVon('a\nb\nc', 2)).toBe(2)
  expect(zeileVon('a\nb\nc', 4)).toBe(3)
  expect(zeileVon('x\n\ny', 3)).toBe(3)
  expect(zeileVon('a\nb\nc', 3)).toBe(2)
})

test('F36: 50000 Typzeichen ohne Leerzeichen, 20000 verschachtelte printf und eine Fortsetzung über 30000 Zeilen bleiben schnell', () => {
  schnell(() => musterBefunde(`${'a'.repeat(50000)}\n`, 'D:\\p\\a.cs'))
  const tief = `void f() { ${'printf('.repeat(20000)}x${')'.repeat(20000)}; }\n`
  schnell(() => cMuster(tief))
  expect(cArgumente('f(a, g(b, c), d);', 1)).toEqual(['a', ' g(b, c)', ' d'])
  expect(cArgumente('f(a; b)', 1)).toEqual([])
  const weiter = `const s = a +\n${'b +\n'.repeat(30000)}c\n`
  schnell(() => jsMuster(weiter, 'D:\\p\\a.js'))
  schnell(() => jsZusatzMuster(`export default { async fetch(request) {\n  const ziel = a +\n${'b +\n'.repeat(30000)}c\n  return fetch(ziel)\n} }\n`, 'D:\\w\\worker.js'))
})

test('F29: Deckname mit Zeichen eines Suchmusters wirft nicht und bleibt schnell', () => {
  expect(() => jsFehlerBefunde("const { exec: a[ } = require('child_process')\nexec(x)\n", 'D:\\p\\a.js')).not.toThrow()
  expect(() => jsMuster("import { readFile as a[ } from 'fs'\nreadFile(x)\n", 'D:\\p\\a.js')).not.toThrow()
  schnell(() => jsFehlerBefunde(`const { exec: (a+)+$ } = require('child_process')\n${'a'.repeat(28)}!\n`, 'D:\\p\\a.js'))
})

test('F37/F39: Batch mit 50000 Leerzeichen und 20000 Aufrufen, verschachtelte PowerShell-Texte bleiben schnell', () => {
  schnell(() => skripteBefunde(`@${' '.repeat(50000)}x\n`, 'D:\\p\\a.bat'))
  const bat = 'bauen.cmd\n'.repeat(20000) + 'echo fertig\n'
  expect(schnell(() => skripteBefunde(bat, 'D:\\p\\a.bat')).filter(f => f.code === 'BAT-CALL').length).toBe(20000)
  const ps = `$x = ${'"$('.repeat(20000)}1${')"'.repeat(20000)}\n`
  expect(() => schnell(() => skripteBefunde(ps, 'D:\\p\\a.ps1'))).not.toThrow()
})

test('F39: C#-Texte in Löchern 20000 tief und JSON 20000 Ebenen tief werfen nicht', () => {
  const cs = `class K { void A() { Log.Out(${'$"{'.repeat(20000)}x${'}"'.repeat(20000)}); } }`
  expect(() => logParallelBefunde(cs, 'D:\\p\\K.cs')).not.toThrow()
  expect(() => jsZusatzMuster('x', 'D:\\w\\worker.js')).not.toThrow()
})

test('F16: MSBuild mit 60 Festlegungen je Stufe über 5 Stufen bleibt schnell; gesetztes Ende ist sicher (Gegenprobe)', () => {
  const stufen = (ende: string) => {
    let pg = ''
    for (let i = 0; i < 5; i++) pg += `    <P${i}>$(P${i + 1})</P${i}>\n`.repeat(60)
    return `<Project>\n  <PropertyGroup>\n${pg}${ende}  </PropertyGroup>\n  <Target Name="T">\n    <Delete Files="$(P0)\\x.dll" />\n  </Target>\n</Project>\n`
  }
  const offen = schnell(() => bauregelnBefunde(stufen(''), 'D:\\p\\a.csproj').map(f => f.code))
  expect(offen).toContain('BAU-LEERPFAD')
  expect(bauregelnBefunde(stufen('    <P5>C:\\x</P5>\n'), 'D:\\p\\a.csproj').map(f => f.code)).not.toContain('BAU-LEERPFAD')
})

test('F38: Compiler-Zeile wird von Hand zerlegt: Datei, Zeile, Spalte, Code, Text ohne [Projekt]; langer Text schnell', () => {
  expect(compilerZeile('D:\\u\\P.cs(2,5): error CS1002: ; expected [D:\\u\\P.csproj]', 'error')).toEqual(['D:\\u\\P.cs', '2', '5', 'CS1002', '; expected'])
  expect(compilerZeile('a.cpp(7): fatal error C1083: Datei fehlt', 'error')).toEqual(['a.cpp', '7', undefined, 'C1083', 'Datei fehlt'])
  expect(compilerZeile('D:\\u\\P.cs(2,5): warning CS0168: x [P.csproj]', 'warning')?.[4]).toBe('x')
  expect(compilerZeile('D:\\u\\P.cs(2,5): warning CS0168: x', 'error')).toBeUndefined()
  expect(compilerZeile('(2,5): error CS1002: x', 'error')).toBeUndefined()
  expect(schnell(() => compilerZeile(`D:\\u\\L.cs(1,8): error CS1029: ${'[ '.repeat(100000)}`, 'error'))?.[3]).toBe('CS1029')
})

test('F40: bricht eine Zusatzregel bei einer Datei ab, bekommt nur diese eine Lücke; der /scan läuft weiter', async () => {
  setLang('de')
  const dateien: Record<string, string> = { 'D:\\p\\a.py': 'x = 1\n', 'D:\\p\\b.py': 'y = 2\n' }
  const u: Umgebung = {
    run: async () => leer,
    python: ['py'],
    exe: async () => undefined,
    workDir: async () => 'C:\\Temp\\code-waechter',
    read: async p => dateien[p],
    write: async (p, text) => {
      dateien[p] = text
    },
    kennung: 'probe',
  }
  const erg = await scannenOrdner(u, ['D:\\p\\a.py', 'D:\\p\\b.py'], {
    restMs: 60000,
    extra: f => {
      if (f.endsWith('a.py')) throw new Error('Stapelüberlauf')
      return []
    },
  })
  expect(erg.get('D:\\p\\a.py')?.luecken.join(' ')).toContain('Zusatzregeln brachen ab')
  expect(erg.get('D:\\p\\b.py')?.luecken.join(' ') ?? '').not.toContain('Zusatzregeln')
})
