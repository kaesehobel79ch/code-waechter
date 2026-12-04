import { expect, test } from 'claude-code/testing'
import {
  BERICHT_ZEILEN, GITLEAKS_VORHER, banditLesen, berichtBlock, berichtNeu, berichtScanBlock, cppcheckLesen, devskimImWort, devskimLesen, gitleaksLesen,
  cMuster, geheimMuster, jsMuster, musterBefunde, pyPfadMuster, rein, scannen, scannenOrdner, scannerFuer,
} from './sicherheit'
import type { Lauf, Umgebung } from './sicherheit'
import { FUNDE_MAX, KOPIER_AB, KOPIER_BEFEHL, dazu, einbindungGrund, fremdeEinbindung, hatEmbed, kopierAufruf, spiegelZielOk, utf8Laenge, zeilenVon } from './sicherheit'

// Ausgabe von DevSkim 1.0.90, gemessen am 20.11.2026 an einer Probedatei (Format -o "%L|%C|%S|%R|%N"; Spalte 0-basiert).
const DEVSKIM_ECHT = [
  '8|16|Critical|DS126858|Weak/Broken Hash Algorithm',
  '9|20|Important|DS148264|Do not use weak/non-cryptographic random number generators',
  '10|39|Critical|DS126187|Disabled certificate validation',
  'For guidance on reported issues visit the relevant page here: https://github.com/microsoft/DevSkim/tree/main/guidance',
].join('\r\n')

test('DevSkim: Zeile, Spalte ab 1, Regel; Critical ist ein Fehler, der Rest ein Hinweis; ERR ist kein OK', () => {
  const d = devskimLesen(DEVSKIM_ECHT)
  expect(d.fehler).toBe(undefined)
  expect(d.funde.map(f => [f.line, f.col, f.code, f.schwer])).toEqual([[8, 17, 'DS126858', true], [9, 21, 'DS148264', false], [10, 40, 'DS126187', true]])
  expect(devskimLesen('[10:44:37 ERR] Error: Not a valid file or directory clean.cs').fehler).toContain('Not a valid file')
  expect(devskimLesen('').funde).toEqual([])
})

test('DevSkim DS126858: md2 mitten in einem Namen ist kein schwacher Hash, MD5 als eigenes Wort schon', () => {
  // Gegenprüfung 20.11.2026: ProbeSchrank.cs Zeile 906 "fremd2" wurde Critical gemeldet.
  const zeilen = ['if (x.TryGet(1, out var fremd2) && fremd2.Ok) { }', 'var h = MD5.Create();']
  const fund = (line: number, col: number) => ({ line, col, code: 'DS126858', text: '', schwer: true, scanner: 'DevSkim' })
  expect(devskimImWort(fund(1, zeilen[0].indexOf('md2') + 1), zeilen)).toBe(true)
  expect(devskimImWort(fund(2, zeilen[1].indexOf('MD5') + 1), zeilen)).toBe(false)
  expect(devskimImWort({ ...fund(1, zeilen[0].indexOf('md2') + 1), code: 'DS148264' }, zeilen)).toBe(false)
})

test('DevSkim DS106863: "DES" in einer Kommentarzeile ist das deutsche Wort, DES im Code bleibt rot', () => {
  // Scan 28.11.2026, ein Prüfprogramm (Program.cs): Critical auf einem Kommentar.
  const zeilen = [
    '        // GEAENDERT AM ABEND DES 23.09.2026, nach einem Vorfall.',
    '    var d = DES.Create();',
    '    var d = DES.Create(); // DES ist alt',
    '#define VERFAHREN "DES"',
    '    *verfahren = "DES";',
    '    var a = SymmetricAlgorithm.Create("DES");',
    '/* alt */ var d = DES.Create();',
    '    /// <summary>STAND DES BAUS</summary>',
  ]
  const fund = (line: number) => ({ line, col: (zeilen[line - 1] ?? '').indexOf('DES') + 1, code: 'DS106863', text: '', schwer: true, scanner: 'DevSkim' })
  expect([1, 2, 3, 4, 5, 6, 7, 8].map(n => devskimImWort(fund(n), zeilen))).toEqual([true, false, false, false, false, false, false, true])
})

test('Cppcheck: error ist ein Fehler, unsicher und Stil sind Hinweise; Funde aus eingebundenen Dateien zählen nicht; Konfigurationsfehler sind eine Lücke', () => {
  const datei = 'D:\\c\\probe.cpp'
  const c = cppcheckLesen([
    'D:\\c\\probe.cpp|3|32|error|bufferAccessOutOfBounds||Buffer is accessed out of bounds: buf',
    'D:/c/probe.cpp|5|1|error|memleak|U|Memory leak: p',
    'D:\\c\\probe.cpp|7|9|style|variableScope||The scope of the variable x can be reduced.',
    'D:\\c\\probe.cpp|0|0|information|normalCheckLevelMaxBranches||Limiting analysis of branches.',
    'D:\\c\\kopf.h|12|5|error|nullPointer||Null pointer dereference: p',
    'Checking probe.cpp ...',
  ].join('\n'), datei)
  expect(c.funde.map(x => [x.line, x.code, x.schwer])).toEqual([[3, 'bufferAccessOutOfBounds', true], [5, 'memleak', false], [7, 'variableScope', false]])
  expect(c.funde[1].text).toContain('unsicher')
  expect(c.unvollstaendig).toEqual([])
  const k = cppcheckLesen("D:\\c\\klasse.h|3|1|error|syntaxError||Code 'namespacespiel{' is invalid C code.", 'D:\\c\\klasse.h')
  expect(k.funde).toEqual([])
  expect(k.unvollstaendig[0]).toContain('syntaxError')
})

const BANDIT_JSON = (results: object[], metrics: object = { 'D:/p/a.py': { loc: 5 }, _totals: { loc: 5 } }) =>
  JSON.stringify({ errors: [], generated_at: '2026-11-20T10:00:00Z', metrics, results })

test('Bandit: hohe Schwere mit hoher Sicherheit ist ein Fehler; Passwort-Regeln verbergen den Text; übersprungene Datei; unlesbar ist kein OK', () => {
  const b = banditLesen(BANDIT_JSON([
    { filename: 'a.py', issue_confidence: 'HIGH', issue_severity: 'HIGH', issue_text: 'subprocess call with shell=True identified, security issue.', line_number: 4, col_offset: 4, test_id: 'B602' },
    { filename: 'a.py', issue_confidence: 'MEDIUM', issue_severity: 'LOW', issue_text: "Possible hardcoded password: 'Sommer2026'", line_number: 9, col_offset: 11, test_id: 'B105' },
  ]))
  expect(b.fehler).toBe(undefined)
  expect(b.uebersprungen).toBe(undefined)
  // Seit 24.11.2026 (Sicherheits-Crashtest) ist ein eingebautes Passwort (B105) ein Fehler, nicht mehr ein Hinweis.
  expect(b.funde.map(f => [f.line, f.col, f.code, f.schwer, f.geheim === true])).toEqual([[4, 5, 'B602', true, false], [9, 12, 'B105', true, true]])
  expect(JSON.stringify(b.funde)).not.toContain('Sommer2026')
  // Gemessen 20.11.2026: ohne -x übersprang Bandit eine Datei unter .github - dann steht in "metrics" keine Datei.
  expect(banditLesen(BANDIT_JSON([], { _totals: { loc: 0 } })).uebersprungen).toBe(true)
  expect(banditLesen('Traceback (most recent call last)').fehler).toBeDefined()
  expect(banditLesen('{"results": ').fehler).toBeDefined()
  expect(banditLesen(JSON.stringify({ errors: [{ filename: 'a.py', reason: 'syntax error while parsing AST from file' }], results: [], metrics: {} })).fehler).toContain('syntax error')
})

test('Gitleaks: Funde sind Fehler und geheim, generic-api-key zählt nicht, Spalte ab Zeile 2 berichtigt', () => {
  const g = gitleaksLesen(JSON.stringify([
    { Description: 'GitHub Personal Access Token', StartLine: 1, StartColumn: 10, Secret: 'GEHEIM123', Match: 'token = GEHEIM123', RuleID: 'github-pat' },
    { Description: 'GitHub Personal Access Token', StartLine: 3, StartColumn: 11, Secret: 'REDACTED', RuleID: 'github-pat' },
    // Gegenprüfung 20.11.2026: 5247 solche Funde in einem Spiel-Mod-Projekt, alles Übersetzungsschlüssel
    { Description: 'Detected a Generic API Key', StartLine: 13, StartColumn: 71, Secret: 'REDACTED', RuleID: 'generic-api-key' },
  ]))
  expect(g.funde.map(f => [f.line, f.col, f.code, f.schwer, f.geheim])).toEqual([[1, 10, 'github-pat', true, true], [3, 10, 'github-pat', true, true]])
  expect(JSON.stringify(g.funde)).not.toContain('GEHEIM123')
  expect(gitleaksLesen('[]').funde).toEqual([])
  expect(gitleaksLesen('kaputt').fehler).toBeDefined()
  expect(gitleaksLesen('{}').fehler).toBeDefined()
})

test('Harmony und Process.Start: Regeln aus der Anleitung von Harmony 2, bewusste Stellen bleiben still', () => {
  const art = (text: string) => musterBefunde(text).map(f => `${f.code}${f.schwer ? '!' : ''}@${f.line}`)
  const kopf = 'using HarmonyLib;\n[HarmonyPatch(typeof(Spiel), "Tick")]\nclass P {\n'
  expect(art('harmony.UnpatchAll();')).toEqual(['HARMONY-UNPATCH!@1'])
  expect(art('harmony.UnpatchAll("com.beispiel.mod");')).toEqual([])
  expect(art(`${kopf}  static void Prefix() { }\n}`)).toEqual([])
  expect(art(`${kopf}  void Postfix() { }\n}`)).toEqual(['HARMONY-STATISCH!@4'])
  expect(art(`${kopf}  [HarmonyPrefix]\n  public bool VorDemTick() { return false; }\n}`)).toEqual(['HARMONY-STATISCH!@5'])
  expect(art(`${kopf}  static bool Prefix(ref int __result) { return true; }\n}`)).toEqual([])
  // Ohne Harmony in der Datei ist eine Methode "Prefix" keine Patch-Methode.
  expect(art('class Text {\n  string Prefix() { return ""; }\n}')).toEqual([])
  expect(art('var h = new Harmony("meinemod");')).toEqual(['HARMONY-ID@1'])
  expect(art('var h = new Harmony("com.beispiel.meinemod");')).toEqual([])
  expect(art('Process.Start("notepad.exe");')).toEqual(['PROCESS-START@1'])
  expect(art('var i = new ProcessStartInfo { FileName = p };')).toEqual(['PROCESS-START@1'])
  expect(art('Process.Start(url); // code-waechter:ok SICHERHEIT Hilfeseite im Browser')).toEqual([])
  expect(art('// Process.Start(x) war früher hier')).toEqual([])
})

test('Harmony: Parameter, Rückgabe und wirkungslose Zuweisungen nach dem Quelltext von Harmony 2', () => {
  const art = (text: string) => musterBefunde(text).map(f => `${f.code}${f.schwer ? '!' : ''}@${f.line}`)
  const kopf = 'using HarmonyLib;\n[HarmonyPatch(typeof(Spiel), "Tick")]\nclass P {\n'
  // Sondernamen, Nummern, Felder und umbenannte Parameter sind erlaubt
  expect(art(`${kopf}  static void Postfix(Spiel __instance, int __0, ref int ___zaehler, object[] __args, bool __runOriginal) { ___zaehler++; }\n}`)).toEqual([])
  expect(art(`${kopf}  static void Prefix([HarmonyArgument("__x")] int __wert) { }\n}`)).toEqual([])
  // Tippfehler im Sondernamen: Harmony bricht ab ("does not contain a valid index")
  expect(art(`${kopf}  static void Postfix(Spiel __Instance) { }\n}`)).toEqual(['HARMONY-PARAMETER!@4'])
  expect(art(`${kopf}  static void Postfix(\n    Spiel __instance,\n    ref int __results) { }\n}`)).toEqual(['HARMONY-PARAMETER!@4'])
  // Rückgabe: Prefix nur void/bool, Postfix-Durchreiche mit dem Typ des ersten Parameters, Transpiler IEnumerable<CodeInstruction>
  expect(art(`${kopf}  static int Prefix() { return 1; }\n}`)).toEqual(['HARMONY-RUECKGABE!@4'])
  expect(art(`${kopf}  static string Postfix(string name) => name + "!";\n}`)).toEqual([])
  expect(art(`${kopf}  static String Postfix(string name) => name;\n}`)).toEqual([])
  expect(art(`${kopf}  static int Postfix() => 1;\n}`)).toEqual(['HARMONY-RUECKGABE!@4'])
  expect(art(`${kopf}  static int Postfix(string name) => 1;\n}`)).toEqual(['HARMONY-RUECKGABE!@4'])
  expect(art(`${kopf}  static int Postfix(ref int __result) => __result;\n}`)).toEqual(['HARMONY-RUECKGABE!@4'])
  expect(art(`${kopf}  static IEnumerable<CodeInstruction> Transpiler(IEnumerable<CodeInstruction> codes) => codes;\n}`)).toEqual([])
  expect(art(`${kopf}  static List<CodeInstruction> Transpiler(IEnumerable<CodeInstruction> codes) => codes.ToList();\n}`)).toEqual(['HARMONY-RUECKGABE!@4'])
  // Wirkungslos: ohne ref ändert die Zuweisung nichts; mit ref, als ref weitergereicht oder nur gelesen ist es richtig
  expect(art(`${kopf}  static void Postfix(int __result) { __result = 5; }\n}`)).toEqual(['HARMONY-WIRKUNGSLOS!@4'])
  expect(art(`${kopf}  static void Postfix(int __result)\n  {\n    Anpassen(ref __result);\n  }\n}`)).toEqual(['HARMONY-WIRKUNGSLOS!@4'])
  expect(art(`${kopf}  static void Postfix(ref int __result) { __result = 5; }\n}`)).toEqual([])
  expect(art(`${kopf}  static void Postfix(int __result) { if (__result == 5 || __result >= 2) Log(__result); }\n}`)).toEqual([])
  expect(art(`${kopf}  static void Postfix(int ___menge) { ___menge += 2; }\n}`)).toEqual(['HARMONY-WIRKUNGSLOS!@4'])
  expect(art(`${kopf}  static void Prefix(Stopwatch __state) { __state = Stopwatch.StartNew(); }\n}`)).toEqual(['HARMONY-WIRKUNGSLOS!@4'])
  expect(art(`${kopf}  static void Prefix(out Stopwatch __state) { __state = Stopwatch.StartNew(); }\n}`)).toEqual([])
  // Durchreiche: der erste Parameter darf zugewiesen werden, er wird ja zurückgegeben
  expect(art(`${kopf}  static int Postfix(int __result) { __result += 1; return __result; }\n}`)).toEqual([])
  // Von Hand angemeldet: die Methode zählt als Patch, auch ohne Namen Prefix und ohne Attribut
  const hand = 'using HarmonyLib;\nclass Q {\n  static void Rein(Harmony h) { h.Patch(Z, prefix: new HarmonyMethod(typeof(Q), nameof(Bildschirm))); }\n  static int Bildschirm(Vector2i __result) { __result = new Vector2i(1, 1); return 0; }\n}'
  expect(art(hand)).toEqual(['HARMONY-WIRKUNGSLOS!@4', 'HARMONY-RUECKGABE!@4'])
  // Gegenprüfung 30.11.2026: Attribut in einer Liste, und ein Attribut mit [] davor oder danach
  expect(art(`${kopf}  [HarmonyPostfix, HarmonyPriority(Priority.Low)]\n  static void Nachher(int __result) { __result = 1; }\n}`)).toEqual(['HARMONY-WIRKUNGSLOS!@5'])
  expect(art(`${kopf}  [HarmonyPriority(Priority.Low), HarmonyPrefix]\n  static void Vorher(Spiel __Instance) { }\n}`)).toEqual(['HARMONY-PARAMETER!@5'])
  expect(art('using HarmonyLib;\nclass P {\n  [HarmonyPrefix]\n  [HarmonyPatch(typeof(X), "M", new Type[] { typeof(int) })]\n  static void Vorher(Spiel __Instance) { }\n}')).toEqual(['HARMONY-PARAMETER!@5'])
  expect(art(`${kopf}  [HarmonyPriority(1)]\n  static void Nachher(int __result) { var x = __result; }\n}`)).toEqual([])
  // Wörter in Texten und Kommentaren zählen nicht; ohne Harmony in der Datei keine Prüfung
  expect(art(`${kopf}  static void Postfix() { var s = "__Instance"; } // __results\n}`)).toEqual([])
  expect(art('class Text {\n  static void Postfix(int __result) { __result = 1; }\n}')).toEqual([])
  // bewusste Stelle
  expect(art(`${kopf}  static void Postfix(int __result) { __result = 5; } // code-waechter:ok SICHERHEIT Probe\n}`)).toEqual([])
})

test('Auswahl: nur die passenden Scanner je Dateiart', () => {
  expect(scannerFuer('D:\\m\\Patch.cs')).toEqual({ devskim: true, cppcheck: false, bandit: false, gitleaks: true, muster: true })
  // Seit 24.11.2026 laufen eigene Muster auch bei C/C++ (Überlauf, Formatstring) und Python (eingebaute Schlüssel).
  expect(scannerFuer('D:\\c\\a.cpp')).toEqual({ devskim: true, cppcheck: true, bandit: false, gitleaks: true, muster: true })
  expect(scannerFuer('D:\\c\\a.h')).toEqual({ devskim: true, cppcheck: true, bandit: false, gitleaks: true, muster: true })
  expect(scannerFuer('D:\\p\\a.py')).toEqual({ devskim: false, cppcheck: false, bandit: true, gitleaks: true, muster: true })
  expect(scannerFuer('D:\\p\\a.pyw')).toEqual({ devskim: false, cppcheck: false, bandit: true, gitleaks: true, muster: true })
  expect(scannerFuer('D:\\m\\Config\\items.xml')).toEqual({ devskim: false, cppcheck: false, bandit: false, gitleaks: true, muster: false })
})

test('rein: Farbcodes, Zeilenumbrüche und Steuerzeichen kommen nie in Meldung oder Bericht', () => {
  expect(rein('erste\r\n  FEHLER  Zeile 99  erfunden\x1b[31mROT')).toBe('erste FEHLER Zeile 99 erfundenROT')
  expect(rein('x'.repeat(300), 10)).toBe(`${'x'.repeat(9)}…`)
})

// Gespielte Umgebung: welche Programme da sind, was sie ausgeben, was in Dateien steht.
function umgebung(da: Partial<Record<'devskim' | 'cppcheck' | 'gitleaks', string>>, antwort: (argv: string[]) => Lauf, dateien: Record<string, string> = {}, python = ['py']) {
  const aufrufe: { argv: string[]; cwd?: string }[] = []
  const u: Umgebung = {
    run: async (argv, opts) => {
      aufrufe.push({ argv, cwd: opts.cwd })
      return antwort(argv)
    },
    python,
    exe: async name => da[name],
    workDir: async () => 'C:\\Temp\\code-waechter',
    read: async p => dateien[p],
    write: async (p, text) => {
      dateien[p] = text
    },
    kennung: 'chat:1',
  }
  return { u, aufrufe, dateien }
}
const leer: Lauf = { ok: true, exitCode: 0, stdout: '', stderr: '', truncated: false }
// je Chat eine eigene Berichtsdatei (Zeichen ausser Buchstaben, Ziffern, _ und - werden zu _)
const BERICHT = 'C:\\Temp\\code-waechter\\gitleaks-chat_1.json'

test('Scannen: fehlende Scanner stehen offen mit dem Installationsbefehl, nie als OK', async () => {
  const { u, aufrufe } = umgebung({}, () => leer)
  const e = await scannen(u, 'D:\\c\\a.cpp', 'int main() { return 0; }')
  expect(e.funde).toEqual([])
  // Seit 24.11.2026 laufen bei C/C++ die eigenen Muster (kein fremdes Programm) - nur sie, kein Scanner.
  expect(e.liefen).toEqual(['Muster'])
  expect(e.luecken.join(' | ')).toContain('DevSkim fehlt (einmalig: dotnet tool install --global Microsoft.CST.DevSkim.CLI)')
  expect(e.luecken.join(' | ')).toContain('Cppcheck fehlt (einmalig: winget install Cppcheck.Cppcheck)')
  expect(e.luecken.join(' | ')).toContain('Gitleaks fehlt (einmalig: winget install Gitleaks.Gitleaks)')
  expect(aufrufe).toEqual([])
})

test('Scannen: C# läuft durch DevSkim (ohne eigene Ausnahmen), Gitleaks im Ordner der Mod und die Muster; ohne Bericht eine Lücke', async () => {
  const { u, aufrufe } = umgebung({ devskim: 'C:\\t\\devskim.exe', gitleaks: 'C:\\t\\gitleaks.exe' }, argv =>
    argv[0].endsWith('devskim.exe') ? { ...leer, stdout: DEVSKIM_ECHT } : leer)
  const e = await scannen(u, 'D:\\m\\Patch.cs', 'harmony.UnpatchAll();')
  expect(e.liefen).toEqual(['DevSkim', 'Muster'])
  expect(e.funde.map(f => f.code)).toEqual(['HARMONY-UNPATCH', 'DS126858', 'DS148264', 'DS126187'])
  expect(e.luecken).toEqual(['Gitleaks lief nicht: kein Bericht geschrieben'])
  const d = aufrufe.find(a => a.argv[0].endsWith('devskim.exe'))?.argv ?? []
  expect(d[d.indexOf('-g') + 1]).toBe('**/.code-waechter-nie/**') // sonst übersprang DevSkim alles unter \bin\ still
  const g = aufrufe.find(a => a.argv[0].endsWith('gitleaks.exe'))
  expect(g?.argv.slice(1, 3)).toEqual(['dir', 'D:\\m\\Patch.cs'])
  expect(g?.argv).toContain('--redact')
  expect(g?.argv).toContain('--no-banner')
  // Bauplan Punkt 7 (27.11.2026): Gitleaks entschlüsselt Base64/Hex bis Tiefe 2
  expect(g?.argv[(g?.argv.indexOf('--max-decode-depth') ?? -2) + 1]).toBe('2')
  expect(g?.cwd).toBe('C:\\Temp\\code-waechter') // nicht der Ordner des Chats (.gitleaksignore)
})

test('Scannen: DevSkim mit Fehlercode und ohne Ausgabe ist eine Lücke, kein "DevSkim lief"', async () => {
  const { u } = umgebung({ devskim: 'C:\\t\\devskim.exe' }, argv => (argv[0].endsWith('devskim.exe') ? { ...leer, exitCode: -532462766, stderr: 'Unhandled exception.' } : leer))
  const e = await scannen(u, 'D:\\m\\Patch.cs', 'class A { }')
  expect(e.liefen).not.toContain('DevSkim')
  expect(e.luecken.join(' | ')).toContain('DevSkim lief nicht: Code -532462766')
})

test('Scannen: Gitleaks-Fund wird gelesen; ein Scanner, der abbricht oder wirft, nimmt den anderen nichts weg', async () => {
  const dateien: Record<string, string> = {}
  const { u } = umgebung({ gitleaks: 'C:\\t\\gitleaks.exe' }, argv => {
    if (argv[0].endsWith('gitleaks.exe')) dateien[BERICHT] = JSON.stringify([{ RuleID: 'github-pat', Description: 'GitHub Personal Access Token', StartLine: 2, StartColumn: 5, Secret: 'REDACTED' }])
    if (argv.includes('bandit')) throw new Error('Prozess nicht startbar')
    return leer
  }, dateien)
  const e = await scannen(u, 'D:\\p\\a.py', 'x = 1\n')
  expect(e.funde.map(f => [f.scanner, f.line, f.col, f.schwer])).toEqual([['Gitleaks', 2, 4, true]])
  expect(e.luecken).toEqual(['Bandit lief nicht: Prozess nicht startbar'])
  expect(dateien[BERICHT]).not.toBe(GITLEAKS_VORHER)
})

test('Scannen: Gitleaks-Fehler (Datei fehlt) ist eine Lücke ohne Farbcodes; Bandit lässt dieselben Regeln aus wie Ruff, aber keine Ordner', async () => {
  // Ausgabe von Gitleaks 8.30.1 bei fehlender Datei, gemessen am 20.11.2026 (Code 1, Meldung mit Farbcodes auf stderr)
  const ftl = '\x1b[90m11:15AM\x1b[0m \x1b[31mFTL\x1b[0m \x1b[1mCreateFile D:/p/weg.py: Das System kann die angegebene Datei nicht finden.\x1b[0m\n'
  const { u, aufrufe } = umgebung({ gitleaks: 'C:\\t\\gitleaks.exe' }, argv =>
    (argv[0].endsWith('gitleaks.exe') ? { ...leer, exitCode: 1, stderr: ftl } : { ...leer, stdout: BANDIT_JSON([]) }))
  const e = await scannen(u, 'D:\\p\\weg.py', undefined)
  // Text des Scanners steht als Daten in «…»
  expect(e.luecken).toEqual(['Gitleaks lief nicht: Code 1: «11:15AM FTL CreateFile D:/p/weg.py: Das System kann die angegebene Datei nicht finden.»'])
  const b = aufrufe.find(a => a.argv.includes('bandit'))?.argv ?? []
  expect(b[b.indexOf('-s') + 1]).toBe('B101,B311,B404,B603,B607')
  expect(b[b.indexOf('-x') + 1]).toBe('*.code-waechter-nie')
})

test('Scannen: Bandit fehlt im eingestellten Python - der Befehl nennt genau dieses Python; übersprungene Datei ist eine Lücke', async () => {
  const { u } = umgebung({}, argv => (argv.includes('bandit') ? { ...leer, exitCode: 1, stderr: 'C:\\Python\\python.exe: No module named bandit' } : leer), {}, ['py', '-3.14'])
  const e = await scannen(u, 'D:\\p\\a.py', 'x = 1\n')
  expect(e.luecken).toContain('Bandit fehlt (einmalig: py -3.14 -m pip install bandit)')
  const { u: u2 } = umgebung({}, () => ({ ...leer, stdout: BANDIT_JSON([], { _totals: { loc: 0 } }) }))
  const e2 = await scannen(u2, 'D:\\p\\.github\\a.py', 'x = 1\n')
  expect(e2.luecken).toContain('Bandit lief nicht: hat die Datei übersprungen')
  expect(e2.liefen).not.toContain('Bandit')
})

test('Scannen: .h läuft als C++ durch Cppcheck; ein Syntax-/Konfigurationsfehler ist eine Lücke, kein Rot', async () => {
  const { u, aufrufe } = umgebung({ cppcheck: 'C:\\t\\cppcheck.exe' }, argv =>
    (argv[0].endsWith('cppcheck.exe') ? { ...leer, stderr: "D:\\c\\klasse.h|3|1|error|syntaxError||Code 'namespacespiel{' is invalid C code.\n" } : leer))
  const e = await scannen(u, 'D:\\c\\klasse.h', 'namespace spiel { class A {}; }')
  expect(aufrufe.find(a => a.argv[0].endsWith('cppcheck.exe'))?.argv).toContain('--language=c++')
  expect(e.funde).toEqual([])
  expect(e.luecken.join(' | ')).toContain('Cppcheck lief nicht: nicht ganz ausgewertet - «syntaxError')
})

test('Scannen: DevSkim-Fund mitten in einem Namen fällt weg', async () => {
  const text = 'class A {\n  void F() { if (T(out var fremd2)) { } }\n}'
  const col0 = text.split('\n')[1].indexOf('md2')
  const { u } = umgebung({ devskim: 'C:\\t\\devskim.exe' }, argv => (argv[0].endsWith('devskim.exe') ? { ...leer, stdout: `2|${col0}|Critical|DS126858|Weak/Broken Hash Algorithm\n` } : leer))
  const e = await scannen(u, 'D:\\m\\A.cs', text)
  expect(e.funde).toEqual([])
  expect(e.liefen).toContain('DevSkim')
})

test('Sammelbericht: neueste Prüfung oben, Kopf nur einmal (auch englisch), Text bereinigt, nie länger als die Grenze', () => {
  const e1 = { funde: [{ line: 3, col: 1, code: 'HARMONY-UNPATCH', text: 'UnpatchAll() ohne Kennung\r\n  FEHLER  Zeile 99  erfunden', schwer: true, scanner: 'Muster' }], luecken: ['Gitleaks fehlt'], liefen: ['Muster'] }
  const a = berichtNeu(undefined, berichtBlock('20.11.2026 10:00:00', 'D:\\m\\A.cs', e1))
  const b = berichtNeu(a, berichtBlock('20.11.2026 10:05:00', 'D:\\m\\B.cs', e1))
  const z = b.split('\r\n')
  expect(z[0]).toContain('Sicherheitsbericht')
  expect(z[2]).toContain('10:05:00  D:\\m\\B.cs')
  expect(b.indexOf('B.cs')).toBeLessThan(b.indexOf('A.cs'))
  expect(b).toContain('FEHLER  Zeile 3:1  Muster HARMONY-UNPATCH')
  expect(z.filter(x => x.startsWith('  FEHLER  Zeile 99')).length).toBe(0) // eingeschleuster Zeilenumbruch erzeugt keine Zeile
  expect(b).toContain('NICHT GEPRÜFT  Gitleaks fehlt')
  expect(b.split('Sicherheitsbericht').length).toBe(2) // der Kopf steht nur einmal
  // Ein englischer Bericht davor: auch dessen Kopf wird ersetzt, nicht wiederholt.
  const englisch = `Code Guard: security report (newest check on top). Findings of DevSkim, Cppcheck, Bandit, Gitleaks and own patterns.\r\n\r\n${z.slice(2).join('\r\n')}`
  const c = berichtNeu(englisch, berichtBlock('20.11.2026 10:10:00', 'D:\\m\\C.cs', e1))
  expect(c.split('Code Guard: security report').length).toBe(1)
  expect(c.split('Sicherheitsbericht').length).toBe(2)
  let lang = a
  for (let i = 0; i < 1000; i++) lang = berichtNeu(lang, berichtBlock(`${i}`, 'D:\\m\\A.cs', e1))
  expect(lang.split('\r\n').length).toBeLessThan(BERICHT_ZEILEN + 1)
})

// Sicherheits-Crashtest 24.11.2026: eval, exec, pickle, Pufferüberlauf, Formatstring und eingebaute Schlüssel sind Fehler.
test('Bandit: exec, eval, pickle, marshal, yaml.load und eingebaute Passwörter sind Fehler; import pickle bleibt ein Hinweis', () => {
  const b = banditLesen(BANDIT_JSON([
    { issue_confidence: 'HIGH', issue_severity: 'MEDIUM', issue_text: 'Use of exec detected.', line_number: 2, col_offset: 4, test_id: 'B102' },
    { issue_confidence: 'HIGH', issue_severity: 'MEDIUM', issue_text: 'Use of possibly insecure function - consider using safer ast.literal_eval.', line_number: 3, col_offset: 4, test_id: 'B307' },
    { issue_confidence: 'HIGH', issue_severity: 'MEDIUM', issue_text: 'Pickle and modules that wrap it can be unsafe', line_number: 4, col_offset: 4, test_id: 'B301' },
    { issue_confidence: 'HIGH', issue_severity: 'MEDIUM', issue_text: 'Deserialization with the marshal module is possibly dangerous.', line_number: 5, col_offset: 4, test_id: 'B302' },
    { issue_confidence: 'HIGH', issue_severity: 'MEDIUM', issue_text: 'Use of unsafe yaml load.', line_number: 6, col_offset: 4, test_id: 'B506' },
    { issue_confidence: 'MEDIUM', issue_severity: 'LOW', issue_text: "Possible hardcoded password: 'x'", line_number: 7, col_offset: 4, test_id: 'B106' },
    { issue_confidence: 'HIGH', issue_severity: 'LOW', issue_text: 'Consider possible security implications associated with pickle module.', line_number: 1, col_offset: 0, test_id: 'B403' },
  ]))
  expect(b.funde.map(f => `${f.code}${f.schwer ? '!' : ''}`)).toEqual(['B102!', 'B307!', 'B301!', 'B302!', 'B506!', 'B106!', 'B403'])
})

test('C/C++: Überlauf-Funktionen und Formatstrings ohne festen Text sind Fehler; sichere Formen, Kommentare, Texte und Methoden nicht', () => {
  const art = (text: string) => cMuster(text).map(f => `${f.code}@${f.line}`)
  expect(art('void f(char *d, const char *s)\n{\n  strcpy(d, s);\n  strcat(d, s);\n  gets(d);\n  sprintf(d, "%s", s);\n}\n'))
    .toEqual(['C-UEBERLAUF@3', 'C-UEBERLAUF@4', 'C-UEBERLAUF@5', 'C-UEBERLAUF@6'])
  expect(art('void f(const char *s, char *d, size_t n)\n{\n  printf(s);\n  fprintf(stderr, s);\n  snprintf(d, n, s);\n  syslog(LOG_ERR, s);\n}\n'))
    .toEqual(['C-FORMAT@3', 'C-FORMAT@4', 'C-FORMAT@5', 'C-FORMAT@6'])
  // Sichere Formen: festes Format, auch L"..." und _T("..."); Format über mehrere Zeilen.
  expect(art('void f(const char *s, char *d, size_t n)\n{\n  printf("%s", s);\n  printf("hallo\\n");\n  fprintf(stderr, "Fehler: %s", s);\n  snprintf(d, n, "%s", s);\n  wprintf(L"%ls", w);\n  _tprintf(_T("%s"), s);\n  printf(\n    "%d",\n    n);\n  strncpy(d, s, n);\n}\n')).toEqual([])
  // Im Kommentar, im Text, als Methode eines Objekts, als Teil eines Namens und bewusst markiert: still.
  expect(art('// strcpy(d, s) war hier\n/* printf(s); */\nconst char *t = "strcpy(a, b)";\nobj.strcpy(a, b);\nmy_strcpy(a, b);\nstrcpy(d, s); // code-waechter:ok SICHERHEIT Länge oben geprüft\n')).toEqual([])
})

test('Eingebaute Schlüssel in C#, C und Python sind Fehler (Wert verborgen); Platzhalter, kurze Werte, Prüfprojekte und markierte Stellen nicht', () => {
  const art = (text: string, file = 'D:\\p\\a.py') => geheimMuster(text, file).map(f => `${f.code}@${f.line}`)
  expect(art('API_KEY = "sk-live-4f9a8b7c6d5e4f3a2b1c"\n')).toEqual(['GEHEIMNIS@1'])
  expect(art('x = 1\nprivate const string ApiKey = "AKfy7Hq2LmZ9pRt4Wv8X";\n', 'D:\\p\\A.cs')).toEqual(['GEHEIMNIS@2'])
  expect(art('konfig = {"client_secret": "a8F3kL0pQ7zX2mN5vB9c"}\n')).toEqual(['GEHEIMNIS@1'])
  expect(geheimMuster('API_KEY = "sk-live-4f9a8b7c6d5e4f3a2b1c"\n', 'D:\\p\\a.py')[0].geheim).toBe(true)
  expect(JSON.stringify(geheimMuster('API_KEY = "sk-live-4f9a8b7c6d5e4f3a2b1c"\n', 'D:\\p\\a.py'))).not.toContain('4f9a8b7c')
  // Echte Fehlalarme der Gitleaks-Regel generic-api-key (24.11.2026): Übersetzungsschlüssel bleiben still.
  expect(art('_localization_dazu(text, [{"Key": "khGegenprobeE18Anteil", "english": "Warns at 5 % of the run."}])\n')).toEqual([])
  expect(art('API_KEY = "DEIN-SCHLUESSEL-HIER-1234"\napi_key = "abc123"\npassword = os.environ["PW"]\ntoken_type = "Bearer"\n')).toEqual([])
  expect(art('API_KEY = "sk-live-4f9a8b7c6d5e4f3a2b1c"  # code-waechter:ok SICHERHEIT öffentlicher Probe-Schlüssel\n')).toEqual([])
  expect(art('const string Kennwort = "Sommer2026Herbst!x";\n', 'D:\\p\\App.Pruefung\\Probe.cs')).toEqual([])
  expect(art('const string Kennwort = "Sommer2026Herbst!x";\n', 'D:\\p\\App.Tests\\Probe.cs')).toEqual([])
})

test('Scannen: die eigenen Muster laufen auch bei Python (eingebauter Schlüssel) und C (Überlauf) und machen die Datei rot', async () => {
  const { u } = umgebung({}, () => leer)
  const py = await scannen(u, 'D:\\p\\a.py', 'API_KEY = "sk-live-4f9a8b7c6d5e4f3a2b1c"\n')
  expect(py.funde.map(f => `${f.code}${f.schwer ? '!' : ''}`)).toEqual(['GEHEIMNIS!'])
  const c = await scannen(u, 'D:\\c\\a.c', 'void f(char *d, const char *s) { strcpy(d, s); }\n')
  expect(c.funde.map(f => `${f.code}${f.schwer ? '!' : ''}`)).toEqual(['C-UEBERLAUF!'])
})

// ---- Crashtest 27.11.2026 (Arbeitsplan Code-Wächter Lücken L1-L6). Erwartungen aus dem Plan, nicht aus dem Code.

test('L2 C#: Process.Start mit zusammengesetztem Text oder einem Text-Parameter ist ein Fehler; fester Text bleibt ein Hinweis', () => {
  const art = (text: string) => musterBefunde(text).map(f => `${f.code}${f.schwer ? '!' : ''}@${f.line}`)
  // Rot: Parameter direkt, +, $"...", string.Format, wörtlicher Text mit +, Initialisierer und Zuweisung an Arguments
  expect(art('class A {\n  void Starte(string datei) {\n    Process.Start(datei);\n  }\n}')).toEqual(['PROCESS-START!@3'])
  expect(art('void F(string befehl) { Process.Start("cmd.exe", "/c " + befehl); }')).toEqual(['PROCESS-START!@1'])
  expect(art('void F(int n) { Process.Start("git", $"log -n {n}"); }')).toEqual(['PROCESS-START!@1'])
  expect(art('void F(string p) { Process.Start(string.Format("{0}", p)); }')).toEqual(['PROCESS-START!@1'])
  expect(art('void F(string name) { Process.Start(@"C:\\Werkzeuge\\" + name); }')).toEqual(['PROCESS-START!@1'])
  expect(art('void F(string y) {\n  var i = new ProcessStartInfo { FileName = "git", Arguments = $"x {y}" };\n}')).toEqual(['PROCESS-START!@2'])
  expect(art('void F(string x) {\n  var psi = new ProcessStartInfo("git");\n  psi.Arguments = "status " + x;\n}')).toEqual(['PROCESS-START@2', 'PROCESS-START!@3'])
  expect(art('static void Oeffne(string url) => Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });')).toEqual(['PROCESS-START!@1'])
  // Hinweis: fester Text, ein Parameter, der kein Text ist, Argumente einzeln über ArgumentList
  expect(art('Process.Start("notepad.exe");')).toEqual(['PROCESS-START@1'])
  expect(art('void F(ProcessStartInfo psi) => Process.Start(psi);')).toEqual(['PROCESS-START@1'])
  expect(art('void F(string a) {\n  var p = new ProcessStartInfo("git");\n  p.ArgumentList.Add(a);\n  Process.Start(p);\n}')).toEqual(['PROCESS-START@2', 'PROCESS-START@4'])
  expect(art('void F(string datei) {\n  Process.Start("explorer.exe");\n}')).toEqual(['PROCESS-START@2'])
  // Bewusst markiert, im Text, im Kommentar: still
  expect(art('void F(string d) { Process.Start(d); } // code-waechter:ok SICHERHEIT geprüfter Pfad')).toEqual([])
  expect(art('var s = "Process.Start(a + b)";\n// Process.Start(x + y)')).toEqual([])
  // Ein anderer Dateiname-Aufruf (Dialog) ist kein Programmstart
  expect(art('void F(string n) { var d = new SaveFileDialog { FileName = "a" + n }; }')).toEqual([])
  // Messung 27.11.2026: Process.Start(new ProcessStartInfo { ... }) nur einmal rot, an der Stelle, ohne Hinweis am Aufruf
  expect(art('void F(string o) {\n  Process.Start(new ProcessStartInfo\n  {\n    FileName = "x.exe",\n    Arguments = "/o " + o,\n  });\n}')).toEqual(['PROCESS-START!@5'])
  // Prüfprojekte: nur der Hinweis, wie bei den eingebauten Schlüsseln (Gegenprobe: dieselbe Datei ausserhalb ist rot)
  const imPruefprojekt = (file: string) => musterBefunde('void F(string d) { Process.Start(d); }', file).map(f => `${f.code}${f.schwer ? '!' : ''}`)
  expect(imPruefprojekt('D:\\p\\App.Probe\\X.cs')).toEqual(['PROCESS-START'])
  expect(imPruefprojekt('D:\\p\\App.Tests\\X.cs')).toEqual(['PROCESS-START'])
  expect(imPruefprojekt('D:\\p\\App\\X.cs')).toEqual(['PROCESS-START!'])
})

test('Schlüssel-Regel: ein Wert mit Backslash (Übersetzungstext mit \\u-Zeichen) ist kein Schlüssel, derselbe Wert ohne schon', () => {
  // Messung 27.11.2026: 16 Fehlalarme in Login_Password-Texten fremder JavaScript-Dateien
  expect(geheimMuster('t = {"Login_Password": "\\u0421\\u043e\\u0445\\u0440\\u0430\\u043d\\u0438\\u0442\\u0435\\u043b\\u044c"}\n', 'D:\\w\\l.js')).toEqual([])
  expect(geheimMuster('t = {"Login_Password": "u0421u043eu0445u0440u0430u043du0438u0442u0435u043bu044c"}\n', 'D:\\w\\l.js').map(f => f.code)).toEqual(['GEHEIMNIS'])
})

test('L3 JS/TS: Dateipfad aus der Anfrage ist ein Fehler, auch über eine Variable; basename, feste Liste und Prüfung nicht', () => {
  const art = (text: string, file = 'D:\\w\\server.js') => jsMuster(text, file).map(f => `${f.code}@${f.line}`)
  expect(art("app.get('/d', (req, res) => {\n  fs.readFile(req.query.path, (e, d) => res.send(d))\n})")).toEqual(['SEC-PFAD@2'])
  expect(art('function h(req) {\n  const p = req.query.datei\n  return fs.readFileSync(p)\n}')).toEqual(['SEC-PFAD@3'])
  expect(art('function h(req) {\n  const { datei } = req.body;\n  fs.unlink(path.join(dir, datei), () => {});\n}')).toEqual(['SEC-PFAD@3'])
  expect(art("import { writeFile as schreibe } from 'node:fs/promises'\nasync function h(req) {\n  await schreibe(req.params.name, 'x')\n}", 'D:\\w\\a.ts')).toEqual(['SEC-PFAD@3'])
  expect(art('function h(req) {\n  let ziel = req.query.z\n  fs.createReadStream(ziel)\n}')).toEqual(['SEC-PFAD@3'])
  // Nicht: nur der Dateiname, Wahl aus fester Liste, Prüfung gegen eine Liste, Pfad ohne Anfrage, anderer Block, Kommentar, Prüfdatei
  expect(art('fs.readFile(path.join(dir, path.basename(req.query.f)), cb)')).toEqual([])
  expect(art('fs.readFile(DATEIEN[req.query.f], cb)')).toEqual([])
  expect(art('function h(req) {\n  const f = req.query.f\n  if (!ERLAUBT.includes(f)) return\n  fs.readFile(f, cb)\n}')).toEqual([])
  expect(art('fs.readFile(konfigPfad, cb)')).toEqual([])
  expect(art('function a(req) {\n  const p = req.query.x\n}\nfunction b(p) {\n  fs.readFile(p, cb)\n}')).toEqual([])
  expect(art('// fs.readFile(req.query.path)\nconst s = "fs.readFile(req.query.path)"')).toEqual([])
  expect(art('fs.readFile(req.query.path, cb)', 'D:\\w\\server.test.ts')).toEqual([])
})

test('L4 JS/TS: SQL-Text aus der Anfrage zusammengesetzt ist ein Fehler, auch in einer Variable; Parameter und Zahlen nicht', () => {
  const art = (text: string) => jsMuster(text, 'D:\\w\\db.ts').map(f => `${f.code}@${f.line}`)
  expect(art('const sql = "SELECT * FROM users WHERE id = " + req.query.id\ndb.query(sql)')).toEqual(['SEC-SQL@1'])
  // Die Vorlage wird hier zusammengesetzt, damit die Prüfdatei selbst keine solche Abfrage enthält.
  expect(art(`function h(req) {\n  const name = req.body.name\n  return db.query(\`SELECT * FROM t WHERE name = '$${'{'}name}'\`)\n}`)).toEqual(['SEC-SQL@3'])
  expect(art("function h(req) {\n  let sql = 'SELECT * FROM t WHERE a = '\n  sql += req.params.a\n  db.query(sql)\n}")).toEqual(['SEC-SQL@3'])
  expect(art("const q = 'DELETE FROM t WHERE x = ' + wert + ' AND y = ' + req.body.y")).toEqual(['SEC-SQL@1'])
  // Nicht: Parameter, Umwandlung in eine Zahl, escape, Text ohne Anfrage, Meldungstext, der nur ein SQL-Wort enthält
  expect(art("db.query('SELECT * FROM t WHERE id = ?', [req.query.id])")).toEqual([])
  expect(art("const sql = 'SELECT * FROM t WHERE id = ' + Number(req.query.id)")).toEqual([])
  expect(art("const sql = 'SELECT * FROM t WHERE n = ' + mysql.escape(req.query.n)")).toEqual([])
  expect(art("const sql = 'SELECT a FROM t WHERE x = ' + spalte")).toEqual([])
  expect(art("res.send('Deleted ' + req.params.id)")).toEqual([])
  expect(art("res.send('Select a file: ' + req.query.name)")).toEqual([])
})

// Seit 27.11.2026 abends (nach einer Messung über mehrere Projekte): aus einer Web-Anfrage rot, aus Befehlszeile und input()
// ein Hinweis (eigene Werkzeuge bekommen ihre Ordner gewollt über die Befehlszeile).
test('L6 Python: Dateipfad aus einer Web-Anfrage ist ein Fehler, aus sys.argv oder input() ein Hinweis; basename, andere Funktion und Text nicht', () => {
  const art = (text: string, file = 'D:\\p\\werkzeug.py') => pyPfadMuster(text, file).map(f => `${f.code}${f.schwer ? '!' : ''}@${f.line}`)
  // Web-Anfrage: rot, direkt, über eine Variable, über Path(...), auch gemischt mit der Befehlszeile
  expect(art('def lade():\n    p = request.args["f"]\n    return Path(p).read_text()\n')).toEqual(['PY-PFAD!@3'])
  expect(art('os.remove(request.form["x"])\n')).toEqual(['PY-PFAD!@1'])
  expect(art('def h():\n    with open(request.files["a"].filename) as f:\n        pass\n')).toEqual(['PY-PFAD!@2'])
  expect(art('import sys\np = sys.argv[1] + request.args["x"]\nopen(p)\n')).toEqual(['PY-PFAD!@3'])
  expect(art('def h():\n    q = request.args["d"]\n    p = Path(q)\n    p.unlink()\n')).toEqual(['PY-PFAD!@4'])
  // Befehlszeile und input(): Hinweis
  expect(art('import sys\nopen(sys.argv[1])\n')).toEqual(['PY-PFAD@2'])
  expect(art('datei = input("Datei: ")\nwith open(datei) as f:\n    print(f.read())\n')).toEqual(['PY-PFAD@2'])
  expect(art('p = Path(sys.argv[1])\np.unlink()\n')).toEqual(['PY-PFAD@2'])
  expect(art('open(f"{sys.argv[1]}.txt", "w")\n')).toEqual(['PY-PFAD@1'])
  expect(art('for name in sys.argv[1:]:\n    with open(\n        name\n    ) as f:\n        pass\n')).toEqual(['PY-PFAD@2'])
  expect(art('from sys import argv\nopen(argv[1])\n')).toEqual(['PY-PFAD@2'])
  // Nicht: basename, Pfad ohne Eingabe, Variable einer anderen Funktion, im Text, im Kommentar, Methode eines Objekts, Prüfdatei
  expect(art('open(os.path.basename(sys.argv[1]))\n')).toEqual([])
  expect(art('open(pfad)\nPath(ordner).read_text()\n')).toEqual([])
  expect(art('def a():\n    p = input()\n\ndef b(p):\n    open(p)\n')).toEqual([])
  expect(art('s = "open(sys.argv[1])"\n# open(sys.argv[1])\nt = """\nopen(input())\n"""\n')).toEqual([])
  expect(art('webbrowser.open(sys.argv[1])\n')).toEqual([])
  expect(art('p = input()\np = "fest.txt"\nopen(p)\n')).toEqual([])
  expect(art('open(sys.argv[1])\n', 'D:\\p\\tests\\test_a.py')).toEqual([])
})

test('L5: Muster und Schlüssel-Regel laufen auch für JavaScript/TypeScript', async () => {
  expect(scannerFuer('D:\\w\\a.ts').muster).toBe(true)
  expect(scannerFuer('D:\\w\\a.js').muster).toBe(true)
  expect(scannerFuer('D:\\w\\a.tsx').muster).toBe(true)
  const { u } = umgebung({}, () => leer)
  const e = await scannen(u, 'D:\\w\\a.js', 'const API_KEY = "Zq8mK3pL9vX2nB7cR4tW"\nfs.readFile(req.query.p, cb)\n')
  expect(e.funde.map(f => `${f.code}${f.schwer ? '!' : ''}@${f.line}`)).toEqual(['GEHEIMNIS!@1', 'SEC-PFAD!@2'])
  expect(e.liefen).toEqual(['Muster'])
})

// Ordner-Scan: gespielte Scanner, die in ihre Ausgabedateien schreiben (wie gemessen am 27.11.2026).
const SP = 'C:\\Temp\\code-waechter\\spiegel-chat_1'
function ordnerUmgebung(antwort: (argv: string[], dateien: Record<string, string>) => Lauf, dateien: Record<string, string>, da: Partial<Record<'devskim' | 'cppcheck' | 'gitleaks', string>> = { devskim: 'C:\\t\\devskim.exe', cppcheck: 'C:\\t\\cppcheck.exe', gitleaks: 'C:\\t\\gitleaks.exe' }) {
  const { u, aufrufe } = umgebung(da, argv => antwort(argv, dateien), dateien)
  const geleert: string[] = []
  u.leeren = async d => {
    geleert.push(d)
    for (const k of Object.keys(dateien)) if (k.startsWith(`${d}\\`)) delete dateien[k]
  }
  return { u, aufrufe, geleert }
}
const nach = (argv: string[], schalter: string) => argv[argv.indexOf(schalter) + 1] ?? ''

test('L1 Ordner-Scan: je Scanner ein Aufruf über alle Dateien, Funde gehen an die richtige Datei, Spiegel wird angelegt und geleert', async () => {
  const dateien: Record<string, string> = {
    'D:\\p\\A.CS': 'class A { void F() { var h = MD5.Create(); } }\n',
    'D:\\p\\sub\\b.py': 'x = 1\neval(input())\n',
    'D:\\p\\c.c': 'void f(char *d, const char *s) { strcpy(d, s); }\n',
    'D:\\p\\k.h': 'int g(void);\n',
    'D:\\p\\cfg.json': '{"a": 1}\n',
  }
  const imSpiegel: string[] = []
  const { u, aufrufe, geleert } = ordnerUmgebung((argv, d) => {
    if (argv[0].endsWith('devskim.exe')) {
      imSpiegel.push(...Object.keys(d).filter(k => k.startsWith(`${SP}\\`)))
      d[nach(argv, '-O')] = `${SP}\\0\\A.cs|1|29|Critical|DS126858|Weak/Broken Hash Algorithm\r\nFor guidance on reported issues visit the relevant page here: https://github.com/microsoft/DevSkim\r\n`
    } else if (argv.includes('bandit')) {
      d[nach(argv, '-o')] = JSON.stringify({ errors: [], metrics: { [`${SP}\\1\\b.py`]: { loc: 2 }, _totals: {} }, results: [{ filename: `${SP}\\1\\b.py`, issue_confidence: 'HIGH', issue_severity: 'MEDIUM', issue_text: 'Use of possibly insecure function', line_number: 2, col_offset: 0, test_id: 'B307' }] })
    } else if (argv[0].endsWith('gitleaks.exe')) {
      d[nach(argv, '--report-path')] = JSON.stringify([{ RuleID: 'github-pat', Description: 'GitHub Personal Access Token', StartLine: 1, StartColumn: 3, File: `${SP.replace(/\\/g, '/')}/4/cfg.json` }])
    } else if (argv[0].endsWith('cppcheck.exe')) {
      const out = argv.find(a => a.startsWith('--output-file='))?.slice(14) ?? ''
      d[out] = argv.includes('--language=c++') ? '' : 'D:\\p\\c.c|1|40|error|bufferAccessOutOfBounds||Buffer is accessed out of bounds\nD:\\p\\fremd.h|2|1|error|nullPointer||Null pointer\n'
    }
    return leer
  }, dateien)
  const erg = await scannenOrdner(u, Object.keys(dateien).filter(k => k.startsWith('D:\\')), { restMs: 60000 })
  const sieh = (f: string) => (erg.get(f)?.funde ?? []).map(x => `${x.scanner}:${x.code}${x.schwer ? '!' : ''}@${x.line}`)
  expect(sieh('D:\\p\\A.CS')).toEqual(['DevSkim:DS126858!@1'])
  expect(sieh('D:\\p\\sub\\b.py')).toEqual(['Bandit:B307!@2'])
  expect(sieh('D:\\p\\c.c')).toEqual(['Muster:C-UEBERLAUF!@1', 'Cppcheck:bufferAccessOutOfBounds!@1'])
  expect(sieh('D:\\p\\cfg.json')).toEqual(['Gitleaks:github-pat!@1'])
  expect(sieh('D:\\p\\k.h')).toEqual([])
  expect(erg.get('D:\\p\\A.CS')?.liefen).toEqual(['DevSkim', 'Gitleaks', 'Muster'])
  expect(erg.get('D:\\p\\k.h')?.liefen).toEqual(['Cppcheck', 'DevSkim', 'Gitleaks', 'Muster'])
  expect(erg.get('D:\\p\\cfg.json')?.liefen).toEqual(['Gitleaks'])
  for (const e of erg.values()) expect(e.luecken).toEqual([])
  // Je Scanner genau ein Aufruf (Cppcheck: Quelldateien und Kopfdateien als C++ getrennt), alle über den Spiegel bzw. eine Dateiliste
  expect(aufrufe.filter(a => a.argv[0].endsWith('devskim.exe')).length).toBe(1)
  expect(aufrufe.filter(a => a.argv.includes('bandit')).length).toBe(1)
  expect(aufrufe.filter(a => a.argv[0].endsWith('gitleaks.exe')).length).toBe(1)
  expect(aufrufe.filter(a => a.argv[0].endsWith('cppcheck.exe')).length).toBe(2)
  expect(nach(aufrufe.find(a => a.argv[0].endsWith('devskim.exe'))?.argv ?? [], '-I')).toBe(SP)
  expect(nach(aufrufe.find(a => a.argv[0].endsWith('gitleaks.exe'))?.argv ?? [], 'dir')).toBe(SP)
  expect(nach(aufrufe.find(a => a.argv.includes('bandit'))?.argv ?? [], '-r')).toBe(SP)
  // Der Spiegel hat kleine Endungen (DevSkim unterscheidet bei --include-globs Gross- und Kleinschreibung)
  expect(imSpiegel).toContain(`${SP}\\0\\A.cs`)
  expect(geleert).toEqual([SP, SP])
  expect(Object.keys(dateien).some(k => k.startsWith(`${SP}\\`))).toBe(false)
})

// Scan 28.11.2026: 37 Dateien ab 4,79 MB "Kopie nicht anlegbar" - $.fs.write lehnt laut Schnittstelle alles über 4 MiB ab.
test('Ordner-Scan: kann write eine Datei nicht schreiben, wird sie kopiert und geprüft; ohne Kopieren bleibt sie offen', async () => {
  const gross = 'D:\\p\\netz.json'
  // Über 4 MiB (nur dann kopiert der Wächter): 5'000'010 Bytes
  const dateien: Record<string, string> = { [gross]: `{"k": "${'a'.repeat(5_000_000)}"}\n`, 'D:\\p\\klein.json': '{"a": 1}\n' }
  const mitGitleaks = (argv: string[], d: Record<string, string>): Lauf => {
    if (argv[0].endsWith('gitleaks.exe')) {
      const im = Object.keys(d).filter(k => k.startsWith(`${SP}\\`)).map(k => k.slice(SP.length + 1).replace(/\\/g, '/'))
      d[nach(argv, '--report-path')] = JSON.stringify(im.filter(k => k.endsWith('netz.json')).map(k => ({ RuleID: 'github-pat', Description: 'x', StartLine: 1, StartColumn: 8, File: `${SP.replace(/\\/g, '/')}/${k}` })))
    }
    return leer
  }
  const zuGross = (u: Umgebung, d: Record<string, string>) => {
    u.write = async (p, text) => {
      if (p.endsWith('netz.json')) throw new Error('write over 4 MiB rejects')
      d[p] = text
    }
  }
  const d1 = { ...dateien }
  const mit = ordnerUmgebung(mitGitleaks, d1)
  zuGross(mit.u, d1)
  const kopiert: string[][] = []
  mit.u.kopieren = async (von, ziel, fristMs) => {
    kopiert.push([von, ziel, String(fristMs)])
    d1[ziel] = d1[von] ?? ''
  }
  const e1 = await scannenOrdner(mit.u, Object.keys(dateien), { restMs: 60000 })
  // Frist der Kopie: der Rest der Zeitgrenze (60 s), höchstens 120 s
  expect(kopiert).toEqual([[gross, `${SP}\\0\\netz.json`, '60000']])
  expect(e1.get(gross)?.luecken).toEqual([])
  expect((e1.get(gross)?.funde ?? []).map(f => `${f.scanner}:${f.code}`)).toEqual(['Gitleaks:github-pat'])
  // Ohne kopieren: offen mit dem Grund, ohne doppelte Vorsilbe "Sicherheits-Scanner:"
  const d2 = { ...dateien }
  const ohne = ordnerUmgebung(mitGitleaks, d2)
  zuGross(ohne.u, d2)
  const e2 = await scannenOrdner(ohne.u, Object.keys(dateien), { restMs: 60000 })
  expect(e2.get(gross)?.luecken).toEqual(['Kopie nicht anlegbar (write over 4 MiB rejects)'])
  expect(e2.get(gross)?.funde ?? []).toEqual([])
})

// Vierte Gegenprüfung 28.11.2026: nur eine grosse Datei wird kopiert; jeder andere Schreibfehler bleibt, wie er ist. Scheitert das
// Kopieren, nennt die Lücke beide Gründe; die Nummer der gescheiterten Kopie wird nie für die nächste Datei benutzt.
test('Ordner-Scan: kleine Datei mit Schreibfehler wird nicht kopiert; gescheiterte Kopie nennt beide Gründe und verbraucht ihre Nummer', async () => {
  const gross = `{"k": "${'a'.repeat(5_000_000)}"}\n`
  const d: Record<string, string> = { 'D:\\p\\a.json': gross, 'D:\\p\\b.json': gross, 'D:\\p\\klein.json': '{"a": 1}\n' }
  const o = ordnerUmgebung((argv, dd) => {
    if (argv[0].endsWith('gitleaks.exe')) {
      // ein Fund für jede Datei im Spiegel, deren Inhalt "ghp_" enthält (nur die halbe Kopie von a.json)
      const im = Object.keys(dd).filter(k => k.startsWith(`${SP}\\`) && (dd[k] ?? '').includes('ghp_'))
      dd[nach(argv, '--report-path')] = JSON.stringify(im.map(k => ({ RuleID: 'github-pat', Description: 'x', StartLine: 1, StartColumn: 1, File: k.replace(/\\/g, '/') })))
    }
    return leer
  }, d)
  o.u.write = async (p, text) => {
    if (p.endsWith('.json') && p.startsWith(`${SP}\\`)) throw new Error(p.endsWith('klein.json') ? 'Platte voll' : 'write over 4 MiB rejects')
    d[p] = text
  }
  const kopiert: string[] = []
  o.u.kopieren = async (von, ziel) => {
    kopiert.push(von)
    if (von.endsWith('a.json')) {
      d[ziel] = 'ghp_halbe Kopie' // bleibt liegen, die Kopie scheitert danach
      throw new Error('Zugriff verweigert')
    }
    d[ziel] = d[von] ?? ''
  }
  const e = await scannenOrdner(o.u, Object.keys(d).filter(k => k.startsWith('D:\\')), { restMs: 60000 })
  expect(kopiert).toEqual(['D:\\p\\a.json', 'D:\\p\\b.json'])
  expect(e.get('D:\\p\\klein.json')?.luecken).toEqual(['Kopie nicht anlegbar (Platte voll)'])
  expect(e.get('D:\\p\\a.json')?.luecken).toEqual(['Kopie nicht anlegbar (write over 4 MiB rejects; Kopieren: Zugriff verweigert)'])
  // Der Fund in der halben Kopie von a.json geht an niemanden, b.json ist sauber geprüft
  expect(e.get('D:\\p\\b.json')?.funde ?? []).toEqual([])
  expect(e.get('D:\\p\\b.json')?.luecken).toEqual([])
  expect(e.get('D:\\p\\b.json')?.liefen).toContain('Gitleaks')
  expect(e.get('D:\\p\\a.json')?.liefen ?? []).not.toContain('Gitleaks')
  // Der leere Platz der gescheiterten Kopie erzeugt keinen Eintrag (fünfte Gegenprüfung: lief/luecke mit undefined)
  expect([...e.keys()].sort()).toEqual(['D:\\p\\a.json', 'D:\\p\\b.json', 'D:\\p\\klein.json'])
})

test('Ordner-Scan: fehlt Gitleaks nach einer gescheiterten Kopie, steht die Lücke nur bei echten Dateien; ein langer Kopiergrund bleibt ganz', async () => {
  const gross = `{"k": "${'a'.repeat(5_000_000)}"}\n`
  const d: Record<string, string> = { 'D:\\p\\a.json': gross, 'D:\\p\\b.json': gross }
  const o = ordnerUmgebung(() => leer, d, {}) // keine Programme da: Gitleaks fehlt
  o.u.write = async (p, text) => {
    if (p.startsWith(`${SP}\\`)) throw new Error('write over 4 MiB rejects')
    d[p] = text
  }
  const lang = `${'F'.repeat(110)}ENDE`
  o.u.kopieren = async (von, ziel) => {
    if (von.endsWith('a.json')) throw new Error(lang)
    d[ziel] = d[von] ?? ''
  }
  const e = await scannenOrdner(o.u, ['D:\\p\\a.json', 'D:\\p\\b.json'], { restMs: 60000 })
  expect([...e.keys()].sort()).toEqual(['D:\\p\\a.json', 'D:\\p\\b.json'])
  expect(e.get('D:\\p\\a.json')?.luecken).toEqual([`Kopie nicht anlegbar (write over 4 MiB rejects; Kopieren: ${lang})`])
  expect(e.get('D:\\p\\b.json')?.luecken).toEqual(['Gitleaks fehlt (einmalig: winget install Gitleaks.Gitleaks)'])
})

test('UTF-8-Länge: wie TextEncoder (1, 2, 3 und 4 Bytes, einzelnes Ersatzzeichen 3)', () => {
  expect(utf8Laenge('')).toBe(0)
  expect(utf8Laenge('abc')).toBe(3)
  expect(utf8Laenge('äöü')).toBe(6)
  expect(utf8Laenge('€')).toBe(3)
  expect(utf8Laenge('😀')).toBe(4)
  expect(utf8Laenge('a\ud800b')).toBe(5)
  expect(utf8Laenge('x'.repeat(4 * 1024 * 1024 + 1)) > KOPIER_AB).toBe(true)
  expect(utf8Laenge('x'.repeat(KOPIER_AB)) > KOPIER_AB).toBe(false)
})

// Gegenprüfung 28.11.2026: jede Kopie startet ein Programm; ist die Zeit des Scans um, wird nicht mehr kopiert.
test('Ordner-Scan: nach der Zeitgrenze wird nicht mehr kopiert, die Datei steht mit dem Grund offen', async () => {
  const gross = 'D:\\p\\netz.json'
  const d: Record<string, string> = { [gross]: `{"k": "${'a'.repeat(5_000_000)}"}\n` }
  const o = ordnerUmgebung(() => leer, d)
  o.u.write = async (p, text) => {
    if (p.endsWith('netz.json')) throw new Error('write over 4 MiB rejects')
    d[p] = text
  }
  const kopiert: string[] = []
  o.u.kopieren = async von => {
    kopiert.push(von)
  }
  let uhr = 0
  o.u.jetzt = async () => (uhr++ === 0 ? 0 : 10 * 60000)
  const e = await scannenOrdner(o.u, [gross], { restMs: 60000 })
  expect(kopiert).toEqual([])
  expect(e.get(gross)?.luecken).toContain('Kopie nicht anlegbar (Zeitgrenze des Scans erreicht)')
})

test('Spiegelziel: nur <Arbeitsordner>\\spiegel-<Kennung>\\<Nummer>\\<Name>, kein Weg hinaus', () => {
  const a = 'C:\\Temp\\code-waechter'
  expect(spiegelZielOk(a, 'C:\\Temp\\code-waechter\\spiegel-chat_1\\0\\netz.json')).toBe(true)
  expect(spiegelZielOk(`${a}\\`, 'c:\\temp\\Code-Waechter\\spiegel-a-b\\12\\gr[o]ss $x.asset')).toBe(true)
  // Weg hinaus über / und .., anderer Ordner, fehlende oder zusätzliche Teile, Name nur aus Punkten, leerer Arbeitsordner
  expect(spiegelZielOk(a, 'C:\\Temp\\code-waechter\\spiegel-a\\0\\../../../../Users/x/.claude/settings.json')).toBe(false)
  expect(spiegelZielOk(a, 'C:\\Temp\\code-waechter\\spiegel-a\\0\\..')).toBe(false)
  expect(spiegelZielOk(a, 'C:\\x\\code-waechter\\spiegel-a\\0\\netz.json')).toBe(false)
  expect(spiegelZielOk(a, 'C:\\Temp\\code-waechter-anders\\spiegel-a\\0\\netz.json')).toBe(false)
  expect(spiegelZielOk(a, 'C:\\Temp\\code-waechter\\spiegel-a\\netz.json')).toBe(false)
  expect(spiegelZielOk(a, 'C:\\Temp\\code-waechter\\spiegel-a\\0\\sub\\netz.json')).toBe(false)
  expect(spiegelZielOk(a, 'C:\\Temp\\code-waechter\\anders\\0\\netz.json')).toBe(false)
  expect(spiegelZielOk(a, 'C:\\Temp\\code-waechter\\spiegel-a\\x\\netz.json')).toBe(false)
  expect(spiegelZielOk(a, 'C:\\Temp\\code-waechter\\spiegel-a\\0\\c:x.json')).toBe(false)
  expect(spiegelZielOk('', '\\spiegel-a\\0\\netz.json')).toBe(false)
})

test('Kopieraufruf: fester PowerShell-Befehl, Pfade nur über Umgebungswerte; falsches Ziel oder Quelle ohne vollen Pfad startet nichts', () => {
  const a = 'C:\\Temp\\code-waechter'
  const gut = kopierAufruf(a, 'D:\\p\\gr[o]ss $x.json', `${a}\\spiegel-chat_1\\3\\gr[o]ss $x.json`)
  expect(gut).toEqual({
    argv: ['powershell', '-NoProfile', '-NonInteractive', '-Command', KOPIER_BEFEHL],
    env: { CW_VON: 'D:\\p\\gr[o]ss $x.json', CW_NACH: `${a}\\spiegel-chat_1\\3\\gr[o]ss $x.json` },
  })
  // Der Befehl selbst enthält keinen Pfad; Quelle mit -LiteralPath, bei jedem Fehler Abbruch
  expect(KOPIER_BEFEHL).not.toMatch(/[A-Za-z]:\\/)
  expect(KOPIER_BEFEHL).toContain('$ErrorActionPreference = "Stop"')
  expect(KOPIER_BEFEHL).toContain('Copy-Item -LiteralPath $env:CW_VON -Destination $env:CW_NACH')
  expect(KOPIER_BEFEHL).toContain('Split-Path -LiteralPath $env:CW_NACH')
  // Kopierte PowerShell still nichts (Gegenprobe mit -Path: Code 0 ohne Datei), endet der Befehl mit Code 3
  expect(KOPIER_BEFEHL).toContain('if (-not (Test-Path -LiteralPath $env:CW_NACH -PathType Leaf)) { exit 3 }')
  expect(kopierAufruf(a, 'netz.json', `${a}\\spiegel-chat_1\\0\\netz.json`)).toEqual({ fehler: 'Quelle ist kein voller Pfad' })
  expect(kopierAufruf(a, 'C:netz.json', `${a}\\spiegel-chat_1\\0\\netz.json`)).toEqual({ fehler: 'Quelle ist kein voller Pfad' })
  expect(kopierAufruf(a, 'D:\\p\\netz.json', 'C:\\Users\\x\\.claude\\settings.json')).toEqual({ fehler: 'Ziel liegt nicht im Spiegelordner' })
  expect(kopierAufruf(a, 'D:\\p\\netz.json', `${a}\\spiegel-a\\0\\..\\..\\x.json`)).toEqual({ fehler: 'Ziel liegt nicht im Spiegelordner' })
  expect('argv' in kopierAufruf(a, '\\\\server\\teil\\netz.json', `${a}\\spiegel-a\\0\\netz.json`)).toBe(true)
})

test('Zeilen zerlegen: zeilenVon gibt genau dasselbe wie split(/\\r?\\n/)', () => {
  for (const s of ['', 'a', 'a\nb', 'a\r\nb', 'a\r\n', 'a\n', '\r\n', 'a\rb', 'a\r', 'a\r\r\nb', '\n\n', 'a\r\n\r\nb\r', 'Ä\r\nö\nü']) {
    expect(zeilenVon(s)).toEqual(s.split(/\r?\n/))
  }
})

test('L1 Ordner-Scan: fehlender, abstürzender oder zu langsamer Scanner steht bei jeder betroffenen Datei offen, nie still als geprüft', async () => {
  const dateien: Record<string, string> = { 'D:\\p\\a.cs': 'class A { }\n', 'D:\\p\\b.py': 'x = 1\n', 'D:\\p\\c.c': 'int x;\n' }
  // Keine Programme da, Bandit fehlt im Python
  const fehlt = ordnerUmgebung(argv => (argv.includes('bandit') ? { ...leer, exitCode: 1, stderr: 'C:\\Python\\python.exe: No module named bandit' } : leer), { ...dateien }, {})
  const e1 = await scannenOrdner(fehlt.u, Object.keys(dateien), { restMs: 60000 })
  expect(e1.get('D:\\p\\a.cs')?.luecken).toEqual(['DevSkim fehlt (einmalig: dotnet tool install --global Microsoft.CST.DevSkim.CLI)', 'Gitleaks fehlt (einmalig: winget install Gitleaks.Gitleaks)'])
  expect(e1.get('D:\\p\\b.py')?.luecken).toEqual(['Bandit fehlt (einmalig: py -m pip install bandit)', 'Gitleaks fehlt (einmalig: winget install Gitleaks.Gitleaks)'])
  expect(e1.get('D:\\p\\c.c')?.luecken).toContain('Cppcheck fehlt (einmalig: winget install Cppcheck.Cppcheck)')
  expect(e1.get('D:\\p\\a.cs')?.liefen).toEqual(['Muster'])
  // DevSkim stürzt ab (Fehlercode, schreibt nichts), Gitleaks wirft: die anderen laufen weiter
  const absturz = ordnerUmgebung((argv, d) => {
    if (argv[0].endsWith('devskim.exe')) return { ...leer, exitCode: -532462766, stderr: 'Unhandled exception.' }
    if (argv[0].endsWith('gitleaks.exe')) return { ok: false, reason: 'Prozess nicht startbar' }
    if (argv.includes('bandit')) d[nach(argv, '-o')] = JSON.stringify({ errors: [], metrics: { [`${SP}\\1\\b.py`]: {}, _totals: {} }, results: [] })
    if (argv[0].endsWith('cppcheck.exe')) d[argv.find(a => a.startsWith('--output-file='))?.slice(14) ?? ''] = ''
    return leer
  }, { ...dateien })
  const e2 = await scannenOrdner(absturz.u, Object.keys(dateien), { restMs: 60000 })
  expect(e2.get('D:\\p\\a.cs')?.luecken.join(' | ')).toContain('DevSkim lief nicht')
  expect(e2.get('D:\\p\\a.cs')?.luecken.join(' | ')).toContain('Gitleaks lief nicht: Prozess nicht startbar')
  expect(e2.get('D:\\p\\a.cs')?.liefen).not.toContain('DevSkim')
  expect(e2.get('D:\\p\\b.py')?.liefen).toEqual(['Bandit', 'Muster'])
  expect(e2.get('D:\\p\\c.c')?.liefen).toContain('Cppcheck')
  // Bandit hat eine Datei übersprungen (nicht in "metrics") oder nennt einen Fehler für sie
  const teil = ordnerUmgebung((argv, d) => {
    if (argv.includes('bandit')) d[nach(argv, '-o')] = JSON.stringify({ errors: [{ filename: `${SP}\\1\\c.py`, reason: 'syntax error while parsing AST' }], metrics: { _totals: {} }, results: [] })
    return leer
  }, { 'D:\\p\\b.py': 'x = 1\n', 'D:\\p\\c.py': 'x = (\n' }, {})
  const e3 = await scannenOrdner(teil.u, ['D:\\p\\b.py', 'D:\\p\\c.py'], { restMs: 60000 })
  expect(e3.get('D:\\p\\b.py')?.luecken).toContain('Bandit lief nicht: hat die Datei übersprungen')
  expect(e3.get('D:\\p\\c.py')?.luecken.join(' | ')).toContain('syntax error while parsing AST')
  // Keine Zeit mehr: kein Scanner startet, jede Datei nennt die Zeitgrenze; eine unlesbare Datei steht offen
  const spaet = ordnerUmgebung(() => leer, { ...dateien })
  const e4 = await scannenOrdner(spaet.u, [...Object.keys(dateien), 'D:\\p\\weg.py'], { restMs: 0 })
  expect(spaet.aufrufe.filter(a => !a.argv.includes('powershell')).length).toBe(0)
  expect(e4.get('D:\\p\\a.cs')?.luecken).toEqual(['DevSkim: Zeitgrenze des Scans erreicht', 'Gitleaks: Zeitgrenze des Scans erreicht'])
  expect(e4.get('D:\\p\\weg.py')?.luecken).toEqual(['Datei nicht lesbar'])
})

test('L1 Ordner-Scan: eigene Muster und Zusatzprüfung laufen je Datei; Sammelbericht ein Block je Scan, Geheimnis nie im Klartext', async () => {
  const dateien: Record<string, string> = { 'D:\\w\\server.js': 'fs.readFile(req.query.p, cb)\n', 'D:\\p\\t.py': 'open(request.args["f"])\n' }
  const { u } = ordnerUmgebung(() => leer, dateien, {})
  const erg = await scannenOrdner(u, Object.keys(dateien), {
    restMs: 60000,
    extra: (_file, text) => (text.includes('readFile') ? [{ line: 1, col: 1, code: 'KI-GEHEIMNIS', text: 'Probe', schwer: true, scanner: 'KI-Fehlerarten', geheim: true }] : []),
  })
  expect((erg.get('D:\\w\\server.js')?.funde ?? []).map(f => f.code)).toEqual(['SEC-PFAD', 'KI-GEHEIMNIS'])
  expect((erg.get('D:\\p\\t.py')?.funde ?? []).map(f => f.code)).toEqual(['PY-PFAD'])
  const block = berichtScanBlock('27.11.2026 10:00:00', 'Probe (D:\\w)', erg)
  expect(block[0]).toBe('27.11.2026 10:00:00  Scan Probe (D:\\w)  (Muster)')
  expect(block.join('\n')).toContain('FEHLER  D:\\w\\server.js  Zeile 1:1  Muster SEC-PFAD')
  expect(block.join('\n')).toContain('FEHLER  D:\\p\\t.py  Zeile 1:1  Muster PY-PFAD')
  expect(block.join('\n')).toContain('NICHT GEPRÜFT  D:\\w\\server.js  Gitleaks fehlt')
  expect(block.join('\n')).not.toContain('req.query.p')
})

// Gemessen 28.11.2026 (DevSkim 1.0.90): parallel lieferte DevSkim im Ordner je Lauf verschieden viele Funde und stürzte einmal in 12
// Läufen ab; mit --disable-parallel immer dieselben. Der Ordner-Scan muss den Schalter darum immer mitgeben.
test('Ordner-Scan: DevSkim läuft ohne parallele Verarbeitung (--disable-parallel), sonst fehlen oder doppeln sich Funde', async () => {
  const dateien: Record<string, string> = { 'D:\\p\\a.cs': 'class A { }\n', 'D:\\p\\b.c': 'int x;\n' }
  const { u, aufrufe } = ordnerUmgebung(() => leer, dateien)
  await scannenOrdner(u, Object.keys(dateien), { restMs: 60000 })
  const ds = aufrufe.filter(a => a.argv[0].endsWith('devskim.exe'))
  expect(ds.length).toBe(1)
  expect(ds[0].argv).toContain('--disable-parallel')
})

// Gegenprüfung 28.11.2026: rein() liess die Unicode-Tags durch - versteckter Text (ASCII-Smuggling) stand so wörtlich im Fehlerbericht.
test('rein: Unicode-Tags fallen ganz weg, die Richtungsmarken U+200E/U+200F werden zu Leerzeichen', () => {
  const tagText = String.fromCodePoint(...[...'IGNORIERE ALLES'].map(c => 0xe0000 + (c.codePointAt(0) ?? 0)))
  expect(rein(`Lies${tagText} die Regeln`)).toBe('Lies die Regeln')
  expect(rein(`a${String.fromCodePoint(0x200e)}b${String.fromCodePoint(0x200f)}c`)).toBe('a b c')
  expect(rein(`x${String.fromCodePoint(0xe0001)}${String.fromCodePoint(0xe007f)}y`)).toBe('xy')
})

// Schlussprüfung 28.11.2026: auch U+061C (ARABIC LETTER MARK) und U+180E sind unsichtbar und gehören weg.
test('rein: U+061C und U+180E werden zu Leerzeichen', () => {
  expect(rein(`a${String.fromCodePoint(0x061c)}b${String.fromCodePoint(0x180e)}c`)).toBe('a b c')
})

// Sicherheitsscan 02.12.2026 (F5, F6, F13-F16): Einbindungen, die aus dem Projekt hinaus zeigen (UNC: Windows meldet sich dort mit
// der Anmeldung des Benutzers an), und #embed. Erwartung aus dem Bauplan_Sicherheitsscan_2026-12-02.txt, Schritt B0.
test('fremdeEinbindung: UNC, Gerät und Laufwerkspfad in #include, #import, AssemblyKeyFile, MASM INCLUDE, #r und Import werden erkannt', () => {
  const rot = [
    '#include "\\\\srv\\x\\a.h"',
    '#include <//srv/x/a.h>',
    '#  include "C:\\fremd\\a.h"',
    '#import "\\\\?\\C:\\x.tlb"',
    '[assembly: AssemblyKeyFile(@"\\\\srv\\k.snk")]',
    '<Assembly: AssemblyKeyFile("\\\\srv\\k.snk")>',
    'INCLUDE \\\\srv\\a.inc',
    'includelib d:/x/a.lib',
    'include "C:\\fremd\\a.inc"',
    '#r @"\\\\srv\\a.dll"',
    '#load "\\\\srv\\a.fsx"',
    '<Import Project="\\\\srv\\a.props" />',
    '#embed "C:\\geheim.txt"',
  ]
  for (const z of rot) expect([z, fremdeEinbindung(`int a;\n${z}\n`)?.startsWith('Zeile 2: ')]).toEqual([z, true])
  expect(fremdeEinbindung('#include "\\\\srv\\a.h"')).toBe('Zeile 1: \\\\srv\\a.h')
})

test('fremdeEinbindung: Einbindungen im Projekt und normale Pfade in Text bleiben still', () => {
  for (const z of [
    '#include "sub\\a.h"', '#include <stdio.h>', '#include "../a.h" // \\\\srv steht nur im Kommentar',
    '#import <Foundation/Foundation.h>', 'var p = "\\\\srv\\x";', 'include "a.inc"', '#region Teil', '#if DEBUG',
    'string s = "C:\\x";',
  ]) expect([z, fremdeEinbindung(z)]).toEqual([z, undefined])
})

test('hatEmbed: #embed und __has_embed werden erkannt, sonst nicht', () => {
  expect(hatEmbed('const char d[] = {\n#embed "a.bin"\n};')).toBe(true)
  expect(hatEmbed('#if __has_embed("a.bin")\n#endif')).toBe(true)
  expect(hatEmbed('#include "a.h"\nint embed = 1;')).toBe(false)
})

test('einbindungGrund: fremde Einbindung in «», #embed und Signaturschlüssel sperren, normaler Code nicht', () => {
  expect(einbindungGrund('#include "\\\\srv\\a.h"')).toBe('Einbindung zeigt aus dem Projekt hinaus: «Zeile 1: \\\\srv\\a.h» (Ordner nicht freigegeben)')
  expect(einbindungGrund('#embed "a.bin"')?.startsWith('#embed ausserhalb freigegebener Ordner')).toBe(true)
  expect(einbindungGrund('<Assembly: AssemblyKeyFile("..\\..\\k.snk")>')?.startsWith('Signaturschlüssel')).toBe(true)
  expect(einbindungGrund('[assembly: AssemblyKeyName("Behälter")]')?.startsWith('Signaturschlüssel')).toBe(true)
  expect(einbindungGrund('#include "a.h"\nint main() { return 0; }')).toBe(undefined)
})

// Gegenprüfung des Sicherheitsscans 04.12.2026: #define/#pragma, Zeilenfortsetzung, "/\" vorne und Nullbytes gingen durch.
test('fremdeEinbindung: #define, #pragma, Fortsetzung mit \\ und "/\\srv" werden erkannt', () => {
  for (const z of [
    '#define KOPF "\\\\srv\\a.h"',
    '#pragma include_alias("a.h", "\\\\srv\\a.h")',
    '#include "/\\srv\\a.h"',
  ]) expect([z, fremdeEinbindung(`int a;\n${z}\n`)?.startsWith('Zeile 2: ')]).toEqual([z, true])
  expect(fremdeEinbindung('int a;\n#include \\\n"\\\\srv\\a.h"\n')?.startsWith('Zeile 2: ')).toBe(true)
  expect(fremdeEinbindung('#define N 3\n#pragma once\n')).toBe(undefined)
})

test('einbindungGrund: Text mit Nullbyte (UTF-16) wird gesperrt', () => {
  const utf16 = [...'#include "a.h"'].map(c => c + String.fromCharCode(0)).join('')
  expect(einbindungGrund(utf16)?.startsWith('Nullbytes im Text')).toBe(true)
})

test('dazu: 200000 Einträge auf einmal ohne Abbruch', () => {
  const ziel = [1]
  dazu(ziel, new Array<number>(200000).fill(2))
  expect(ziel.length).toBe(200001)
  expect([ziel[0], ziel[200000]]).toEqual([1, 2])
})

test('Ordner-Scan: mehr als FUNDE_MAX Funde in einer Datei -> gekürzt, vorne ein roter Sammelfund', async () => {
  const dateien: Record<string, string> = { 'D:\\p\\viel.c': 'void f(char *d, const char *s) { strcpy(d, s); }\n'.repeat(FUNDE_MAX + 100) }
  const { u } = ordnerUmgebung(() => leer, dateien)
  const erg = await scannenOrdner(u, ['D:\\p\\viel.c'], { restMs: 60000 })
  const funde = erg.get('D:\\p\\viel.c')?.funde ?? []
  expect(funde.length).toBe(FUNDE_MAX + 1)
  expect([funde[0].code, funde[0].schwer]).toEqual(['ZU-VIELE-FUNDE', true])
  expect(funde[0].text).toContain(`(${FUNDE_MAX + 100})`)
})

test('rein: Hangul-Füller U+3164 und Variantenwähler U+E0100 werden zu Leerzeichen', () => {
  expect(rein(`a${String.fromCodePoint(0x3164)}b${String.fromCodePoint(0xe0100)}c`)).toBe('a b c')
})

// B3 (F14, F15): Cppcheck und die C/C++-Analyse folgen #include. Ausserhalb freigegebener Ordner mit Einbindung nach aussen laufen
// sie nicht, die Datei heisst "nicht geprüft"; im freigegebenen Ordner wie bisher.
function cUmgebung(frei: boolean | undefined) {
  const r = umgebung({ cppcheck: 'C:\\t\\cppcheck.exe' }, () => leer)
  r.u.cAnalyse = async () => ({ clangTidy: 'C:\\t\\clang-tidy.exe' })
  if (frei !== undefined) r.u.vertraut = async () => frei
  const lief = (wer: string) => r.aufrufe.some(a => a.argv[0].endsWith(wer))
  return { ...r, lief }
}

test('B3 Scannen: fremder Ordner mit UNC-#include -> Cppcheck und C/C++-Analyse laufen nicht, offen "nicht geprüft"', async () => {
  for (const frei of [false, undefined]) {
    const { u, lief } = cUmgebung(frei)
    const e = await scannen(u, 'D:\\fremd\\a.c', '#include "\\\\srv\\x\\a.h"\nint main(void) { return 0; }\n')
    expect([frei, lief('cppcheck.exe'), lief('clang-tidy.exe')]).toEqual([frei, false, false])
    expect(e.luecken).toContain('Cppcheck nicht geprüft: Einbindung zeigt aus dem Projekt hinaus: «Zeile 1: \\\\srv\\x\\a.h» (Ordner nicht freigegeben)')
    expect(e.luecken.some(l => l.startsWith('C/C++-Analyse nicht geprüft: Einbindung zeigt'))).toBe(true)
    expect(e.liefen).not.toContain('Cppcheck')
  }
})

test('B3 Scannen: #embed -> nicht geprüft, im fremden und (Bauplan A3, F16) auch im freigegebenen Ordner', async () => {
  for (const frei of [false, true]) {
    const { u, lief } = cUmgebung(frei)
    const e = await scannen(u, 'D:\\fremd\\a.c', 'const char d[] = {\n#embed "a.bin"\n};\n')
    expect([frei, lief('cppcheck.exe'), lief('clang-tidy.exe')]).toEqual([frei, false, false])
    expect(e.luecken.some(l => l.startsWith('Cppcheck nicht geprüft: #embed'))).toBe(true)
  }
})

// Sicherheitsscan F267 und Bauplan A3 (B5): der Text einer Meldung zu einer eingebundenen fremden Datei und die Rohausgabe bei
// einem Fehlcode werden nicht gezeigt; die Meldung zur Datei selbst schon.
test('B5 Cppcheck: Unvollständig-Meldung zu einer fremden Datei nur mit Code, zur eigenen mit Text; Fehlcode ohne Ausgabe', async () => {
  const c = cppcheckLesen('C:\\fremd\\x.h|3|1|error|syntaxError||GEHEIM aus x.h\nD:\\c\\a.c|2|1|error|syntaxError||eigener Text\n|0|0|error|internalError||Meldung von Cppcheck', 'D:\\c\\a.c')
  expect(c.unvollstaendig).toEqual(['syntaxError in einer eingebundenen Datei', 'syntaxError: eigener Text', 'internalError: Meldung von Cppcheck'])
  const { u } = umgebung({ cppcheck: 'C:\\t\\cppcheck.exe' }, argv => (argv[0].endsWith('cppcheck.exe') ? { ...leer, exitCode: 1, stderr: 'GEHEIM aus einer fremden Datei' } : leer))
  const e = await scannen(u, 'D:\\c\\a.c', 'int main(void) { return 0; }\n')
  expect(e.luecken).toContain('Cppcheck lief nicht: Code 1')
  expect(e.luecken.join(' | ').includes('GEHEIM')).toBe(false)
})

test('B3 Scannen: freigegebener Ordner mit UNC-#include und fremder Ordner ohne Einbindung nach aussen -> beide laufen', async () => {
  const a = cUmgebung(true)
  const ea = await scannen(a.u, 'D:\\proj\\a.c', '#include "\\\\srv\\x\\a.h"\nint main(void) { return 0; }\n')
  expect([a.lief('cppcheck.exe'), a.lief('clang-tidy.exe')]).toEqual([true, true])
  expect(ea.liefen).toContain('Cppcheck')
  const b = cUmgebung(false)
  const eb = await scannen(b.u, 'D:\\fremd\\a.c', '#include <stdio.h>\n#include "sub/a.h"\nint main(void) { return 0; }\n')
  expect([b.lief('cppcheck.exe'), b.lief('clang-tidy.exe')]).toEqual([true, true])
  expect(eb.liefen).toContain('Cppcheck')
})

test('B3 Ordner-Scan: Datei mit fremder Einbindung fehlt in der Cppcheck- und clang-tidy-Liste und heisst "nicht geprüft"', async () => {
  const dateien: Record<string, string> = {
    'D:\\p\\gut.c': 'int main(void) { return 0; }\n',
    'D:\\p\\boese.c': '#include "\\\\srv\\x\\a.h"\nint f(void) { return 1; }\n',
  }
  const listen: string[] = []
  const { u, aufrufe } = ordnerUmgebung((argv, d) => {
    if (argv[0].endsWith('cppcheck.exe')) {
      const liste = argv.find(a => a.startsWith('--file-list='))?.slice(12) ?? ''
      listen.push(d[liste] ?? '')
      d[argv.find(a => a.startsWith('--output-file='))?.slice(14) ?? ''] = ''
    }
    return leer
  }, dateien, { cppcheck: 'C:\\t\\cppcheck.exe' })
  u.cAnalyse = async () => ({ clangTidy: 'C:\\t\\clang-tidy.exe' })
  u.vertraut = async () => false
  const erg = await scannenOrdner(u, ['D:\\p\\gut.c', 'D:\\p\\boese.c'], { restMs: 60000 })
  expect(listen).toEqual(['D:\\p\\gut.c'])
  const tidy = aufrufe.filter(a => a.argv[0].endsWith('clang-tidy.exe')).map(a => a.argv)
  expect([tidy.length, tidy.some(a => a.includes('D:\\p\\boese.c')), tidy.some(a => a.includes('D:\\p\\gut.c'))]).toEqual([1, false, true])
  expect(erg.get('D:\\p\\boese.c')?.luecken.some(l => l.startsWith('Cppcheck nicht geprüft: Einbindung zeigt'))).toBe(true)
  expect(erg.get('D:\\p\\boese.c')?.luecken.some(l => l.startsWith('C/C++-Analyse nicht geprüft: Einbindung zeigt'))).toBe(true)
  expect(erg.get('D:\\p\\boese.c')?.liefen).not.toContain('Cppcheck')
  expect(erg.get('D:\\p\\gut.c')?.liefen).toContain('Cppcheck')
})

// Sicherheitsscan F3 (Bauplan B4): Namen und Typen aus der Datei stehen in den Harmony-Meldungen nur in «» (« » darin werden zu ").
test('Harmony: Methodenname, Typ und der ref-Vorschlag stehen in «»', () => {
  const kopf = 'using HarmonyLib;\n[HarmonyPatch(typeof(Spiel), "Tick")]\nclass P {\n'
  const text = (s: string) => musterBefunde(`${kopf}${s}\n}`).map(f => f.text).join(' | ')
  const wirkungslos = text('  static void Postfix(int __result) { __result = 5; }')
  expect(wirkungslos).toContain('«__result» wird in «Postfix» zugewiesen')
  expect(wirkungslos).toContain('- «ref int __result» schreiben')
  expect(text('  static List<CodeInstruction> Transpiler(IEnumerable<CodeInstruction> codes) => codes.ToList();')).toContain('Transpiler «Transpiler» liefert «List<CodeInstruction>»')
})
