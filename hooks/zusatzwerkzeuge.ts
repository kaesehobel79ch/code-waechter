// Auswertung der Prüfprogramme aus Welle 2 (28.11.2026, "Beides ja" auf "Downloads für Welle 2 freigeben?"):
// PSScriptAnalyzer (PowerShell), ShellCheck (Bash/sh) und mypy (Python-Typen). Alle drei lädt der Benutzer mit
// /waechter-werkzeuge install <id> (werkzeuge.ts); register.tsx ruft sie nur, wenn sie geladen sind, sonst prüft der Wächter wie
// vorher. Hier stehen nur die Aufrufzeilen und das Lesen der Ausgabe, ohne Zugriff auf Dateien oder Programme (darum einzeln prüfbar).
//
// Rot (Fehler) und Vorschlag, mit Quelle bzw. Messung:
//  PowerShell (PSScriptAnalyzer 1.25.0; Regeln und Stufen mit Get-ScriptAnalyzerRule aus dem geladenen Paket gelesen, 29.11.2026):
//   rot:       jede Regel der Stufe "Error" (PSScriptAnalyzer selbst stuft sie so ein, z. B. PSAvoidUsingConvertToSecureStringWithPlainText,
//              PSAvoidUsingUsernameAndPasswordParams, PSAvoidUsingComputerNameHardcoded, PSReservedParams) und die Sicherheitsregeln
//              der Stufe "Warning" in PSA_SICHERHEIT: die Voreinstellung Settings\ScriptSecurity.psd1 des Pakets
//              (PSAvoidUsingPlainTextForPassword, PSUsePSCredentialType), Invoke-Expression (Lückenliste Skripte P6, CWE-78) und
//              PSAvoidUsingAllowUnencryptedAuthentication (Anmeldung ohne Verschlüsselung).
//   Vorschlag: die Regeln in PSA_HINWEIS (mögliche Fehler: leerer catch, $null rechts im Vergleich, = statt -eq, > statt -gt,
//              ungenutzte Variable und Parameter, irreführender Backtick, Zuweisung an automatische Variable, schwache Prüfsummen ...).
//   still:     Stilregeln (Aliase, Write-Host, Verben, Einrückung, Leerzeichen ...), damit nichts zugemüllt wird, und Parserfehler
//              (die meldet schon der PowerShell-Parser; mit ihnen ist die Analyse unvollständig und zählt nicht).
//   Gemessen an echten 10 PowerShell-Skripten (29.11.2026): 1 Fund, PSPossibleIncorrectComparisonWithNull in UiaHilfe.ps1:44 (Vorschlag).
//  Shell (ShellCheck 0.11.0, https://www.shellcheck.net/wiki/): rot "error", Vorschlag "warning", still "info" und "style".
//   Gemessen an echten 18 Shell-Skripten (29.11.2026): 0 error, 1 warning (SC2034 in Werkzeug\baukasten.sh:75, M nie gelesen).
//  Python (mypy): siehe MYPY_ROT und MYPY_HINWEIS.
// Welle 2, Rest (29.11.2026: "mach jetzt den Rest und sorg dafür, dass alles drin ist"):
//  C# Microsoft.VisualStudio.Threading.Analyzers 18.12.1 und Microsoft.Unity.Analyzers 1.28.0: siehe VSTHRD_* und UNT_* (Messung an
//   40 Projekten echten und dem Unity-Projekt, analysatoren_messung.txt).
//  TypeScript typescript-eslint 8.74.0: siehe TSE_ROT (no-floating-promises, no-misused-promises in Bedingungen) und tseslintAuswerten.
//  Doppelter Code jscpd 5.4.3: kopierte Blöcke ab 8 Zeilen in derselben Datei, nur Vorschlag (jscpdArgs, jscpdAuswerten).
//
// Evaluation of the wave-2 checkers (PSScriptAnalyzer, ShellCheck, mypy, VS threading and Unity analyzers, typescript-eslint, jscpd):
// command lines and output parsing only.

import { t } from './i18n'

export type ZFund = { file: string; line: number; col: number; code: string; text: string }
// undefined: die Ausgabe ist nicht die erwartete (Programm lief nicht durch); dann zählt sie nicht.
export type ZErgebnis = { fehler: ZFund[]; hinweise: ZFund[]; grenze?: string }

const zahl = (v: unknown): number => (typeof v === 'number' && Number.isFinite(v) && v > 0 ? Math.floor(v) : 0)
const text = (v: unknown): string => (typeof v === 'string' ? v.replace(/\s+/g, ' ').trim() : '')

// ====================================================================================== PowerShell: PSScriptAnalyzer
// Sicherheitsregeln der Stufe "Warning", die trotzdem rot sind (Quellen siehe Kopf).
export const PSA_SICHERHEIT = new Set([
  'PSAvoidUsingInvokeExpression',
  'PSAvoidUsingPlainTextForPassword',
  'PSUsePSCredentialType',
  'PSAvoidUsingAllowUnencryptedAuthentication',
])

// Vorschläge: Regeln, die auf einen möglichen Fehler zeigen (Beschreibungen: learn.microsoft.com/powershell/utility-modules/
// psscriptanalyzer/rules/<Regel ohne PS>). PSAvoidUsingBrokenHashAlgorithms nur als Vorschlag: MD5/SHA1 sind oft nur Prüfsummen
// (wie CA5350 bei C#).
export const PSA_HINWEIS = new Set([
  'PSAvoidUsingEmptyCatchBlock',
  'PSAvoidAssignmentToAutomaticVariable',
  'PSPossibleIncorrectComparisonWithNull',
  'PSPossibleIncorrectUsageOfAssignmentOperator',
  'PSPossibleIncorrectUsageOfRedirectionOperator',
  'PSUseDeclaredVarsMoreThanAssignments',
  'PSReviewUnusedParameter',
  'PSMisleadingBacktick',
  'PSAvoidOverwritingBuiltInCmdlets',
  'PSUseUsingScopeModifierInNewRunspaces',
  'PSAvoidDefaultValueForMandatoryParameter',
  'PSAvoidInvokingEmptyMembers',
  'PSAvoidMultipleTypeAttributes',
  'PSUseCmdletCorrectly',
  'PSAvoidUsingBrokenHashAlgorithms',
  'PSAvoidUsingWMICmdlet',
  'PSShouldProcess',
])

export const PSA_MARKE = 'CW_PSA '

// Läuft mit Windows PowerShell 5.1 (powershell -NoProfile -NonInteractive -Command). Geladen wird die DLL des Moduls direkt, nicht
// PSScriptAnalyzer.psd1/.psm1: eine Binär-DLL ist von der Ausführungsrichtlinie nicht betroffen (gemessen 29.11.2026 mit
// -ExecutionPolicy Restricted: läuft), ein .psm1 wäre es. Newtonsoft.Json lädt das .psm1 unter 5.1 selbst vor, darum hier auch.
// Zeile und Spalte aus Extent: ohne ScriptAnalyzer.types.ps1xml sind Line und Column leer (gemessen). Analysiert wird der Text
// (-ScriptDefinition): -Path deutet [ ] im Dateinamen als Platzhalter, -LiteralPath gibt es nicht (gemessen).
// Werte kommen über die Umgebung: CW_PSA (Ordner des Moduls), CW_FILE (Datei).
// -Settings @{}: ohne eigene Einstellung lädt PSScriptAnalyzer eine PSScriptAnalyzerSettings.psd1 aus dem aktuellen Ordner
// (Sicherheitsscan 02.12.2026, F1; gemessen 04.12.2026: ExcludeRules darin schaltete PSAvoidUsingInvokeExpression ab, mit
// -Settings @{} kam der Fund). -IncludeSuppressed: SuppressMessage im Skript blendet keinen Fund aus.
export const PSA_SNIPPET =
  "$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.Encoding]::UTF8;$m=$env:CW_PSA;" +
  "Add-Type -LiteralPath (Join-Path $m 'Newtonsoft.Json.dll');" +
  "Import-Module -Name (Join-Path $m 'Microsoft.Windows.PowerShell.ScriptAnalyzer.dll');" +
  '$r=@(Invoke-ScriptAnalyzer -ScriptDefinition ([IO.File]::ReadAllText($env:CW_FILE)) -Settings @{} -IncludeSuppressed);' +
  `'${PSA_MARKE}'+(ConvertTo-Json -Compress -InputObject @($r|ForEach-Object{@{l=$_.Extent.StartLineNumber;c=$_.Extent.StartColumnNumber;s=[string]$_.Severity;r=[string]$_.RuleName;m=[string]$_.Message}}))`

export function psaAuswerten(stdout: string, file: string): ZErgebnis | undefined {
  const zeile = stdout.split(/\r?\n/).find(z => z.startsWith(PSA_MARKE))
  if (zeile === undefined) return undefined
  let liste: unknown
  try {
    liste = JSON.parse(zeile.slice(PSA_MARKE.length))
  } catch {
    // keine lesbare Ausgabe: der Aufrufer meldet "lief nicht durch"
    return undefined
  }
  if (!Array.isArray(liste)) return undefined
  const fehler: ZFund[] = []
  const hinweise: ZFund[] = []
  for (const x of liste) {
    if (typeof x !== 'object' || x === null) continue
    const o = x as Record<string, unknown>
    const stufe = text(o.s)
    // Parserfehler: die meldet der PowerShell-Parser; mit ihnen ist der Baum unvollständig (z. B. Schreibweise von PowerShell 7 in 5.1).
    if (stufe === 'ParseError') {
      return {
        fehler: [],
        hinweise: [],
        grenze: t(
          'PSScriptAnalyzer (Windows PowerShell 5.1) konnte die Datei nicht ganz lesen, nicht analysiert',
          'PSScriptAnalyzer (Windows PowerShell 5.1) could not fully parse the file, not analysed',
        ),
      }
    }
    const regel = text(o.r)
    const f: ZFund = { file, line: zahl(o.l), col: zahl(o.c), code: regel, text: text(o.m) }
    if (stufe === 'Error' || PSA_SICHERHEIT.has(regel)) fehler.push(f)
    else if (PSA_HINWEIS.has(regel)) hinweise.push(f)
  }
  return { fehler, hinweise }
}

// ====================================================================================== Shell: ShellCheck
// --norc: keine .shellcheckrc des Projekts (gleiche Regeln überall, wie ruff --isolated). Ohne #!-Zeile meldet ShellCheck sonst
// SC2148 (Zielshell unbekannt) als Fehler; der Wächter prüft solche Dateien ohnehin mit bash -n, darum dann -s bash (eine
// Byte-Reihenfolge-Marke 0xFEFF am Anfang zählt nicht; als Zahl geschrieben, nie als Zeichen im Text).
export function shellcheckArgs(exe: string, file: string, inhalt: string): string[] {
  const ohneKopf = !(inhalt.charCodeAt(0) === 0xfeff ? inhalt.slice(1) : inhalt).startsWith('#!')
  return [exe, '--norc', ...(ohneKopf ? ['-s', 'bash'] : []), '-f', 'json', file]
}

// Endcodes laut shellcheck --help bzw. Handbuch: 0 nichts gefunden, 1 Funde, 2 und höher: nicht verarbeitet.
export function shellcheckAuswerten(stdout: string, exitCode: number, file: string): ZErgebnis | undefined {
  if (exitCode !== 0 && exitCode !== 1) return undefined
  let liste: unknown
  try {
    liste = JSON.parse(stdout.trim())
  } catch {
    // keine lesbare Ausgabe: zählt nicht
    return undefined
  }
  if (!Array.isArray(liste)) return undefined
  const fehler: ZFund[] = []
  const hinweise: ZFund[] = []
  for (const x of liste) {
    if (typeof x !== 'object' || x === null) continue
    const o = x as Record<string, unknown>
    const code = typeof o.code === 'number' ? `SC${o.code}` : ''
    const f: ZFund = { file, line: zahl(o.line), col: zahl(o.column), code, text: text(o.message) }
    if (o.level === 'error') fehler.push(f)
    else if (o.level === 'warning') hinweise.push(f)
  }
  return { fehler, hinweise }
}

// ====================================================================================== Python: mypy
// Rot nur, was beim Laufen sicher scheitert. Ohne Typangaben prüft mypy Funktionsrümpfe nicht (Standard ohne --check-untyped-defs):
// ungetypter Code bleibt still. Gemessen 29.11.2026 an echten 299 Python-Dateien (mypy 2.4.1, Python 3.14, je Datei einzeln wie der
// Wächter, 107 s): call-arg 0, attr-defined 9, union-attr 23, arg-type 8, operator 6, index/return-value/call-overload je 1,
// dazu 194 var-annotated, 27 assignment, 9 misc, 5 list-item (Stilfragen ohne Laufzeitfehler, still).
//  - call-arg (falsche Zahl oder falscher Name von Argumenten): TypeError beim Aufruf, rot.
//  - attr-defined nur Vorschlag: alle 9 Funde waren Fehlalarme, z. B. eine Variable, die später einen anderen Typ bekommt
//    (startpaket_bauen.py:175 "str has no attribute write", f zuerst Text, dann Datei), Image.LANCZOS (gibt es in Pillow 13.0.0,
//    nachgeprüft) und Zuweisungen an Module (b25_einzeln.py:30).
//  - name-defined nicht rot: unbekannte Namen meldet schon pyflakes; die Fälle, die der Wächter dort bewusst auslässt (Blender,
//    exec(open(...))), meldete mypy sonst wieder.
//  - union-attr (z. B. re.match(...).group() ohne Prüfung auf None) und die übrigen: Vorschlag, oft sicher durch den Ablauf.
export const MYPY_ROT = new Set(['call-arg'])
export const MYPY_HINWEIS = new Set(['attr-defined', 'union-attr', 'arg-type', 'index', 'operator', 'return-value', 'call-overload', 'func-returns-value'])

// --config-file= (leer): keine Einstellungsdatei lesen; --ignore-missing-imports: fehlende Pakete (bpy, UnityPy ...) sind kein Fehler;
// --follow-imports=silent: eingebundene eigene Module werden gelesen, aber nicht gemeldet; -O json: eine JSON-Zeile je Meldung.
export function mypyArgs(python: string[], file: string, cache: string): string[] {
  return [
    ...python, '-X', 'utf8', '-m', 'mypy', '--config-file=', '-O', 'json', '--ignore-missing-imports', '--follow-imports=silent',
    '--no-error-summary', '--show-column-numbers', '--cache-dir', cache, file,
  ]
}

// Endcodes von mypy: 0 nichts, 1 Funde, 2 Absturz oder falscher Aufruf. Jede Zeile ist ein JSON-Objekt.
export function mypyAuswerten(stdout: string, exitCode: number, file: string, gleich: (a: string, b: string) => boolean): ZErgebnis | undefined {
  if (exitCode !== 0 && exitCode !== 1) return undefined
  const fehler: ZFund[] = []
  const hinweise: ZFund[] = []
  for (const zeile of stdout.split(/\r?\n/)) {
    if (zeile.trim() === '') continue
    let o: Record<string, unknown>
    try {
      o = JSON.parse(zeile) as Record<string, unknown>
    } catch {
      // eine Zeile, die kein JSON ist: die ganze Ausgabe zählt nicht
      return undefined
    }
    if (typeof o !== 'object' || o === null || o.severity !== 'error') continue
    const fundDatei = typeof o.file === 'string' ? o.file : ''
    if (!gleich(fundDatei, file)) continue
    const code = text(o.code)
    // mypy zählt Spalten ab 0
    const f: ZFund = { file, line: zahl(o.line), col: zahl(o.column) + 1, code, text: text(o.message) }
    if (MYPY_ROT.has(code)) fehler.push(f)
    else if (MYPY_HINWEIS.has(code)) hinweise.push(f)
  }
  if (exitCode === 1 && fehler.length === 0 && hinweise.length === 0 && stdout.trim() === '') return undefined
  return { fehler, hinweise }
}

// ====================================================================================== C#: Threading- und Unity-Analysatoren
// Alle Regeln der Fassungen (Regellisten docfx/analyzers/index.md von vs-threading v18.12.1 und doc/index.md von
// Microsoft.Unity.Analyzers 1.28.0, gelesen 29.11.2026). Jede Regel wird in der eigenen .globalconfig ausdrücklich eingestellt: warning
// für rot und Vorschlag (rot macht register.tsx daraus, wie bei CS4014), none für den Rest. VSTHRD004, 011, 107 und 109 sind von Haus
// aus "Error": ohne Einstellung bräche sonst der Bau ab, VSTHRD011 schon bei jedem Lazy<Task<T>>.
export const VSTHRD_ALLE = [1, 2, 3, 4, 10, 11, 12, 13, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 200, 202]
  .map(n => `VSTHRD${String(n).padStart(3, '0')}`)
// Rot: beim Laufen sicher falsch, gemessen an 40 Projekten echten (29.11.2026) je 0 Funde:
//   VSTHRD107 Task im using nicht abgewartet (Dispose der Aufgabe statt des Ergebnisses), VSTHRD116 [ThreadStatic] an einem Feld der
//   Instanz (wirkt nicht), VSTHRD117 [ThreadStatic]-Feld im Typ-Initialisierer gesetzt (gilt nur für einen Thread).
export const VSTHRD_ROT = new Set(['VSTHRD107', 'VSTHRD116', 'VSTHRD117'])
// Vorschlag (gemessen): VSTHRD002 synchrones Warten (.Result, .Wait()) 14, VSTHRD101 async-Lambda als void-Rückruf 5, VSTHRD105
// TaskScheduler.Current angenommen 2, VSTHRD110 Ergebnis eines Task-Aufrufs unbeachtet 39 (meist Dispatcher.InvokeAsync für die
// Anzeige, gewollt), VSTHRD114 null aus einer Task-Methode 0 (wie MA0022 Vorschlag).
// Aus (none): VSTHRD100 (70 Funde, jede async void-Methode, auch die erlaubten Ereignis-Handler, z. B. Installieren_Click in einem Programm
// Chat; wie MA0155), VSTHRD103 (13 Funde, dieselben Stellen wie CA1849), VSTHRD111 (930, ConfigureAwait), VSTHRD200 (47, Namen),
// VSTHRD202 (9, Stil), VSTHRD001/003/004/010-013/106/108/109/115 (gelten für JoinableTaskFactory aus Visual-Studio-Erweiterungen; 001 65
// und 003 3 Funde ohne JoinableTaskFactory), VSTHRD102/104/112/113 (Umbau-Vorschläge, Stufe Info).
export const VSTHRD_HINWEIS = new Set(['VSTHRD002', 'VSTHRD101', 'VSTHRD105', 'VSTHRD110', 'VSTHRD114'])

export const UNT_ALLE = Array.from({ length: 46 }, (_, i) => `UNT${String(i + 1).padStart(4, '0')}`)
// Rot (Unity ruft die Methode nie oder es scheitert beim Laufen), gemessen an 29 Projekten mit UnityEngine-Verweis und dem
// Unity-Projekt (31 Skripte) je 0 Funde: UNT0006 falsche Signatur einer Unity-Nachricht, UNT0033 falsche Gross-/Kleinschreibung
// (update statt Update), UNT0012 Coroutine ohne StartCoroutine, UNT0014 GetComponent mit einem Typ, der keine Komponente ist,
// UNT0030 Destroy auf einem Transform.
export const UNT_ROT = new Set(['UNT0006', 'UNT0012', 'UNT0014', 'UNT0030', 'UNT0033'])
// Vorschlag: die übrigen Regeln der Arten "Correctness" und "Type Safety". Gemessen: UNT0008 ?. auf Unity-Objekten 204 Funde (darum
// nicht rot, Lückenliste wollte rot), UNT0007 ?? 7 (z. B. FindPart(...) ?? root mit echtem null), UNT0010 new für eine Komponente 3 (alle
// in Feuer\Probe\ProbeWeg.cs: die Probe läuft ausserhalb von Unity und baut die Teile absichtlich so). Aus: Performance, Readability,
// UNT0001-0003, 0005 (zurückgezogen), 0021 (nur auf Wunsch, 22 Funde), 0039.
export const UNT_HINWEIS = new Set([
  'UNT0004', 'UNT0007', 'UNT0008', 'UNT0009', 'UNT0010', 'UNT0011', 'UNT0013', 'UNT0015', 'UNT0016', 'UNT0020', 'UNT0023', 'UNT0025',
  'UNT0027', 'UNT0029', 'UNT0031', 'UNT0040', 'UNT0043',
])

const stufen = (alle: string[], an: (r: string) => boolean): string[] =>
  alle.map(r => `dotnet_diagnostic.${r}.severity = ${an(r) ? 'warning' : 'none'}`)
export const vsthreadingZeilen = (): string[] => stufen(VSTHRD_ALLE, r => VSTHRD_ROT.has(r) || VSTHRD_HINWEIS.has(r))
export const unityZeilen = (): string[] => stufen(UNT_ALLE, r => UNT_ROT.has(r) || UNT_HINWEIS.has(r))

// Welche Stufe eine Warnung des Übersetzers mit diesen Analysatoren hat. Nur mit dem eigenen, geladenen Werkzeug: bindet ein Projekt
// das Paket selbst ein, gelten seine Meldungen nicht (wie bei Meziantou).
export function analysatorStufe(code: string, geladen: { vs: boolean; unt: boolean }): 'fehler' | 'hinweis' | undefined {
  if (geladen.vs && VSTHRD_ROT.has(code)) return 'fehler'
  if (geladen.vs && VSTHRD_HINWEIS.has(code)) return 'hinweis'
  if (geladen.unt && UNT_ROT.has(code)) return 'fehler'
  if (geladen.unt && UNT_HINWEIS.has(code)) return 'hinweis'
  return undefined
}

// ====================================================================================== TypeScript: typescript-eslint
// Regeln nach typescript-eslint.io/rules/no-floating-promises und /no-misused-promises (Fassung 8.74.0, Meldungsarten aus dem Paket
// gelesen): eine nicht abgewartete Promise (jede Meldungsart von no-floating-promises) und eine Promise, wo ein Wert erwartet wird
// (conditional: if (promise), spread: {...promise}, predicate: filter(async ...)), sind beim Laufen sicher falsch - rot. Eine
// async-Funktion als void-Rückruf (voidReturn*) ist bei Ereignissen erlaubt (CLAUDE.md, Fehlerart 11: async void nur für Ereignisse,
// dann mit try) - Vorschlag. Gemessen 29.11.2026 an echten 366 TypeScript-Dateien (eigene Mods, Code-Waechter, Wiederaufbau): 0 Funde.
export const TSE_FLOATING = '@typescript-eslint/no-floating-promises'
export const TSE_MISUSED = '@typescript-eslint/no-misused-promises'
const TSE_MISUSED_ROT = new Set(['conditional', 'spread', 'predicate'])

// Die Einstellungsdatei liegt im Ordner von ESLint (wie code-waechter.eslint.config.mjs); typescript-eslint im Werkzeugordner daneben
// (werkzeuge.ts, exe tseslint\node_modules\typescript-eslint\dist\index.js): darum der feste Pfad "../tseslint/...". Ohne tsconfig.json
// (CW_TSE_LOSE=1) prüft der Projektdienst die Datei allein; sonst gilt die tsconfig.json des Projekts. Erweiterungen von TypeScript lädt
// der Projektdienst nicht (loadTypeScriptPlugins ist aus, createProjectService.js der Fassung gelesen).
// regexp: eslint-plugin-regexp ist geladen (dann prüft dieselbe Einstellungsdatei auch die regulären Ausdrücke, REGEXP_REGELN).
export function tseslintKonfig(regexp: boolean): string {
  return [
    "import tseslint from '../tseslint/node_modules/typescript-eslint/dist/index.js'",
    ...(regexp ? [REGEXP_IMPORT] : []),
    "const lose = process.env.CW_TSE_LOSE === '1'",
    'export default [',
    '  {',
    "    files: ['**/*.ts', '**/*.tsx', '**/*.mts', '**/*.cts'],",
    '    languageOptions: {',
    '      parser: tseslint.parser,',
    "      parserOptions: { projectService: lose ? { allowDefaultProject: ['*.ts', '*.tsx', '*.mts', '*.cts'] } : true, tsconfigRootDir: process.cwd() },",
    '    },',
    `    plugins: { '@typescript-eslint': tseslint.plugin${regexp ? ', regexp' : ''} },`,
    `    rules: { '${TSE_FLOATING}': 'warn', '${TSE_MISUSED}': 'warn'${regexp ? `, ${regexpRegelnText()}` : ''} },`,
    '  },',
    ']',
    '',
  ].join('\n')
}
export const TSESLINT_KONFIG = tseslintKonfig(false)

// ====================================================================================== Reguläre Ausdrücke: eslint-plugin-regexp
// Geladen werden nur die Regeln der Gruppe "Possible Errors", die das Plugin selbst empfiehlt (meta.docs.category und configs.recommended
// der Fassung 3.3.3, ausgelesen 01.12.2026); Stil- und Vereinfachungsregeln (prefer-w, sort-flags, no-useless-escape …) nicht. Alle als
// Vorschlag: ob ein Ausdruck mit Rückverfolgung ohne Ende (no-super-linear-backtracking) ein Risiko ist, hängt davon ab, ob fremder Text
// hineinkommt - das sieht die Regel nicht (wie no-unsanitized, register.tsx). Gemessen 01.12.2026: 136 JavaScript-Dateien der
// Projektliste 0 Meldungen im eigenen Code (alle Meldungen in fremden Dateien unter Spiel-Mods\Werkzeug), 60
// TypeScript-Dateien der eigenen Mods 203 Meldungen (158 no-super-linear-backtracking), Stichproben echt (überflüssige Lookaheads,
// doppelte Alternativen, Rückverweis auf eine Gruppe, die nicht immer greift).
export const REGEXP_REGELN = [
  'no-contradiction-with-assertion', 'no-dupe-disjunctions', 'no-empty-alternative', 'no-empty-capturing-group', 'no-empty-character-class',
  'no-empty-group', 'no-empty-lookarounds-assertion', 'no-escape-backspace', 'no-invalid-regexp', 'no-lazy-ends',
  'no-misleading-capturing-group', 'no-misleading-unicode-character', 'no-missing-g-flag', 'no-optional-assertion',
  'no-potentially-useless-backreference', 'no-super-linear-backtracking', 'no-useless-assertions', 'no-useless-backreference',
  'no-useless-dollar-replacements', 'strict',
]
// Die Einstellungsdateien liegen im Ordner von ESLint, das Plugin im Werkzeugordner daneben (werkzeuge.ts, exe
// regexp\node_modules\eslint-plugin-regexp\dist\index.js): darum der feste Pfad "../regexp/...".
export const REGEXP_IMPORT = "import regexp from '../regexp/node_modules/eslint-plugin-regexp/dist/index.js'"
export const regexpRegelnText = (): string => REGEXP_REGELN.map(r => `'regexp/${r}': 'warn'`).join(', ')
export const istRegexpRegel = (id: string): boolean => id.startsWith('regexp/') && REGEXP_REGELN.includes(id.slice('regexp/'.length))

// --no-inline-config: ein eslint-disable-Kommentar in der Datei schaltet keine Regel ab (Integrität der Prüfprogramme).
export function tseslintArgs(node: string, eslint: string, config: string, file: string): string[] {
  return [node, eslint, '-c', config, '--format', 'json', '--no-warn-ignored', '--no-inline-config', file]
}

// Endcodes von ESLint: 0 keine Fehler, 1 Fehler (hier nur ein Lesefehler, die Regeln stehen auf warn), 2 ESLint selbst gescheitert.
// Kommt die Datei nicht in der Ausgabe vor (nicht geprüft) oder ist sie nicht lesbar, zählt das Ergebnis nicht.
export function tseslintAuswerten(stdout: string, exitCode: number, file: string, gleich: (a: string, b: string) => boolean): ZErgebnis | undefined {
  if (exitCode !== 0 && exitCode !== 1) return undefined
  let liste: unknown
  try {
    liste = JSON.parse(stdout.trim())
  } catch {
    // keine lesbare Ausgabe: zählt nicht
    return undefined
  }
  if (!Array.isArray(liste)) return undefined
  const eintrag = liste.find(x => typeof x === 'object' && x !== null && typeof (x as { filePath?: unknown }).filePath === 'string' && gleich((x as { filePath: string }).filePath, file)) as
    | { messages?: unknown }
    | undefined
  if (!eintrag || !Array.isArray(eintrag.messages)) return undefined
  const fehler: ZFund[] = []
  const hinweise: ZFund[] = []
  for (const x of eintrag.messages) {
    if (typeof x !== 'object' || x === null) continue
    const o = x as Record<string, unknown>
    if (o.fatal === true) {
      return {
        fehler: [],
        hinweise: [],
        grenze: t(
          'typescript-eslint konnte die Datei nicht mit Typen lesen (nicht im TypeScript-Projekt der tsconfig.json?), nicht geprüft',
          'typescript-eslint could not read the file with types (not in the TypeScript project of tsconfig.json?), not checked',
        ),
      }
    }
    const regel = text(o.ruleId)
    const f: ZFund = { file, line: zahl(o.line), col: zahl(o.column), code: regel, text: text(o.message) }
    if (regel === TSE_FLOATING || (regel === TSE_MISUSED && TSE_MISUSED_ROT.has(text(o.messageId)))) fehler.push(f)
    else if (regel === TSE_MISUSED || istRegexpRegel(regel)) hinweise.push(f)
  }
  return { fehler, hinweise }
}

// ====================================================================================== Doppelter Code: jscpd
// Dateiarten mit Quelltext, die jscpd kennt (jscpd --list der Fassung 5.4.3). Nicht dabei: XML, JSON, Texte, Tabellen - dort wiederholen
// sich Blöcke absichtlich (Spiel-XML, Übersetzungen).
// Jede Endung an einer Probe mit zwei gleichen Blöcken nachgeprüft (29.11.2026: alle gelesen und gefunden; .pyw liest jscpd nicht,
// darum nicht dabei).
export const DOPPEL_DATEI = /\.(?:cs|vb|fs|fsx|py|js|mjs|cjs|jsx|ts|tsx|mts|cts|ps1|psm1|sh|bash|bat|cmd|c|h|cc|cpp|cxx|hpp|hh|hxx|java|kt|kts|go|rs|php|lua|rb|swift|dart|scala|gd)$/i
// Auftrag: dieselbe Folge von mindestens 8 nicht leeren, bereinigten Zeilen zweimal in derselben Datei. --mode weak lässt Kommentare
// weg, --min-tokens 50 (Grundwert von jscpd) lässt kurze Folgen aus schliessenden Klammern und Einzelwörtern weg. --no-gitignore: auch
// eine Datei, die Git auslässt, wird geprüft. Eine .jscpd.json liest jscpd nur im Arbeitsordner (gemessen 29.11.2026); register.tsx
// startet es im eigenen Arbeitsordner der Mod, eine Einstellung des Projekts gilt also nie. --max-size 50mb: sonst lässt jscpd Dateien
// über 1 MB still aus.
export function jscpdArgs(exe: string, file: string, ausgabe: string, name: string): string[] {
  return [
    exe, '--no-gitignore', '--max-size', '50mb', '--min-lines', '8', '--min-tokens', '50', '--mode', 'weak', '--reporters', 'json', '--output', ausgabe,
    '--report-name', name, '--absolute', '--no-tips', '--silent', '--no-colors', file,
  ]
}

// jscpd schreibt volle Pfade mit dem Vorsatz \\?\ (gemessen).
const ohneVorsatz = (p: string): string => p.replace(/^\\\\\?\\/, '')

// Bericht von jscpd (--reporters json). undefined: kein Bericht dieses Laufs (die Datei enthält dann noch den Platzhalter).
export function jscpdAuswerten(bericht: string, file: string, gleich: (a: string, b: string) => boolean): ZErgebnis | undefined {
  let o: unknown
  try {
    o = JSON.parse(bericht)
  } catch {
    // kein lesbarer Bericht: zählt nicht
    return undefined
  }
  if (typeof o !== 'object' || o === null) return undefined
  const b = o as { duplicates?: unknown; statistics?: { total?: { sources?: unknown } } }
  if (!Array.isArray(b.duplicates) || typeof b.statistics?.total?.sources !== 'number') return undefined
  // sources 0: die Datei hat weniger Zeichenfolgen als --min-tokens (gemessen 29.11.2026 an echten Dateien: alle so ausgelassenen
  // waren kleine Dateien, z. B. 21 bis 645 Byte). Darin kann kein Block dieser Grösse doppelt stehen: sauber, ohne Grenze.
  const hinweise: ZFund[] = []
  for (const d of b.duplicates) {
    if (typeof d !== 'object' || d === null) continue
    const x = d as { firstFile?: { name?: unknown; start?: unknown; end?: unknown }; secondFile?: { name?: unknown; start?: unknown; end?: unknown }; lines?: unknown }
    const a = x.firstFile
    const z = x.secondFile
    if (typeof a?.name !== 'string' || typeof z?.name !== 'string' || !gleich(ohneVorsatz(a.name), file) || !gleich(ohneVorsatz(z.name), file)) continue
    hinweise.push({
      file,
      line: zahl(z.start),
      col: 1,
      code: 'jscpd',
      text: t(
        `Zeilen ${zahl(z.start)}-${zahl(z.end)} gleichen den Zeilen ${zahl(a.start)}-${zahl(a.end)} (${zahl(x.lines)} Zeilen kopiert): eine gemeinsame Methode statt zweier Kopien`,
        `lines ${zahl(z.start)}-${zahl(z.end)} repeat lines ${zahl(a.start)}-${zahl(a.end)} (${zahl(x.lines)} lines copied): one shared method instead of two copies`,
      ),
    })
  }
  return { fehler: [], hinweise }
}

