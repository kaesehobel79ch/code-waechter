import { expect, mock } from 'claude-code/testing'
import type { On } from 'claude-code'
import { test } from './pruefumgebung'
import { TOOLS } from './werkzeuge'
import {
  DOPPEL_DATEI, PSA_SNIPPET, TSESLINT_KONFIG, UNT_ALLE, istRegexpRegel, tseslintKonfig, VSTHRD_ALLE, analysatorStufe, jscpdArgs, jscpdAuswerten, mypyAuswerten, psaAuswerten, shellcheckArgs,
  shellcheckAuswerten, tseslintArgs, tseslintAuswerten, unityZeilen, vsthreadingZeilen,
} from './zusatzwerkzeuge'

// Welle 2 (28.11.2026, "Beides ja" auf "Downloads für Welle 2 freigeben?"): PSScriptAnalyzer, ShellCheck und mypy über
// /waechter-werkzeuge. Erwartete Werte aus der Vorgabe (Auftrag: Stufe Error und Sicherheitsregeln rot, ShellCheck error rot und
// warning Vorschlag, mypy nur sicher falsche Fehler rot) und aus den echten Ausgaben der Programme vom 29.11.2026 (Proben-Skripte im
// Temp-Ordner), nie aus dem geprüften Code.

const VERTRAUT = { options: { freigegebene_ordner: 'D:\\', sprache: 'de', werkzeug_ordner: 'C:\\Werkzeuge' } }
const withTemp = (on: On) => on('env.get', (_$, e) => ({ value: e.name === 'TEMP' ? 'C:\\Temp' : undefined }))
const done = { exitCode: 0, stdout: '', stderr: '', isStdoutTruncated: false, isStderrTruncated: false }
const toolAnswer = { result: {}, text: 'ok' }
const write = async ($: any, file: string): Promise<string> => ((await $.tool.call({ tool: 'Write', file_path: file, content: 'x' })).context ?? []).join('\n')
const gleich = (a: string, b: string): boolean => a.toLowerCase() === b.toLowerCase()

// Echte Ausgaben (gekürzt auf die Felder), PSScriptAnalyzer 1.25.0 unter Windows PowerShell 5.1 an p1.ps1:
//   param([string]$Password) / Invoke-Expression $x / ConvertTo-SecureString "abc" -AsPlainText -Force / gci / if ($a -eq $null) { }
const PSA_ECHT =
  'CW_PSA [{"c":1,"l":6,"s":"Warning","m":"\'gci\' is an alias of \'Get-ChildItem\'.","r":"PSAvoidUsingCmdletAliases"},' +
  '{"c":15,"l":1,"s":"Warning","m":"The parameter \'Password\' has been declared but not used.","r":"PSReviewUnusedParameter"},' +
  '{"c":5,"l":8,"s":"Warning","m":"$null should be on the left side of equality comparisons.","r":"PSPossibleIncorrectComparisonWithNull"},' +
  '{"c":7,"l":1,"s":"Warning","m":"Parameter \'$Password\' should not use String type","r":"PSAvoidUsingPlainTextForPassword"},' +
  '{"c":33,"l":5,"s":"Warning","m":"Script definition uses Write-Host.","r":"PSAvoidUsingWriteHost"},' +
  '{"c":1,"l":3,"s":"Warning","m":"Invoke-Expression is used.","r":"PSAvoidUsingInvokeExpression"},' +
  '{"c":6,"l":4,"s":"Error","m":"Script definition uses ConvertTo-SecureString with plaintext.","r":"PSAvoidUsingConvertToSecureStringWithPlainText"}]'

// ====================================================================================== Werkzeugeinträge
test('Welle 2: PSScriptAnalyzer, ShellCheck und mypy mit fester Fassung, Adresse, SHA-256 und den behaltenen Teilen', () => {
  const psa = TOOLS.find(d => d.id === 'psscriptanalyzer')
  expect(psa?.version).toBe('1.25.0')
  expect(psa?.quelle).toEqual({
    art: 'tar',
    url: 'https://www.powershellgallery.com/api/v2/package/PSScriptAnalyzer/1.25.0',
    sha256: '14e634c828eb98efb9f40b2918ba90f139ed5eccdf663a2a747736d996995d60',
    name: 'psscriptanalyzer.zip',
    teile: [
      'PSScriptAnalyzer.psd1',
      'Microsoft.Windows.PowerShell.ScriptAnalyzer.dll',
      'Microsoft.Windows.PowerShell.ScriptAnalyzer.BuiltinRules.dll',
      'Microsoft.PowerShell.CrossCompatibility.dll',
      'Newtonsoft.Json.dll',
      'Settings',
      'LICENSE',
      'ThirdPartyNotices.txt',
    ],
    strip: 0,
  })
  expect(psa?.exe).toBe('psscriptanalyzer\\Microsoft.Windows.PowerShell.ScriptAnalyzer.dll')

  const sc = TOOLS.find(d => d.id === 'shellcheck')
  expect(sc?.version).toBe('0.11.0')
  expect(sc?.quelle).toEqual({
    art: 'zip',
    url: 'https://github.com/koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.zip',
    sha256: '8a4e35ab0b331c85d73567b12f2a444df187f483e5079ceffa6bda1faa2e740e',
    name: 'shellcheck.zip',
  })
  expect(sc?.exe).toBe('shellcheck\\shellcheck.exe')

  const my = TOOLS.find(d => d.id === 'mypy')
  expect(my?.version).toBe('2.4.1')
  expect(my?.exe).toBe('mypy\\mypy\\__init__.py')
  const q = my?.quelle
  expect(q?.art).toBe('pip')
  if (q?.art !== 'pip') return
  expect(q.python).toBe('3.14')
  // jede Abhängigkeit mit genau einer Prüfsumme der Paketquelle (pypi.org, digests.sha256, 29.11.2026)
  expect(q.pakete.map(p => `${p.spec} ${p.hashes.join(',')}`)).toEqual([
    'mypy==2.4.1 51f742d4154824837ca6e92aa81f00eec222700a3c337bd258e5562a3880d75a',
    'librt==0.17.0 b88cc48007dae6f2efff4636cbf4cc59eca733aa39472d757f95c694a3a7bfcb',
    'ast-serialize==0.13.1 ddf7cbc9c8abf70102c4a088efe154bb86bfb825b0a10e556d2b15972cf99bd7',
    'pathspec==1.1.1 a00ce642f577bf7f473932318056212bc4f8bfdf53128c78bbd5af0b9b20b189',
    'mypy-extensions==1.2.0 993e7a20aa5671eb41a7132cf555af30062da99729601601b9a8382b11cae768',
    'typing-extensions==4.16.0 481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8',
  ])
})

// ====================================================================================== Auswertung (ohne Programme)
test('Welle 2 PSScriptAnalyzer: Stufe Error und Sicherheitsregeln rot, mögliche Fehler Vorschlag, Stilregeln still', () => {
  const z = psaAuswerten(`Lade...\r\n${PSA_ECHT}\r\n`, 'D:\\p\\a.ps1')
  expect(z?.fehler.map(f => `${f.code}@${f.line}:${f.col}`)).toEqual([
    'PSAvoidUsingPlainTextForPassword@1:7',
    'PSAvoidUsingInvokeExpression@3:1',
    'PSAvoidUsingConvertToSecureStringWithPlainText@4:6',
  ])
  expect(z?.hinweise.map(f => `${f.code}@${f.line}`)).toEqual(['PSReviewUnusedParameter@1', 'PSPossibleIncorrectComparisonWithNull@8'])
  // Aliase und Write-Host sind Stilfragen
  expect(JSON.stringify(z)).not.toContain('PSAvoidUsingCmdletAliases')
  expect(JSON.stringify(z)).not.toContain('PSAvoidUsingWriteHost')
})

test('Welle 2 PSScriptAnalyzer: leere Liste ist sauber, Parserfehler heisst "nicht analysiert", fehlende Marke oder kaputtes JSON zählt nicht', () => {
  expect(psaAuswerten('CW_PSA []\r\n', 'D:\\a.ps1')).toEqual({ fehler: [], hinweise: [] })
  // echte Ausgabe an "Write-Output ($x ?? 1)" unter 5.1: Parserfehler statt Analyse
  const p = psaAuswerten('CW_PSA [{"c":18,"l":1,"s":"ParseError","m":"Unerwartetes Token","r":"UnexpectedToken"},{"c":1,"l":1,"s":"Error","m":"x","r":"PSReservedParams"}]', 'D:\\a.ps1')
  expect(p?.fehler).toEqual([])
  expect(p?.grenze).toContain('nicht analysiert')
  expect(psaAuswerten('Invoke-ScriptAnalyzer : PowerShellVersion\r\n', 'D:\\a.ps1')).toBeUndefined()
  expect(psaAuswerten('CW_PSA [{"c":1', 'D:\\a.ps1')).toBeUndefined()
  // eine Regel der Stufe Error, die nicht in den Listen steht, ist trotzdem rot (Stufe von PSScriptAnalyzer)
  expect(psaAuswerten('CW_PSA [{"c":2,"l":3,"s":"Error","m":"m","r":"PSReservedParams"}]', 'D:\\a.ps1')?.fehler.length).toBe(1)
  // Information ohne Eintrag in der Vorschlagsliste bleibt still
  expect(psaAuswerten('CW_PSA [{"c":2,"l":3,"s":"Information","m":"m","r":"PSAvoidUsingPositionalParameters"}]', 'D:\\a.ps1')).toEqual({ fehler: [], hinweise: [] })
})

test('Welle 2 ShellCheck: error rot, warning Vorschlag, info und style still; Endcode 2 oder kein JSON zählt nicht', () => {
  // echte Ausgabe von ShellCheck 0.11.0 an p2.sh ("local y=1" ausserhalb einer Funktion)
  const echt =
    '[{"file":"p2.sh","line":5,"endLine":5,"column":1,"endColumn":6,"level":"error","code":2168,"message":"\'local\' is only valid in functions.","fix":null},' +
    '{"file":"p2.sh","line":5,"endLine":5,"column":7,"endColumn":8,"level":"warning","code":2034,"message":"y appears unused. Verify use (or export if used externally).","fix":null},' +
    '{"file":"p2.sh","line":2,"endLine":2,"column":6,"endColumn":8,"level":"info","code":2086,"message":"Double quote to prevent globbing and word splitting.","fix":null},' +
    '{"file":"p2.sh","line":3,"endLine":3,"column":6,"endColumn":8,"level":"style","code":2006,"message":"Use $(...) notation instead of legacy backticks.","fix":null}]'
  const z = shellcheckAuswerten(echt, 1, 'D:\\s\\p2.sh')
  expect(z?.fehler.map(f => `${f.code}@${f.line}:${f.col}`)).toEqual(['SC2168@5:1'])
  expect(z?.hinweise.map(f => `${f.code}@${f.line}`)).toEqual(['SC2034@5'])
  expect(shellcheckAuswerten('[]', 0, 'D:\\s\\a.sh')).toEqual({ fehler: [], hinweise: [] })
  expect(shellcheckAuswerten('[]', 2, 'D:\\s\\a.sh')).toBeUndefined()
  expect(shellcheckAuswerten('shellcheck: kaputt', 1, 'D:\\s\\a.sh')).toBeUndefined()
})

test('Welle 2 ShellCheck: ohne #!-Zeile als bash prüfen, mit #!-Zeile (auch nach Byte-Reihenfolge-Marke) nach der Zeile; nie die .shellcheckrc', () => {
  expect(shellcheckArgs('C:\\W\\sc.exe', 'D:\\a.sh', 'echo 1\n')).toEqual(['C:\\W\\sc.exe', '--norc', '-s', 'bash', '-f', 'json', 'D:\\a.sh'])
  expect(shellcheckArgs('C:\\W\\sc.exe', 'D:\\a.sh', '#!/bin/sh\necho 1\n')).toEqual(['C:\\W\\sc.exe', '--norc', '-f', 'json', 'D:\\a.sh'])
  expect(shellcheckArgs('C:\\W\\sc.exe', 'D:\\a.sh', `${String.fromCharCode(0xfeff)}#!/bin/bash\n`)).toEqual(['C:\\W\\sc.exe', '--norc', '-f', 'json', 'D:\\a.sh'])
  // "#!" erst in Zeile 2 ist keine Kopfzeile
  expect(shellcheckArgs('C:\\W\\sc.exe', 'D:\\a.sh', '\n#!/bin/sh\n')).toContain('-s')
})

test('Welle 2 mypy: call-arg rot, attr-defined und union-attr Vorschlag, Stilcodes still, Spalte ab 1, fremde Dateien und Hinweiszeilen zählen nicht', () => {
  const f = 'D:\\p\\a.py'
  const zeile = (o: Record<string, unknown>) => JSON.stringify({ file: f, line: 1, column: 0, end_line: 1, end_column: 1, hint: null, severity: 'error', ...o })
  // Meldungen wie von mypy 2.4.1 an p1.py (echte Texte)
  const aus = [
    zeile({ line: 16, column: 0, code: 'call-arg', message: 'Too many arguments for "m" of "K"' }),
    zeile({ line: 17, column: 6, code: 'attr-defined', message: '"K" has no attribute "zz"' }),
    zeile({ line: 20, column: 6, code: 'union-attr', message: 'Item "None" of "Match[str] | None" has no attribute "group"' }),
    zeile({ line: 9, column: 4, code: 'var-annotated', message: 'Need type annotation for "x"' }),
    zeile({ line: 3, column: 0, code: 'call-arg', message: 'fremd', file: 'D:\\p\\b.py' }),
    zeile({ line: 16, column: 0, code: 'call-arg', message: 'Hinweis', severity: 'note' }),
  ].join('\n')
  const z = mypyAuswerten(aus, 1, f, gleich)
  expect(z?.fehler.map(x => `${x.code}@${x.line}:${x.col}`)).toEqual(['call-arg@16:1'])
  expect(z?.hinweise.map(x => `${x.code}@${x.line}:${x.col}`)).toEqual(['attr-defined@17:7', 'union-attr@20:7'])
  // name-defined meldet schon pyflakes (mit den Ausnahmen für Blender und exec): nicht rot
  expect(mypyAuswerten(zeile({ code: 'name-defined', message: 'Name "x" is not defined' }), 1, f, gleich)?.fehler).toEqual([])
  expect(mypyAuswerten('', 0, f, gleich)).toEqual({ fehler: [], hinweise: [] })
  expect(mypyAuswerten('', 2, f, gleich)).toBeUndefined()
  expect(mypyAuswerten('mypy: error: kaputt', 1, f, gleich)).toBeUndefined()
  // Endcode 1 ohne eine einzige Zeile: nicht durchgelaufen
  expect(mypyAuswerten('', 1, f, gleich)).toBeUndefined()
})

// ====================================================================================== Im Wächter (gespielte Programme)
// da(pfad): beantwortet fs.exists (damit: ist das Werkzeug geladen?); antwort(argv, env): Ausgabe der Programme.
function spiel(on: On, inhalt: string, da: (p: string) => boolean, antwort: (a: string[], env: Record<string, string>) => typeof done | undefined) {
  on('tool.call', () => toolAnswer as never)
  on('fs.read', () => ({ value: inhalt }))
  on('fs.exists', (_$, e) => ({ value: da(String(e.path)) }))
  on('fs.write', () => ({ value: undefined }))
  const laeufe: { argv: string[]; env: Record<string, string>; cwd: string }[] = []
  on('process.run', (_$, e) => {
    const a = e.argv.map(String)
    const env = (e.init?.env ?? {}) as Record<string, string>
    laeufe.push({ argv: a, env, cwd: String(e.init?.cwd ?? '') })
    if (a[0] === 'cmd') return { value: { ...done, stdout: 'C:\\Temp\r\n' } }
    return { value: antwort(a, env) ?? done }
  })
  return laeufe
}

const psaAntwort = (psa: string) => (a: string[], env: Record<string, string>) =>
  env.CW_PSA !== undefined ? { ...done, stdout: `${psa}\r\n` } : env.CW_FILE !== undefined && a.includes('-Command') ? { ...done, stdout: 'CODE-WAECHTER-GEPRUEFT\r\n' } : undefined

test('Welle 2 PowerShell: mit geladenem PSScriptAnalyzer macht Invoke-Expression die Datei rot, die DLL kommt aus dem Werkzeugordner', VERTRAUT, async ($, on) => {
  withTemp(on)
  mock.clock(on)
  const laeufe = spiel(on, 'Invoke-Expression $x\n', p => /\\psscriptanalyzer\\/i.test(p), psaAntwort(PSA_ECHT))

  const text = await write($, 'D:\\ps\\a.ps1')

  expect(text).toContain('✖ «a.ps1»')
  expect(text).toContain('PSAvoidUsingInvokeExpression')
  // die Anzeige kürzt lange Regelnamen auf 40 Zeichen
  expect(text).toContain('PSAvoidUsingConvertToSecureStringWithPl')
  expect(text).toContain('Script definition uses ConvertTo-SecureString with plaintext.')
  expect(text).toContain('PSAvoidUsingPlainTextForPassword')
  expect(text).toContain('+ PSScriptAnalyzer')
  // Stilregeln erscheinen nicht
  expect(text).not.toContain('PSAvoidUsingCmdletAliases')
  const psa = laeufe.find(l => l.env.CW_PSA !== undefined)
  expect(psa?.env.CW_PSA).toBe('C:\\Werkzeuge\\psscriptanalyzer')
  expect(psa?.env.CW_FILE).toBe('D:\\ps\\a.ps1')
  expect(psa?.argv[0]).toMatch(/powershell/i)
  expect(psa?.argv).toContain('-NoProfile')
})

test('Welle 2 PowerShell: nur Vorschläge bleiben ✔ mit Regelnamen; ohne geladenes Programm läuft es nicht und nichts meldet "fehlt"', VERTRAUT, async ($, on) => {
  withTemp(on)
  mock.clock(on)
  let geladen = true
  const laeufe = spiel(on, 'try { 1 } catch { }\n', p => geladen && /\\psscriptanalyzer\\/i.test(p), psaAntwort('CW_PSA [{"c":11,"l":1,"s":"Warning","m":"Empty catch block is used.","r":"PSAvoidUsingEmptyCatchBlock"}]'))

  const mit = await write($, 'D:\\ps\\b.ps1')
  expect(mit).toContain('✔ «b.ps1»')
  expect(mit).toContain('PSAvoidUsingEmptyCatchBlock')

  geladen = false
  const n = laeufe.length
  const ohne = await write($, 'D:\\ps\\b.ps1')
  expect(ohne).toContain('✔ «b.ps1»')
  expect(ohne).not.toContain('PSScriptAnalyzer')
  expect(ohne).not.toContain('PSAvoidUsingEmptyCatchBlock')
  expect(laeufe.slice(n).some(l => l.env.CW_PSA !== undefined)).toBe(false)
})

test('Welle 2 PowerShell: bricht PSScriptAnalyzer ab, steht das offen beim ✔ (kein stilles Weglassen)', VERTRAUT, async ($, on) => {
  withTemp(on)
  mock.clock(on)
  spiel(on, 'Write-Output 1\n', p => /\\psscriptanalyzer\\/i.test(p), psaAntwort('Invoke-ScriptAnalyzer : PowerShellVersion'))
  const text = await write($, 'D:\\ps\\c.ps1')
  expect(text).toContain('✔ «c.ps1»')
  expect(text).toContain('PSScriptAnalyzer lief nicht durch')
})

const BASH = 'C:\\Program Files\\Git\\bin\\bash.exe'

test('Welle 2 Shell: ShellCheck-Fehler macht ✖, läuft erst nach bash -n, mit --norc und dem geladenen Programm', VERTRAUT, async ($, on) => {
  withTemp(on)
  mock.clock(on)
  const sc = '[{"file":"x","line":5,"column":1,"level":"error","code":2168,"message":"\'local\' is only valid in functions."}]'
  const laeufe = spiel(on, '#!/bin/bash\nlocal y=1\n', p => p === BASH || /\\shellcheck\\/i.test(p), a =>
    /shellcheck\.exe$/i.test(a[0] ?? '') ? { ...done, exitCode: 1, stdout: sc } : undefined,
  )

  const text = await write($, 'D:\\s\\a.sh')

  expect(text).toContain('✖ «a.sh»')
  expect(text).toContain('SC2168')
  const iBash = laeufe.findIndex(l => l.argv.includes('-n'))
  const iSc = laeufe.findIndex(l => /shellcheck\.exe$/i.test(l.argv[0] ?? ''))
  expect(iBash).toBeGreaterThan(-1)
  expect(iSc).toBeGreaterThan(iBash)
  expect(laeufe[iSc]?.argv).toEqual(['C:\\Werkzeuge\\shellcheck\\shellcheck.exe', '--norc', '-f', 'json', 'D:\\s\\a.sh'])
})

test('Welle 2 Shell: ShellCheck-Warnung ist Vorschlag; bash -n mit Fehler lässt ShellCheck weg', VERTRAUT, async ($, on) => {
  withTemp(on)
  mock.clock(on)
  let bashFehler = false
  const sc = '[{"file":"x","line":75,"column":5,"level":"warning","code":2034,"message":"M appears unused. Verify use (or export if used externally)."}]'
  const laeufe = spiel(on, '#!/bin/bash\nM=1\n', p => p === BASH || /\\shellcheck\\/i.test(p), a =>
    /shellcheck\.exe$/i.test(a[0] ?? '')
      ? { ...done, exitCode: 1, stdout: sc }
      : a.includes('-n') && bashFehler
        ? { ...done, exitCode: 2, stderr: "D:\\s\\b.sh: line 2: syntax error near unexpected token `fi'\n" }
        : undefined,
  )

  const warn = await write($, 'D:\\s\\b.sh')
  expect(warn).toContain('✔ «b.sh»')
  expect(warn).toContain('SC2034')

  bashFehler = true
  const n = laeufe.length
  const kaputt = await write($, 'D:\\s\\b.sh')
  expect(kaputt).toContain('✖ «b.sh»')
  expect(kaputt).not.toContain('SC2034')
  expect(laeufe.slice(n).some(l => /shellcheck\.exe$/i.test(l.argv[0] ?? ''))).toBe(false)
})

test('Welle 2 Python: mypy-call-arg macht ✖; mypy läuft mit PYTHONPATH auf den Werkzeugordner, im Arbeitsordner der Mod, ohne Einstellungsdatei', VERTRAUT, async ($, on) => {
  withTemp(on)
  mock.clock(on)
  const meldung = JSON.stringify({ file: 'D:\\py\\a.py', line: 16, column: 0, severity: 'error', code: 'call-arg', message: 'Too many arguments for "m" of "K"' })
  const laeufe = spiel(on, 'k.m(5)\n', p => /\\mypy\\/i.test(p), a => (a.includes('mypy') ? { ...done, exitCode: 1, stdout: `${meldung}\n` } : undefined))

  const text = await write($, 'D:\\py\\a.py')

  expect(text).toContain('✖ «a.py»')
  expect(text).toContain('call-arg')
  const my = laeufe.find(l => l.argv.includes('mypy'))
  expect(my?.env.PYTHONPATH).toBe('C:\\Werkzeuge\\mypy')
  expect(my?.env.PYTHONSAFEPATH).toBe('1')
  expect(my?.cwd.toLowerCase()).toContain('code-waechter')
  expect(my?.argv).toContain('--config-file=')
  expect(my?.argv).toContain('--ignore-missing-imports')
  expect(my?.argv[my.argv.length - 1]).toBe('D:\\py\\a.py')
})

test('Welle 2 Python: mypy-union-attr ist Vorschlag; ohne geladenes mypy läuft es nicht', VERTRAUT, async ($, on) => {
  withTemp(on)
  mock.clock(on)
  let geladen = true
  const meldung = JSON.stringify({ file: 'D:\\py\\b.py', line: 20, column: 6, severity: 'error', code: 'union-attr', message: 'Item "None" of "Match[str] | None" has no attribute "group"' })
  const laeufe = spiel(on, 'print(m.group(0))\n', p => geladen && /\\mypy\\/i.test(p), a => (a.includes('mypy') ? { ...done, exitCode: 1, stdout: `${meldung}\n` } : undefined))

  const mit = await write($, 'D:\\py\\b.py')
  expect(mit).toContain('✔ «b.py»')
  expect(mit).toContain('union-attr')

  geladen = false
  const n = laeufe.length
  const ohne = await write($, 'D:\\py\\b.py')
  expect(ohne).toContain('✔ «b.py»')
  expect(ohne).not.toContain('union-attr')
  expect(ohne).not.toContain('mypy')
  expect(laeufe.slice(n).some(l => l.argv.includes('mypy'))).toBe(false)
})

// ====================================================================================== Welle 2, Rest (29.11.2026)
// 29.11.2026: "mach jetzt den Rest und sorg dafür, dass alles drin ist". Erwartete Werte aus der Vorgabe (Auftrag und
// Lückenliste: Luecken_CSharp.txt, Luecken_JS_TS.txt, Lueckenliste_Gesamt.txt Punkte 21, 23, 24), den Regellisten der Pakete und den
// echten Ausgaben vom 29.11.2026 (Probe-Bau mit dotnet 11.0.100, ESLint 10.13.0 mit typescript-eslint 8.74.0, jscpd 5.4.3), nie aus dem
// geprüften Code.

test('Welle 2 Rest: Threading, Unity, typescript-eslint und jscpd mit fester Fassung, Adresse, SHA-256 und den behaltenen Teilen', () => {
  const vs = TOOLS.find(d => d.id === 'vsthreading')
  expect(vs?.version).toBe('18.12.1')
  expect(vs?.quelle).toEqual({
    art: 'tar',
    url: 'https://api.nuget.org/v3-flatcontainer/microsoft.visualstudio.threading.analyzers/18.12.1/microsoft.visualstudio.threading.analyzers.18.12.1.nupkg',
    sha256: 'c39e8dcebc83ead26cd23e8f69608ef789a7af6f9c7f8db1742a9275e1fa7b32',
    name: 'vsthreading.zip',
    teile: [
      'analyzers/cs/Microsoft.VisualStudio.Threading.Analyzers.dll',
      'analyzers/cs/Microsoft.VisualStudio.Threading.Analyzers.CSharp.dll',
      'buildTransitive/AdditionalFiles',
      'NOTICE',
    ],
    strip: 0,
  })
  expect(vs?.exe).toBe('vsthreading\\analyzers\\cs\\Microsoft.VisualStudio.Threading.Analyzers.CSharp.dll')

  const un = TOOLS.find(d => d.id === 'unityanalyzers')
  expect(un?.version).toBe('1.28.0')
  expect(un?.quelle).toEqual({
    art: 'tar',
    url: 'https://api.nuget.org/v3-flatcontainer/microsoft.unity.analyzers/1.28.0/microsoft.unity.analyzers.1.28.0.nupkg',
    sha256: '8b5fcfc94090a5d925a84c78b0091962a8accd682ef978c4753cffbc01cefb21',
    name: 'unityanalyzers.zip',
    teile: ['analyzers/dotnet/cs/Microsoft.Unity.Analyzers.dll', 'README.md'],
    strip: 0,
  })
  expect(un?.exe).toBe('unityanalyzers\\analyzers\\dotnet\\cs\\Microsoft.Unity.Analyzers.dll')

  const cpd = TOOLS.find(d => d.id === 'jscpd')
  expect(cpd?.version).toBe('5.4.3')
  expect(cpd?.quelle).toEqual({
    art: 'tar',
    url: 'https://registry.npmjs.org/jscpd-windows-x64-msvc/-/jscpd-windows-x64-msvc-5.4.3.tgz',
    sha256: '794984fc6127f28dbf294e80aaa05f2fc5786f7da01b0e3442469ec54c32f451',
    name: 'jscpd.tgz',
    teile: [],
    strip: 1,
  })
  expect(cpd?.exe).toBe('jscpd\\bin\\jscpd.exe')

  const tse = TOOLS.find(d => d.id === 'tseslint')
  expect(tse?.version).toBe('8.74.0')
  expect(tse?.exe).toBe('tseslint\\node_modules\\typescript-eslint\\dist\\index.js')
  expect(tse?.braucht).toEqual(['eslint'])
  const q = tse?.quelle
  expect(q?.art).toBe('npm')
  if (q?.art !== 'npm') return
  expect(q.ohnePeer).toBe(true)
  expect(JSON.parse(q.paket)).toEqual({ private: true, dependencies: { typescript: '6.0.3', 'typescript-eslint': '8.74.0' } })
  // 29 Pakete von registry.npmjs.org, jedes mit sha512-Prüfsumme; ESLint selbst ist nicht dabei (liegt im Werkzeug eslint)
  const lock = JSON.parse(q.lock) as { packages: Record<string, { version?: string; resolved?: string; integrity?: string }> }
  const pakete = Object.entries(lock.packages).filter(([k]) => k !== '')
  expect(pakete.length).toBe(29)
  for (const [, p] of pakete) {
    expect(p.resolved?.startsWith('https://registry.npmjs.org/')).toBe(true)
    expect(p.integrity?.startsWith('sha512-')).toBe(true)
  }
  expect(lock.packages['node_modules/typescript']?.version).toBe('6.0.3')
  expect(lock.packages['node_modules/typescript-eslint']?.version).toBe('8.74.0')
  expect(lock.packages['node_modules/@typescript-eslint/eslint-plugin']?.version).toBe('8.74.0')
  expect(lock.packages['node_modules/eslint']).toBeUndefined()
})

test('Welle 2 Rest: install tseslint lädt mit npm ci und --legacy-peer-deps, ESLint davor ohne', VERTRAUT, async ($, on) => {
  withTemp(on)
  mock.clock(on)
  on('tool.call', () => toolAnswer as never)
  on('fs.exists', (_$, e) => ({ value: /\\node\\node\.exe$/i.test(e.path) }))
  on('fs.write', () => ({ value: undefined }))
  const npm: string[][] = []
  on('process.run', (_$, e) => {
    if (e.argv.some(a => a.endsWith('npm-cli.js'))) npm.push(e.argv.map(String))
    if (e.argv.some(a => a.includes('CW_GESPERRT'))) return { value: { ...done, stdout: 'CW_GESPERRT\r\n' } }
    return { value: done }
  })

  await $.command.run({ command: 'waechter-werkzeuge', args: 'install tseslint' } as never)
  for (let i = 0; i < 30 && npm.length < 2; i++) await write($, 'D:\\t\\warten.txt')

  const ziel = (a: string[]) => a[a.indexOf('--prefix') + 1]
  const tse = npm.find(a => ziel(a) === 'C:\\Werkzeuge\\tseslint')
  const es = npm.find(a => ziel(a) === 'C:\\Werkzeuge\\eslint')
  expect(tse).toContain('ci')
  expect(tse).toContain('--ignore-scripts')
  expect(tse).toContain('--legacy-peer-deps')
  expect(es).toContain('ci')
  expect(es).not.toContain('--legacy-peer-deps')
  expect(npm.indexOf(es as string[])).toBeLessThan(npm.indexOf(tse as string[]))
})

// ---------------------------------------------------------------------------------------------- C#: Einstellungen und Stufen
test('Welle 2 Rest C#: jede Threading- und Unity-Regel ausdrücklich eingestellt, die von Haus aus roten JoinableTaskFactory-Regeln aus', () => {
  const vs = vsthreadingZeilen()
  expect(vs.length).toBe(VSTHRD_ALLE.length)
  expect(VSTHRD_ALLE.length).toBe(28)
  for (const r of ['VSTHRD107', 'VSTHRD116', 'VSTHRD117', 'VSTHRD002', 'VSTHRD101', 'VSTHRD105', 'VSTHRD110', 'VSTHRD114']) {
    expect(vs).toContain(`dotnet_diagnostic.${r}.severity = warning`)
  }
  // von Haus aus Error (Regelliste der Fassung 18.12.1): VSTHRD011 bräche sonst jeden Bau mit Lazy<Task<T>> ab
  for (const r of ['VSTHRD004', 'VSTHRD011', 'VSTHRD109', 'VSTHRD100', 'VSTHRD111', 'VSTHRD200', 'VSTHRD001', 'VSTHRD103']) {
    expect(vs).toContain(`dotnet_diagnostic.${r}.severity = none`)
  }
  const un = unityZeilen()
  expect(UNT_ALLE.length).toBe(46)
  expect(un.length).toBe(46)
  for (const r of ['UNT0006', 'UNT0012', 'UNT0014', 'UNT0030', 'UNT0033', 'UNT0007', 'UNT0008', 'UNT0010']) expect(un).toContain(`dotnet_diagnostic.${r}.severity = warning`)
  for (const r of ['UNT0017', 'UNT0021', 'UNT0026', 'UNT0038']) expect(un).toContain(`dotnet_diagnostic.${r}.severity = none`)
})

test('Welle 2 Rest C#: rot nur sicher falsche Regeln, Vorschläge laut Messung, nichts ohne das geladene Werkzeug', () => {
  const beide = { vs: true, unt: true }
  for (const r of ['VSTHRD107', 'VSTHRD116', 'VSTHRD117', 'UNT0006', 'UNT0012', 'UNT0014', 'UNT0030', 'UNT0033']) expect(analysatorStufe(r, beide)).toBe('fehler')
  // Messung 29.11.2026: UNT0008 204 Funde, VSTHRD110 39 Funde - darum Vorschlag
  for (const r of ['VSTHRD002', 'VSTHRD110', 'UNT0007', 'UNT0008', 'UNT0010']) expect(analysatorStufe(r, beide)).toBe('hinweis')
  for (const r of ['VSTHRD100', 'VSTHRD111', 'UNT0021', 'UNT0038', 'CS4014']) expect(analysatorStufe(r, beide)).toBeUndefined()
  expect(analysatorStufe('VSTHRD107', { vs: false, unt: true })).toBeUndefined()
  expect(analysatorStufe('UNT0033', { vs: true, unt: false })).toBeUndefined()
})

// Gespieltes C#-Projekt D:\Proj mit A.cs (wie in zusatzregeln.test.ts): da(pfad) beantwortet fs.exists, ausgabe ist die Antwort des Baus.
const eben = (p: string): string => p.replace(/\\/g, '/').toLowerCase()
const PROPS_SCHALTER = '-p:CustomBeforeMicrosoftCommonProps='
const projektListe = [{ name: 'Mod.csproj', kind: 'file' as const, size: 1, mtimeMs: 0, isLink: false }]
function bau(on: On, da: (p: string) => boolean, ausgabe: string | (() => string) = '') {
  on('tool.call', () => toolAnswer as never)
  on('fs.list', () => ({ value: projektListe }))
  on('fs.read', () => ({ value: 'class A { }\n' }))
  on('fs.exists', (_$, e) => ({ value: da(String(e.path)) }))
  const geschrieben: Record<string, string> = {}
  on('fs.write', (_$, e) => {
    geschrieben[eben(e.path)] = String(e.text)
    return { value: undefined }
  })
  const baue: string[][] = []
  on('process.run', (_$, e) => {
    const a = e.argv.map(String)
    if (a[0] === 'cmd') return { value: { ...done, stdout: 'C:\\Temp\r\n' } }
    if (a.includes('msbuild')) return { value: { ...done, stdout: JSON.stringify({ Items: { Compile: [{ FullPath: 'D:\\Proj\\A.cs' }] } }) } }
    if (a.includes('build') && a.includes('--no-restore')) {
      baue.push(a)
      return { value: { ...done, stdout: typeof ausgabe === 'string' ? ausgabe : ausgabe() } }
    }
    return { value: done }
  })
  const props = (i: number): string => geschrieben[eben(baue[i]?.find(x => x.startsWith(PROPS_SCHALTER))?.slice(PROPS_SCHALTER.length) ?? '')] ?? ''
  const regeln = (i: number): string => geschrieben[eben(/Include="([^"]+)"/.exec(props(i))?.[1] ?? '')] ?? ''
  return { baue, props, regeln }
}
const VS_DIR = 'C:\\Werkzeuge\\vsthreading'
const UN_DLL = 'C:\\Werkzeuge\\unityanalyzers\\analyzers\\dotnet\\cs\\Microsoft.Unity.Analyzers.dll'
// echte Meldungen vom Probe-Bau 29.11.2026
const VS107 = 'D:\\Proj\\A.cs(19,16): warning VSTHRD107: Missing await operator for "using" expression (https://microsoft.github.io/vs-threading/analyzers/VSTHRD107.html) [D:\\Proj\\Mod.csproj]\r\n'
const VS110 = 'D:\\Proj\\A.cs(7,9): warning VSTHRD110: Observe the awaitable result of this method call by awaiting it, assigning to a variable, or passing it to another method (https://microsoft.github.io/vs-threading/analyzers/VSTHRD110.html) [D:\\Proj\\Mod.csproj]\r\n'
const UN33 = "D:\\Proj\\A.cs(7,10): warning UNT0033: The Unity message 'update' has an incorrect case (https://github.com/microsoft/Microsoft.Unity.Analyzers/blob/main/doc/UNT0033.md) [D:\\Proj\\Mod.csproj]\r\n"
const UN08 = 'D:\\Proj\\A.cs(10,65): warning UNT0008: Unity objects should not use null propagation. (https://github.com/microsoft/Microsoft.Unity.Analyzers/blob/main/doc/UNT0008.md) [D:\\Proj\\Mod.csproj]\r\n'

test('Welle 2 Rest C#: mit geladenem Threading-Analysator liest der Bau beide DLLs und die Listen, VSTHRD107 macht ✖', VERTRAUT, async ($, on) => {
  withTemp(on)
  mock.clock(on)
  const { baue, props, regeln } = bau(on, p => /\\vsthreading\\/i.test(p), VS107)

  const text = await write($, 'D:\\Proj\\A.cs')

  expect(text).toContain('✖ «A.cs»')
  expect(text).toContain('VSTHRD107')
  expect(baue.length).toBe(1)
  expect(props(0)).toContain(`<Analyzer Include="${VS_DIR}\\analyzers\\cs\\Microsoft.VisualStudio.Threading.Analyzers.dll" />`)
  expect(props(0)).toContain(`<Analyzer Include="${VS_DIR}\\analyzers\\cs\\Microsoft.VisualStudio.Threading.Analyzers.CSharp.dll" />`)
  expect(props(0)).toContain(`<AdditionalFiles Include="${VS_DIR}\\buildTransitive\\AdditionalFiles\\vs-threading.*.txt" />`)
  expect(props(0)).toContain(`<ItemGroup Condition="'$(Language)' == 'C#'">`)
  expect(props(0)).not.toContain('Unity')
  expect(regeln(0)).toContain('dotnet_diagnostic.VSTHRD107.severity = warning')
  expect(regeln(0)).toContain('dotnet_diagnostic.VSTHRD011.severity = none')
  expect(regeln(0)).not.toContain('UNT0')
})

test('Welle 2 Rest C#: VSTHRD110 ist ein Vorschlag; ohne geladenes Werkzeug keine DLL und keine VSTHRD-Meldung (Gegenprobe)', VERTRAUT, async ($, on) => {
  withTemp(on)
  mock.clock(on)
  let geladen = true
  let ausgabe = VS110
  const { props } = bau(on, p => geladen && /\\vsthreading\\/i.test(p), () => ausgabe)

  const hinweis = await write($, 'D:\\Proj\\A.cs')
  expect(hinweis).toContain('✔ «A.cs»')
  expect(hinweis).toContain('VSTHRD110')

  // VSTHRD116 (rot) mit derselben Ausgabe-Form
  ausgabe = VS107.replace('VSTHRD107', 'VSTHRD116')
  const rot = await write($, 'D:\\Proj\\A.cs')
  expect(rot).toContain('✖ «A.cs»')
  expect(rot).toContain('VSTHRD116')

  geladen = false
  ausgabe = VS110 + VS107
  const ohne = await write($, 'D:\\Proj\\A.cs')
  expect(ohne).toContain('✔ «A.cs»')
  expect(ohne).not.toContain('VSTHRD')
  expect(props(2)).not.toContain('<Analyzer')
  expect(props(2)).not.toContain('AdditionalFiles')
})

test('Welle 2 Rest C#: fehlt die gemeinsame Threading-DLL, kommt keine der beiden in den Bau', VERTRAUT, async ($, on) => {
  withTemp(on)
  mock.clock(on)
  const { props } = bau(on, p => /\\vsthreading\\/i.test(p) && !/Threading\.Analyzers\.dll$/i.test(p))
  await write($, 'D:\\Proj\\A.cs')
  expect(props(0)).not.toContain('vsthreading')
})

test('Welle 2 Rest C#: der Unity-Analysator kommt nur über ein Ziel vor CoreCompile und nur mit UnityEngine-Verweis in den Bau', VERTRAUT, async ($, on) => {
  withTemp(on)
  mock.clock(on)
  let ausgabe = UN33
  const { props, regeln } = bau(on, p => /\\unityanalyzers\\/i.test(p), () => ausgabe)

  const text = await write($, 'D:\\Proj\\A.cs')
  expect(text).toContain('✖ «A.cs»')
  expect(text).toContain('UNT0033')
  // UNT0008 ist ein Vorschlag (204 Funde in echten Mods)
  ausgabe = UN08
  const hinweis = await write($, 'D:\\Proj\\A.cs')
  expect(hinweis).toContain('✔ «A.cs»')
  expect(hinweis).toContain('UNT0008')
  const p = props(0)
  const ziel = p.indexOf(`<Target Name="CodeWaechterUnityAnalyzer" BeforeTargets="CoreCompile" Condition="'$(Language)' == 'C#'">`)
  expect(ziel).toBeGreaterThan(-1)
  expect(p).toContain(`<_CodeWaechterUnityRef Include="@(ReferencePath)" Condition="$([System.String]::Copy('%(Filename)').StartsWith('UnityEngine'))" />`)
  const dll = p.indexOf(`<Analyzer Include="${UN_DLL}" Condition="'@(_CodeWaechterUnityRef)' != ''" />`)
  expect(dll).toBeGreaterThan(ziel)
  // nur einmal, also nie ohne die Bedingung
  expect(p.split('Microsoft.Unity.Analyzers.dll').length).toBe(2)
  expect(regeln(0)).toContain('dotnet_diagnostic.UNT0033.severity = warning')
  expect(regeln(0)).toContain('dotnet_diagnostic.UNT0021.severity = none')
})

test('Welle 2 Rest C#: ohne geladenen Unity-Analysator gilt eine UNT-Meldung aus dem Bau nicht (Projekt bindet das Paket selbst ein)', VERTRAUT, async ($, on) => {
  withTemp(on)
  mock.clock(on)
  bau(on, () => false, UN33)
  const text = await write($, 'D:\\Proj\\A.cs')
  expect(text).toContain('✔ «A.cs»')
  expect(text).not.toContain('UNT0033')
})

// ---------------------------------------------------------------------------------------------- Unity-Skripte ohne Projektdatei
const UNITY_EDITOR = 'C:\\Program Files\\Unity\\Hub\\Editor\\2022.3.62f2\\Editor'
function unity(on: On, da: (p: string) => boolean, antwort: string) {
  const entry = (name: string, kind: 'file' | 'dir') => ({ name, kind, size: 1, mtimeMs: 0, isLink: false })
  const lists: Record<string, ReturnType<typeof entry>[]> = {
    'C:\\Program Files\\dotnet\\sdk': [entry('10.0.402', 'dir')],
    'D:\\u': [entry('Assets', 'dir'), entry('ProjectSettings', 'dir')],
    'D:\\u\\Assets': [entry('R.cs', 'file')],
    [`${UNITY_EDITOR}\\Data\\NetStandard\\ref`]: [entry('2.1.0', 'dir')],
    [`${UNITY_EDITOR}\\Data\\Managed\\UnityEngine`]: [entry('UnityEngine.CoreModule.dll', 'file')],
  }
  on('tool.call', () => toolAnswer as never)
  on('fs.list', (_$, e) => ({ value: lists[e.path] ?? [] }))
  on('fs.exists', (_$, e) => ({ value: da(String(e.path)) }))
  on('fs.read', (_$, e) => ({ value: e.path.endsWith('ProjectVersion.txt') ? 'm_EditorVersion: 2022.3.62f2\n' : 'class R { }\n' }))
  const geschrieben: Record<string, string> = {}
  on('fs.write', (_$, e) => {
    geschrieben[e.path] = String(e.text)
    return { value: undefined }
  })
  on('process.run', (_$, e) => {
    if (e.argv[0] === 'cmd') return { value: { ...done, stdout: 'C:\\Temp\r\n' } }
    if (e.argv.some(a => a.endsWith('_laufzeit.rsp'))) return { value: { ...done, stdout: antwort } }
    return { value: done }
  })
  const rsp = (): string => Object.entries(geschrieben).find(([k]) => k.endsWith('_laufzeit.rsp'))?.[1] ?? ''
  const cfg = (): string => Object.entries(geschrieben).find(([k]) => /\\unity_[0-9a-f]{6}\.globalconfig$/.test(k))?.[1] ?? ''
  return { rsp, cfg }
}
const R33 = "D:\\u\\Assets\\R.cs(3,10): warning UNT0033: The Unity message 'update' has an incorrect case (https://github.com/microsoft/Microsoft.Unity.Analyzers/blob/main/doc/UNT0033.md)\r\n"

test('Welle 2 Rest Unity-Skript: mit geladenem Analysator übersetzt csc mit -analyzer und eigener .globalconfig, UNT0033 macht ✖', VERTRAUT, async ($, on) => {
  withTemp(on)
  mock.clock(on)
  const { rsp, cfg } = unity(on, p => !/\\(vsthreading|jscpd|tseslint)\\/i.test(p), R33)

  const text = await write($, 'D:\\u\\Assets\\R.cs')

  expect(text).toContain('✖ «R.cs»')
  expect(text).toContain('UNT0033')
  expect(rsp()).toContain(`"-analyzer:${UN_DLL}"`)
  expect(rsp()).toMatch(/"-analyzerconfig:[^"]*\\unity_[0-9a-f]{6}\.globalconfig"/)
  expect(cfg().startsWith('is_global = true\n')).toBe(true)
  expect(cfg()).toContain('dotnet_diagnostic.UNT0033.severity = warning')
  expect(cfg()).toContain('dotnet_diagnostic.UNT0038.severity = none')
})

test('Welle 2 Rest Unity-Skript: ohne geladenen Analysator kein -analyzer und eine UNT-Meldung zählt nicht (Gegenprobe)', VERTRAUT, async ($, on) => {
  withTemp(on)
  mock.clock(on)
  const { rsp } = unity(on, p => !/\\(unityanalyzers|vsthreading|jscpd|tseslint)\\/i.test(p), R33)

  const text = await write($, 'D:\\u\\Assets\\R.cs')

  expect(text).toContain('✔ «R.cs»')
  expect(text).not.toContain('UNT0033')
  expect(rsp()).toContain('-langversion:9.0')
  expect(rsp()).not.toContain('-analyzer')
})

// ---------------------------------------------------------------------------------------------- TypeScript: typescript-eslint
const TS_DATEI = 'D:\\ts\\a.ts'
const tsMeldung = (ruleId: string | null, messageId: string, line: number, extra: Record<string, unknown> = {}) => ({
  ruleId, severity: 1, message: `m-${messageId}`, line, column: 3, messageId, ...extra,
})
const tsAusgabe = (file: string, messages: unknown[]) => JSON.stringify([{ filePath: file, messages, errorCount: 0, warningCount: messages.length }])

test('Welle 2 Rest TS: nicht abgewartete Promise und Promise in Bedingung, Spread, filter rot; void-Rückruf Vorschlag; fremde Regeln still', () => {
  // Meldungsarten wie von typescript-eslint 8.74.0 an der Probe a.ts (floatingVoid, voidReturnArgument, conditional)
  const aus = tsAusgabe(TS_DATEI, [
    tsMeldung('@typescript-eslint/no-floating-promises', 'floatingVoid', 3),
    tsMeldung('@typescript-eslint/no-misused-promises', 'voidReturnArgument', 7),
    tsMeldung('@typescript-eslint/no-misused-promises', 'conditional', 8),
    tsMeldung('@typescript-eslint/no-misused-promises', 'spread', 9),
    tsMeldung('@typescript-eslint/no-misused-promises', 'predicate', 10),
    tsMeldung('@typescript-eslint/no-misused-promises', 'voidReturnAttribute', 11),
    tsMeldung('irgendeine-regel', 'x', 12),
  ])
  const z = tseslintAuswerten(aus, 0, 'd:\\TS\\A.ts', gleich)
  expect(z?.fehler.map(f => `${f.code}@${f.line}:${f.col}`)).toEqual([
    '@typescript-eslint/no-floating-promises@3:3',
    '@typescript-eslint/no-misused-promises@8:3',
    '@typescript-eslint/no-misused-promises@9:3',
    '@typescript-eslint/no-misused-promises@10:3',
  ])
  expect(z?.hinweise.map(f => f.line)).toEqual([7, 11])
  expect(JSON.stringify(z)).not.toContain('irgendeine-regel')
})

test('Welle 2 Rest TS: Lesefehler heisst "nicht geprüft", fehlende Datei, Endcode 2 oder kein JSON zählt nicht', () => {
  // echte Meldung, wenn die tsconfig.json die Datei nicht nennt
  const fatal = tsAusgabe(TS_DATEI, [{ ruleId: null, fatal: true, severity: 2, message: 'Parsing error: D:\\ts\\a.ts was not found by the project service.', line: 0, column: 0 }])
  const z = tseslintAuswerten(fatal, 1, TS_DATEI, gleich)
  expect(z?.fehler).toEqual([])
  expect(z?.grenze).toContain('nicht geprüft')
  expect(tseslintAuswerten(tsAusgabe('D:\\ts\\b.ts', []), 0, TS_DATEI, gleich)).toBeUndefined()
  expect(tseslintAuswerten('[]', 0, TS_DATEI, gleich)).toBeUndefined()
  expect(tseslintAuswerten(tsAusgabe(TS_DATEI, []), 2, TS_DATEI, gleich)).toBeUndefined()
  expect(tseslintAuswerten('Oops! Something went wrong!', 2, TS_DATEI, gleich)).toBeUndefined()
  expect(tseslintAuswerten(tsAusgabe(TS_DATEI, []), 0, TS_DATEI, gleich)).toEqual({ fehler: [], hinweise: [] })
})

test('Welle 2 Rest TS: Einstellungsdatei lädt typescript-eslint neben ESLint, Aufruf ohne eslint-Kommentare der Datei', () => {
  expect(TSESLINT_KONFIG).toContain("import tseslint from '../tseslint/node_modules/typescript-eslint/dist/index.js'")
  expect(TSESLINT_KONFIG).toContain("process.env.CW_TSE_LOSE === '1'")
  expect(TSESLINT_KONFIG).toContain("allowDefaultProject: ['*.ts', '*.tsx', '*.mts', '*.cts']")
  expect(TSESLINT_KONFIG).toContain("'@typescript-eslint/no-floating-promises': 'warn'")
  expect(TSESLINT_KONFIG).toContain("'@typescript-eslint/no-misused-promises': 'warn'")
  expect(TSESLINT_KONFIG).not.toContain('loadTypeScriptPlugins')
  expect(tseslintArgs('N', 'E', 'C', 'F')).toEqual(['N', 'E', '-c', 'C', '--format', 'json', '--no-warn-ignored', '--no-inline-config', 'F'])
})

// eslint-plugin-regexp 3.3.3 (01.12.2026): auch TypeScript-Dateien, mit derselben Einstellungsdatei wie typescript-eslint.
test('Regexp TS: mit regexp lädt die tseslint-Einstellung das Plugin mit 20 Regeln, ohne bleibt sie wie bisher', () => {
  const mit = tseslintKonfig(true)
  expect(mit).toContain("import regexp from '../regexp/node_modules/eslint-plugin-regexp/dist/index.js'")
  expect(mit).toContain("plugins: { '@typescript-eslint': tseslint.plugin, regexp },")
  expect(mit).toContain("'regexp/no-super-linear-backtracking': 'warn'")
  expect([...mit.matchAll(/'regexp\/[a-z-]+': 'warn'/g)].length).toBe(20)
  expect(tseslintKonfig(false)).toBe(TSESLINT_KONFIG)
  expect(TSESLINT_KONFIG).not.toContain('regexp')
})

// Stryker-Gegenprobe 01.12.2026 (stryker_gegenproben.py zusatzwerkzeuge.ts 271-356): eine fehlende Zeile der Einstellungsdatei
// (export default, Klammern, files, parser) fiel keinem Prüfsatz auf. Darum der ganze Text, Zeichen für Zeichen; er ist an einem echten
// Lauf belegt (ESLint 10.13.0, typescript-eslint 8.74.0, eslint-plugin-regexp 3.3.3: /^(a+)+$/ gemeldet, /^a+$/ still).
const TSE_KOPF = [
  "import tseslint from '../tseslint/node_modules/typescript-eslint/dist/index.js'",
]
const TSE_RUMPF = (plugins: string, regeln: string) => [
  "const lose = process.env.CW_TSE_LOSE === '1'",
  'export default [',
  '  {',
  "    files: ['**/*.ts', '**/*.tsx', '**/*.mts', '**/*.cts'],",
  '    languageOptions: {',
  '      parser: tseslint.parser,',
  "      parserOptions: { projectService: lose ? { allowDefaultProject: ['*.ts', '*.tsx', '*.mts', '*.cts'] } : true, tsconfigRootDir: process.cwd() },",
  '    },',
  `    plugins: { '@typescript-eslint': tseslint.plugin${plugins} },`,
  `    rules: { '@typescript-eslint/no-floating-promises': 'warn', '@typescript-eslint/no-misused-promises': 'warn'${regeln} },`,
  '  },',
  ']',
  '',
]
const REGEXP_ZWANZIG = [
  'no-contradiction-with-assertion', 'no-dupe-disjunctions', 'no-empty-alternative', 'no-empty-capturing-group', 'no-empty-character-class',
  'no-empty-group', 'no-empty-lookarounds-assertion', 'no-escape-backspace', 'no-invalid-regexp', 'no-lazy-ends',
  'no-misleading-capturing-group', 'no-misleading-unicode-character', 'no-missing-g-flag', 'no-optional-assertion',
  'no-potentially-useless-backreference', 'no-super-linear-backtracking', 'no-useless-assertions', 'no-useless-backreference',
  'no-useless-dollar-replacements', 'strict',
].map(r => `'regexp/${r}': 'warn'`).join(', ')

test('Regexp TS: die Einstellungsdatei ist mit und ohne regexp genau der am echten Lauf belegte Text', () => {
  expect(tseslintKonfig(false)).toBe([...TSE_KOPF, ...TSE_RUMPF('', '')].join('\n'))
  expect(tseslintKonfig(true)).toBe(
    [...TSE_KOPF, "import regexp from '../regexp/node_modules/eslint-plugin-regexp/dist/index.js'", ...TSE_RUMPF(', regexp', `, ${REGEXP_ZWANZIG}`)].join('\n'),
  )
})

test('Regexp TS: nur Namen mit dem Vorsatz regexp/ und einer geladenen Regel gelten als regexp-Regel', () => {
  expect(istRegexpRegel('regexp/strict')).toBe(true)
  expect(istRegexpRegel('abcdef/strict')).toBe(false)
  expect(istRegexpRegel('strict')).toBe(false)
  expect(istRegexpRegel('regexp/prefer-w')).toBe(false)
})

test('Regexp TS: Ausgabe mit Leerzeilen davor wird gelesen; kein JSON, keine Liste oder fremde Einträge zählen nicht; fremde Regel mit Meldungsart conditional still', () => {
  const gut = tsAusgabe(TS_DATEI, [null, 5, 'x', tsMeldung('regexp/strict', 'x', 4), tsMeldung('andere/regel', 'conditional', 6)])
  const z = tseslintAuswerten(`\n  ${gut}\n`, 0, TS_DATEI, gleich)
  expect(z?.hinweise.map(f => `${f.code}@${f.line}`)).toEqual(['regexp/strict@4'])
  expect(z?.fehler).toEqual([])
  expect(tseslintAuswerten('kein JSON', 0, TS_DATEI, gleich)).toBeUndefined()
  expect(tseslintAuswerten('{"filePath":"D:\\\\ts\\\\a.ts","messages":[]}', 0, TS_DATEI, gleich)).toBeUndefined()
})

test('Regexp TS: Meldungen der geladenen regexp-Regeln sind Vorschläge, nicht geladene still', () => {
  const aus = tsAusgabe(TS_DATEI, [
    tsMeldung('regexp/no-super-linear-backtracking', 'x', 4),
    tsMeldung('regexp/no-useless-assertions', 'x', 5),
    tsMeldung('regexp/prefer-w', 'x', 6),
  ])
  const z = tseslintAuswerten(aus, 0, TS_DATEI, gleich)
  expect(z?.fehler).toEqual([])
  expect(z?.hinweise.map(f => `${f.code}@${f.line}`)).toEqual(['regexp/no-super-linear-backtracking@4', 'regexp/no-useless-assertions@5'])
})

const TS_ESLINT = 'C:\\Werkzeuge\\eslint\\node_modules\\eslint\\bin\\eslint.js'
function tsSpiel(on: On, da: (p: string) => boolean, ausgabe: () => string) {
  return spiel(on, 'export const a = 1\n', da, a => (a.includes('--no-inline-config') ? { ...done, stdout: ausgabe() } : undefined))
}
const ohneDoppel = (p: string): boolean => !/\\jscpd\\/i.test(p)

// Stryker-Gegenprobe 01.12.2026 (register.tsx tseslintCheck): ob regexp geladen ist, prüfte kein Prüfsatz am Lauf selbst.
for (const geladen of [true, false]) {
  test(`Regexp TS: tseslint-Lauf ${geladen ? 'mit' : 'ohne'} geladenem regexp schreibt die Einstellung ${geladen ? 'mit' : 'ohne'} dem Plugin`, VERTRAUT, async ($, on) => {
    withTemp(on)
    mock.clock(on)
    on('tool.call', () => toolAnswer as never)
    on('fs.read', () => ({ value: 'export const a = 1\n' }))
    on('fs.exists', (_$, e) => {
      const p = String(e.path)
      return { value: ohneDoppel(p) && !/tsconfig\.json$/i.test(p) && (geladen || !/\\regexp\\/i.test(p)) }
    })
    const geschrieben: Record<string, string> = {}
    on('fs.write', (_$, e) => {
      geschrieben[String(e.path)] = String(e.text)
      return { value: undefined }
    })
    on('process.run', (_$, e) => {
      const a = e.argv.map(String)
      if (a[0] === 'cmd') return { value: { ...done, stdout: 'C:\\Temp\r\n' } }
      if (a.includes('--no-inline-config')) return { value: { ...done, stdout: tsAusgabe(TS_DATEI, []) } }
      return { value: done }
    })

    await write($, TS_DATEI)

    expect(geschrieben['C:\\Werkzeuge\\eslint\\code-waechter.tseslint.config.mjs']).toBe(tseslintKonfig(geladen))
  })
}

test('Welle 2 Rest TS: nicht abgewartete Promise macht ✖; ESLint über NODE_PATH, ohne tsconfig.json allein geprüft', VERTRAUT, async ($, on) => {
  withTemp(on)
  mock.clock(on)
  const laeufe = tsSpiel(on, p => ohneDoppel(p) && !/tsconfig\.json$/i.test(p), () => tsAusgabe(TS_DATEI, [tsMeldung('@typescript-eslint/no-floating-promises', 'floatingVoid', 3)]))

  const text = await write($, TS_DATEI)

  expect(text).toContain('✖ «a.ts»')
  expect(text).toContain('no-floating-promises')
  const l = laeufe.find(x => x.argv.includes('--no-inline-config'))
  expect(l?.argv.slice(1)).toEqual([TS_ESLINT, '-c', 'C:\\Werkzeuge\\eslint\\code-waechter.tseslint.config.mjs', '--format', 'json', '--no-warn-ignored', '--no-inline-config', TS_DATEI])
  expect(l?.env.NODE_PATH).toBe('C:\\Werkzeuge\\eslint\\node_modules')
  expect(l?.env.CW_TSE_LOSE).toBe('1')
  expect(l?.cwd).toBe('D:\\ts')
})

test('Welle 2 Rest TS: mit tsconfig.json darüber gilt das Projekt; void-Rückruf bleibt ✔ mit Vorschlag', VERTRAUT, async ($, on) => {
  withTemp(on)
  mock.clock(on)
  const laeufe = tsSpiel(on, p => ohneDoppel(p) && p !== 'D:\\ts\\tsconfig.json', () => tsAusgabe(TS_DATEI, [tsMeldung('@typescript-eslint/no-misused-promises', 'voidReturnArgument', 7)]))

  const text = await write($, TS_DATEI)

  expect(text).toContain('✔ «a.ts»')
  expect(text).toContain('no-misused-promises')
  expect(laeufe.find(x => x.argv.includes('--no-inline-config'))?.env.CW_TSE_LOSE).toBe('0')
})

test('Welle 2 Rest TS: ohne geladenes typescript-eslint und für .jsx läuft es nicht; ein Lesefehler steht offen beim ✔', VERTRAUT, async ($, on) => {
  withTemp(on)
  mock.clock(on)
  let geladen = false
  let fatal = false
  const laeufe = tsSpiel(on, p => ohneDoppel(p) && (geladen || !/\\tseslint\\/i.test(p)), () =>
    fatal ? tsAusgabe(TS_DATEI, [{ ruleId: null, fatal: true, severity: 2, message: 'Parsing error: x', line: 0, column: 0 }]) : tsAusgabe(TS_DATEI, []),
  )

  const ohne = await write($, TS_DATEI)
  expect(ohne).toContain('✔ «a.ts»')
  expect(laeufe.some(x => x.argv.includes('--no-inline-config'))).toBe(false)

  geladen = true
  const n = laeufe.length
  await write($, 'D:\\ts\\b.jsx')
  expect(laeufe.slice(n).some(x => x.argv.includes('--no-inline-config'))).toBe(false)

  fatal = true
  const lesefehler = await write($, TS_DATEI)
  expect(lesefehler).toContain('✔ «a.ts»')
  expect(lesefehler).toContain('typescript-eslint konnte die Datei nicht mit Typen lesen')
})

// ---------------------------------------------------------------------------------------------- Doppelter Code: jscpd
const PY = 'D:\\py\\d.py'
// echter Bericht von jscpd 5.4.3 an der Probe d.py (zwei gleiche Funktionen, Zeilen 1-11 und 14-24), gekürzt auf die Felder
const jscpdBericht = (zweite = PY, quellen = 1) =>
  JSON.stringify({
    duplicates: [
      {
        firstFile: { name: `\\\\?\\${PY}`, start: 1, end: 11 },
        secondFile: { name: `\\\\?\\${zweite}`, start: 14, end: 24 },
        format: 'python',
        kind: 'exact',
        lines: 11,
        tokens: 46,
      },
    ],
    statistics: { total: { clones: 1, sources: quellen, lines: 24 } },
  })

test('Welle 2 Rest jscpd: Aufruf mit 8 Zeilen, ohne Kommentare und .gitignore; Bericht wird zum Vorschlag mit beiden Stellen', () => {
  expect(jscpdArgs('J', 'F', 'A', 'N')).toEqual([
    'J', '--no-gitignore', '--max-size', '50mb', '--min-lines', '8', '--min-tokens', '50', '--mode', 'weak', '--reporters', 'json', '--output', 'A', '--report-name', 'N',
    '--absolute', '--no-tips', '--silent', '--no-colors', 'F',
  ])
  const z = jscpdAuswerten(jscpdBericht(), 'd:\\PY\\d.py', gleich)
  expect(z?.fehler).toEqual([])
  expect(z?.hinweise.map(h => `${h.code}@${h.line}`)).toEqual(['jscpd@14'])
  expect(z?.hinweise[0]?.text).toContain('Zeilen 14-24 gleichen den Zeilen 1-11 (11 Zeilen kopiert)')
  // eine Kopie in einer anderen Datei zählt hier nicht (geprüft wird die eine Datei)
  expect(jscpdAuswerten(jscpdBericht('D:\\py\\e.py'), PY, gleich)?.hinweise).toEqual([])
  // Platzhalter vor dem Lauf, kaputter Bericht: zählt nicht
  expect(jscpdAuswerten('{}', PY, gleich)).toBeUndefined()
  expect(jscpdAuswerten('{"duplic', PY, gleich)).toBeUndefined()
  // eine Datei unter 50 Zeichenfolgen liest jscpd nicht (sources 0, gemessen): sauber, ohne Grenze
  expect(jscpdAuswerten(JSON.stringify({ duplicates: [], statistics: { total: { sources: 0 } } }), PY, gleich)).toEqual({ fehler: [], hinweise: [] })
  // nur Quelltext, den jscpd liest (Probe je Endung 29.11.2026), keine XML- oder Textdateien
  for (const f of ['a.cs', 'a.py', 'a.ts', 'a.ps1', 'a.cpp', 'a.sh', 'a.bat', 'a.vb', 'a.lua']) expect(DOPPEL_DATEI.test(f)).toBe(true)
  for (const f of ['a.xml', 'a.json', 'a.txt', 'a.md', 'a.csv', 'a.pyw']) expect(DOPPEL_DATEI.test(f)).toBe(false)
})

test('Welle 2 Rest jscpd: geladen läuft es im Sitzungsordner nach einem Platzhalter, der Fund ist ein Vorschlag; ohne Werkzeug nicht', VERTRAUT, async ($, on) => {
  withTemp(on)
  mock.clock(on)
  let geladen = true
  on('tool.call', () => toolAnswer as never)
  on('fs.exists', (_$, e) => ({ value: geladen && /\\jscpd\\/i.test(String(e.path)) }))
  const geschrieben: { path: string; text: string }[] = []
  on('fs.write', (_$, e) => {
    geschrieben.push({ path: e.path, text: String(e.text) })
    return { value: undefined }
  })
  on('fs.read', (_$, e) => ({ value: /\\jscpd_[0-9a-f]{6}\.json$/.test(e.path) ? jscpdBericht() : 'x = 1\n' }))
  const laeufe: { argv: string[]; cwd: string }[] = []
  on('process.run', (_$, e) => {
    const a = e.argv.map(String)
    laeufe.push({ argv: a, cwd: String(e.init?.cwd ?? '') })
    if (a[0] === 'cmd') return { value: { ...done, stdout: 'C:\\Temp\r\n' } }
    return { value: done }
  })

  const mit = await write($, PY)

  expect(mit).toContain('✔ «d.py»')
  expect(mit).toContain('Zeilen 14-24 gleichen den Zeilen 1-11')
  const l = laeufe.find(x => /jscpd\.exe$/i.test(x.argv[0] ?? ''))
  expect(l?.argv[0]).toBe('C:\\Werkzeuge\\jscpd\\bin\\jscpd.exe')
  expect(l?.argv[l.argv.length - 1]).toBe(PY)
  expect(l?.cwd.toLowerCase()).toContain('\\code-waechter\\chat_')
  const name = l?.argv[(l?.argv.indexOf('--report-name') ?? 0) + 1] ?? ''
  const platz = geschrieben.findIndex(w => w.path.endsWith(`\\${name}.json`) && w.text === '{}')
  expect(platz).toBeGreaterThan(-1)

  geladen = false
  const n = laeufe.length
  const ohne = await write($, PY)
  expect(ohne).toContain('✔ «d.py»')
  expect(ohne).not.toContain('gleichen den Zeilen')
  expect(laeufe.slice(n).some(x => /jscpd\.exe$/i.test(x.argv[0] ?? ''))).toBe(false)
})

// Sicherheitsscan 02.12.2026, F1: ohne -Settings lädt PSScriptAnalyzer eine PSScriptAnalyzerSettings.psd1 aus dem aktuellen Ordner
// (gemessen 04.12.2026: ExcludeRules darin schaltete PSAvoidUsingInvokeExpression ab). -IncludeSuppressed: SuppressMessage im Skript
// blendet nichts aus.
test('PSScriptAnalyzer: feste leere Einstellungen und unterdrückte Funde eingeschlossen', () => {
  expect(PSA_SNIPPET).toContain('Invoke-ScriptAnalyzer -ScriptDefinition ([IO.File]::ReadAllText($env:CW_FILE)) -Settings @{} -IncludeSuppressed')
})
