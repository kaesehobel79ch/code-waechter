import { expect, test } from 'claude-code/testing'
import { setLang } from './i18n'
import { zusatzBefunde } from './zusatz'

// Die Regeln der Lückenliste (Welle 1, 28.11.2026) laufen beim Schreiben und im /scan über zusatzBefunde: je Regeldatei ein Fall,
// der dort ankommen muss. Erwartungen aus dem Bauauftrag (Bauauftrag_Welle1.txt) und den Kopfkommentaren.
const codes = (text: string, file: string) => zusatzBefunde(text, file).map(f => f.code)

test('Einbindung: Bau-Dateien (bauregeln.ts) - abgeschaltete Analyse in .csproj und .pubxml', () => {
  setLang('de')
  const aus = '<Project>\n  <PropertyGroup>\n    <RunAnalyzers>false</RunAnalyzers>\n  </PropertyGroup>\n</Project>\n'
  expect(codes(aus, 'D:\\p\\a.csproj')).toContain('BAU-ABSCHALTUNG')
  expect(codes(aus, 'D:\\p\\Properties\\PublishProfiles\\x.pubxml')).toContain('BAU-ABSCHALTUNG')
  expect(codes('[*.cs]\ndotnet_diagnostic.CA5351.severity = none\n', 'D:\\p\\.editorconfig')).toContain('BAU-ABSCHALTUNG')
})

test('Einbindung: Skripte (skripte.ts) - -Path aus einer Variable in PowerShell, CRLF in Bash', () => {
  expect(codes('Copy-Item -Path $quelle -Destination $ziel\n', 'D:\\p\\a.ps1')).toContain('PS-LITERALPATH')
  expect(codes('#!/bin/sh\r\necho x\r\n', 'D:\\p\\a.sh')).toContain('SH-CRLF')
})

test('Einbindung: JavaScript (js_fehler.ts) - forEach mit async', () => {
  expect(codes('list.forEach(async x => {\n  await f(x)\n})\n', 'D:\\p\\a.js')).toContain('JS-ASYNC-SCHLEIFE')
})

test('Einbindung: Logikfehler (logikfehler.ts) - Endlosschleife ohne Ausgang', () => {
  expect(codes('def f():\n    while True:\n        x = 1\n', 'D:\\p\\a.py')).toContain('LOGIK-ENDLOS')
})

test('Einbindung: Log und Gleichzeitigkeit (log_parallel.ts) - Monitor.Enter ohne finally', () => {
  const cs = 'class A {\n  object s = new object();\n  void F() {\n    System.Threading.Monitor.Enter(s);\n    Arbeit();\n    System.Threading.Monitor.Exit(s);\n  }\n  void Arbeit() { }\n}\n'
  expect(codes(cs, 'D:\\p\\A.cs')).toContain('PARALLEL-MONITOR')
})

test('Einbindung: C/C++ (c_muster.ts) - realloc in denselben Zeiger', () => {
  expect(codes('void f(char *p, size_t n)\n{\n  p = realloc(p, n);\n}\n', 'D:\\p\\a.c')).toContain('C-RUECKGABE')
})
