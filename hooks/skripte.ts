// Logikfehler in Skripten (PowerShell .ps1 .psm1 .psd1, Batch .cmd .bat, Bash .sh), die der Parser nie meldet: das Skript läuft,
// tut aber still etwas anderes. Eigene Muster, keine Installation. Quellen und Fehlerarten: Luecken_Skripte.txt
// (Stand 28.11.2026). Kommentare und Here-Strings zählen nie; Text in Zeichenketten nur dort, wo die Regel ihn als Wert braucht.
//
// POWERSHELL
//   PS-LITERALPATH  Fehler   Copy-Item, Move-Item, Remove-Item, Get-Item, Test-Path, Get-Content, Set-Content, Rename-Item mit -Path oder
//                            Positionsargument aus einer Variable oder einem zusammengesetzten Pfad. -Path liest [ ] * ? als Platzhalter
//                            (learn.microsoft.com .../copy-item: -Path "Wildcard characters are permitted", -LiteralPath "No characters are
//                            interpreted as wildcards"). Gemessen 28.11.2026: Copy-Item -Path mit [o] im Namen kopiert nichts, Code 0.
//                            Still: -LiteralPath (-LP, -PSPath), fester Text ohne [ ], ein Pfad mit gewollten Platzhaltern * oder ? im
//                            festen Teil ("$ordner\*.txt" - dort geht -LiteralPath gar nicht).
//   PS-TRY-STOP     Hinweis  try { ... } catch mit einem Cmdlet ohne -ErrorAction Stop und ohne $ErrorActionPreference = 'Stop' davor:
//                   Fehler   ein nicht abbrechender Fehler löst catch nie aus (learn.microsoft.com .../everything-about-exceptions).
//                            Rot, wenn das Cmdlet mit Remove-, Copy-, Move- oder Set- beginnt. Nicht gezählt: reine Ausgabe- und
//                            Rechen-Cmdlets (Write-*, Out-*, Format-*, Select/Where/ForEach/Sort/Measure/Group-Object, Join-Path,
//                            Get-Date, Start-Sleep, Test-Path) und Funktionen, die das Skript selbst festlegt (sie können throw benutzen).
//   PS-EXITCODE     Hinweis  In einem Skript mit $ErrorActionPreference = 'Stop' ein natives Programm (& 'x.exe', git, dotnet, robocopy ...)
//                            ohne $LASTEXITCODE oder $? bis zum nächsten nativen Programm: der Exitcode bricht nichts ab; erst
//                            PowerShell 7.4 kennt $PSNativeCommandUseErrorActionPreference (about_Preference_Variables).
//   PS-IEX          Fehler   Invoke-Expression / iex mit Variable, zusammengesetztem Text oder Eingabe aus der Pipeline (CWE-78,
//                            PSScriptAnalyzer AvoidUsingInvokeExpression). Fester Text in einfachen Anführungszeichen bleibt still.
//   PS-START        Fehler   Start-Process -ArgumentList, cmd /c (/k) und powershell/pwsh -Command mit Variable oder zusammengesetztem
//                            Text: die Shell liest den Text neu, ein Wert mit " & | wird zum Befehl (CWE-78/88, wie PROCESS-START in C#).
//                            Still: feste Texte, ein Skriptblock { ... } nach -Command; bei einer Liste für -ArgumentList jedes Element
//                            für sich: eine einzelne Variable und "`"$pfad`"" bleiben still.
//   PS-RECURSE      Fehler   Remove-Item -Recurse mit einer Variable im Pfad, ohne Prüfung auf leer davor (if (-not $x), if (!$x),
//                            if ($x), [string]::IsNullOr...($x), $x -eq '' / $null, [ValidateNotNullOrEmpty()], if (Test-Path ... $x))
//                            und ohne Zuweisung mit festem Teil davor ($x = 'Text', "$a\Text", Join-Path $a 'Text'). "$basis\$teil" mit
//                            leerem $teil löscht $basis (gleiche Fehlerart wie ShellCheck SC2115). Test-Path gibt bei leerem Pfad nie
//                            $true (learn.microsoft.com .../test-path, Beschreibung und Beispiel 8). Nicht gezählt: $_, $PSItem,
//                            $env:..., $PSScriptRoot, $HOME, $PWD.
//   PS-ENCODING     Hinweis  Set-Content, Add-Content, Out-File ohne -Encoding: Windows PowerShell 5.1 schreibt ANSI bzw. UTF-16LE
//                            (about_Character_Encoding, 5.1). Still bei #Requires -Version 6 und höher bzw. -PSEdition Core und wenn
//                            $PSDefaultParameterValues['...:Encoding'] gesetzt ist.
//   (keine Regel)   .ps1 mit Umlauten ohne BOM. Nicht belegbar, ob der Text vom Wächter das Zeichen U+FEFF noch enthält: die Doku
//                   von $.fs.read sagt nur "text (UTF-8, the default)" (claude-code.d.ts, FsReadAs), nichts zum BOM; register.tsx
//                   readText gibt String(await $.fs.read(file)) weiter; in claude.exe plugin test gibt es kein echtes $.fs (Versuch
//                   28.11.2026: "$.fs.read" undefined). Ohne Beleg wäre jede Datei mit BOM ein Fehlalarm - darum weggelassen.
//
// BATCH (.cmd .bat)
//   BAT-DELAYED     Fehler   %var% in einem ( ... )-Block, nachdem var im selben Block gesetzt wurde (set, set /a, set /p): cmd ersetzt
//                            %var% beim Einlesen des ganzen Blocks, es kommt der alte Wert (ss64.com/nt/delayedexpansion.html). Das
//                            gilt auch mit SETLOCAL EnableDelayedExpansion - dort heisst es !var!. In FOR-Schleifen zählt auch
//                            set x=%x%... im selben Befehl.
//   BAT-ERRORLEVEL  Hinweis  IF ERRORLEVEL n heisst "Code >= n", nicht "= n" (ss64.com/nt/errorlevel.html). Still bei n = 1 (">= 1" ist
//                            die übliche Prüfung auf Fehler).
//   BAT-IF          Fehler   IF %x%==... bzw. IF %1==... ohne Anführungszeichen: ist der Wert leer, bricht das Skript mit Syntaxfehler
//                            ab; Leerzeichen trennen (ss64.com/nt/if.html empfiehlt IF "%x%"=="..."). Still: %ERRORLEVEL%, %RANDOM%,
//                            %CMDEXTVERSION%, %NUMBER_OF_PROCESSORS% (immer eine Zahl) und eine Variable, die davor fest gesetzt wurde
//                            (set x=wert ohne Leerzeichen) und nie mit set /p oder leer.
//   BAT-CALL        Fehler   Aufruf einer anderen .bat/.cmd ohne CALL: die Ausführung kehrt nie zurück (ss64.com/nt/call.html). Still,
//                            wenn danach nur noch exit, Sprungmarken oder nichts mehr kommt.
//   In Batch-PowerShell-Mischdateien (<# : ... #>) zählt nur der Batch-Teil bis #>.
//
// BASH (.sh)
//   SH-RM           Fehler   rm -r/-rf mit einem Pfad, der mit $x beginnt ("$x/...", "$x", $x/*), ohne ${x:?} und ohne Prüfung davor
//                            ([ -n "$x" ], [ -z "$x" ], [ "$x" ], ${x:?}) und ohne Zuweisung mit festem Teil (x=/pfad, x="$a/bau"; nicht
//                            x="$(mktemp -d)"): ist x leer, trifft rm das Wurzelverzeichnis (ShellCheck SC2115).
//
// Gemessen 29.11.2026 an allen .ps1 .psm1 .psd1 .cmd .bat .sh der Ordner aus dem Bauauftrag Welle 1 (366 Dateien: 10 .ps1, 18 .sh,
// 334 .bat, 4 .cmd; bin, obj, node_modules, .git, Library ausgelassen, 47 ms): 9 Funde in 3 Dateien (6 PS-LITERALPATH, 1 PS-START,
// 2 PS-EXITCODE), alle regelgerecht (Variable aus $PSScriptRoot an -Path, cmd /c rmdir "$p", rmdir und dotnet build-server
// ohne $LASTEXITCODE), kein Fehlalarm. Vor dem Engerstellen kamen
// 274 Fehlalarme BAT-IF (270 fest gesetzte Variablen in Juliet\...\Build.bat, 4 %ERRORLEVEL%), je 1 PS-RECURSE (Join-Path + Test-Path),
// PS-START (Liste mit "`"$Mod`"") und SH-RM (V="$S/daten/$K").
//   SH-CD           Hinweis  cd ohne || exit bzw. && und ohne set -e: schlägt cd fehl, laufen die Folgebefehle im falschen Ordner
//                            (ShellCheck SC2164). Still in if/while cd ...
//   SH-CRLF         Fehler   Datei mit Windows-Zeilenenden (CR LF): bash liest das CR als Teil des Befehls (ShellCheck SC1017).

import { t } from './i18n'
import type { SFund } from './sicherheit'

export const SKRIPTE_DATEI = /\.(?:ps1|psm1|psd1|cmd|bat|sh)$/i
const PS_DATEI = /\.ps(?:1|m1|d1)$/i
const BAT_DATEI = /\.(?:cmd|bat)$/i
const SH_DATEI = /\.sh$/i

// Sicherheitsscan 04.12.2026 (F37): die Zeile eines Funds zählte jedes Mal den Text bis zur Stelle (20000 BAT-CALL-Funde: 4,5 s,
// gemessen 04.12.2026). Jetzt einmal je Text die Zeilenanfänge, dann binäre Suche.
let zeilenText: string | undefined
let zeilenAnfaenge: number[] = []
function zeileBei(text: string, at: number): number {
  if (zeilenText !== text) {
    zeilenAnfaenge = [0]
    for (let k = text.indexOf('\n'); k >= 0; k = text.indexOf('\n', k + 1)) zeilenAnfaenge.push(k + 1)
    zeilenText = text
  }
  let lo = 0
  let hi = zeilenAnfaenge.length - 1
  while (lo < hi) {
    const mitte = (lo + hi + 1) >> 1
    if ((zeilenAnfaenge[mitte] ?? 0) <= at) lo = mitte
    else hi = mitte - 1
  }
  return lo + 1
}

function fund(text: string, at: number, code: string, schwer: boolean, de: string, en: string): SFund {
  return {
    line: zeileBei(text, at),
    col: at - text.lastIndexOf('\n', at - 1),
    code,
    schwer,
    scanner: t('Muster', 'pattern'),
    text: t(de, en),
  }
}

// Text aus der Datei in einer Meldung: ohne Steuer- und unsichtbare Zeichen, gekürzt, in «…».
function zitat(s: string): string {
  const x = s.replace(/[\u0000-\u001f\u007f-\u009f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, ' ').replace(/[\u{E0000}-\u{E007F}]/gu, '').replace(/[«»]/g, '"')
  return `«${x.length > 60 ? `${x.slice(0, 59)}…` : x}»`
}

const leer = (o: string[], a: number, b: number, z: string) => {
  for (let k = a; k < b && k < o.length; k++) if (o[k] !== '\n' && o[k] !== '\r') o[k] = z
}

const zeilenEnde = (s: string, at: number) => {
  const e = s.indexOf('\n', at)
  return e < 0 ? s.length : e
}

// Zwei gleich lange Fassungen des Texts: code ohne Kommentare und Here-Strings (Zeichenketten bleiben), nackt zusätzlich mit dem Inhalt
// jeder Zeichenkette als "_" (Anführungszeichen bleiben). Zeilenumbrüche bleiben überall, Stellen und Zeilen stimmen weiter.
type Fassung = { code: string; nackt: string }

// ====================================================================================== PowerShell

// Sicherheitsscan 04.12.2026 (F39): "…$("…$(…)…")…" ruft sich gegenseitig auf; ab MAX_PS_TIEFE gilt der Rest als ein Text bis zum
// Ende (kein Stapelüberlauf mehr bei präparierten Dateien).
const MAX_PS_TIEFE = 64
function dqEnde(s: string, von: number, stufe = 0): number {
  if (stufe > MAX_PS_TIEFE) return s.length
  let k = von
  while (k < s.length) {
    const c = s[k]
    if (c === '`') k += 2
    else if (c === '"') {
      if (s[k + 1] === '"') k += 2
      else return k
    } else if (c === '$' && s[k + 1] === '(') k = teilEnde(s, k + 2, stufe + 1)
    else k++
  }
  return s.length
}

function sqEnde(s: string, von: number): number {
  let k = von
  while (k < s.length) {
    if (s[k] === "'") {
      if (s[k + 1] === "'") {
        k += 2
        continue
      }
      return k
    }
    k++
  }
  return s.length
}

// Ende eines Teilausdrucks $( ... ) in einer Zeichenkette (Stelle nach der schliessenden Klammer).
function teilEnde(s: string, von: number, stufe: number): number {
  let tiefe = 1
  let k = von
  while (k < s.length) {
    const c = s[k]
    if (c === '(') tiefe++
    else if (c === ')') {
      tiefe--
      if (tiefe === 0) return k + 1
    } else if (c === '"') k = dqEnde(s, k + 1, stufe + 1)
    else if (c === "'") k = sqEnde(s, k + 1)
    else if (c === '`') k++
    k++
  }
  return s.length
}

function psFassung(text: string): Fassung {
  const code = text.split('')
  const nackt = text.split('')
  const n = text.length
  let i = 0
  while (i < n) {
    const c = text[i]
    if (c === '@' && (text[i + 1] === '"' || text[i + 1] === "'")) {
      const q = text[i + 1] ?? ''
      const rest = /^[ \t]*\r?\n/.exec(text.slice(i + 2, i + 202))
      if (rest) {
        const start = i + 2 + rest[0].length
        const m = new RegExp(`^${q}@`, 'm').exec(text.slice(start))
        const ende = m ? start + m.index : n
        leer(code, i + 2, ende, ' ')
        leer(nackt, i + 2, ende, ' ')
        i = m ? ende + 2 : n
        continue
      }
    }
    if (c === '<' && text[i + 1] === '#') {
      const e = text.indexOf('#>', i + 2)
      const s = e < 0 ? n : e + 2
      leer(code, i, s, ' ')
      leer(nackt, i, s, ' ')
      i = s
      continue
    }
    if (c === '#' && (i === 0 || /[\s;(){}|&,=]/.test(text[i - 1] ?? ''))) {
      const s = zeilenEnde(text, i)
      leer(code, i, s, ' ')
      leer(nackt, i, s, ' ')
      i = s
      continue
    }
    if (c === '`') {
      i += 2
      continue
    }
    if (c === "'") {
      const k = sqEnde(text, i + 1)
      leer(nackt, i + 1, k, '_')
      i = k + 1
      continue
    }
    if (c === '"') {
      const k = dqEnde(text, i + 1)
      leer(nackt, i + 1, k, '_')
      i = k + 1
      continue
    }
    i++
  }
  return { code: code.join(''), nackt: nackt.join('') }
}

// Ende eines Befehls: Zeilenende (ausser nach einem Backtick), ; oder | auf gleicher Ebene, oder eine schliessende Klammer.
function psSatzEnde(nackt: string, von: number): number {
  let tiefe = 0
  for (let k = von; k < nackt.length; k++) {
    const c = nackt[k]
    if (c === '(' || c === '{' || c === '[') tiefe++
    else if (c === ')' || c === '}' || c === ']') {
      if (tiefe === 0) return k
      tiefe--
    } else if (tiefe === 0 && (c === ';' || c === '|')) return k
    else if (tiefe === 0 && c === '\n') {
      const vor = nackt[k - 1] === '\r' ? nackt[k - 2] : nackt[k - 1]
      if (vor !== '`') return k
    }
  }
  return nackt.length
}

type Wort = { s: string; at: number }

// Wörter eines Befehls, an Leerraum auf oberster Ebene getrennt; der Inhalt kommt aus code (mit Zeichenketten).
function woerter(code: string, nackt: string, von: number, bis: number): Wort[] {
  const aus: Wort[] = []
  let tiefe = 0
  let start = -1
  for (let k = von; k < bis; k++) {
    const c = nackt[k] ?? ' '
    const trenn = tiefe === 0 && (c === ' ' || c === '\t' || c === '\r' || c === '\n' || (c === '`' && /\s/.test(nackt[k + 1] ?? ' ')))
    if (trenn) {
      if (start >= 0) aus.push({ s: code.slice(start, k), at: start })
      start = -1
      continue
    }
    if (start < 0) start = k
    if (c === '(' || c === '{' || c === '[') tiefe++
    else if (c === ')' || c === '}' || c === ']') tiefe = Math.max(0, tiefe - 1)
  }
  if (start >= 0) aus.push({ s: code.slice(start, bis), at: start })
  return aus
}

type Befehl = { name: string; at: number; ende: number; args: Wort[]; op: boolean; pipe: boolean }

const PS_SCHLUESSEL = new Set([
  'if', 'elseif', 'else', 'foreach', 'for', 'while', 'do', 'until', 'switch', 'function', 'filter', 'return', 'throw', 'param', 'try',
  'catch', 'finally', 'exit', 'break', 'continue', 'begin', 'process', 'end', 'trap', 'class', 'enum', 'using', 'data', 'workflow',
])

function psBefehle(f: Fassung): Befehl[] {
  const aus: Befehl[] = []
  const gesehen = new Set<number>()
  for (const m of f.nackt.matchAll(/(?:^|([;{(=|]))[ \t]*(?=\S)/gm)) {
    const pos = (m.index ?? 0) + m[0].length
    if (gesehen.has(pos)) continue
    gesehen.add(pos)
    const ende = psSatzEnde(f.nackt, pos)
    const w = woerter(f.code, f.nackt, pos, ende)
    let op = false
    if (w[0] && (w[0].s === '&' || w[0].s === '.')) {
      op = true
      w.shift()
    }
    const erstes = w.shift()
    if (!erstes) continue
    const name = erstes.s
    if (/^[$\-\d[@(=+]/.test(name)) continue
    if (!op && /^['"]/.test(name)) continue
    if (PS_SCHLUESSEL.has(name.toLowerCase())) continue
    if (w[0] && /^=/.test(w[0].s)) continue
    aus.push({ name, at: erstes.at, ende, args: w, op, pipe: m[1] === '|' })
  }
  return aus
}

// Fester Text: '...' oder "..." ohne $ oder ein Wort ohne $ ( ) Anführungszeichen. Antwort: der Inhalt, sonst undefined.
function festerText(v: string): string | undefined {
  if (/^'(?:[^']|'')*'$/.test(v)) return v.slice(1, -1).replace(/''/g, "'")
  if (/^"[^"]*"$/.test(v) && !/(?:^|[^`])\$/.test(v)) return v.slice(1, -1)
  if (!/[$@()'"]/.test(v)) return v
  return undefined
}

const ohneEinfache = (v: string) => v.replace(/'(?:[^']|'')*'/g, "''")

// Variable oder zusammengesetzter Text: $ ausserhalb einfacher Anführungszeichen (nicht `$), + , -f oder -join.
function zusammengesetzt(v: string): boolean {
  const o = ohneEinfache(v)
  return /(?:^|[^`])\$[\w{(:?]/.test(o) || /\+/.test(o.replace(/"[^"]*"/g, '""')) || /\s-(?:f|join)\b/i.test(o)
}

const PS_SCHALTER = ['recurse', 'force', 'passthru', 'whatif', 'confirm', 'container', 'raw', 'nonewline', 'asbytestream', 'isvalid',
  'verbose', 'debug', 'wait', 'usetransaction', 'noclobber', 'append', 'nonewwindow', 'usenewenvironment', 'followsymlink', 'directory',
  'file', 'hidden', 'readonly', 'system', 'name']
const istSchalter = (p: string) => PS_SCHALTER.some(s => s === p || (p.length >= 3 && s.startsWith(p)))
const istParam = (p: string, voll: string, ab: number, alias: string[] = []) => alias.includes(p) || (p.length >= ab && voll.startsWith(p))

type Param = { name: string; wert?: Wort }

// Benannte Parameter und Positionswerte eines Befehls.
function psParameter(args: Wort[]): { benannt: Param[]; position: Wort[] } {
  const benannt: Param[] = []
  const position: Wort[] = []
  for (let i = 0; i < args.length; i++) {
    const a = args[i]
    if (!a) continue
    const m = /^-([A-Za-z][\w]*)(:)?/.exec(a.s)
    if (!m) {
      position.push(a)
      continue
    }
    const name = (m[1] ?? '').toLowerCase()
    if (m[2]) benannt.push({ name, wert: { s: a.s.slice(m[0].length), at: a.at + m[0].length } })
    else if (istSchalter(name)) benannt.push({ name })
    else {
      // Ein Wert als Liste über mehrere Wörter: a, b, c
      let wert = args[i + 1]
      i++
      while (wert && wert.s.endsWith(',') && args[i + 1]) {
        const naechst = args[i + 1]
        if (!naechst) break
        wert = { s: `${wert.s} ${naechst.s}`, at: wert.at }
        i++
      }
      benannt.push({ name, wert })
    }
  }
  return { benannt, position }
}

const LITERAL = (p: string) => istParam(p, 'literalpath', 3, ['lp', 'pspath'])
const PFAD = (p: string) => istParam(p, 'path', 3)

function pfadWert(b: Befehl): { wert: Wort; literal: boolean } | undefined {
  const { benannt, position } = psParameter(b.args)
  for (const p of benannt) {
    if (LITERAL(p.name)) return p.wert ? { wert: p.wert, literal: true } : undefined
    if (PFAD(p.name)) return p.wert ? { wert: p.wert, literal: false } : undefined
  }
  const erst = position[0]
  return erst ? { wert: erst, literal: false } : undefined
}

const ohneVariablen = (v: string) => v.replace(/\$\{[^}]*\}|\$\([^)]*\)|\$[\w:]+(?:\.\w+)*/g, '')

function platzhalterGefahr(v: string): boolean {
  const fest = festerText(v)
  if (fest !== undefined) return /[[\]]/.test(fest)
  if (!/(?:^|[^`])\$/.test(ohneEinfache(v))) {
    const inhalt = [...v.matchAll(/'((?:[^']|'')*)'|"([^"]*)"/g)].map(m => m[1] ?? m[2] ?? '').join(' ')
    return /[[\]]/.test(inhalt)
  }
  // Gewollte Platzhalter im festen Teil ("$ordner\*.txt"): dort hilft -LiteralPath nicht, still.
  return !/[*?]/.test(ohneVariablen(v))
}

const PFAD_CMDLETS = new Set(['copy-item', 'move-item', 'remove-item', 'get-item', 'test-path', 'get-content', 'set-content', 'rename-item'])

function psLiteralPath(text: string, b: Befehl): SFund[] {
  if (!PFAD_CMDLETS.has(b.name.toLowerCase())) return []
  const p = pfadWert(b)
  if (!p || p.literal || !platzhalterGefahr(p.wert.s)) return []
  return [fund(text, p.wert.at, 'PS-LITERALPATH', true,
    `${b.name} mit -Path ${zitat(p.wert.s)}: -Path liest [ ] * ? als Platzhalter. Enthält der Pfad [ ] (z. B. "Bild[1].png" oder ein Ordner "Mods [alt]"), trifft der Befehl nichts und meldet trotzdem Erfolg (gemessen: Copy-Item kopiert nichts, Code 0). -LiteralPath benutzen.`,
    `${b.name} with -Path ${zitat(p.wert.s)}: -Path reads [ ] * ? as wildcards. If the path holds [ ] (e.g. "Image[1].png" or a folder "Mods [old]"), the command hits nothing and still reports success (measured: Copy-Item copies nothing, exit code 0). Use -LiteralPath.`)]
}

// Letzte Zuweisung an $ErrorActionPreference vor einer Stelle: 'Stop'?
function stopDavor(code: string, at: number): boolean {
  let stop = false
  for (const m of code.slice(0, at).matchAll(/\$ErrorActionPreference\s*=\s*([^\n;]+)/gi)) stop = /stop/i.test(m[1] ?? '')
  if (/\$PSDefaultParameterValues\s*\[\s*['"][^'"]*:ErrorAction['"]\s*\]\s*=\s*['"]?Stop/i.test(code.slice(0, at))) return true
  return stop
}

const NUR_AUSGABE = /^(?:Write-\w+|Out-\w+|Format-\w+|(?:Select|Where|ForEach|Sort|Measure|Group)-Object|Join-Path|Get-Date|Start-Sleep|Test-Path)$/i
const VERB_NOMEN = /^[A-Za-z]+-[A-Za-z]\w*$/

// Stelle nach der passenden schliessenden Klammer zu einer öffnenden.
function klammerZu(nackt: string, auf: number, a = '{', z = '}'): number {
  let tiefe = 0
  for (let k = auf; k < nackt.length; k++) {
    if (nackt[k] === a) tiefe++
    else if (nackt[k] === z) {
      tiefe--
      if (tiefe === 0) return k
    }
  }
  return nackt.length
}

function psTryStop(text: string, f: Fassung, befehle: Befehl[]): SFund[] {
  const eigene = new Set([...f.nackt.matchAll(/\b(?:function|filter)\s+([\w-]+)/gi)].map(m => (m[1] ?? '').toLowerCase()))
  const bloecke: { auf: number; zu: number }[] = []
  for (const m of f.nackt.matchAll(/\btry\s*\{/gi)) {
    const auf = (m.index ?? 0) + m[0].length - 1
    const zu = klammerZu(f.nackt, auf)
    if (!/^\s*catch\b/i.test(f.nackt.slice(zu + 1))) continue
    bloecke.push({ auf, zu })
  }
  const funde: SFund[] = []
  for (const blk of bloecke) {
    const innen = bloecke.filter(x => x !== blk && x.auf > blk.auf && x.zu < blk.zu)
    const offen = befehle.filter(b => {
      if (b.at <= blk.auf || b.at >= blk.zu || innen.some(x => b.at > x.auf && b.at < x.zu)) return false
      if (!VERB_NOMEN.test(b.name) || NUR_AUSGABE.test(b.name) || eigene.has(b.name.toLowerCase())) return false
      const { benannt } = psParameter(b.args)
      if (benannt.some(p => (istParam(p.name, 'erroraction', 3, ['ea'])) && /stop/i.test(p.wert?.s ?? ''))) return false
      return !stopDavor(f.code, b.at)
    })
    const erst = offen[0]
    if (!erst) continue
    const hart = offen.find(b => /^(?:Remove|Copy|Move|Set)-/i.test(b.name)) ?? erst
    const schwer = /^(?:Remove|Copy|Move|Set)-/i.test(hart.name)
    funde.push(fund(text, hart.at, 'PS-TRY-STOP', schwer,
      `${hart.name} im try-Block ohne -ErrorAction Stop (und ohne $ErrorActionPreference = 'Stop' davor): ein Fehler von ${hart.name} ist nicht abbrechend, catch läuft nie, das Skript macht weiter, als wäre alles gut. -ErrorAction Stop anhängen.`,
      `${hart.name} in a try block without -ErrorAction Stop (and no $ErrorActionPreference = 'Stop' before): an error of ${hart.name} is non-terminating, catch never runs, the script carries on as if all went well. Add -ErrorAction Stop.`))
  }
  return funde
}

const NATIV = new Set(['git', 'dotnet', 'msbuild', 'robocopy', 'xcopy', 'python', 'python3', 'py', 'pip', 'node', 'npm', 'npx', 'tsc', 'tar',
  '7z', 'cmd', 'powershell', 'pwsh', 'winget', 'choco', 'nuget', 'signtool', 'iscc', 'cmake', 'ninja', 'cargo', 'gpg', 'ssh', 'scp',
  'docker', 'gh', 'wrangler', 'ffmpeg', 'msiexec', 'reg', 'schtasks', 'icacls', 'certutil', 'makensis', 'claude'])

function nativName(b: Befehl): string | undefined {
  const n = b.name.replace(/^['"]|['"]$/g, '')
  const basis = (n.split(/[\\/]/).pop() ?? '').toLowerCase()
  if (/\.exe$/.test(basis) && !/\$/.test(basis)) return basis
  if (/^['"]/.test(b.name)) return undefined
  return NATIV.has(basis) ? basis : undefined
}

function psExitcode(text: string, f: Fassung, befehle: Befehl[]): SFund[] {
  if (!/\$ErrorActionPreference\s*=\s*['"]?Stop/i.test(f.code)) return []
  if (/\$PSNativeCommandUseErrorActionPreference\s*=\s*\$true/i.test(f.code)) return []
  const nativ = befehle.filter(b => nativName(b) !== undefined).sort((a, b) => a.at - b.at)
  const funde: SFund[] = []
  nativ.forEach((b, i) => {
    const bis = nativ[i + 1]?.at ?? f.code.length
    if (/\$LASTEXITCODE\b|\$\?/i.test(f.code.slice(b.ende, bis))) return
    if (/\$LASTEXITCODE\b|\$\?/i.test(f.code.slice(b.at, b.ende))) return
    funde.push(fund(text, b.at, 'PS-EXITCODE', false,
      `${zitat(b.name)} ist ein eigenes Programm: sein Exitcode löst trotz $ErrorActionPreference = 'Stop' keinen Abbruch aus (erst PowerShell 7.4 kennt $PSNativeCommandUseErrorActionPreference). Danach $LASTEXITCODE prüfen, sonst läuft das Skript nach einem Fehler weiter.`,
      `${zitat(b.name)} is a native program: its exit code does not stop the script despite $ErrorActionPreference = 'Stop' (only PowerShell 7.4 has $PSNativeCommandUseErrorActionPreference). Check $LASTEXITCODE afterwards, or the script carries on after a failure.`))
  })
  return funde
}

function psIex(text: string, f: Fassung, b: Befehl): SFund[] {
  if (!/^(?:Invoke-Expression|iex)$/i.test(b.name)) return []
  const args = f.code.slice(b.args[0]?.at ?? b.ende, b.ende)
  if (!b.pipe && !zusammengesetzt(args)) return []
  return [fund(text, b.at, 'PS-IEX', true,
    `${b.name} führt Text als Befehl aus, der ${b.pipe ? 'aus der Pipeline kommt' : 'aus Variablen zusammengesetzt ist'}: ein Wert mit ; & | " wird zu einem eigenen Befehl (CWE-78). Den Befehl direkt aufrufen (& $programm @argumente).`,
    `${b.name} runs text as a command that ${b.pipe ? 'comes from the pipeline' : 'is built from variables'}: a value with ; & | " becomes a command of its own (CWE-78). Call the command directly (& $program @arguments).`)]
}

// Elemente einer Liste @(a, b) bzw. a, b: an Kommas der obersten Ebene ausserhalb von Zeichenketten getrennt.
function listenTeile(v: string): string[] {
  const innen = /^@\(([\s\S]*)\)$/.exec(v.trim())?.[1] ?? v
  const teile: string[] = []
  let tiefe = 0
  let start = 0
  for (let k = 0; k < innen.length; k++) {
    const c = innen[k]
    if (c === "'") k = sqEnde(innen, k + 1)
    else if (c === '"') k = dqEnde(innen, k + 1)
    else if (c === '(' || c === '{' || c === '[') tiefe++
    else if (c === ')' || c === '}' || c === ']') tiefe--
    else if (c === ',' && tiefe === 0) {
      teile.push(innen.slice(start, k).trim())
      start = k + 1
    }
  }
  teile.push(innen.slice(start).trim())
  return teile.filter(x => x !== '')
}

function psStart(text: string, b: Befehl): SFund[] {
  const name = b.name.toLowerCase()
  let wert: string | undefined
  let at = b.at
  if (name === 'start-process' || name === 'saps') {
    const { benannt, position } = psParameter(b.args)
    const p = benannt.find(x => istParam(x.name, 'argumentlist', 3, ['args']))
    const w = p ? p.wert : position[1]
    // Eine Liste ('a', $b, "`"$c`"") übergibt jedes Element einzeln: rot nur ein Element, das selbst zusammengesetzt ist; eine
    // einzelne Variable und eine Variable in maskierten Anführungszeichen ("`"$pfad`"") bleiben still.
    const schlecht = w ? listenTeile(w.s).find(e => zusammengesetzt(e) && !/^\$[\w:.]+$/.test(e) && !/^"`"\$[\w:.]+`""$/.test(e)) : undefined
    if (w && schlecht !== undefined) {
      wert = schlecht
      at = w.at
    }
  } else {
    const prog = (nativName(b) ?? '').replace(/\.exe$/, '')
    if (prog === 'cmd') {
      const i = b.args.findIndex(a => /^\/[ck]$/i.test(a.s))
      if (i >= 0) wert = b.args.slice(i + 1).map(a => a.s).join(' ')
    } else if (prog === 'powershell' || prog === 'pwsh') {
      const i = b.args.findIndex(a => /^-(?:c|co|com|comm|comma|comman|command)$/i.test(a.s))
      const rest = i >= 0 ? b.args.slice(i + 1) : []
      if (rest[0] && !rest[0].s.startsWith('{')) wert = rest.map(a => a.s).join(' ')
    }
  }
  if (wert === undefined || !zusammengesetzt(wert)) return []
  return [fund(text, at, 'PS-START', true,
    `${b.name} bekommt einen Befehlstext aus Variablen ${zitat(wert)}: die Shell liest ihn neu, ein Wert mit Leerzeichen, " & | wird zu weiteren Argumenten oder Befehlen (CWE-78/88). Argumente einzeln übergeben (& programm $a $b) bzw. als feste Liste.`,
    `${b.name} gets a command text built from variables ${zitat(wert)}: the shell parses it again, a value with spaces, " & | becomes further arguments or commands (CWE-78/88). Pass arguments one by one (& program $a $b) or as a fixed list.`)]
}

const AUTOMATISCH = /^(?:_|psitem|psscriptroot|pscommandpath|home|pwd|pshome|true|false|null|myinvocation)$/i

function psVariablen(v: string): string[] {
  const namen: string[] = []
  for (const m of ohneEinfache(v).matchAll(/(?:^|[^`])\$(?:\{([^}]+)\}|((?:[A-Za-z]+:)?[A-Za-z_]\w*))/g)) {
    let n = (m[1] ?? m[2] ?? '').toLowerCase()
    if (/^env:/.test(n)) continue
    n = n.replace(/^(?:script|global|local|private):/, '')
    if (AUTOMATISCH.test(n)) continue
    if (!namen.includes(n)) namen.push(n)
  }
  return namen
}

const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

function psGeprueft(davor: string, v: string): boolean {
  const x = `\\$(?:\\{${esc(v)}\\}|${esc(v)}\\b)`
  const pruef = [
    `IsNullOr(?:Empty|WhiteSpace)\\(\\s*${x}`,
    `(?:-not\\s*|!\\s*)\\(?\\s*${x}`,
    `\\b(?:if|elseif|while)\\s*\\(\\s*${x}\\s*(?:\\)|-and\\b|-or\\b)`,
    `${x}(?:\\.Length|\\.Count|\\.Trim\\(\\))?\\s*-(?:eq|ne|lt|le|gt|ge)\\s*(?:''|""|\\$null|0)`,
    `(?:''|""|\\$null)\\s*-(?:eq|ne)\\s*${x}`,
    `Validate(?:NotNullOrEmpty|NotNullOrWhiteSpace|Pattern|Script|Length|Set)\\([^)]*\\)\\][^\\n$]*${x}`,
    // if (Test-Path ... $x): leerer Text oder Leerzeichen ergibt $false bzw. (5.1) einen Fehler, $null einen nicht abbrechenden
    // Fehler - nie $true (learn.microsoft.com .../test-path, Beschreibung und Beispiel 8, gelesen 29.11.2026).
    `\\b(?:if|elseif|while)\\s*\\([^\\n]*Test-Path\\b[^\\n)]*${x}`,
  ]
  if (pruef.some(p => new RegExp(p, 'i').test(davor))) return true
  // Zuweisung vor dem Löschen mit einem festen Teil: $x = 'C:\Temp\Bau', "$basis\Bau" oder Join-Path $a 'Bau' - $x ist dann nie leer.
  let fest = false
  for (const m of davor.matchAll(new RegExp(`${x}\\s*=(?!=)\\s*([^\\n;]*)`, 'gi'))) fest = festerTeil((m[1] ?? '').trim())
  return fest
}

// Hat ein zugewiesener Wert einen festen, nicht leeren Teil? Fester Text, eine Zeichenkette mit Zeichen ausser Variablen, oder
// Join-Path mit einem festen Kindteil.
function festerTeil(w: string): boolean {
  const f = festerText(w)
  if (f !== undefined) return f.trim() !== ''
  if (/^"[^"]*"$/.test(w)) return ohneVariablen(w.slice(1, -1)).trim() !== ''
  const j = /^\(?\s*Join-Path\s+(.+?)\)?$/i.exec(w)
  if (j) return [...(j[1] ?? '').matchAll(/'((?:[^']|'')+)'|"([^"$]+)"/g)].length > 0
  return false
}

function psRecurse(text: string, f: Fassung, b: Befehl): SFund[] {
  if (!/^Remove-Item$/i.test(b.name)) return []
  const { benannt } = psParameter(b.args)
  if (!benannt.some(p => istParam(p.name, 'recurse', 1))) return []
  const p = pfadWert(b)
  if (!p) return []
  const davor = f.code.slice(0, b.at)
  const v = psVariablen(p.wert.s).find(n => !psGeprueft(davor, n))
  if (v === undefined) return []
  return [fund(text, p.wert.at, 'PS-RECURSE', true,
    `Remove-Item -Recurse mit $${v} im Pfad ${zitat(p.wert.s)}, ohne Prüfung auf leer davor: ist $${v} leer, löscht der Befehl einen ganzen übergeordneten Ordner. Vorher if ([string]::IsNullOrWhiteSpace($${v})) { throw ... } prüfen.`,
    `Remove-Item -Recurse with $${v} in the path ${zitat(p.wert.s)}, without an emptiness check before: if $${v} is empty, the command deletes a whole parent folder. Check if ([string]::IsNullOrWhiteSpace($${v})) { throw ... } first.`)]
}

function psEncoding(text: string, f: Fassung, b: Befehl): SFund[] {
  if (!/^(?:Set-Content|Add-Content|Out-File)$/i.test(b.name)) return []
  if (/^#Requires\s+-(?:Version\s+(?:[6-9]|\d\d)|PSEdition\s+Core)/im.test(text)) return []
  if (/\$PSDefaultParameterValues\s*\[\s*['"][^'"]*:Encoding['"]\s*\]/i.test(f.code)) return []
  const { benannt } = psParameter(b.args)
  if (benannt.some(p => istParam(p.name, 'encoding', 2))) return []
  return [fund(text, b.at, 'PS-ENCODING', false,
    `${b.name} ohne -Encoding: Windows PowerShell 5.1 schreibt ${/^Out-File$/i.test(b.name) ? 'UTF-16LE' : 'in der ANSI-Codepage'}, Umlaute kommen in Python, Git oder Spiel-XML falsch an. -Encoding UTF8 angeben.`,
    `${b.name} without -Encoding: Windows PowerShell 5.1 writes ${/^Out-File$/i.test(b.name) ? 'UTF-16LE' : 'in the ANSI code page'}, umlauts arrive wrong in Python, Git or Spiel-Mods XML. Pass -Encoding UTF8.`)]
}

function psBefunde(text: string): SFund[] {
  const f = psFassung(text)
  const befehle = psBefehle(f)
  const funde: SFund[] = [...psTryStop(text, f, befehle), ...psExitcode(text, f, befehle)]
  for (const b of befehle) {
    funde.push(...psLiteralPath(text, b), ...psIex(text, f, b), ...psStart(text, b), ...psRecurse(text, f, b), ...psEncoding(text, f, b))
  }
  return funde
}

// ====================================================================================== Batch

function batFassung(text: string): Fassung {
  const code = text.split('')
  const nackt = text.split('')
  let s = 0
  while (s < text.length) {
    const e = zeilenEnde(text, s)
    const zeile = text.slice(s, e)
    if (/^[\s@]*(?:rem(?:[\s.:]|$)|::)/i.test(zeile)) {
      leer(code, s, e, ' ')
      leer(nackt, s, e, ' ')
    } else {
      let inQ = false
      for (let k = 0; k < zeile.length; k++) {
        const c = zeile[k]
        if (c === '"') inQ = !inQ
        else if (inQ) nackt[s + k] = '_'
        else if (c === '^' && k + 1 < zeile.length && zeile[k + 1] !== '\r') {
          nackt[s + k] = '_'
          nackt[s + k + 1] = '_'
          k++
        } else if (c === '&' && /^&\s*rem\b/i.test(zeile.slice(k))) {
          leer(code, s + k, e, ' ')
          leer(nackt, s + k, e, ' ')
          break
        }
      }
    }
    s = e + 1
  }
  return { code: code.join(''), nackt: nackt.join('') }
}

type Block = { auf: number; zu: number; schleife: boolean }

// Klammerblöcke: auf oberster Ebene öffnet ( nur nach if/for/else/do oder am Satzanfang (nicht die Menge nach "in"); darin zählt jede
// Klammer mit. Zurück kommen die äussersten Blöcke und alle Schleifenkörper (for ... do ( ... )).
function batBloecke(nackt: string): { aussen: Block[]; schleifen: Block[] } {
  const aussen: Block[] = []
  const schleifen: Block[] = []
  const stapel: { auf: number; schleife: boolean }[] = []
  let s = 0
  while (s < nackt.length) {
    const e = zeilenEnde(nackt, s)
    const zeile = nackt.slice(s, e)
    for (let k = 0; k < zeile.length; k++) {
      const c = zeile[k]
      if (c === '(') {
        const vor = zeile.slice(0, k)
        const satz = (vor.split(/&&|\|\||&/).pop() ?? '').trimStart().replace(/^@/, '')
        const schleife = /^for\b/i.test(satz) && /\bdo\s*$/i.test(vor)
        if (stapel.length > 0) stapel.push({ auf: s + k, schleife })
        else if ((/^(?:if|for|else|\)\s*else)\b/i.test(satz) || satz.trim() === '') && !/\bin\s*$/i.test(vor)) stapel.push({ auf: s + k, schleife })
      } else if (c === ')' && stapel.length > 0) {
        const o = stapel.pop()
        if (!o) continue
        const blk = { auf: o.auf, zu: s + k, schleife: o.schleife }
        if (o.schleife) schleifen.push(blk)
        if (stapel.length === 0) aussen.push(blk)
      }
    }
    s = e + 1
  }
  return { aussen, schleifen }
}

// %name%-Verweise einer Zeile (nicht %%, %1, %~dp0, %*). Bei %name:~0,3% zählt der Name vor dem Doppelpunkt.
function prozentVerweise(code: string, von: number, bis: number): { name: string; at: number }[] {
  const aus: { name: string; at: number }[] = []
  let s = von
  while (s < bis) {
    const e = Math.min(zeilenEnde(code, s), bis)
    let k = s
    while (k < e) {
      if (code[k] !== '%') {
        k++
        continue
      }
      const d = code[k + 1] ?? ''
      if (d === '%' || /[\d~*]/.test(d)) {
        k += 2
        continue
      }
      const j = code.indexOf('%', k + 1)
      if (j < 0 || j >= e) break
      const roh = code.slice(k + 1, j)
      const name = roh.split(':')[0] ?? ''
      if (/^[^\s%=!"<>|&^()]+$/.test(name)) {
        aus.push({ name: name.toLowerCase(), at: k })
        k = j + 1
      } else k++
    }
    s = e + 1
  }
  return aus
}

function batDelayed(text: string, f: Fassung): SFund[] {
  const { aussen, schleifen } = batBloecke(f.nackt)
  const funde: SFund[] = []
  for (const blk of aussen) {
    const innen = f.code.slice(blk.auf, blk.zu)
    const sets: { name: string; at: number; ende: number }[] = []
    for (const m of innen.matchAll(/(?:^|[\s&(])set\s+(?:\/a\s+|\/p\s+)?"?([^\s="]+?)\s*[-+*/%&|^]?=/gim)) {
      const at = blk.auf + (m.index ?? 0) + m[0].length - (m[1] ?? '').length
      const zende = zeilenEnde(f.nackt, at)
      const amp = f.nackt.slice(at, zende).search(/[&|]/)
      sets.push({ name: (m[1] ?? '').toLowerCase(), at, ende: amp < 0 ? zende : at + amp })
    }
    const gemeldet = new Set<string>()
    for (const r of prozentVerweise(f.code, blk.auf, blk.zu)) {
      if (gemeldet.has(r.name)) continue
      const treffer = sets.find(st => st.name === r.name && (r.at >= st.ende || (r.at > st.at && schleifen.some(l => st.at > l.auf && st.at < l.zu))))
      if (!treffer) continue
      gemeldet.add(r.name)
      funde.push(fund(text, r.at, 'BAT-DELAYED', true,
        `%${r.name}% im Klammerblock, nachdem ${r.name} im selben Block gesetzt wurde: cmd ersetzt %${r.name}% schon beim Einlesen des ganzen Blocks, hier steht der alte Wert - auch mit EnableDelayedExpansion. SETLOCAL EnableDelayedExpansion und !${r.name}! benutzen.`,
        `%${r.name}% in a parenthesised block after ${r.name} was set in the same block: cmd expands %${r.name}% when it reads the whole block, so this is the old value - even with EnableDelayedExpansion. Use SETLOCAL EnableDelayedExpansion and !${r.name}!.`))
    }
  }
  return funde
}

function batErrorlevel(text: string, f: Fassung): SFund[] {
  const funde: SFund[] = []
  for (const m of f.nackt.matchAll(/\bif\s+(?:\/i\s+)?(not\s+)?errorlevel\s+(\d+)/gi)) {
    const n = m[2] ?? ''
    if (n === '1') continue
    funde.push(fund(text, m.index ?? 0, 'BAT-ERRORLEVEL', false,
      `IF ${m[1] ? 'NOT ' : ''}ERRORLEVEL ${n} heisst "Code ${m[1] ? '<' : '>='} ${n}", nicht "= ${n}"${n === '0' && !m[1] ? ' - das ist immer wahr' : ''}. Für einen genauen Wert IF %ERRORLEVEL% EQU ${n} benutzen.`,
      `IF ${m[1] ? 'NOT ' : ''}ERRORLEVEL ${n} means "code ${m[1] ? '<' : '>='} ${n}", not "= ${n}"${n === '0' && !m[1] ? ' - this is always true' : ''}. For an exact value use IF %ERRORLEVEL% EQU ${n}.`))
  }
  return funde
}

function batIf(text: string, f: Fassung): SFund[] {
  const funde: SFund[] = []
  for (const m of f.code.matchAll(/\bif\s+(?:\/i\s+)?(?:not\s+)?((?<!%)%(?:~?\d|[^%\s]+%))\s*==/gi)) {
    const at = (m.index ?? 0) + m[0].indexOf(m[1] ?? '')
    const name = (m[1] ?? '').replace(/%/g, '')
    // Still: Variablen, die cmd immer mit einer Zahl füllt, und eine Variable, die davor fest gesetzt wurde (set x=wert, ohne
    // Leerzeichen und ohne %) und nie mit set /p oder leer.
    if (/^(?:errorlevel|random|cmdextversion|number_of_processors)$/i.test(name)) continue
    if (!/^~?\d$/.test(name)) {
      const davor = f.code.slice(0, at)
      const n = esc(name)
      const fest = new RegExp(`(?:^|[\\s&(])set\\s+"?${n}=[^\\s"%&|]+"?\\s*$`, 'im').test(davor)
      const offen = new RegExp(`(?:^|[\\s&(])set\\s+(?:/p\\s+"?${n}=|"?${n}="?\\s*$)`, 'im').test(davor)
      if (fest && !offen) continue
    }
    funde.push(fund(text, at, 'BAT-IF', true,
      `IF ${zitat(m[1] ?? '')}==... ohne Anführungszeichen: ist der Wert leer, steht "IF ==..." da und das Skript bricht mit Syntaxfehler ab; ein Leerzeichen im Wert trennt den Vergleich. IF "${m[1]}"=="..." schreiben.`,
      `IF ${zitat(m[1] ?? '')}==... without quotes: if the value is empty, "IF ==..." remains and the script aborts with a syntax error; a space in the value splits the comparison. Write IF "${m[1]}"=="...".`))
  }
  return funde
}

function batCall(text: string, f: Fassung): SFund[] {
  const funde: SFund[] = []
  // Sicherheitsscan 04.12.2026 (F37): "[ \t]*@?[ \t]*" hatte zwei Leerraum-Wiederholungen hintereinander; das @ trennt sie jetzt.
  // Die letzte Zeile, nach der noch etwas läuft, wird einmal gesucht; vorher las jeder Treffer den ganzen Rest der Datei (quadratisch).
  let letzteSinnvolle = -1
  for (let start = 0; start <= f.code.length; ) {
    const ende = f.code.indexOf('\n', start)
    const z = f.code.slice(start, ende === -1 ? f.code.length : ende).trim()
    if (z !== '' && !/^:/.test(z) && !/^@?exit\b/i.test(z) && !/^@?goto\s+:?eof\b/i.test(z)) letzteSinnvolle = start
    if (ende === -1) break
    start = ende + 1
  }
  for (const m of f.nackt.matchAll(/(?:^|&&|\|\||&|\(|\bdo\b|\belse\b)[ \t]*(?:@[ \t]*)?(?=\S)/gim)) {
    const at = (m.index ?? 0) + m[0].length
    const rest = f.code.slice(at, zeilenEnde(f.code, at))
    const a = /^("?)([^\s"&|()<>]*\.(?:bat|cmd))\1(?=[\s&|)]|$)/i.exec(rest)
    if (!a) continue
    const uebrig = letzteSinnvolle > zeilenEnde(f.code, at)
    const imSatz = /[&|]/.test(f.nackt.slice(at + a[0].length, zeilenEnde(f.nackt, at)))
    if (!uebrig && !imSatz) continue
    funde.push(fund(text, at, 'BAT-CALL', true,
      `${zitat(a[2] ?? '')} ohne CALL aufgerufen: cmd springt in das andere Skript und kehrt nie zurück, alles danach läuft nicht. CALL ${a[0]} schreiben.`,
      `${zitat(a[2] ?? '')} called without CALL: cmd jumps into the other script and never comes back, nothing after it runs. Write CALL ${a[0]}.`))
  }
  return funde
}

function batBefunde(text: string): SFund[] {
  // Batch-PowerShell-Mischdatei (<# : batch ... #>): nur der Batch-Teil.
  let teil = text
  if (/^\s*<#\s*:/m.test(text)) {
    const e = /^\s*#>/m.exec(text)
    if (e) teil = text.slice(0, e.index) + text.slice(e.index).replace(/[^\r\n]/g, ' ')
  }
  const f = batFassung(teil)
  return [...batDelayed(text, f), ...batErrorlevel(text, f), ...batIf(text, f), ...batCall(text, f)]
}

// ====================================================================================== Bash

function shFassung(text: string): Fassung {
  const code = text.split('')
  const nackt = text.split('')
  const n = text.length
  const offen: { wort: string; tabs: boolean }[] = []
  let i = 0
  while (i < n) {
    const c = text[i]
    if (c === '\n' && offen.length > 0) {
      // Inhalt der Here-Dokumente bis zur Endzeile
      let s = i + 1
      while (offen.length > 0 && s < n) {
        const e = zeilenEnde(text, s)
        const zeile = text.slice(s, e).replace(/\r$/, '')
        const h = offen[0]
        if (h && (h.tabs ? zeile.replace(/^\t+/, '') : zeile) === h.wort) offen.shift()
        else {
          leer(code, s, e, ' ')
          leer(nackt, s, e, ' ')
        }
        s = e + 1
      }
      i = s
      continue
    }
    if (c === '<' && text[i + 1] === '<' && text[i + 2] !== '<') {
      const m = /^<<(-?)[ \t]*(['"]?)([\w.-]+)\2/.exec(text.slice(i, i + 200))
      if (m) {
        offen.push({ wort: m[3] ?? '', tabs: m[1] === '-' })
        i += m[0].length
        continue
      }
    }
    if (c === '#' && (i === 0 || /[\s;|&(]/.test(text[i - 1] ?? ''))) {
      const s = zeilenEnde(text, i)
      leer(code, i, s, ' ')
      leer(nackt, i, s, ' ')
      i = s
      continue
    }
    if (c === '\\') {
      i += 2
      continue
    }
    if (c === "'") {
      const e = text.indexOf("'", i + 1)
      const k = e < 0 ? n : e
      leer(nackt, i + 1, k, '_')
      i = k + 1
      continue
    }
    if (c === '"') {
      let k = i + 1
      while (k < n && text[k] !== '"') k += text[k] === '\\' ? 2 : 1
      leer(nackt, i + 1, k, '_')
      i = k + 1
      continue
    }
    i++
  }
  return { code: code.join(''), nackt: nackt.join('') }
}

function shSatzEnde(nackt: string, von: number): number {
  for (let k = von; k < nackt.length; k++) {
    const c = nackt[k]
    if (c === ';' || c === '|' || c === '&' || c === ')') return k
    if (c === '\n') {
      const vor = nackt[k - 1] === '\r' ? nackt[k - 2] : nackt[k - 1]
      if (vor !== '\\') return k
    }
  }
  return nackt.length
}

const SH_BEFEHL = (wort: string) => new RegExp(`(?:^|[;|&(){]|\\b(?:then|do|else|elif|if|while|until|sudo|exec|time)\\b|!)[ \\t]*(${wort})(?=[ \\t;|&)]|\\r?$)`, 'gm')

function shGeprueft(davor: string, v: string): boolean {
  const x = `\\$(?:\\{${esc(v)}\\}|${esc(v)}\\b)`
  const pruef = [`-[nz]\\s+"?${x}`, `\\$\\{${esc(v)}:?\\?`, `\\[\\[?\\s+"?${x}"?\\s+\\]`]
  if (pruef.some(p => new RegExp(p).test(davor))) return true
  let fest = false
  for (const m of davor.matchAll(new RegExp(`(?:^|[\\s;])(?:local\\s+|readonly\\s+|export\\s+|declare\\s+(?:-\\w+\\s+)?)?${esc(v)}=([^\\n;]*)`, 'gm'))) {
    // Ein fester Teil (x=/tmp/bau, x="$basis/bau") macht x nie leer; $(...) und reine Variablen nicht.
    const w = (m[1] ?? '').trim()
    fest = w.replace(/\$\([^)]*\)|`[^`]*`|\$\{[^}]*\}|\$\w+/g, '').replace(/["']/g, '').trim() !== ''
  }
  return fest
}

function shRm(text: string, f: Fassung): SFund[] {
  const funde: SFund[] = []
  for (const m of f.nackt.matchAll(SH_BEFEHL('rm'))) {
    const at = (m.index ?? 0) + m[0].length
    const ende = shSatzEnde(f.nackt, at)
    const w = woerter(f.code, f.nackt, at, ende)
    let rekursiv = false
    let optionen = true
    const pfade: Wort[] = []
    for (const a of w) {
      if (optionen && a.s === '--') optionen = false
      else if (optionen && /^--recursive$/.test(a.s)) rekursiv = true
      else if (optionen && /^-[A-Za-z]+$/.test(a.s)) rekursiv = rekursiv || /[rR]/.test(a.s)
      else pfade.push(a)
    }
    if (!rekursiv) continue
    const davor = f.code.slice(0, at)
    for (const p of pfade) {
      const v = /^"?\$(?:\{(\w+)([^}]*)\}|(\w+))/.exec(p.s)
      if (!v) continue
      const name = v[1] ?? v[3] ?? ''
      const zusatz = v[2] ?? ''
      if (/^:?\?/.test(zusatz) || /^:?[-=]./.test(zusatz)) continue
      if (shGeprueft(davor, name)) continue
      funde.push(fund(text, p.at, 'SH-RM', true,
        `rm -r mit ${zitat(p.s)}: ist $${name} leer oder nicht gesetzt, wird daraus "/..." und rm löscht ab dem Wurzelverzeichnis (ShellCheck SC2115). "\${${name}:?}" schreiben oder vorher [ -n "$${name}" ] prüfen.`,
        `rm -r with ${zitat(p.s)}: if $${name} is empty or unset, this becomes "/..." and rm deletes from the root directory (ShellCheck SC2115). Write "\${${name}:?}" or check [ -n "$${name}" ] first.`))
    }
  }
  return funde
}

function shCd(text: string, f: Fassung): SFund[] {
  const erste = text.slice(0, zeilenEnde(text, 0))
  if (/^#!.*\s-[a-z]*e/.test(erste)) return []
  if (/(?:^|[;&|]\s*)set\s+(?:-[a-zA-Z]*e[a-zA-Z]*\b|-o\s+errexit\b)/m.test(f.code)) return []
  const funde: SFund[] = []
  for (const m of f.nackt.matchAll(SH_BEFEHL('cd'))) {
    const vor = m[0].slice(0, m[0].length - 2).trim()
    if (/^(?:if|while|until|elif|!)$/.test(vor)) continue
    const at = (m.index ?? 0) + m[0].length - 2
    const ende = shSatzEnde(f.nackt, at + 2)
    if (/^(?:\|\||&&)/.test(f.nackt.slice(ende))) continue
    funde.push(fund(text, at, 'SH-CD', false,
      'cd ohne Prüfung: schlägt cd fehl (Ordner fehlt, keine Rechte), laufen alle Folgebefehle im bisherigen Ordner weiter (ShellCheck SC2164). cd ... || exit 1 schreiben oder set -e setzen.',
      'cd without a check: if cd fails (folder missing, no permission), all following commands run in the old folder (ShellCheck SC2164). Write cd ... || exit 1 or set -e.'))
  }
  return funde
}

function shCrlf(text: string): SFund[] {
  const at = text.indexOf('\r\n')
  if (at < 0) return []
  return [fund(text, at, 'SH-CRLF', true,
    'Das Skript hat Windows-Zeilenenden (CR LF): bash liest das CR als Teil jedes Befehls ("$\'\\r\': command not found"), auf dem Raspberry Pi läuft es nicht (ShellCheck SC1017). Mit LF-Zeilenenden speichern.',
    'The script has Windows line endings (CR LF): bash reads the CR as part of each command ("$\'\\r\': command not found"), it does not run on the Raspberry Pi (ShellCheck SC1017). Save it with LF line endings.')]
}

function shBefunde(text: string): SFund[] {
  const f = shFassung(text)
  return [...shCrlf(text), ...shRm(text, f), ...shCd(text, f)]
}

// ====================================================================================== Einstieg

export function skripteBefunde(text: string, file: string): SFund[] {
  if (!SKRIPTE_DATEI.test(file)) return []
  const funde = PS_DATEI.test(file) ? psBefunde(text) : BAT_DATEI.test(file) ? batBefunde(text) : SH_DATEI.test(file) ? shBefunde(text) : []
  return funde.sort((a, b) => a.line - b.line || a.col - b.col)
}
