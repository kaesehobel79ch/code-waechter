import { expect, test } from 'claude-code/testing'
import { setLang } from './i18n'
import { SKRIPTE_DATEI, skripteBefunde } from './skripte'

// Erwartungen aus dem Bauauftrag vom 28.11.2026 und Luecken_Skripte.txt (Microsoft-Doku zu -Path/-LiteralPath,
// about_Preference_Variables, about_Character_Encoding; ss64.com zu delayedexpansion, errorlevel, if, call; ShellCheck SC2115, SC2164,
// SC1017). Gemessen 28.11.2026: Copy-Item -Path mit [o] im Namen kopiert nichts und meldet Code 0.
const art = (text: string, file: string) => skripteBefunde(text, file).map(f => `${f.code}${f.schwer ? '!' : ''}@${f.line}`)
const ps = (text: string) => art(text, 'D:\\p\\a.ps1')
const bat = (text: string) => art(text, 'D:\\p\\a.cmd')
const sh = (text: string) => art(text, 'D:\\p\\a.sh')

test('PowerShell: -Path aus einer Variable oder einem zusammengesetzten Pfad ist rot, bei allen acht Cmdlets', () => {
  setLang('de')
  for (const c of ['Copy-Item', 'Move-Item', 'Remove-Item', 'Get-Item', 'Test-Path', 'Get-Content', 'Set-Content', 'Rename-Item']) {
    expect(ps(`${c} -Path $quelle -Encoding UTF8`)).toEqual(['PS-LITERALPATH!@1'])
    expect(ps(`${c} $quelle -Encoding UTF8`)).toEqual(['PS-LITERALPATH!@1'])
  }
  expect(ps('Copy-Item -Path "$ordner\\Bild.png" -Destination $ziel')).toEqual(['PS-LITERALPATH!@1'])
  expect(ps('Copy-Item (Join-Path $ordner "a.txt") $ziel')).toEqual(['PS-LITERALPATH!@1'])
  expect(ps('$x = Get-Content -Path:$datei -Raw')).toEqual(['PS-LITERALPATH!@1'])
  expect(ps('if (Test-Path $pfad) {\n  Remove-Item -Force $pfad\n}')).toEqual(['PS-LITERALPATH!@1', 'PS-LITERALPATH!@2'])
  expect(ps('Get-ChildItem | ForEach-Object { Copy-Item $_.FullName $ziel }')).toEqual(['PS-LITERALPATH!@1'])
  expect(ps("Copy-Item -Path 'D:\\Mods\\Bild[1].png' -Destination 'D:\\x'")).toEqual(['PS-LITERALPATH!@1'])
  expect(ps('Copy-Item -Path $a `\n  -Destination $b')).toEqual(['PS-LITERALPATH!@1'])
  const f = skripteBefunde('Copy-Item -Path $quelle -Destination $z', 'D:\\p\\a.ps1')[0]
  expect(f?.text).toContain('-LiteralPath')
  expect(f?.text).toContain('«$quelle»')
})

test('PowerShell: -LiteralPath, fester Text ohne [ ] und gewollte Platzhalter bleiben still', () => {
  expect(ps('Copy-Item -LiteralPath $quelle -Destination $ziel')).toEqual([])
  expect(ps('Remove-Item -LP $a -Force; Get-Item -PSPath $b')).toEqual([])
  expect(ps('Copy-Item -LP $a $b; Move-Item -PSPath $c $d')).toEqual([])
  expect(ps("Copy-Item -Path 'D:\\Mods\\Bild.png' -Destination $ziel")).toEqual([])
  expect(ps('Test-Path C:\\Windows')).toEqual([])
  expect(ps('Remove-Item "$ordner\\*.tmp" -Force')).toEqual([])
  expect(ps("Get-Content (Join-Path $ordner '*.log')")).toEqual([])
  expect(ps('Get-ChildItem $ordner | Remove-Item -Force')).toEqual([])
  expect(ps('Get-ChildItem -Path $ordner')).toEqual([])
  expect(ps('Write-Host "Copy-Item -Path $x"')).toEqual([])
})

test('PowerShell: Kommentare und Here-Strings zählen nie', () => {
  expect(ps('# Copy-Item -Path $a $b\n<#\nRemove-Item -Path $c -Recurse\nInvoke-Expression $d\n#>\n$t = @"\nCopy-Item -Path $e\n"@\n$u = @\'\nTest-Path $f\n\'@')).toEqual([])
  expect(ps('Copy-Item -LiteralPath $a $b # Copy-Item -Path $c')).toEqual([])
  expect(ps('# Hinweis; Copy-Item -Path $a $b\n$x = 1 # (Test-Path $c)')).toEqual([])
})

test('PowerShell: try ohne -ErrorAction Stop - Hinweis, bei Remove/Copy/Move/Set rot; mit Stop still', () => {
  expect(ps('try {\n  Get-Process -Name x\n} catch {\n  "Fehler"\n}')).toEqual(['PS-TRY-STOP@2'])
  expect(ps('try {\n  Get-Process -Name x\n  Copy-Item -LiteralPath $a -Destination $b\n} catch { "Fehler" }')).toEqual(['PS-TRY-STOP!@3'])
  for (const c of ['Remove-Item', 'Move-Item', 'Set-Content']) {
    expect(ps(`try { ${c} -LiteralPath $a -Encoding UTF8 } catch { throw }`)).toEqual(['PS-TRY-STOP!@1'])
  }
  // still: -ErrorAction Stop, -EA Stop, $ErrorActionPreference = 'Stop' davor, nur Ausgabe, eigene Funktion, try ohne catch
  expect(ps('try { Copy-Item -LiteralPath $a -Destination $b -ErrorAction Stop } catch { "x" }')).toEqual([])
  expect(ps('try { Remove-Item -LiteralPath $a -EA Stop } catch { "x" }')).toEqual([])
  expect(ps("$ErrorActionPreference = 'Stop'\ntry { Copy-Item -LiteralPath $a -Destination $b } catch { 'x' }")).toEqual([])
  expect(ps("$ErrorActionPreference = 'Stop'\n$ErrorActionPreference = 'Continue'\ntry { Copy-Item -LiteralPath $a -Destination $b } catch { 'x' }")).toEqual(['PS-TRY-STOP!@3'])
  expect(ps('try { Write-Host "a"; $x = [IO.File]::ReadAllText($p) } catch { "x" }')).toEqual([])
  expect(ps('function Hole-Daten { throw "x" }\ntry { Hole-Daten } catch { "x" }')).toEqual([])
  expect(ps('try { Copy-Item -LiteralPath $a -Destination $b } finally { "x" }')).toEqual([])
})

test('PowerShell: natives Programm ohne $LASTEXITCODE in einem Skript mit Stop ist ein Hinweis', () => {
  expect(ps("$ErrorActionPreference = 'Stop'\n& dotnet build\nWrite-Host 'fertig'")).toEqual(['PS-EXITCODE@2'])
  expect(ps("$ErrorActionPreference = 'Stop'\ngit fetch\nWrite-Host 'fertig'")).toEqual(['PS-EXITCODE@2'])
  expect(ps("$ErrorActionPreference = 'Stop'\n& 'C:\\Tools\\iscc.exe' setup.iss\nrobocopy $a $b\nif ($LASTEXITCODE -ge 8) { exit 1 }")).toEqual(['PS-EXITCODE@2'])
  // still: Prüfung danach, ohne Stop, PowerShell 7.4-Schalter, Cmdlets
  expect(ps("$ErrorActionPreference = 'Stop'\n& dotnet build\nif ($LASTEXITCODE -ne 0) { exit 1 }")).toEqual([])
  expect(ps("$ErrorActionPreference = 'Stop'\ngit fetch\nif (-not $?) { exit 1 }")).toEqual([])
  expect(ps("& dotnet build\nWrite-Host 'fertig'")).toEqual([])
  expect(ps("$ErrorActionPreference = 'Stop'\n$PSNativeCommandUseErrorActionPreference = $true\n& dotnet build")).toEqual([])
  expect(ps("$ErrorActionPreference = 'Stop'\nGet-Item -LiteralPath 'a'\n& $skriptblock")).toEqual([])
})

test('PowerShell: Invoke-Expression mit Variable, zusammengesetztem Text oder Pipeline ist rot, fester Text still', () => {
  expect(ps('Invoke-Expression "robocopy $quelle $ziel"')).toEqual(['PS-IEX!@1'])
  expect(ps('iex $befehl')).toEqual(['PS-IEX!@1'])
  expect(ps("Invoke-Expression ('dir ' + $x)")).toEqual(['PS-IEX!@1'])
  expect(ps('Invoke-RestMethod $url | iex')).toEqual(['PS-IEX!@1'])
  expect(ps("Invoke-Expression 'Get-Date'")).toEqual([])
  expect(ps("Invoke-Expression '$x = 1'")).toEqual([])
})

test('PowerShell: Start-Process, cmd /c und powershell -Command mit zusammengesetztem Text sind rot', () => {
  expect(ps('Start-Process cmd -ArgumentList "/c del $name"')).toEqual(['PS-START!@1'])
  expect(ps('Start-Process -FilePath $exe -ArgumentList ("-x " + $a) -Wait')).toEqual(['PS-START!@1'])
  expect(ps('& cmd /c "copy $a $b"')).toEqual(['PS-START!@1'])
  expect(ps('cmd.exe /c del $datei')).toEqual(['PS-START!@1'])
  expect(ps('powershell -NoProfile -Command "Remove-Item $pfad"')).toEqual(['PS-START!@1'])
  // still: feste Texte, Skriptblock, Variable nur als Programm
  expect(ps("Start-Process -FilePath $exe -ArgumentList '/S' -Wait")).toEqual([])
  expect(ps("Start-Process notepad.exe -ArgumentList @('/a', 'b.txt')")).toEqual([])
  expect(ps("cmd /c 'dir'")).toEqual([])
  expect(ps('powershell -Command { Get-Date }')).toEqual([])
})

test('PowerShell: Remove-Item -Recurse mit ungeprüfter Variable ist rot, mit Prüfung oder fester Zuweisung still', () => {
  expect(ps('Remove-Item -LiteralPath "$basis\\$unterordner" -Recurse -Force')).toEqual(['PS-RECURSE!@1'])
  expect(ps('Remove-Item -LiteralPath $ziel -Recurse')).toEqual(['PS-RECURSE!@1'])
  expect(ps("if (-not $basis) { throw 'leer' }\nRemove-Item -LiteralPath \"$basis\\$teil\" -Recurse")).toEqual(['PS-RECURSE!@2'])
  const f = skripteBefunde('Remove-Item -LiteralPath "$basis\\$teil" -Recurse', 'D:\\p\\a.ps1')[0]
  expect(f?.text).toContain('$basis')
  // still: Prüfungen in verschiedenen Formen, feste Zuweisung, ohne -Recurse, nur automatische Variablen
  expect(ps("if ([string]::IsNullOrWhiteSpace($ziel)) { throw 'leer' }\nRemove-Item -LiteralPath $ziel -Recurse")).toEqual([])
  expect(ps("if (!$ziel) { return }\nRemove-Item -LiteralPath $ziel -Recurse -Force")).toEqual([])
  expect(ps("if ($ziel) {\n  Remove-Item -LiteralPath $ziel -Recurse\n}")).toEqual([])
  expect(ps("param([ValidateNotNullOrEmpty()][string]$Ziel)\nRemove-Item -LiteralPath $Ziel -Recurse")).toEqual([])
  expect(ps("$ziel = 'C:\\Temp\\Bau'\nRemove-Item -LiteralPath $ziel -Recurse")).toEqual([])
  expect(ps('Remove-Item -LiteralPath $ziel -Force')).toEqual([])
  expect(ps('Get-ChildItem | ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse }')).toEqual([])
  expect(ps('Remove-Item -LiteralPath "$env:TEMP\\bau" -Recurse')).toEqual([])
  // Test-Path ergibt bei leerem Pfad nie $true (Microsoft-Doku Test-Path); Zuweisung mit festem Teil macht die Variable nie leer
  expect(ps("$ordner = Join-Path $temp $name\nif (Test-Path -LiteralPath $ordner) {\n  Remove-Item -LiteralPath $ordner -Recurse -Force\n}")).toEqual([])
  expect(ps("$ordner = Join-Path $PSScriptRoot 'bau'\nRemove-Item -LiteralPath $ordner -Recurse")).toEqual([])
  expect(ps("$ordner = \"$basis\\bau\"\nRemove-Item -LiteralPath $ordner -Recurse")).toEqual([])
  expect(ps("$ordner = Join-Path $basis $teil\nRemove-Item -LiteralPath $ordner -Recurse")).toEqual(['PS-RECURSE!@2'])
  expect(ps("if (Test-Path -LiteralPath $basis) {\n  Remove-Item -LiteralPath \"$basis\\$teil\" -Recurse\n}")).toEqual(['PS-RECURSE!@2'])
})

test('PowerShell: Start-Process mit einer Liste meldet nur ein Element, das selbst zusammengesetzt ist', () => {
  expect(ps('Start-Process -FilePath $exe -ArgumentList @(\'plugin\', \'test\', "`"$Mod`"") -Wait')).toEqual([])
  expect(ps('Start-Process $exe -ArgumentList "`"$bilder`"", $Breite, $Hoehe -Wait')).toEqual([])
  expect(ps('Start-Process $exe -ArgumentList \'/S\', "/D=$ziel" -Wait')).toEqual(['PS-START!@1'])
})

test('PowerShell: Set-Content, Add-Content, Out-File ohne -Encoding sind ein Hinweis', () => {
  expect(ps("Set-Content -LiteralPath 'a.txt' -Value 'Bäume'")).toEqual(['PS-ENCODING@1'])
  expect(ps("'x' | Out-File 'a.txt'")).toEqual(['PS-ENCODING@1'])
  expect(ps("Add-Content -LiteralPath 'a.txt' -Value 'x'")).toEqual(['PS-ENCODING@1'])
  expect(ps("Set-Content -LiteralPath 'a.txt' -Value 'x' -Encoding UTF8")).toEqual([])
  expect(ps("'x' | Out-File 'a.txt' -Encoding utf8")).toEqual([])
  expect(ps("#Requires -Version 7.2\nSet-Content -LiteralPath 'a.txt' -Value 'x'")).toEqual([])
  expect(ps("$PSDefaultParameterValues['*:Encoding'] = 'utf8'\nSet-Content -LiteralPath 'a.txt' -Value 'x'")).toEqual([])
})

test('Batch: %var% im Klammerblock nach set im selben Block ist rot', () => {
  expect(bat('for %%f in (*.txt) do (\n  set n=%%f\n  echo %n%\n)')).toEqual(['BAT-DELAYED!@3'])
  expect(bat('if exist a.txt (\n  set "ziel=D:\\x"\n  copy a.txt "%ziel%"\n)')).toEqual(['BAT-DELAYED!@3'])
  expect(bat('for %%f in (*.txt) do (\n  set /a zahl+=1\n  echo %zahl%\n)')).toEqual(['BAT-DELAYED!@3'])
  expect(bat('for %%f in (*.txt) do set "liste=%liste% %%f"')).toEqual([])
  expect(bat('for %%f in (*.txt) do (\n  set "liste=%liste% %%f"\n)')).toEqual(['BAT-DELAYED!@2'])
  expect(bat('setlocal EnableDelayedExpansion\nif 1==1 (\n  set n=5\n  echo %n%\n)')).toEqual(['BAT-DELAYED!@4'])
  // still: !var!, Wert vor dem Block, %var% nach dem Block, anderer Name, Kommentar, set im if-Block mit altem Wert im selben Befehl
  expect(bat('setlocal EnableDelayedExpansion\nfor %%f in (*.txt) do (\n  set n=%%f\n  echo !n!\n)')).toEqual([])
  expect(bat('set n=1\nif 1==1 (\n  echo %n%\n)\necho %n%')).toEqual([])
  expect(bat('if 1==1 (\n  set n=5\n)\necho %n%')).toEqual([])
  expect(bat('if 1==1 (\n  set na=5\n  echo %n%\n)')).toEqual([])
  expect(bat('if 1==1 (\n  set n=5\n  rem echo %n%\n  :: echo %n%\n)')).toEqual([])
  expect(bat('if 1==1 (\n  set "pfad=%pfad%;D:\\x"\n)')).toEqual([])
  expect(bat('echo (Hinweis)\nset n=1\necho %n%')).toEqual([])
})

test('Batch: IF ERRORLEVEL n ist ein Hinweis (ausser n = 1), IF %x%== ohne Anführungszeichen rot', () => {
  expect(bat('xcopy a b\nif errorlevel 2 goto fehler')).toEqual(['BAT-ERRORLEVEL@2'])
  expect(bat('if not errorlevel 4 echo gut')).toEqual(['BAT-ERRORLEVEL@1'])
  expect(bat('IF ERRORLEVEL 0 goto ok')).toEqual(['BAT-ERRORLEVEL@1'])
  expect(bat('if errorlevel 1 goto fehler\nif %errorlevel% neq 0 exit /b 1')).toEqual([])
  expect(bat('if %1==start goto los')).toEqual(['BAT-IF!@1'])
  expect(bat('if /i %modus%==test goto t')).toEqual(['BAT-IF!@1'])
  expect(bat('if not %~1 == x echo y')).toEqual(['BAT-IF!@1'])
  expect(bat('if "%1"=="start" goto los')).toEqual([])
  expect(bat('if [%1]==[] goto hilfe')).toEqual([])
  expect(bat('for %%a in (x) do if %%a==x echo y')).toEqual([])
  expect(bat('rem if %1==start goto los')).toEqual([])
  // still: Zahlen von cmd selbst, fest gesetzte Variable; rot: Eingabe mit set /p, nur leer gesetzt
  expect(bat('IF %ERRORLEVEL% == 3010 EXIT /B 0')).toEqual([])
  expect(bat('set omitbad=false\nif %omitbad%==true (msbuild) else (msbuild)')).toEqual([])
  expect(bat('set omitbad=false\nset /p omitbad=Wert:\nif %omitbad%==true echo x')).toEqual(['BAT-IF!@3'])
  expect(bat('set "modus="\nif %modus%==x echo y')).toEqual(['BAT-IF!@2'])
})

test('Batch: andere .bat/.cmd ohne CALL ist rot, mit CALL oder als letzter Befehl still', () => {
  expect(bat('bauen.cmd\nkopieren.cmd\necho fertig')).toEqual(['BAT-CALL!@1', 'BAT-CALL!@2'])
  expect(bat('"%~dp0bauen.bat" Release\necho fertig')).toEqual(['BAT-CALL!@1'])
  expect(bat('if exist x (\n  hilfe.cmd\n)\necho weiter')).toEqual(['BAT-CALL!@2'])
  expect(bat('bauen.cmd & echo fertig')).toEqual(['BAT-CALL!@1'])
  expect(bat('call bauen.cmd\ncall "%~dp0kopieren.cmd"\nstart "" x.bat\ncmd /c y.cmd\necho fertig')).toEqual([])
  expect(bat('echo los\nbauen.cmd')).toEqual([])
  expect(bat('echo los\nbauen.cmd\nexit /b\n:ende')).toEqual([])
  expect(bat('rem bauen.cmd\necho x')).toEqual([])
  expect(bat('echo bauen.cmd\necho x')).toEqual([])
})

test('Batch: in einer Batch-PowerShell-Mischdatei zählt nur der Batch-Teil', () => {
  expect(bat('<# : batch\n@echo off\npowershell -NoProfile -Command "iex ((gc \'%~f0\') -join [char]10)"\nexit /b\n#>\nif (1) {\n  $set = 1\n}\nbauen.cmd\nWrite-Host x')).toEqual([])
})

test('Bash: rm -rf mit ungeprüfter Variable am Pfadanfang ist rot, mit :? oder Prüfung still', () => {
  expect(sh('rm -rf "$ziel/"*\n')).toEqual(['SH-RM!@1'])
  expect(sh('rm -rf "$ziel"\n')).toEqual(['SH-RM!@1'])
  expect(sh('rm -r -f ${build}/out\n')).toEqual(['SH-RM!@1'])
  expect(sh('cd /tmp || exit 1\nrm --recursive "$1/x"\n')).toEqual(['SH-RM!@2'])
  expect(sh('rm -rf "${ziel:?}/"*\n')).toEqual([])
  expect(sh('[ -n "$ziel" ] || exit 1\nrm -rf "$ziel/"*\n')).toEqual([])
  expect(sh('if [ -z "$ziel" ]; then exit 1; fi\nrm -rf "$ziel"\n')).toEqual([])
  expect(sh('ziel=/tmp/bau\nrm -rf "$ziel"\n')).toEqual([])
  expect(sh('V="$S/daten/$K"; rm -rf "$V"\n')).toEqual([])
  expect(sh('V="$(mktemp -d)"\nrm -rf "$V"\n')).toEqual(['SH-RM!@2'])
  expect(sh('V="$A$B"\nrm -rf "$V"\n')).toEqual(['SH-RM!@2'])
  expect(sh('rm -f "$ziel"\n')).toEqual([])
  expect(sh('rm -rf "/tmp/$ziel"\n')).toEqual([])
  expect(sh('# rm -rf "$ziel"\necho "rm -rf $ziel"\ncat <<EOF\nrm -rf "$ziel"\nEOF\n')).toEqual([])
  expect(sh('# Hinweis; rm -rf "$ziel"\necho a # (rm -r $b)\n')).toEqual([])
})

test('Bash: cd ohne || exit ist ein Hinweis, Datei mit CRLF rot', () => {
  expect(sh('cd "$build"\nmake\n')).toEqual(['SH-CD@1'])
  expect(sh('cd "$build" || exit 1\ncd /x && make\nif cd /y; then make; fi\n')).toEqual([])
  expect(sh('set -euo pipefail\ncd "$build"\n')).toEqual([])
  expect(sh('#!/bin/bash -e\ncd "$build"\n')).toEqual([])
  expect(sh('# cd x\necho "cd x"\n')).toEqual([])
  expect(sh('echo a\r\necho b\r\n')).toEqual(['SH-CRLF!@1'])
  expect(sh('echo a\necho b\n')).toEqual([])
  const f = skripteBefunde('echo a\r\n', 'D:\\p\\a.sh')[0]
  expect(f?.text).toContain('LF')
})

test('Skripte: nur .ps1 .psm1 .psd1 .cmd .bat .sh, jede Art mit ihren eigenen Regeln', () => {
  for (const d of ['a.ps1', 'a.psm1', 'a.psd1', 'a.cmd', 'a.bat', 'a.sh', 'A.PS1']) expect(SKRIPTE_DATEI.test(d)).toBe(true)
  for (const d of ['a.py', 'a.txt', 'a.ps1.txt', 'a.cs']) expect(SKRIPTE_DATEI.test(d)).toBe(false)
  expect(art('Copy-Item -Path $a $b', 'D:\\p\\a.py')).toEqual([])
  expect(art('Copy-Item -Path $a $b', 'D:\\p\\a.psm1')).toEqual(['PS-LITERALPATH!@1'])
  expect(art('if %1==x echo y', 'D:\\p\\a.bat')).toEqual(['BAT-IF!@1'])
  expect(art('if %1==x echo y', 'D:\\p\\a.ps1')).toEqual([])
  expect(art('echo a\r\n', 'D:\\p\\a.ps1')).toEqual([])
  setLang('en')
  expect(skripteBefunde('Copy-Item -Path $a $b', 'D:\\p\\a.ps1')[0]?.text).toContain('wildcards')
  setLang('de')
})
