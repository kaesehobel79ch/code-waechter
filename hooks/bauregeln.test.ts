import { expect, test } from 'claude-code/testing'
import { bauregelnBefunde, BAUREGELN_DATEI } from './bauregeln'
import { setLang } from './i18n'

// Erwartungen aus dem Bauauftrag Welle 1 (28.11.2026) und der Lückenliste Luecken_Bau_Einstellungen.txt (A01, A02, A03, A07, A08, A10)
// samt Doku dort, nicht aus dem Code.
const P = 'D:\\p\\a.csproj'
const art = (text: string, file = P) => bauregelnBefunde(text, file).map(f => `${f.code}${f.schwer ? '!' : ''}@${f.line}`)
const pg = (innen: string) => `<Project Sdk="Microsoft.NET.Sdk">\n  <PropertyGroup>\n    ${innen}\n  </PropertyGroup>\n</Project>\n`
const tg = (innen: string, attr = '') => `<Project Sdk="Microsoft.NET.Sdk">\n  <Target Name="Liefern" AfterTargets="Build"${attr}>\n    ${innen}\n  </Target>\n</Project>\n`

test('Bauregeln: Prüfungen im Projekt abgeschaltet (RunAnalyzers, RunAnalyzersDuringBuild, EnableNETAnalyzers, NuGetAudit = false) sind rot', () => {
  setLang('de')
  expect(art(pg('<RunAnalyzers>false</RunAnalyzers>'))).toEqual(['BAU-ABSCHALTUNG!@3'])
  expect(art(pg('<RunAnalyzersDuringBuild>false</RunAnalyzersDuringBuild>'))).toEqual(['BAU-ABSCHALTUNG!@3'])
  expect(art(pg('<EnableNETAnalyzers> False </EnableNETAnalyzers>'))).toEqual(['BAU-ABSCHALTUNG!@3'])
  expect(art(pg('<NuGetAudit>false</NuGetAudit>'))).toEqual(['BAU-ABSCHALTUNG!@3'])
  expect(art(pg('<runanalyzers>false</runanalyzers>'), 'D:\\p\\Directory.Build.props')).toEqual(['BAU-ABSCHALTUNG!@3'])
  expect(art(pg('<RunAnalyzers Condition="\'$(Configuration)\' == \'Release\'">false</RunAnalyzers>'), 'D:\\p\\Properties\\PublishProfiles\\Ordner.pubxml')).toEqual(['BAU-ABSCHALTUNG!@3'])
  expect(bauregelnBefunde(pg('<NuGetAudit>false</NuGetAudit>'), P)[0]?.text).toContain('Sicherheitslücken')
})

test('Bauregeln: NoWarn mit Sicherheits- oder Fehlerregeln ist rot, als Element und als Attribut', () => {
  expect(art(pg('<NoWarn>$(NoWarn);CA5359</NoWarn>'))).toEqual(['BAU-ABSCHALTUNG!@3'])
  expect(art(pg('<NoWarn>CS0618</NoWarn>'))).toEqual(['BAU-ABSCHALTUNG!@3'])
  expect(art(pg('<NoWarn>1591;618</NoWarn>'))).toEqual(['BAU-ABSCHALTUNG!@3'])
  expect(art(pg('<NoWarn>IDE0051,IDE0052 IDE0060</NoWarn>'))).toEqual(['BAU-ABSCHALTUNG!@3'])
  expect(art(pg('<NoWarn>CA1823;CS0169</NoWarn>'))).toEqual(['BAU-ABSCHALTUNG!@3'])
  expect(art(pg('<NoWarn>CA2300</NoWarn>'))).toEqual(['BAU-ABSCHALTUNG!@3'])
  expect(art(pg('<NoWarn>CA2330;CA3075</NoWarn>'))).toEqual(['BAU-ABSCHALTUNG!@3'])
  expect(art(pg('<NoWarn>NU1903</NoWarn>'))).toEqual(['BAU-ABSCHALTUNG!@3'])
  expect(art('<Project>\n<ItemGroup>\n<PackageReference Include="X" Version="1.0" NoWarn="NU1902" />\n</ItemGroup>\n</Project>')).toEqual(['BAU-ABSCHALTUNG!@3'])
  expect(art('<Project>\n<ItemGroup>\n<PackageReference Include="X" Version="1.0">\n<NoWarn>NU1904</NoWarn>\n</PackageReference>\n</ItemGroup>\n</Project>')).toEqual(['BAU-ABSCHALTUNG!@4'])
  const f = bauregelnBefunde(pg('<NoWarn>$(NoWarn);CA5359;CS1591</NoWarn>'), P)[0]
  expect(f?.text).toContain('CA5359')
  expect(f?.text).not.toContain('CS1591')
})

test('Bauregeln: Abschaltung in .editorconfig und .globalconfig mit severity none oder silent ist rot', () => {
  const E = 'D:\\p\\.editorconfig'
  expect(art('root = true\n[*.cs]\ndotnet_diagnostic.CA5359.severity = none\n', E)).toEqual(['BAU-ABSCHALTUNG!@3'])
  expect(art('[*.cs]\ndotnet_diagnostic.IDE0051.severity = silent\n', E)).toEqual(['BAU-ABSCHALTUNG!@2'])
  expect(art('[*.cs]\r\ndotnet_diagnostic.cs0618.severity=none\r\n', E)).toEqual(['BAU-ABSCHALTUNG!@2'])
  expect(art('[*.cs]\n  dotnet_diagnostic.CA2326.severity = none ; alt\n', E)).toEqual(['BAU-ABSCHALTUNG!@2'])
  expect(art('is_global = true\ndotnet_diagnostic.CA3001.severity = none\n', 'D:\\p\\.globalconfig')).toEqual(['BAU-ABSCHALTUNG!@2'])
  expect(art('is_global = true\ndotnet_diagnostic.CA1823.severity = none\n', 'D:\\p\\regeln.globalconfig')).toEqual(['BAU-ABSCHALTUNG!@2'])
  expect(art('[*.cs]\ndotnet_analyzer_diagnostic.category-Security.severity = none\n', E)).toEqual(['BAU-ABSCHALTUNG!@2'])
  expect(art('[*.cs]\ndotnet_analyzer_diagnostic.severity = silent\n', E)).toEqual(['BAU-ABSCHALTUNG!@2'])
})

test('Bauregeln: ähnliche, richtige Einstellungen bleiben still', () => {
  const E = 'D:\\p\\.editorconfig'
  // TreatWarningsAsErrors bleibt erlaubt (Vorgabe), true-Werte, andere Regeln, CA5394/CA5400 (zählt der Wächter nicht), Kommentare
  expect(art(pg('<TreatWarningsAsErrors>false</TreatWarningsAsErrors>'))).toEqual([])
  expect(art(pg('<RunAnalyzers>true</RunAnalyzers>'))).toEqual([])
  expect(art(pg('<EnableNETAnalyzers>true</EnableNETAnalyzers>'))).toEqual([])
  expect(art(pg('<NuGetAudit>true</NuGetAudit>'))).toEqual([])
  expect(art(pg('<NoWarn>$(NoWarn);CS1591;CA2007;WPF0001;CS2008</NoWarn>'))).toEqual([])
  expect(art(pg('<NoWarn>CA5394;CA5400;CA2331;CA1822</NoWarn>'))).toEqual([])
  expect(art(pg('<NoWarn>42016</NoWarn>'), 'D:\\p\\a.vbproj')).toEqual([])
  expect(art(pg('<!-- <NoWarn>CA5359</NoWarn> <RunAnalyzers>false</RunAnalyzers> -->'))).toEqual([])
  expect(art(pg('<Notiz>RunAnalyzers false, NoWarn CA5359</Notiz>'))).toEqual([])
  expect(art('[*.cs]\ndotnet_diagnostic.CA5359.severity = error\ndotnet_diagnostic.CA5359.severity = warning\n', E)).toEqual([])
  expect(art('[*.cs]\ndotnet_diagnostic.CA5359.severity = suggestion\ndotnet_diagnostic.CA2007.severity = none\n', E)).toEqual([])
  expect(art('[*.cs]\n# dotnet_diagnostic.CA5359.severity = none\n; dotnet_diagnostic.IDE0051.severity = none\n', E)).toEqual([])
  expect(art('[*.cs]\ndotnet_analyzer_diagnostic.category-Style.severity = none\ndotnet_analyzer_diagnostic.severity = warning\n', E)).toEqual([])
})

test('Bauregeln: WriteLinesToFile ohne Overwrite="true" ist rot, ausdrücklich anderer Wert ein Hinweis', () => {
  expect(art(tg('<WriteLinesToFile File="$(OutDir)liste.txt" Lines="@(Dateien)" />'))).toEqual(['BAU-ANHAENGEN!@3'])
  expect(art(tg('<writelinestofile Lines="@(Dateien)"\n      File="liste.txt" />'), 'D:\\p\\bau.targets')).toEqual(['BAU-ANHAENGEN!@3'])
  expect(art(tg('<WriteLinesToFile File="log.txt" Lines="x" Overwrite="false" />'))).toEqual(['BAU-ANHAENGEN@3'])
  expect(bauregelnBefunde(tg('<WriteLinesToFile File="liste.txt" Lines="x" />'), P)[0]?.text).toContain('«liste.txt»')
})

test('Bauregeln: WriteLinesToFile still mit Overwrite="true" oder wenn dieselbe Datei im selben Target vorher gelöscht wird', () => {
  expect(art(tg('<WriteLinesToFile File="liste.txt" Lines="x" Overwrite="true" />'))).toEqual([])
  expect(art(tg('<WriteLinesToFile File="liste.txt" Lines="x" Overwrite=" True " />'))).toEqual([])
  expect(art(tg('<Delete Files="$(OutDir)liste.txt" />\n    <WriteLinesToFile File="$(OutDir)liste.txt" Lines="x" />'))).toEqual([])
  // gelöscht NACH dem Schreiben, eine andere Datei oder in einem anderen Target zählt nicht
  expect(art(tg('<WriteLinesToFile File="liste.txt" Lines="x" />\n    <Delete Files="liste.txt" />'))).toEqual(['BAU-ANHAENGEN!@3'])
  expect(art(tg('<Delete Files="andere.txt" />\n    <WriteLinesToFile File="liste.txt" Lines="x" />'))).toEqual(['BAU-ANHAENGEN!@4'])
  expect(art('<Project>\n<Target Name="A"><Delete Files="liste.txt" /></Target>\n<Target Name="B"><WriteLinesToFile File="liste.txt" Lines="x" /></Target>\n</Project>')).toEqual(['BAU-ANHAENGEN!@3'])
  expect(art(tg('<!-- <WriteLinesToFile File="liste.txt" Lines="x" /> -->'))).toEqual([])
})

test('Bauregeln: Delete, RemoveDir, Copy mit $(Eigenschaft)\\ am Pfadanfang ohne Prüfung auf nicht leer sind rot', () => {
  expect(art(tg('<RemoveDir Directories="$(Ablage)\\" />'))).toEqual(['BAU-LEERPFAD!@3'])
  expect(art(tg('<Delete Files="$(Ziel)\\Mod.dll" />'))).toEqual(['BAU-LEERPFAD!@3'])
  expect(art(tg('<Copy SourceFiles="@(X)" DestinationFolder="$(Ausgabe)/Mods" />'))).toEqual(['BAU-LEERPFAD!@3'])
  expect(art(tg('<RemoveDir Directories="obj\\x;$( Ablage )\\alt" />'))).toEqual(['BAU-LEERPFAD!@3'])
  // eine Prüfung auf eine ANDERE Eigenschaft hilft nicht; == '' ist keine Prüfung auf nicht leer
  expect(art(tg('<RemoveDir Directories="$(Ablage)\\" Condition="\'$(Anderes)\' != \'\'" />'))).toEqual(['BAU-LEERPFAD!@3'])
  expect(art(tg('<RemoveDir Directories="$(Ablage)\\" Condition="\'$(Ablage)\' == \'\'" />'))).toEqual(['BAU-LEERPFAD!@3'])
  // nur bedingt gesetzt (z. B. nur in Release) ist nicht sicher; leer gesetzt auch nicht
  expect(art(`<Project>\n<PropertyGroup Condition="'$(Configuration)'=='Release'"><Ablage>D:\\Ablage</Ablage></PropertyGroup>\n<Target Name="A"><RemoveDir Directories="$(Ablage)\\x" /></Target>\n</Project>`)).toEqual(['BAU-LEERPFAD!@3'])
  expect(art('<Project>\n<PropertyGroup><Ablage></Ablage></PropertyGroup>\n<Target Name="A"><RemoveDir Directories="$(Ablage)\\x" /></Target>\n</Project>')).toEqual(['BAU-LEERPFAD!@3'])
  // in einer .proj ohne Sdk und ohne Import setzt niemand OutDir
  expect(art('<Project>\n<Target Name="A"><RemoveDir Directories="$(OutDir)\\x" /></Target>\n</Project>', 'D:\\p\\bau.proj')).toEqual(['BAU-LEERPFAD!@2'])
  expect(bauregelnBefunde(tg('<RemoveDir Directories="$(Ablage)\\" />'), P)[0]?.text).toContain("'$(Ablage)' != ''")
})

test('Bauregeln: Leerpfad still mit Prüfung, immer gesetzten oder in der Datei sicher gesetzten Eigenschaften', () => {
  expect(art(tg('<RemoveDir Directories="$(Ablage)\\" Condition="\'$(Ablage)\' != \'\'" />'))).toEqual([])
  expect(art(tg('<RemoveDir Directories="$(Ablage)\\" />', ' Condition="\'$(Ablage)\'!=\'\' and \'$(OS)\'==\'Windows_NT\'"'))).toEqual([])
  expect(art(tg('<Delete Files="$(Ziel)\\Mod.dll" Condition="Exists(\'$(Ziel)\\Mod.dll\')" />'))).toEqual([])
  expect(art(tg('<Copy SourceFiles="@(X)" DestinationFolder="$(Ausgabe)\\Mods" Condition="HasTrailingSlash(\'$(Ausgabe)\')" />'))).toEqual([])
  expect(art(tg('<RemoveDir Directories="$(MSBuildProjectDirectory)\\obj\\x;$(MSBuildThisFileDirectory)\\y" />'))).toEqual([])
  expect(art(tg('<Copy SourceFiles="@(X)" DestinationFolder="$(OutDir)\\Mods" />\n    <Delete Files="$(PublishDir)\\a.pdb;$(ProjectDir)\\b.tmp" />'))).toEqual([])
  expect(art('<Project>\n<PropertyGroup><Bau>$(MSBuildProjectDirectory)\\obj\\bau</Bau><Ablage>D:\\Ablage</Ablage><Tief>$(Bau)\\tief</Tief></PropertyGroup>\n<Target Name="A"><RemoveDir Directories="$(Bau)\\x;$(Ablage)\\y;$(Tief)\\z" /></Target>\n</Project>', 'D:\\p\\bau.proj')).toEqual([])
  expect(art(`<Project>\n<PropertyGroup><Ablage Condition="'$(Ablage)' == ''">D:\\Ablage</Ablage></PropertyGroup>\n<Target Name="A"><RemoveDir Directories="$(Ablage)\\x" /></Target>\n</Project>`)).toEqual([])
  // im Target selbst gesetzt, auch wenn das Target eine Bedingung hat
  expect(art(tg('<PropertyGroup><Bau>$(MSBuildProjectDirectory)\\obj\\x</Bau></PropertyGroup>\n    <RemoveDir Directories="$(Bau)\\alt" />', ' Condition="\'$(Configuration)\' == \'Release\'"'))).toEqual([])
  // ohne \ dahinter, als Liste, ausserhalb eines Targets, im Kommentar
  expect(art(tg('<RemoveDir Directories="$(Ablage)" />\n    <Delete Files="@(Alt)" />\n    <Copy SourceFiles="$(Ablage)\\a" DestinationFolder="obj\\x" />'))).toEqual([])
  expect(art(tg('<!-- <RemoveDir Directories="$(Ablage)\\" /> -->'))).toEqual([])
})

test('Bauregeln: verschluckte Fehler (IgnoreExitCode, ContinueOnError) an Exec, Copy, Delete sind ein Hinweis', () => {
  expect(art(tg('<Exec Command="kopieren.cmd" IgnoreExitCode="true" />'))).toEqual(['BAU-FEHLER-AUS@3'])
  expect(art(tg('<Copy SourceFiles="a" DestinationFolder="obj" ContinueOnError="true" />'))).toEqual(['BAU-FEHLER-AUS@3'])
  expect(art(tg('<Delete Files="a.tmp" ContinueOnError="WarnAndContinue" />'))).toEqual(['BAU-FEHLER-AUS@3'])
  expect(art(tg('<Exec Command="x.cmd" ContinueOnError="ErrorAndContinue" />'))).toEqual(['BAU-FEHLER-AUS@3'])
  // ExitCode ausgegeben, aber nie ausgewertet: weiter ein Hinweis
  expect(art(tg('<Exec Command="x.cmd" IgnoreExitCode="true">\n      <Output TaskParameter="ExitCode" PropertyName="Code" />\n    </Exec>'))).toEqual(['BAU-FEHLER-AUS@3'])
  expect(bauregelnBefunde(tg('<Exec Command="x.cmd" IgnoreExitCode="true" />'), P)[0]?.schwer).toBe(false)
})

test('Bauregeln: verschluckte Fehler still mit Begründung direkt darüber, ausgewertetem ExitCode oder harmlosen Werten', () => {
  expect(art(tg('<!-- Aufräumen darf scheitern: Dateien können gesperrt sein. -->\n    <Exec Command="aufraeumen.cmd" IgnoreExitCode="true" />'))).toEqual([])
  expect(art(tg('<Exec Command="x.cmd" IgnoreExitCode="true">\n      <Output TaskParameter="ExitCode" PropertyName="Code" />\n    </Exec>\n    <Error Condition="\'$(Code)\' != \'0\'" Text="x.cmd scheiterte" />'))).toEqual([])
  expect(art(tg('<Exec Command="x.cmd" IgnoreExitCode="false" ContinueOnError="false" />\n    <Copy SourceFiles="a" DestinationFolder="obj" ContinueOnError="ErrorAndStop" />'))).toEqual([])
  expect(art(tg('<Message Text="x" ContinueOnError="true" />'))).toEqual([])
})

test('Bauregeln: Exec mit Pfad-Eigenschaft ohne Anführungszeichen ist ein Hinweis', () => {
  expect(art(tg('<Exec Command="copy $(OutDir)$(TargetFileName) D:\\Mods" />'))).toEqual(['BAU-EXEC-PFAD@3'])
  expect(art(tg('<Exec Command="xcopy &quot;$(TargetPath)&quot; $(SpielModPath)\\Mods" />'))).toEqual(['BAU-EXEC-PFAD@3'])
  expect(art(tg('<Exec Command="cd /d $(MSBuildProjectDirectory) &amp;&amp; bau.cmd" />'))).toEqual(['BAU-EXEC-PFAD@3'])
  const f = bauregelnBefunde(tg('<Exec Command="copy $(OutDir)a.dll $(ZielDir)" />'), P)[0]
  expect(f?.text).toContain('$(OutDir)')
  expect(f?.text).toContain('$(ZielDir)')
})

test('Bauregeln: Exec still mit &quot; bzw. " um den Pfad und bei Eigenschaften ohne Pfad', () => {
  expect(art(tg('<Exec Command="copy &quot;$(OutDir)$(TargetFileName)&quot; &quot;D:\\Mods&quot;" />'))).toEqual([])
  expect(art(tg('<Exec Command=\'copy "$(TargetPath)" "$(ZielDir)\\x"\' />'))).toEqual([])
  expect(art(tg('<Exec Command="echo $(Configuration) $(Version) $(TargetFileName)" />'))).toEqual([])
  expect(art(tg('<!-- <Exec Command="copy $(OutDir)a.dll x" /> -->'))).toEqual([])
})

test('Bauregeln: AfterTargets/BeforeTargets auf ein unbekanntes Ziel ist ein Hinweis, mit Vorschlag bei Tippfehler', () => {
  expect(art('<Project>\n  <Target Name="ModKopieren" AfterTargets="Bulid" />\n</Project>')).toEqual(['BAU-ZIEL-UNBEKANNT@2'])
  expect(art('<Project>\n  <Target Name="A" BeforeTargets="Build;NachDemBau" />\n</Project>')).toEqual(['BAU-ZIEL-UNBEKANNT@2'])
  expect(art('<Project>\n  <Target Name="A" AfterTargets="Publsh" BeforeTargets="CoreCompil" />\n</Project>', 'D:\\p\\x.targets')).toEqual(['BAU-ZIEL-UNBEKANNT@2', 'BAU-ZIEL-UNBEKANNT@2'])
  const f = bauregelnBefunde('<Project>\n  <Target Name="ModKopieren" AfterTargets="Bulid" />\n</Project>', P)[0]
  expect(f?.text).toContain('«Build»')
})

test('Bauregeln: Standardziele, in der Datei definierte Ziele und Eigenschaften als Ziel bleiben still', () => {
  expect(art('<Project>\n  <Target Name="A" AfterTargets="Build;Publish;PrepareForBuild;PrepareForPublish;CoreCompile;PostBuildEvent" />\n</Project>')).toEqual([])
  expect(art('<Project>\n  <Target Name="a" BeforeTargets="ComputeFilesToPublish;Restore;Pack;BEFOREBUILD" />\n</Project>')).toEqual([])
  expect(art('<Project>\n  <Target Name="SetupBauen" AfterTargets="Publish" />\n  <Target Name="SetupPruefen" AfterTargets="setupbauen" />\n</Project>')).toEqual([])
  expect(art('<Project>\n  <Target Name="A" AfterTargets="$(EigeneZiele);@(Ziele)" />\n</Project>')).toEqual([])
  expect(art('<Project>\n  <!-- <Target Name="A" AfterTargets="Bulid" /> -->\n</Project>')).toEqual([])
})

test('Bauregeln: Dateiarten - MSBuild samt .pubxml, .editorconfig und .globalconfig; andere Dateien prüft die Regel nicht', () => {
  const ms = tg('<RemoveDir Directories="$(Ablage)\\" />')
  for (const d of ['a.csproj', 'a.vbproj', 'a.fsproj', 'a.vcxproj', 'bau.proj', 'Directory.Build.props', 'Directory.Build.targets', 'Ordner.pubxml']) {
    expect(art(ms, `D:\\p\\${d}`)).toEqual(['BAU-LEERPFAD!@3'])
  }
  const ec = '[*.cs]\ndotnet_diagnostic.CA5359.severity = none\n'
  for (const d of ['.editorconfig', '.globalconfig', 'sicher.globalconfig']) expect(art(ec, `D:\\p\\${d}`)).toEqual(['BAU-ABSCHALTUNG!@2'])
  expect(art(ms, 'D:\\p\\daten.xml')).toEqual([])
  expect(art(ms, 'D:\\p\\notiz.txt')).toEqual([])
  expect(art(ec, 'D:\\p\\a.cs')).toEqual([])
  expect(art(ec, 'D:\\p\\a.csproj')).toEqual([])
  for (const d of ['a.csproj', 'a.pubxml', '.editorconfig', 'x.globalconfig', 'b.targets']) expect(BAUREGELN_DATEI.test(`D:\\p\\${d}`)).toBe(true)
  for (const d of ['a.xml', 'a.json', 'a.cs']) expect(BAUREGELN_DATEI.test(`D:\\p\\${d}`)).toBe(false)
})
