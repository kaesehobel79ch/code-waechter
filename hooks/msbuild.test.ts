import { expect, test } from 'claude-code/testing'
import { setLang } from './i18n'
import { msbuildBefunde } from './msbuild'
import { zusatzBefunde } from './zusatz'

// Erwartungen aus dem Auftrag vom 28.11.2026 ("so Sachen allgemein erkennen, nicht nur projektgebunden") und der Messung mit
// dotnet msbuild: <Liste Include="@(Liste);c.txt" /> macht aus 3 Einträgen 5, ohne Fehler und Warnung.
const art = (text: string, file: string) => msbuildBefunde(text, file).map(f => `${f.code}${f.schwer ? '!' : ''}@${f.line}:${f.col}`)

test('MSBuild: eine Liste, die sich selbst in ihr Include aufnimmt, ist rot - in jeder MSBuild-Datei', () => {
  setLang('de')
  const ziel = '<Project>\n  <Target Name="Zip">\n    <ItemGroup>\n      <ZipDateien Include="@(ZipDateien);neu.txt" />\n    </ItemGroup>\n  </Target>\n</Project>\n'
  for (const datei of ['a.csproj', 'a.vbproj', 'a.fsproj', 'a.vcxproj', 'bau.proj', 'Directory.Build.props', 'Directory.Build.targets']) {
    expect(art(ziel, `D:\\p\\${datei}`)).toEqual(['MSBUILD-SELBSTBEZUG!@4:7'])
  }
  const f = msbuildBefunde(ziel, 'D:\\p\\a.csproj')[0]
  expect(f?.text).toContain('«ZipDateien»')
  expect(f?.text).toContain('vervielfachen')
})

test('MSBuild: Selbstbezug auch mit Umformung, Trennzeichen, anderer Schreibweise, einfachen Anführungszeichen und mehrzeilig', () => {
  expect(art('<Liste Include="@(Liste->\'%(FullPath)\')" />', 'D:\\p\\a.targets')).toEqual(['MSBUILD-SELBSTBEZUG!@1:1'])
  expect(art('<Liste Include="@(Liste, \'|\')" />', 'D:\\p\\a.targets')).toEqual(['MSBUILD-SELBSTBEZUG!@1:1'])
  expect(art('<Liste Include="x.txt;@( liste );y.txt" />', 'D:\\p\\a.targets')).toEqual(['MSBUILD-SELBSTBEZUG!@1:1'])
  expect(art("<Liste Include='@(Liste)' />", 'D:\\p\\a.targets')).toEqual(['MSBUILD-SELBSTBEZUG!@1:1'])
  expect(art('<a/>\n<Liste\n   Condition="\'$(X)\' == \'1\'"\n   Include="@(Liste)" />', 'D:\\p\\a.targets')).toEqual(['MSBUILD-SELBSTBEZUG!@2:1'])
  expect(art('<Liste Include="@(Liste)" KeepDuplicates="true" />', 'D:\\p\\a.targets')).toEqual(['MSBUILD-SELBSTBEZUG!@1:1'])
  expect(art('<Liste Condition="\'$(Zahl)\' > \'1\'" Include="@(Liste)" />', 'D:\\p\\a.targets')).toEqual(['MSBUILD-SELBSTBEZUG!@1:1'])
})

test('MSBuild: ähnliche, richtige Stellen bleiben still', () => {
  // eine andere Liste, Remove, Update, KeepDuplicates="false", ein Kommentar, ein ähnlicher Name, eine Eigenschaft $(Liste)
  expect(art('<Neu Include="@(Alt);x.txt" />', 'D:\\p\\a.csproj')).toEqual([])
  expect(art('<Liste Remove="@(Liste)" />', 'D:\\p\\a.csproj')).toEqual([])
  expect(art('<Liste Update="@(Liste)" Pack="true" />', 'D:\\p\\a.csproj')).toEqual([])
  expect(art('<Liste Include="@(Liste)" KeepDuplicates="false" />', 'D:\\p\\a.csproj')).toEqual([])
  expect(art('<!-- <Liste Include="@(Liste)" /> -->\n<Liste Include="a.txt" />', 'D:\\p\\a.csproj')).toEqual([])
  expect(art('<Liste Include="@(ListeAlt)" />', 'D:\\p\\a.csproj')).toEqual([])
  expect(art('<Liste Include="$(Liste);a.txt" />', 'D:\\p\\a.csproj')).toEqual([])
  expect(art('<Compile Include="**\\*.cs" Exclude="@(Compile)" />', 'D:\\p\\a.csproj')).toEqual([])
})

test('MSBuild: andere Dateien prüft die Regel nicht, beim Schreiben und im /scan läuft sie über zusatzBefunde', () => {
  const ziel = '<Liste Include="@(Liste)" />'
  expect(art(ziel, 'D:\\p\\daten.xml')).toEqual([])
  expect(art(ziel, 'D:\\p\\notiz.txt')).toEqual([])
  expect(zusatzBefunde(ziel, 'D:\\p\\a.csproj').map(f => f.code)).toEqual(['MSBUILD-SELBSTBEZUG'])
  expect(zusatzBefunde(ziel, 'D:\\p\\a.xml').map(f => f.code)).toEqual([])
})
