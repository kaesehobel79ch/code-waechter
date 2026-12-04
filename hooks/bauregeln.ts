// Fehler in Bau- und Einstellungsdateien, die der Bau selbst nie oder nur still meldet (Bauauftrag Welle 1, 28.11.2026:
// "Der Codewächter muss alle bekannten Arten von Programmierfehlern erkennen. Nicht erst, wenn sie passieren."). Gilt allgemein für
// jede MSBuild-Datei (.csproj .vbproj .fsproj .vcxproj .proj .props .targets .pubxml) und jede .editorconfig/.globalconfig.
// Lückenliste mit Quellen: Luecken_Bau_Einstellungen.txt (A01, A02, A03, A07, A08, A09, A10).
//
//   BAU-ABSCHALTUNG    Fehler   Prüfungen im Projekt abgeschaltet (Test-Tampering über den Bau, A01):
//                               <RunAnalyzers>, <RunAnalyzersDuringBuild>, <EnableNETAnalyzers>, <NuGetAudit> mit false
//                               (learn.microsoft.com/visualstudio/code-quality/disable-code-analysis,
//                               learn.microsoft.com/dotnet/core/project-sdk/msbuild-props#enablenetanalyzers,
//                               learn.microsoft.com/nuget/reference/errors-and-warnings/nu1901-nu1904);
//                               NoWarn (Element oder Attribut) mit einer Regel aus ROTE_REGEL oder NU1901-NU1904;
//                               .editorconfig/.globalconfig: dotnet_diagnostic.<ID>.severity = none|silent für eine Regel aus
//                               ROTE_REGEL, dotnet_analyzer_diagnostic.category-Security.severity bzw. dotnet_analyzer_diagnostic.severity
//                               = none|silent (schaltet dieselben Regeln über die Gruppe bzw. alle Analyseregeln ab).
//                               Still bleibt TreatWarningsAsErrors (auch false) - Vorgabe des Auftrags.
//   BAU-ANHAENGEN      Fehler   WriteLinesToFile ohne Overwrite: hängt bei jedem Bau an, die Einträge vervielfachen sich (A02, BuildCheck
//                               BC0303, github.com/dotnet/msbuild/blob/main/documentation/specs/BuildCheck/Codes.md).
//                      Hinweis  Overwrite ausdrücklich mit einem anderen Wert als true (bewusstes Anhängen, z. B. ein Protokoll).
//                               Still: Overwrite="true", oder dieselbe Datei wird im selben Target vorher mit Delete gelöscht.
//   BAU-LEERPFAD       Fehler   Delete Files, RemoveDir Directories, Copy DestinationFolder, deren Pfad mit $(Eigenschaft)\ beginnt, ohne
//                               Condition (an der Aufgabe oder darüber), die die Eigenschaft auf nicht leer prüft: eine nicht gesetzte
//                               Eigenschaft wird still zu leerem Text, aus "$(Ablage)\" wird "\" = Laufwerkswurzel (A03,
//                               learn.microsoft.com/visualstudio/msbuild/msbuild-conditions). Ausgenommen: Eigenschaften, die MSBuild
//                               selbst (MSBuildProjectDirectory & Co.) oder Microsoft.Common.CurrentVersion.targets immer setzt
//                               (IMMER_GESETZT, nachgelesen im SDK 11.0.100), und Eigenschaften, die dieselbe Datei sicher setzt.
//   BAU-FEHLER-AUS     Hinweis  Exec mit IgnoreExitCode="true"; Exec, Copy, Delete mit ContinueOnError true/WarnAndContinue/ErrorAndContinue:
//                               ein Fehler der Aufgabe wird verschluckt (A07, learn.microsoft.com/visualstudio/msbuild/exec-task,
//                               .../how-to-ignore-errors-in-tasks). Still mit Begründungs-Kommentar direkt darüber; IgnoreExitCode
//                               still, wenn der ExitCode über <Output> in eine Eigenschaft geht, die ein <Error> im selben Target prüft.
//   BAU-EXEC-PFAD      Hinweis  Exec-Command mit $(…Dir), $(…Path), $(…Directory) ohne Anführungszeichen davor: Exec läuft über cmd.exe,
//                               ein Leerzeichen im Pfad (D:\Mein Ordner) zerreisst den Befehl (A08).
//   BAU-ZIEL-UNBEKANNT Hinweis  AfterTargets/BeforeTargets auf einen Namen, der weder in der Datei definiert noch ein bekanntes Standardziel
//                               ist: der eigene Schritt läuft dann still nie ("run before or after the specified targets, if they run",
//                               learn.microsoft.com/visualstudio/msbuild/target-build-order; A10). Liste STANDARD_ZIELE siehe dort.
//
// Nicht eingebaut (A09, Include mit ** nimmt eigene Ausgabe mit): nicht sicher aus einer Datei erkennbar. PublishDir steht meist in
// der .pubxml oder kommt als Vorgabe aus dem SDK (bin\...\publish\), OutDir ebenso; ob ein **-Include den Ordner trifft, hängt an
// Dateien, die die Regel nicht sieht. Ein Einzeldatei-Muster müsste raten.
//
// XML-Kommentare zählen nie (bei MSBuild), Kommentarzeilen (# ;) zählen nie (bei .editorconfig/.globalconfig). Namen von Elementen,
// Eigenschaften und Zielen vergleicht die Regel ohne Gross-/Kleinschreibung wie MSBuild.

import { t } from './i18n'
import { MSBUILD_DATEI } from './msbuild'
import type { SFund } from './sicherheit'

const PUBXML = /\.pubxml$/i
const EINSTELLUNG = /(?:^|[\\/])[^\\/]*\.(?:editorconfig|globalconfig)$/i
export const BAUREGELN_DATEI = /\.(?:csproj|vbproj|fsproj|vcxproj|proj|props|targets|pubxml|editorconfig|globalconfig)$/i

// Regeln, deren Abschalten rot ist (Vorgabe des Auftrags): Sicherheitsregeln CA2300-CA2330, CA3xxx, CA5xxx, dazu IDE0051, IDE0052,
// IDE0060, CA1823, CS0169, CS0618 (CLAUDE.md, KI-Fehlerarten 5 und 12). Ohne CA5394 und CA5400: die zählt der Wächter gar nicht
// (register.tsx, CS_HINT: Random ist in Spielen kein Sicherheitsfehler, die Sperrlisten-Abfrage scheitert ohne Netz).
const ROTE_REGEL = /^(?:CA23(?:[0-2]\d|30)|CA3\d{3}|CA5(?!394|400)\d{3}|IDE005[12]|IDE0060|CA1823|CS0169|CS0618)$/
// NuGet-Prüfung auf bekannte Sicherheitslücken (learn.microsoft.com/nuget/reference/errors-and-warnings/nu1901-nu1904).
const AUDIT_REGEL = /^NU190[1-4]$/
const ANALYSE_AUS = new Set(['runanalyzers', 'runanalyzersduringbuild', 'enablenetanalyzers', 'nugetaudit'])

// Immer gesetzt. MSBuild selbst (reservierte Eigenschaften, learn.microsoft.com/visualstudio/msbuild/msbuild-reserved-and-well-known-properties)
// und Microsoft.Common.CurrentVersion.targets bzw. Microsoft.Common.props (SDK 11.0.100, gelesen 28.11.2026: BaseOutputPath,
// OutputPath, IntermediateOutputPath, OutDir, TargetDir, TargetPath, ProjectDir, ProjectPath, PublishDir, SolutionDir je mit
// Vorgabe, wenn leer). Die zweite Gruppe nur, wenn die Datei zu einem Projekt mit diesen Zielen gehört (nicht in einer .proj ohne Sdk/Import).
const ENGINE_GESETZT = new Set(['msbuildprojectdirectory', 'msbuildprojectfullpath', 'msbuildthisfiledirectory', 'msbuildthisfilefullpath',
  'msbuildstartupdirectory', 'msbuildbinpath', 'msbuildtoolspath', 'msbuildextensionspath', 'msbuildprogramfiles32'])
const COMMON_GESETZT = new Set(['baseoutputpath', 'baseintermediateoutputpath', 'outputpath', 'intermediateoutputpath', 'outdir', 'targetdir',
  'targetpath', 'projectdir', 'projectpath', 'publishdir', 'solutiondir'])

// Standardziele. Quelle: learn.microsoft.com/visualstudio/msbuild/msbuild-targets ("default public targets ... from
// Microsoft.Common.CurrentVersion.Targets"; dazu der Verweis auf Microsoft.NET.Publish.targets). Die Namen ohne _ aus genau diesen
// Dateien des SDK 11.0.100 (gelesen 28.11.2026), dazu CoreCompile (Roslyn\Microsoft.CSharp.Core.targets), Restore (NuGet.targets),
// Pack und GenerateNuspec (NuGet.Build.Tasks.Pack.targets).
const STANDARD_ZIELE = new Map(`InitializeSourceControlInformation Build BeforeBuild AfterBuild CoreBuild Rebuild BeforeRebuild AfterRebuild
BuildGenerateSources BuildGenerateSourcesTraverse BuildCompile BuildCompileTraverse BuildLink BuildLinkTraverse CopyRunEnvironmentFiles Run
BuildOnlySettings PrepareForBuild GetFrameworkPaths GetReferenceAssemblyPaths GetTargetFrameworkMoniker GetTargetFrameworkMonikerDisplayName
GetTargetFrameworkDirectories AssignLinkMetadata PreBuildEvent UnmanagedUnregistration GetTargetFrameworkVersion ResolveReferences
BeforeResolveReferences AfterResolveReferences IgnoreJavaScriptOutputAssembly AssignProjectConfiguration GetTargetFrameworks
GetTargetFrameworksWithPlatformForSingleTargetFramework GetTargetFrameworkProperties PrepareProjectReferences ResolveProjectReferences
ResolveProjectReferencesDesignTime ExpandSDKReferencesDesignTime GetTargetPath GetTargetPathWithTargetPlatformMoniker GetNativeManifest
ResolveNativeReferences ResolveAssemblyReferences FindReferenceAssembliesForReferences GenerateBindingRedirects
GenerateBindingRedirectsUpdateAppConfig GetInstalledSDKLocations ResolveSDKReferences ResolveSDKReferencesDesignTime
FindInvalidProjectReferences GetReferenceTargetPlatformMonikers ExpandSDKReferences ExportWindowsMDFile ResolveAssemblyReferencesDesignTime
DesignTimeResolveAssemblyReferences ResolveComReferences ResolveComReferencesDesignTime ResolveFrameworkReferences PrepareResources
PrepareResourceNames AssignTargetPaths GetItemTargetPaths SplitResourcesByCulture CreateCustomManifestResourceNames ResGen BeforeResGen
AfterResGen CoreResGen CompileLicxFiles ResolveKeySource Compile GenerateTargetFrameworkMonikerAttribute GenerateAdditionalSources
BeforeCompile AfterCompile GenerateSerializationAssemblies CreateSatelliteAssemblies GenerateSatelliteAssemblies
ComputeIntermediateSatelliteAssemblies SetWin32ManifestProperties GenerateManifests GenerateApplicationManifest GenerateDeploymentManifest
PrepareForRun CopyFilesToOutputDirectory GetCopyToOutputDirectoryItems GetCopyToPublishDirectoryItems UnmanagedRegistration IncrementalClean
Clean BeforeClean AfterClean CleanReferencedProjects CoreClean CleanPublishFolder PostBuildEvent Publish SetGenerateManifests PublishOnly
BeforePublish AfterPublish PublishBuild AllProjectOutputGroups BuiltProjectOutputGroup DebugSymbolsProjectOutputGroup
DocumentationProjectOutputGroup SatelliteDllsProjectOutputGroup SourceFilesProjectOutputGroup GetCompile ContentFilesProjectOutputGroup
SGenFilesOutputGroup GetResolvedSDKReferences CollectReferencedNuGetPackages GenerateSupportedTargetFrameworkAlias PriFilesOutputGroup
SDKRedistOutputGroup AllProjectOutputGroupsDependencies BuiltProjectOutputGroupDependencies DebugSymbolsProjectOutputGroupDependencies
SatelliteDllsProjectOutputGroupDependencies DocumentationProjectOutputGroupDependencies SGenFilesOutputGroupDependencies
ReferenceCopyLocalPathsOutputGroup DesignerRuntimeImplementationProjectOutputGroup GetPotentialEditorConfigFiles CleanAppxPackage
GetPackagingOutputs
PrepareForPublish ComputeAndCopyFilesToPublishDirectory CopyFilesToPublishDirectory ResolveReadyToRunCompilers ComputeFilesToPublish ILLink
NativeCompile ComputeResolvedFilesToPublishList DefaultCopyToPublishDirectoryMetadata PrepareForBundle GenerateSingleFileBundle
GeneratePublishDependencyFile ComputeEmbeddedApphostPaths ComputeFilesCopiedToPublishDir PublishItemsOutputGroup RunResolvePublishAssemblies
CoreCompile Restore Pack GenerateNuspec`.split(/\s+/).filter(Boolean).map((n): [string, string] => [n.toLowerCase(), n]))

type Knoten = { name: string; attr: string; start: number; innen: number; ende: number; eltern?: Knoten; kinder: Knoten[] }

// Kommentare durch Leerzeichen ersetzen, Zeilenumbrüche bleiben: Stellen und Zeilen stimmen weiter.
function ohneKommentare(text: string): string {
  return text.replace(/<!--[\s\S]*?(?:-->|$)/g, k => k.replace(/[^\n]/g, ' '))
}

function entschluesseln(s: string): string {
  return s
    .replace(/&#x([0-9a-f]+);/gi, (_, h: string) => String.fromCharCode(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d: string) => String.fromCharCode(parseInt(d, 10)))
    .replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&')
}

// Ein Element mit seinen Attributen; ein Wert in Anführungszeichen darf > enthalten. Baut einen einfachen Baum (MSBuild-Dateien sind
// wohlgeformtes XML; ein schliessendes Element ohne passendes offenes wird übergangen).
const TAG = /<(\/?)([A-Za-z_][\w.:-]*)((?:[^<>"']|"[^"]*"|'[^']*')*?)(\/?)>/g
function baum(code: string): Knoten[] {
  const alle: Knoten[] = []
  const stapel: Knoten[] = []
  for (const m of code.matchAll(TAG)) {
    const at = m.index ?? 0
    const name = m[2] ?? ''
    if (m[1] === '/') {
      const i = stapel.map(k => k.name.toLowerCase()).lastIndexOf(name.toLowerCase())
      if (i < 0) continue
      const k = stapel[i]
      if (k) k.ende = at
      stapel.length = i
      continue
    }
    const eltern = stapel[stapel.length - 1]
    const k: Knoten = { name, attr: m[3] ?? '', start: at, innen: at + m[0].length, ende: at + m[0].length, eltern, kinder: [] }
    eltern?.kinder.push(k)
    alle.push(k)
    if (m[4] !== '/') stapel.push(k)
  }
  return alle
}

function attribut(k: Knoten, name: string): string | undefined {
  const m = new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'i').exec(k.attr)
  return m ? entschluesseln(m[1] ?? m[2] ?? '') : undefined
}

const inhalt = (code: string, k: Knoten): string => (k.ende > k.innen ? entschluesseln(code.slice(k.innen, k.ende)) : '')
const ist = (k: Knoten | undefined, name: string): boolean => (k?.name ?? '').toLowerCase() === name.toLowerCase()
const vorfahr = (k: Knoten, name: string): Knoten | undefined => {
  for (let e = k.eltern; e; e = e.eltern) if (ist(e, name)) return e
  return undefined
}
const bedingungen = (k: Knoten): string => {
  const teile: string[] = []
  for (let e: Knoten | undefined = k; e; e = e.eltern) teile.push(attribut(e, 'Condition') ?? '')
  return teile.join('\n')
}
const esc = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

function fund(code: string, at: number, kennung: string, schwer: boolean, text: string): SFund {
  return { line: code.slice(0, at).split('\n').length, col: at - code.lastIndexOf('\n', at - 1), code: kennung, schwer, scanner: t('Muster', 'pattern'), text }
}

// Levenshtein-Abstand, für den Vorschlag bei einem Tippfehler im Zielnamen (Vorschlag in der Schreibweise der Liste bzw. Datei).
function abstand(a: string, b: string): number {
  const d = Array.from({ length: b.length + 1 }, (_, j) => j)
  for (let i = 1; i <= a.length; i++) {
    let vor = d[0] ?? 0
    d[0] = i
    for (let j = 1; j <= b.length; j++) {
      const alt = d[j] ?? 0
      d[j] = Math.min(alt + 1, (d[j - 1] ?? 0) + 1, vor + (a[i - 1] === b[j - 1] ? 0 : 1))
      vor = alt
    }
  }
  return d[b.length] ?? 0
}

function regelId(roh: string, vb: boolean): string {
  const s = roh.trim().toUpperCase()
  // C# nimmt in NoWarn auch die Nummer ohne CS (618 = CS0618); VB-Nummern sind andere Regeln (BC).
  return /^\d+$/.test(s) && !vb ? `CS${s.padStart(4, '0')}` : s
}

// ---- MSBuild
function msbuild(text: string, file: string): SFund[] {
  const code = ohneKommentare(text)
  const knoten = baum(code)
  const funde: SFund[] = []
  const vb = /\.vbproj$/i.test(file)
  const projekt = knoten.find(k => ist(k, 'Project'))
  const mitCommon = !/\.proj$/i.test(file) || (projekt !== undefined && attribut(projekt, 'Sdk') !== undefined) ||
    knoten.some(k => ist(k, 'Sdk') || (ist(k, 'Import') && /Microsoft\.|Sdk/i.test(attribut(k, 'Project') ?? '')))
  const definierteZiele = new Map(knoten.filter(k => ist(k, 'Target')).map(k => (attribut(k, 'Name') ?? '').trim()).map((z): [string, string] => [z.toLowerCase(), z]))

  // Sicher gesetzt in dieser Datei: in einer PropertyGroup ohne Bedingung (oder nur "wenn leer") mit einem Wert, der nicht mit einer
  // unsicheren Eigenschaft beginnt.
  const definitionen = new Map<string, { wert: string; bedingt: boolean }[]>()
  for (const k of knoten) {
    if (!ist(k.eltern, 'PropertyGroup')) continue
    const n = k.name.toLowerCase()
    // Nur die Bedingung der Eigenschaft und ihrer PropertyGroup: die eines Targets gilt für den Gebrauch im selben Target genauso.
    const nurWennLeer = new RegExp(`^\\s*'\\$\\(${esc(k.name)}\\)'\\s*==\\s*''\\s*$`, 'i')
    const bedingt = [attribut(k, 'Condition') ?? '', k.eltern ? attribut(k.eltern, 'Condition') ?? '' : ''].some(c => c.trim() !== '' && !nurWennLeer.test(c))
    definitionen.set(n, [...(definitionen.get(n) ?? []), { wert: inhalt(code, k).trim(), bedingt }])
  }
  // Sicherheitsscan 04.12.2026, F8: ohne Merker wuchs die Arbeit mit (Definitionen je Name) hoch Tiefe - eine Projektdatei von 1 KB
  // fror den Wächter ein. Jedes Paar (Name, Tiefe) wird nur einmal ausgerechnet.
  const gemerkt = new Map<string, boolean>()
  const sicherGesetzt = (name: string, tiefe = 0): boolean => {
    const n = name.toLowerCase()
    if (ENGINE_GESETZT.has(n) || (mitCommon && COMMON_GESETZT.has(n))) return true
    if (tiefe > 5) return false
    const schluessel = `${n}|${tiefe}`
    const alt = gemerkt.get(schluessel)
    if (alt !== undefined) return alt
    const ja = (definitionen.get(n) ?? []).some(d => !d.bedingt && wertSicher(d.wert, tiefe + 1))
    gemerkt.set(schluessel, ja)
    return ja
  }
  const wertSicher = (wert: string, tiefe: number): boolean => {
    if (wert === '') return false
    const m = /^\$\(\s*([A-Za-z_][\w-]*)\s*\)/.exec(wert)
    if (m) return sicherGesetzt(m[1] ?? '', tiefe)
    return !wert.startsWith('$(')
  }

  for (const k of knoten) {
    const n = k.name.toLowerCase()

    // BAU-ABSCHALTUNG
    if (ANALYSE_AUS.has(n) && ist(k.eltern, 'PropertyGroup') && inhalt(code, k).trim().toLowerCase() === 'false') {
      funde.push(fund(code, k.start, 'BAU-ABSCHALTUNG', true, t(
        `<${k.name}>false</${k.name}> schaltet ${n === 'nugetaudit' ? 'die Prüfung der Pakete auf bekannte Sicherheitslücken' : 'die Codeanalyse samt Sicherheitsregeln'} für jeden Bau ab (Prüfprogramm abgeschwächt). Zeile entfernen; einen echten Fehlalarm im Code beheben oder einzeln mit Begründung melden.`,
        `<${k.name}>false</${k.name}> turns off ${n === 'nugetaudit' ? 'the package check for known vulnerabilities' : 'code analysis including security rules'} for every build (checker weakened). Remove the line; fix a real false positive in the code or report it individually with a reason.`)))
    }
    const nowarn = [...(n === 'nowarn' && (ist(k.eltern, 'PropertyGroup') || ist(k.eltern?.eltern, 'ItemGroup')) ? [inhalt(code, k)] : []), attribut(k, 'NoWarn') ?? '']
    const ids = [...new Set(nowarn.join(';').split(/[;,\s]+/).filter(s => s !== '' && !s.includes('$(')).map(s => regelId(s, vb)))]
      .filter(id => ROTE_REGEL.test(id) || AUDIT_REGEL.test(id))
    if (ids.length > 0) {
      funde.push(fund(code, k.start, 'BAU-ABSCHALTUNG', true, t(
        `NoWarn schaltet ${ids.join(', ')} ab - Regeln, die der Wächter als Fehler zählt (Sicherheit, ungenutzter Code, veraltete Schnittstellen, Paketlücken). Den Fehler im Code beheben statt die Regel abzuschalten.`,
        `NoWarn suppresses ${ids.join(', ')} - rules the guard counts as errors (security, unused code, obsolete APIs, package vulnerabilities). Fix the code instead of suppressing the rule.`)))
    }

    // BAU-ANHAENGEN
    if (n === 'writelinestofile') {
      const ziel = (attribut(k, 'File') ?? '').trim()
      const ow = attribut(k, 'Overwrite')
      if (ziel !== '' && (ow ?? '').trim().toLowerCase() !== 'true') {
        const target = vorfahr(k, 'Target')
        const norm = (s: string) => s.trim().replace(/\//g, '\\').toLowerCase()
        const geloescht = (target ? knoten.filter(d => vorfahr(d, 'Target') === target && d.start < k.start && ist(d, 'Delete')) : [])
          .some(d => (attribut(d, 'Files') ?? '').split(';').some(p => norm(p) === norm(ziel)))
        if (!geloescht) {
          funde.push(ow === undefined
            ? fund(code, k.start, 'BAU-ANHAENGEN', true, t(
              `WriteLinesToFile ohne Overwrite="true" hängt bei jedem Bau an «${ziel}» an: die Einträge vervielfachen sich still (BuildCheck BC0303). Overwrite="true" setzen oder die Datei im selben Target vorher löschen.`,
              `WriteLinesToFile without Overwrite="true" appends to «${ziel}» on every build: entries multiply silently (BuildCheck BC0303). Set Overwrite="true" or delete the file earlier in the same target.`))
            : fund(code, k.start, 'BAU-ANHAENGEN', false, t(
              `WriteLinesToFile mit Overwrite="${ow}" hängt an «${ziel}» an. Gewollt (z. B. Protokoll)? Sonst Overwrite="true".`,
              `WriteLinesToFile with Overwrite="${ow}" appends to «${ziel}». Intended (e.g. a log)? Otherwise Overwrite="true".`)))
        }
      }
    }

    // BAU-LEERPFAD
    const pfadAttr = n === 'delete' ? 'Files' : n === 'removedir' ? 'Directories' : n === 'copy' ? 'DestinationFolder' : undefined
    if (pfadAttr && vorfahr(k, 'Target')) {
      const wert = attribut(k, pfadAttr) ?? ''
      const bed = bedingungen(k)
      const offen = new Set<string>()
      for (const teil of wert.split(';')) {
        const m = /^\s*\$\(\s*([A-Za-z_][\w-]*)\s*\)\s*[\\/]/.exec(teil)
        const p = m?.[1]
        if (!p || sicherGesetzt(p)) continue
        const e = esc(p)
        const geprueft = new RegExp(`'\\$\\(${e}\\)'\\s*!=\\s*''|''\\s*!=\\s*'\\$\\(${e}\\)'|Exists\\(\\s*'\\$\\(${e}\\)|HasTrailingSlash\\(\\s*'\\$\\(${e}\\)'`, 'i')
        if (!geprueft.test(bed)) offen.add(p)
      }
      for (const p of offen) {
        funde.push(fund(code, k.start, 'BAU-LEERPFAD', true, t(
          `${k.name} ${pfadAttr}="$(${p})\\…": ist $(${p}) nicht gesetzt, wird es still leer und der Pfad beginnt an der Laufwerkswurzel. Condition="'$(${p})' != ''" an die Aufgabe oder das Target setzen.`,
          `${k.name} ${pfadAttr}="$(${p})\\…": if $(${p}) is not set it silently becomes empty and the path starts at the drive root. Add Condition="'$(${p})' != ''" to the task or target.`)))
      }
    }

    // BAU-FEHLER-AUS
    if ((n === 'exec' || n === 'copy' || n === 'delete') && vorfahr(k, 'Target')) {
      const coe = (attribut(k, 'ContinueOnError') ?? '').trim().toLowerCase()
      const ign = n === 'exec' && (attribut(k, 'IgnoreExitCode') ?? '').trim().toLowerCase() === 'true'
      const begruendet = text.slice(0, k.start).trimEnd().endsWith('-->')
      let ignAusgewertet = false
      if (ign) {
        const target = vorfahr(k, 'Target')
        const props = k.kinder.filter(o => ist(o, 'Output') && (attribut(o, 'TaskParameter') ?? '').trim().toLowerCase() === 'exitcode')
          .map(o => (attribut(o, 'PropertyName') ?? '').trim()).filter(Boolean)
        ignAusgewertet = props.some(p => knoten.some(e => ist(e, 'Error') && vorfahr(e, 'Target') === target &&
          new RegExp(`\\$\\(\\s*${esc(p)}\\s*\\)`, 'i').test(attribut(e, 'Condition') ?? '')))
      }
      const was = [...(ign && !ignAusgewertet ? ['IgnoreExitCode="true"'] : []),
        ...(['true', 'warnandcontinue', 'errorandcontinue'].includes(coe) ? [`ContinueOnError="${attribut(k, 'ContinueOnError')?.trim()}"`] : [])]
      if (was.length > 0 && !begruendet) {
        funde.push(fund(code, k.start, 'BAU-FEHLER-AUS', false, t(
          `${k.name} mit ${was.join(' und ')}: ein Fehler dieses Schritts wird verschluckt, der Bau gilt trotzdem als gelungen. Gewollt? Dann die Begründung als Kommentar direkt darüber; sonst entfernen.`,
          `${k.name} with ${was.join(' and ')}: a failure of this step is swallowed and the build still succeeds. Intended? Then put the reason in a comment right above; otherwise remove it.`)))
      }
    }

    // BAU-EXEC-PFAD
    if (n === 'exec') {
      const befehl = attribut(k, 'Command') ?? ''
      const ohne = new Set<string>()
      for (const m of befehl.matchAll(/\$\(\s*([A-Za-z_][\w-]*)/g)) {
        const p = m[1] ?? ''
        if (!/(?:Dir|Path|Directory)$/i.test(p)) continue
        const vor = befehl.slice(0, m.index ?? 0)
        if ((vor.match(/"/g) ?? []).length % 2 === 0) ohne.add(p)
      }
      if (ohne.size > 0) {
        const liste = [...ohne].map(p => `$(${p})`).join(', ')
        funde.push(fund(code, k.start, 'BAU-EXEC-PFAD', false, t(
          `Exec-Befehl mit ${liste} ohne Anführungszeichen: Exec läuft über cmd.exe, ein Leerzeichen im Pfad zerreisst den Befehl. Pfad in &quot;…&quot; setzen.`,
          `Exec command with ${liste} without quotes: Exec runs through cmd.exe, a space in the path breaks the command. Wrap the path in &quot;…&quot;.`)))
      }
    }

    // BAU-ZIEL-UNBEKANNT
    if (n === 'target') {
      for (const art of ['AfterTargets', 'BeforeTargets']) {
        const namen = (attribut(k, art) ?? '').split(';').map(s => s.trim()).filter(s => s !== '' && !/[$@%]\(/.test(s))
        const fremd = namen.filter(z => !STANDARD_ZIELE.has(z.toLowerCase()) && !definierteZiele.has(z.toLowerCase()))
        for (const z of fremd) {
          const bekannt = [...STANDARD_ZIELE, ...definierteZiele]
          const nah = bekannt.map(([klein, b]) => ({ b, d: abstand(z.toLowerCase(), klein) })).filter(x => x.d <= 2).sort((a, b) => a.d - b.d)[0]
          const vorschlag = nah ? t(` Gemeint «${nah.b}»?`, ` Did you mean «${nah.b}»?`) : ''
          funde.push(fund(code, k.start, 'BAU-ZIEL-UNBEKANNT', false, t(
            `${art}="${z}": kein Standardziel und in dieser Datei nicht definiert. Gibt es das Ziel nicht oder läuft es nie, läuft dieser Schritt still nie.${vorschlag}`,
            `${art}="${z}": not a standard target and not defined in this file. If the target does not exist or never runs, this step silently never runs.${vorschlag}`)))
        }
      }
    }
  }
  return funde
}

// ---- .editorconfig / .globalconfig
function einstellung(text: string): SFund[] {
  const funde: SFund[] = []
  const zeilen = text.split('\n')
  zeilen.forEach((roh, i) => {
    const z = roh.replace(/\r$/, '')
    const s = z.trim()
    if (s === '' || s.startsWith('[')) return
    // Kommentarzeilen (# oder ; am Anfang) passen nie: der Schlüssel muss am Zeilenanfang stehen. Ein Kommentar hinter dem Wert fällt weg.
    const m = /^\s*([\w.-]+)\s*[=:]\s*([^#;]*)/.exec(z)
    if (!m) return
    const schluessel = (m[1] ?? '').toLowerCase()
    const wert = (m[2] ?? '').trim().toLowerCase()
    if (wert !== 'none' && wert !== 'silent') return
    const d = /^dotnet_diagnostic\.([a-z]+\d+)\.severity$/.exec(schluessel)
    const id = d ? (d[1] ?? '').toUpperCase() : undefined
    const gruppe = /^dotnet_analyzer_diagnostic\.(?:category-security\.)?severity$/.test(schluessel)
    if (!(id && ROTE_REGEL.test(id)) && !gruppe) return
    const was = id ?? (schluessel.includes('category') ? t('alle Sicherheitsregeln', 'all security rules') : t('alle Analyseregeln', 'all analyzer rules'))
    funde.push({ line: i + 1, col: z.length - z.trimStart().length + 1, code: 'BAU-ABSCHALTUNG', schwer: true, scanner: t('Muster', 'pattern'), text: t(
      `«${m[1]} = ${wert}» schaltet ${was} ab - Regeln, die der Wächter als Fehler zählt (Prüfprogramm abgeschwächt). Zeile entfernen und den Fehler im Code beheben.`,
      `«${m[1]} = ${wert}» turns off ${was} - rules the guard counts as errors (checker weakened). Remove the line and fix the code.`) })
  })
  return funde
}

export function bauregelnBefunde(text: string, file: string): SFund[] {
  const funde = EINSTELLUNG.test(file) ? einstellung(text) : MSBUILD_DATEI.test(file) || PUBXML.test(file) ? msbuild(text, file) : []
  return funde.sort((a, b) => a.line - b.line || a.col - b.col)
}
