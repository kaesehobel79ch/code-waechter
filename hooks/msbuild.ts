// Logikfehler in MSBuild-Dateien (.csproj, .vbproj, .fsproj, .vcxproj, .proj, .props, .targets), die der Bau selbst nie meldet
// (28.11.2026: Fehler, die kein Bau meldet, allgemein erkennen). Gilt für jede MSBuild-Datei
// in jedem Projekt, beim Schreiben und im /scan.
//
//   MSBUILD-SELBSTBEZUG  Fehler  Eine Liste nimmt sich selbst in ihr Include auf: <Liste Include="@(Liste);neu.txt" />.
//                                Jeder Durchlauf hängt alle bisherigen Einträge noch einmal an, die Einträge vervielfachen sich.
//                                Gemessen 28.11.2026 (dotnet msbuild, auch mit -warnaserror): aus 3 Einträgen werden 5, ohne
//                                Fehler und ohne Warnung. So geschehen in einer ZIP-Prüfung beim Veröffentlichen.
//                                Still bleibt: KeepDuplicates="false" (MSBuild lässt dann gleiche Einträge weg), Remove und Update.
//
// Element- und Listennamen vergleicht MSBuild ohne Gross-/Kleinschreibung. XML-Kommentare zählen nie.

import { t } from './i18n'
import type { SFund } from './sicherheit'

export const MSBUILD_DATEI = /\.(?:csproj|vbproj|fsproj|vcxproj|proj|props|targets)$/i

// Ein Element mit seinen Attributen; ein Wert in Anführungszeichen darf > enthalten (Condition="'$(A)' > '1'").
const ELEMENT = /<([A-Za-z_][\w.-]*)(\s(?:[^<>"']|"[^"]*"|'[^']*')*?)?\/?>/g
const ATTRIBUT = (name: string) => new RegExp(`\\s${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'i')
const LISTE = /@\(\s*([A-Za-z_][\w.-]*)\s*(?:->|,|\))/g

// Kommentare durch Leerzeichen ersetzen, Zeilenumbrüche bleiben: Stellen und Zeilen stimmen weiter.
function ohneKommentare(text: string): string {
  return text.replace(/<!--[\s\S]*?(?:-->|$)/g, k => k.replace(/[^\n]/g, ' '))
}

export function msbuildBefunde(text: string, file: string): SFund[] {
  if (!MSBUILD_DATEI.test(file)) return []
  const code = ohneKommentare(text)
  const funde: SFund[] = []
  for (const m of code.matchAll(ELEMENT)) {
    const name = m[1] ?? ''
    const attribute = m[2] ?? ''
    const include = ATTRIBUT('Include').exec(attribute)
    if (!include) continue
    const keep = ATTRIBUT('KeepDuplicates').exec(attribute)
    if (keep && (keep[1] ?? keep[2] ?? '').trim().toLowerCase() === 'false') continue
    const wert = include[1] ?? include[2] ?? ''
    const selbst = [...wert.matchAll(LISTE)].some(l => (l[1] ?? '').toLowerCase() === name.toLowerCase())
    if (!selbst) continue
    const at = m.index ?? 0
    const zeile = code.slice(0, at).split('\n').length
    funde.push({
      line: zeile,
      col: at - code.lastIndexOf('\n', at - 1),
      code: 'MSBUILD-SELBSTBEZUG',
      schwer: true,
      scanner: t('Muster', 'pattern'),
      text: t(`die Liste «${name}» nimmt sich selbst in ihr Include auf (@(${name})): jeder Durchlauf hängt alle bisherigen Einträge noch einmal an, sie vervielfachen sich - MSBuild meldet das nie. Neue Einträge ohne @(${name}) hinzufügen; zum Umformen erst in eine eigene Liste.`,
        `the list «${name}» includes itself (@(${name})): every pass appends all existing items again, they multiply - MSBuild never reports this. Add new items without @(${name}); to transform, use a separate list first.`),
    })
  }
  return funde
}
