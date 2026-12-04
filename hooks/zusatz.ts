// Zusatzregeln aus Stufe 1 des Bauplans "höchstes Niveau" (27.11.2026: "Alle drei Stufen")
// an EINER Stelle: beim Schreiben (register.tsx, withScanners) und im /scan (scannenOrdner mit extra) laufen dieselben Regeln.
// Die Bausteine holen Hilfen aus sicherheit.ts; darum ruft register.tsx sie über diese Datei auf und nicht sicherheit.ts selbst
// (sonst bänden sich sicherheit.ts und die Bausteine gegenseitig ein).
//   unsichtbar.ts  UNSICHTBAR    unsichtbare Unicode-Zeichen, jede Textdatei (Rules File Backdoor, Trojan Source, ASCII-Smuggling)
//   rechte.ts      RECHTE-AUS    Schalter, mit denen ein KI-Agent jeden Befehl ohne Rückfrage ausführt; RECHTE-DATEI Hinweis
//   cs_muster.ts   CS-SQL, CS-RECHTE, CS-WEBVIEW, CS-DLL, CS-TEMPDATEI, CS-REGEX (C#)
//   js_worker.ts   JS-SSRF, JS-WEITERLEITUNG, JS-CORS, JS-EVAL, JS-XSS, JS-POSTMESSAGE, JS-JWT; WRANGLER-GEHEIMNIS (Cloudflare-Worker)
//   testbetrug.ts  VERGLEICH-IMMER-WAHR (rot), TEST-UMGEBUNG (C#, Python, JS/TS); testBetrug (alt/neu) ruft register.tsx
//   msbuild.ts     MSBUILD-SELBSTBEZUG (rot): Liste nimmt sich selbst in ihr Include auf, jede MSBuild-Datei (28.11.2026)
// Lückenliste Welle 1 (28.11.2026: "Beides ja", Lueckenliste_Gesamt.txt):
//   bauregeln.ts   BAU-ABSCHALTUNG, BAU-ANHAENGEN, BAU-LEERPFAD, BAU-FEHLER-AUS, BAU-EXEC-PFAD, BAU-ZIEL-UNBEKANNT (MSBuild, .pubxml,
//                  .editorconfig, .globalconfig)
//   skripte.ts     PS-LITERALPATH, PS-TRY-STOP, PS-EXITCODE, PS-IEX, PS-START, PS-RECURSE, PS-ENCODING; BAT-DELAYED, BAT-ERRORLEVEL,
//                  BAT-IF, BAT-CALL; SH-RM, SH-CD, SH-CRLF
//   js_fehler.ts   JS-PROZESS, JS-FETCH-OK, JS-FEHLER-VERSCHLUCKT, JS-ASYNC-SCHLEIFE, JS-PRUEFUNG-AUS, JS-TLS-AUS, JS-VERGLEICH-GEHEIMNIS
//   c_muster.ts    C-UEBERLAUF2, C-PROCESS-START, C-HANDLE-VERGLEICH, C-RUECKGABE, C-HANDLE-LECK, C-GROESSE-RECHNUNG
//   logikfehler.ts LOGIK-SELBSTVERGLEICH, LOGIK-SELBSTZUWEISUNG, LOGIK-GLEICHE-ZWEIGE, LOGIK-ENDLOS (rot); LOGIK-REKURSION, LOGIK-GRENZE
//                  (C#, Python, JS/TS, C/C++)
//   log_parallel.ts LOG-EINSCHLEUSUNG, PARALLEL-DOPPELT-GESPERRT, PARALLEL-MONITOR (rot); PARALLEL-STATISCH, PARALLEL-SLEEP-ASYNC
//                  (Welle 3, 29.11.2026; C#, Python, JS/TS)

import { BAUREGELN_DATEI, bauregelnBefunde } from './bauregeln'
import { CMUSTER_DATEI, cmusterBefunde } from './c_muster'
import { csZusatzMuster } from './cs_muster'
import { JS_FEHLER_DATEI, jsFehlerBefunde } from './js_fehler'
import { LOG_PARALLEL_DATEI, logParallelBefunde } from './log_parallel'
import { LOGIKFEHLER_DATEI, logikfehlerBefunde } from './logikfehler'
import { WRANGLER_DATEI, jsZusatzMuster, wranglerMuster } from './js_worker'
import { MSBUILD_DATEI, msbuildBefunde } from './msbuild'
import { rechteAbschalter } from './rechte'
import { JS } from './sicherheit'
import type { SFund } from './sicherheit'
import { SKRIPTE_DATEI, skripteBefunde } from './skripte'
import { t } from './i18n'
import { immerWahr } from './testbetrug'
import { unsichtbareZeichen } from './unsichtbar'

const CS = /\.cs$/i

// Text- und Regeldateien ohne eigene Prüfung (CLAUDE.md, Merkdateien, Skills, Notizen): dort zählen nur die unsichtbaren Zeichen.
// Seit dem Sicherheitsscan vom 02.12.2026 (F19) auch Dockerfile, .envrc, .env und .env.*, die Regeldateien anderer KI-Werkzeuge
// (.cursorrules, .windsurfrules, .clinerules, *.mdc) und die Git-Hooks in .husky\ und .githooks\. Getestet wird der ganze Pfad.
export const TEXT_DATEI =
  /\.(?:md|markdown|mdx|mdc|txt|code-workspace)$|(?:^|[\\/])(?:Dockerfile(?:\.[^\\/.]+)?|\.envrc|\.env(?:\.[^\\/]+)?|\.cursorrules|\.windsurfrules|\.clinerules)$|(?:^|[\\/])\.(?:husky|githooks)[\\/](?:[^\\/]+[\\/])*[^\\/]+$/i

// Dateien ohne Endung (F19): eine Text- und Regeldatei nur, wenn sie mit #! beginnt (Skript, z. B. ein Git-Hook).
export const OHNE_ENDUNG = /(?:^|[\\/])[^\\/.]+$/
export const skriptKopf = (text: string): boolean => (text.charCodeAt(0) === 0xfeff ? text.slice(1) : text).startsWith('#!')

// Regeldateien, die einem KI-Agenten sagen, was er tun darf (F22): Agenten, Befehle und Skills von Claude Code und die
// Regeldateien anderer KI-Werkzeuge, dazu die Arbeitsbereiche von VS Code (.code-workspace, sonst ohne eigene Prüfung). Dort gilt
// zusätzlich die Prüfung auf abgeschaltete Rückfragen (rechteAbschalter).
const REGEL_DATEI =
  /(?:^|[\\/])\.claude[\\/](?:agents|commands|skills)[\\/]|(?:^|[\\/])(?:\.cursorrules|\.windsurfrules|\.clinerules)$|\.(?:mdc|code-workspace)$/i

export function zusatzBefunde(text: string, file: string): SFund[] {
  // F4: concat statt push(...liste): push mit sehr vielen Funden bricht mit "Maximum call stack size exceeded" ab.
  let funde: SFund[] = [...unsichtbareZeichen(text, file), ...rechteAbschalter(text, file), ...immerWahr(text, file)]
  if (CS.test(file)) funde = funde.concat(csZusatzMuster(text, file))
  if (JS.test(file)) funde = funde.concat(jsZusatzMuster(text, file))
  if (WRANGLER_DATEI.test(file)) funde = funde.concat(wranglerMuster(text, file))
  if (MSBUILD_DATEI.test(file)) funde = funde.concat(msbuildBefunde(text, file))
  if (BAUREGELN_DATEI.test(file)) funde = funde.concat(bauregelnBefunde(text, file))
  if (SKRIPTE_DATEI.test(file)) funde = funde.concat(skripteBefunde(text, file))
  if (JS_FEHLER_DATEI.test(file)) funde = funde.concat(jsFehlerBefunde(text, file))
  if (CMUSTER_DATEI.test(file)) funde = funde.concat(cmusterBefunde(text, file))
  if (LOGIKFEHLER_DATEI.test(file)) funde = funde.concat(logikfehlerBefunde(text, file))
  if (LOG_PARALLEL_DATEI.test(file)) funde = funde.concat(logParallelBefunde(text, file))
  return funde.sort((a, b) => a.line - b.line || a.col - b.col)
}

// Für Text- und Regeldateien: die unsichtbaren Zeichen, in Regeldateien für KI-Agenten auch abgeschaltete Rückfragen. Eine Datei
// ohne Endung zählt nur mit #! am Anfang (sonst kein Fund).
export function textBefunde(text: string, file: string): SFund[] {
  if (!TEXT_DATEI.test(file) && OHNE_ENDUNG.test(file) && !skriptKopf(text)) return []
  const funde = unsichtbareZeichen(text, file).concat(nullbyte(text))
  return (REGEL_DATEI.test(file) ? funde.concat(rechteAbschalter(text, file)) : funde).sort((a, b) => a.line - b.line || a.col - b.col)
}

// F24 (Sicherheitsscan 04.12.2026): Ein Nullbyte machte eine Text- oder Regeldatei zur "Binärdatei", und alle Prüfungen fielen weg;
// dahinter liess sich eine versteckte Anweisung an eine KI ablegen. In Text- und Regeldateien ist es nie gewollt: roter Fund (erste Stelle).
export function nullbyte(text: string): SFund[] {
  const at = text.indexOf('\u0000')
  if (at === -1) return []
  const vor = text.slice(0, at)
  const zeile = vor.split('\n').length
  const col = at - (vor.lastIndexOf('\n') + 1) + 1
  return [{ line: zeile, col, code: 'NULLBYTE', schwer: true, scanner: t('Muster', 'pattern'),
    text: t('Nullbyte (U+0000) in einer Text- oder Regeldatei: Programme halten sie dann für eine Binärdatei und prüfen sie nicht mehr, dahinter lässt sich Text vor dem Auge verstecken - Zeichen löschen.',
      'null byte (U+0000) in a text or rule file: programs then take it for a binary file and stop checking it, text can be hidden behind it - delete the character.') }]
}
