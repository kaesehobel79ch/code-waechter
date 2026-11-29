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
import { immerWahr } from './testbetrug'
import { unsichtbareZeichen } from './unsichtbar'

const CS = /\.cs$/i

// Text- und Regeldateien ohne eigene Prüfung (CLAUDE.md, Merkdateien, Skills, Notizen): dort zählen nur die unsichtbaren Zeichen.
export const TEXT_DATEI = /\.(?:md|markdown|mdx|txt)$/i

export function zusatzBefunde(text: string, file: string): SFund[] {
  const funde = [...unsichtbareZeichen(text, file), ...rechteAbschalter(text, file), ...immerWahr(text, file)]
  if (CS.test(file)) funde.push(...csZusatzMuster(text, file))
  if (JS.test(file)) funde.push(...jsZusatzMuster(text, file))
  if (WRANGLER_DATEI.test(file)) funde.push(...wranglerMuster(text, file))
  if (MSBUILD_DATEI.test(file)) funde.push(...msbuildBefunde(text, file))
  if (BAUREGELN_DATEI.test(file)) funde.push(...bauregelnBefunde(text, file))
  if (SKRIPTE_DATEI.test(file)) funde.push(...skripteBefunde(text, file))
  if (JS_FEHLER_DATEI.test(file)) funde.push(...jsFehlerBefunde(text, file))
  if (CMUSTER_DATEI.test(file)) funde.push(...cmusterBefunde(text, file))
  if (LOGIKFEHLER_DATEI.test(file)) funde.push(...logikfehlerBefunde(text, file))
  if (LOG_PARALLEL_DATEI.test(file)) funde.push(...logParallelBefunde(text, file))
  return funde.sort((a, b) => a.line - b.line || a.col - b.col)
}

// Für Text- und Regeldateien: nur die unsichtbaren Zeichen.
export function textBefunde(text: string, file: string): SFund[] {
  return unsichtbareZeichen(text, file)
}
