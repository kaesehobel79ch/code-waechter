// Unsichtbare Unicode-Zeichen (27.11.2026, Bauplan "Alle drei Stufen"): Zeichen, die im Editor nichts oder etwas anderes zeigen,
// als Übersetzer und KI lesen. Gilt für jede Textdatei (auch .md, .txt, .json, also CLAUDE.md, Skills und Regeldateien) und auch für
// Prüfdateien. Seit dem Sicherheitsscan vom 02.12.2026 (F11) gibt es keine Ausnahme-Marke mehr: die Markierung stünde in
// derselben Zeile wie das versteckte Zeichen und wäre selbst Teil des Angriffs. Wer ein solches Zeichen braucht, schreibt es als
// Escape (Backslash, u200B).
//
// Belege (gelesen 27.11.2026):
//   Trojan Source, CVE-2021-42574 (https://trojansource.codes/): Richtungs-Steuerzeichen ordnen Quelltext für das Auge um, der
//     Übersetzer liest ihn in der echten Reihenfolge.
//   Pillar Security, "Rules File Backdoor", 18.03.2025 (https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents):
//     versteckte Anweisungen an KI-Assistenten in Regeldateien über Nullbreite-Zeichen und Richtungszeichen.
//   Microsoft, 03.09.2026 (https://www.microsoft.com/en-us/security/blog/2026/09/03/ascii-smuggling-crosses-over-from-ai-prompt-injection-to-phishing-evasion/):
//     ASCII-Smuggling mit Unicode-Tags U+E0000-U+E007F; die Flaggen von England, Schottland und Wales brauchen diese Tags.
//   UTS #51 Abschnitt 1.4.5 und Annex C.1 (https://www.unicode.org/reports/tr51/): als Emoji empfohlen sind nur die drei
//     Flaggen-Folgen U+1F3F4 + Tags "gbeng", "gbsct" oder "gbwls" + U+E007F (England, Schottland, Wales). Nur genau diese bleiben
//     still (Sicherheitsscan 02.12.2026, F25): jede andere Tag-Folge zwischen U+1F3F4 und U+E007F wäre versteckter Text in einer "Flagge".
//   Unicode DerivedCoreProperties, Default_Ignorable_Code_Point: Zeichen, die ohne eigene Darstellung bleiben; dazu die Füllzeichen
//     U+115F, U+1160, U+3164, U+FFA0 und die Zeilentrenner U+2028/U+2029 (Sicherheitsscan 02.12.2026, F21). Das weiche
//     Trennzeichen U+00AD bleibt still (Entscheid 04.12.2026: es steht in deutschen Texten und zeigt sich am Zeilenende).
//
// Text in Zeichenketten und Kommentaren zählt hier mit (anders als bei den übrigen Mustern): genau dort verstecken die Angriffe ihre
// Zeichen. Je Zeile höchstens ein Fund (das erste Zeichen); die Spalte zählt wie bei den übrigen Mustern in Stellen des JavaScript-Texts
// (UTF-16) ab 1. Diese Datei enthält keines der Zeichen selbst, nur Escapes - sonst meldete der Wächter sie.
//
// Gemessen 27.11.2026 über die Projektordner eines Entwicklers und seinen .claude-Ordner (12'249 Textdateien, 417 MB, 1,8 s): 42 Zeilen rot, jede
// mit einem echten unsichtbaren Zeichen, keine böswillig - 14-mal U+FEFF wörtlich in einer BOM-Prüfung, 3-mal wörtlich in einer
// Zeichenklasse, 12-mal in Prüfsätzen, 8-mal in Protokollen und Berichten, die diese Prüfsätze zitieren, 5-mal in fremden Dateien
// (Changelogs fremder Mods, pip). Abhilfe jeweils die Escape-Schreibweise oder die Markierung. 229 Dateien mit U+FEFF am Anfang blieben
// still; Emoji-Folgen mit U+200D und Flaggen kamen in den Ordnern nicht vor (nur durch die Prüfsätze belegt).

import { t } from './i18n'
import type { SFund } from './sicherheit'

type Art = 'richtung' | 'tag' | 'bom' | 'nullbreite'

// Alle Zeichen der Regel: jedes Default_Ignorable_Code_Point-Zeichen (Richtungs-Steuerzeichen, Nullbreite-Zeichen, Variationszeichen,
// unsichtbare Rechenzeichen, U+FEFF, Unicode-Tags), dazu Füllzeichen, U+061C und die Zeilentrenner U+2028/U+2029.
const KANDIDAT = /[\p{Default_Ignorable_Code_Point}\u061C\u115F\u1160\u3164\uFFA0\u2028\u2029]/gu
// Die drei empfohlenen Flaggen-Folgen nach UTS #51 Annex C.1 (siehe Kopf).
const FLAGGE = /\u{1F3F4}\u{E0067}\u{E0062}(?:\u{E0065}\u{E006E}\u{E0067}|\u{E0073}\u{E0063}\u{E0074}|\u{E0077}\u{E006C}\u{E0073})\u{E007F}/gu
// Ein Emoji, nach dem U+FE0E/U+FE0F und U+200C/U+200D stehen dürfen; auch die Hautfarbe U+1F3FB-U+1F3FF (Frau mit Hautfarbe und
// U+200D vor dem Laptop).
const EMOJI = /^(?:\p{Extended_Pictographic}|\p{Emoji_Modifier})$/u
const VARIATION = (cp: number): boolean => cp === 0xfe0e || cp === 0xfe0f

function artVon(cp: number): Art {
  if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069) || cp === 0x200e || cp === 0x200f || cp === 0x061c) return 'richtung'
  if (cp >= 0xe0000 && cp <= 0xe007f) return 'tag'
  if (cp === 0xfeff) return 'bom'
  return 'nullbreite'
}

const hex = (cp: number): string => cp.toString(16).toUpperCase().padStart(4, '0')

// Das Zeichen direkt vor einer Stelle (ein Ersatzpaar zählt als ein Zeichen).
function zeichenVor(text: string, at: number): string {
  if (at <= 0) return ''
  const unten = text.charCodeAt(at - 1)
  if (unten >= 0xdc00 && unten <= 0xdfff && at >= 2) {
    const oben = text.charCodeAt(at - 2)
    if (oben >= 0xd800 && oben <= 0xdbff) return text.slice(at - 2, at)
  }
  return text.slice(at - 1, at)
}

function meldung(art: Art, cp: number): string {
  const u = `U+${hex(cp)}`
  const esc = cp > 0xffff ? `\\u{${hex(cp)}}` : `\\u${hex(cp)}`
  switch (art) {
    case 'richtung':
      return t(`Richtungs-Steuerzeichen ${u}: der Text wird anders angezeigt, als Übersetzer und KI ihn lesen (Trojan Source) - Zeichen löschen; braucht der Code es, als Escape ${esc} schreiben.`,
        `bidirectional control character ${u}: the text is shown differently from how compilers and AI read it (Trojan Source) - delete the character; if the code needs it, write the escape ${esc}.`)
    case 'tag':
      return t(`unsichtbares Unicode-Tag ${u}: hier steht Text, den eine KI liest, aber kein Mensch sieht (versteckte Anweisung, ASCII-Smuggling) - Zeichen löschen.`,
        `invisible Unicode tag ${u}: this is text an AI reads but no human sees (hidden instruction, ASCII smuggling) - delete the character.`)
    case 'bom':
      return t(`unsichtbares Zeichen ${u} (Byte-Reihenfolge-Marke) mitten im Text: es gehört nur an den Dateianfang und versteckt sonst Text vor dem Auge, z. B. eine Anweisung an eine KI - Zeichen löschen; braucht der Code es, als Escape ${esc} schreiben.`,
        `invisible character ${u} (byte order mark) inside the text: it belongs only at the start of a file and otherwise hides text from the eye, e.g. an instruction to an AI - delete the character; if the code needs it, write the escape ${esc}.`)
    default:
      return t(`unsichtbares Zeichen ${u} ohne Breite: es versteckt Text vor dem Auge oder macht gleich aussehende Namen verschieden, z. B. eine Anweisung an eine KI - Zeichen löschen; braucht der Code es, als Escape ${esc} schreiben.`,
        `invisible zero-width character ${u}: it hides text from the eye or makes names that look the same different, e.g. an instruction to an AI - delete the character; if the code needs it, write the escape ${esc}.`)
  }
}

// _file: die Regel gilt für jede Datei, Prüfdateien eingeschlossen - der Pfad ändert nichts (Schnittstelle wie bei den übrigen Mustern).
export function unsichtbareZeichen(text: string, _file: string): SFund[] {
  const funde: SFund[] = []
  // Stellen der Tags, die zu einer gültigen Flaggen-Folge gehören.
  const flaggenTags = new Set<number>()
  for (const m of text.matchAll(FLAGGE)) {
    const start = m.index ?? 0
    // U+1F3F4 belegt 2 Stellen, jedes Tag ebenfalls 2.
    for (let k = start + 2; k < start + m[0].length; k += 2) flaggenTags.add(k)
  }
  let zeile = 1
  let zeilenStart = 0
  let bisher = 0
  let letzteFundZeile = 0
  for (const m of text.matchAll(KANDIDAT)) {
    const at = m.index ?? 0
    for (let n = text.indexOf('\n', bisher); n !== -1 && n < at; n = text.indexOf('\n', n + 1)) {
      zeile++
      zeilenStart = n + 1
    }
    bisher = at
    if (zeile === letzteFundZeile) continue
    const cp = m[0].codePointAt(0) ?? 0
    // Weiches Trennzeichen: bleibt still (siehe Kopf).
    if (cp === 0xad) continue
    if (cp === 0xfeff && at === 0) continue
    if (cp >= 0xe0000 && cp <= 0xe007f && flaggenTags.has(at)) continue
    const vor = zeichenVor(text, at)
    // U+FE0E/U+FE0F direkt nach einem Emoji (Herz mit U+FE0F) oder in einer Tastenkappe (Ziffer, #, * mit U+FE0F und U+20E3).
    if (VARIATION(cp) && (EMOJI.test(vor) || (/^[0-9#*]$/.test(vor) && text.charCodeAt(at + 1) === 0x20e3))) continue
    // U+200C/U+200D direkt nach einem Emoji, auch nach dessen Variationszeichen (Regenbogenflagge: U+1F3F3 U+FE0F U+200D U+1F308).
    if ((cp === 0x200c || cp === 0x200d) && (EMOJI.test(vor) || (VARIATION(vor.codePointAt(0) ?? 0) && EMOJI.test(zeichenVor(text, at - 1))))) continue
    letzteFundZeile = zeile
    funde.push({ line: zeile, col: at - zeilenStart + 1, code: 'UNSICHTBAR', schwer: true, scanner: t('Muster', 'pattern'), text: meldung(artVon(cp), cp) })
  }
  return funde
}
