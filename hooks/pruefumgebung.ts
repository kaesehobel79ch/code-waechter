// Gemeinsame Testhilfe der Prüfsätze (nur von *.test.ts geladen, nie von der Mod selbst).
//
// Seit dem Sicherheitsscan vom 02.12.2026 (F17) gilt eine Datei nur dann als freigegeben, wenn das Dateisystem ihren wirklichen
// Ort (realPath) nennt; vorher galt sie ohne wirklichen Ort als freigegeben. Das gespielte Dateisystem der Prüfsätze nannte nie
// einen wirklichen Ort. Diese Hilfe ergänzt ihn: ein Dateisystem ohne Verknüpfungen, jeder Pfad liegt dort, wo er steht.
// Was ein Prüfsatz selbst für fs.stat spielt, gilt unverändert; nur realPath kommt dazu, wenn er fehlt und danach gefragt wird.
// Ein Prüfsatz darf fs.stat nur einmal spielen (gemessen 04.12.2026: "on("fs.stat") registered twice"), darum fängt die Hilfe
// den eigenen fs.stat-Hook des Satzes ab und ruft ihn aus ihrem einen Hook auf.
import { test as grundTest } from 'claude-code/testing'
import type { On } from 'claude-code'

type Hook = (...args: any[]) => unknown

const ORT_OHNE_DATEI = (path: string) => ({ value: { kind: 'file' as const, size: 0, mtimeMs: 0, isLink: false, realPath: path } })

function mitWirklichemOrt(on: On): On {
  let eigen: Hook | undefined
  ;(on as any)('fs.stat', async ($: any, e: { path: string; resolve: boolean }, next: any) => {
    if (!e.resolve) return eigen ? eigen($, e, next) : next(e)
    if (!eigen) return ORT_OHNE_DATEI(e.path)
    let r: { value?: { realPath?: string } } | undefined
    try {
      r = (await eigen($, e, next)) as typeof r
    } catch {
      // Der Satz reichte den Pfad an das leere Dateisystem weiter (next), das ablehnt: Ort wie bei einer fehlenden Datei.
      return ORT_OHNE_DATEI(e.path)
    }
    if (r?.value && typeof r.value === 'object') return r.value.realPath === undefined ? { ...r, value: { ...r.value, realPath: e.path } } : r
    return ORT_OHNE_DATEI(e.path)
  })
  return ((name: string, ...rest: unknown[]) => {
    if (name === 'fs.stat') {
      eigen = rest[rest.length - 1] as Hook
      return undefined
    }
    return (on as any)(name, ...rest)
  }) as unknown as On
}

// Wie test aus claude-code/testing (test(name, fn) oder test(name, optionen, fn)), mit dem Dateisystem oben.
export const test = ((name: string, a: any, b?: any) => {
  const wrap = (fn: any) => ($: any, on: On) => fn($, mitWirklichemOrt(on))
  return b === undefined ? grundTest(name, wrap(a)) : grundTest(name, a, wrap(b))
}) as unknown as typeof grundTest
