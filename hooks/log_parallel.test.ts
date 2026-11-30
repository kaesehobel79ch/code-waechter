import { expect, test } from 'claude-code/testing'
import { setLang } from './i18n'
import { LOG_PARALLEL_DATEI, logParallelBefunde } from './log_parallel'

// Erwartungen aus den Vorgaben, nie aus dem eigenen Code:
// - Lückenliste L05/L08 (Luecken_Uebergreifend.txt) und Luecken_CSharp.txt/Luecken_Python.txt (Beispiele);
// - die Semgrep-Probe Semgrep-Probe regeln.cs/.py/.ts (ruleid = gemeldet, ok = still), darin
//   "Schlussprüfung Befund 8": nur \r oder nur \n ersetzt, ReplaceLineEndings() ohne Text oder mit Environment.NewLine reicht nicht;
// - NIST Juliet C# (Code-Waechter\Juliet): CWE117 ReadLine_02 (Bad gemeldet, GoodG2B still), CWE609 Thread_01 (ohne volatile Bad,
//   mit volatile Good), CWE667 basic_01 und CWE404 Object_Lock_Thread_01 (Monitor.Exit ohne finally Bad, in finally Good).
// "!" = rot (schwer), ohne "!" = Hinweis; @Zeile:Spalte = Anfang des Protokollaufrufs, der Zuweisung, des if oder des Aufrufs.
const art = (text: string, file: string) => logParallelBefunde(text, file).map(f => `${f.code}${f.schwer ? '!' : ''}@${f.line}:${f.col}`)
const L = 'LOG-EINSCHLEUSUNG'
const S = 'PARALLEL-STATISCH'
const D = 'PARALLEL-DOPPELT-GESPERRT'
const M = 'PARALLEL-MONITOR'
const Z = 'PARALLEL-SLEEP-ASYNC'
const cs = (rumpf: string) => `class K {\n  void P(HttpContext ctx) {\n${rumpf}\n  }\n}\n`

test('Log: Text aus der Web-Anfrage geht ungefiltert ins Protokoll - rot in C#, JS/TS und Python', () => {
  setLang('de')
  // Semgrep-Probe regeln.cs Zeile 151/153, Lückenliste L05
  expect(art(cs('    string wer = ctx.Request.Headers["User-Agent"];\n    _logger.LogInformation("Besuch von " + wer);'), 'D:\\p\\a.cs')).toEqual([`${L}!@4:5`])
  expect(art(cs('    var userName = Request.Form["name"];\n    log.Info("Nachricht von " + userName);'), 'D:\\p\\a.cs')).toEqual([`${L}!@4:5`])
  expect(art(cs('    Log.Out($"Name: {Request.Query["n"]}");'), 'D:\\p\\a.cs')).toEqual([`${L}!@3:5`])
  // Semgrep-Probe regeln.ts Zeile 24/26
  expect(art('export default {\n  async fetch(request) {\n    const wer = request.headers.get(\'User-Agent\')\n    console.log(\'Besuch von \' + wer)\n  },\n}\n', 'D:\\p\\w.ts')).toEqual([`${L}!@4:5`])
  expect(art('app.get("/", (req, res) => {\n  const { name } = req.query\n  logger.info(`Hallo ${name}`)\n})\n', 'D:\\p\\s.js')).toEqual([`${L}!@3:3`])
  // Semgrep-Probe regeln.py Zeile 193/195/199, Luecken_Python.txt: logging.info("Login " + request.args["name"])
  expect(art('@app.route("/f")\ndef f():\n    wer = request.headers.get("User-Agent")\n    log.info("Besuch von %s", wer)\n    logging.warning("Kopf: " + wer)\n', 'D:\\p\\a.py')).toEqual([`${L}!@4:5`, `${L}!@5:5`])
  expect(art('def f():\n    logging.info("Login " + request.args["name"])\n', 'D:\\p\\a.py')).toEqual([`${L}!@2:5`])
  // nach einer inneren Funktion gehört die Zeile wieder zur äusseren
  expect(art('def a():\n    n = request.args["n"]\n    def innen():\n        pass\n    logging.info(n)\n', 'D:\\p\\a.py')).toEqual([`${L}!@5:5`])
  const f = logParallelBefunde(cs('    _logger.LogWarning(Request.Query["a"]);'), 'D:\\p\\a.cs')[0]
  expect(f?.text).toContain('CWE-117')
  expect(f?.text).toContain('Web-Anfrage')
  setLang('en')
  expect(logParallelBefunde(cs('    _logger.LogWarning(Request.Query["a"]);'), 'D:\\p\\a.cs')[0]?.text).toContain('forges log lines')
  setLang('de')
})

test('Log: nur \\r oder nur \\n ersetzt reicht nicht - Semgrep-Probe, Schlussprüfung Befund 8', () => {
  const vor = '    string wer = ctx.Request.Headers["User-Agent"];\n'
  for (const aufruf of [
    '_logger.LogInformation("Besuch von " + wer.Replace("\\r", ""));',
    '_logger.LogInformation("Besuch von " + wer.Replace("\\n", " "));',
    '_logger.LogInformation("Besuch von " + wer.ReplaceLineEndings());',
    '_logger.LogInformation("Besuch von " + wer.ReplaceLineEndings(Environment.NewLine));',
  ]) expect(art(cs(vor + '    ' + aufruf), 'D:\\p\\a.cs')).toEqual([`${L}!@4:5`])
  const py = 'def f():\n    wer = request.headers.get("User-Agent")\n'
  expect(art(py + '    log.info("Besuch von %s", wer.replace("\\r", ""))\n', 'D:\\p\\a.py')).toEqual([`${L}!@3:5`])
  expect(art(py + '    log.info("Besuch von %s", wer.replace("\\n", " "))\n', 'D:\\p\\a.py')).toEqual([`${L}!@3:5`])
  // JS: Suchmuster ohne g ersetzt nur den ersten Umbruch
  expect(art('function f(req) {\n  console.warn(req.query.a.replace(/[\\r\\n]/, ""))\n}\n', 'D:\\p\\a.js')).toEqual([`${L}!@2:3`])
})

test('Log: bereinigte, maskierte und feste Texte bleiben still - Semgrep-Probe "ok"', () => {
  const vor = '    string wer = ctx.Request.Headers["User-Agent"];\n'
  for (const aufruf of [
    '_logger.LogInformation("Besuch von " + wer.ReplaceLineEndings(" "));',
    '_logger.LogInformation("fest");',
    '_logger.LogInformation("Besuch von " + wer.Replace("\\r", "").Replace("\\n", " "));',
    "_logger.LogInformation(\"Besuch von \" + wer.Replace('\\n', ' ').Replace('\\r', ' '));",
    '_logger.LogInformation("Besuch von " + wer.ReplaceLineEndings(string.Empty));',
    '_logger.LogInformation("Besuch von " + Regex.Replace(wer, @"[\\r\\n]", ""));',
    '_logger.LogInformation("Besuch von " + JsonSerializer.Serialize(wer));',
    '_logger.LogInformation("Zahl " + int.Parse(wer));',
  ]) expect(art(cs(vor + '    ' + aufruf), 'D:\\p\\a.cs')).toEqual([])
  const py = 'def f():\n    wer = request.headers.get("User-Agent")\n'
  for (const aufruf of [
    'log.info("Besuch von %s", repr(wer))',
    'log.info("Besuch von %s", wer.replace("\\r", "").replace("\\n", " "))',
    "log.info(\"Besuch von %s\", wer.replace('\\n', ' ').replace('\\r', ' '))",
    'log.info("Besuch von %r", wer)',
    'log.info(f"Besuch von {wer!r}")',
    'log.info("Besuch von %s", json.dumps(wer))',
    'log.info("fest")',
  ]) expect(art(py + '    ' + aufruf + '\n', 'D:\\p\\a.py')).toEqual([])
  const js = 'async function f(request) {\n  const wer = request.headers.get("User-Agent")\n'
  for (const aufruf of ["console.log('Besuch von ' + JSON.stringify(wer))", "console.log('fest')", 'console.log(encodeURIComponent(wer))', 'console.log(wer.replace(/[\\r\\n]/g, ""))', 'console.log(wer.replace(/\\s+/g, " "))']) {
    expect(art(js + '  ' + aufruf + '\n}\n', 'D:\\p\\a.ts')).toEqual([])
  }
  // Bereinigt schon bei der Zuweisung
  expect(art(cs('    var n = Request.Query["n"].ToString().Replace("\\r", "").Replace("\\n", "");\n    Log.Out("n=" + n);'), 'D:\\p\\a.cs')).toEqual([])
})

test('Log: Eingabe von Tastatur oder Befehlszeile ist nur Hinweis - Juliet CWE117 ReadLine_02', () => {
  // Juliet ReadLine_02 Bad(): data im Rumpf deklariert, in einem inneren Block gefüllt, else-Zweig setzt null, Ausgabe danach
  const bad = 'class T {\n  public void Bad() {\n    string data;\n    if (true) {\n      data = "";\n      {\n        try { data = Console.ReadLine(); } catch (IOException e) { }\n      }\n    } else {\n      data = null;\n    }\n    if (true) {\n      IO.Logger.Log(NLog.LogLevel.Warn, ex, "Failed to parse value = " + data);\n    }\n  }\n}\n'
  expect(art(bad, 'D:\\p\\CWE117.cs')).toEqual([`${L}@13:10`])
  // GoodG2B: fester Text
  expect(art('class T {\n  void GoodG2B() {\n    string data;\n    data = "foo";\n    IO.Logger.Log(NLog.LogLevel.Warn, ex, "Failed to parse value = " + data);\n  }\n}\n', 'D:\\p\\a.cs')).toEqual([])
  expect(art('import sys\nimport logging\ndef main():\n    ziel = sys.argv[1]\n    logging.info("Ziel %s", ziel)\n', 'D:\\p\\a.py')).toEqual([`${L}@5:5`])
  expect(art('def f():\n    for pfad in sys.argv[1:]:\n        logging.info("Pfad " + pfad)\n', 'D:\\p\\a.py')).toEqual([`${L}@3:9`])
  expect(art('def f():\n    antwort = input("Name? ")\n    logger.warning(f"Name {antwort}")\n', 'D:\\p\\a.py')).toEqual([`${L}@3:5`])
  expect(logParallelBefunde('def f():\n    logging.info(input())\n', 'D:\\p\\a.py')[0]?.text).toContain('Tastatur oder Befehlszeile')
})

test('Log: ganzes Anfrage-Objekt, Vergleiche, andere Methode, print ausserhalb von Server-Code, Kommentare und Texte bleiben still', () => {
  expect(art('app.get("/", (req, res) => {\n  console.log(req.query)\n  const q = req.query\n  console.log(q)\n})\n', 'D:\\p\\a.js')).toEqual([])
  expect(art('app.get("/", (req, res) => {\n  const q = req.query\n  console.log(q.name)\n})\n', 'D:\\p\\a.js')).toEqual([`${L}!@3:3`])
  expect(art('def f():\n    print(request.args)\n    logging.info(request.args)\n', 'D:\\p\\a.py')).toEqual([])
  expect(art(cs('    bool ok = Request.Query["a"] == "x";\n    _logger.LogInformation("ok " + ok);\n    _logger.LogInformation("Anzahl " + Request.Query.Count);'), 'D:\\p\\a.cs')).toEqual([])
  // Variable aus einer anderen Methode zählt nicht ("in derselben Methode")
  expect(art('class K {\n  void A() { var n = Request.Query["n"]; }\n  void B() { _logger.LogInformation(n); }\n}\n', 'D:\\p\\a.cs')).toEqual([])
  expect(art('def a():\n    n = request.args["n"]\n\ndef b():\n    logging.info(n)\n', 'D:\\p\\a.py')).toEqual([])
  // print zählt nur in Server-Code (Datei mit flask, fastapi …)
  expect(art('import sys\ndef f():\n    print("Ziel " + sys.argv[1])\n', 'D:\\p\\a.py')).toEqual([])
  expect(art('from flask import Flask, request\ndef f():\n    print("Wer " + request.args["n"])\n', 'D:\\p\\a.py')).toEqual([`${L}!@3:5`])
  // Kommentare und Texte zählen nie
  expect(art(cs('    // _logger.LogInformation(Request.Query["a"]);\n    /* Log.Out(Request.Form["b"]); */\n    var s = "Log.Out(Request.Query[\\"a\\"])";'), 'D:\\p\\a.cs')).toEqual([])
  expect(art('def f():\n    # logging.info(request.args["a"])\n    s = "logging.info(request.args[\'a\'])"\n', 'D:\\p\\a.py')).toEqual([])
  expect(art('// console.log(req.query.a)\nconst s = "console.log(req.query.a)"\n', 'D:\\p\\a.ts')).toEqual([])
  // Protokolldatei: File.AppendAllText in eine .log-Datei ist ein Protokollaufruf, eine andere Datei nicht
  expect(art(cs('    File.AppendAllText("zugriff.log", Request.Query["a"] + "\\n");'), 'D:\\p\\a.cs')).toEqual([`${L}!@3:5`])
  expect(art(cs('    File.AppendAllText(logPfad, Request.Query["a"]);'), 'D:\\p\\a.cs')).toEqual([`${L}!@3:5`])
  expect(art(cs('    File.AppendAllText("daten.txt", Request.Query["a"]);'), 'D:\\p\\a.cs')).toEqual([])
})

test('Parallel: eine Instanzmethode schreibt ein statisches Feld - Hinweis (Sonar S2696)', () => {
  // Luecken_CSharp.txt: static List<int> liste; void Neu() { liste.Add(1); } aus mehreren Threads; S2696: Zuweisung im Instanzmitglied
  const k = 'class Zaehler {\n  static int zaehler;\n  static string name = "a", art;\n  public void Plus() { zaehler++; }\n  public Zaehler() { Zaehler.name = "b"; }\n  public string Art { set { art = value; } }\n}\n'
  expect(art(k, 'D:\\p\\a.cs')).toEqual([`${S}@4:24`, `${S}@5:22`, `${S}@6:29`])
  expect(logParallelBefunde(k, 'D:\\p\\a.cs')[0]?.text).toContain('«zaehler»')
})

test('Parallel: statisches Feld - ähnliche, richtige Stellen bleiben still', () => {
  const k = [
    'class K {',
    '  static readonly object sperre = new();',
    '  const int Max = 5;',
    '  [ThreadStatic] static int jeThread;',
    '  static int zaehler;',
    '  int eigen;',
    '  static void S() { zaehler = 0; }',
    '  public void L() { lock (sperre) { zaehler = 2; } }',
    '  public void T() { jeThread = 1; eigen = 2; }',
    '  public void V(int zaehler) { zaehler = 3; }',
    '  public void W() { var zaehler = 1; zaehler++; }',
    '  public void X(K o) { o.zaehler = 4; Interlocked.Increment(ref zaehler); }',
    '  public void Y() { if (zaehler == 0 || zaehler >= 1 || zaehler != 2) { } }',
    '  public void N() { var p = new Punkt { zaehler = 5 }; }',
    '  public void R() { sperre = new(); Max = 6; }',
    '  // public void C() { zaehler = 9; }',
    '}',
  ].join('\n')
  expect(art(k, 'D:\\p\\a.cs')).toEqual([])
})

test('Parallel: doppelt geprüfte Sperre ohne volatile ist rot - Juliet CWE609', () => {
  const bad = 'class T {\n  private static string stringBad = null;\n  private static readonly object badLock = new object();\n  public static string helperBad() {\n    if (stringBad == null)\n    {\n      lock (badLock)\n      {\n        if (stringBad == null)\n        {\n          stringBad = "stringBad";\n        }\n      }\n    }\n    return stringBad;\n  }\n}\n'
  expect(art(bad, 'D:\\p\\a.cs')).toEqual([`${D}!@5:5`])
  expect(logParallelBefunde(bad, 'D:\\p\\a.cs')[0]?.text).toContain('Lazy<T>')
  expect(art('class T {\n  static T inst;\n  static T Get() {\n    if (inst is null) lock (o) { inst ??= new T(); }\n    return inst;\n  }\n}\n', 'D:\\p\\a.cs')).toEqual([`${D}!@4:5`])
})

test('Parallel: doppelt geprüfte Sperre - volatile, Volatile.Write, Lazy, einfache Sperre und Kommentar bleiben still', () => {
  // Juliet CWE609 Good1: FIX "volatile"
  const good = 'class T {\n  private volatile static string stringGood1 = null;\n  public static string helperGood1() {\n    if (stringGood1 == null)\n    {\n      lock (goodLock)\n      {\n        if (stringGood1 == null)\n        {\n          stringGood1 = "stringGood1";\n        }\n      }\n    }\n    return stringGood1;\n  }\n}\n'
  expect(art(good, 'D:\\p\\a.cs')).toEqual([])
  expect(art('class T {\n  static T inst;\n  static T Get() {\n    if (inst == null) { lock (o) { if (inst == null) Volatile.Write(ref inst, new T()); } }\n    return inst;\n  }\n}\n', 'D:\\p\\a.cs')).toEqual([])
  expect(art('class T {\n  static T inst;\n  static T Get() {\n    if (inst == null) { lock (o) { if (inst == null) { var t = new T(); Thread.MemoryBarrier(); inst = t; } } }\n    return inst;\n  }\n}\n', 'D:\\p\\a.cs')).toEqual([])
  expect(art('class T {\n  static readonly Lazy<T> inst = new(() => new T());\n  static T Get() => inst.Value;\n}\n', 'D:\\p\\a.cs')).toEqual([])
  expect(art('class T {\n  static T inst;\n  static T Get() {\n    lock (o) { if (inst == null) inst = new T(); }\n    return inst;\n  }\n}\n', 'D:\\p\\a.cs')).toEqual([])
  expect(art('class T {\n  static T inst;\n  static T Get() {\n    // if (inst == null) { lock (o) { if (inst == null) inst = new T(); } }\n    return inst;\n  }\n}\n', 'D:\\p\\a.cs')).toEqual([])
})

test('Parallel: Monitor.Enter ohne finally mit Monitor.Exit ist rot - Juliet CWE667 und CWE404', () => {
  // Juliet CWE667 basic_01 Bad und CWE404 helperBad: Exit nicht in finally
  const bad = 'class T {\n  public void Bad() {\n    Monitor.Enter(badLock);\n    IO.WriteLine("x");\n    Monitor.Exit(badLock);\n  }\n}\n'
  expect(art(bad, 'D:\\p\\a.cs')).toEqual([`${M}!@3:5`])
  expect(art('class T {\n  void A() {\n    if (Monitor.TryEnter(o)) { Tu(); }\n  }\n}\n', 'D:\\p\\a.cs')).toEqual([`${M}!@3:9`])
  // Exit im try- bzw. catch-Block statt in finally: wirft Tu(), wird nie entsperrt
  expect(art('class T {\n  void A() {\n    try { Monitor.Enter(o); Tu(); Monitor.Exit(o); } catch (Exception) { Monitor.Exit(o); throw; }\n  }\n}\n', 'D:\\p\\a.cs')).toEqual([`${M}!@3:11`])
  expect(logParallelBefunde(bad, 'D:\\p\\a.cs')[0]?.text).toContain('finally')
})

test('Parallel: Monitor - mit finally, mit lock und im Kommentar still', () => {
  // Juliet CWE667 basic_01 Good1: FIX "Unlock the lock within a finally block"
  expect(art('class T {\n  public void Good1() {\n    Monitor.Enter(goodLock);\n    try\n    {\n      IO.WriteLine("x");\n    }\n    finally\n    {\n      Monitor.Exit(goodLock);\n    }\n  }\n}\n', 'D:\\p\\a.cs')).toEqual([])
  expect(art('class T {\n  void A() {\n    bool t = false;\n    try { Monitor.Enter(o, ref t); Tu(); } finally { if (t) Monitor.Exit(o); }\n  }\n}\n', 'D:\\p\\a.cs')).toEqual([])
  expect(art('class T {\n  void A() {\n    lock (o) { Tu(); }\n    // Monitor.Enter(o);\n    var s = "Monitor.Enter(o)";\n  }\n}\n', 'D:\\p\\a.cs')).toEqual([])
})

test('Parallel: Thread.Sleep in einer async-Methode oder async-Lambda ist Hinweis', () => {
  const k = 'class K {\n  async Task Laden() {\n    Thread.Sleep(100);\n  }\n  void Knopf() {\n    Task.Run(async () => { Thread.Sleep(5); await Task.Delay(1); });\n    b.Click += async (s, e) => { Thread.Sleep(5); };\n  }\n}\n'
  expect(art(k, 'D:\\p\\a.cs')).toEqual([`${Z}@3:5`, `${Z}@6:28`, `${Z}@7:34`])
  expect(logParallelBefunde(k, 'D:\\p\\a.cs')[0]?.text).toContain('Task.Delay')
})

test('Parallel: Thread.Sleep - ohne async, im nicht-async Lambda, Task.Delay und Kommentar still', () => {
  const k = 'class K {\n  void Warten() { Thread.Sleep(100); }\n  async Task A() {\n    await Task.Run(() => Thread.Sleep(5));\n    await Task.Run(() => { Thread.Sleep(5); });\n    void Lokal() { Thread.Sleep(1); }\n    await Task.Delay(10);\n    // Thread.Sleep(1);\n    var s = "Thread.Sleep(1)";\n  }\n}\n'
  expect(art(k, 'D:\\p\\a.cs')).toEqual([])
})

test('Prüfen dann benutzen: Temp-Ordner rot in C#, Python und JS; exklusiv angelegt still; sonst ohne try ein Hinweis', () => {
  const pr = (text: string, file: string) => logParallelBefunde(text, file).filter(f => f.code.startsWith('PARALLEL-PRUEFEN')).map(f => `${f.code}${f.schwer ? '!' : ''}@${f.line}`)
  const T = 'PARALLEL-PRUEFEN-TEMP'
  const H = 'PARALLEL-PRUEFEN-DANN-BENUTZEN'
  // C#: Pfad aus dem Temp-Ordner, erst geprüft, dann geschrieben
  expect(pr(cs('    var p = Path.Combine(Path.GetTempPath(), "a.txt");\n    if (!File.Exists(p))\n      File.WriteAllText(p, "x");'), 'D:\\p\\a.cs')).toEqual([`${T}!@5`])
  expect(pr(cs('    var p = Environment.GetEnvironmentVariable("TEMP") + "\\\\a.txt";\n    if (!File.Exists(p)) { using var s = new FileStream(p, FileMode.Create); }'), 'D:\\p\\a.cs')).toEqual([`${T}!@4`])
  // auch in try bleibt das Unterschieben möglich: rot
  expect(pr(cs('    var p = Path.GetTempPath() + "a";\n    try { if (File.Exists(p)) File.Delete(p); } catch (IOException) { }'), 'D:\\p\\a.cs')).toEqual([`${T}!@4`])
  // exklusiv angelegt: still
  expect(pr(cs('    var p = Path.Combine(Path.GetTempPath(), "a.txt");\n    if (!File.Exists(p)) { using var s = new FileStream(p, FileMode.CreateNew); }'), 'D:\\p\\a.cs')).toEqual([])
  // eigener Ordner: nur Hinweis ohne try, mit try still
  expect(pr(cs('    var p = Path.Combine(ordner, "a.txt");\n    if (File.Exists(p)) text = File.ReadAllText(p);'), 'D:\\p\\a.cs')).toEqual([`${H}@4`])
  expect(pr(cs('    var p = Path.Combine(ordner, "a.txt");\n    try { if (File.Exists(p)) text = File.ReadAllText(p); } catch (IOException e) { Log(e); }'), 'D:\\p\\a.cs')).toEqual([])
  // ein anderer Pfad als der geprüfte zählt nicht; nur Prüfen ohne Benutzen auch nicht
  expect(pr(cs('    if (File.Exists(a)) File.ReadAllText(b);\n    if (File.Exists(c)) Log("da");'), 'D:\\p\\a.cs')).toEqual([])
  // Python
  expect(pr('import os, tempfile\ndef f():\n    p = os.path.join(tempfile.gettempdir(), "a.txt")\n    if not os.path.exists(p):\n        with open(p, "w") as h:\n            h.write("x")\n', 'D:\\p\\a.py')).toEqual([`${T}!@5`])
  expect(pr('import os, tempfile\ndef f():\n    p = os.path.join(tempfile.gettempdir(), "a.txt")\n    if not os.path.exists(p):\n        with open(p, "x") as h:\n            h.write("x")\n', 'D:\\p\\a.py')).toEqual([])
  expect(pr('import os\ndef f(p):\n    if os.path.exists(p):\n        os.remove(p)\n', 'D:\\p\\a.py')).toEqual([`${H}@4`])
  expect(pr('import os\ndef f(p):\n    try:\n        if os.path.exists(p):\n            os.remove(p)\n    except OSError as e:\n        print(e)\n', 'D:\\p\\a.py')).toEqual([])
  expect(pr('def f(pfad):\n    if pfad.exists():\n        return pfad.read_text()\n', 'D:\\p\\a.py')).toEqual([`${H}@3`])
  // JavaScript
  expect(pr("const os = require('os')\nfunction f() {\n  const p = os.tmpdir() + '/a.txt'\n  if (!fs.existsSync(p)) fs.writeFileSync(p, 'x')\n}\n", 'D:\\p\\a.js')).toEqual([`${T}!@4`])
  expect(pr("function f() {\n  const p = os.tmpdir() + '/a.txt'\n  if (!fs.existsSync(p)) fs.writeFileSync(p, 'x', { flag: 'wx' })\n}\n", 'D:\\p\\a.js')).toEqual([])
  // Prüfdateien nur Hinweis, bewusste Stelle still, Kommentare zählen nicht
  expect(pr(cs('    var p = Path.GetTempPath() + "a";\n    if (!File.Exists(p)) File.WriteAllText(p, "x");'), 'D:\\p\\Tests\\a.cs')).toEqual([`${T}@4`])
  expect(pr(cs('    var p = Path.GetTempPath() + "a";\n    if (!File.Exists(p)) File.WriteAllText(p, "x"); // code-waechter:ok SICHERHEIT Probe'), 'D:\\p\\a.cs')).toEqual([])
  expect(pr(cs('    // if (File.Exists(p)) File.Delete(p);'), 'D:\\p\\a.cs')).toEqual([])
  // Gegenprüfung 30.11.2026: eine Zuweisung in einer anderen Methode zählt nicht; eine =>-Methode endet an ihrer Anweisung
  expect(pr('class K {\n  void A() { var p = Path.GetTempPath(); Log(p); }\n  void B(string p) { if (File.Exists(p)) File.Delete(p); }\n}\n', 'D:\\p\\a.cs')).toEqual([`${H}@3`])
  expect(pr('import os, tempfile\ndef a():\n    pfad = os.path.join(tempfile.gettempdir(), "x")\ndef b(pfad):\n    if os.path.exists(pfad):\n        os.remove(pfad)\n', 'D:\\p\\a.py')).toEqual([`${H}@6`])
  expect(pr('class K {\n  bool Da(string p) => File.Exists(p);\n  void Weg(string p) { File.Delete(p); }\n}\n', 'D:\\p\\a.cs')).toEqual([])
  expect(pr('class K {\n  string Lies(string p) => File.Exists(p) ? File.ReadAllText(p) : "";\n}\n', 'D:\\p\\a.cs')).toEqual([`${H}@2`])
  // ein Kommentar hinter der Zuweisung ist keine Herkunft
  expect(pr('import os\ndef f(ordner):\n    p = os.path.join(ordner, "a.txt")  # nicht nach %TEMP%\n    if os.path.exists(p):\n        os.remove(p)\n', 'D:\\p\\a.py')).toEqual([`${H}@5`])
  // weitere Temp-Quellen: process.env.TEMP, tempfile.mktemp, eine Zwischenvariable, Zuweisung mit Typangabe
  expect(pr("function f() {\n  const p = process.env.TEMP + '/a.txt'\n  if (!fs.existsSync(p)) fs.writeFileSync(p, 'x')\n}\n", 'D:\\p\\a.js')).toEqual([`${T}!@3`])
  expect(pr('import os, tempfile\ndef f():\n    p = tempfile.mktemp()\n    if not os.path.exists(p):\n        open(p, "w").close()\n', 'D:\\p\\a.py')).toEqual([`${T}!@5`])
  expect(pr(cs('    var dir = Path.GetTempPath();\n    var p = Path.Combine(dir, "a.txt");\n    if (!File.Exists(p)) File.WriteAllText(p, "x");'), 'D:\\p\\a.cs')).toEqual([`${T}!@5`])
  expect(pr("function f(): void {\n  const p: string = os.tmpdir() + '/a'\n  if (!fs.existsSync(p)) fs.writeFileSync(p, 'x')\n}\n", 'D:\\p\\a.ts')).toEqual([`${T}!@3`])
  expect(pr('import os, tempfile\ndef f():\n    p: str = tempfile.gettempdir() + "/a"\n    if not os.path.exists(p):\n        os.remove(p)\n', 'D:\\p\\a.py')).toEqual([`${T}!@5`])
  // ein eigener Unterordner mit Zufallsnamen ist die sichere Lösung: nicht rot (ohne try ein Hinweis)
  expect(pr(cs('    var ordner = Path.Combine(Path.GetTempPath(), "X", Path.GetRandomFileName());\n    var p = Path.Combine(ordner, "a.txt");\n    if (File.Exists(p)) File.Delete(p);'), 'D:\\p\\a.cs')).toEqual([`${H}@5`])
  expect(pr('import os, tempfile\ndef f():\n    d = tempfile.mkdtemp()\n    p = os.path.join(d, "a.txt")\n    if os.path.exists(p):\n        os.remove(p)\n', 'D:\\p\\a.py')).toEqual([`${H}@6`])
})

test('Regeln: Prüfdateien nur Hinweise, bewusste Stellen still, nur C#, Python und JS/TS', () => {
  const rot = cs('    _logger.LogInformation(Request.Query["a"]);')
  expect(art(rot, 'D:\\p\\Tests\\a.cs')).toEqual([`${L}@3:5`])
  expect(art(rot, 'D:\\p\\a.test.cs')).toEqual([`${L}@3:5`])
  expect(art(cs('    _logger.LogInformation(Request.Query["a"]); // code-waechter:ok SICHERHEIT (Probe)'), 'D:\\p\\a.cs')).toEqual([])
  for (const datei of ['a.cs', 'a.py', 'a.js', 'a.mjs', 'a.cjs', 'a.ts', 'a.tsx', 'a.jsx']) expect(LOG_PARALLEL_DATEI.test(datei)).toBe(true)
  for (const datei of ['a.txt', 'a.xml', 'a.cpp', 'a.ps1', 'a.md']) {
    expect(LOG_PARALLEL_DATEI.test(datei)).toBe(false)
    expect(art(rot, `D:\\p\\${datei}`)).toEqual([])
  }
})
