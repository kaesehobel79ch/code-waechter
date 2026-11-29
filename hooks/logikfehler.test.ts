import { expect, test } from 'claude-code/testing'
import { setLang } from './i18n'
import { LOGIKFEHLER_DATEI, logikfehlerBefunde } from './logikfehler'

// Erwartungen aus dem Bauauftrag Welle 1 (28.11.2026) und den Lückenlisten (Luecken_Uebergreifend.txt
// L02, L11, L12, L13): die Beispiele dort sind die roten Fälle; ähnliche richtige Stellen und Text in Kommentaren und Zeichenketten
// bleiben still. "!" = rot (schwer), ohne "!" = Hinweis; @Zeile:Spalte = Anfang des Ausdrucks, Schlüsselwort oder Aufruf.
const art = (text: string, file: string) => logikfehlerBefunde(text, file).map(f => `${f.code}${f.schwer ? '!' : ''}@${f.line}:${f.col}`)
const V = 'LOGIK-SELBSTVERGLEICH'
const Z = 'LOGIK-SELBSTZUWEISUNG'
const G = 'LOGIK-GLEICHE-ZWEIGE'
const E = 'LOGIK-ENDLOS'
const R = 'LOGIK-REKURSION'
const B = 'LOGIK-GRENZE'

test('Logik: gleicher Ausdruck auf beiden Seiten von Vergleich, &&/||, - und / ist rot', () => {
  setLang('de')
  expect(art('if (p.X == p.X) f();', 'D:\\p\\a.cs')).toEqual([`${V}!@1:5`])
  expect(art('var d = a.y - a.y;', 'D:\\p\\a.cs')).toEqual([`${V}!@1:9`])
  expect(art('var q = a.b / a.b;', 'D:\\p\\a.cs')).toEqual([`${V}!@1:9`])
  expect(art('return left.Width == left.Width;', 'D:\\p\\a.cs')).toEqual([`${V}!@1:8`])
  expect(art('if (o.ok && o.ok) go();', 'D:\\p\\a.ts')).toEqual([`${V}!@1:5`])
  expect(art('if (v.n < v.n) {}', 'D:\\p\\a.cpp')).toEqual([`${V}!@1:5`])
  expect(art('int n = arr[i] - arr[i];', 'D:\\p\\a.c')).toEqual([`${V}!@1:9`])
  expect(art('x = a.b == a.b\n', 'D:\\p\\a.py')).toEqual([`${V}!@1:5`])
  expect(art('y = s.a or s.a\n', 'D:\\p\\a.py')).toEqual([`${V}!@1:5`])
  const f = logikfehlerBefunde('if (p.X == p.X) f();', 'D:\\p\\a.cs')[0]
  expect(f?.text).toContain('Kopierfehler')
  expect(f?.text).toContain('«p.X»')
})

test('Logik: Selbstvergleich - ähnliche, richtige Stellen bleiben still', () => {
  for (const [text, datei] of [
    ['if (p.X == q.X) f();', 'a.cs'],
    ['if (r.Next() == r.Next()) f();', 'a.cs'],
    ['bool b = a * b == b;', 'a.cs'],
    ['bool b = (int)a == a;', 'a.cs'],
    ['List<List<string>> x = new List<List<string>>();', 'a.cs'],
    ['public Sitzung(Action<Action> auf) { }', 'a.cs'],
    ['if (5 == 5) f();', 'a.cs'],
    ['var s = "a.b == a.b"; // a.b == a.b', 'a.cs'],
    ['#if A == A\n#endif\n', 'a.cs'],
    ['#if (A.B == A.B)\n#endif\n', 'a.cs'],
    ['#if (A.B == A.B)\n#endif\n', 'a.cpp'],
    ['// if (a.b == a.b) f();\n/* if (a.b == a.b) f(); */', 'a.cs'],
    ['# if a.b == a.b:\ns = "if (a.b == a.b)"\n', 'a.py'],
    ['// if (a.b == a.b) f();\nconst s = `${x} (a.b == a.b)`', 'a.ts'],
    ['auto s = R"(a" + (b.c == b.c) + "d)";', 'a.cpp'],
    ['auto s = R"trenn(\n"a.b == a.b"\n)trenn";', 'a.cpp'],
    ['if name and name not in namen:\n    pass\n', 'a.py'],
    ['if k["a"] and k["a"] not in kette:\n    pass\n', 'a.py'],
    ['list<list<int> > daten;', 'a.cpp'],
    ['auto s = R"(a.b == a.b)";', 'a.cpp'],
    ['const t = i++ - i++;', 'a.js'],
  ]) expect(art(text ?? '', `D:\\p\\${datei}`)).toEqual([])
})

test('Logik: x != x bei einem einfachen Namen oder mit NaN im Kommentar ist ein Hinweis (Prüfung auf NaN)', () => {
  expect(art('if (x != x) f();', 'D:\\p\\a.cs')).toEqual([`${V}@1:5`])
  expect(art('return e !== e && t !== t', 'D:\\p\\a.js')).toEqual([`${V}@1:8`, `${V}@1:19`])
  expect(art('if (v.a != v.a) // NaN-Prüfung\n  f();', 'D:\\p\\a.cs')).toEqual([`${V}@1:5`])
  expect(art('ok = v.a == v.a  # NaN\n', 'D:\\p\\a.py')).toEqual([`${V}@1:6`])
  expect(art('if (v.a != v.a) f();', 'D:\\p\\a.cs')).toEqual([`${V}!@1:5`])
  expect(logikfehlerBefunde('if (x != x) f();', 'D:\\p\\a.cs')[0]?.text).toContain('NaN')
})

test('Logik: Selbstzuweisung x = x ist rot', () => {
  expect(art('x = x;', 'D:\\p\\a.cs')).toEqual([`${Z}!@1:1`])
  expect(art('this.a = this.a;', 'D:\\p\\a.ts')).toEqual([`${Z}!@1:1`])
  expect(art('let a = 1\nb.c = b.c\nfoo()', 'D:\\p\\a.js')).toEqual([`${Z}!@2:1`])
  expect(art('void F() { m.X = m.X; }', 'D:\\p\\a.cs')).toEqual([`${Z}!@1:12`])
  expect(art('if (ok) wert = wert;', 'D:\\p\\a.cpp')).toEqual([`${Z}!@1:9`])
  expect(art('self.a = self.a\n', 'D:\\p\\a.py')).toEqual([`${Z}!@1:1`])
  expect(art('def f(self):\n    self.a = self.a\n', 'D:\\p\\a.py')).toEqual([`${Z}!@2:5`])
})

test('Logik: Selbstzuweisung - Initialisierer, Klassenrumpf und Schlüsselwort bleiben still', () => {
  for (const [text, datei] of [
    ['var o = new Foo { A = A, B = B };', 'a.cs'],
    ['var o = new Foo() { A = A };', 'a.cs'],
    ['var p = q with { A = A };', 'a.cs'],
    ['x = y;', 'a.cs'],
    ['x = x + 1;', 'a.js'],
    ['const { a = a } = o', 'a.js'],
    ['class K:\n    x = x\n', 'a.py'],
    ['f(x=x)\n', 'a.py'],
    ['// x = x;\nvar s = "x = x;";', 'a.cs'],
  ]) expect(art(text ?? '', `D:\\p\\${datei}`)).toEqual([])
})

test('Logik: if/else und ?: mit gleichem Rumpf in beiden Zweigen sind rot', () => {
  expect(art('if (c) { f(1); } else { f(1); }', 'D:\\p\\a.cs')).toEqual([`${G}!@1:18`])
  expect(art('if (c) { f(); // eins\n} else { f(); // zwei\n}', 'D:\\p\\a.cs')).toEqual([`${G}!@2:3`])
  expect(art('if (c) f(); else f();', 'D:\\p\\a.js')).toEqual([`${G}!@1:13`])
  expect(art('var x = c ? a.b : a.b;', 'D:\\p\\a.cs')).toEqual([`${G}!@1:11`])
  expect(art('int m = c ? x : x;', 'D:\\p\\a.cpp')).toEqual([`${G}!@1:11`])
  expect(art('if c:\n    f()\nelse:\n    f()\n', 'D:\\p\\a.py')).toEqual([`${G}!@3:1`])
  expect(art('if c: f()\nelse: f()\n', 'D:\\p\\a.py')).toEqual([`${G}!@2:1`])
  expect(art('y = b if c else b\n', 'D:\\p\\a.py')).toEqual([`${G}!@1:7`])
})

test('Logik: dieselbe Bedingung zweimal in einer if/else-if- bzw. if/elif-Kette ist rot', () => {
  expect(art('if (a) f(); else if (b) g(); else if (a) h();', 'D:\\p\\a.js')).toEqual([`${G}!@1:39`])
  expect(art('if (x == 1) { } else if (x == 2) { } else if (x == 1) { }', 'D:\\p\\a.cs')).toEqual([`${G}!@1:47`])
  expect(art('if a:\n    p()\nelif a:\n    q()\n', 'D:\\p\\a.py')).toEqual([`${G}!@3:6`])
  expect(logikfehlerBefunde('if a:\n    p()\nelif a:\n    q()\n', 'D:\\p\\a.py')[0]?.text).toContain('nie erreicht')
})

test('Logik: gleiche Zweige - ähnliche, richtige Stellen bleiben still', () => {
  for (const [text, datei] of [
    ['string s = (leer ? "" : " ");', 'a.cs'],
    ['const re = isVb ? /\\.vbproj$/i : /\\.fsproj$/i', 'a.ts'],
    ['if (x) c++\nelse if (/^\\s+GELB/.test(z)) a++\nelse if (/^\\s+ROT/.test(z)) b++\n', 'a.ts'],
    ['if (c) f(); else g();', 'a.cs'],
    ['int? x = c ? a : b;', 'a.cs'],
    ['function f(x?: number) {}', 'a.ts'],
    ['d = "" if t else " "\n', 'a.py'],
    ['if a:\n    p()\nelif b:\n    p()\n', 'a.py'],
    ['if c:\n    f()\nelse:\n    g()\n', 'a.py'],
  ]) expect(art(text ?? '', `D:\\p\\${datei}`)).toEqual([])
})

test('Logik: Endlosschleife ohne Ausgang ist rot', () => {
  expect(art('while (true) { f(); }', 'D:\\p\\a.cs')).toEqual([`${E}!@1:1`])
  expect(art('for (;;) { g(); }', 'D:\\p\\a.c')).toEqual([`${E}!@1:1`])
  expect(art('while (1) g();', 'D:\\p\\a.c')).toEqual([`${E}!@1:1`])
  expect(art('for (int i = 0; ; i++) { f(i); }', 'D:\\p\\a.cs')).toEqual([`${E}!@1:1`])
  expect(art('do { g() } while (true)', 'D:\\p\\a.js')).toEqual([`${E}!@1:1`])
  // break einer inneren Schleife oder eines switch, return einer inneren Funktion zählen nicht
  expect(art('while (true) { for (;;) { break; } }', 'D:\\p\\a.cs')).toEqual([`${E}!@1:1`])
  expect(art('while (true) { switch (x) { case 1: break; } }', 'D:\\p\\a.cs')).toEqual([`${E}!@1:1`])
  expect(art('while (true) { Action a = () => { return; }; }', 'D:\\p\\a.cs')).toEqual([`${E}!@1:1`])
  expect(art('while True:\n    g()\n', 'D:\\p\\a.py')).toEqual([`${E}!@1:1`])
  expect(art('while 1:\n    for x in y:\n        break\n', 'D:\\p\\a.py')).toEqual([`${E}!@1:1`])
  expect(art('while True:\n    def h():\n        return 1\n', 'D:\\p\\a.py')).toEqual([`${E}!@1:1`])
  expect(logikfehlerBefunde('while (true) { f(); }', 'D:\\p\\a.cs')[0]?.text).toContain('hängt')
})

test('Logik: Endlosschleife mit Ausgang und gewöhnliche Schleifen bleiben still', () => {
  for (const [text, datei] of [
    ['while (true) { if (x) break; }', 'a.cs'],
    ['while (true) { if (x) return; }', 'a.cs'],
    ['while (true) { throw new X(); }', 'a.cs'],
    ['while (1) { if (e) goto ende; }', 'a.c'],
    ['while (true) { yield return null; }', 'a.cs'],
    ['for (;;) { if (x) exit(0); }', 'a.c'],
    ['while (true) { token.ThrowIfCancellationRequested(); }', 'a.cs'],
    ['while (true) { Environment.Exit(1); }', 'a.cs'],
    ['aussen: for (;;) { for (;;) { break aussen } }', 'a.js'],
    ['while (x) { f(); }', 'a.cs'],
    ['// while (true) { }\nvar s = "while (true) { }";', 'a.cs'],
    ['while True:\n    if x:\n        break\n', 'a.py'],
    ['while True:\n    raise X()\n', 'a.py'],
    ['while True:\n    sys.exit(1)\n', 'a.py'],
    ['while True:\n    yield 1\n', 'a.py'],
  ]) expect(art(text ?? '', `D:\\p\\${datei}`)).toEqual([])
})

test('Logik: Rekursion ohne vorherige Bedingung ist ein Hinweis', () => {
  expect(art('int F(int x) { return F(x); }', 'D:\\p\\a.cs')).toEqual([`${R}@1:23`])
  expect(art('public int Wert { get => Wert; }', 'D:\\p\\a.cs')).toEqual([`${R}@1:26`])
  expect(art('public string Name { get { return _n; } set { Name = value; } }', 'D:\\p\\a.cs')).toEqual([`${R}@1:47`])
  expect(art('public int Wert => Wert;', 'D:\\p\\a.cs')).toEqual([`${R}@1:20`])
  expect(art('void Laufen() { Laufen(); }', 'D:\\p\\a.cpp')).toEqual([`${R}@1:17`])
  expect(art('function f(x) { return f(x) }', 'D:\\p\\a.js')).toEqual([`${R}@1:24`])
  expect(art('class A { get name() { return this.name } }', 'D:\\p\\a.ts')).toEqual([`${R}@1:36`])
  expect(art('const g = (n) => g(n)\n', 'D:\\p\\a.js')).toEqual([`${R}@1:18`])
  expect(art('def f(x):\n    return f(x)\n', 'D:\\p\\a.py')).toEqual([`${R}@2:12`])
  expect(art('class K:\n    @property\n    def name(self):\n        return self.name\n', 'D:\\p\\a.py')).toEqual([`${R}@4:16`])
  expect(art('class K:\n    @name.setter\n    def name(self, v):\n        self.name = v\n', 'D:\\p\\a.py')).toEqual([`${R}@4:9`])
  expect(logikfehlerBefunde('public int Wert { get => Wert; }', 'D:\\p\\a.cs')[0]?.text).toContain('Stapelüberlauf')
})

test('Logik: Rekursion mit Bedingung, Überladung, Rückruf oder gleichnamigem Typ bleibt still', () => {
  for (const [text, datei] of [
    ['int F(int x) { if (x < 1) return 0; return F(x - 1); }', 'a.cs'],
    ['void Tick(int n) { if (stop) return; Tick(n); }', 'a.cs'],
    ['function f(n) { if (n < 1) return 0; return f(n - 1) }', 'a.js'],
    ['int g(int n) { return n > 0 ? g(n) : 0; }', 'a.cpp'],
    ['void Log(string s) => Log(s, 0);', 'a.cs'],
    ['void Save(string p) { Save(p, true); }', 'a.cs'],
    ['public string Name { get => _n; set { _n = value; OnChanged(nameof(Name)); } }', 'a.cs'],
    ['static string Version { get { Version? v = A.V; return v?.ToString() ?? ""; } }', 'a.cs'],
    ['override void F(int x) { base.F(x); }', 'a.cs'],
    ['function walk(n) { n.kids.forEach(k => walk(k)) }', 'a.js'],
    ['function e(e) { return e(1) }', 'a.js'],
    ['class K(B):\n    def f(self, x):\n        return super().f(x)\n', 'a.py'],
    ['def f(n):\n    return f(n - 1) if n else 0\n', 'a.py'],
    ['def f(n):\n    if n < 1:\n        return 0\n    return f(n - 1)\n', 'a.py'],
    ['class K:\n    def open(self):\n        return open("x")\n', 'a.py'],
  ]) expect(art(text ?? '', `D:\\p\\${datei}`)).toEqual([])
})

test('Logik: Schleife bis einschliesslich der Länge mit Zugriff x[i] ist ein Hinweis', () => {
  expect(art('for (int i = 0; i <= a.Length; i++) { s += a[i]; }', 'D:\\p\\a.cs')).toEqual([`${B}@1:17`])
  expect(art('for (let i = 0; i <= arr.length; i++) t += arr[i];', 'D:\\p\\a.js')).toEqual([`${B}@1:17`])
  expect(art('for (var k = 0; k <= liste.Count; k++) Use(liste[k]);', 'D:\\p\\a.cs')).toEqual([`${B}@1:17`])
  expect(art('for (size_t i = 0; i <= v.size(); ++i) sum += v[i];', 'D:\\p\\a.cpp')).toEqual([`${B}@1:20`])
  expect(art('for i in range(len(xs) + 1):\n    print(xs[i])\n', 'D:\\p\\a.py')).toEqual([`${B}@1:5`])
  expect(art('while i <= len(xs):\n    print(xs[i])\n', 'D:\\p\\a.py')).toEqual([`${B}@1:7`])
  expect(logikfehlerBefunde('for (int i = 0; i <= a.Length; i++) { s += a[i]; }', 'D:\\p\\a.cs')[0]?.text).toContain('eins zu viel')
})

test('Logik: Grenze - richtige Schleifen bleiben still', () => {
  for (const [text, datei] of [
    ['for (int i = 0; i < a.Length; i++) { s += a[i]; }', 'a.cs'],
    ['for (int i = 0; i <= a.Length - 1; i++) { s += a[i]; }', 'a.cs'],
    ["for (int i = 0; i <= g.Length; i++) { char z = i < g.Length ? g[i] : ' '; }", 'a.cs'],
    ['for (int i = 0; i <= a.Length; i++) { s += b[i]; }', 'a.cs'],
    ['for i in range(len(xs)):\n    print(xs[i])\n', 'a.py'],
    ['for i in range(1, len(xs) + 1):\n    print(xs[i - 1])\n', 'a.py'],
  ]) expect(art(text ?? '', `D:\\p\\${datei}`)).toEqual([])
})

test('Logik: alle genannten Dateiarten, andere nicht; OK-Vermerk und englische Meldung', () => {
  for (const e of ['cs', 'js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'c', 'cpp', 'cc', 'cxx', 'h', 'hpp']) {
    expect(art('if (a.b == a.b) f();', `D:\\p\\datei.${e}`)).toEqual([`${V}!@1:5`])
    expect(LOGIKFEHLER_DATEI.test(`D:\\p\\datei.${e}`)).toBe(true)
  }
  expect(art('if a.b == a.b:\n    f()\n', 'D:\\p\\datei.py')).toEqual([`${V}!@1:4`])
  expect(LOGIKFEHLER_DATEI.test('D:\\p\\datei.py')).toBe(true)
  for (const e of ['txt', 'xml', 'java', 'ps1', 'md']) {
    expect(art('if (a.b == a.b) f();', `D:\\p\\datei.${e}`)).toEqual([])
    expect(LOGIKFEHLER_DATEI.test(`D:\\p\\datei.${e}`)).toBe(false)
  }
  expect(art('x = x; // code-waechter:ok SICHERHEIT bewusst', 'D:\\p\\a.cs')).toEqual([])
  setLang('en')
  expect(logikfehlerBefunde('x = x;', 'D:\\p\\a.cs')[0]?.text).toContain('assigned to itself')
  setLang('de')
  expect(logikfehlerBefunde('x = x;', 'D:\\p\\a.cs')[0]?.text).toContain('sich selbst zugewiesen')
})
