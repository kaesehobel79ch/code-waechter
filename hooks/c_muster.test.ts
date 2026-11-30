import { expect, test } from 'claude-code/testing'
import { setLang } from './i18n'
import { cmusterBefunde } from './c_muster'

// Erwartungen aus dem Bauauftrag Welle 1 (28.11.2026) und Lueckenanalyse\Luecken_C_Cpp.txt (L04, L05, L07, L08, L10), dazu
// Microsoft-Doku: CreateFileW/FindFirstFileW geben bei Fehler INVALID_HANDLE_VALUE zurück; C6308 (p = realloc(p, n) verliert den
// alten Block); C28719 (Banned Functions: scanf ohne Grenze, strncpy). Kommentare, Zeichenketten und #if 0 zählen nie.
const art = (zeilen: string[], file = 'D:\\p\\a.cpp') =>
  cmusterBefunde(zeilen.join('\n'), file).map(f => `${f.code}${f.schwer ? '!' : ''}@${f.line}`)

test('C-UEBERLAUF2: scanf-Familie mit %s, %S oder %[ ohne Breite ist rot', () => {
  setLang('de')
  expect(art([
    'void f(FILE* d, const char* zeile) {',
    '  char a[64]; wchar_t w[64]; int n;',
    '  scanf("%s", a);',
    '  sscanf(zeile, "%d %s", &n, a);',
    '  fscanf(d, "%[^\\n]", a);',
    '  wscanf(L"%ls", w);',
    '  _stscanf(zeile, _T("%S"), w);',
    '  std::sscanf(zeile, "x" "%s", a);',
    '}',
  ])).toEqual(['C-UEBERLAUF2!@3', 'C-UEBERLAUF2!@4', 'C-UEBERLAUF2!@5', 'C-UEBERLAUF2!@6', 'C-UEBERLAUF2!@7', 'C-UEBERLAUF2!@8'])
  const f = cmusterBefunde('void f(){ char a[8]; scanf("%s", a); }', 'D:\\p\\a.c')[0]
  expect(f?.text).toContain('«%s»')
  expect(f?.col).toBe(22)
})

test('C-UEBERLAUF2: mit Breite, mit *, ohne Text-Umwandlung, scanf_s und fremde Methoden bleiben still', () => {
  expect(art([
    'void f(const char* zeile) {',
    '  char a[64]; int n;',
    '  scanf("%63s", a);',
    '  scanf("%*s %d", &n);',
    '  sscanf(zeile, "%d%%s", &n);',
    '  scanf("%d %c", &n, a);',
    '  scanf_s("%s", a, 64);',
    '  leser.scanf("%s", a);',
    '  meinscanf("%s", a);',
    '  sscanf(zeile, format, a);',
    '}',
  ])).toEqual([])
})

test('C-UEBERLAUF2: strncpy ohne Endnull ist ein Hinweis, mit ziel[...] = 0 danach still', () => {
  expect(art([
    'void f(const char* s) {',
    '  char a[16]; wchar_t w[16];',
    '  strncpy(a, s, sizeof(a));',
    '  wcsncpy(w, L"x", 16);',
    '}',
    'void g(const char* s) {',
    '  char b[16];',
    '  strncpy(b, s, sizeof(b) - 1);',
    '  b[sizeof(b) - 1] = \'\\0\';',
    '  strncpy_s(b, sizeof(b), s, _TRUNCATE);',
    '}',
  ])).toEqual(['C-UEBERLAUF2@3', 'C-UEBERLAUF2@4'])
})

test('C-PROCESS-START: Befehl aus Parameter, zusammengesetzt oder sprintf-Puffer ist rot', () => {
  expect(art([
    'void a(const char* name) { system(name); }',
    'void b(const std::string& n) { system(("del " + n).c_str()); }',
    'void c(const wchar_t* exe) {',
    '  wchar_t cmd[512];',
    '  swprintf_s(cmd, 512, L"\\"%s\\" /x", exe);',
    '  CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi);',
    '}',
    'void d(const std::wstring& arg) {',
    '  std::wstring cmd = L"werkzeug.exe " + arg;',
    '  CreateProcessW(NULL, &cmd[0], NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);',
    '}',
    'void e(LPCWSTR url) { ShellExecuteW(NULL, L"open", url, NULL, NULL, SW_SHOW); }',
    'FILE* g(const char* befehl) { return _popen(befehl, "r"); }',
    'void h(LPCSTR zeile) { WinExec(zeile, SW_HIDE); }',
    'void i(LPCWSTR pfad) {',
    '  SHELLEXECUTEINFOW sei = { sizeof(sei) };',
    '  sei.lpFile = pfad;',
    '  ShellExecuteExW(&sei);',
    '}',
    'void j(int n) { std::system(std::format("ping -n {} host", n).c_str()); }',
    'void k(const char* teil) {',
    '  std::string s = teil;',
    '  std::string cmd = s;',
    '  ::system(cmd.c_str());',
    '}',
  ])).toEqual(['C-PROCESS-START!@1', 'C-PROCESS-START!@2', 'C-PROCESS-START!@6', 'C-PROCESS-START!@10', 'C-PROCESS-START!@12',
    'C-PROCESS-START!@13', 'C-PROCESS-START!@14', 'C-PROCESS-START!@18', 'C-PROCESS-START!@20', 'C-PROCESS-START!@24'])
  const f = cmusterBefunde('void a(const char* name) { system(name); }', 'D:\\p\\a.c')[0]
  expect(f?.text).toContain('«name»')
})

test('C-PROCESS-START: fester Text oder unbekannte Herkunft bleibt Hinweis', () => {
  expect(art([
    'void a() { system("cls"); }',
    'void b() { CreateProcessW(L"C:\\\\Windows\\\\notepad.exe", nullptr, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi); }',
    'void c() {',
    '  wchar_t cmd[] = L"notepad.exe";',
    '  CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi);',
    '}',
    'void d() { ShellExecuteW(NULL, L"open", L"https://example.org", NULL, NULL, SW_SHOW); }',
    'void e() { system(g_befehl); }',
    'void f() {',
    '  wchar_t cmd[64];',
    '  wcscpy_s(cmd, 64, L"fest.exe");',
    '  CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi);',
    '}',
  ])).toEqual(['C-PROCESS-START@1', 'C-PROCESS-START@2', 'C-PROCESS-START@5', 'C-PROCESS-START@7', 'C-PROCESS-START@8', 'C-PROCESS-START@12'])
})

test('C-PROCESS-START: Kommentare, Zeichenketten, #if 0, Methoden und ähnliche Namen zählen nie', () => {
  expect(art([
    'void a(const char* n) {',
    '  // system(n);',
    '  /* CreateProcessW(nullptr, n, ...); */',
    '  puts("system(n)");',
    '  auto r = R"(system(n))";',
    '#if 0',
    '  system(n);',
    '#endif',
    '  leser.system(n);',
    '  zeiger->system(n);',
    '  mysystem(n);',
    '  meins::system(n);',
    '}',
  ])).toEqual([])
  // der #else-Zweig zählt wieder
  expect(art(['void a(const char* n) {', '#if 0', '  system(n);', '#else', '  system(n);', '#endif', '}'])).toEqual(['C-PROCESS-START!@5'])
})

test('C-HANDLE-VERGLEICH: Ergebnis von CreateFile/FindFirstFile mit NULL, 0 oder ! geprüft ist rot', () => {
  expect(art([
    'void a() {',
    '  HANDLE h = CreateFileW(L"x", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);',
    '  if (h == NULL) return;',
    '  if (!h) return;',
    '  if (NULL == h) return;',
    '  if (h) CloseHandle(h);',
    '  HANDLE s = FindFirstFileW(L"*", &fd);',
    '  if (s != 0) FindClose(s);',
    '  if (CreateFileA("y", 0, 0, NULL, OPEN_EXISTING, 0, NULL) == NULL) return;',
    '  HANDLE k;',
    '  if ((k = CreateFileW(L"z", 0, 0, NULL, OPEN_EXISTING, 0, NULL)) == nullptr) return;',
    '  this->m_h = ::CreateFile(TEXT("w"), 0, 0, NULL, OPEN_EXISTING, 0, NULL);',
    '  if (this->m_h == NULL) return;',
    '}',
  ])).toEqual(['C-HANDLE-VERGLEICH!@3', 'C-HANDLE-VERGLEICH!@4', 'C-HANDLE-VERGLEICH!@5', 'C-HANDLE-VERGLEICH!@6',
    'C-HANDLE-VERGLEICH!@8', 'C-HANDLE-VERGLEICH!@9', 'C-HANDLE-VERGLEICH!@11', 'C-HANDLE-LECK@11','C-HANDLE-VERGLEICH!@13'])
})

test('C-HANDLE-VERGLEICH: INVALID_HANDLE_VALUE, OpenProcess und ein neu zugewiesener Handle bleiben still', () => {
  expect(art([
    'void a(DWORD pid) {',
    '  HANDLE h = CreateFileW(L"x", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);',
    '  if (h == INVALID_HANDLE_VALUE) return;',
    '  if (INVALID_HANDLE_VALUE != h) CloseHandle(h);',
    '  if (!hAnders) return;',
    '  h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);',
    '  if (h == NULL) return;',
    '  CloseHandle(h);',
    '  HANDLE p = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);',
    '  if (!p) return;',
    '  CloseHandle(p);',
    '}',
  ])).toEqual([])
})

test('C-RUECKGABE: p = realloc(p, n) ist rot, Verwendung vor der NULL-Prüfung ein Hinweis', () => {
  expect(art([
    'void a(size_t n) {',
    '  char* p = (char*)malloc(16);',
    '  if (!p) return;',
    '  p = (char*)realloc(p, n);',
    '  s->daten = realloc(s->daten, n);',
    '  char* q = (char*)malloc(n);',
    '  q[0] = 0;',
    '  int* z = static_cast<int*>(calloc(n, sizeof(int)));',
    '  memset(z, 0, n);',
    '}',
  ], 'D:\\p\\a.c')).toEqual(['C-RUECKGABE!@4', 'C-RUECKGABE!@5', 'C-RUECKGABE@6', 'C-RUECKGABE@8'])
})

test('C-RUECKGABE: geprüft, zurückgegeben, freigegeben oder über eine eigene Variable bleibt still', () => {
  expect(art([
    'char* a(size_t n) { char* p = (char*)malloc(n); return p; }',
    'void b(size_t n) { char* p = malloc(n); if (p == NULL) return; p[0] = 0; free(p); }',
    'void c(size_t n) { char* p; if ((p = malloc(n)) == NULL) return; p[0] = 0; }',
    'void d(size_t n) { char* p = malloc(n); if (!p) return; }',
    'void e(size_t n) { char* p = malloc(n); if (p && n > 1) p[1] = 0; }',
    'void f(char* p, size_t n) { char* t = realloc(p, n); if (t == NULL) { free(p); return; } p = t; }',
    'void g(size_t n) { char* p = malloc(n); free(p); }',
    'void h(size_t n) { char* p = malloc(n); if (NULL != p) p[0] = 0; }',
    'void i(size_t n) { char* p = malloc(n); if (p) p[0] = 0; }',
  ], 'D:\\p\\a.c')).toEqual([])
})

test('C-HANDLE-LECK: geöffnet und in derselben Funktion nie geschlossen ist ein Hinweis', () => {
  expect(art([
    'void a() {',
    '  HANDLE h = CreateFileW(L"x", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);',
    '  ReadFile(h, buf, 10, &n, NULL);',
    '}',
    'void b() {',
    '  HKEY k;',
    '  RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &k);',
    '}',
    'void c(DWORD pid) { HANDLE p = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid); }',
    'void d() { HANDLE e = CreateEventW(NULL, TRUE, FALSE, NULL); SetEvent(e); }',
  ])).toEqual(['C-HANDLE-LECK@2', 'C-HANDLE-LECK@7', 'C-HANDLE-LECK@9', 'C-HANDLE-LECK@10'])
})

test('C-HANDLE-LECK: geschlossen, zurückgegeben, weitergegeben, Feld, Argument oder Hülle bleibt still', () => {
  expect(art([
    'void a() { HANDLE h = CreateFileW(L"x", 0, 0, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE) return; CloseHandle(h); }',
    'HANDLE b() { HANDLE h = CreateFileW(L"x", 0, 0, NULL, OPEN_EXISTING, 0, NULL); return h; }',
    'void c() { m_h = CreateFileW(L"x", 0, 0, NULL, OPEN_EXISTING, 0, NULL); }',
    'void d(PHKEY ziel) { RegOpenKeyExW(HKEY_CURRENT_USER, L"S", 0, KEY_READ, ziel); }',
    'void e() { wil::unique_handle h(CreateFileW(L"x", 0, 0, NULL, OPEN_EXISTING, 0, NULL)); }',
    'void f() { HANDLE h = CreateEventW(NULL, TRUE, FALSE, NULL); g_ereignis = h; }',
    'void g() { HKEY k; if (RegOpenKeyExW(HKEY_CURRENT_USER, L"S", 0, KEY_READ, &k) == ERROR_SUCCESS) RegCloseKey(k); }',
    'void i() { HANDLE h = CreateFileW(L"x", 0, 0, NULL, OPEN_EXISTING, 0, NULL); halter.reset(h); }',
  ])).toEqual([])
})

test('C-GROESSE-RECHNUNG: malloc(a * b) und new T[a * b] mit veränderlichem Faktor ohne Prüfung ist ein Hinweis', () => {
  expect(art([
    'void a(size_t n, size_t w, size_t h) {',
    '  int* p = (int*)malloc(n * sizeof(int));',
    '  char* q = new char[w * h];',
    '  void* r = malloc((n + 1) * sizeof(long));',
    '  free(p); free(r); delete[] q;',
    '}',
  ])).toEqual(['C-GROESSE-RECHNUNG@2', 'C-GROESSE-RECHNUNG@3', 'C-GROESSE-RECHNUNG@4'])
})

test('C-GROESSE-RECHNUNG: Konstanten, ein Faktor, Summe und vorherige Überlaufprüfung bleiben still', () => {
  expect(art([
    'constexpr size_t kMax = 64;',
    'void a(size_t n) {',
    '  void* p = malloc(16 * sizeof(int));',
    '  void* q = malloc(MAX_PATH * 2);',
    '  void* r = malloc(kMax * sizeof(int));',
    '  void* s = malloc(n);',
    '  int* t = new int[n];',
    '  void* u = malloc(n + 1);',
    '  free(p); free(q); free(r); free(s); free(u); delete[] t;',
    '}',
    'void b(size_t n) {',
    '  if (n > SIZE_MAX / sizeof(int)) return;',
    '  int* p = (int*)malloc(n * sizeof(int));',
    '  free(p);',
    '}',
    'void c(size_t n, size_t m) {',
    '  if (m != 0 && n > GRENZE / m) return;',
    '  char* p = new char[n * m];',
    '  delete[] p;',
    '}',
  ])).toEqual([])
})

test('C-Muster: gilt für alle C/C++-Dateiarten, sonst nie; Freigabe-Kennzeichen und englische Texte', () => {
  const ziel = ['void a(const char* n) { system(n); }']
  for (const e of ['c', 'cpp', 'cc', 'cxx', 'h', 'hpp', 'hxx', 'inl', 'CPP']) expect(art(ziel, `D:\\p\\a.${e}`)).toEqual(['C-PROCESS-START!@1'])
  for (const e of ['cs', 'py', 'txt', 'js', 'c.txt']) expect(art(ziel, `D:\\p\\a.${e}`)).toEqual([])
  expect(art(['void a(const char* n) { system(n); } // code-waechter:ok SICHERHEIT bewusst'])).toEqual([])
  setLang('en')
  expect(cmusterBefunde(ziel.join('\n'), 'D:\\p\\a.c')[0]?.text).toContain('starts a program')
  setLang('de')
  expect(cmusterBefunde(ziel.join('\n'), 'D:\\p\\a.c')[0]?.text).toContain('startet ein Programm')
})

test('C-Muster: Grenzfälle aus der Messung am Juliet-Prüfsatz (28.11.2026) bleiben still', () => {
  expect(art([
    // realloc(NULL, n) verliert keinen Block; auch in einem Konstruktor nach public:
    'void a() { char* p; p = NULL; p = (char*)realloc(p, 100); if (p == NULL) return; }',
    'class K {',
    'public:',
    '  K(char* n) { this->name = NULL; this->name = (char*)realloc(this->name, 8); if (this->name == NULL) exit(-1); }',
    '};',
    // Übergabe an eine eigene Funktion, die prüft bzw. schliesst; Kopie in eine andere Variable
    'void b() { char* p = (char*)calloc(20, 1); Senke(p); }',
    'void c() { HANDLE h = CreateFileW(L"x", 0, 0, NULL, OPEN_EXISTING, 0, NULL); Senke(h); }',
    'void d() { HANDLE h = CreateFileW(L"x", 0, 0, NULL, OPEN_EXISTING, 0, NULL); Senke(&h); }',
    'void e() { char* p = (char*)malloc(20); char* q = p; if (q == NULL) return; }',
    // Faktoren, die konstant sind: Ausdruck aus Zahlen, zuletzt eine Zahl zugewiesen, Obergrenze vorher geprüft
    'void f() { char* p = (char*)malloc((10+1)*sizeof(char)); free(p); }',
    'void g() { int n; n = 20; int* p = (int*)malloc(n * sizeof(int)); free(p); }',
    'void h(size_t n) { if (n < 100) { char* p = (char*)malloc(n * sizeof(char)); free(p); } }',
    'void i(size_t n) { if (n > GRENZE) return; char* p = (char*)malloc(n * 2); free(p); }',
    // strncpy mit strlen(quelle) + 1 kopiert die Endnull mit
    'void j(char* d, const char* s) { strncpy(d, s, strlen(s) + 1); }',
  ], 'D:\\p\\a.cpp')).toEqual([])
  // ähnliche Fälle, die weiter gemeldet werden: Wert vor realloc unbekannt, SetEvent benutzt den Handle nur, n > 0 ist keine Obergrenze
  expect(art([
    'void a(char* p) { p = (char*)realloc(p, 100); }',
    'void b() { HANDLE e = CreateEventW(NULL, TRUE, FALSE, NULL); SetEvent(e); }',
    'void c(size_t n) { if (n > 0) { char* p = (char*)malloc(n * 4); free(p); } }',
    'void d(char* z, const char* s) { strncpy(z, s, strlen(z) + 1); }',
  ], 'D:\\p\\a.cpp')).toEqual(['C-RUECKGABE!@1', 'C-HANDLE-LECK@2', 'C-GROESSE-RECHNUNG@3', 'C-UEBERLAUF2@4'])
})

test('C-Muster: Gegenprobe-Lücken - Puffer aus unbekanntem Wert, SizeTMult, Zifferntrenner vor dem Fund', () => {
  // sprintf-Puffer ist rot, auch wenn der eingesetzte Wert kein Parameter ist (Bauauftrag: "sprintf-Puffer")
  expect(art([
    'void a() {',
    '  char cmd[260];',
    '  sprintf_s(cmd, sizeof(cmd), "copy %s ziel", g_pfad);',
    '  system(cmd);',
    '}',
  ])).toEqual(['C-PROCESS-START!@4'])
  // Überlaufprüfung mit SizeTMult (intsafe.h) vorher: still
  expect(art(['void b(size_t n, size_t m) { size_t g; if (FAILED(SizeTMult(n, m, &g))) return; void* p = malloc(n * m); free(p); }'])).toEqual([])
  // ein Zifferntrenner in derselben Zeile darf den Fund dahinter nicht verschlucken
  expect(art(["void c(const char* n) { int x = 1'000; system(n); }"])).toEqual(['C-PROCESS-START!@1'])
})

test('C-Muster: Zifferntrenner, rohe Texte und Zeichen verschieben nichts', () => {
  expect(art([
    'void a(const char* n) {',
    "  int grosse = 1'000'000; char c = '\"';",
    '  auto r = LR"x(system(n) " )x";',
    '  system(n);',
    '}',
  ])).toEqual(['C-PROCESS-START!@4'])
})

test('C-PRUEFEN: Temp-Pfad erst geprüft, dann geöffnet - rot; exklusiv still; anderer Pfad Hinweis (CERT FIO45-C)', () => {
  // Erwartungen aus CERT FIO45-C (Beispiel "noncompliant": access, dann fopen) und der Lückenliste L18, nicht aus dem Code
  const pr = (text: string) => cmusterBefunde(text, 'D:\\p\\a.c').filter(f => f.code.startsWith('C-PRUEFEN')).map(f => `${f.code}${f.schwer ? '!' : ''}@${f.line}`)
  const T = 'C-PRUEFEN-TEMP'
  const H = 'C-PRUEFEN-DANN-BENUTZEN'
  // CERT FIO45-C, Beispiel "noncompliant": access, dann fopen
  expect(pr('void f(void) {\n  char pfad[260];\n  GetTempPathA(260, pfad);\n  strcat(pfad, "a.txt");\n  if (access(pfad, F_OK) != 0) {\n    FILE *d = fopen(pfad, "w");\n  }\n}\n')).toEqual([`${T}!@6`])
  // eine Stufe weiter gefüllt
  expect(pr('void f(void) {\n  char t[260], p[260];\n  GetTempPathW(260, t);\n  PathCombineW(p, t, L"x");\n  if (!PathFileExistsW(p)) DeleteFileW(p);\n}\n')).toEqual([`${T}!@5`])
  expect(pr('void f(void) {\n  const char *t = getenv("TMP");\n  if (_access(t, 0) == 0) remove(t);\n}\n')).toEqual([`${T}!@3`])
  expect(pr('void f() {\n  auto p = std::filesystem::temp_directory_path() / "a";\n  if (!std::filesystem::exists(p)) { FILE *d = fopen(p.c_str(), "w"); }\n}\n')).toEqual([`${T}!@3`])
  // exklusiv angelegt: still
  expect(pr('void f(void) {\n  char p[260];\n  GetTempPathA(260, p);\n  if (GetFileAttributesA(p) == INVALID_FILE_ATTRIBUTES) {\n    HANDLE h = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);\n  }\n}\n')).toEqual([])
  expect(pr('void f(void) {\n  char p[260];\n  GetTempPathA(260, p);\n  if (access(p, 0) != 0) { FILE *d = fopen(p, "wx"); }\n}\n')).toEqual([])
  // anderer Pfad: Hinweis; anderer Name als der geprüfte: nichts; Kommentar: nichts
  expect(pr('void f(const char *p) {\n  if (access(p, 0) == 0) remove(p);\n}\n')).toEqual([`${H}@2`])
  expect(pr('void f(const char *p, const char *q) {\n  if (access(p, 0) == 0) remove(q);\n}\n')).toEqual([])
  expect(pr('void f(const char *p) {\n  // if (access(p, 0) == 0) remove(p);\n}\n')).toEqual([])
  // bewusste Stelle
  expect(pr('void f(void) {\n  char p[260];\n  GetTempPathA(260, p);\n  if (access(p, 0) != 0) { FILE *d = fopen(p, "w"); } // code-waechter:ok SICHERHEIT Probe\n}\n')).toEqual([])
  // Gegenprüfung 30.11.2026: eine gemeinsame Konstante (MAX_PATH) macht einen fremden Pfad nicht zum Temp-Pfad; über .c_str() weiter
  expect(pr('void f(const char *ordner) {\n  char t[MAX_PATH];\n  GetTempPathA(MAX_PATH, t);\n  char p[MAX_PATH];\n  PathCombineA(p, ordner, "a.txt");\n  if (access(p, 0) == 0) remove(p);\n}\n')).toEqual([`${H}@6`])
  expect(pr('void f() {\n  std::string t = std::filesystem::temp_directory_path().string();\n  char p[260];\n  strcpy_s(p, 260, t.c_str());\n  if (access(p, 0) == 0) remove(p);\n}\n')).toEqual([`${T}!@5`])
})
