// Prüfprogramme, die der Code-Wächter auf Befehl selbst lädt (/waechter-werkzeuge).
// Alles kommt direkt vom Hersteller, mit fester Fassung und Prüfsumme: Dateien mit SHA-256, npm-Pakete über die mitgelieferte
// package-lock.json (npm ci, jede Fassung und Prüfsumme fest), pip-Pakete mit --require-hashes. Alles landet in einem eigenen Ordner
// der Mod. Nichts wird installiert, nichts an Windows geändert, keine Paket-Skripte laufen (npm --ignore-scripts, pip nur fertige Pakete).
//
// Checkers the Code Guard downloads on request. Everything comes straight from the vendor, pinned version and checksum,
// into the mod's own folder. Nothing is installed, Windows is not changed, no package scripts run.

import { t } from './i18n'
import { ESLINT_LOCK, ESLINT_PACKAGE, TYPESCRIPT_LOCK, TYPESCRIPT_PACKAGE } from './locks'
import { isAbsolute, resolveExe } from './prozess'

export type ToolId =
  | 'php' | 'node' | 'typescript' | 'eslint' | 'ruff' | 'phpstan' | 'lua' | 'pyyaml'
  | 'go' | 'ruby' | 'rust' | 'jre' | 'ecj' | 'kotlin' | 'sqlglot' | 'gdscript'
  | 'pyembed' | 'treesitter' | 'zig' | 'luau' | 'sass' | 'glslang' | 'dxc' | 'bicep' | 'meziantou' | 'nounsanitized'
  | 'psscriptanalyzer' | 'shellcheck' | 'mypy' | 'vsthreading' | 'unityanalyzers' | 'tseslint' | 'jscpd' | 'regexp'

type Pip = { spec: string; hashes: string[] }

type Source =
  // zip: ganzes Archiv auspacken; datei: eine Datei; tar: mit tar.exe von Windows (zip, 7z, tar.xz), nur die genannten Teile,
  // strip: so viele Ordnerebenen am Anfang weglassen
  | { art: 'zip' | 'datei'; url: string; sha256: string; name: string }
  | { art: 'tar'; url: string; sha256: string; name: string; teile: string[]; strip: number }
  // ohnePeer: Pakete, deren Partner (peerDependencies, z. B. ESLint) schon ein anderes Werkzeug mitbringt; npm ci läuft dann mit
  // --legacy-peer-deps, sonst verlangt es die Partner in der Sperrdatei (gemessen 29.11.2026: "Missing: eslint@10.16.0 from lock file").
  | { art: 'npm'; paket: string; lock: string; ohnePeer?: boolean }
  // python: feste Python-Fassung für fertige Pakete (die reine Python-Fassung des Pakets läuft dann auch unter anderen)
  | { art: 'pip'; pakete: Pip[]; python?: string }

export type ToolDef = {
  id: ToolId
  titel: string
  version: string
  mb: number
  wofuer: [string, string] // Deutsch, Englisch
  quelle: Source
  exe: string // Pfad im Werkzeugordner, an dem das Programm nach dem Laden liegt
  braucht?: ToolId[]
}

// typescript-eslint 8.74.0 mit TypeScript 6.0.3 (Lückenliste Welle 2, Rest, 29.11.2026): Paketliste und Sperrdatei für npm ci, erzeugt mit
// npm install --package-lock-only --legacy-peer-deps (29 Pakete von registry.npmjs.org, jede Prüfsumme dist.integrity nachgeprüft).
// ESLint selbst steht nicht darin (es liegt schon im Werkzeug eslint, register.tsx findet es über NODE_PATH).
const TSESLINT_PACKAGE = "{\n  \"private\": true,\n  \"dependencies\": {\n    \"typescript\": \"6.0.3\",\n    \"typescript-eslint\": \"8.74.0\"\n  }\n}\n"
const TSESLINT_LOCK = "{\n  \"name\": \"tseslint\",\n  \"lockfileVersion\": 3,\n  \"requires\": true,\n  \"packages\": {\n    \"\": {\n      \"dependencies\": {\n        \"typescript\": \"6.0.3\",\n        \"typescript-eslint\": \"8.74.0\"\n      }\n    },\n    \"node_modules/@eslint-community/eslint-utils\": {\n      \"version\": \"4.10.1\",\n      \"resolved\": \"https://registry.npmjs.org/@eslint-community/eslint-utils/-/eslint-utils-4.10.1.tgz\",\n      \"integrity\": \"sha512-cuadcxVFE8sDK6iWJbs8Sn0av2Nrh2QSGQhVlBW9AaAHqHwjWsZHT8LJ4hFGPh7ASBV2deFdM7H/DPjulmh8rg==\",\n      \"license\": \"MIT\",\n      \"dependencies\": {\n        \"eslint-visitor-keys\": \"^3.4.3\"\n      },\n      \"engines\": {\n        \"node\": \"^12.22.0 || ^14.17.0 || >=16.0.0\"\n      },\n      \"funding\": {\n        \"url\": \"https://opencollective.com/eslint\"\n      },\n      \"peerDependencies\": {\n        \"eslint\": \"^6.0.0 || ^7.0.0 || >=8.0.0\"\n      }\n    },\n    \"node_modules/@eslint-community/regexpp\": {\n      \"version\": \"4.12.4\",\n      \"resolved\": \"https://registry.npmjs.org/@eslint-community/regexpp/-/regexpp-4.12.4.tgz\",\n      \"integrity\": \"sha512-1qH3WeISXHFS8P3QI0lntHlMrlfTh1OarxlRbPNDEkSCqoyXC3apBE7MDyRKOL8HpuW48aQtff30wvEFww/4ww==\",\n      \"license\": \"MIT\",\n      \"engines\": {\n        \"node\": \"^12.0.0 || ^14.0.0 || >=16.0.0\"\n      }\n    },\n    \"node_modules/@isaacs/nonrecursive-glob-match\": {\n      \"version\": \"1.1.0\",\n      \"resolved\": \"https://registry.npmjs.org/@isaacs/nonrecursive-glob-match/-/nonrecursive-glob-match-1.1.0.tgz\",\n      \"integrity\": \"sha512-GPm/Dbvk5RLmhRnxXIa7nTpK0xtl4E0wj0MslsuNiJ1FIROU+2+9lgUC/dgF7Ey4QCWhfEsgxilMRMCdHPfDfw==\",\n      \"license\": \"BlueOak-1.0.0\"\n    },\n    \"node_modules/@typescript-eslint/eslint-plugin\": {\n      \"version\": \"8.74.0\",\n      \"resolved\": \"https://registry.npmjs.org/@typescript-eslint/eslint-plugin/-/eslint-plugin-8.74.0.tgz\",\n      \"integrity\": \"sha512-z3KXk1+Vm+d82ZRplOoC89ho4Rf1da5ju6sx8//92GnN532U62DGPjECXkkVqtYzIv0zoJlpO39SX2Z9tk6LVw==\",\n      \"license\": \"MIT\",\n      \"dependencies\": {\n        \"@eslint-community/regexpp\": \"^4.12.2\",\n        \"@typescript-eslint/scope-manager\": \"8.74.0\",\n        \"@typescript-eslint/type-utils\": \"8.74.0\",\n        \"@typescript-eslint/utils\": \"8.74.0\",\n        \"@typescript-eslint/visitor-keys\": \"8.74.0\",\n        \"ignore\": \"^7.0.5\",\n        \"natural-compare\": \"^1.4.0\",\n        \"ts-api-utils\": \"^2.5.0\"\n      },\n      \"engines\": {\n        \"node\": \"^18.18.0 || ^20.9.0 || >=21.1.0\"\n      },\n      \"funding\": {\n        \"type\": \"opencollective\",\n        \"url\": \"https://opencollective.com/typescript-eslint\"\n      },\n      \"peerDependencies\": {\n        \"@typescript-eslint/parser\": \"^8.74.0\",\n        \"eslint\": \"^8.57.0 || ^9.0.0 || ^10.0.0\",\n        \"typescript\": \">=4.8.4 <6.1.0\"\n      }\n    },\n    \"node_modules/@typescript-eslint/parser\": {\n      \"version\": \"8.74.0\",\n      \"resolved\": \"https://registry.npmjs.org/@typescript-eslint/parser/-/parser-8.74.0.tgz\",\n      \"integrity\": \"sha512-ecr8AYdig7avVkxaHdQvxHnIJ/mOyliO4Gv/uWF8q69vBew/z3sexqBwHUZX5Vql+Ns0w4sH6gBLkICGbOvJkA==\",\n      \"license\": \"MIT\",\n      \"dependencies\": {\n        \"@typescript-eslint/scope-manager\": \"8.74.0\",\n        \"@typescript-eslint/types\": \"8.74.0\",\n        \"@typescript-eslint/typescript-estree\": \"8.74.0\",\n        \"@typescript-eslint/visitor-keys\": \"8.74.0\",\n        \"debug\": \"^4.4.3\"\n      },\n      \"engines\": {\n        \"node\": \"^18.18.0 || ^20.9.0 || >=21.1.0\"\n      },\n      \"funding\": {\n        \"type\": \"opencollective\",\n        \"url\": \"https://opencollective.com/typescript-eslint\"\n      },\n      \"peerDependencies\": {\n        \"eslint\": \"^8.57.0 || ^9.0.0 || ^10.0.0\",\n        \"typescript\": \">=4.8.4 <6.1.0\"\n      }\n    },\n    \"node_modules/@typescript-eslint/project-service\": {\n      \"version\": \"8.74.0\",\n      \"resolved\": \"https://registry.npmjs.org/@typescript-eslint/project-service/-/project-service-8.74.0.tgz\",\n      \"integrity\": \"sha512-z/mymuE+JlEeSFIv3Mo70EvgG1Zz74Hl0IDfExfXutARAP834bt+MppTD7mVAwmZO0GdxdOAi0jbTam749eH6g==\",\n      \"license\": \"MIT\",\n      \"dependencies\": {\n        \"@typescript-eslint/tsconfig-utils\": \"^8.74.0\",\n        \"@typescript-eslint/types\": \"^8.74.0\",\n        \"debug\": \"^4.4.3\"\n      },\n      \"engines\": {\n        \"node\": \"^18.18.0 || ^20.9.0 || >=21.1.0\"\n      },\n      \"funding\": {\n        \"type\": \"opencollective\",\n        \"url\": \"https://opencollective.com/typescript-eslint\"\n      },\n      \"peerDependencies\": {\n        \"typescript\": \">=4.8.4 <6.1.0\"\n      }\n    },\n    \"node_modules/@typescript-eslint/scope-manager\": {\n      \"version\": \"8.74.0\",\n      \"resolved\": \"https://registry.npmjs.org/@typescript-eslint/scope-manager/-/scope-manager-8.74.0.tgz\",\n      \"integrity\": \"sha512-kpOdpu4CpWN5U38ox3f727DwWRBtUAVhyUJtqTBYe5gf2wYoxac7PgKP14txrxN7ICVtcjlLdzjqfRgpSnDKvQ==\",\n      \"license\": \"MIT\",\n      \"dependencies\": {\n        \"@typescript-eslint/types\": \"8.74.0\",\n        \"@typescript-eslint/visitor-keys\": \"8.74.0\"\n      },\n      \"engines\": {\n        \"node\": \"^18.18.0 || ^20.9.0 || >=21.1.0\"\n      },\n      \"funding\": {\n        \"type\": \"opencollective\",\n        \"url\": \"https://opencollective.com/typescript-eslint\"\n      }\n    },\n    \"node_modules/@typescript-eslint/tsconfig-utils\": {\n      \"version\": \"8.74.0\",\n      \"resolved\": \"https://registry.npmjs.org/@typescript-eslint/tsconfig-utils/-/tsconfig-utils-8.74.0.tgz\",\n      \"integrity\": \"sha512-p07wAuaS6BjCYgOSXKJi4YhvTnAf7fiG37e9THcpnYaQEt2QiTTYZWKwUFNgeRiywiMudazhzgddAirZ0GgHtQ==\",\n      \"license\": \"MIT\",\n      \"engines\": {\n        \"node\": \"^18.18.0 || ^20.9.0 || >=21.1.0\"\n      },\n      \"funding\": {\n        \"type\": \"opencollective\",\n        \"url\": \"https://opencollective.com/typescript-eslint\"\n      },\n      \"peerDependencies\": {\n        \"typescript\": \">=4.8.4 <6.1.0\"\n      }\n    },\n    \"node_modules/@typescript-eslint/type-utils\": {\n      \"version\": \"8.74.0\",\n      \"resolved\": \"https://registry.npmjs.org/@typescript-eslint/type-utils/-/type-utils-8.74.0.tgz\",\n      \"integrity\": \"sha512-CV3Y3la8l3F9ANfxcfpgSSiQgJTe4IeLEoZV4O/gcW86Ugp8X6SKiQ0vm+QegXaRIbbDMokZZSF3A1CgiU/kPw==\",\n      \"license\": \"MIT\",\n      \"dependencies\": {\n        \"@typescript-eslint/types\": \"8.74.0\",\n        \"@typescript-eslint/typescript-estree\": \"8.74.0\",\n        \"@typescript-eslint/utils\": \"8.74.0\",\n        \"debug\": \"^4.4.3\",\n        \"ts-api-utils\": \"^2.5.0\"\n      },\n      \"engines\": {\n        \"node\": \"^18.18.0 || ^20.9.0 || >=21.1.0\"\n      },\n      \"funding\": {\n        \"type\": \"opencollective\",\n        \"url\": \"https://opencollective.com/typescript-eslint\"\n      },\n      \"peerDependencies\": {\n        \"eslint\": \"^8.57.0 || ^9.0.0 || ^10.0.0\",\n        \"typescript\": \">=4.8.4 <6.1.0\"\n      }\n    },\n    \"node_modules/@typescript-eslint/types\": {\n      \"version\": \"8.74.0\",\n      \"resolved\": \"https://registry.npmjs.org/@typescript-eslint/types/-/types-8.74.0.tgz\",\n      \"integrity\": \"sha512-MpnMrJCVNpP1iVL8NiHkQZgQqIMBH5ewDGUPBh1pqQXwFtMFjsl1M03QcYPXmv6stCKEiF0PN7CGbU1ZbXFzEA==\",\n      \"license\": \"MIT\",\n      \"engines\": {\n        \"node\": \"^18.18.0 || ^20.9.0 || >=21.1.0\"\n      },\n      \"funding\": {\n        \"type\": \"opencollective\",\n        \"url\": \"https://opencollective.com/typescript-eslint\"\n      }\n    },\n    \"node_modules/@typescript-eslint/typescript-estree\": {\n      \"version\": \"8.74.0\",\n      \"resolved\": \"https://registry.npmjs.org/@typescript-eslint/typescript-estree/-/typescript-estree-8.74.0.tgz\",\n      \"integrity\": \"sha512-wL348k6l92DNG+kPP5rVpKwNBoz7a3xRZy3TPKc1uymQttd7u7gcMv3eENmcuh4CjC4mO3FTM0DYstFXMyDLuw==\",\n      \"license\": \"MIT\",\n      \"dependencies\": {\n        \"@typescript-eslint/project-service\": \"8.74.0\",\n        \"@typescript-eslint/tsconfig-utils\": \"8.74.0\",\n        \"@typescript-eslint/types\": \"8.74.0\",\n        \"@typescript-eslint/visitor-keys\": \"8.74.0\",\n        \"debug\": \"^4.4.3\",\n        \"minimatch\": \"^11.0.1\",\n        \"semver\": \"^7.7.3\",\n        \"tinyglobby\": \"^0.2.15\",\n        \"ts-api-utils\": \"^2.5.0\"\n      },\n      \"engines\": {\n        \"node\": \"^18.18.0 || ^20.9.0 || >=21.1.0\"\n      },\n      \"funding\": {\n        \"type\": \"opencollective\",\n        \"url\": \"https://opencollective.com/typescript-eslint\"\n      },\n      \"peerDependencies\": {\n        \"@typescript/native\": \"npm:typescript@>=7.1.0-dev.20261009.1 || >=7.1.0-beta <7.1.0-dev\",\n        \"typescript\": \">=4.8.4 <6.1.0\"\n      },\n      \"peerDependenciesMeta\": {\n        \"@typescript/native\": {\n          \"optional\": true\n        }\n      }\n    },\n    \"node_modules/@typescript-eslint/utils\": {\n      \"version\": \"8.74.0\",\n      \"resolved\": \"https://registry.npmjs.org/@typescript-eslint/utils/-/utils-8.74.0.tgz\",\n      \"integrity\": \"sha512-IpWXPxXXomzxyTcvjhZJexgdvtTR1TooLAPpuxzaGqQ8BHll1lf4Ysp/BTE/l0U5TJ+x1j7B4bEM8pLRrvY+XA==\",\n      \"license\": \"MIT\",\n      \"dependencies\": {\n        \"@eslint-community/eslint-utils\": \"^4.9.1\",\n        \"@typescript-eslint/scope-manager\": \"8.74.0\",\n        \"@typescript-eslint/types\": \"8.74.0\",\n        \"@typescript-eslint/typescript-estree\": \"8.74.0\"\n      },\n      \"engines\": {\n        \"node\": \"^18.18.0 || ^20.9.0 || >=21.1.0\"\n      },\n      \"funding\": {\n        \"type\": \"opencollective\",\n        \"url\": \"https://opencollective.com/typescript-eslint\"\n      },\n      \"peerDependencies\": {\n        \"eslint\": \"^8.57.0 || ^9.0.0 || ^10.0.0\",\n        \"typescript\": \">=4.8.4 <6.1.0\"\n      }\n    },\n    \"node_modules/@typescript-eslint/visitor-keys\": {\n      \"version\": \"8.74.0\",\n      \"resolved\": \"https://registry.npmjs.org/@typescript-eslint/visitor-keys/-/visitor-keys-8.74.0.tgz\",\n      \"integrity\": \"sha512-XSZmOtMUbWCBIM+2BK134FyMFxmll1mW2mPLk/PSwYQYzGIPMgJAqL929U4qXVizLv7Xq5b7r41/o7Ombuwk0g==\",\n      \"license\": \"MIT\",\n      \"dependencies\": {\n        \"@typescript-eslint/types\": \"8.74.0\",\n        \"eslint-visitor-keys\": \"^5.0.0\"\n      },\n      \"engines\": {\n        \"node\": \"^18.18.0 || ^20.9.0 || >=21.1.0\"\n      },\n      \"funding\": {\n        \"type\": \"opencollective\",\n        \"url\": \"https://opencollective.com/typescript-eslint\"\n      }\n    },\n    \"node_modules/@typescript-eslint/visitor-keys/node_modules/eslint-visitor-keys\": {\n      \"version\": \"5.0.1\",\n      \"resolved\": \"https://registry.npmjs.org/eslint-visitor-keys/-/eslint-visitor-keys-5.0.1.tgz\",\n      \"integrity\": \"sha512-tD40eHxA35h0PEIZNeIjkHoDR4YjjJp34biM0mDvplBe//mB+IHCqHDGV7pxF+7MklTvighcCPPZC7ynWyjdTA==\",\n      \"license\": \"Apache-2.0\",\n      \"engines\": {\n        \"node\": \"^20.19.0 || ^22.13.0 || >=24\"\n      },\n      \"funding\": {\n        \"url\": \"https://opencollective.com/eslint\"\n      }\n    },\n    \"node_modules/balanced-match\": {\n      \"version\": \"4.0.4\",\n      \"resolved\": \"https://registry.npmjs.org/balanced-match/-/balanced-match-4.0.4.tgz\",\n      \"integrity\": \"sha512-BLrgEcRTwX2o6gGxGOCNyMvGSp35YofuYzw9h1IMTRmKqttAZZVU67bdb9Pr2vUHA8+j3i2tJfjO6C6+4myGTA==\",\n      \"license\": \"MIT\",\n      \"engines\": {\n        \"node\": \"18 || 20 || >=22\"\n      }\n    },\n    \"node_modules/brace-expansion\": {\n      \"version\": \"5.1.0\",\n      \"resolved\": \"https://registry.npmjs.org/brace-expansion/-/brace-expansion-5.1.0.tgz\",\n      \"integrity\": \"sha512-aa11Dv491GKnYqxaul3aRJ0szew7yMJMfZPnqD44NjGrZXoj62l41OEDDpdpC4eE2P88vBFfLuSyRhpG91NUvg==\",\n      \"license\": \"MIT\",\n      \"dependencies\": {\n        \"balanced-match\": \"^4.0.2\"\n      },\n      \"engines\": {\n        \"node\": \"20 || >=22\"\n      }\n    },\n    \"node_modules/debug\": {\n      \"version\": \"4.4.3\",\n      \"resolved\": \"https://registry.npmjs.org/debug/-/debug-4.4.3.tgz\",\n      \"integrity\": \"sha512-RGwwWnwQvkVfavKVt22FGLw+xYSdzARwm0ru6DhTVA3umU5hZc28V3kO4stgYryrTlLpuvgI9GiijltAjNbcqA==\",\n      \"license\": \"MIT\",\n      \"dependencies\": {\n        \"ms\": \"^2.1.3\"\n      },\n      \"engines\": {\n        \"node\": \">=6.0\"\n      },\n      \"peerDependenciesMeta\": {\n        \"supports-color\": {\n          \"optional\": true\n        }\n      }\n    },\n    \"node_modules/eslint-visitor-keys\": {\n      \"version\": \"3.4.3\",\n      \"resolved\": \"https://registry.npmjs.org/eslint-visitor-keys/-/eslint-visitor-keys-3.4.3.tgz\",\n      \"integrity\": \"sha512-wpc+LXeiyiisxPlEkUzU6svyS1frIO3Mgxj1fdy7Pm8Ygzguax2N3Fa/D/ag1WqbOprdI+uY6wMUl8/a2G+iag==\",\n      \"license\": \"Apache-2.0\",\n      \"engines\": {\n        \"node\": \"^12.22.0 || ^14.17.0 || >=16.0.0\"\n      },\n      \"funding\": {\n        \"url\": \"https://opencollective.com/eslint\"\n      }\n    },\n    \"node_modules/fdir\": {\n      \"version\": \"6.5.0\",\n      \"resolved\": \"https://registry.npmjs.org/fdir/-/fdir-6.5.0.tgz\",\n      \"integrity\": \"sha512-tIbYtZbucOs0BRGqPJkshJUYdL+SDH7dVM8gjy+ERp3WAUjLEFJE+02kanyHtwjWOnwrKYBiwAmM0p4kLJAnXg==\",\n      \"license\": \"MIT\",\n      \"engines\": {\n        \"node\": \">=12.0.0\"\n      },\n      \"peerDependencies\": {\n        \"picomatch\": \"^3 || ^4\"\n      },\n      \"peerDependenciesMeta\": {\n        \"picomatch\": {\n          \"optional\": true\n        }\n      }\n    },\n    \"node_modules/ignore\": {\n      \"version\": \"7.0.17\",\n      \"resolved\": \"https://registry.npmjs.org/ignore/-/ignore-7.0.17.tgz\",\n      \"integrity\": \"sha512-0c3zcBRlWmcKhcIQWckzkYncJRv5HHB8O32wO/FcWL8DDXWDJgiEF6SX9ThbTv5h/eZ+xJK+VvDjjQ+cQJhp3Q==\",\n      \"license\": \"MIT\",\n      \"engines\": {\n        \"node\": \">= 4\"\n      }\n    },\n    \"node_modules/minimatch\": {\n      \"version\": \"11.0.9\",\n      \"resolved\": \"https://registry.npmjs.org/minimatch/-/minimatch-11.0.9.tgz\",\n      \"integrity\": \"sha512-KCFkfyjqerNlSstjlhIGNXIKZGA/6O4V4RlhZ+Dsr621SPPw0mzlypE9D9ZOoPiVefHID+j7/XuMMlqfD/F60Q==\",\n      \"license\": \"BlueOak-1.0.0\",\n      \"dependencies\": {\n        \"@isaacs/nonrecursive-glob-match\": \"^1.1.0\",\n        \"brace-expansion\": \"^5.0.12\"\n      },\n      \"engines\": {\n        \"node\": \"20 || >=22\"\n      },\n      \"funding\": {\n        \"url\": \"https://github.com/sponsors/isaacs\"\n      }\n    },\n    \"node_modules/ms\": {\n      \"version\": \"2.1.3\",\n      \"resolved\": \"https://registry.npmjs.org/ms/-/ms-2.1.3.tgz\",\n      \"integrity\": \"sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==\",\n      \"license\": \"MIT\"\n    },\n    \"node_modules/natural-compare\": {\n      \"version\": \"1.4.0\",\n      \"resolved\": \"https://registry.npmjs.org/natural-compare/-/natural-compare-1.4.0.tgz\",\n      \"integrity\": \"sha512-OWND8ei3VtNC9h7V60qff3SVobHr996CTwgxubgyQYEpg290h9J0buyECNNJexkFm5sOajh5G116RYA1c8ZMSw==\",\n      \"license\": \"MIT\"\n    },\n    \"node_modules/picomatch\": {\n      \"version\": \"4.0.7\",\n      \"resolved\": \"https://registry.npmjs.org/picomatch/-/picomatch-4.0.7.tgz\",\n      \"integrity\": \"sha512-qcJu88Q2IWqJsDD529JKMdwGm/dvInW4HvQnRwiH9JtihJvzGOscDtHE3x1pBKeUOTysQ8kVmLnJ2kJu7yhcGA==\",\n      \"license\": \"MIT\",\n      \"engines\": {\n        \"node\": \">=12\"\n      },\n      \"funding\": {\n        \"url\": \"https://github.com/sponsors/jonschlinkert\"\n      }\n    },\n    \"node_modules/semver\": {\n      \"version\": \"7.8.6\",\n      \"resolved\": \"https://registry.npmjs.org/semver/-/semver-7.8.6.tgz\",\n      \"integrity\": \"sha512-9lpSSU4Mly3mrtruwLs1eLK6+gzbzqeBFwRNjIjE+9LuDpWdYctrQlQ3ej1Ilgi7gknpsTRnPoLP8DpCHqHIJw==\",\n      \"license\": \"ISC\",\n      \"bin\": {\n        \"semver\": \"bin/semver.js\"\n      },\n      \"engines\": {\n        \"node\": \">=10\"\n      }\n    },\n    \"node_modules/tinyglobby\": {\n      \"version\": \"0.2.17\",\n      \"resolved\": \"https://registry.npmjs.org/tinyglobby/-/tinyglobby-0.2.17.tgz\",\n      \"integrity\": \"sha512-wXR/dYpcqKmfWpEdZjiKJOwCNFndD0DMnrW/cYjVGttEkBfVgcLFHoNrlj47mjOVic9yyNu65alsgF4NQyTa2g==\",\n      \"license\": \"MIT\",\n      \"dependencies\": {\n        \"fdir\": \"^6.5.0\",\n        \"picomatch\": \"^4.0.4\"\n      },\n      \"engines\": {\n        \"node\": \">=12.0.0\"\n      },\n      \"funding\": {\n        \"url\": \"https://github.com/sponsors/SuperchupuDev\"\n      }\n    },\n    \"node_modules/ts-api-utils\": {\n      \"version\": \"2.5.0\",\n      \"resolved\": \"https://registry.npmjs.org/ts-api-utils/-/ts-api-utils-2.5.0.tgz\",\n      \"integrity\": \"sha512-OJ/ibxhPlqrMM0UiNHJ/0CKQkoKF243/AEmplt3qpRgkW8VG7IfOS41h7V8TjITqdByHzrjcS/2si+y4lIh8NA==\",\n      \"license\": \"MIT\",\n      \"engines\": {\n        \"node\": \">=18.12\"\n      },\n      \"peerDependencies\": {\n        \"typescript\": \">=4.8.4\"\n      }\n    },\n    \"node_modules/typescript\": {\n      \"version\": \"6.0.3\",\n      \"resolved\": \"https://registry.npmjs.org/typescript/-/typescript-6.0.3.tgz\",\n      \"integrity\": \"sha512-y2TvuxSZPDyQakkFRPZHKFm+KKVqIisdg9/CZwm9ftvKXLP8NRWj38/ODjNbr43SsoXqNuAisEf1GdCxqWcdBw==\",\n      \"license\": \"Apache-2.0\",\n      \"bin\": {\n        \"tsc\": \"bin/tsc\",\n        \"tsserver\": \"bin/tsserver\"\n      },\n      \"engines\": {\n        \"node\": \">=14.17\"\n      }\n    },\n    \"node_modules/typescript-eslint\": {\n      \"version\": \"8.74.0\",\n      \"resolved\": \"https://registry.npmjs.org/typescript-eslint/-/typescript-eslint-8.74.0.tgz\",\n      \"integrity\": \"sha512-OsWQlsedt1ZpZXfZZMNK3m4SoQONFFcy4h/uRznsCeRfVuEic3gh4KGUs2pJJ5o0Jj0Jr7keUHQGN1Ns9aDw7Q==\",\n      \"license\": \"MIT\",\n      \"dependencies\": {\n        \"@typescript-eslint/eslint-plugin\": \"8.74.0\",\n        \"@typescript-eslint/parser\": \"8.74.0\",\n        \"@typescript-eslint/typescript-estree\": \"8.74.0\",\n        \"@typescript-eslint/utils\": \"8.74.0\"\n      },\n      \"engines\": {\n        \"node\": \"^18.18.0 || ^20.9.0 || >=21.1.0\"\n      },\n      \"funding\": {\n        \"type\": \"opencollective\",\n        \"url\": \"https://opencollective.com/typescript-eslint\"\n      },\n      \"peerDependencies\": {\n        \"eslint\": \"^8.57.0 || ^9.0.0 || ^10.0.0\",\n        \"typescript\": \">=4.8.4 <6.1.0\"\n      }\n    }\n  }\n}\n"

// eslint-plugin-regexp 3.3.3 (Bauplan "höchstes Niveau" Stufe 2 Punkt 12, ReDoS; 01.12.2026 "müssten beide geladen sein"):
// Paketliste und Sperrdatei für npm ci, erzeugt mit npm install --package-lock-only --legacy-peer-deps (10 Pakete von
// registry.npmjs.org, jedes mit dist.integrity). ESLint selbst steht nicht darin: das Plugin lädt es nicht, die Einstellungsdatei im
// Ordner von ESLint lädt das Plugin (gemessen 01.12.2026 an einer Probe ohne eigenes ESLint: Meldungen kommen).
const REGEXP_PACKAGE = "{\n  \"private\": true,\n  \"dependencies\": {\n    \"eslint-plugin-regexp\": \"3.3.3\"\n  }\n}\n"
const REGEXP_LOCK = "{\n  \"name\": \"regexp\",\n  \"lockfileVersion\": 3,\n  \"requires\": true,\n  \"packages\": {\n    \"\": {\n      \"dependencies\": {\n        \"eslint-plugin-regexp\": \"3.3.3\"\n      }\n    },\n    \"node_modules/@eslint-community/eslint-utils\": {\n      \"version\": \"4.10.1\",\n      \"resolved\": \"https://registry.npmjs.org/@eslint-community/eslint-utils/-/eslint-utils-4.10.1.tgz\",\n      \"integrity\": \"sha512-cuadcxVFE8sDK6iWJbs8Sn0av2Nrh2QSGQhVlBW9AaAHqHwjWsZHT8LJ4hFGPh7ASBV2deFdM7H/DPjulmh8rg==\",\n      \"license\": \"MIT\",\n      \"dependencies\": {\n        \"eslint-visitor-keys\": \"^3.4.3\"\n      },\n      \"engines\": {\n        \"node\": \"^12.22.0 || ^14.17.0 || >=16.0.0\"\n      },\n      \"funding\": {\n        \"url\": \"https://opencollective.com/eslint\"\n      },\n      \"peerDependencies\": {\n        \"eslint\": \"^6.0.0 || ^7.0.0 || >=8.0.0\"\n      }\n    },\n    \"node_modules/@eslint-community/regexpp\": {\n      \"version\": \"4.12.4\",\n      \"resolved\": \"https://registry.npmjs.org/@eslint-community/regexpp/-/regexpp-4.12.4.tgz\",\n      \"integrity\": \"sha512-1qH3WeISXHFS8P3QI0lntHlMrlfTh1OarxlRbPNDEkSCqoyXC3apBE7MDyRKOL8HpuW48aQtff30wvEFww/4ww==\",\n      \"license\": \"MIT\",\n      \"engines\": {\n        \"node\": \"^12.0.0 || ^14.0.0 || >=16.0.0\"\n      }\n    },\n    \"node_modules/@types/estree\": {\n      \"version\": \"1.0.11\",\n      \"resolved\": \"https://registry.npmjs.org/@types/estree/-/estree-1.0.11.tgz\",\n      \"integrity\": \"sha512-YBdNe5JcjYR0sPhJW1QIeRCmI11YhYvaRuGCs9+WCeTTb+Yhb2BE2XMe5/wAqF10FK5g3+q1PDhQABfT7aX0gg==\",\n      \"license\": \"MIT\"\n    },\n    \"node_modules/comment-parser\": {\n      \"version\": \"1.4.11\",\n      \"resolved\": \"https://registry.npmjs.org/comment-parser/-/comment-parser-1.4.11.tgz\",\n      \"integrity\": \"sha512-bZMt5Mw4GgsMmnOZ5mHsHzyexC5JgzDbyMk5P0/RMqVPbK9sL+qOQyTGO95xCWQ8VhUzCbTdKkgcgGuofaVjuw==\",\n      \"license\": \"MIT\",\n      \"engines\": {\n        \"node\": \">= 12.0.0\"\n      }\n    },\n    \"node_modules/eslint-plugin-regexp\": {\n      \"version\": \"3.3.3\",\n      \"resolved\": \"https://registry.npmjs.org/eslint-plugin-regexp/-/eslint-plugin-regexp-3.3.3.tgz\",\n      \"integrity\": \"sha512-bIpFf1uL9AB6MY5cDUXL2lrfuBA+/WLc1AwC+56OsHWo93zoKQ4EcAQ+wsOxq5ozLC9xfTYAb4Si+0w0Ll1hYA==\",\n      \"license\": \"MIT\",\n      \"dependencies\": {\n        \"@eslint-community/eslint-utils\": \"^4.2.0\",\n        \"@eslint-community/regexpp\": \"^4.11.0\",\n        \"comment-parser\": \"^1.4.0\",\n        \"jsdoc-type-pratt-parser\": \"^9.0.0\",\n        \"refa\": \"^0.12.1\",\n        \"regexp-ast-analysis\": \"^0.7.1\",\n        \"scslre\": \"^0.3.0\"\n      },\n      \"engines\": {\n        \"node\": \"^20.19.0 || ^22.13.0 || >=24\"\n      },\n      \"peerDependencies\": {\n        \"eslint\": \">=9.38.0\"\n      }\n    },\n    \"node_modules/eslint-visitor-keys\": {\n      \"version\": \"3.4.3\",\n      \"resolved\": \"https://registry.npmjs.org/eslint-visitor-keys/-/eslint-visitor-keys-3.4.3.tgz\",\n      \"integrity\": \"sha512-wpc+LXeiyiisxPlEkUzU6svyS1frIO3Mgxj1fdy7Pm8Ygzguax2N3Fa/D/ag1WqbOprdI+uY6wMUl8/a2G+iag==\",\n      \"license\": \"Apache-2.0\",\n      \"engines\": {\n        \"node\": \"^12.22.0 || ^14.17.0 || >=16.0.0\"\n      },\n      \"funding\": {\n        \"url\": \"https://opencollective.com/eslint\"\n      }\n    },\n    \"node_modules/jsdoc-type-pratt-parser\": {\n      \"version\": \"9.5.0\",\n      \"resolved\": \"https://registry.npmjs.org/jsdoc-type-pratt-parser/-/jsdoc-type-pratt-parser-9.5.0.tgz\",\n      \"integrity\": \"sha512-Qu/AuBJocEUhxq187P4Ud7xGBHB+NhtrclSrS7Utkr6uNeeh8BrZ5+Ax/AGe8VXQLGY+4oYgbUp04hY8iGsIWA==\",\n      \"license\": \"MIT\",\n      \"dependencies\": {\n        \"@types/estree\": \"^1.0.9\"\n      },\n      \"engines\": {\n        \"node\": \"^22.22.2 || >=24.15.0\"\n      }\n    },\n    \"node_modules/refa\": {\n      \"version\": \"0.12.1\",\n      \"resolved\": \"https://registry.npmjs.org/refa/-/refa-0.12.1.tgz\",\n      \"integrity\": \"sha512-J8rn6v4DBb2nnFqkqwy6/NnTYMcgLA+sLr0iIO41qpv0n+ngb7ksag2tMRl0inb1bbO/esUwzW1vbJi7K0sI0g==\",\n      \"license\": \"MIT\",\n      \"dependencies\": {\n        \"@eslint-community/regexpp\": \"^4.8.0\"\n      },\n      \"engines\": {\n        \"node\": \"^12.0.0 || ^14.0.0 || >=16.0.0\"\n      }\n    },\n    \"node_modules/regexp-ast-analysis\": {\n      \"version\": \"0.7.1\",\n      \"resolved\": \"https://registry.npmjs.org/regexp-ast-analysis/-/regexp-ast-analysis-0.7.1.tgz\",\n      \"integrity\": \"sha512-sZuz1dYW/ZsfG17WSAG7eS85r5a0dDsvg+7BiiYR5o6lKCAtUrEwdmRmaGF6rwVj3LcmAeYkOWKEPlbPzN3Y3A==\",\n      \"license\": \"MIT\",\n      \"dependencies\": {\n        \"@eslint-community/regexpp\": \"^4.8.0\",\n        \"refa\": \"^0.12.1\"\n      },\n      \"engines\": {\n        \"node\": \"^12.0.0 || ^14.0.0 || >=16.0.0\"\n      }\n    },\n    \"node_modules/scslre\": {\n      \"version\": \"0.3.0\",\n      \"resolved\": \"https://registry.npmjs.org/scslre/-/scslre-0.3.0.tgz\",\n      \"integrity\": \"sha512-3A6sD0WYP7+QrjbfNA2FN3FsOaGGFoekCVgTyypy53gPxhbkCIjtO6YWgdrfM+n/8sI8JeXZOIxsHjMTNxQ4nQ==\",\n      \"license\": \"MIT\",\n      \"dependencies\": {\n        \"@eslint-community/regexpp\": \"^4.8.0\",\n        \"refa\": \"^0.12.0\",\n        \"regexp-ast-analysis\": \"^0.7.0\"\n      },\n      \"engines\": {\n        \"node\": \"^14.0.0 || >=16.0.0\"\n      }\n    }\n  }\n}\n"

export const TOOLS: ToolDef[] = [
  {
    id: 'php',
    titel: 'PHP',
    version: '8.5.12',
    mb: 35,
    wofuer: ['Schreibweise von PHP-Dateien (php -l)', 'syntax of PHP files (php -l)'],
    quelle: {
      art: 'zip',
      // Archiv-Adresse: unter releases/ liegt nur die neueste Fassung, ältere wandern nach archives/ (belegt an 8.5.11).
      url: 'https://downloads.php.net/~windows/releases/archives/php-8.5.12-nts-Win32-vs17-x64.zip',
      sha256: '2ab242af38d76bdf417cde5ec048b1bcd76a5a40f39a3d15d5f046f38571c477',
      name: 'php.zip',
    },
    exe: 'php\\php.exe',
  },
  {
    id: 'node',
    titel: 'Node.js',
    version: '24.22.1',
    mb: 36,
    wofuer: ['Schreibweise von JavaScript (node --check); Grundlage für TypeScript und ESLint', 'JavaScript syntax (node --check); needed for TypeScript and ESLint'],
    quelle: {
      art: 'zip',
      url: 'https://nodejs.org/dist/v24.22.1/node-v24.22.1-win-x64.zip',
      sha256: 'd2046d28c2c3dcd211ac5145c0bf30e2047ef9dfb306693c8c6e2eccd8b95fa5',
      name: 'node.zip',
    },
    exe: 'node\\node.exe',
  },
  {
    id: 'typescript',
    titel: 'TypeScript',
    version: '7.0.2',
    mb: 30,
    wofuer: ['Schreibweise von TypeScript und JSX, ungenutzter Code', 'TypeScript and JSX syntax, unused code'],
    quelle: { art: 'npm', paket: TYPESCRIPT_PACKAGE, lock: TYPESCRIPT_LOCK },
    exe: 'typescript\\node_modules\\typescript\\bin\\tsc',
    braucht: ['node'],
  },
  {
    id: 'eslint',
    titel: 'ESLint',
    version: '10.13.0',
    mb: 10,
    wofuer: ['Logikfehler und Verbesserungsvorschläge in JavaScript', 'logic bugs and suggestions in JavaScript'],
    quelle: { art: 'npm', paket: ESLINT_PACKAGE, lock: ESLINT_LOCK },
    exe: 'eslint\\node_modules\\eslint\\bin\\eslint.js',
    braucht: ['node'],
  },
  {
    id: 'ruff',
    titel: 'Ruff',
    version: '0.17.1',
    mb: 10,
    wofuer: ['Verbesserungsvorschläge, Leistung und Sicherheit in Python', 'suggestions, performance and security in Python'],
    quelle: {
      art: 'zip',
      url: 'https://github.com/astral-sh/ruff/releases/download/0.17.1/ruff-x86_64-pc-windows-msvc.zip',
      sha256: 'a841fb7e59680508b9394bfea32e369b3907cc6620a491c65d8d1f479498db82',
      name: 'ruff.zip',
    },
    exe: 'ruff\\ruff.exe',
  },
  {
    id: 'phpstan',
    titel: 'PHPStan',
    version: '2.3.1',
    mb: 30,
    wofuer: ['Logikfehler in PHP (nur in freigegebenen Ordnern)', 'logic bugs in PHP (trusted folders only)'],
    quelle: {
      art: 'datei',
      url: 'https://github.com/phpstan/phpstan/releases/download/2.3.1/phpstan.phar',
      sha256: '85157dba3d95d77ca603d2b7303aa78a538f9e3b56ccad07dd794c53aa96d1ae',
      name: 'phpstan.phar',
    },
    exe: 'phpstan\\phpstan.phar',
    braucht: ['php'],
  },
  {
    id: 'lua',
    titel: 'Lua 5.1',
    version: '5.1.5',
    mb: 1,
    wofuer: ['Schreibweise von Lua 5.1 (Landwirtschafts-Simulator und andere Spiele)', 'Lua 5.1 syntax (Farming Simulator and other games)'],
    quelle: {
      art: 'zip',
      url: 'https://sourceforge.net/projects/luabinaries/files/5.1.5/Tools%20Executables/lua-5.1.5_Win64_bin.zip/download',
      sha256: '5f34cf7d40a20a587ea351482a4207d93b92ef6f1983e910a13338253819fe93',
      name: 'lua.zip',
    },
    exe: 'lua\\luac5.1.exe',
  },
  {
    id: 'pyyaml',
    titel: 'PyYAML',
    version: '6.0.3',
    mb: 1,
    wofuer: ['YAML-Dateien und Unity-Szenen genau prüfen (braucht Python)', 'YAML files and Unity scenes in detail (needs Python)'],
    quelle: {
      art: 'pip',
      // Das fertige Paket für Python 3.14: unter anderen Fassungen läuft es als reine Python-Fassung (getestet mit 3.15).
      python: '3.14',
      pakete: [
        {
          spec: 'pyyaml==6.0.3',
          hashes: [
            '5cf4e27da7e3fbed4d6c3d8e797387aaad68102272f8f9752883bc32d61cb87b',
            '2e71d11abed7344e42a8849600193d15b6def118602c4c176f748e4583246007',
            'bdb2c67c6c1390b63c6ff89f210c8fd09d9a1217a465701eac7316313c915e4c',
            '9f3bfb4965eb874431221a3ff3fdcddc7e74e3b07799e0e84ca4a0f867d449bf',
            '5fcd34e47f6e0b794d17de1b4ff496c00986e1c83f7ab2fb8fcfe9616ff7477b',
            '79005a0d97d5ddabfeeea4cf676af11e647e41d81c9a7722a193022accdb6b7c',
            '4a2e8cebe2ff6ab7d1050ecd59c25d4c8bd7e6f400f5f82b96557ac0abafd0ac',
            '4ad1906908f2f5ae4e5a8ddfce73c320c2a1429ec52eafd27138b7f1cbe341c9',
          ],
        },
      ],
    },
    exe: 'pyyaml\\yaml\\__init__.py',
  },
  {
    id: 'go',
    titel: 'Go (gofmt)',
    version: '1.27.3',
    mb: 79,
    wofuer: ['Schreibweise von Go (gofmt -e); geladen wird das Go-Paket, behalten nur gofmt.exe', 'Go syntax (gofmt -e); the Go package is downloaded, only gofmt.exe is kept'],
    quelle: {
      art: 'tar',
      url: 'https://go.dev/dl/go1.27.3.windows-amd64.zip',
      sha256: 'f26081f438319757f8a1b46d7d0b2c5ec7583d4038e485e0aa725cfde7885fff',
      name: 'go.zip',
      teile: ['go/bin/gofmt.exe'],
      strip: 2,
    },
    exe: 'go\\gofmt.exe',
  },
  {
    id: 'ruby',
    titel: 'Ruby',
    version: '4.0.7',
    mb: 18,
    wofuer: ['Schreibweise von Ruby (ruby -c); behalten werden nur ruby.exe und seine DLLs', 'Ruby syntax (ruby -c); only ruby.exe and its DLLs are kept'],
    quelle: {
      art: 'tar',
      url: 'https://github.com/oneclick/rubyinstaller2/releases/download/RubyInstaller-4.0.7-2/rubyinstaller-4.0.7-2-x64.7z',
      sha256: 'fd380a84a2de4443899f4be4f9d33c0f87859c27b8bce29f0bf7fe0c36cb4b93',
      name: 'ruby.7z',
      teile: ['rubyinstaller-4.0.7-2-x64/bin/ruby.exe', 'rubyinstaller-4.0.7-2-x64/bin/*.dll', 'rubyinstaller-4.0.7-2-x64/bin/ruby_builtin_dlls'],
      strip: 1,
    },
    exe: 'ruby\\bin\\ruby.exe',
  },
  {
    id: 'rust',
    titel: 'Rust (rustc)',
    version: '1.99.1',
    mb: 77,
    wofuer: ['Schreibweise von Rust (rustc ohne Standardbibliothek; entpackt rund 200 MB)', 'Rust syntax (rustc without the standard library; about 200 MB unpacked)'],
    quelle: {
      art: 'tar',
      url: 'https://static.rust-lang.org/dist/2026-10-15/rustc-1.99.1-x86_64-pc-windows-msvc.tar.xz',
      sha256: '7da83c2af1f209606b0160f25174d2867c7c7b73667c32c9e5fbcef4f5f45348',
      name: 'rustc.tar.xz',
      teile: ['rustc-1.99.1-x86_64-pc-windows-msvc/rustc/bin/rustc.exe', 'rustc-1.99.1-x86_64-pc-windows-msvc/rustc/bin/rustc_driver-*.dll'],
      strip: 2,
    },
    exe: 'rust\\bin\\rustc.exe',
  },
  {
    id: 'jre',
    titel: 'Java-Laufzeit (Temurin)',
    version: '25.0.4.1',
    mb: 58,
    wofuer: ['Grundlage für die Java- und Kotlin-Prüfung', 'needed for the Java and Kotlin checks'],
    quelle: {
      art: 'tar',
      url: 'https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.4.1%2B1/OpenJDK25U-jre_x64_windows_hotspot_25.0.4.1_1.zip',
      sha256: '4c95451cea98556def2c54f7782933f52a26d4a36bd85e1d59f0364464828b07',
      name: 'jre.zip',
      teile: [],
      strip: 1,
    },
    exe: 'jre\\bin\\java.exe',
  },
  {
    id: 'ecj',
    titel: 'Java (Eclipse-Übersetzer ECJ)',
    version: '3.46.100',
    mb: 3,
    wofuer: ['Java-Dateien prüfen: Schreibweise und Typen (ohne Annotation-Prozessoren)', 'Java files: syntax and types (without annotation processors)'],
    quelle: {
      art: 'datei',
      url: 'https://repo1.maven.org/maven2/org/eclipse/jdt/ecj/3.46.100/ecj-3.46.100.jar',
      // Maven Central nennt nur SHA-1 (a06c482c…, stimmt); die SHA-256 ist an der geladenen Datei gemessen (22.10.2026).
      sha256: '74c93172475fee0cd4e6eefb44233516dd40525642da35d009146d97ea598229',
      name: 'ecj.jar',
    },
    exe: 'ecj\\ecj.jar',
    braucht: ['jre'],
  },
  {
    id: 'kotlin',
    titel: 'Kotlin',
    version: '2.4.21',
    mb: 90,
    wofuer: ['Kotlin-Dateien prüfen: Schreibweise und Typen', 'Kotlin files: syntax and types'],
    quelle: {
      art: 'tar',
      url: 'https://github.com/JetBrains/kotlin/releases/download/v2.4.21/kotlin-compiler-2.4.21.zip',
      sha256: '7cc140e76daf416a0424a5557f99afd7ca89ebd463ea1101261e3e01c33e75cd',
      name: 'kotlin.zip',
      teile: [],
      strip: 1,
    },
    exe: 'kotlin\\lib\\kotlin-compiler.jar',
    braucht: ['jre'],
  },
  {
    id: 'sqlglot',
    titel: 'SQL (sqlglot)',
    version: '30.24.0',
    mb: 1,
    wofuer: ['grobe Schreibweise von SQL-Dateien (braucht Python)', 'rough syntax of SQL files (needs Python)'],
    quelle: { art: 'pip', pakete: [{ spec: 'sqlglot==30.24.0', hashes: ['9488828cc018453b7a3ba01e65d2749c9a731314c14583695163ca1f358203fe'] }] },
    exe: 'sqlglot\\sqlglot\\__init__.py',
  },
  {
    id: 'gdscript',
    titel: 'GDScript (gdtoolkit)',
    version: '4.5.0',
    mb: 1,
    wofuer: ['Schreibweise von Godot-Skripten (.gd, braucht Python 3.10 bis 3.15)', 'syntax of Godot scripts (.gd, needs Python 3.10 to 3.15)'],
    quelle: {
      art: 'pip',
      pakete: [
        { spec: 'gdtoolkit==4.5.0', hashes: ['f25c5bf7f7fe861e1127164c5d73e0a7fb204ec74cf05d375b76a5dcf8610cdb'] },
        { spec: 'lark==1.2.2', hashes: ['c2276486b02f0f1b90be155f2c8ba4a8e194d42775786db622faccd652d8e80c'] },
        {
          spec: 'regex==2026.9.29',
          hashes: [
            '23ae6fdad9e63e54038f5ef78aba2933faca61e24d432786589e737bc5522ebb',
            '1043aedf5917caa861bcb25a9c11460049656bdf0017a90a309fa8f255467725',
            'fdd88ed5e20b1bcdd234421e454962c971aa44b653bdb7f1ea9ef683e90fb649',
            '61956f074ecd123f55adca68ee3eab46e6a07ad3f8e64e6db95dfacb444f55c4',
            '1c2a0026062abcc321a53db4a185ceba0b59a66b5d37b0808917a88b55a5257f',
            'bf48516e35cf848390ea68850aba53e7c333720d2945b4d2c25b69fc5171723f',
            'b3e445b66c80b4eb4234e855ce94d9adc183eedbd632816228d89930b91b2c5b',
            'e2c89e9b762c57f59d5e99ee8b20202adb892e35f8d3485741340999ca55058e',
          ],
        },
      ],
    },
    exe: 'gdscript\\gdtoolkit\\__init__.py',
  },
  {
    id: 'pyembed',
    titel: 'Python 3.14 (eigene Fassung der Mod)',
    version: '3.14.7',
    mb: 13,
    wofuer: ['feste Python-Fassung für die Sprachpakete (tree-sitter), unabhängig vom installierten Python', 'fixed Python version for the language packages (tree-sitter), independent of the installed Python'],
    quelle: {
      art: 'zip',
      // Prüfsumme von python.org (release_file, sha256_sum), an der geladenen Datei nachgemessen (27.10.2026).
      url: 'https://www.python.org/ftp/python/3.14.7/python-3.14.7-embed-amd64.zip',
      sha256: 'd297e5ff019966817ad8502465176139f2d3d840fa4ed84b13bed399a6ab1f15',
      name: 'pyembed.zip',
    },
    exe: 'pyembed\\python.exe',
  },
  {
    id: 'treesitter',
    titel: 'Sprachpakete (tree-sitter)',
    version: '0.26.0',
    mb: 10,
    wofuer: [
      'Schreibweise von Swift, Dart, Scala, Haskell, OCaml, Elixir, Julia, Fortran, Pascal, Ada, Odin, Lisp, MATLAB, Solidity, Terraform, CMake, Makefile, Batch, Zsh, Nix, Starlark, Puppet, Gradle, Kotlin-Skript, Svelte, GLSL, CUDA, WGSL, Arduino, Verilog, SystemVerilog, VHDL (braucht Python für das Laden)',
      'syntax of Swift, Dart, Scala, Haskell, OCaml, Elixir, Julia, Fortran, Pascal, Ada, Odin, Lisp, MATLAB, Solidity, Terraform, CMake, Makefile, Batch, Zsh, Nix, Starlark, Puppet, Gradle, Kotlin script, Svelte, GLSL, CUDA, WGSL, Arduino, Verilog, SystemVerilog, VHDL (needs Python to install)',
    ],
    quelle: {
      art: 'pip',
      // Fertige Pakete für Python 3.14; ausgeführt werden sie mit der eigenen Python-Fassung der Mod (pyembed).
      python: '3.14',
      pakete: [
        { spec: 'tree-sitter==0.26.0', hashes: ['a4033fecc8f606c7f2e8b8014d0057b74668a7f0152763606f7bc25c5f9ec64c'] },
        { spec: 'tree-sitter-dart==0.1.0', hashes: ['ee1d5f2109d2a206583227cfc4e2b0890f48700a0796207c2eecb5c3d7f23f63'] },
        { spec: 'tree-sitter-scala==0.26.3', hashes: ['55dfb401aae8904f912c51d8a59671f1807a20a82b9c2b61b6e81121bbca81d0'] },
        { spec: 'tree-sitter-haskell==0.24.1', hashes: ['e8e3292d4dc2782913cebb589b59e094ab3f656c7ef078d327843c04a0f30e3c'] },
        { spec: 'tree-sitter-ocaml==0.26.0', hashes: ['828a59dd11c5c11db7cbee516571782d3c85fd8dfeaa5fc42179f1c97d5c9b80'] },
        { spec: 'tree-sitter-elixir==0.3.5', hashes: ['c0b5df229405d42ba5c94254d92e414b1f200be8422561d243ae5b3558e84f76'] },
        { spec: 'tree-sitter-fortran==0.6.0', hashes: ['cccd5bce1cdebcf34d3a130ecf4944bc409ddc93096317e3249838ffdaf927eb'] },
        { spec: 'tree-sitter-solidity==1.2.13', hashes: ['3f700a305167e39b984d38dceddf45a56e898124a923bf5cb6bb4b149c2c7063'] },
        { spec: 'tree-sitter-hcl==1.2.0', hashes: ['4ac026d83d72216444963dfb603fc3e1806aca0a5cb3c236d14e82f20fb7b5de'] },
        { spec: 'tree-sitter-cmake==0.7.2.post1', hashes: ['c1b7a754e17442087df3efccea6535a9f2a8c4b4bf558e31fd3caccd8d1ce830'] },
        { spec: 'tree-sitter-ada==0.9.1', hashes: ['54dd3ce8c64eddb41a46a9b6eabeb32dd9a022ff2fde96a60d87eeae6b824e9e'] },
        { spec: 'tree-sitter-odin==1.3.0', hashes: ['7f4413fdb8c38cafc13da48bb7cecd06fd0d4e2848723ccf4b3115dada726ad2'] },
        { spec: 'tree-sitter-vhdl==2.0.3', hashes: ['d436c01f0fe5eb83d7161d56a3a7e33d22ecce1f089993a653df7e263c66e626'] },
        { spec: 'tree-sitter-arduino==0.24.0', hashes: ['eafa967977c11ce3e1201b64cd0b0e18548d55fcdd6926f3740bfd8a05b673c7'] },
        { spec: 'tree-sitter-starlark==1.3.0', hashes: ['53026cd8899785eb65fbad4aa8f87026cac777cb0ff121d133ae093daddb4ae3'] },
        { spec: 'tree-sitter-kotlin==1.1.0', hashes: ['d4d3f330f515ba8b91da04a5335eb9ff3ce071c7b7855958912f2560f6e14976'] },
        { spec: 'tree-sitter-svelte==1.0.2', hashes: ['febd1573c9469a1d4ce199801fd63d144d21e0f09e1458b1637ffb00f473ce0e'] },
        { spec: 'tree-sitter-matlab==1.3.1', hashes: ['505d5efdcbd1d76b7134eb7e79727265135c92f2cadbe119930604b5c65fdb46'] },
        { spec: 'tree-sitter-swift==0.7.4', hashes: ['6edfdeff86d842e7ee54f2a5d77dad9b6d9cc8b9f1ae0342e1c4349c44348803'] },
        { spec: 'tree-sitter-julia==0.23.1', hashes: ['13031aa4c9ac7d0665aa3ecd9fbc6f9c6afd601c68f6ae67a8eeaca01465aeed'] },
        { spec: 'tree-sitter-pascal==0.11.0', hashes: ['99346d54c928d42c820c0aa262f6acbf4fb2856d69016f1df11f834f681b45e0'] },
        { spec: 'tree-sitter-commonlisp==0.4.1', hashes: ['5990660d55567565fee2dd609b4500c6fd0049c82d5ea195779d7c6dd78a75cc'] },
        { spec: 'tree-sitter-verilog==1.0.3', hashes: ['da82da153a8d515941da26d84d51b6b79d0fe42d0a0de19845562c3b1dd091c1'] },
        { spec: 'tree-sitter-systemverilog==0.4.1', hashes: ['ed3af21d1c9265d3e9dc16bef66b97b5ef22e9c5bc6b6a03ec4417b451b2fec2'] },
        { spec: 'tree-sitter-zsh==0.63.4', hashes: ['98fb2c190ac2c4e1a11eb971d1ef819e42f90dd453cf362f2284664a8f5b6dc4'] },
        { spec: 'tree-sitter-puppet==1.3.0', hashes: ['ba0edc4e8adab5e3f4a64025fe1a9511ea1927369a0d2c3b9e3a1b92b75eea9b'] },
        { spec: 'tree-sitter-groovy==0.1.2', hashes: ['bb8b20e2c92a18509ad3b830aeba9f5754778903e7dfd6999c3efb3c79c43d76'] },
        { spec: 'tree-sitter-wgsl-bevy==0.1.4', hashes: ['b7d87a6102530d6aab11ef8b69e1730a259889dc98b794ddd3352419b6f8b198'] },
        { spec: 'tree-sitter-batch==0.11.1', hashes: ['755ca1e2dcbc06e62e7e254fd99b40bcef8d35a927fb8f123c72c60baf4bc6f5'] },
        { spec: 'tree-sitter-nix==0.1.0', hashes: ['9294bf94c2ece0b4e64c32f0de57b9ac861577bae81fac2dfabf954cfd25700e'] },
        { spec: 'tree-sitter-glsl==0.2.0', hashes: ['6d35e1d56aa634afc73ca75c465e47633109a38c62e37dc5b874b6566219edc8'] },
        { spec: 'tree-sitter-cuda==0.21.2', hashes: ['8e1e184181211a633263de2a379bc87a31677a3af91c4e9762b1a5ea6187a578'] },
        { spec: 'tree-sitter-make==1.1.1', hashes: ['0f6325bf5255bfdb3895aa18cbf3618734bc94f31bd89447559137675160a424'] },
        { spec: 'tree-sitter-zig==1.1.2', hashes: ['7b94f00a0e69231ac4ebf0aa763734b9b5637e0ff13634ebfe6d13fadece71e9'] },
        { spec: 'tree-sitter-luau==1.2.0', hashes: ['c8f86b022fe6d1a784e26fa2e898f1459a3f4d31555bed31bf6dda9c72e46f6d'] },
        { spec: 'tree-sitter-bicep==1.1.0', hashes: ['fe3e9621d427e826e2b6aa9fcd3eeba5527c7fec0fa640cfd1fa2a2ae7a67494'] },
      ],
    },
    exe: 'treesitter\\tree_sitter\\__init__.py',
    braucht: ['pyembed'],
  },
  {
    id: 'zig',
    titel: 'Zig',
    version: '0.17.0',
    mb: 96,
    wofuer: ['Zig-Dateien prüfen (zig ast-check); geladen wird das Zig-Paket, behalten nur zig.exe', 'Zig files (zig ast-check); the Zig package is downloaded, only zig.exe is kept'],
    quelle: {
      art: 'tar',
      // Prüfsumme aus ziglang.org/download/index.json, an der geladenen Datei nachgemessen (27.10.2026).
      url: 'https://ziglang.org/download/0.17.0/zig-x86_64-windows-0.17.0.zip',
      sha256: 'b5663f69581dcf391293fbf16c06cb80d81d806545ce618b4d0bab7f0eb8c428',
      name: 'zig.zip',
      teile: ['zig-x86_64-windows-0.17.0/zig.exe'],
      strip: 1,
    },
    exe: 'zig\\zig.exe',
  },
  {
    id: 'luau',
    titel: 'Luau (Roblox)',
    version: '0.744',
    mb: 3,
    wofuer: ['Luau-Dateien prüfen (luau-analyze)', 'Luau files (luau-analyze)'],
    quelle: {
      art: 'zip',
      // Prüfsumme aus der GitHub-Freigabe (digest), an der geladenen Datei nachgemessen (27.10.2026).
      url: 'https://github.com/luau-lang/luau/releases/download/0.744/luau-windows.zip',
      sha256: 'fde3e22c557aac6afe20a34e8050b7d8c290fa42638c04274a307ed5d0ef0db8',
      name: 'luau.zip',
    },
    exe: 'luau\\luau-analyze.exe',
  },
  {
    id: 'sass',
    titel: 'Sass (Dart Sass)',
    version: '1.106.1',
    mb: 5,
    wofuer: ['SCSS- und Sass-Dateien prüfen (übersetzt sie, ohne etwas zu schreiben)', 'SCSS and Sass files (compiles them without writing anything)'],
    quelle: {
      art: 'zip',
      url: 'https://github.com/sass/dart-sass/releases/download/1.106.1/dart-sass-1.106.1-windows-x64.zip',
      sha256: 'a6e5bf97187af4a175279eabb6316af597d6e4b06ec2099ae961dc553655d8e1',
      name: 'sass.zip',
    },
    exe: 'sass\\src\\dart.exe',
  },
  {
    id: 'glslang',
    titel: 'GLSL (glslang, Khronos)',
    version: '16.6.0',
    mb: 14,
    wofuer: ['GLSL-Shader (.vert, .frag, .comp …) prüfen; behalten wird nur glslang.exe', 'GLSL shaders (.vert, .frag, .comp …); only glslang.exe is kept'],
    quelle: {
      art: 'tar',
      url: 'https://github.com/KhronosGroup/glslang/releases/download/16.6.0/glslang-16.6.0-windows-x86_64-release.zip',
      sha256: '82bf434e69b9bb4829de7e2b4bc2c5e7a7861e53d66cf75e5cc70f5f694a8d9b',
      name: 'glslang.zip',
      teile: ['bin/glslang.exe'],
      strip: 1,
    },
    exe: 'glslang\\glslang.exe',
  },
  {
    id: 'dxc',
    titel: 'HLSL (DirectX Shader Compiler, Microsoft)',
    version: '1.9.2609',
    mb: 31,
    wofuer: ['HLSL-Shader prüfen (nur nötig ohne Windows-SDK, das dxc schon mitbringt)', 'HLSL shaders (only needed without the Windows SDK, which already ships dxc)'],
    quelle: {
      art: 'zip',
      url: 'https://github.com/microsoft/DirectXShaderCompiler/releases/download/v1.9.2609/dxc_2026_09_29.zip',
      sha256: 'ad31b1fc8443175d204f77a611fdb3ef2ec42759bdc2f1167368de24a4a7e7f1',
      name: 'dxc.zip',
    },
    exe: 'dxc\\bin\\x64\\dxc.exe',
  },
  {
    id: 'bicep',
    titel: 'Bicep (Azure)',
    version: '0.48.1',
    mb: 119,
    wofuer: ['Bicep-Dateien prüfen (bicep build ohne Laden fremder Module)', 'Bicep files (bicep build without restoring external modules)'],
    quelle: {
      art: 'datei',
      url: 'https://github.com/Azure/bicep/releases/download/v0.48.1/bicep-win-x64.exe',
      sha256: '398af294cf16ac4becdbd008a77d148d0e8e91492309a6b60ec911b7e1cab082',
      name: 'bicep.exe',
    },
    exe: 'bicep\\bicep.exe',
  },
  {
    id: 'meziantou',
    titel: 'Meziantou.Analyzer (C#)',
    version: '3.0.342',
    mb: 3,
    wofuer: [
      'Zusatzregeln beim Übersetzen von C#-Projekten: Regex ohne Zeitlimit, async-Fehler (Vorschläge); behalten werden nur die Analysator-DLLs',
      'extra rules when building C# projects: regex without timeout, async mistakes (suggestions); only the analyzer DLLs are kept',
    ],
    quelle: {
      art: 'tar',
      // Das NuGet-Paket ist ein ZIP (direkt aus api.nuget.org, MIT, Herausgeber meziantou). Behalten werden die Analysator-DLL je
      // Roslyn-Fassung (register.tsx wählt sie wie NuGet nach der Fassung des Übersetzers), die Datei, die alle Regeln ausschaltet,
      // und die Lizenz. Prüfsumme an der geladenen Datei gemessen (28.11.2026, 3'436'964 Byte).
      url: 'https://api.nuget.org/v3-flatcontainer/meziantou.analyzer/3.0.342/meziantou.analyzer.3.0.342.nupkg',
      sha256: '6b20dc076d961a0a0378c7898149da76394da0401cae0ac9691196c91092855e',
      name: 'meziantou.zip',
      teile: [
        'analyzers/dotnet/roslyn5.0/cs/Meziantou.Analyzer.dll',
        'analyzers/dotnet/roslyn5.6/cs/Meziantou.Analyzer.dll',
        'analyzers/dotnet/roslyn5.9/cs/Meziantou.Analyzer.dll',
        'configuration/none.editorconfig',
        'LICENSE.txt',
      ],
      strip: 0,
    },
    exe: 'meziantou\\analyzers\\dotnet\\roslyn5.9\\cs\\Meziantou.Analyzer.dll',
  },
  {
    id: 'nounsanitized',
    titel: 'eslint-plugin-no-unsanitized (Mozilla)',
    version: '4.1.5',
    mb: 1,
    wofuer: [
      'ESLint-Zusatzregeln: HTML aus Variablen in innerHTML, outerHTML, insertAdjacentHTML, document.write … (Vorschläge)',
      'ESLint extra rules: HTML from variables in innerHTML, outerHTML, insertAdjacentHTML, document.write … (suggestions)',
    ],
    quelle: {
      art: 'tar',
      // npm-Paket als .tgz direkt aus registry.npmjs.org (dist.tarball), ohne Unterpakete, MPL-2.0. dist.integrity (sha512) der
      // Paketquelle stimmt mit der geladenen Datei überein; die SHA-256 ist daran gemessen (28.11.2026, 17'859 Byte).
      url: 'https://registry.npmjs.org/eslint-plugin-no-unsanitized/-/eslint-plugin-no-unsanitized-4.1.5.tgz',
      sha256: '0041e63a9a2e58b23bc6bcf1aea6b1f32898be2cc78e6d59dfcc5c37c2a49d36',
      name: 'nounsanitized.tgz',
      teile: [],
      strip: 1,
    },
    exe: 'nounsanitized\\index.js',
    braucht: ['eslint'],
  },
  // ---- Welle 2 (28.11.2026, "Beides ja" auf "Downloads für Welle 2 freigeben?"); Auswertung in zusatzwerkzeuge.ts.
  {
    id: 'psscriptanalyzer',
    titel: 'PSScriptAnalyzer (PowerShell, Microsoft)',
    version: '1.25.0',
    mb: 15,
    wofuer: [
      'PowerShell-Skripte: Sicherheitsfehler (Invoke-Expression, Kennwort als Text …) rot, mögliche Fehler als Vorschläge; behalten werden nur die DLLs und Settings',
      'PowerShell scripts: security errors (Invoke-Expression, password as plain text …) red, possible bugs as suggestions; only the DLLs and Settings are kept',
    ],
    quelle: {
      art: 'tar',
      // Das Paket der PowerShell Gallery ist ein ZIP (.nupkg, MIT, Herausgeber Microsoft). Die Adresse leitet auf
      // cdn.powershellgallery.com/packages/psscriptanalyzer.1.25.0.nupkg weiter (gemessen). PackageHash (SHA512) der Gallery stimmt mit
      // der geladenen Datei; die SHA-256 ist daran gemessen (29.11.2026, 14'658'674 Byte). Behalten werden die Teile für Windows
      // PowerShell 5.1 (rund 7 MB statt 300 MB mit den Vergleichsdaten compatibility_profiles); ohne Settings bricht
      // Invoke-ScriptAnalyzer mit "PowerShellVersion" ab, ohne PSScriptAnalyzer.psd1 mit "Unable to find the PSScriptAnalyzer module
      // root" (beides gemessen; die .psd1 wird nur gelesen, die DLL wird direkt geladen). Zusammen 6,7 MB.
      url: 'https://www.powershellgallery.com/api/v2/package/PSScriptAnalyzer/1.25.0',
      sha256: '14e634c828eb98efb9f40b2918ba90f139ed5eccdf663a2a747736d996995d60',
      name: 'psscriptanalyzer.zip',
      teile: [
        'PSScriptAnalyzer.psd1',
        'Microsoft.Windows.PowerShell.ScriptAnalyzer.dll',
        'Microsoft.Windows.PowerShell.ScriptAnalyzer.BuiltinRules.dll',
        'Microsoft.PowerShell.CrossCompatibility.dll',
        'Newtonsoft.Json.dll',
        'Settings',
        'LICENSE',
        'ThirdPartyNotices.txt',
      ],
      strip: 0,
    },
    exe: 'psscriptanalyzer\\Microsoft.Windows.PowerShell.ScriptAnalyzer.dll',
  },
  {
    id: 'shellcheck',
    titel: 'ShellCheck (Bash/sh)',
    version: '0.11.0',
    mb: 8,
    wofuer: ['Shell-Skripte: Fehler rot, Warnungen als Vorschläge (entpackt 35 MB)', 'shell scripts: errors red, warnings as suggestions (35 MB unpacked)'],
    quelle: {
      art: 'zip',
      // GitHub-Freigabe koalaman/shellcheck v0.11.0, GPL-3.0. Prüfsumme der Freigabe (digest) stimmt mit der geladenen Datei
      // (29.11.2026, 8'068'167 Byte).
      url: 'https://github.com/koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.zip',
      sha256: '8a4e35ab0b331c85d73567b12f2a444df187f483e5079ceffa6bda1faa2e740e',
      name: 'shellcheck.zip',
    },
    exe: 'shellcheck\\shellcheck.exe',
  },
  {
    id: 'mypy',
    titel: 'mypy (Python-Typen)',
    version: '2.4.1',
    mb: 14,
    wofuer: [
      'Python: falsche Argumente beim Aufruf rot, weitere Typfehler als Vorschläge (fertige Pakete für Python 3.14, entpackt 50 MB)',
      'Python: wrong call arguments red, other type errors as suggestions (ready-made packages for Python 3.14, 50 MB unpacked)',
    ],
    quelle: {
      art: 'pip',
      // Alle von pypi.org, MIT (typing-extensions PSF-2.0, pathspec MPL-2.0). Hashes aus der Paketquelle (digests.sha256); mypy und
      // librt sind übersetzt (cp314), ast-serialize gilt ab Python 3.9 (abi3). Probe 29.11.2026: Laden 8 s, Prüfung je Datei 0,3-2,6 s.
      python: '3.14',
      pakete: [
        { spec: 'mypy==2.4.1', hashes: ['51f742d4154824837ca6e92aa81f00eec222700a3c337bd258e5562a3880d75a'] },
        { spec: 'librt==0.17.0', hashes: ['b88cc48007dae6f2efff4636cbf4cc59eca733aa39472d757f95c694a3a7bfcb'] },
        { spec: 'ast-serialize==0.13.1', hashes: ['ddf7cbc9c8abf70102c4a088efe154bb86bfb825b0a10e556d2b15972cf99bd7'] },
        { spec: 'pathspec==1.1.1', hashes: ['a00ce642f577bf7f473932318056212bc4f8bfdf53128c78bbd5af0b9b20b189'] },
        { spec: 'mypy-extensions==1.2.0', hashes: ['993e7a20aa5671eb41a7132cf555af30062da99729601601b9a8382b11cae768'] },
        { spec: 'typing-extensions==4.16.0', hashes: ['481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8'] },
      ],
    },
    exe: 'mypy\\mypy\\__init__.py',
  },
  // ---- Welle 2, Rest (29.11.2026: "mach jetzt den Rest und sorg dafür, dass alles drin ist"); Einbindung in register.tsx,
  // Auswertung in zusatzwerkzeuge.ts.
  {
    id: 'vsthreading',
    titel: 'Microsoft.VisualStudio.Threading.Analyzers (C#)',
    version: '18.12.1',
    mb: 1,
    wofuer: [
      'Zusatzregeln beim Übersetzen von C#-Projekten: async und Threads (ThreadStatic falsch, Task im using nicht abgewartet rot, weitere als Vorschläge)',
      'extra rules when building C# projects: async and threads (wrong ThreadStatic, task in using not awaited red, others as suggestions)',
    ],
    quelle: {
      art: 'tar',
      // NuGet-Paket (ZIP) direkt aus api.nuget.org, MIT, Herausgeber Microsoft. Prüfsumme an der geladenen Datei gemessen (29.11.2026,
      // 617'113 Byte). Behalten werden die zwei Analysator-DLLs (ohne CodeFixes, die nur Visual Studio braucht), die Listen, die das Paket
      // sonst als AdditionalFiles einträgt (u. a. Ausnahmen für VSTHRD103), und die Hinweise NOTICE. Zusammen 0,54 MB.
      url: 'https://api.nuget.org/v3-flatcontainer/microsoft.visualstudio.threading.analyzers/18.12.1/microsoft.visualstudio.threading.analyzers.18.12.1.nupkg',
      sha256: 'c39e8dcebc83ead26cd23e8f69608ef789a7af6f9c7f8db1742a9275e1fa7b32',
      name: 'vsthreading.zip',
      teile: [
        'analyzers/cs/Microsoft.VisualStudio.Threading.Analyzers.dll',
        'analyzers/cs/Microsoft.VisualStudio.Threading.Analyzers.CSharp.dll',
        'buildTransitive/AdditionalFiles',
        'NOTICE',
      ],
      strip: 0,
    },
    exe: 'vsthreading\\analyzers\\cs\\Microsoft.VisualStudio.Threading.Analyzers.CSharp.dll',
  },
  {
    id: 'unityanalyzers',
    titel: 'Microsoft.Unity.Analyzers (Unity-C#)',
    version: '1.28.0',
    mb: 1,
    wofuer: [
      'Zusatzregeln für Unity-Skripte und Projekte mit UnityEngine-Verweis: falsche Unity-Nachricht, new für Komponenten, Destroy auf Transform … rot, weitere als Vorschläge',
      'extra rules for Unity scripts and projects referencing UnityEngine: wrong Unity message, new on components, Destroy on Transform … red, others as suggestions',
    ],
    quelle: {
      art: 'tar',
      // NuGet-Paket (ZIP) direkt aus api.nuget.org, MIT (Lizenzangabe der .nuspec; das Paket verlangt Zustimmung zur Lizenz), Herausgeber
      // Microsoft. Prüfsumme an der geladenen Datei gemessen (29.11.2026, 168'715 Byte). Behalten: die Analysator-DLL und README.md.
      url: 'https://api.nuget.org/v3-flatcontainer/microsoft.unity.analyzers/1.28.0/microsoft.unity.analyzers.1.28.0.nupkg',
      sha256: '8b5fcfc94090a5d925a84c78b0091962a8accd682ef978c4753cffbc01cefb21',
      name: 'unityanalyzers.zip',
      teile: ['analyzers/dotnet/cs/Microsoft.Unity.Analyzers.dll', 'README.md'],
      strip: 0,
    },
    exe: 'unityanalyzers\\analyzers\\dotnet\\cs\\Microsoft.Unity.Analyzers.dll',
  },
  {
    id: 'tseslint',
    titel: 'typescript-eslint (TypeScript mit Typen)',
    version: '8.74.0',
    mb: 6,
    wofuer: [
      'TypeScript: nicht abgewartete Promise und Promise in einer Bedingung rot, async-Funktion als void-Rückruf Vorschlag (29 Pakete samt TypeScript 6.0.3, entpackt 31 MB)',
      'TypeScript: floating promises and promises in conditions red, async function as void callback suggestion (29 packages incl. TypeScript 6.0.3, 31 MB unpacked)',
    ],
    // Eigene TypeScript-Fassung 6.0.3: typescript-eslint verlangt ">=4.8.4 <6.1.0", das Werkzeug typescript ist 7.0.2 und hat die
    // Schnittstelle für Programme nicht mehr (package.json exportiert nur lib/version.cjs, nachgesehen 29.11.2026).
    quelle: { art: 'npm', paket: TSESLINT_PACKAGE, lock: TSESLINT_LOCK, ohnePeer: true },
    exe: 'tseslint\\node_modules\\typescript-eslint\\dist\\index.js',
    braucht: ['eslint'],
  },
  {
    id: 'regexp',
    titel: 'eslint-plugin-regexp (reguläre Ausdrücke)',
    version: '3.3.3',
    mb: 4,
    wofuer: [
      'ESLint-Zusatzregeln für reguläre Ausdrücke in JavaScript und TypeScript: Rückverfolgung ohne Ende (ReDoS), Teile, die nie greifen, falsche Rückverweise (Vorschläge; 10 Pakete, entpackt 3,4 MB)',
      'ESLint extra rules for regular expressions in JavaScript and TypeScript: catastrophic backtracking (ReDoS), parts that never match, broken backreferences (suggestions; 10 packages, 3.4 MB unpacked)',
    ],
    quelle: { art: 'npm', paket: REGEXP_PACKAGE, lock: REGEXP_LOCK, ohnePeer: true },
    exe: 'regexp\\node_modules\\eslint-plugin-regexp\\dist\\index.js',
    braucht: ['eslint'],
  },
  {
    id: 'jscpd',
    titel: 'jscpd (doppelter Code)',
    version: '5.4.3',
    mb: 9,
    wofuer: [
      'kopierte Blöcke ab 8 Zeilen in derselben Datei, über 200 Sprachen (Vorschläge; ein Programm für Windows x64, entpackt 45 MB)',
      'copied blocks of 8 lines or more within one file, over 200 languages (suggestions; one program for Windows x64, 45 MB unpacked)',
    ],
    quelle: {
      art: 'tar',
      // jscpd 5 ist ein fertiges Programm (Rust); das npm-Paket jscpd wählt nur das passende Unterpaket. Geladen wird direkt das für Windows
      // x64 aus registry.npmjs.org (dist.tarball), MIT, Herausgeber kucherenko. dist.integrity (sha512) stimmt mit der geladenen Datei,
      // die SHA-256 ist daran gemessen (29.11.2026, 9'185'403 Byte).
      url: 'https://registry.npmjs.org/jscpd-windows-x64-msvc/-/jscpd-windows-x64-msvc-5.4.3.tgz',
      sha256: '794984fc6127f28dbf294e80aaa05f2fc5786f7da01b0e3442469ec54c32f451',
      name: 'jscpd.tgz',
      teile: [],
      strip: 1,
    },
    exe: 'jscpd\\bin\\jscpd.exe',
  },
]

// ---- Ordner der Werkzeuge: eingestellt (werkzeug_ordner), sonst %LOCALAPPDATA%\Code-Waechter\Werkzeuge.
let configured = ''

export function setToolDirOption(value: string): void {
  configured = value.trim().replace(/[\\/]+$/, '')
}

// Nie ein Ordner, in den andere Benutzer schreiben dürfen (C:\Users\Public): dort könnte jemand ein Prüfprogramm austauschen.
export async function toolDir($: any): Promise<string> {
  if (configured.length > 0) return configured.replace(/\//g, '\\')
  let base = ''
  try {
    base = String((await $.env.get('LOCALAPPDATA')) ?? '')
  } catch {
    base = ''
  }
  if (!isAbsolute(base)) throw new Error(t('LOCALAPPDATA ist nicht gesetzt; bitte den Ordner für Prüfprogramme einstellen', 'LOCALAPPDATA is not set; please set the checker folder'))
  return `${base}\\Code-Waechter\\Werkzeuge`
}

// Voller Pfad eines geladenen Werkzeugs, oder undefined.
export async function toolPath($: any, id: ToolId): Promise<string | undefined> {
  const def = TOOLS.find(x => x.id === id)
  if (!def) return undefined
  try {
    const p = `${await toolDir($)}\\${def.exe}`
    return (await $.fs.exists(p)) ? p : undefined
  } catch {
    return undefined
  }
}

// ---- Laden
// PowerShell lädt, vergleicht die Prüfsumme und packt aus. Werte kommen über die Umgebung, nie in den Befehlstext.
// Schutz:
// - Ein schon vorhandener Zielordner wird nur ersetzt, wenn er die Marke der Mod trägt (sonst gehört er dem Benutzer und bleibt unberührt).
// - Ein Zip mit Einträgen außerhalb des Zielordners ("..", Laufwerk, führender Schrägstrich) wird verworfen; tar.exe verweigert solche
//   Einträge von sich aus.
// - Alle Pfade wörtlich (-LiteralPath, WebClient): eckige Klammern im Ordnernamen sind kein Suchmuster.
// - Jeder Ladevorgang hat seinen eigenen Zwischenordner, der am Ende immer verschwindet; eine Sperrdatei je Werkzeug verhindert, dass
//   zwei Chats gleichzeitig dasselbe Werkzeug laden (auch bei npm und pip, siehe LOCK_PS).
// - Bricht ein Ladevorgang an der Zeitgrenze ab (process.run höchstens 600000 ms), endet PowerShell hart und räumt nicht auf.
//   Darum gilt eine Sperre, die älter als 11 Minuten ist, als verwaist, und Zwischenordner älter als 15 Minuten werden beim
//   nächsten Laden weggeräumt: kein Ladevorgang lebt so lange.
// - Die Marke enthält die Fassung ("code-waechter 8.5.12"); eine andere Fassung gilt als veraltet und wird neu geladen.
export const TOOL_MARK = '.code-waechter-werkzeug'

// Längste Laufzeit eines Ladevorgangs (Höchstwert von Claude Code für process.run).
const LOAD_MS = 600000

const LOCK_LINES = [
  '[IO.Directory]::CreateDirectory($env:CW_DIR)|Out-Null',
  "Get-ChildItem -LiteralPath $env:CW_DIR -Filter '_laden_*' -Force -ErrorAction SilentlyContinue | Where-Object {$_.LastWriteTime -lt (Get-Date).AddMinutes(-15)} | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue",
  "$sperre=Join-Path $env:CW_DIR ('.laedt_'+$env:CW_ID)",
  "if((Test-Path -LiteralPath $sperre) -and ((Get-Item -LiteralPath $sperre).LastWriteTime -lt (Get-Date).AddMinutes(-11))){Remove-Item -LiteralPath $sperre -Force}",
]

// Sperre für npm und pip (die ohne DOWNLOAD_PS laden): CW_GESPERRT oder CW_BESETZT.
const LOCK_PS = [
  "$ErrorActionPreference='Stop'",
  ...LOCK_LINES,
  // Besetzt ist es nur, wenn die Sperrdatei wirklich da ist; jeder andere Fehler (Ordner nicht beschreibbar ...) kommt mit Grund.
  "try{[IO.File]::Open($sperre,'CreateNew').Dispose();Write-Output 'CW_GESPERRT'}catch{if(Test-Path -LiteralPath $sperre){Write-Output 'CW_BESETZT'}else{Write-Output ('CW_FEHLER '+$_.Exception.Message)}}",
].join(';')
const UNLOCK_PS = "Remove-Item -LiteralPath (Join-Path $env:CW_DIR ('.laedt_'+$env:CW_ID)) -Force -ErrorAction SilentlyContinue"

const DOWNLOAD_PS = [
  "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'",
  '[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12',
  `$ziel=$env:CW_ZIEL;$marke=Join-Path $ziel '${TOOL_MARK}'`,
  "if((Test-Path -LiteralPath $ziel) -and -not (Test-Path -LiteralPath $marke)){Write-Output 'CW_FREMD';exit 5}",
  ...LOCK_LINES,
  "try{[IO.File]::Open($sperre,'CreateNew').Dispose()}catch{if(Test-Path -LiteralPath $sperre){Write-Output 'CW_BESETZT';exit 6};Write-Output ('CW_FEHLER '+$_.Exception.Message);exit 7}",
  "$tmp=Join-Path $env:CW_DIR ('_laden_'+[guid]::NewGuid().ToString('N'));$code=0",
  'try{' +
    '[IO.Directory]::CreateDirectory($tmp)|Out-Null;$datei=Join-Path $tmp $env:CW_NAME;' +
    "$w=New-Object Net.WebClient;$w.Headers['User-Agent']='Wget/1.21 (code-waechter)';$w.DownloadFile($env:CW_URL,$datei);" +
    '$h=(Get-FileHash -LiteralPath $datei -Algorithm SHA256).Hash.ToLower();' +
    "if($h -ne $env:CW_SHA){Write-Output ('CW_SHA_FALSCH '+$h);$code=3}else{" +
      "$x=Join-Path $tmp 'x';" +
      "if($env:CW_ART -eq 'zip'){" +
        'Add-Type -AssemblyName System.IO.Compression.FileSystem;$z=[IO.Compression.ZipFile]::OpenRead($datei);$bad=$false;' +
        "foreach($e in $z.Entries){$n=$e.FullName.Replace([char]92,[char]47);if($n.StartsWith('/') -or $n -match '^[A-Za-z]:' -or ('/'+$n+'/').Contains('/../')){$bad=$true}};$z.Dispose();" +
        "if($bad){Write-Output 'CW_ZIP_UNSICHER';$code=4}else{Expand-Archive -LiteralPath $datei -DestinationPath $x -Force}" +
      "}elseif($env:CW_ART -eq 'tar'){" +
        "[IO.Directory]::CreateDirectory($x)|Out-Null;$teile=@($env:CW_TEILE -split '\\|' | Where-Object {$_});" +
        '& (Join-Path $env:SystemRoot \'System32\\tar.exe\') -xf $datei -C $x --strip-components $env:CW_STRIP @teile;' +
        "if($LASTEXITCODE -ne 0){Write-Output ('CW_TAR_FEHLER '+$LASTEXITCODE);$code=4}" +
      '}else{[IO.Directory]::CreateDirectory($x)|Out-Null;Move-Item -LiteralPath $datei -Destination (Join-Path $x $env:CW_NAME)};' +
      // Eine alte Fassung wird nicht gelöscht, sondern erst als Ganzes in den Zwischenordner umbenannt. [IO.Directory]::Move gelingt
      // ganz oder gar nicht; Remove-Item und Move-Item bleiben bei einer offenen Datei halb stehen (gemessen 06.11.2026: Move-Item
      // verschob die Marke, die offene Datei blieb, danach galt der Ordner als fremd). Scheitert das Einsetzen, kommt die alte zurück.
      'if($code -eq 0){' +
        "$alt=Join-Path $tmp 'alt';if(Test-Path -LiteralPath $ziel){[IO.Directory]::Move($ziel,$alt)};" +
        'try{' +
          '$k=@(Get-ChildItem -LiteralPath $x -Force);' +
          "if($env:CW_ART -eq 'zip' -and $k.Count -eq 1 -and $k[0].PSIsContainer){[IO.Directory]::Move($k[0].FullName,$ziel)}else{[IO.Directory]::Move($x,$ziel)};" +
          "Set-Content -LiteralPath $marke -Value ('code-waechter '+$env:CW_VER) -Encoding ascii;Write-Output 'CW_FERTIG'" +
        '}catch{' +
          'if((Test-Path -LiteralPath $alt) -and (Test-Path -LiteralPath $ziel)){Remove-Item -LiteralPath $ziel -Recurse -Force -ErrorAction SilentlyContinue};' +
          'if((Test-Path -LiteralPath $alt) -and -not (Test-Path -LiteralPath $ziel)){[IO.Directory]::Move($alt,$ziel)};throw' +
        '}' +
      '}' +
    '}' +
  '}finally{Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue;Remove-Item -LiteralPath $sperre -Force -ErrorAction SilentlyContinue}',
  'exit $code',
].join(';')

// Marke prüfen für npm- und pip-Pakete (die ins Ziel installieren statt es zu ersetzen).
async function foreignTarget($: any, ziel: string): Promise<boolean> {
  try {
    return (await $.fs.exists(ziel)) && !(await $.fs.exists(`${ziel}\\${TOOL_MARK}`))
  } catch {
    return false
  }
}

type Run = { ok: boolean; exitCode: number; out: string; reason: string }

async function run($: any, argv: string[], env: Record<string, string>, timeoutMs: number, cwd?: string): Promise<Run> {
  // Nur mit vollem Pfad starten (prozess.ts), und im Werkzeugordner arbeiten statt im Ordner des Projekts.
  const exe = await resolveExe($, argv[0] ?? '')
  if (!exe) return { ok: false, exitCode: -1, out: '', reason: t(`Programm "${argv[0]}" nicht gefunden`, `program "${argv[0]}" not found`) }
  try {
    const r = await $.process.run([exe, ...argv.slice(1)], { env, timeoutMs, cwd })
    return { ok: true, exitCode: r.exitCode, out: `${r.stdout ?? ''}\n${r.stderr ?? ''}`, reason: '' }
  } catch (err) {
    return { ok: false, exitCode: -1, out: '', reason: String((err as { message?: string })?.message ?? err).slice(0, 200) }
  }
}

// Mit Abhängigkeiten, in der richtigen Reihenfolge (Node vor TypeScript, PHP vor PHPStan, Java-Laufzeit vor Java und Kotlin).
export function withDependencies(ids: ToolId[]): ToolId[] {
  const out: ToolId[] = []
  const add = (id: ToolId) => {
    if (out.includes(id)) return
    for (const dep of TOOLS.find(x => x.id === id)?.braucht ?? []) add(dep)
    out.push(id)
  }
  for (const id of ids) add(id)
  return out
}

// Fassung laut Marke im Ordner des Werkzeugs. undefined: keine Marke der Mod (der Ordner gehört dem Benutzer und bleibt, wie er ist);
// '': Marke ohne Fassung (älterer Stand der Mod oder abgebrochener Ladevorgang), das Werkzeug gilt als veraltet.
export async function installedVersion($: any, id: ToolId): Promise<string | undefined> {
  try {
    const raw = String(await $.fs.read(`${await toolDir($)}\\${id}\\${TOOL_MARK}`)).trim()
    const m = /^code-waechter(?:\s+(\S+))?$/.exec(raw)
    return m ? (m[1] ?? '') : undefined
  } catch {
    return undefined
  }
}

// Was wirklich geladen werden muss: die gewünschten Werkzeuge samt Abhängigkeiten, ohne die schon vorhandenen in der aktuellen Fassung.
export async function toInstall($: any, ids: ToolId[]): Promise<ToolDef[]> {
  const out: ToolDef[] = []
  for (const id of withDependencies(ids)) {
    const def = TOOLS.find(x => x.id === id)
    if (!def) continue
    if (await toolPath($, id)) {
      const v = await installedVersion($, id)
      if (v === undefined || v === def.version) continue
    }
    out.push(def)
  }
  return out
}

const short = (s: string): string =>
  s
    // wie rein() in sicherheit.ts: auch Richtungszeichen, Zeichen ohne Breite und Unicode-Tags (Schlusspruefung 28.11.2026)
    .replace(/[\u0000-\u001f\u007f-\u009f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, ' ')
    .replace(/[\u{E0000}-\u{E007F}]/gu, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 200)

// Uhrzeit in ms, 0 wenn die Uhr nicht lesbar ist.
async function clockNow($: any): Promise<number> {
  try {
    return Number(await $.clock.now()) || 0
  } catch {
    return 0
  }
}

// npm- und pip-Pakete: installieren ins Ziel. Rückgabe: das Ergebnis des Laufs oder eine fertige Meldungszeile.
async function loadPackage($: any, def: ToolDef, python: string[], dir: string, ziel: string): Promise<Run | string> {
  const q = def.quelle
  if (q.art === 'npm') {
    const node = await toolPath($, 'node')
    if (!node) return t(`✖ ${def.titel}: Node.js fehlt (wird zuerst gebraucht).`, `✖ ${def.titel}: Node.js is missing (needed first).`)
    const nodeDir = node.replace(/\\[^\\]+$/, '')
    try {
      // Marke zuerst (ohne Fassung): der Ordner gehört ab jetzt der Mod, auch wenn das Laden abbricht (ein neuer Versuch darf
      // ihn ersetzen); die Fassung kommt erst nach dem fertigen Laden dazu.
      await $.fs.write(`${ziel}\\${TOOL_MARK}`, 'code-waechter\n')
      await $.fs.write(`${ziel}\\package.json`, q.paket)
      await $.fs.write(`${ziel}\\package-lock.json`, q.lock)
    } catch (err) {
      return t(`✖ ${def.titel}: Paketliste nicht schreibbar (${short(String(err))}).`, `✖ ${def.titel}: could not write the package list (${short(String(err))}).`)
    }
    let path = ''
    try {
      path = String((await $.env.get('PATH')) ?? '')
    } catch {
      path = ''
    }
    // npm ci: genau die Fassungen und Prüfsummen der mitgelieferten package-lock.json; passt etwas nicht, bricht es ab.
    return run(
      $,
      [node, `${nodeDir}\\node_modules\\npm\\bin\\npm-cli.js`, 'ci', '--prefix', ziel, '--ignore-scripts', '--no-audit', '--no-fund', '--loglevel=error', ...(q.ohnePeer ? ['--legacy-peer-deps'] : [])],
      { PATH: `${nodeDir};${path}` },
      LOAD_MS,
      ziel,
    )
  }
  if (q.art === 'pip') {
    // Zwischendatei mit eigenem Namen je Ladevorgang, danach gelöscht.
    const req = `${dir}\\_laden_${def.id}_${Date.now().toString(36)}.txt`
    try {
      await $.fs.write(`${ziel}\\${TOOL_MARK}`, 'code-waechter\n')
      await $.fs.write(req, q.pakete.map(p => `${p.spec} ${p.hashes.map(h => `--hash=sha256:${h}`).join(' ')}`).join('\n') + '\n')
    } catch (err) {
      return t(`✖ ${def.titel}: Hilfsdatei nicht schreibbar (${short(String(err))}).`, `✖ ${def.titel}: could not write helper file (${short(String(err))}).`)
    }
    const forPython = q.python ? ['--python-version', q.python, '--implementation', 'cp', '--platform', 'win_amd64'] : []
    const r = await run(
      $,
      [...python, '-m', 'pip', 'install', '--target', ziel, '--upgrade', '--require-hashes', '--only-binary=:all:', '--no-deps', ...forPython, '--disable-pip-version-check', '-r', req],
      { PYTHONSAFEPATH: '1' },
      LOAD_MS,
      dir, // nicht im Projektordner: "python -m" lädt sonst Module aus dem aktuellen Ordner
    )
    await run($, ['powershell', '-NoProfile', '-NonInteractive', '-Command', 'Remove-Item -LiteralPath $env:CW_DATEI -Force -ErrorAction SilentlyContinue'], { CW_DATEI: req }, 20000, dir)
    return r
  }
  return t(`✖ ${def.titel}: unbekannte Quelle.`, `✖ ${def.titel}: unknown source.`)
}

// Lädt ein Werkzeug. Rückgabe: Meldungszeile.
export async function installTool($: any, def: ToolDef, python: string[]): Promise<string> {
  const dir = await toolDir($)
  const ziel = `${dir}\\${def.id}`
  const q = def.quelle
  const foreign = t(
    `✖ ${def.titel}: der Ordner ${ziel} gibt es schon und er gehört nicht der Mod; er bleibt unberührt (selbst löschen oder einen anderen Werkzeugordner einstellen).`,
    `✖ ${def.titel}: the folder ${ziel} already exists and does not belong to the mod; it is left alone (delete it yourself or choose another checker folder).`,
  )
  const busy = t(`✖ ${def.titel}: wird gerade schon geladen (anderer Chat); bitte danach noch einmal versuchen.`, `✖ ${def.titel}: already being installed (another chat); please try again afterwards.`)
  const t0 = await clockNow($)
  // Gemeinsamer Abschluss: Zeitgrenze benennen, Ergebnis prüfen, bei npm und pip die Marke mit Fassung schreiben.
  const finish = async (r: Run): Promise<string> => {
    if (!r.ok) {
      const now = t0 > 0 ? await clockNow($) : 0
      if (now > 0 && now - t0 >= LOAD_MS - 1000) {
        return t(
          `✖ ${def.titel}: Zeitgrenze von ${LOAD_MS / 60000} Minuten erreicht, Download zu langsam; Reste werden beim nächsten Versuch weggeräumt.`,
          `✖ ${def.titel}: time limit of ${LOAD_MS / 60000} minutes reached, download too slow; leftovers are removed on the next attempt.`,
        )
      }
      return t(`✖ ${def.titel}: konnte nicht laufen (${r.reason}).`, `✖ ${def.titel}: could not run (${r.reason}).`)
    }
    // Ein Fehlschlag ist nie "geladen", auch wenn eine alte Fassung noch da ist (sonst bekäme sie bei npm/pip die neue Nummer).
    // Ein Download meldet seinen Erfolg selbst mit CW_FERTIG.
    const download = q.art === 'zip' || q.art === 'datei' || q.art === 'tar'
    if (r.exitCode !== 0 || (download && !/CW_FERTIG/.test(r.out)) || !(await toolPath($, def.id))) {
      const why = short(r.out) || t('keine Rückmeldung', 'no output')
      return t(`✖ ${def.titel}: nicht geladen (${why}).`, `✖ ${def.titel}: not installed (${why}).`)
    }
    if (q.art === 'npm' || q.art === 'pip') {
      try {
        await $.fs.write(`${ziel}\\${TOOL_MARK}`, `code-waechter ${def.version}\n`)
      } catch {
        // ohne Fassung in der Marke gilt das Werkzeug später nur als veraltet und wird neu geladen
      }
    }
    return t(`✔ ${def.titel} ${def.version} geladen.`, `✔ ${def.titel} ${def.version} installed.`)
  }
  if (q.art === 'zip' || q.art === 'datei' || q.art === 'tar') {
    const r = await run(
      $,
      ['powershell', '-NoProfile', '-NonInteractive', '-Command', DOWNLOAD_PS],
      {
        CW_DIR: dir,
        CW_ID: def.id,
        CW_NAME: q.name,
        CW_URL: q.url,
        CW_SHA: q.sha256,
        CW_ZIEL: ziel,
        CW_ART: q.art,
        CW_TEILE: q.art === 'tar' ? q.teile.join('|') : '',
        CW_STRIP: q.art === 'tar' ? String(q.strip) : '0',
        CW_VER: def.version,
      },
      // Höchstwert von Claude Code für process.run: 600000 ms. Mit 900000 lehnte Claude Code 2.1.308 jeden Download ab
      // ("init.timeoutMs is a whole number of ms, 1 to 600000", gemessen 27.10.2026).
      LOAD_MS,
      dir,
    )
    if (r.ok && /CW_FREMD/.test(r.out)) return foreign
    if (r.ok && /CW_BESETZT/.test(r.out)) return busy
    if (r.ok && /CW_ZIP_UNSICHER/.test(r.out)) {
      return t(`✖ ${def.titel}: das Paket enthält Pfade außerhalb des Zielordners, verworfen (nichts geladen).`, `✖ ${def.titel}: the archive contains paths outside the target folder, discarded (nothing installed).`)
    }
    if (r.ok && /CW_SHA_FALSCH/.test(r.out)) {
      return t(`✖ ${def.titel}: Prüfsumme stimmt nicht, Datei verworfen (nichts geladen).`, `✖ ${def.titel}: checksum mismatch, file discarded (nothing installed).`)
    }
    return finish(r)
  }
  if (await foreignTarget($, ziel)) return foreign
  // npm und pip: dieselbe Sperrdatei wie bei den Downloads, sonst arbeiten zwei Chats gleichzeitig im selben Ordner.
  const lock = await run($, ['powershell', '-NoProfile', '-NonInteractive', '-Command', LOCK_PS], { CW_DIR: dir, CW_ID: def.id }, 20000, dir)
  if (!lock.ok) return t(`✖ ${def.titel}: konnte nicht laufen (${lock.reason}).`, `✖ ${def.titel}: could not run (${lock.reason}).`)
  if (/CW_BESETZT/.test(lock.out)) return busy
  if (!/CW_GESPERRT/.test(lock.out)) {
    const why = short(lock.out) || t('keine Rückmeldung', 'no output')
    return t(`✖ ${def.titel}: Sperre im Werkzeugordner nicht anlegbar (${why}).`, `✖ ${def.titel}: could not create the lock in the checker folder (${why}).`)
  }
  try {
    const r = await loadPackage($, def, python, dir, ziel)
    return typeof r === 'string' ? r : await finish(r)
  } finally {
    await run($, ['powershell', '-NoProfile', '-NonInteractive', '-Command', UNLOCK_PS], { CW_DIR: dir, CW_ID: def.id }, 20000, dir)
  }
}

// Übersicht für den Befehl: was da ist, was fehlt.
export async function toolOverview($: any): Promise<string> {
  let dir = ''
  try {
    dir = await toolDir($)
  } catch (err) {
    return `${t('Code-Wächter Prüfprogramme', 'Code Guard checkers')}: ${short(String((err as { message?: string })?.message ?? err))}`
  }
  const lines = [t(`Code-Wächter Prüfprogramme (Ordner: ${dir})`, `Code Guard checkers (folder: ${dir})`)]
  for (const d of TOOLS) {
    const have = await toolPath($, d.id)
    const what = t(d.wofuer[0], d.wofuer[1])
    const v = have ? await installedVersion($, d.id) : undefined
    lines.push(
      !have
        ? `  ✖ ${d.id.padEnd(10)} ${d.titel} ${d.version}, ${d.mb} MB – ${what}`
        : v !== undefined && v !== d.version
          ? t(`  ⚠ ${d.id.padEnd(10)} ${d.titel} veraltet (geladen ${v || '?'}, aktuell ${d.version}) – ${what}`, `  ⚠ ${d.id.padEnd(10)} ${d.titel} outdated (installed ${v || '?'}, current ${d.version}) – ${what}`)
          : `  ✔ ${d.id.padEnd(10)} ${d.titel} ${d.version} – ${what}`,
    )
  }
  lines.push(
    '',
    t(
      'Laden: /waechter-werkzeuge laden <Name …> oder /waechter-werkzeuge laden alle. Alles direkt vom Hersteller, mit Prüfsumme, ohne Installation.',
      'Install: /waechter-werkzeuge install <name …> or /waechter-werkzeuge install all. Straight from the vendor, checksum-verified, no installation.',
    ),
  )
  return lines.join('\n')
}
