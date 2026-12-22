# othermanifest build brief, Dec 22 2026 credit-burn wave 2

Pick: othermanifest (Dec 20 runner-up). Evening run Dec 22 8:12 PM: pick something else, this one is taken.

Evidence re-verified Dec 22 2026 live: GHSA-mvj9-v8wm-6grv, published Dec 20 2026,
github.com/asyncapi/spec-json-schemas/v6 (Go) version 6.11.2 only, no patched version.
Its index.js contains an obfuscated dropper beside schema exports; Node loading it spawns
a detached hidden node process, downloads a script from an IPFS gateway, saves sync.js under
local app data, runs it detached. CWE-506. Credit OpenSSF.
Primary: https://github.com/advisories/GHSA-mvj9-v8wm-6grv
Gap: heavy commercial scanners exist (Socket, DefectDojo package analysis npm/PyPI only per
its docs). No small deterministic offline checker answering one question: does this package
contain executable code for a different ecosystem than its manifest declares, especially
entrypoints, install hooks, loader signals, disguised files, and zero native code?
Legit polyglot packages exist, so severity tiers plus allowlist, never a bare foreign-file alarm.

Tool: single-file stdlib Python CLI othermanifest.py. Static analysis only. NEVER executes,
imports, or extracts-and-runs package contents. Reads directory trees and archives
(.zip/.whl/.jar/.nupkg, .tar/.tar.gz/.tgz/.gem) by listing entries and reading bounded
text heads in memory. No network.

Declared ecosystems from manifests: go.mod=go, package.json=node,
pyproject.toml/setup.py/PKG-INFO=python, Cargo.toml=rust, composer.json=php,
Gemfile/*.gemspec=ruby, pom.xml/build.gradle(.kts)=java, *.csproj/*.nuspec=dotnet.
--expect ECO overrides/adds. Foreign code extensions mapped per ecosystem.

Flags (severity):
- FOREIGN-ENTRYPOINT (CRITICAL): foreign well-known entrypoint, e.g. index.js/main.js/
  setup.py/__main__.py/build.rs/extconf.rb/composer install script target in a package
  declaring another ecosystem, with no manifest for that foreign ecosystem.
- FOREIGN-INSTALL-HOOK (CRITICAL): package.json preinstall/install/postinstall/prepare
  scripts, .pth files, sitecustomize.py/usercustomize.py, gemspec extensions,
  composer.json scripts, .vscode/tasks.json with runOn folderOpen, when foreign.
- LOADER-SIGNALS (HIGH): foreign code file containing spawn/exec/eval/download patterns
  (child_process, detached, subprocess, os.system, curl/wget URL, fetch/http get to URL,
  base64 decode plus eval/exec, powershell -enc). Report file plus matched signal names only,
  never dump payload.
- NO-NATIVE-CODE (HIGH): declared ecosystem has zero native source files while foreign
  executable code exists. The asyncapi shape.
- DISGUISED-CODE (HIGH): data-extension file (.woff2/.png/.jpg/.json/.txt/.md/.css/.svg)
  whose head has shebang, ELF/PE magic, or strong JS/Python code markers; double extensions
  like file.js.png or file.png.js; executable bit on foreign/data file in archive or dir.
- FOREIGN-CODE (MEDIUM): foreign executable files, count plus examples, no manifest for them.
- MULTIPLE-MANIFESTS (LOW/INFO): more than one ecosystem manifest present; list them, this
  can be legit polyglot. If foreign code has its own manifest, downgrade FOREIGN-CODE to INFO
  and do not flag entrypoint/hook as foreign (it is declared).
- NO-MANIFEST (MEDIUM): no manifest found at all; still report code ecosystems present.
- MANIFEST-MISMATCH (MEDIUM): archive extension implies ecosystem (.whl python, .gem ruby,
  .nupkg dotnet, .jar java) but inner manifest declares a different one, or expected
  manifest missing inside.
Allowlist: .othermanifest.json {"allow": ["glob", ...], "expect": ["go"]} in scanned root
(dir mode) plus --allow GLOB repeatable. Allowed files excluded from flags, counted.
Verdict BLOCK (any CRITICAL/HIGH) / WARN (MEDIUM) / OK, exit 1/0/0, --strict makes WARN exit 1,
usage error exit 2. --json, --quiet.
Bounded reads: max file head 64KB for signal scan, skip files over 5MB for content scan
(still list), cap entries scanned with a note. Symlinks not followed. Path traversal entries
in archives flagged ARCHIVE-TRAVERSAL (HIGH), never extracted.
Zero em dashes anywhere. Tests: real temp dirs and archives built in tests, unittest.
Demo fixture script builds asyncapi-shaped fake package (go.mod, schemas/*.json, index.js
with harmless loader-shaped text that is never run) and README demo output byte-identical.

DEMO OUTPUT (embed verbatim in README):
othermanifest 1.0.0
target: /tmp/othermanifest-demo (directory)
declared ecosystems: go (from manifests)
manifests: go.mod [go]
files: 4 scanned, 0 allowed, 0 over 5MB, 0 links not followed

[CRITICAL] FOREIGN-ENTRYPOINT index.js
    node entrypoint in a package declaring go with no node manifest
[HIGH] LOADER-SIGNALS index.js
    foreign node code shows loader signals: child_process, detached, spawn, download, ipfs-gateway, hidden-process
[HIGH] NO-NATIVE-CODE
    declared go package has no go source files, but 1 file of node code exists
[MEDIUM] FOREIGN-CODE
    1 node code file in a package declaring go with no node manifest
    examples: index.js

verdict: BLOCK (1 critical, 2 high, 1 medium)
