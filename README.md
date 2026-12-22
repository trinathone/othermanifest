# othermanifest

**Why does a Go module ship an `index.js`?**

`othermanifest.py` answers that one question. It checks whether a package contains executable code for a different ecosystem than its manifest declares. It is a single-file, standard-library Python CLI. It is static only and offline.

## The pain

You pull a dependency. Its manifest says Go, or Python, or Ruby. Your tooling looks at that manifest, resolves the version, checks the advisory feed and moves on. Nothing asks whether the package also carries a Node entrypoint, an install hook for another runtime, or a "font" that is really a script.

A package can declare one ecosystem and ship executable code for another. Scanners built around the declared ecosystem have no reason to open those foreign files.

## The evidence

[GHSA-mvj9-v8wm-6grv](https://github.com/advisories/GHSA-mvj9-v8wm-6grv), published Dec 20 2026.

- Package: Go module `github.com/asyncapi/spec-json-schemas/v6`
- Affected version: `v6.11.2`
- Patched version: none
- Weakness: CWE-506 (embedded malicious code)
- Credit: OpenSSF

The module's `index.js` holds an obfuscated dropper beside the schema exports. When Node loads it, it spawns a detached hidden node process. That process downloads a script from an IPFS gateway, saves `sync.js` under local app data and runs it detached. A Go module has no business shipping a Node entrypoint, and it had no Node manifest either. Read the advisory for the authoritative description.

## Why existing scanners miss this or are heavy

Full software composition analysis and supply chain scanners exist. Socket is a commercial product. DefectDojo has package analysis, but per its docs that covers npm and PyPI only. Neither is a small offline check you can run on a directory or archive in one command.

The gap is one question, asked deterministically with no network and no account: does this package contain executable code for a different ecosystem than its manifest declares? Look especially at entrypoints, install hooks, loader signals, disguised files and zero native code. Legitimate polyglot packages exist, so the output is severity tiers plus an allowlist, never a bare "foreign file" alarm.

## Demo

The demo package is a fake, asyncapi-shaped Go module. `fixtures/make-demo.sh` builds it. Its `index.js` is harmless loader-shaped text inside a function that is never called, with a placeholder address. Nothing in it is ever run, and othermanifest never runs it either.

```
bash fixtures/make-demo.sh /tmp/othermanifest-demo
python3 othermanifest.py /tmp/othermanifest-demo
```

DEMO OUTPUT:

```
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
```

The exit code is 1.

## What it checks

Declared ecosystems come from manifests:

| Manifest | Ecosystem |
| --- | --- |
| `go.mod` | go |
| `package.json` | node |
| `pyproject.toml`, `setup.py`, `PKG-INFO` | python |
| `Cargo.toml` | rust |
| `composer.json` | php |
| `Gemfile`, `*.gemspec` | ruby |
| `pom.xml`, `build.gradle`, `build.gradle.kts` | java |
| `*.csproj`, `*.nuspec` | dotnet |

Wheel, jar and gem metadata files count as root manifests too. `--expect ECO` overrides the manifest-derived set.

| Flag | Severity | Meaning |
| --- | --- | --- |
| `FOREIGN-ENTRYPOINT` | CRITICAL | Foreign `index.js`, `main.js`, `setup.py`, `__main__.py`, `build.rs`, `extconf.rb` or composer script target, with no manifest for that ecosystem |
| `FOREIGN-INSTALL-HOOK` | CRITICAL | `package.json` install scripts, `.pth` files, `sitecustomize.py`, gemspec extensions, composer scripts, `.vscode` tasks that run on folder open, when foreign |
| `LOADER-SIGNALS` | HIGH | Foreign code with spawn, exec, eval or download patterns. Reports the file and the matched signal names only, never the payload |
| `NO-NATIVE-CODE` | HIGH | The declared ecosystem has no source files while foreign executable code exists |
| `DISGUISED-CODE` | HIGH | Data-extension file whose head has a shebang, ELF/PE magic or strong code markers; double extensions such as `file.js.png`; executable bit on a foreign or data file |
| `ARCHIVE-TRAVERSAL` | HIGH | Archive entry or link escapes the root. Never extracted |
| `FOREIGN-CODE` | MEDIUM | Foreign executable files, count plus examples. INFO if a manifest covers them |
| `NO-MANIFEST` | MEDIUM | No manifest at the package root. Code ecosystems present are still reported |
| `MANIFEST-MISMATCH` | MEDIUM | Archive type implies one ecosystem (`.whl` python, `.gem` ruby, `.nupkg` dotnet, `.jar` java) but the inner manifest declares another, or the expected manifest is missing |
| `MULTIPLE-MANIFESTS` | LOW / INFO | More than one ecosystem manifest present, listed. Can be a legitimate polyglot |

If foreign code has its own manifest, it counts as declared. `FOREIGN-CODE` drops to INFO and entrypoints and hooks are not flagged as foreign.

## Usage

```
python3 othermanifest.py [options] TARGET
```

`TARGET` is a directory or a `.zip`, `.whl`, `.jar`, `.nupkg`, `.tar`, `.tar.gz`, `.tgz` or `.gem` archive.

| Flag | Effect |
| --- | --- |
| `--expect ECO` | Declare ECO instead of detecting it from manifests. Repeatable or comma-separated. Choices: go, node, python, rust, php, ruby, java, dotnet |
| `--allow GLOB` | Exclude files matching GLOB from all flags. Repeatable |
| `--json` | Print the report as JSON |
| `--quiet`, `-q` | Print only the verdict line (text mode) |
| `--strict` | Exit 1 on WARN as well as BLOCK |
| `--no-config` | Ignore `.othermanifest.json` in the scanned directory |
| `--version` | Print the version |

Verdicts: `BLOCK` for any CRITICAL or HIGH, `WARN` for MEDIUM, `OK` otherwise.

| Exit code | Meaning |
| --- | --- |
| 0 | OK or WARN |
| 1 | BLOCK, or WARN with `--strict` |
| 2 | Usage error |

## Allowlist

For legitimate polyglot packages, put `.othermanifest.json` in the scanned directory:

```json
{"allow": ["docs/*.js", "*.min.js"], "expect": ["go"]}
```

You can also pass `--allow GLOB` on the command line. Allowed files are excluded from flags and counted in the `files:` line.

**Warning:** a config file inside an untrusted package is controlled by that package's author. A malicious package can ship an allowlist that excludes its own dropper. When you scan something you do not trust, pass `--no-config` and supply `--allow` and `--expect` yourself.

## Honest limits

- **Polyglot false positives.** Real packages mix languages: a Python library with a JS docs site, a Rust crate with a Node binding. Expect hits on those, and use the allowlist or a nested manifest.
- **Root manifest added by an attacker downgrades the finding.** If the attacker also adds a manifest for the foreign ecosystem, the code counts as declared. Entrypoint and hook flags are then not raised as foreign, and `FOREIGN-CODE` drops to INFO. `MULTIPLE-MANIFESTS` still lists it.
- **The signal list is a heuristic, not a malware verdict.** `LOADER-SIGNALS` means a file contains patterns that loaders use. It does not prove intent, and an obfuscated file that avoids those patterns will not match.
- **Bounded reads.** Only the first 64 KB of each file is scanned for signals. Files over 5 MB are listed but not content-scanned. Scans stop after 20,000 entries and say so in the report.
- **Archive types.** Only the formats listed above are read. Symlinks are not followed.
- **Static only.** Package contents are never executed, imported or extracted to disk. Archives are listed and bounded heads are read in memory. There is no network access.

## Tests

The tests build real temporary directories and archives and run with `unittest`. There are 50 tests.

```
python3 -m unittest discover -s tests
```

## License

MIT. See `LICENSE`.
