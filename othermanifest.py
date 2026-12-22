#!/usr/bin/env python3
"""othermanifest: does this package contain executable code for a different
ecosystem than its manifest declares?

Static analysis only. Package contents are never executed, imported or
extracted to disk. Directories and archives are listed, and bounded text
heads are read in memory. No network access. Standard library only.
"""

import argparse
import fnmatch
import json
import os
import posixpath
import re
import stat
import sys
import tarfile
import zipfile
import zlib

__version__ = "1.0.0"

ECOSYSTEMS = ("go", "node", "python", "rust", "php", "ruby", "java", "dotnet")

HEAD_BYTES = 64 * 1024            # bytes read per file for signal scans
LARGE_FILE = 5 * 1024 * 1024      # files above this are listed but not read
MAX_ENTRIES = 20000               # entries scanned before the scan is capped
MAX_ARCHIVE_BYTES = 1 << 30       # declared bytes walked in one archive
MAX_META_BYTES = 1 << 20          # gem metadata.gz, compressed and expanded
CONFIG_NAME = ".othermanifest.json"

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
FLAGS = (
    "ARCHIVE-TRAVERSAL",
    "FOREIGN-ENTRYPOINT",
    "FOREIGN-INSTALL-HOOK",
    "LOADER-SIGNALS",
    "NO-NATIVE-CODE",
    "DISGUISED-CODE",
    "FOREIGN-CODE",
    "NO-MANIFEST",
    "MANIFEST-MISMATCH",
    "MULTIPLE-MANIFESTS",
)
FLAG_RANK = {f: i for i, f in enumerate(FLAGS)}

# ---------------------------------------------------------------- tables

MANIFEST_NAMES = {
    "go.mod": "go",
    "package.json": "node",
    "pyproject.toml": "python",
    "setup.py": "python",
    "PKG-INFO": "python",
    "Cargo.toml": "rust",
    "composer.json": "php",
    "Gemfile": "ruby",
    "pom.xml": "java",
    "build.gradle": "java",
    "build.gradle.kts": "java",
}
MANIFEST_SUFFIXES = {
    ".gemspec": "ruby",
    ".csproj": "dotnet",
    ".fsproj": "dotnet",
    ".vbproj": "dotnet",
    ".nuspec": "dotnet",
}

CODE_EXT = {
    ".go": "go",
    ".js": "node", ".mjs": "node", ".cjs": "node", ".jsx": "node",
    ".ts": "node", ".tsx": "node", ".mts": "node", ".cts": "node",
    ".node": "node",
    ".py": "python", ".pyw": "python", ".pyc": "python",
    ".rs": "rust",
    ".php": "php", ".phtml": "php",
    ".rb": "ruby", ".rake": "ruby",
    ".java": "java", ".class": "java", ".kt": "java", ".kts": "java",
    ".scala": "java", ".groovy": "java",
    ".cs": "dotnet", ".vb": "dotnet", ".fs": "dotnet", ".dll": "dotnet",
}

ENTRY_ROOT = {
    "index.js": "node", "main.js": "node",
    "index.mjs": "node", "main.mjs": "node",
    "index.cjs": "node", "main.cjs": "node",
    "setup.py": "python",
    "build.rs": "rust",
}
ENTRY_ANY_DEPTH = {
    "__main__.py": "python",
    "extconf.rb": "ruby",
}

NODE_HOOKS = ("preinstall", "install", "postinstall", "prepare")
PYTHON_HOOK_NAMES = ("sitecustomize.py", "usercustomize.py")

BINARY_DATA_MAGIC = {
    ".png": (b"\x89PNG",),
    ".jpg": (b"\xff\xd8",),
    ".jpeg": (b"\xff\xd8",),
    ".gif": (b"GIF8",),
    ".woff2": (b"wOF2",),
    ".woff": (b"wOF",),
    ".ttf": (b"\x00\x01\x00\x00", b"true", b"ttcf"),
    ".otf": (b"OTTO",),
    ".ico": (b"\x00\x00\x01\x00",),
    ".webp": (b"RIFF",),
    ".bmp": (b"BM",),
    ".pdf": (b"%PDF",),
}
TEXT_DATA_EXT = {".json", ".txt", ".md", ".css", ".svg", ".csv"}
DATA_EXT = set(BINARY_DATA_MAGIC) | TEXT_DATA_EXT
MEDIA_EXT = set(BINARY_DATA_MAGIC) | {".svg"}

MACHO_MAGIC = (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
               b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")

ARCHIVE_IMPLIES = {".whl": "python", ".gem": "ruby",
                   ".nupkg": "dotnet", ".jar": "java"}
ZIP_SUFFIXES = (".zip", ".whl", ".jar", ".nupkg")
TAR_SUFFIXES = (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2",
                ".tar.xz", ".txz", ".gem")

SIGNALS = [
    ("child_process", re.compile(rb"\bchild_process\b")),
    ("detached", re.compile(rb"\bdetached\s*[:=]\s*(?:true|!0|1)\b")),
    ("spawn", re.compile(rb"\bspawn(?:Sync)?\s*\(")),
    ("exec", re.compile(
        rb"(?<![\w.])exec(?:Sync|File|FileSync|v|ve|l|lp|vp)?\s*\("
        rb"|\b(?:child_process|cp|os|Runtime\.getRuntime\(\))\.exec\w*\s*\("
        rb"|\bexec\.Command\s*\("
        rb"|\b(?:shell_exec|passthru|proc_open|popen)\s*\("
        rb"|\bProcessBuilder\b|\bProcess\.Start\s*\(")),
    ("eval", re.compile(rb"(?<![\w.])eval\s*\(|\bnew\s+Function\s*\(")),
    ("subprocess", re.compile(rb"\bsubprocess\b|\bPopen\b")),
    ("os.system", re.compile(
        rb"\bos\.(?:system|popen)\s*\(|\bKernel\.(?:system|exec)\b"
        rb"|(?<![\w.])system\s*\(\s*['\"]")),
    ("download", re.compile(
        rb"\b(?:curl|wget)\b[^\n]{0,120}https?://"
        rb"|\bfetch\s*\(\s*[`'\"]https?://"
        rb"|\bhttps?\.get\s*\(|\brequests\.(?:get|post)\s*\("
        rb"|\burlopen\s*\(|\bInvoke-WebRequest\b|\bDownloadString\b"
        rb"|\bDownloadFile\b|\bhttp\.Get\s*\(|\bURLDownloadToFile\b"
        rb"|\bfile_get_contents\s*\(\s*['\"]https?://")),
    ("powershell-enc", re.compile(
        rb"\bpowershell(?:\.exe)?\b[^\n]{0,80}\s-(?:e|enc|encodedcommand)\b",
        re.I)),
    ("ipfs-gateway", re.compile(
        rb"/ipfs/[A-Za-z0-9]{20,}"
        rb"|\b(?:ipfs\.io|dweb\.link|cloudflare-ipfs\.com|w3s\.link"
        rb"|nftstorage\.link)\b")),
    ("hidden-process", re.compile(
        rb"\bwindowsHide\s*:\s*true|\bCREATE_NO_WINDOW\b"
        rb"|-WindowStyle\s+Hidden|\bDETACHED_PROCESS\b", re.I)),
]
B64_RE = re.compile(
    rb"\batob\s*\(|base64\.b64decode|\bb64decode\s*\("
    rb"|Buffer\.from\([^)]{0,200}['\"]base64['\"]|\bbase64_decode\s*\("
    rb"|Base64\.decode|FromBase64String|\bbase64\s+(?:-d|--decode)")
OBFUSCATED_ID_RE = re.compile(rb"_0x[0-9a-f]{4,6}\b")

STRONG_JS_RE = re.compile(
    rb"\brequire\s*\(\s*['\"][\w:/.@-]+['\"]\s*\)|\bchild_process\b"
    rb"|\bmodule\.exports\s*=|\bprocess\.(?:binding|mainModule)\b"
    rb"|(?<![\w.])eval\s*\(|\bnew\s+Function\s*\(|\batob\s*\("
    rb"|\bString\.fromCharCode\s*\(|_0x[0-9a-f]{4,6}\b"
    rb"|\bfunction\s*\w*\s*\([^)]*\)\s*\{")
STRONG_PY_RE = re.compile(
    rb"(?m)^\s*(?:import\s+(?:os|sys|subprocess|socket|base64|ctypes"
    rb"|urllib|requests)\b|from\s+[\w.]+\s+import\s+\w"
    rb"|def\s+\w+\s*\([^)]*\)\s*:|class\s+\w+[\w(), ]*:)"
    rb"|__import__\s*\(|\bexec\s*\(\s*(?:base64|compile|zlib)")
CODE_START_RE = re.compile(
    rb"^(?:#!|<\?php|['\"]use strict['\"]"
    rb"|(?:const|let|var|function|async\s+function|import|export|class|def"
    rb"|from|if|try|for|while)\b\s*[\w{(*\"']"
    rb"|\(function\b|\(\s*\(\)\s*=>|\(async\b|!function|module\.exports"
    rb"|exports\.|require\s*\(|\w+\s*=\s*require\s*\()")
RUN_ON_FOLDER_OPEN_RE = re.compile(rb"\"runOn\"\s*:\s*\"folderOpen\"")
GEM_EXTENSIONS_RE = re.compile(rb"\bextensions\s*(?:=|<<|\+=)\s*")
NODE_HOOK_FALLBACK_RE = re.compile(
    rb"\"(preinstall|install|postinstall|prepare)\"\s*:\s*\"((?:[^\"\\]|\\.)*)\"")
SCRIPT_TARGET_RE = re.compile(r"[\w./-]+\.(?:php|sh|phar|js|py|rb)\b")


# ---------------------------------------------------------------- helpers

class UsageError(Exception):
    pass


class SourceError(Exception):
    pass


def clean(text):
    """Make a string safe to print: escape control and non-printable chars."""
    out = []
    for ch in str(text):
        if ch.isprintable():
            out.append(ch)
        else:
            out.append("\\x%02x" % ord(ch) if ord(ch) < 256 else "\\u%04x" % ord(ch))
    return "".join(out)


def escapes(name):
    """True if a (posix-style) path leaves the extraction root."""
    if "\x00" in name:
        return True
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        return True
    norm = posixpath.normpath(name)
    return norm == ".." or norm.startswith("../")


def file_ext(path):
    base = posixpath.basename(path)
    if base.lower().endswith(".d.ts"):
        return ""
    return posixpath.splitext(base)[1].lower()


def manifest_eco(path, kind):
    """Return (ecosystem, at_root) when path is a manifest, else None."""
    parts = path.split("/")
    base = parts[-1]
    if len(parts) == 2 and parts[0].endswith(".dist-info") and base == "METADATA":
        return "python", True
    if len(parts) == 2 and parts[0].endswith(".egg-info") and base == "PKG-INFO":
        return "python", True
    if parts[0] == "META-INF":
        if path == "META-INF/MANIFEST.MF":
            return "java", True
        if len(parts) > 2 and parts[1] == "maven" and base == "pom.xml":
            return "java", True
    if kind == "gem" and path == "metadata.gz":
        return "ruby", True
    eco = MANIFEST_NAMES.get(base)
    if eco is None:
        eco = MANIFEST_SUFFIXES.get(posixpath.splitext(base)[1].lower())
    if eco is None:
        return None
    return eco, len(parts) == 1


def scan_signals(data):
    """Names of loader signals present in data. Never returns payload text."""
    hits = [name for name, rx in SIGNALS if rx.search(data)]
    if B64_RE.search(data) and ("exec" in hits or "eval" in hits):
        hits.append("base64-exec")
    if len(OBFUSCATED_ID_RE.findall(data)) >= 5:
        hits.append("obfuscated-identifiers")
    return hits


def starts_like_code(head):
    text = head.lstrip(b"\xef\xbb\xbf \t\r\n")
    first = text.split(b"\n", 1)[0].strip()
    return bool(CODE_START_RE.match(first))


def code_markers(head):
    names = []
    if STRONG_JS_RE.search(head):
        names.append("js-code-markers")
    if STRONG_PY_RE.search(head):
        names.append("python-code-markers")
    return names


def disguise_reasons(ext, head, whole_file):
    """Why a data-extension file looks like code. Empty list if it does not."""
    if head.startswith(b"#!"):
        return ["shebang"]
    if head.startswith(b"\x7fELF"):
        return ["ELF magic"]
    if head[:2] == b"MZ" and (b"PE\x00\x00" in head[:1024]
                               or b"This program cannot be run in DOS mode" in head[:256]):
        return ["PE magic"]
    if head[:4] in MACHO_MAGIC:
        return ["Mach-O magic"]
    if ext in BINARY_DATA_MAGIC:
        if any(head.startswith(m) for m in BINARY_DATA_MAGIC[ext]):
            return []
        if b"\x00" in head[:4096]:
            return []
        return code_markers(head)
    if ext == ".json":
        stripped = head.lstrip(b"\xef\xbb\xbf \t\r\n")
        jsonish = stripped[:1] in (b"{", b"[", b'"', b"-", b"t", b"f", b"n") \
            or stripped[:1].isdigit()
        if jsonish:
            if not whole_file:
                return []
            try:
                json.loads(head.decode("utf-8-sig"))
                return []
            except ValueError:
                pass
        return code_markers(head)
    if ext in (".md", ".txt", ".csv"):
        return code_markers(head) if starts_like_code(head) else []
    return code_markers(head)


def double_extension(path):
    base = posixpath.basename(path).lower()
    parts = base.split(".")
    if len(parts) < 3 or not parts[0]:
        return False
    last, prev = "." + parts[-1], "." + parts[-2]
    if last in DATA_EXT and prev in CODE_EXT:
        return True
    if last in CODE_EXT and prev in MEDIA_EXT:
        return True
    return False


# ---------------------------------------------------------------- sources

class Entry:
    __slots__ = ("path", "size", "mode", "link", "encrypted", "ref", "allowed")

    def __init__(self, path, size, mode, link=False, encrypted=False, ref=None):
        self.path = path
        self.size = size
        self.mode = mode
        self.link = link
        self.encrypted = encrypted
        self.ref = ref
        self.allowed = False

    @property
    def is_exec(self):
        return self.mode is not None and bool(self.mode & 0o111) and not self.link


class DirSource:
    kind = "directory"
    kind_tag = "dir"
    implied = None
    meta_text = None

    def __init__(self, root):
        self.root = root
        self.entries = []
        self.notes = []
        self.traversal = []
        self.skipped_dirs = 0
        self.symlinks = 0
        self.truncated = False
        self._scan()

    def _scan(self):
        stack = [""]
        while stack:
            rel = stack.pop()
            here = os.path.join(self.root, rel) if rel else self.root
            try:
                with os.scandir(here) as it:
                    items = sorted(it, key=lambda e: e.name)
            except OSError as exc:
                self.notes.append("cannot list %s: %s" % (clean(rel or "."), exc.strerror))
                continue
            subdirs = []
            for de in items:
                path = rel + "/" + de.name if rel else de.name
                try:
                    st = de.stat(follow_symlinks=False)
                except OSError:
                    continue
                mode = st.st_mode
                if stat.S_ISLNK(mode):
                    self.symlinks += 1
                elif stat.S_ISDIR(mode):
                    if de.name == ".git":
                        self.skipped_dirs += 1
                    else:
                        subdirs.append(path)
                elif stat.S_ISREG(mode):
                    if len(self.entries) >= MAX_ENTRIES:
                        self.truncated = True
                        return
                    self.entries.append(Entry(path, st.st_size, mode,
                                              ref=os.path.join(here, de.name)))
            stack.extend(reversed(subdirs))

    def iter_heads(self, entries):
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) \
            | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
        for e in entries:
            head = None
            try:
                fd = os.open(e.ref, flags)
                try:
                    if stat.S_ISREG(os.fstat(fd).st_mode):
                        head = os.read(fd, HEAD_BYTES)
                finally:
                    os.close(fd)
            except OSError:
                head = None
            yield e, head


class ArchiveBase:
    strip_top = True
    meta_text = None

    def _init_common(self, implied, kind_tag):
        self.entries = []
        self.notes = []
        self.traversal = []
        self.skipped_dirs = 0
        self.symlinks = 0
        self.truncated = False
        self.implied = implied
        self.kind_tag = kind_tag

    def _record(self, raw, size, mode, ref, link_target=None, encrypted=False):
        name = raw.replace("\\", "/")
        if escapes(name):
            self.traversal.append((name, None))
            return
        if link_target is not None:
            target = link_target.replace("\\", "/")
            if escapes(posixpath.join(posixpath.dirname(name), target)):
                self.traversal.append((name, target))
                return
        norm = posixpath.normpath(name)
        if norm in (".", ""):
            return
        if link_target is not None:
            self.symlinks += 1
        self.entries.append(Entry(norm, size, mode, link_target is not None,
                                  encrypted, ref))

    def _strip_common_top(self):
        if not self.strip_top or not self.entries:
            return
        tops = set()
        for e in self.entries:
            if "/" not in e.path:
                return
            tops.add(e.path.split("/", 1)[0])
        if len(tops) == 1:
            for e in self.entries:
                e.path = e.path.split("/", 1)[1]


class ZipSource(ArchiveBase):
    kind = "archive"

    def __init__(self, path, implied):
        self._init_common(implied, "zip")
        self.path = path
        try:
            self._zf = zipfile.ZipFile(path)
            infos = self._zf.infolist()
        except (zipfile.BadZipFile, OSError, zlib.error, EOFError, NotImplementedError) as exc:
            raise SourceError("cannot read zip archive: %s" % exc)
        for info in infos:
            if len(self.entries) >= MAX_ENTRIES:
                self.truncated = True
                break
            name = info.filename
            if name.endswith("/") or name.endswith("\\"):
                if escapes(name.replace("\\", "/")):
                    self.traversal.append((name, None))
                continue
            mode = info.external_attr >> 16 if info.create_system == 3 else None
            link_target = None
            if mode is not None and stat.S_ISLNK(mode):
                try:
                    with self._zf.open(info) as fh:
                        link_target = fh.read(4096).decode("utf-8", "replace")
                except Exception:
                    link_target = ""
            self._record(name, info.file_size, mode, info,
                         link_target=link_target, encrypted=bool(info.flag_bits & 1))
        self._strip_common_top()

    def iter_heads(self, entries):
        for e in entries:
            head = None
            if not e.encrypted:
                try:
                    with self._zf.open(e.ref) as fh:
                        head = fh.read(HEAD_BYTES)
                except Exception:
                    head = None
            yield e, head


class TarSource(ArchiveBase):
    kind = "archive"

    def __init__(self, path, implied, gem=False):
        self._init_common(implied, "gem" if gem else "tar")
        self.path = path
        self.gem = gem
        self.strip_top = not gem
        self._last_seq = -1
        walked = 0
        try:
            for seq, member, _tf in self._members():
                if len(self.entries) >= MAX_ENTRIES:
                    self.truncated = True
                    break
                if member.isfile():
                    walked += member.size
                    if walked > MAX_ARCHIVE_BYTES:
                        self.truncated = True
                        self.notes.append("archive size cap reached while listing")
                        break
                    self._record(member.name, member.size, member.mode, seq)
                elif member.issym() or member.islnk():
                    self._record(member.name, 0, member.mode, None,
                                 link_target=member.linkname)
                elif member.isdir():
                    if escapes(member.name.replace("\\", "/")):
                        self.traversal.append((member.name, None))
                self._last_seq = seq
        except (tarfile.TarError, OSError, EOFError, zlib.error) as exc:
            raise SourceError("cannot read tar archive: %s" % exc)
        if gem and self.meta_text is not None:
            self.entries.append(Entry("metadata.gz", 0, 0o644, ref=None))
        self._strip_common_top()

    def _members(self):
        """Yield (seq, member, tarfile) in archive order. Never extracts."""
        outer = tarfile.open(self.path, "r|*")
        try:
            if not self.gem:
                for seq, member in enumerate(outer):
                    yield seq, member, outer
                return
            seq = 0
            for member in outer:
                if member.name == "metadata.gz" and member.isfile():
                    raw = outer.extractfile(member).read(MAX_META_BYTES)
                    try:
                        text = zlib.decompressobj(31).decompress(raw, MAX_META_BYTES)
                    except zlib.error:
                        text = b""
                    self.meta_text = text.decode("utf-8", "replace")
                elif member.name == "data.tar.gz" and member.isfile():
                    fobj = outer.extractfile(member)
                    inner = tarfile.open(fileobj=fobj, mode="r|gz")
                    try:
                        for im in inner:
                            yield seq, im, inner
                            seq += 1
                    finally:
                        inner.close()
        finally:
            outer.close()

    def iter_heads(self, entries):
        wanted = {e.ref: e for e in entries if e.ref is not None}
        remaining = len(wanted)
        try:
            for seq, member, tf in self._members():
                if remaining <= 0 or seq > self._last_seq:
                    break
                e = wanted.get(seq)
                if e is None or not member.isfile():
                    continue
                head = None
                try:
                    fobj = tf.extractfile(member)
                    head = fobj.read(HEAD_BYTES) if fobj else None
                except (tarfile.TarError, OSError, EOFError, zlib.error):
                    head = None
                remaining -= 1
                yield e, head
        except (tarfile.TarError, OSError, EOFError, zlib.error) as exc:
            self.notes.append("archive read stopped early: %s" % exc)


def open_source(target):
    if os.path.isdir(target):
        return DirSource(target)
    if not os.path.isfile(target):
        raise UsageError("not a file or directory: %s" % target)
    lower = target.lower()
    implied = None
    for suffix, eco in ARCHIVE_IMPLIES.items():
        if lower.endswith(suffix):
            implied = eco
    if lower.endswith(".gem"):
        return TarSource(target, implied, gem=True)
    if lower.endswith(ZIP_SUFFIXES):
        return ZipSource(target, implied)
    if lower.endswith(TAR_SUFFIXES):
        return TarSource(target, implied)
    try:
        with open(target, "rb") as fh:
            magic = fh.read(4)
    except OSError as exc:
        raise UsageError("cannot read %s: %s" % (target, exc.strerror))
    if magic[:2] == b"PK":
        return ZipSource(target, implied)
    if magic[:2] in (b"\x1f\x8b", b"BZ") or magic[:3] == b"\xfd7z":
        return TarSource(target, implied)
    raise UsageError("unsupported target (expected a directory, .zip, .whl, "
                     ".jar, .nupkg, .tar, .tar.gz, .tgz or .gem): %s" % target)


# ---------------------------------------------------------------- analysis

class Finding:
    def __init__(self, severity, flag, path, message, **extra):
        self.severity = severity
        self.flag = flag
        self.path = path
        self.message = message
        self.extra = extra

    def key(self):
        return (SEV_RANK[self.severity], FLAG_RANK[self.flag], self.path, self.message)

    def to_dict(self):
        d = {"severity": self.severity, "flag": self.flag,
             "path": self.path, "message": self.message}
        d.update(self.extra)
        return d


class Context:
    def __init__(self, declared, strict, manifest_dirs):
        self.declared = declared
        self.strict = strict
        self.manifest_dirs = manifest_dirs

    def declared_for(self, eco, path):
        """Is eco declared for this path (root manifest, or own manifest)?"""
        if eco in self.declared:
            return True
        if self.strict:
            return False
        dirs = self.manifest_dirs.get(eco)
        if not dirs:
            return False
        d = posixpath.dirname(path)
        while True:
            if d in dirs:
                return True
            if not d:
                return False
            d = posixpath.dirname(d)


def is_allowed(path, globs):
    base = posixpath.basename(path)
    for g in globs:
        pat = g + "*" if g.endswith("/") else g
        if fnmatch.fnmatchcase(path, pat):
            return True
        if "/" not in g and fnmatch.fnmatchcase(base, g):
            return True
    return False


def plural(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def analyze(src, expect, allow_globs):
    findings = []
    notes = list(src.notes)
    entries = src.entries

    for name, target in src.traversal:
        if target is None:
            msg = "archive entry path escapes the extraction root (never extracted)"
        else:
            msg = "archive link target %s escapes the extraction root (never extracted)" % clean(target)
        findings.append(Finding("HIGH", "ARCHIVE-TRAVERSAL", clean(name), msg))

    for e in entries:
        e.allowed = is_allowed(e.path, allow_globs)
    files = [e for e in entries if not e.link]
    live = [e for e in files if not e.allowed]

    # --- manifests (allowed files still count as manifests)
    root_m, nested_m = {}, {}
    manifest_dirs = {eco: set() for eco in ECOSYSTEMS}
    manifest_files = []
    for e in files:
        r = manifest_eco(e.path, src.kind_tag)
        if r is None:
            continue
        eco, at_root = r
        manifest_files.append((e.path, eco, at_root))
        manifest_dirs[eco].add("" if at_root else posixpath.dirname(e.path))
        (root_m if at_root else nested_m).setdefault(eco, []).append(e.path)
    manifest_files.sort()

    strict = bool(expect)
    declared = set(expect) if strict else set(root_m)
    ctx = Context(declared, strict, manifest_dirs)
    declared_txt = ", ".join(sorted(declared))
    pathset = {e.path for e in files}

    # --- classify code files
    native = {}
    foreign = {}
    rescued = {}
    for e in live:
        eco = CODE_EXT.get(file_ext(e.path))
        if eco is None:
            continue
        native[eco] = native.get(eco, 0) + 1
        if declared and eco not in declared:
            if ctx.declared_for(eco, e.path):
                rescued.setdefault(eco, []).append(e.path)
            else:
                foreign.setdefault(eco, []).append(e.path)
    foreign_paths = {p for paths in foreign.values() for p in paths}

    # --- entrypoints and name-based hooks
    if declared:
        for e in live:
            base = posixpath.basename(e.path)
            eco = None
            if base in ENTRY_ROOT and "/" not in e.path:
                eco = ENTRY_ROOT[base]
            elif base in ENTRY_ANY_DEPTH:
                eco = ENTRY_ANY_DEPTH[base]
            if eco and not ctx.declared_for(eco, e.path):
                findings.append(Finding(
                    "CRITICAL", "FOREIGN-ENTRYPOINT", clean(e.path),
                    "%s entrypoint in a package declaring %s with no %s manifest"
                    % (eco, declared_txt, eco)))
            if base in PYTHON_HOOK_NAMES and "python" not in declared:
                findings.append(Finding(
                    "CRITICAL", "FOREIGN-INSTALL-HOOK", clean(e.path),
                    "python interpreter startup hook in a package declaring %s"
                    % declared_txt))
        if src.meta_text and "ruby" not in declared \
                and re.search(r"(?m)^extensions:\s*\n- ", src.meta_text):
            findings.append(Finding(
                "CRITICAL", "FOREIGN-INSTALL-HOOK", "metadata.gz",
                "gem declares native extensions in a package declaring %s" % declared_txt))

    # --- decide which files need a content head
    def wants_head(e):
        ext = file_ext(e.path)
        base = posixpath.basename(e.path)
        return (e.path in foreign_paths or ext in DATA_EXT
                or base in ("package.json", "composer.json")
                or ext in (".gemspec", ".pth"))

    wants, skipped_large = [], 0
    for e in live:
        if wants_head(e):
            if e.size > LARGE_FILE:
                skipped_large += 1
            else:
                wants.append(e)

    disguised = {}   # path -> reasons

    def add_disguise(path, reason):
        disguised.setdefault(path, [])
        if reason not in disguised[path]:
            disguised[path].append(reason)

    read_errors = 0
    for e, head in src.iter_heads(wants):
        if head is None:
            read_errors += 1
            continue
        ext = file_ext(e.path)
        base = posixpath.basename(e.path)
        whole = len(head) >= e.size and len(head) < HEAD_BYTES

        if e.path in foreign_paths:
            sigs = scan_signals(head)
            if sigs:
                findings.append(Finding(
                    "HIGH", "LOADER-SIGNALS", clean(e.path),
                    "foreign %s code shows loader signals: %s"
                    % (CODE_EXT[ext], ", ".join(sigs)), signals=sigs))
        if ext in DATA_EXT:
            for reason in disguise_reasons(ext, head, whole):
                add_disguise(e.path, reason)
        if (e.path == ".vscode/tasks.json" or e.path.endswith("/.vscode/tasks.json")) \
                and RUN_ON_FOLDER_OPEN_RE.search(head):
            findings.append(Finding(
                "CRITICAL", "FOREIGN-INSTALL-HOOK", clean(e.path),
                "VS Code task runs automatically on folder open"))
        if not declared:
            continue
        if base == "package.json" and "node" not in declared:
            hooks = _node_hooks(head)
            if hooks:
                sigs = scan_signals("\n".join(hooks.values()).encode("utf-8", "replace"))
                msg = "package.json defines %s but node is not a declared ecosystem (%s)" \
                    % (", ".join(sorted(hooks)), declared_txt)
                extra = {}
                if sigs:
                    msg += "; script signals: " + ", ".join(sigs)
                    extra["signals"] = sigs
                findings.append(Finding("CRITICAL", "FOREIGN-INSTALL-HOOK",
                                        clean(e.path), msg, **extra))
        elif base == "composer.json" and "php" not in declared:
            scripts = _composer_scripts(head)
            if scripts:
                findings.append(Finding(
                    "CRITICAL", "FOREIGN-INSTALL-HOOK", clean(e.path),
                    "composer.json defines %s but php is not a declared ecosystem (%s)"
                    % (", ".join(sorted(scripts)), declared_txt)))
                targets = set()
                for text in scripts.values():
                    for tok in SCRIPT_TARGET_RE.findall(text):
                        tok = tok[2:] if tok.startswith("./") else tok
                        if tok in pathset:
                            targets.add(tok)
                for tok in sorted(targets):
                    findings.append(Finding(
                        "CRITICAL", "FOREIGN-ENTRYPOINT", clean(tok),
                        "composer install script target in a package declaring %s"
                        % declared_txt))
        elif ext == ".gemspec" and "ruby" not in declared and GEM_EXTENSIONS_RE.search(head):
            findings.append(Finding(
                "CRITICAL", "FOREIGN-INSTALL-HOOK", clean(e.path),
                "gemspec declares native extensions in a package declaring %s"
                % declared_txt))
        elif ext == ".pth" and "python" not in declared:
            msg = ".pth file in a package declaring %s" % declared_txt
            if re.search(rb"(?m)^\s*import\s", head):
                msg += " (contains an executable import line)"
            findings.append(Finding("CRITICAL", "FOREIGN-INSTALL-HOOK", clean(e.path), msg))

    # --- disguised code without reading content: names and mode bits
    for e in live:
        ext = file_ext(e.path)
        if double_extension(e.path):
            add_disguise(e.path, "double extension")
        if e.is_exec and (ext in DATA_EXT or e.path in foreign_paths):
            add_disguise(e.path, "executable bit set")
    for path in sorted(disguised):
        findings.append(Finding(
            "HIGH", "DISGUISED-CODE", clean(path),
            "file looks like code or an executable: " + ", ".join(disguised[path]),
            reasons=disguised[path]))

    # --- NO-NATIVE-CODE
    foreign_total = sum(len(v) for v in foreign.values())
    if foreign_total:
        foreign_ecos = ", ".join(sorted(foreign))
        for eco in sorted(declared):
            if native.get(eco, 0) == 0:
                findings.append(Finding(
                    "HIGH", "NO-NATIVE-CODE", "",
                    "declared %s package has no %s source files, but %s of %s code exists"
                    % (eco, eco, plural(foreign_total, "file"), foreign_ecos)))

    # --- FOREIGN-CODE
    for eco in sorted(foreign):
        paths = sorted(foreign[eco])
        findings.append(Finding(
            "MEDIUM", "FOREIGN-CODE", "",
            "%s in a package declaring %s with no %s manifest"
            % (plural(len(paths), eco + " code file"), declared_txt, eco),
            count=len(paths), examples=[clean(p) for p in paths[:5]]))
    for eco in sorted(rescued):
        paths = sorted(rescued[eco])
        findings.append(Finding(
            "INFO", "FOREIGN-CODE", "",
            "%s covered by a nested %s manifest"
            % (plural(len(paths), eco + " code file"), eco),
            count=len(paths), examples=[clean(p) for p in paths[:5]]))

    # --- manifests: none, multiple, mismatch
    if not root_m:
        counts = ", ".join("%s (%s)" % (eco, plural(n, "file"))
                           for eco, n in sorted(native.items())) or "none"
        findings.append(Finding(
            "MEDIUM", "NO-MANIFEST", "",
            "no manifest found at the package root; code ecosystems present: " + counts))
    if len(root_m) > 1:
        findings.append(Finding(
            "LOW", "MULTIPLE-MANIFESTS", "",
            "root manifests for %d ecosystems (may be a legitimate polyglot): %s"
            % (len(root_m), _manifest_list(root_m)),
            ecosystems=sorted(root_m)))
    extra_nested = {eco: p for eco, p in nested_m.items() if eco not in root_m}
    if extra_nested:
        findings.append(Finding(
            "INFO", "MULTIPLE-MANIFESTS", "",
            "nested manifests for other ecosystems: " + _manifest_list(extra_nested),
            ecosystems=sorted(extra_nested)))
    if src.implied and src.implied not in root_m:
        if root_m:
            msg = "archive extension implies %s but the manifests inside declare %s" \
                % (src.implied, ", ".join(sorted(root_m)))
        else:
            msg = "archive extension implies %s but its manifest is missing" % src.implied
        findings.append(Finding("MEDIUM", "MANIFEST-MISMATCH", "", msg))

    if src.truncated:
        notes.append("scan capped: only the first %d entries were examined" % MAX_ENTRIES)
    if skipped_large:
        notes.append("%s over 5MB listed but not content-scanned" % plural(skipped_large, "file"))
    if read_errors:
        notes.append("%s could not be read" % plural(read_errors, "file"))
    if getattr(src, "skipped_dirs", 0):
        notes.append("skipped .git directory")
    if src.symlinks:
        notes.append("%s not followed" % plural(src.symlinks, "symlink"))

    findings.sort(key=Finding.key)
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f.severity] += 1
    if counts["CRITICAL"] or counts["HIGH"]:
        verdict = "BLOCK"
    elif counts["MEDIUM"]:
        verdict = "WARN"
    else:
        verdict = "OK"

    return {
        "tool": "othermanifest",
        "version": __version__,
        "kind": src.kind,
        "declared": sorted(declared),
        "declared_by": "expect" if strict else "manifests",
        "manifests": [{"path": clean(p), "ecosystem": eco, "root": r}
                      for p, eco, r in manifest_files],
        "stats": {
            "files": len(files),
            "allowed": sum(1 for e in files if e.allowed),
            "skipped_large": skipped_large,
            "symlinks_not_followed": src.symlinks,
            "read_errors": read_errors,
            "truncated": bool(src.truncated),
        },
        "counts": counts,
        "findings": [f.to_dict() for f in findings],
        "notes": notes,
        "verdict": verdict,
    }


def _manifest_list(by_eco):
    return "; ".join("%s (%s)" % (eco, ", ".join(clean(p) for p in sorted(paths)[:3]))
                     for eco, paths in sorted(by_eco.items()))


def _node_hooks(head):
    try:
        obj = json.loads(head.decode("utf-8-sig"))
        scripts = obj.get("scripts") if isinstance(obj, dict) else None
        if isinstance(scripts, dict):
            return {k: v for k, v in scripts.items()
                    if k in NODE_HOOKS and isinstance(v, str)}
        return {}
    except (ValueError, UnicodeDecodeError):
        return {m.group(1).decode(): m.group(2).decode("utf-8", "replace")
                for m in NODE_HOOK_FALLBACK_RE.finditer(head)}


def _composer_scripts(head):
    try:
        obj = json.loads(head.decode("utf-8-sig"))
    except (ValueError, UnicodeDecodeError):
        return {}
    scripts = obj.get("scripts") if isinstance(obj, dict) else None
    if not isinstance(scripts, dict):
        return {}
    out = {}
    for key, val in scripts.items():
        if not (key.startswith("pre-") or key.startswith("post-")):
            continue
        if isinstance(val, str):
            out[key] = val
        elif isinstance(val, list):
            out[key] = "\n".join(v for v in val if isinstance(v, str))
    return out


# ---------------------------------------------------------------- output

def render_text(report, target, quiet):
    c = report["counts"]
    summary = "verdict: %s (%d critical, %d high, %d medium)" % (
        report["verdict"], c["CRITICAL"], c["HIGH"], c["MEDIUM"])
    if quiet:
        return summary + "\n"
    st = report["stats"]
    lines = ["othermanifest %s" % __version__,
             "target: %s (%s)" % (clean(target), report["kind"])]
    if report["declared"]:
        lines.append("declared ecosystems: %s (from %s)"
                     % (", ".join(report["declared"]), report["declared_by"]))
    else:
        lines.append("declared ecosystems: none")
    if report["manifests"]:
        lines.append("manifests: " + ", ".join(
            "%s [%s%s]" % (m["path"], m["ecosystem"], "" if m["root"] else ", nested")
            for m in report["manifests"][:10]))
    lines.append("files: %d scanned, %d allowed, %d over 5MB, %d links not followed"
                 % (st["files"], st["allowed"], st["skipped_large"],
                    st["symlinks_not_followed"]))
    lines.append("")
    if report["findings"]:
        for f in report["findings"]:
            head = "[%s] %s" % (f["severity"], f["flag"])
            if f["path"]:
                head += " " + f["path"]
            lines.append(head)
            lines.append("    " + clean(f["message"]))
            if f.get("examples"):
                lines.append("    examples: " + ", ".join(f["examples"]))
    else:
        lines.append("no findings")
    if report["notes"]:
        lines.append("")
        for n in report["notes"]:
            lines.append("note: " + clean(n))
    lines.append("")
    lines.append(summary)
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- cli

def load_config(root):
    path = os.path.join(root, CONFIG_NAME)
    try:
        st = os.lstat(path)
    except OSError:
        return [], []
    if not stat.S_ISREG(st.st_mode) or st.st_size > HEAD_BYTES:
        raise UsageError("%s must be a regular file under 64KB" % CONFIG_NAME)
    try:
        with open(path, "rb") as fh:
            obj = json.loads(fh.read().decode("utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise UsageError("cannot parse %s: %s" % (CONFIG_NAME, exc))
    if not isinstance(obj, dict):
        raise UsageError("%s must be a JSON object" % CONFIG_NAME)
    allow = obj.get("allow", [])
    expect = obj.get("expect", [])
    for name, val in (("allow", allow), ("expect", expect)):
        if not isinstance(val, list) or not all(isinstance(v, str) for v in val):
            raise UsageError("%s: \"%s\" must be a list of strings" % (CONFIG_NAME, name))
    return allow, expect


def split_expect(values):
    out = []
    for v in values:
        for part in v.split(","):
            part = part.strip().lower()
            if not part:
                continue
            if part not in ECOSYSTEMS:
                raise UsageError("unknown ecosystem %r (choose from %s)"
                                 % (part, ", ".join(ECOSYSTEMS)))
            if part not in out:
                out.append(part)
    return out


EPILOG = """\
Declared ecosystems come from manifests:
  go.mod=go  package.json=node  pyproject.toml/setup.py/PKG-INFO=python
  Cargo.toml=rust  composer.json=php  Gemfile/*.gemspec=ruby
  pom.xml/build.gradle(.kts)=java  *.csproj/*.nuspec=dotnet
Wheel, jar and gem metadata files count as root manifests too.
--expect replaces the manifest-derived set and turns off the "own manifest"
exemption for ecosystems outside it.

Flags (severity):
  ARCHIVE-TRAVERSAL    (HIGH)      archive entry or link escapes the root
  FOREIGN-ENTRYPOINT   (CRITICAL)  foreign index.js/main.js/setup.py/__main__.py/
                                   build.rs/extconf.rb/composer script target
  FOREIGN-INSTALL-HOOK (CRITICAL)  package.json install scripts, .pth,
                                   sitecustomize.py, gemspec extensions,
                                   composer scripts, .vscode folderOpen tasks
  LOADER-SIGNALS       (HIGH)      foreign code with spawn/exec/eval/download
                                   patterns (names only, never payloads)
  NO-NATIVE-CODE       (HIGH)      declared ecosystem has no source files while
                                   foreign code exists
  DISGUISED-CODE       (HIGH)      data file with shebang/ELF/PE/code markers,
                                   double extensions, executable bit
  FOREIGN-CODE         (MEDIUM)    foreign code files (INFO if a nested
                                   manifest covers them)
  NO-MANIFEST          (MEDIUM)    no manifest at the package root
  MANIFEST-MISMATCH    (MEDIUM)    archive type disagrees with its manifest
  MULTIPLE-MANIFESTS   (LOW/INFO)  polyglot package, manifests listed

Verdict: BLOCK (any CRITICAL or HIGH), WARN (MEDIUM), OK.
Exit codes: 0 OK or WARN, 1 BLOCK (or WARN with --strict), 2 usage error.

Allowlist: .othermanifest.json in the scanned directory, for example
  {"allow": ["docs/*.js", "*.min.js"], "expect": ["go"]}
plus --allow GLOB (repeatable). Allowed files are excluded and counted.
An allowlist inside an untrusted package is controlled by its author; use
--no-config to ignore it.

Static analysis only: package contents are never executed, imported or
extracted. Symlinks are not followed. No network access.
"""


def build_parser():
    p = argparse.ArgumentParser(
        prog="othermanifest.py",
        description="Check whether a package contains executable code for a "
                    "different ecosystem than its manifest declares.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("target", help="directory, or .zip/.whl/.jar/.nupkg/.tar/"
                                  ".tar.gz/.tgz/.gem archive")
    p.add_argument("--expect", action="append", default=[], metavar="ECO",
                   help="declare ECO (%s) instead of detecting it from "
                        "manifests; repeatable or comma-separated"
                        % ", ".join(ECOSYSTEMS))
    p.add_argument("--allow", action="append", default=[], metavar="GLOB",
                   help="exclude files matching GLOB from all flags; repeatable")
    p.add_argument("--json", action="store_true", help="print the report as JSON")
    p.add_argument("--quiet", "-q", action="store_true",
                   help="print only the verdict line (text mode)")
    p.add_argument("--strict", action="store_true", help="exit 1 on WARN as well as BLOCK")
    p.add_argument("--no-config", action="store_true",
                   help="ignore %s in the scanned directory" % CONFIG_NAME)
    p.add_argument("--version", action="version", version="othermanifest " + __version__)
    return p


def run(args):
    expect = split_expect(args.expect)
    allow = list(args.allow)
    src = open_source(args.target)
    if isinstance(src, DirSource) and not args.no_config:
        cfg_allow, cfg_expect = load_config(args.target)
        allow.extend(cfg_allow)
        for eco in split_expect(cfg_expect):
            if eco not in expect:
                expect.append(eco)
    return analyze(src, expect, allow)


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        report = run(args)
    except (UsageError, SourceError) as exc:
        sys.stderr.write("othermanifest: error: %s\n" % exc)
        return 2
    code = 1 if report["verdict"] == "BLOCK" or (args.strict and report["verdict"] == "WARN") else 0
    report["exit_code"] = code
    if args.json:
        out = dict(report, target=args.target)
        sys.stdout.write(json.dumps(out, indent=2) + "\n")
    else:
        sys.stdout.write(render_text(report, args.target, args.quiet))
    return code


if __name__ == "__main__":
    sys.exit(main())
