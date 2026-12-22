"""Kernel compile-time hardening posture (EMBA-equivalent gap closed here).

`inventory/firmware_meta.py` already finds the kernel *version* (banner/
vermagic scan) for CVE correlation (`cve.py`'s `correlate_kernel_cve`), but
never looks at *how the kernel was built* -- whether KASLR, the stack
protector, seccomp, module signing etc. were actually compiled in. That is a
materially different signal from a known-CVE hit: a kernel can be fully
patched and still ship with every mitigation compiled out.

Data source: most Linux kernels built with CONFIG_IKCONFIG embed their own
build-time `.config` back into the kernel image itself, gzip-compressed,
wrapped between the ASCII markers "IKCFG_ST" and "IKCFG_ED" (the same trick
`/proc/config.gz` and the "extract-ikconfig" script use, and what EMBA's own
kernel-config check is built on). No network access, no external tool, pure
static byte search over whatever kernel image is sitting in the firmware
tree -- consistent with this project's offline-by-design posture (NFR-DEP-1).

Every step degrades silently (NFR-USE-1): no kernel image found, no
IKCFG_ST/IKCFG_ED markers (CONFIG_IKCONFIG off -- common in real IoT
firmware), or a corrupt/truncated gzip stream all just mean "nothing to
report here", never an exception that could sink the rest of the pipeline.
"""

from __future__ import annotations

import gzip
import os
import re

from ..model import Evidence, Finding, Severity

RULE = "kernel-hardening"

# Mirrors firmware_meta.py's own caps/behavior so this pass costs about the
# same as the kernel-version scan it rides alongside, and never opens a
# device node / FIFO / socket left over in an extracted /dev tree.
_MAX_ENTRIES = 200000
_SCAN_CAP = 64 * 1024 * 1024

_KERNEL_VERSION_RE = re.compile(rb"Linux version [0-9]+\.[0-9]+")
_IKCFG_START = b"IKCFG_ST"
_IKCFG_END = b"IKCFG_ED"

# Filenames that are themselves a strong signal, even before any content
# sniff -- lets find_kernel_image short-circuit on the common cases.
_IMAGE_NAME_RE = re.compile(
    r"^(vmlinux|vmlinuz.*|zImage.*|uImage.*|Image.*|bzImage.*|kernel\.img)$"
)

# config key -> (human label, expected ("y"/"m"/"not_set"), severity,
# remediation). "not_set" as the expected value means the hardening posture
# is "this must NOT be compiled in" (e.g. a raw /dev/kmem window).
#
# Severity judgment calls:
#   HIGH   -- directly exploitable attack surface if missing/present
#             (DEVKMEM/PROC_KCORE give arbitrary kernel memory r/w; an
#             unsigned module loader removes the one barrier against a
#             rooted userspace persisting into the kernel).
#   MEDIUM -- a standard exploit-mitigation whose absence meaningfully eases
#             a *separate* bug into something exploitable, but isn't itself
#             a vulnerability (KASLR, stack protector, seccomp, hardened
#             usercopy/freelist, strict RWX, BPF JIT hardening).
#   LOW    -- defense-in-depth / diagnostics hygiene (FORTIFY_SOURCE helps
#             but is routinely absent on vendor kernels with little real
#             marginal benefit by itself; DEBUG_CREDENTIALS is a detection
#             aid, not a barrier).
_CHECKS: list[tuple[str, str, str, Severity, str]] = [
    ("CONFIG_STACKPROTECTOR_STRONG", "stack protector (strong)", "y", Severity.MEDIUM,
     "Rebuild the kernel with CONFIG_STACKPROTECTOR_STRONG=y (or at least "
     "CONFIG_STACKPROTECTOR=y) to catch stack buffer overflows before they "
     "corrupt a return address."),
    ("CONFIG_RANDOMIZE_BASE", "KASLR", "y", Severity.MEDIUM,
     "Rebuild with CONFIG_RANDOMIZE_BASE=y so the kernel's load address is "
     "randomized, denying a remote attacker a fixed base for ROP/JOP gadgets."),
    ("CONFIG_FORTIFY_SOURCE", "FORTIFY_SOURCE", "y", Severity.LOW,
     "Rebuild with CONFIG_FORTIFY_SOURCE=y for compile-time/runtime buffer-size "
     "checks on common libc-style calls inside the kernel."),
    ("CONFIG_SECCOMP", "seccomp", "y", Severity.MEDIUM,
     "Rebuild with CONFIG_SECCOMP=y so userspace sandboxes (containers, "
     "browsers, service managers) can actually restrict their own syscalls."),
    ("CONFIG_STRICT_KERNEL_RWX", "strict kernel W^X", "y", Severity.MEDIUM,
     "Rebuild with CONFIG_STRICT_KERNEL_RWX=y so no kernel text page is both "
     "writable and executable at once."),
    ("CONFIG_SLAB_FREELIST_HARDENED", "hardened SLAB freelist", "y", Severity.MEDIUM,
     "Rebuild with CONFIG_SLAB_FREELIST_HARDENED=y to make heap freelist "
     "corruption bugs much harder to turn into reliable exploits."),
    ("CONFIG_HARDENED_USERCOPY", "hardened usercopy", "y", Severity.MEDIUM,
     "Rebuild with CONFIG_HARDENED_USERCOPY=y to bounds-check copy_to/from_user "
     "against the target slab object's real size."),
    ("CONFIG_MODULE_SIG", "module signature enforcement", "y", Severity.HIGH,
     "Rebuild with CONFIG_MODULE_SIG=y (and ideally CONFIG_MODULE_SIG_FORCE=y) "
     "so a rooted userspace can't persist by loading an arbitrary kernel module."),
    ("CONFIG_BPF_JIT_ALWAYS_ON", "BPF JIT hardening", "y", Severity.MEDIUM,
     "Rebuild with CONFIG_BPF_JIT_ALWAYS_ON=y to remove the classic BPF "
     "interpreter, a recurring source of JIT-spray/interpreter confusion bugs."),
    ("CONFIG_DEBUG_CREDENTIALS", "credential debugging", "y", Severity.LOW,
     "Rebuild with CONFIG_DEBUG_CREDENTIALS=y to help catch credential-struct "
     "corruption bugs during development/fuzzing."),
    ("CONFIG_DEVKMEM", "/dev/kmem disabled", "not_set", Severity.HIGH,
     "Rebuild with CONFIG_DEVKMEM not set -- /dev/kmem gives arbitrary "
     "read/write of kernel virtual memory to anything that can open it."),
    ("CONFIG_PROC_KCORE", "/proc/kcore disabled", "not_set", Severity.HIGH,
     "Rebuild with CONFIG_PROC_KCORE not set -- it exposes the whole kernel "
     "address space as a readable core-dump-shaped file."),
]


def find_kernel_image(target: str, max_entries: int = _MAX_ENTRIES) -> str:
    """Best-effort path to the file most likely to be the kernel image, or
    "" if nothing in `target` looks like one.

    Checks the filename first (cheap, no I/O) -- `vmlinux`, `zImage`,
    `uImage`, `Image`, `bzImage`, `vmlinuz*`, `kernel.img` cover the large
    majority of real firmware. Falls back to a content sniff (version banner
    or an IKCFG_ST marker) for the kernel images that don't follow any of
    those naming conventions, within the same entry-count budget
    `detect_kernel_version` uses so a huge firmware tree doesn't double the
    worst-case scan time just for this.
    """
    if os.path.isfile(target):
        return target if _looks_like_kernel_image(target) else ""

    name_hits: list[str] = []
    content_hits: list[str] = []
    n = 0
    for root, _dirs, files in os.walk(target):
        for f in files:
            if n >= max_entries:
                return name_hits[0] if name_hits else (content_hits[0] if content_hits else "")
            n += 1
            path = os.path.join(root, f)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            if _IMAGE_NAME_RE.match(f):
                name_hits.append(path)
                continue
            if _file_looks_like_kernel(path):
                content_hits.append(path)
    if name_hits:
        return name_hits[0]
    if content_hits:
        return content_hits[0]
    return ""


def _looks_like_kernel_image(path: str) -> bool:
    if _IMAGE_NAME_RE.match(os.path.basename(path)):
        return True
    return _file_looks_like_kernel(path)


def _file_looks_like_kernel(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            data = fh.read(_SCAN_CAP)
    except OSError:
        return False
    return bool(_KERNEL_VERSION_RE.search(data) or _IKCFG_START in data)


def extract_ikconfig(path: str) -> dict[str, str]:
    """Parses the embedded `.config` out of a kernel image at `path`.

    Returns {} (never raises) if the file can't be read, has no IKCFG_ST/
    IKCFG_ED markers, or the bytes between them aren't a valid gzip stream --
    all expected outcomes on a real firmware sample (CONFIG_IKCONFIG is often
    off), not error conditions.
    """
    try:
        with open(path, "rb") as fh:
            data = fh.read(_SCAN_CAP)
    except OSError:
        return {}

    start = data.find(_IKCFG_START)
    if start == -1:
        return {}
    end = data.find(_IKCFG_END, start)
    if end == -1:
        return {}
    blob = data[start + len(_IKCFG_START):end]

    try:
        text = gzip.decompress(blob).decode("utf-8", "replace")
    except (OSError, EOFError, gzip.BadGzipFile):
        return {}

    return _parse_kconfig(text)


def _parse_kconfig(text: str) -> dict[str, str]:
    config: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            m = re.match(r"#\s*(CONFIG_[A-Z0-9_]+)\s+is not set", line)
            if m:
                config[m.group(1)] = "not_set"
            continue
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if not key.startswith("CONFIG_"):
            continue
        config[key] = value.strip().strip('"')
    return config


def check_hardening(config: dict[str, str], kernel_path: str = "") -> list[Finding]:
    """Compares a parsed kconfig dict against the built-in hardening
    checklist; one Finding per item that doesn't match its expected posture.

    `not_set` as a config dict value (from a literal "# CONFIG_X is not
    set" line) and a missing key are treated identically -- kconfig itself
    makes no distinction, both mean the option is off.
    """
    if not config:
        return []

    findings: list[Finding] = []
    for key, label, expected, severity, remediation in _CHECKS:
        actual = config.get(key, "not_set")
        ok = (actual == "not_set") if expected == "not_set" else (actual == expected)
        if ok:
            continue
        snippet = f"{key}={actual}" if actual != "not_set" else f"# {key} is not set"
        f = Finding(
            id="",
            title=f"kernel hardening: {label} not as expected ({snippet})",
            vuln_class="kernel_hardening",
            severity=severity,
            confidence=0.8,
            component="linux_kernel",
            rule=RULE,
            description=(
                f"{key} is expected to be "
                f"{'unset' if expected == 'not_set' else repr(expected)} but is "
                f"{'unset' if actual == 'not_set' else repr(actual)} in this kernel's "
                "build configuration."
            ),
            remediation=remediation,
            evidence=[Evidence(binary=kernel_path, snippet=snippet)],
        )
        f.id = f.fingerprint()
        findings.append(f)
    return findings


def scan_kernel_hardening(target: str) -> list[Finding]:
    """Full pass: find a kernel image in `target`, pull its embedded build
    config, check it against the hardening checklist. Returns [] (never
    raises) the moment any step comes up empty -- no kernel image, no
    IKCONFIG data, or a config that already passes every check are all the
    same "nothing to report" outcome from the caller's point of view.
    """
    image = find_kernel_image(target)
    if not image:
        return []
    config = extract_ikconfig(image)
    if not config:
        return []
    return check_hardening(config, image)
