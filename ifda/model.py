"""Shared data model for the analysis core.

These dataclasses are the contract between stages (loader -> RE -> VUL ->
report). They are plain and JSON-serializable via :func:`to_dict` so the Go
service layer and the JSON report writer consume the same shape.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Optional


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# Ordering used for prioritization (higher = more severe).
SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class TriageState(str, Enum):
    NEW = "new"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"


@dataclass
class Symbol:
    name: str
    address: int
    size: int = 0
    kind: str = ""          # FUNC, OBJECT, ...
    imported: bool = False  # resolved via PLT/dynamic symbol, not defined here


@dataclass
class Function:
    name: str
    address: int
    size: int = 0
    # Addresses this function calls directly (resolved where possible to names).
    calls: list[str] = field(default_factory=list)
    # Imported/library calls reached from this function (e.g. "strcpy").
    callees_imported: list[str] = field(default_factory=list)
    # Compare-scan function diff (FR-INV): a content fingerprint over the
    # function body's mnemonic histogram (operand-independent -- register
    # allocation/immediate differences alone don't flip it), so two scans of
    # the same source recompiled with the same toolchain hash identically,
    # while a real logic change usually doesn't. See ifda/re/disasm.py.
    fingerprint: str = ""


@dataclass
class Mitigations:
    """FR-RE-5: per-binary exploit mitigation posture."""
    nx: Optional[bool] = None
    canary: Optional[bool] = None
    relro: str = "none"      # "none" | "partial" | "full"
    pie: Optional[bool] = None
    fortify: Optional[bool] = None
    stripped: Optional[bool] = None


@dataclass
class BinaryInfo:
    """Result of loading + reverse engineering a single executable/library."""
    path: str
    sha256: str
    md5: str = ""
    format: str = "elf"
    arch: str = ""           # arm, aarch64, mips, x86, x86_64, ...
    endian: str = ""         # little | big
    bits: int = 0            # 32 | 64
    abi: str = ""            # e.g. "System V", "gnueabi"
    libc: str = ""           # uclibc | musl | glibc | ""
    is_library: bool = False
    mitigations: Mitigations = field(default_factory=Mitigations)
    imports: list[str] = field(default_factory=list)
    exports: list[str] = field(default_factory=list)
    # DT_NEEDED entries from the dynamic section (e.g. "libssl.so.1.1") --
    # the actual link-time dependency names, as opposed to `imports` (symbol
    # names with no library attribution). Feeds the dependency graph
    # (ifda/report/depgraph.py): resolved against the other binaries/libs
    # found in the same tree by basename, since there is no on-disk loader
    # here to follow DT_RPATH/DT_RUNPATH/ld.so.conf for real.
    needed_libs: list[str] = field(default_factory=list)
    functions: list[Function] = field(default_factory=list)
    strings: list[str] = field(default_factory=list)
    # Non-fatal problems encountered while analyzing this binary.
    warnings: list[str] = field(default_factory=list)


@dataclass
class Evidence:
    """Backing for a finding: a code location plus optional snippet/path."""
    binary: str
    function: str = ""
    address: int = 0
    snippet: str = ""              # disassembly / decompiled excerpt
    taint_path: list[str] = field(default_factory=list)  # source -> ... -> sink


@dataclass
class Finding:
    """FR-VUL-7: a single prioritized result."""
    id: str
    title: str
    vuln_class: str                # e.g. "buffer_overflow", "command_injection"
    severity: Severity
    confidence: float              # 0.0 - 1.0
    component: str                 # binary path or SBOM component
    rule: str                      # rule/detector id that produced this
    description: str = ""
    remediation: str = ""
    cve_ids: list[str] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    triage: TriageState = TriageState.NEW
    pseudocode: str = ""           # FR-RE-2: decompiled function (opt-in, Ghidra)

    def fingerprint(self) -> str:
        """Stable identity for triage persistence across re-scans (FR-VUL-8).

        Deliberately independent of severity/description so re-tuning detectors
        doesn't orphan an analyst's triage decision. Snippet and cve_ids *are*
        included: several detectors (secrets, import-presence dangerous-funcs,
        CVE correlation) don't have a function/address to pin the location to,
        so without the matched content itself every distinct hit in the same
        file collapses onto one id — corrupting both triage (one decision
        silently applies to unrelated findings) and the web UI's `x-for :key`
        (duplicate keys make list items appear/disappear on re-render).
        """
        import hashlib

        loc = ";".join(
            f"{e.binary}:{e.function}:{e.address:#x}:{e.snippet}" for e in self.evidence
        )
        cves = ",".join(sorted(self.cve_ids))
        h = hashlib.sha256(f"{self.rule}|{self.vuln_class}|{loc}|{cves}".encode())
        return h.hexdigest()[:16]


@dataclass
class ScriptInfo:
    """A non-ELF script file that was scanned (FR-INV-3), independent of
    whether anything was found in it — so a clean script is still visible
    somewhere, the way a clean binary still shows up in ``binaries``."""
    path: str
    kind: str            # "shell" | "php" | "python" | "lua"
    findings: int = 0
    sha256: str = ""
    md5: str = ""


@dataclass
class FileEntry:
    """One file anywhere under the scanned target (FR-INV) -- the full
    listing that `binaries`/`scripts` alone don't give, since those only
    cover ELF binaries and recognized shell/php/python/lua scripts
    respectively. Everything else in a real firmware tree (configs, web
    assets, data files, symlinks) only shows up here, which is what actually
    answers "did the scan cover this whole directory" for a human looking at
    the results."""
    path: str
    kind: str            # "binary" | "script" | "symlink" | "other"
    size: int = 0
    md5: str = ""
    # Printable strings for non-ELF entries ("script"/"other"), so the UI's
    # Strings/Sensitive-strings hunting isn't limited to ELF binaries -- config
    # files and scripts are exactly where IoT vendors leave default creds.
    # Empty for "binary" (already covered by BinaryInfo.strings) and "symlink"
    # (no content of its own).
    strings: list[str] = field(default_factory=list)


@dataclass
class ExtraCommand:
    """A standalone executable under a bin/sbin directory whose name isn't
    one of this firmware's busybox's actual compiled-in applets -- either a
    genuine vendor tool/daemon busybox never provided, or (for the "missing"
    applet case) something that fills in for an applet this busybox build
    was stripped of. See BusyboxAudit."""
    path: str
    name: str
    kind: str            # "binary" | "symlink" | "other"
    dir: str              # the bin/sbin directory this was found under, relative to target


@dataclass
class InitScript:
    """One /etc/init.d (or vendor equivalent) script, source included so the
    UI can show filename + code without a second round trip per file."""
    path: str
    content: str
    truncated: bool = False


@dataclass
class BusyboxAudit:
    """FR-INV: what this firmware's busybox build actually provides vs a
    reference BusyBox applet list, plus what else lives in bin/sbin, plus
    every /etc/init.d script and every udev rules.d file -- four views onto
    "what commands does this device actually have, and what fires them at
    boot/hotplug" that the ELF-only Binaries tab can't answer.

    See ifda/inventory/busybox_audit.py for how each field is derived.
    """
    has_busybox: bool = False
    busybox_paths: list[str] = field(default_factory=list)
    compiled_in: list[str] = field(default_factory=list)   # reference applets found in this busybox
    missing: list[str] = field(default_factory=list)        # reference applets NOT found ("crippled")
    extra_commands: list[ExtraCommand] = field(default_factory=list)
    init_scripts: list[InitScript] = field(default_factory=list)
    # udev rules.d files (RUN+= hooks, device-node permission overrides --
    # same "what does this actually do at boot/hotplug" audit question as
    # init_scripts, just for udev instead of init). Reuses InitScript's
    # shape (path/content/truncated) rather than a new dataclass since a
    # rules file is just more source text to dump for a human to read.
    udev_rules: list[InitScript] = field(default_factory=list)
    truncated_extra: bool = False
    truncated_init: bool = False
    truncated_udev: bool = False


@dataclass
class ServiceInfo:
    """FR-INV: one identified network service (web/SSH/FTP/Telnet/SOAP/DNS/
    SNMP/UPnP/WiFi-management daemon) -- which software it is, its binary,
    its version (from an embedded banner string, never guessed), and its
    best-effort inferred listening port(s). Static analysis, not a live
    scan -- "port" means "what it's configured for", not observed traffic.

    See ifda/inventory/service_id.py for the signature database and the
    port-inference chain (config/inetd/init.d flag/well-known default).
    """
    name: str                # canonical software name, e.g. "nginx", "Dropbear SSH"
    category: str             # "web" | "ssh" | "ftp" | "telnet" | "soap" | "dns" | "snmp" | "upnp" | "wifi"
    binary_path: str
    version: str = ""         # "" if no version banner was found
    ports: list[int] = field(default_factory=list)
    port_source: str = ""     # "config" | "inetd" | "init.d flag" | "default" | ""
    confidence: float = 0.5


@dataclass
class ComponentInfo:
    """A software component detected in the firmware (FR-INV-5), the same
    extractor that feeds the CycloneDX SBOM (report/sbom.py) — surfaced live
    in the report too, so components without a correlated CVE are still
    visible instead of only reachable via a downloaded SBOM."""
    name: str
    version: str
    binaries: list[str] = field(default_factory=list)
    cve_ids: list[str] = field(default_factory=list)


@dataclass
class AnalysisReport:
    target: str
    binaries: list[BinaryInfo] = field(default_factory=list)
    scripts: list[ScriptInfo] = field(default_factory=list)
    components: list[ComponentInfo] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    files: list[FileEntry] = field(default_factory=list)
    busybox_audit: BusyboxAudit = field(default_factory=BusyboxAudit)
    services: list[ServiceInfo] = field(default_factory=list)
    tool_version: str = ""
    generated_at: str = ""
    # Firmware-level summary (FR-INV): kernel version banner (if found
    # anywhere in the tree), majority architecture/endianness across
    # `binaries`, total files scanned, and total on-disk size in bytes.
    kernel_version: str = ""
    arch_summary: str = ""
    endian_summary: str = ""
    file_count: int = 0
    firmware_size: int = 0
    # Embedded X.509 certificates found anywhere in the tree (FR-INV): total
    # count and, of those, how many are RSA-keyed -- see
    # inventory/secrets.py's count_certificates(). Inventory numbers for the
    # dashboard, not Findings (an embedded cert isn't itself a vulnerability
    # the way an embedded private key is).
    cert_count: int = 0
    rsa_cert_count: int = 0
    # Rootfs directory-composition pie chart (FR-INV dashboard visual):
    # on-disk byte share per top-level directory ("/usr", "/etc", ...), and
    # which renderer actually produced the chart PNG ("cuda"/"cpu"/"" if no
    # --chart output was requested) -- see report/piechart.py.
    dir_breakdown: list = field(default_factory=list)
    dir_chart_renderer: str = ""
    # Dependency relationship graph (FR-INV, "关联图"): binaries, shared
    # libraries and config files as nodes, centered on the scanned target's
    # root ("/"), with both containment edges (root -> top-level dir ->
    # file) and the real cross-cutting relationships -- which .so a binary
    # links against, which config file it references -- see
    # ifda/report/depgraph.py for how this is built.
    dep_graph: dict = field(default_factory=dict)


def to_dict(obj) -> dict:
    """JSON-friendly dict, converting Enums to their values."""

    def convert(v):
        if isinstance(v, Enum):
            return v.value
        if isinstance(v, list):
            return [convert(x) for x in v]
        if isinstance(v, dict):
            return {k: convert(x) for k, x in v.items()}
        return v

    return convert(asdict(obj))
