"""Orchestrates RE + VUL over a target (a single binary or an extracted tree).

This is the Python-core entrypoint the Go service layer calls per artifact. It
assumes ingestion/extraction (FR-ING/FR-EXT) already produced files on disk.
"""

from __future__ import annotations

import copy
import datetime
import os

from . import __version__
from .model import AnalysisReport, BinaryInfo, ScriptInfo, ComponentInfo, FileEntry
from .loader import is_elf, load_elf, file_hashes
from .re import detect_mitigations, disassemble
from .vuln import (
    detect_dangerous_functions,
    detect_taint_paths,
    detect_auth_weaknesses,
    correlate_cves,
    cve_bin_tool_available,
    scan_target as cve_bin_tool_scan,
    prioritize,
    TriageStore,
    scan_backdoors,
    scan_configs,
)
from .vuln.cve import extract_sbom, correlate_kernel_cve
from .vuln.kernel_hardening import scan_kernel_hardening
from .vuln.crossbinary import detect_cross_binary_taint
from .inventory import (
    scan_secrets, detect_kernel_version, list_all_files, summarize_arch_endian, audit_busybox,
    count_certificates, detect_services, top_level_dir_breakdown,
)
from .scripts import scan_scripts, scan_lang_scripts, list_scripts, list_lang_scripts
from .fs import scan_filesystem
from .report.depgraph import build_dep_graph

# Full function-level disassembly is O(binary size): past this many bytes it
# stops paying for itself. A desktop-class embed (Chromium/V8/Electron in an
# infotainment image can run 230MB+ per file) can burn tens
# of minutes to over an hour on ONE file inside this stage, long enough on
# its own to blow the service's 2h per-job wall-clock cap (service/job.go)
# and lose every finding the job had already collected. Real IoT firmware
# binaries are almost never anywhere near this size, so the cutoff costs
# essentially nothing there. CVE/import/string-based detection (correlate_cves,
# cve-bin-tool, secrets/config scans) doesn't depend on disasm and still runs
# for a skipped binary -- only function-level findings (dangerous-function
# call sites, taint paths, auth weaknesses) are lost for that one file.
DEFAULT_MAX_DISASM_BYTES = 64 * 1024 * 1024  # 64 MiB


def _script_info(path: str, kind: str) -> ScriptInfo:
    try:
        sha256, md5 = file_hashes(path)
    except OSError:
        sha256, md5 = "", ""
    return ScriptInfo(path=path, kind=kind, sha256=sha256, md5=md5)


def analyze_binary(path: str, max_disasm_bytes: int = DEFAULT_MAX_DISASM_BYTES) -> tuple[BinaryInfo, list]:
    """Run per-binary RE + VUL on one ELF. Returns (info, findings)."""
    info, findings, _disasm = _analyze_unit(path, max_disasm_bytes=max_disasm_bytes)
    return info, findings


def _analyze_unit(path: str, max_disasm_bytes: int = DEFAULT_MAX_DISASM_BYTES):
    """Internal: like analyze_binary but also returns the DisasmResult so the
    global cross-binary pass can reuse it instead of disassembling twice."""
    from .re.disasm import DisasmResult

    info = load_elf(path)
    if not info.arch:
        return info, [], DisasmResult()

    try:
        info.mitigations = detect_mitigations(path)
    except Exception as e:  # never let one stage sink the binary (NFR-USE-1)
        info.warnings.append(f"mitigation detection failed: {e}")

    try:
        size = os.path.getsize(path)
    except OSError:
        size = 0

    if size > max_disasm_bytes:
        info.warnings.append(
            f"disassembly skipped: {size / (1024 * 1024):.0f}MB exceeds the "
            f"{max_disasm_bytes / (1024 * 1024):.0f}MB limit -- CVE/import/secret-based "
            "detection still ran; dangerous-function/taint/auth-weakness findings "
            "that depend on function-level disassembly do not cover this file"
        )
        disasm = DisasmResult()
    else:
        try:
            disasm = disassemble(path, info)
        except Exception as e:
            info.warnings.append(f"disassembly failed: {e}")
            disasm = DisasmResult()

    info.functions = disasm.functions

    findings = []
    for stage in (
        lambda: detect_dangerous_functions(info, disasm),
        lambda: detect_taint_paths(info, disasm),
        lambda: detect_auth_weaknesses(info, disasm),
        lambda: correlate_cves(info),
    ):
        try:
            findings.extend(stage())
        except Exception as e:
            info.warnings.append(f"vuln stage failed: {e}")
    return info, findings, disasm


def iter_binaries(target: str):
    """Yield ELF file paths under a target file or directory."""
    if os.path.isfile(target):
        if is_elf(target):
            yield target
        return
    for root, _dirs, names in os.walk(target):
        for n in names:
            p = os.path.join(root, n)
            if os.path.islink(p):
                continue
            # Real firmware trees carry device nodes (e.g. dev/console),
            # FIFOs, and sockets. is_elf() opens+reads the path unconditionally;
            # opening a character device like /dev/console with no controlling
            # terminal blocks forever on read(), silently wedging the whole
            # scan at "enumerating binaries" with zero progress. Every other
            # tree-walker in this codebase (secrets.py, shell.py, langs.py)
            # already guards with isfile() — this one was missing it.
            if not os.path.isfile(p):
                continue
            if is_elf(p):
                yield p


def _retarget_for_path(info: BinaryInfo, findings: list, old_path: str, new_path: str):
    """Deep-copy a hardlink-deduped (info, findings) pair onto a new path.

    Every byte was already identical (same (dev, inode) -- see the dedup
    cache in ``analyze()``), so re-running disassembly/vuln detection on
    ``new_path`` would reproduce exactly these results; this just relabels a
    copy instead of paying for that again. Only fields that were set to the
    *old* path are rewritten (`component`/`Evidence.binary`), not SBOM-style
    components like cve.py's ``"{name}@{version}"`` correlate_cves findings,
    which never equal a binary path to begin with.
    """
    new_info = copy.deepcopy(info)
    new_info.path = new_path
    new_findings = copy.deepcopy(findings)
    for f in new_findings:
        if f.component == old_path:
            f.component = new_path
        for ev in f.evidence:
            if ev.binary == old_path:
                ev.binary = new_path
    return new_info, new_findings


def analyze(target: str, triage_path: str | None = None, progress=None,
            decompile: bool = False, max_disasm_mb: int | None = None,
            disable_cve_bin_tool_sharding: bool | None = None) -> AnalysisReport:
    """Analyze a binary or extracted tree.

    ``progress`` is an optional callable receiving dicts
    ``{"stage", "pct", "detail"}`` so a service layer can stream task progress
    (the Go orchestrator passes one through ``--progress``).

    ``decompile`` opts into Ghidra pseudocode enrichment of findings (FR-RE-2);
    slow and degrades to a no-op if Ghidra is not installed.

    ``max_disasm_mb`` caps full function-level disassembly by file size (see
    ``DEFAULT_MAX_DISASM_BYTES``); ``None`` keeps the default.

    ``disable_cve_bin_tool_sharding`` overrides ``IFDA_DISABLE_CVE_BIN_TOOL_SHARDING``
    for this call only, so a web-service request can opt out per scan without
    touching the process-wide env var other concurrent jobs also read;
    ``None`` (the CLI default) falls back to that env var.
    """
    max_disasm_bytes = (
        max_disasm_mb * 1024 * 1024 if max_disasm_mb is not None else DEFAULT_MAX_DISASM_BYTES
    )

    def emit(stage: str, pct: float, detail: str = "", **extra) -> None:
        if progress:
            try:
                payload = {"stage": stage, "pct": int(round(pct)), "detail": detail}
                payload.update(extra)
                progress(payload)
            except Exception:
                pass

    report = AnalysisReport(
        target=target,
        tool_version=__version__,
        generated_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
    )

    emit("scan", 0, "enumerating binaries")
    paths = list(iter_binaries(target))
    total = len(paths) or 1

    units = []
    # Firmware trees routinely hardlink one binary under several argv0 names
    # (Chromium's gpu/zygote/utility/main process-type split is the textbook
    # case: four names, one inode, 230MB+ apiece). Analyzing each name
    # separately multiplies the cost of the slowest stage (disassemble) by
    # however many names point at the same bytes for zero new information.
    # Key on (dev, inode) -- not path or content hash -- since that's exactly
    # the filesystem's own definition of "these names are the same file",
    # and it's a cheap stat() rather than a re-read+hash of a 230MB file.
    seen_by_inode: dict[tuple[int, int], tuple] = {}
    for i, path in enumerate(paths):
        try:
            st = os.stat(path)
            inode_key = (st.st_dev, st.st_ino)
        except OSError:
            inode_key = None

        cached = seen_by_inode.get(inode_key) if inode_key is not None else None
        if cached is not None:
            orig_path, orig_info, orig_findings, disasm = cached
            info, findings = _retarget_for_path(orig_info, orig_findings, orig_path, path)
        else:
            info, findings, disasm = _analyze_unit(path, max_disasm_bytes=max_disasm_bytes)
            if inode_key is not None:
                seen_by_inode[inode_key] = (path, info, findings, disasm)
        # Emitted after (not before) the unit is analyzed, so `arch` is
        # actually known here -- feeds the web UI's live "binaries processed
        # so far, by architecture" progress chart (FR-INV), the one part of
        # a scan's composition that's genuinely known incrementally
        # throughout the disassemble stage's ~70% of total wall time,
        # unlike file kind (binary/script/config/other), which only becomes
        # known in the "files" stage at the very end.
        emit("disassemble", 5 + 70.0 * (i + 1) / total, path, arch=info.arch,
             done=i + 1, total=total)
        report.binaries.append(info)
        report.findings.extend(findings)
        units.append((info, disasm))

    # Global cross-binary taint over the whole set (FR-VUL-5).
    if len(units) > 1:
        emit("cross-binary", 76, "linking call graphs")
        try:
            report.findings.extend(detect_cross_binary_taint(units))
        except Exception as e:
            report.binaries[0].warnings.append(f"cross-binary stage failed: {e}")

    # Broad CVE coverage via cve-bin-tool (FR-VUL-1), a required dependency
    # (see README.md) providing EMBA-equivalent NVD/OSV/RedHat/GitLab
    # Advisory/Curl correlation across 350+ components — one tree-level pass,
    # not per binary, since cve-bin-tool has its own checkers/version sniffers
    # and manages its own local CVE database.
    emit("cve-scan", 77, "cve-bin-tool component/CVE scan")
    cvebin_components: list[ComponentInfo] = []
    if cve_bin_tool_available():
        try:
            # done/total on every emit (even the last) drives the web UI's
            # own disassemble/decompile-style sub-progress bar for this
            # stage, which otherwise looks like one opaque blocking step for
            # however long cve-bin-tool's sharded scan takes.
            def cve_progress(done: int, shard_total: int) -> None:
                emit("cve-scan", 77, f"cve-bin-tool shard {done}/{shard_total}",
                     done=done, total=shard_total)

            cvebin_findings, cvebin_components = cve_bin_tool_scan(
                target, progress=cve_progress,
                disable_sharding=disable_cve_bin_tool_sharding,
            )
            report.findings.extend(cvebin_findings)
        except Exception as e:
            if report.binaries:
                report.binaries[0].warnings.append(f"cve-bin-tool scan failed: {e}")
    elif report.binaries:
        report.binaries[0].warnings.append(
            "cve-bin-tool not installed (required dependency; pip install cve-bin-tool) — "
            "CVE coverage limited to the small built-in banner DB")

    # Embedded secrets / credentials across the whole tree (FR-INV-4).
    emit("secrets", 78, "scanning for keys/credentials")
    try:
        report.findings.extend(scan_secrets(target))
    except Exception:
        pass

    # Shell / CGI script command-injection analysis (FR-INV-3 + FR-VUL).
    emit("scripts", 79, "shell/CGI command injection")
    try:
        report.findings.extend(scan_scripts(target))
        for p in list_scripts(target):
            report.scripts.append(_script_info(p, "shell"))
    except Exception:
        pass

    # PHP / Python / Lua script injection (FR-INV-3 + FR-VUL).
    emit("scripts-lang", 80, "php/python/lua injection")
    try:
        report.findings.extend(scan_lang_scripts(target))
        for p, lang in list_lang_scripts(target):
            report.scripts.append(_script_info(p, lang))
    except Exception:
        pass

    # Filesystem hardening / config checks (FR-INV / attack surface).
    emit("filesystem", 81, "hardening checks")
    try:
        report.findings.extend(scan_filesystem(target))
    except Exception:
        pass

    # Config-file content security checks (FR-VUL): insecure settings left
    # enabled (telnet, debug mode, default SNMP community, disabled TLS
    # verification, WPS, UPnP, ...) -- complements scan_filesystem above
    # (permission bits) and scan_secrets (hardcoded credential values), since
    # neither notices a config file with sane permissions and no literal
    # secret that still leaves an insecure service turned on by default.
    emit("config-audit", 82, "config file hardening checks")
    try:
        report.findings.extend(scan_configs(target))
    except Exception:
        pass

    # Non-busybox command / suspected backdoor scan (FR-VUL).
    emit("backdoor", 83, "non-busybox command scan")
    try:
        report.findings.extend(scan_backdoors(target))
    except Exception:
        pass

    # Full file listing (FR-INV): the Binaries/Scripts tabs only cover ELF
    # binaries and recognized scripts respectively, so this is what actually
    # answers "did the scan cover this whole directory" -- every other file
    # in the tree (configs, web assets, data files, symlinks) too. Also
    # doubles as the source for file_count/firmware_size below (one walk of
    # the tree, not two).
    emit("files", 84, "building full file listing")
    try:
        binary_paths = {b.path for b in report.binaries}
        script_paths = {s.path for s in report.scripts}
        for entry in list_all_files(target, binary_paths=frozenset(binary_paths)):
            path = entry["path"]
            if entry["is_symlink"]:
                kind = "symlink"
            elif path in binary_paths:
                kind = "binary"
            elif path in script_paths:
                kind = "script"
            elif entry.get("is_config"):
                kind = "config"
            else:
                kind = "other"
            report.files.append(FileEntry(path=path, kind=kind, size=entry["size"], md5=entry["md5"],
                                          strings=entry.get("strings") or []))
    except Exception:
        pass

    # BusyBox applet audit + /etc/init.d script dump (FR-INV): which commands
    # this busybox build actually compiled in vs a reference applet list
    # ("missing" = crippled), what else lives in bin/sbin across every such
    # directory in the tree, and every init.d script's source.
    emit("busybox-audit", 84, "busybox applet audit")
    try:
        busybox_paths = [b.path for b in report.binaries if os.path.basename(b.path) == "busybox"]
        file_kind_map = {f.path: f.kind for f in report.files}
        report.busybox_audit = audit_busybox(target, busybox_paths, file_kind_map=file_kind_map)
    except Exception:
        pass

    # Network service identification (FR-INV): which known web/SSH/FTP/
    # Telnet/SOAP/DNS/SNMP/UPnP/WiFi-management daemon is actually present,
    # its version (from an embedded banner, not guessed), and its inferred
    # listening port(s) -- see inventory/service_id.py for the full chain.
    emit("service-id", 85, "network service identification")
    try:
        report.services = detect_services(target)
    except Exception:
        pass

    # Firmware-level summary for the dashboard (FR-INV): kernel version
    # banner, majority arch/endian across the binaries just analyzed, and
    # total scanned file count/size (from the listing just built above).
    emit("firmware-meta", 86, "firmware summary")
    try:
        report.kernel_version = detect_kernel_version(target)
        report.arch_summary, report.endian_summary = summarize_arch_endian(
            [b.arch for b in report.binaries], [b.endian for b in report.binaries])
        report.file_count = len(report.files)
        report.firmware_size = sum(f.size for f in report.files)
        report.cert_count, report.rsa_cert_count = count_certificates(target)
        report.dir_breakdown = top_level_dir_breakdown(report.files, target)
    except Exception:
        pass

    # Dependency relationship graph (FR-INV, "关联图"): binaries/shared
    # libraries/config files as nodes, centered on the root, with both
    # containment and the real cross-cutting "needs"/"reads" edges -- see
    # ifda/report/depgraph.py. Needs dir_breakdown (just computed above) for
    # its hub nodes, so this must run after the firmware-meta stage.
    emit("dep-graph", 87, "building dependency graph")
    try:
        report.dep_graph = build_dep_graph(
            report.binaries, report.files, report.dir_breakdown, target)
    except Exception:
        pass

    # Kernel-version CVE correlation (FR-VUL-1), decoupled from cve-bin-tool's
    # per-binary linux_kernel checker -- see correlate_kernel_cve's docstring
    # for why that checker can silently miss modern toolchain-built banners.
    try:
        report.findings.extend(correlate_kernel_cve(report.kernel_version))
    except Exception:
        pass

    # Kernel compile-time hardening posture (KASLR, stack protector, seccomp,
    # module signing, ...) -- a materially different signal from the CVE
    # correlation just above: a fully patched kernel can still ship with every
    # mitigation compiled out. See vuln/kernel_hardening.py for the embedded
    # IKCONFIG extraction this is built on; silently empty if the firmware's
    # kernel wasn't built with CONFIG_IKCONFIG (common on real IoT firmware).
    try:
        report.findings.extend(scan_kernel_hardening(target))
    except Exception:
        pass

    # Tally each script's own finding count now that every stage that can
    # produce a script-attributed finding (secrets, cmd-injection, hardening)
    # has run, so a clean script is still listed (with findings=0) instead of
    # being invisible whenever nothing was wrong with it.
    if report.scripts:
        counts: dict[str, int] = {}
        script_paths = {s.path for s in report.scripts}
        for f in report.findings:
            if f.component in script_paths:
                counts[f.component] = counts.get(f.component, 0) + 1
        for s in report.scripts:
            s.findings = counts.get(s.path, 0)

    # Software component inventory (FR-INV-5), the same extractor that feeds
    # the CycloneDX SBOM export — surfaced live so components without a
    # correlated CVE are still visible, not just reachable via a download.
    comps: dict[tuple[str, str], ComponentInfo] = {}
    for info in report.binaries:
        for comp in extract_sbom(info):
            key = (comp.name, comp.version)
            c = comps.setdefault(key, ComponentInfo(name=comp.name, version=comp.version))
            if info.path not in c.binaries:
                c.binaries.append(info.path)
    # Fold in cve-bin-tool's broader component coverage — it finds far more
    # components than the small banner-regex extractor above (e.g. curl,
    # libpng, wpa_supplicant, ...), not just the ones it also flagged a CVE
    # for. cve_ids is derived uniformly below from report.findings either way.
    for c in cvebin_components:
        key = (c.name, c.version)
        existing = comps.setdefault(key, ComponentInfo(name=c.name, version=c.version))
        for b in c.binaries:
            if b not in existing.binaries:
                existing.binaries.append(b)
    # Kernel itself, keyed to match correlate_kernel_cve's component string
    # (linux_kernel@<version>) so cves_by_component below picks it up.
    if report.kernel_version:
        comps.setdefault(("linux_kernel", report.kernel_version),
                          ComponentInfo(name="linux_kernel", version=report.kernel_version))
    cves_by_component: dict[str, list[str]] = {}
    for f in report.findings:
        if f.cve_ids:
            cves_by_component.setdefault(f.component, []).extend(f.cve_ids)
    for c in comps.values():
        c.cve_ids = sorted(set(cves_by_component.get(f"{c.name}@{c.version}", [])))
    report.components = list(comps.values())

    # Apply persisted triage, then drop muted, then prioritize (FR-VUL-7/8).
    if triage_path:
        store = TriageStore(triage_path)
        store.apply(report.findings)
        report.findings = store.active(report.findings)

    report.findings = prioritize(report.findings)

    # Optional Ghidra pseudocode enrichment of surviving findings (FR-RE-2).
    # Ghidra's own default auto-analysis (not our targeted decompile) is what
    # makes this slow for real firmware binaries, so two things bound the
    # wall-clock cost: enrich_findings/decompile() cap Ghidra's per-file
    # analysis time internally, and here binaries are processed in parallel
    # (each is an independent subprocess, so this is a straight wall-time win)
    # and skipped entirely if nothing in them needs decompiling.
    if decompile:
        try:
            from .re.decompile import ghidra_available, enrich_findings

            if ghidra_available():
                target_paths = {ev.binary for f in report.findings for ev in f.evidence if ev.function}
                targets = [info for info in report.binaries if info.path in target_paths]
                if targets:
                    import concurrent.futures

                    workers = min(4, len(targets))
                    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                        futures = {pool.submit(enrich_findings, info.path, report.findings): info
                                   for info in targets}
                        done = 0
                        for fut in concurrent.futures.as_completed(futures):
                            done += 1
                            info = futures[fut]
                            # 85 (right after firmware-meta) -> 99, not the old
                            # 97 -> 100: decompile is the one stage whose own
                            # cost can dwarf everything before it (each Ghidra
                            # target is a real per-file subprocess run, and
                            # `targets` here can be in the hundreds), so a
                            # fixed 3-point budget made the bar look stuck at
                            # 97-98% for most of a --decompile run -- worse,
                            # it used to *start* at 97, below firmware-meta's
                            # 99 just before it, so the bar visibly jumped
                            # backward the moment decompile began.
                            emit("decompile", 86 + 13.0 * done / len(targets),
                                 f"{done}/{len(targets)} {info.path}",
                                 done=done, total=len(targets))
                            try:
                                fut.result()
                            except Exception as e:
                                info.warnings.append(f"decompile failed: {e}")
                else:
                    emit("decompile", 86, "no findings need decompilation")
            elif report.binaries:
                emit("decompile", 86, "ghidra not found")
                report.binaries[0].warnings.append(
                    "decompilation requested but Ghidra not found (set GHIDRA_HOME)")
        except Exception as e:
            if report.binaries:
                report.binaries[0].warnings.append(f"decompile stage failed: {e}")

    emit("done", 100, f"{len(report.findings)} findings")
    return report
