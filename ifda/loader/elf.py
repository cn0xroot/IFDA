"""ELF loading via pyelftools.

Covers the reverse-engineering metadata the later stages need: architecture,
endianness, bitness, ABI, imports/exports, defined symbols, and embedded
strings. Most IoT firmware binaries are ELF (ARM/MIPS), so this is the priority
format; other formats slot in as sibling loaders.
"""

from __future__ import annotations

import hashlib

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection
from elftools.elf.dynamic import DynamicSection
from elftools.common.exceptions import ELFError

from ..model import BinaryInfo, Symbol

# EI_DATA -> endianness
_ENDIAN = {"ELFDATA2LSB": "little", "ELFDATA2MSB": "big"}

# e_machine -> (canonical arch name, default capstone-friendly key)
_MACHINE = {
    "EM_386": "x86",
    "EM_X86_64": "x86_64",
    "EM_ARM": "arm",
    "EM_AARCH64": "aarch64",
    "EM_MIPS": "mips",
    "EM_PPC": "ppc",
    "EM_PPC64": "ppc64",
    "EM_RISCV": "riscv",
    "EM_SH": "superh",
}


def sha256_file(path: str) -> str:
    return file_hashes(path)[0]


def file_hashes(path: str) -> tuple[str, str]:
    """Return (sha256, md5) hex digests, reading the file once for both."""
    h256 = hashlib.sha256()
    h_md5 = hashlib.md5()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h256.update(chunk)
            h_md5.update(chunk)
    return h256.hexdigest(), h_md5.hexdigest()


def is_elf(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(4) == b"\x7fELF"
    except OSError:
        return False


def _detect_libc(imports: list[str], strings: list[str]) -> str:
    blob = "\n".join(strings)
    if "__uClibc" in blob or any("uClibc" in s for s in strings):
        return "uclibc"
    if "musl" in blob or "__libc_start_main" not in imports and "musl libc" in blob:
        return "musl"
    if "GLIBC_" in blob or "__libc_start_main" in imports:
        return "glibc"
    return ""


def extract_strings(data: bytes, min_len: int = 4) -> list[str]:
    """Printable-ASCII run extraction (FR-RE-6 backing for string xrefs).

    Generic over any byte content, not ELF-specific -- reused by the
    inventory stage to pull strings out of scripts/config files too."""
    out: list[str] = []
    cur = bytearray()
    for b in data:
        if 0x20 <= b < 0x7F:
            cur.append(b)
        else:
            if len(cur) >= min_len:
                out.append(cur.decode("ascii"))
            cur.clear()
    if len(cur) >= min_len:
        out.append(cur.decode("ascii"))
    return out


def load_elf(path: str, max_strings: int = 5000) -> BinaryInfo:
    sha256, md5 = file_hashes(path)
    info = BinaryInfo(path=path, sha256=sha256, md5=md5)

    with open(path, "rb") as fh:
        try:
            elf = ELFFile(fh)
        except ELFError as e:
            info.warnings.append(f"not a valid ELF: {e}")
            return info

        info.format = "elf"
        info.bits = elf.elfclass
        info.endian = _ENDIAN.get(elf.header["e_ident"]["EI_DATA"], "")
        info.arch = _MACHINE.get(elf["e_machine"], elf["e_machine"])
        info.is_library = elf["e_type"] == "ET_DYN" and not _is_pie_executable(elf)
        info.abi = _abi(elf)

        imports, exports = _symbols(elf)
        info.imports = sorted(imports)
        info.exports = sorted(exports)
        info.needed_libs = _needed_libs(elf)

        # Strings: pull from the whole file (cheap, catches .rodata + data).
        fh.seek(0)
        data = fh.read()
        info.strings = extract_strings(data)[:max_strings]
        info.libc = _detect_libc(info.imports, info.strings)

    return info


def _needed_libs(elf: ELFFile) -> list[str]:
    """DT_NEEDED entries from the dynamic section, in link order (duplicates
    dropped, order preserved) -- e.g. ["libselinux.so.1", "libc.so.6"]."""
    out: list[str] = []
    for sec in elf.iter_sections():
        if not isinstance(sec, DynamicSection):
            continue
        for tag in sec.iter_tags():
            if tag.entry.d_tag == "DT_NEEDED" and tag.needed not in out:
                out.append(tag.needed)
    return out


def _is_pie_executable(elf: ELFFile) -> bool:
    """Tell a PIE executable from a real shared library when e_type is
    ET_DYN for both -- the same test file(1)/readelf use: a PIE executable
    still carries a PT_INTERP segment naming its dynamic linker (it's meant
    to be run directly, unlike a .so meant to be dlopen'd/linked into
    something else). Doesn't depend on symbols, unlike the `main`-symbol
    heuristic this replaces, which missed every *stripped* PIE binary (no
    `main` left to find) -- e.g. a stock stripped /bin/ls was misclassified
    as a library. (A fully static PIE binary, rare in IoT firmware, has no
    interpreter either and would still be missed -- not worth a special case
    here.)
    """
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_INTERP":
            return True
    return False


def _abi(elf: ELFFile) -> str:
    osabi = elf.header["e_ident"]["EI_OSABI"]
    flags = elf["e_flags"]
    abi = osabi.replace("ELFOSABI_", "").lower() or "sysv"
    # ARM EABI hard/soft float hint lives in e_flags.
    if elf["e_machine"] == "EM_ARM":
        if flags & 0x400:
            abi += "+hardfloat"
        elif flags & 0x200:
            abi += "+softfloat"
    return abi


def _symbols(elf: ELFFile) -> tuple[set[str], set[str]]:
    """Return (imports, exports).

    Imports = undefined symbols (resolved at runtime from other objects).
    Exports = globally-defined function/object symbols.
    """
    imports: set[str] = set()
    exports: set[str] = set()

    for sec in elf.iter_sections():
        if not isinstance(sec, (SymbolTableSection, DynamicSection)):
            continue
        if not hasattr(sec, "iter_symbols"):
            continue
        for sym in sec.iter_symbols():
            name = sym.name
            if not name:
                continue
            stype = sym["st_info"]["type"]
            bind = sym["st_info"]["bind"]
            if sym["st_shndx"] == "SHN_UNDEF":
                if stype in ("STT_FUNC", "STT_NOTYPE"):
                    imports.add(name)
            elif bind in ("STB_GLOBAL", "STB_WEAK") and stype in (
                "STT_FUNC",
                "STT_OBJECT",
            ):
                exports.add(name)
    return imports, exports
