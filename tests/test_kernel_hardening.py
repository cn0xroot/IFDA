"""Kernel compile-time hardening posture (ifda/vuln/kernel_hardening.py)."""

import gzip

from ifda.model import Severity
from ifda.vuln.kernel_hardening import (
    check_hardening,
    extract_ikconfig,
    find_kernel_image,
    scan_kernel_hardening,
)

_FULL_CONFIG = """\
CONFIG_STACKPROTECTOR_STRONG=y
CONFIG_RANDOMIZE_BASE=y
CONFIG_FORTIFY_SOURCE=y
CONFIG_SECCOMP=y
CONFIG_STRICT_KERNEL_RWX=y
CONFIG_SLAB_FREELIST_HARDENED=y
CONFIG_HARDENED_USERCOPY=y
CONFIG_MODULE_SIG=y
CONFIG_BPF_JIT_ALWAYS_ON=y
CONFIG_DEBUG_CREDENTIALS=y
# CONFIG_DEVKMEM is not set
# CONFIG_PROC_KCORE is not set
"""

# Four items deliberately wrong: stack protector and seccomp off, module
# signing off (HIGH), and /dev/kmem turned ON (HIGH) -- everything else
# matches the hardened posture above.
_DEGRADED_CONFIG = _FULL_CONFIG.replace(
    "CONFIG_STACKPROTECTOR_STRONG=y", "# CONFIG_STACKPROTECTOR_STRONG is not set"
).replace(
    "CONFIG_SECCOMP=y", "# CONFIG_SECCOMP is not set"
).replace(
    "CONFIG_MODULE_SIG=y", "# CONFIG_MODULE_SIG is not set"
).replace(
    "# CONFIG_DEVKMEM is not set", "CONFIG_DEVKMEM=y"
)


def _ikconfig_image(tmp_path, config_text, name="vmlinux", corrupt=False):
    """Builds a synthetic kernel image: padding + IKCFG_ST + gzip(config) +
    IKCFG_ED + padding, the same shape a real CONFIG_IKCONFIG kernel has."""
    blob = gzip.compress(config_text.encode()) if not corrupt else b"not actually gzip"
    data = b"\x00" * 32 + b"IKCFG_ST" + blob + b"IKCFG_ED" + b"\xff" * 32
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def test_extract_ikconfig_full_config_passes_every_check(tmp_path):
    image = _ikconfig_image(tmp_path, _FULL_CONFIG)
    config = extract_ikconfig(image)
    assert config["CONFIG_STACKPROTECTOR_STRONG"] == "y"
    assert config["CONFIG_DEVKMEM"] == "not_set"
    assert check_hardening(config, image) == []


def test_check_hardening_flags_exactly_the_degraded_items(tmp_path):
    image = _ikconfig_image(tmp_path, _DEGRADED_CONFIG, name="zImage")
    config = extract_ikconfig(image)
    findings = check_hardening(config, image)

    by_key = {f.description.split()[0]: f for f in findings}
    assert set(by_key) == {
        "CONFIG_STACKPROTECTOR_STRONG",
        "CONFIG_SECCOMP",
        "CONFIG_MODULE_SIG",
        "CONFIG_DEVKMEM",
    }
    assert by_key["CONFIG_STACKPROTECTOR_STRONG"].severity is Severity.MEDIUM
    assert by_key["CONFIG_SECCOMP"].severity is Severity.MEDIUM
    assert by_key["CONFIG_MODULE_SIG"].severity is Severity.HIGH
    assert by_key["CONFIG_DEVKMEM"].severity is Severity.HIGH
    for f in findings:
        assert f.vuln_class == "kernel_hardening"
        assert f.rule == "kernel-hardening"
        assert f.component == "linux_kernel"
        assert f.evidence[0].binary == image
        assert f.id  # fingerprint computed


def test_extract_ikconfig_no_markers_returns_empty(tmp_path):
    path = tmp_path / "not_a_kernel.bin"
    path.write_bytes(b"just some random firmware blob, no markers here" * 10)
    assert extract_ikconfig(str(path)) == {}


def test_extract_ikconfig_corrupt_gzip_returns_empty_not_raise(tmp_path):
    image = _ikconfig_image(tmp_path, _FULL_CONFIG, corrupt=True)
    assert extract_ikconfig(image) == {}


def test_find_kernel_image_by_name(tmp_path):
    (tmp_path / "boot").mkdir()
    (tmp_path / "boot" / "zImage").write_bytes(b"\x00" * 128)
    (tmp_path / "other.bin").write_bytes(b"nothing interesting")
    assert find_kernel_image(str(tmp_path)) == str(tmp_path / "boot" / "zImage")


def test_find_kernel_image_by_content_banner(tmp_path):
    # Non-standard filename, but carries the version banner -- same
    # content-sniff fallback detect_kernel_version uses.
    (tmp_path / "firmware.bin").write_bytes(
        b"\x00" * 64 + b"Linux version 5.10.1 (buildbot@host) #1 SMP\x00" + b"\xff" * 64
    )
    assert find_kernel_image(str(tmp_path)) == str(tmp_path / "firmware.bin")


def test_find_kernel_image_none_found(tmp_path):
    (tmp_path / "readme.txt").write_bytes(b"hello world")
    assert find_kernel_image(str(tmp_path)) == ""


def test_scan_kernel_hardening_end_to_end(tmp_path):
    (tmp_path / "boot").mkdir()
    _ikconfig_image(tmp_path / "boot", _DEGRADED_CONFIG, name="zImage")

    findings = scan_kernel_hardening(str(tmp_path))
    assert len(findings) == 4
    assert {f.description.split()[0] for f in findings} == {
        "CONFIG_STACKPROTECTOR_STRONG",
        "CONFIG_SECCOMP",
        "CONFIG_MODULE_SIG",
        "CONFIG_DEVKMEM",
    }


def test_scan_kernel_hardening_no_kernel_image(tmp_path):
    (tmp_path / "readme.txt").write_bytes(b"hello world")
    assert scan_kernel_hardening(str(tmp_path)) == []


def test_scan_kernel_hardening_image_without_ikconfig(tmp_path):
    # A real-world-common case: a kernel image is there, but CONFIG_IKCONFIG
    # was off, so there's no embedded config to extract -- not an error.
    (tmp_path / "vmlinux").write_bytes(
        b"\x00" * 64 + b"Linux version 4.9.0 (buildbot@host) #1 SMP\x00" + b"\xff" * 64
    )
    assert scan_kernel_hardening(str(tmp_path)) == []
