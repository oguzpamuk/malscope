"""ELF family patterns (catalog 8.5)."""

from __future__ import annotations

from typing import Final

from malscope.checks.gen._regex import Pat, register

PERSIST: Final[tuple[Pat, ...]] = (
    register("ELF_PERSIST_01", r"/etc/cron\.", max_len=12),
    register("ELF_PERSIST_02", r"/var/spool/cron", max_len=16),
    register("ELF_PERSIST_03", r"\bcrontab\s{1,4}-", max_len=12),
    register("ELF_PERSIST_04", r"/etc/systemd/system/[\w-]{1,64}\.service", max_len=96),
    register("ELF_PERSIST_05", r"\bsystemctl\s{1,4}enable\b", max_len=20),
    register("ELF_PERSIST_06", r"/etc/rc\.local", max_len=14),
    register("ELF_PERSIST_07", r"/etc/init\.d/", max_len=14),
    register("ELF_PERSIST_08", r"\.bashrc\b", max_len=8),
    register("ELF_PERSIST_09", r"\.profile\b", max_len=9),
    register("ELF_PERSIST_10", r"\bauthorized_keys\b", max_len=16),
    register("ELF_PERSIST_11", r"\bchattr\s{1,4}\+i\b", max_len=12),
    register("ELF_PERSIST_12", r"/etc/ld\.so\.preload", max_len=20),
)
LD_PRELOAD_FILE: Final = PERSIST[11]

BUSYBOX: Final = register("ELF_MIRAI_01", r"/bin/busybox", max_len=12)
MIRAI: Final[tuple[Pat, ...]] = (
    register(
        "ELF_MIRAI_02", r"\bMIRAI\b|\bECCHI\b|\bdvrHelper\b|/proc/net/tcp", flags=0, max_len=16
    ),
    register(
        "ELF_MIRAI_03",
        r"\b(?:admin|root|support|user)\b[:\s]{1,4}\b(?:admin|root|12345|xc3511|vizxv|888888)\b",
        max_len=24,
    ),
)
DDOS: Final = register(
    "ELF_DDOS_01",
    r"\b(?:udpplain|syn|ack|greip|greeth|vse|stomp|http)flood\b|\battack_(?:udp|tcp|gre|app)\b",
    max_len=16,
)
ESXI: Final[tuple[Pat, ...]] = (
    register("ELF_ESXI_01", r"\besxcli\s{1,4}vm\s{1,4}process\s{1,4}kill", max_len=32),
    register("ELF_ESXI_02", r"\bvim-cmd\s{1,4}vmsvc/power\.off", max_len=32),
    register("ELF_ESXI_03", r"\.vmdk\b|\.vmx\b|\.vmsn\b", max_len=6),
)
REVERSE_SHELL: Final[tuple[Pat, ...]] = (
    register("ELF_RSHELL_01", r"/dev/tcp/[^\s/\"']{1,253}/\d{1,5}", max_len=270),
    register("ELF_RSHELL_02", r"\bbash\s{1,4}-i\s{1,4}>&", max_len=16),
    register("ELF_RSHELL_03", r"\bnc(?:at)?\s[^\r\n]{0,200}?-e\s{1,4}/bin/(?:ba)?sh", max_len=230),
    register("ELF_RSHELL_04", r"\bsocat\s[^\r\n]{0,200}?exec:", max_len=220),
    register(
        "ELF_RSHELL_05",
        r"\bmkfifo\s{1,4}/tmp/\S{1,64};[^\r\n]{0,200}?\|\s{0,4}/bin/sh",
        max_len=290,
    ),
    register(
        "ELF_RSHELL_06",
        r"\bpython[23]?\s{1,4}-c\s[^\r\n]{0,300}?socket[^\r\n]{0,300}?subprocess[^\r\n]{0,300}?(?:dup2|pty\.spawn)",
        max_len=950,
    ),
)
BIN_SH: Final = register("ELF_BINSH_01", r"/bin/sh\b", max_len=8)
