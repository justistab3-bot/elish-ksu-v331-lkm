#!/usr/bin/env python3
"""
Prevent HuberyBrook Kconfig `default y` options that are NOT enabled on the
running device (such as CONFIG_ARM64_LSE_ATOMICS and CONFIG_SPECULATIVE_PAGE_FAULT)
from silently sneaking into ksrc/out/.config during `make olddefconfig`.
"""
import re
from pathlib import Path

dev_cfg = Path("device.config").read_text()
out_path = Path("ksrc/out/.config")
out_cfg = out_path.read_text()

dev_enabled = set(re.findall(r"^(CONFIG_[A-Za-z0-9_]+)=[ym]$", dev_cfg, re.M))
out_enabled = set(re.findall(r"^(CONFIG_[A-Za-z0-9_]+)=[ym]$", out_cfg, re.M))

# Always keep toolchain/compiler/build-host auto-detected symbols intact
KEEP_PREFIXES = (
    "CONFIG_CC_", "CONFIG_CLANG_", "CONFIG_GCC_", "CONFIG_LD_", "CONFIG_AS_",
    "CONFIG_LLD_", "CONFIG_TOOLS_", "CONFIG_HAVE_", "CONFIG_ARCH_HAS_",
    "CONFIG_ARCH_SUPPORTS_",
)

extra = sorted(
    c for c in (out_enabled - dev_enabled)
    if not c.startswith(KEEP_PREFIXES)
)

print(f"Found {len(extra)} Kconfig options enabled by olddefconfig but NOT enabled in device.config:")
for c in extra:
    print(f"  disabling {c}")

if extra:
    lines = out_cfg.splitlines()
    extra_set = set(extra)
    new_lines = []
    for l in lines:
        m = re.match(r"^(CONFIG_[A-Za-z0-9_]+)=[ym]$", l)
        if m and m.group(1) in extra_set:
            new_lines.append(f"# {m.group(1)} is not set")
        else:
            new_lines.append(l)
    out_path.write_text("\n".join(new_lines) + "\n")
