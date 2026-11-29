# -*- mode: python ; coding: utf-8 -*-

from pathlib import Path

root = Path(SPECPATH).parent

analysis = Analysis(
    [str(root / "bundle" / "discovery_executor_entrypoint.py")],
    pathex=[str(root / "src")],
    binaries=[],
    datas=[
        (
            str(root / "contracts" / "discovery" / "1.0"),
            "jaxon_discovery_executor/contracts/discovery/1.0",
        )
    ],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["jaxon_agent"],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(analysis.pure)
executable = EXE(
    pyz,
    analysis.scripts,
    [],
    exclude_binaries=True,
    name="jaxon-discovery-executor",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
bundle = COLLECT(
    executable,
    analysis.binaries,
    analysis.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="jaxon-discovery-executor",
)
