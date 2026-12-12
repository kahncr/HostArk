# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller build specification for Windows (.exe) and macOS (.app)."""

import sys
from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files, collect_submodules

project_root = Path(SPECPATH).parent

datas = []
datas += collect_data_files("certifi")
datas += [(str(project_root / "app" / "ui" / "assets"), "app/ui/assets")]

ico_path = project_root / "app" / "ui" / "assets" / "hostark.ico"
icns_path = project_root / "app" / "ui" / "assets" / "hostark.icns"

hiddenimports = [
    "keyring.backends",
    "keyring.backends.Windows",
    "keyring.backends.macOS",
    "keyring.backends.SecretService",
    "keyring.backends.kwallet",
    "keyring.backends.chainer",
    "keyring.backends.fail",
    "keyring.backends.null",
    "win32timezone",
]
hiddenimports += collect_submodules("keyring.backends")
hiddenimports += collect_submodules("paramiko")

a = Analysis(
    [str(project_root / "main.py")],
    pathex=[str(project_root)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "numpy", "scipy", "pandas"],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="HostArk",
    icon=str(ico_path) if ico_path.exists() else None,
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="HostArk",
)

if sys.platform == "darwin":
    app = BUNDLE(
        coll,
        name="HostArk.app",
        icon=str(icns_path) if icns_path.exists() else None,
        bundle_identifier="com.hostark.app",
        info_plist={
            "CFBundleShortVersionString": "1.0.0",
            "NSHighResolutionCapable": True,
        },
    )
