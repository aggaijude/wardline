"""Bundle the Python core into dist/core/wardline-core/ with PyInstaller.
electron-builder then ships it as resources/core (see package.json)."""

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))

args = [
    sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onedir",
    "--name", "wardline-core", "--distpath", os.path.join(ROOT, "dist", "core"),
    "--workpath", os.path.join(ROOT, "build", "core"), "--specpath", os.path.join(ROOT, "build"),
    "--console",                     # stdio pipes need a console-subsystem exe; Electron hides the window
    "--collect-binaries", "lightgbm", "--collect-data", "lightgbm",
    "--hidden-import", "yara", "--hidden-import", "encodings.idna",
    # Not used by Wardline; keeps the bundle small.
    "--exclude-module", "sklearn", "--exclude-module", "pandas",
    "--exclude-module", "matplotlib", "--exclude-module", "PyQt6", "--exclude-module", "tkinter",
    "--paths", ROOT,
    os.path.join(ROOT, "core", "main.py"),
]
print(" ".join(args))
sys.exit(subprocess.call(args, cwd=ROOT))

