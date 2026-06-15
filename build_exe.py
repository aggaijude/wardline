import os
import shutil
import subprocess
import sys

try:
    from PIL import Image
except ImportError:
    print("Installing Pillow to convert the logo...")
    subprocess.run([sys.executable, "-m", "pip", "install", "pillow"], check=True)
    from PIL import Image

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def main():
    print("=" * 60)
    print(" Livware Antivirus - Professional Build Script")
    print("=" * 60)

    png_path = os.path.join(BASE_DIR, "logo.png")
    ico_path = os.path.join(BASE_DIR, "logo.ico")

    if os.path.exists(png_path):
        print("[1/3] Converting logo.png to logo.ico...")
        try:
            img = Image.open(png_path)
            img.save(ico_path, format="ICO", sizes=[(256, 256), (128, 128), (64, 64), (32, 32), (16, 16)])
            print("      OK Logo successfully converted.")
        except Exception as e:
            print(f"      ERROR Failed to convert logo: {e}")
            ico_path = None
    else:
        print("[1/3] logo.png not found! Using default executable icon.")
        ico_path = None

    print("[2/3] Configuring PyInstaller build...")
    pyi_args = [
        sys.executable, "-m", "PyInstaller",
        "--name", "Livware",
        "-y",
        "--noconsole",
        "--windowed",
        "--hidden-import", "lightgbm",
        "--hidden-import", "sklearn",
        "--hidden-import", "sklearn.ensemble",
        "--hidden-import", "pefile",
        "--hidden-import", "yara",
        "--hidden-import", "requests",
        "--hidden-import", "watchdog",
        "--hidden-import", "joblib",
        "--hidden-import", "numpy",
        "--add-data", f"models;models",
        "--add-data", f"rules;rules",
        "--add-data", f"malware_model.pkl;.",
    ]

    if os.path.exists(png_path):
        pyi_args.extend(["--add-data", f"logo.png;."])

    if ico_path and os.path.exists(ico_path):
        pyi_args.extend(["--icon", "logo.ico"])

    pyi_args.append("main.py")

    print("[3/3] Running PyInstaller...")
    print(f"      Command: {' '.join(pyi_args)}")

    for folder in ["build", "dist"]:
        folder_path = os.path.join(BASE_DIR, folder)
        if os.path.exists(folder_path):
            print(f"      Cleaning previous {folder} directory...")
            shutil.rmtree(folder_path, ignore_errors=True)

    subprocess.run(pyi_args, check=True)

    clamav_src = os.path.join(BASE_DIR, "clamav_install")
    clamav_dst = os.path.join(BASE_DIR, "dist", "Livware", "clamav_install")
    if os.path.isdir(clamav_src):
        print("      Copying ClamAV installation to distribution folder...")
        shutil.copytree(clamav_src, clamav_dst, dirs_exist_ok=True)
        print("      OK ClamAV bundled successfully.")
    else:
        print("      WARNING clamav_install directory not found - skipping ClamAV bundling.")

    for extra_dir in ["quarantine", "logs"]:
        dst = os.path.join(BASE_DIR, "dist", "Livware", extra_dir)
        os.makedirs(dst, exist_ok=True)

    print("=" * 60)
    print(" Build Process Completed!")
    print(r"    Your executable is ready at: dist\Livware\Livware.exe")
    print("=" * 60)


if __name__ == "__main__":
    main()
