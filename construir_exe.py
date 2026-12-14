import os
import shutil
import subprocess
import sys
import traceback

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
os.chdir(BASE_DIR)

def main():
    print("==========================================================")
    print("   CONSTRUCTOR DE EJECUTABLE UNICO - MOOZIFY.EXE")
    print("==========================================================\n")

    print("1. Verificando dependencias y PyInstaller...")
    pkgs = ["pyinstaller", "fastapi", "uvicorn", "yt-dlp", "ytmusicapi", "pydantic"]
    subprocess.check_call([sys.executable, "-m", "pip", "install", "--upgrade", *pkgs])

    sep = ";" if os.name == "nt" else ":"
    assets = [
        "index.html",
        "logo.svg",
        "icon.png",
        "icon.ico",
        "icon-celeste.png", "icon-celeste.ico", "icon-lila.png", "icon-lila.ico",
        "manifest.json",
        "sw.js",
        "version.json",
        "iniciar_android.sh",
    ]
    add_data_flags = [f"--add-data={a}{sep}." for a in assets if os.path.exists(a)]

    print("\n2. Empaquetando Moozify.exe unico con PyInstaller (tarda 1-2 minutos)...")
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--windowed",
        "--name=Moozify",
        "--icon=icon.ico",
        "--hidden-import=backend",
        "--hidden-import=uvicorn.logging",
        "--hidden-import=uvicorn.loops",
        "--hidden-import=uvicorn.loops.auto",
        "--hidden-import=uvicorn.protocols",
        "--hidden-import=uvicorn.protocols.http",
        "--hidden-import=uvicorn.protocols.http.auto",
        "--hidden-import=uvicorn.protocols.websockets",
        "--hidden-import=uvicorn.protocols.websockets.auto",
        "--hidden-import=uvicorn.lifespan",
        "--hidden-import=uvicorn.lifespan.on",
        "--collect-submodules=fastapi",
        "--collect-submodules=starlette",
        "--collect-submodules=pydantic",
        "--collect-submodules=yt_dlp",
        "--collect-all=ytmusicapi",
        *add_data_flags,
        "Moozify.pyw"
    ]
    subprocess.check_call(cmd)

    dist_exe = os.path.join(BASE_DIR, "dist", "Moozify.exe")
    root_exe = os.path.join(BASE_DIR, "Moozify.exe")
    if os.path.exists(dist_exe):
        shutil.copy2(dist_exe, root_exe)
        print("\n==========================================================")
        print(f"[EXITO] Ejecutable unico listo: {root_exe}")
        print("Puedes mover Moozify.exe a cualquier carpeta o pasarlo a otra PC.")
        print("==========================================================")
    else:
        print("[ERROR] No se encontro dist/Moozify.exe.")

if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("\n[ERROR INESPERADO]")
        traceback.print_exc()
