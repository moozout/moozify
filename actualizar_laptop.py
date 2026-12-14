"""Manda la version de esta carpeta a la laptop y reinicia Moozify alli.

La biblioteca, los perfiles y el PIN de la laptop se quedan como estan.
Uso:  py actualizar_laptop.py            (cuenta y equipo de siempre)
      py actualizar_laptop.py otro@equipo
"""
import pathlib
import subprocess
import sys
import tempfile
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
if len(sys.argv) < 2:
    sys.exit("Uso: python actualizar_laptop.py usuario@equipo")
DESTINO = sys.argv[1]
CARPETA = "/srv/moozify"
TIPOS = {".py", ".pyw", ".html", ".js", ".json", ".png", ".ico", ".svg", ".sh", ".txt", ".md", ".rules"}
# Cosas de este equipo que no van a la laptop
PROPIOS = {"branding.json", "lan_access.json", "custom-logo.png", "custom-logo.ico"}


def main() -> int:
    archivos = [p for p in sorted(HERE.iterdir())
                if p.is_file() and p.suffix.lower() in TIPOS and p.name not in PROPIOS]
    with tempfile.TemporaryDirectory() as tmp:
        paquete = pathlib.Path(tmp) / "Moozify-servidor.zip"
        with zipfile.ZipFile(paquete, "w", zipfile.ZIP_DEFLATED) as z:
            for p in archivos:
                z.write(p, f"Moozify/{p.name}")
        print(f"1/2  Enviando {len(archivos)} archivos a {DESTINO}...", flush=True)
        if subprocess.run(["scp", str(paquete), f"{DESTINO}:{CARPETA}/"]).returncode:
            print("No se pudo enviar. Comprueba que la laptop este encendida y en tu red.")
            return 1
    print("2/2  Instalando (puede pedir la clave de la laptop)...", flush=True)
    orden = (f"cd {CARPETA} && python3 -m zipfile -e Moozify-servidor.zip . "
             "&& bash Moozify/instalar_servidor_debian.sh")
    if subprocess.run(["ssh", "-t", DESTINO, orden]).returncode:
        print("La instalacion fallo. Copia lo que salio arriba.")
        return 1
    print("\nLaptop actualizada.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
