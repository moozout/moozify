#!/usr/bin/env bash
# Moozify como servidor en Debian: entorno propio de Python y arranque al encender.
#   Instalar o actualizar:  bash instalar_servidor_debian.sh
#   Ver direccion y PIN:    bash instalar_servidor_debian.sh --pin
#   Usarlo fuera de casa:   bash instalar_servidor_debian.sh --tailscale
#   Quitar el servicio:     bash instalar_servidor_debian.sh --quitar
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVICE=moozify
PORT="${MOOZIFY_PORT:-8780}"
UNIT="/etc/systemd/system/$SERVICE.service"

show_pin() {
    curl -fs "http://127.0.0.1:$PORT/api/system/pin" | python3 -c '
import json, sys
data = json.load(sys.stdin)
for url in data["urls"]:
    print("  Direccion:", url)
print("  PIN:      ", data["pin"])'
    tailscale_url | sed 's/^/  Fuera de casa (con Tailscale): /'
}

tailscale_url() {
    command -v tailscale >/dev/null || return 0
    tailscale serve status 2>/dev/null | grep -q "127.0.0.1:$PORT\|localhost:$PORT" || return 0
    tailscale status --json 2>/dev/null | python3 -c '
import json, sys
name = (json.load(sys.stdin).get("Self") or {}).get("DNSName", "").rstrip(".")
print("https://" + name if name else "")'
}

setup_tailscale() {
    if ! curl -fs "http://127.0.0.1:$PORT/api/system/ping" >/dev/null; then
        echo "Primero instala Moozify:  bash instalar_servidor_debian.sh"
        exit 1
    fi
    if ! command -v tailscale >/dev/null; then
        # Official Tailscale package repository
        . /etc/os-release
        base="https://pkgs.tailscale.com/stable/debian/$VERSION_CODENAME"
        curl -fsSL "$base.noarmor.gpg" | sudo tee /usr/share/keyrings/tailscale-archive-keyring.gpg >/dev/null
        curl -fsSL "$base.tailscale-keyring.list" | sudo tee /etc/apt/sources.list.d/tailscale.list >/dev/null
        sudo apt-get update
        sudo apt-get install -y tailscale
    fi
    echo "Inicia sesion con el enlace que aparezca (la cuenta la creas tu)."
    sudo tailscale up
    echo "Si sale un enlace para activar HTTPS, abrelo y acepta."
    sudo tailscale serve --bg "$PORT"
    echo
    echo "Listo. En el iPhone: Tailscale conectado y abrir en Safari:"
    show_pin
}

if [ "$(id -u)" -eq 0 ]; then
    echo "Ejecutalo con tu usuario normal (sin sudo); pedira la clave cuando haga falta."
    exit 1
fi

case "${1:-}" in
    --pin)
        show_pin
        exit 0 ;;
    --tailscale)
        setup_tailscale
        exit 0 ;;
    --quitar)
        command -v tailscale >/dev/null && sudo tailscale serve --https=443 off 2>/dev/null || true
        sudo systemctl disable --now "$SERVICE" 2>/dev/null || true
        sudo rm -f "$UNIT"
        sudo systemctl daemon-reload
        echo "Servicio quitado. La carpeta y la biblioteca siguen aqui."
        exit 0 ;;
esac

missing=()
python3 -c "import venv, ensurepip" 2>/dev/null || missing+=(python3-venv)
command -v curl >/dev/null || missing+=(curl)
if [ "${#missing[@]}" -gt 0 ]; then
    sudo apt-get update
    sudo apt-get install -y "${missing[@]}"
fi

sudo systemctl stop "$SERVICE" 2>/dev/null || true
if ! python3 -c "
import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('0.0.0.0', $PORT))" 2>/dev/null; then
    echo "El puerto $PORT esta ocupado por otro programa. Usa otro:"
    echo "  MOOZIFY_PORT=8790 bash instalar_servidor_debian.sh"
    exit 1
fi

echo "Instalando lo necesario en $DIR/.venv ..."
[ -x "$DIR/.venv/bin/python" ] || python3 -m venv "$DIR/.venv"
"$DIR/.venv/bin/pip" install --quiet --upgrade pip fastapi uvicorn yt-dlp ytmusicapi

# Nice and MemoryMax keep other programs of this machine ahead of Moozify
sudo tee "$UNIT" >/dev/null <<EOF
[Unit]
Description=Moozify
After=network-online.target
Wants=network-online.target

[Service]
User=$(id -un)
WorkingDirectory=$DIR
ExecStart="$DIR/.venv/bin/python" "$DIR/Moozify.pyw" --server --port $PORT
Restart=on-failure
RestartSec=5
Nice=5
MemoryMax=1G

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now "$SERVICE"

for _ in $(seq 40); do
    curl -fs "http://127.0.0.1:$PORT/api/system/ping" >/dev/null && break
    sleep 1
done
if ! curl -fs "http://127.0.0.1:$PORT/api/system/ping" >/dev/null; then
    echo "Moozify no arranco. Esto dice el registro:"
    sudo journalctl -u "$SERVICE" -n 30 --no-pager
    exit 1
fi

echo
echo "Moozify esta funcionando y arrancara solo al encender la laptop."
show_pin
# The config file says it in any language ("ufw status" is translated)
if grep -qs "^ENABLED=yes" /etc/ufw/ufw.conf; then
    echo "Tienes el cortafuegos activo. Si la direccion de casa no abre, permite el puerto:"
    echo "  sudo ufw allow from <tu-red, ej. 192.168.0.0/24> to any port $PORT proto tcp"
fi
