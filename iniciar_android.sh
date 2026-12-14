#!/data/data/com.termux/files/usr/bin/bash
cd "$(dirname "$0")"
if ! python -c "import fastapi, uvicorn, yt_dlp" >/dev/null 2>&1; then
  pip install -r requirements.txt
fi
exec python Moozify.pyw --server --port 8780
