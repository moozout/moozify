import base64
import hashlib
import hmac
from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
import io
import ipaddress
import json
import struct
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response, StreamingResponse
from pydantic import BaseModel

_yt_dlp_mod = None
def get_ytdlp():
    global _yt_dlp_mod
    if _yt_dlp_mod is None:
        import yt_dlp as _m
        _yt_dlp_mod = _m
    return _yt_dlp_mod

threading.Thread(target=get_ytdlp, daemon=True).start()

app = FastAPI(title="Moozify")

# On Windows, make yt-dlp trust the system certificates (antivirus HTTPS scanning, proxies)
YDL_BASE_OPTS = {"compat_opts": ["no-certifi"]} if os.name == "nt" else {}

app.add_middleware(GZipMiddleware, minimum_size=800)

LOCAL_ONLY_PATHS = {"/api/discord", 
    "/api/system/pin", "/api/system/shortcut", "/api/system/logo",
    "/api/update/pull", "/api/update/upload", "/api/update/discover", "/api/update/confirm",
}
LOCAL_ONLY_WRITES = {"/api/system/branding"}
# Reachable from the network before pairing
UNPAIRED_PATHS = {"/api/pair", "/api/system/ping", "/api/system/info", "/icon.png"}
last_request = time.monotonic()
_lan_access: dict = {}
_pin_failures: dict[str, list] = {}
_pin_lock = threading.Lock()

PAIR_PAGE = """<!DOCTYPE html>
<html lang="es"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Emparejar con Moozify</title>
<style>
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#000;color:#fff;font-family:system-ui,sans-serif}
form{background:#181818;padding:28px;border-radius:12px;width:290px;text-align:center}
input{width:100%;box-sizing:border-box;font-size:1.6rem;letter-spacing:6px;text-align:center;padding:10px;margin:14px 0;border-radius:8px;border:1px solid #333;background:#242424;color:#fff}
button{width:100%;padding:12px;border:0;border-radius:999px;background:#3520ff;color:#fff;font-weight:700;cursor:pointer}
p{color:#b3b3b3;font-size:.85rem}#m{color:#f15e6c;min-height:1.2em}
</style></head><body><form id="f">
<h2>Moozify</h2><p>Escribe el PIN que aparece en Configuración, en el equipo donde corre Moozify.</p>
<input id="pin" inputmode="numeric" maxlength="6" autocomplete="off" required>
<button>Emparejar</button><p id="m"></p></form>
<script>
document.getElementById("f").onsubmit = async e => {
  e.preventDefault();
  const r = await fetch("/api/pair", {method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({pin: document.getElementById("pin").value.trim()})});
  if (r.ok) return location.reload();
  document.getElementById("m").textContent = (await r.json()).detail;
};
</script></body></html>"""


def get_lan_access(renew: bool = False) -> dict:
    """PIN typed on new devices and the token stored in their cookie."""
    with _pin_lock:
        if not renew and not _lan_access:
            try:
                with open(LAN_ACCESS_PATH, "r", encoding="utf-8") as f:
                    saved = json.load(f)
                if saved.get("pin") and saved.get("token"):
                    _lan_access.update(saved)
            except Exception:
                pass
        if renew or not _lan_access:
            _lan_access.update(pin=f"{secrets.randbelow(1_000_000):06d}", token=secrets.token_hex(32))
            _pin_failures.clear()
            try:
                with open(LAN_ACCESS_PATH, "w", encoding="utf-8") as f:
                    json.dump(_lan_access, f)
            except Exception:
                pass
        return dict(_lan_access)


def check_pin(client: str, pin: str) -> str:
    """Returns "ok", "bad" or "locked" (5 wrong tries lock that device for 5 minutes)."""
    now = time.monotonic()
    count, since = _pin_failures.get(client, [0, now])
    if now - since > 300:
        count, since = 0, now
    recent_total = sum(c for c, s in _pin_failures.values() if now - s <= 300)
    if count >= 5 or recent_total >= 30:
        return "locked"
    if hmac.compare_digest(pin.encode(), get_lan_access()["pin"].encode()):
        _pin_failures.pop(client, None)
        return "ok"
    _pin_failures[client] = [count + 1, since]
    return "bad"


def _is_trusted_host(host_header: str) -> bool:
    """Only IP literals, localhost or this PC's name (blocks DNS rebinding)."""
    name = (urllib.parse.urlsplit(f"//{host_header}").hostname or "").lower()
    pc = socket.gethostname().lower()
    # *.ts.net is the private address Tailscale gives this machine
    if name in ("localhost", pc, f"{pc}.local") or name.endswith(".ts.net"):
        return True
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


def came_through_proxy(request: Request) -> bool:
    """Tailscale hands requests over from this same machine: they are still another device."""
    name = (urllib.parse.urlsplit(f"//{request.headers.get('host', '')}").hostname or "").lower()
    return name.endswith(".ts.net") or any(
        h in request.headers for h in ("x-forwarded-for", "x-forwarded-host", "tailscale-user-login"))


@app.middleware("http")
async def security_guard(request: Request, call_next):
    global last_request
    path = request.url.path
    writing = request.method not in ("GET", "HEAD")
    host = request.headers.get("host", "")
    if not _is_trusted_host(host):
        return JSONResponse({"detail": "Host no permitido."}, status_code=403)
    origin = request.headers.get("origin")
    if writing and origin and urllib.parse.urlsplit(origin).netloc != host:
        return JSONResponse({"detail": "Origen no permitido."}, status_code=403)
    client = request.client.host if request.client else ""
    is_local = client in ("127.0.0.1", "::1", "::ffff:127.0.0.1") and not came_through_proxy(request)
    if not is_local and (path in LOCAL_ONLY_PATHS or (writing and path in LOCAL_ONLY_WRITES)):
        return JSONResponse({"detail": "Solo disponible desde el equipo donde corre Moozify."}, status_code=403)
    if not is_local and path not in UNPAIRED_PATHS:
        cookie = request.cookies.get("moozify_pair", "")
        paired = hmac.compare_digest(cookie.encode(), get_lan_access()["token"].encode())
        pin_header = request.headers.get("x-moozify-pin")
        if not paired and pin_header:
            paired = check_pin(client, pin_header) == "ok"
        if not paired:
            if path == "/":
                return HTMLResponse(pair_page(request.headers.get("accept-language", "")), headers={"Cache-Control": "no-store"})
            return JSONResponse({"detail": "Dispositivo sin emparejar. Revisa el PIN."}, status_code=401)
    last_request = time.monotonic()
    return await call_next(request)


def pair_page(languages: str) -> str:
    """The page that asks for the PIN, in English when the browser does not prefer Spanish."""
    page = PAIR_PAGE
    if not languages.lower().startswith("es"):
        for spanish, english in (
            ('lang="es"', 'lang="en"'), ("Emparejar con Moozify", "Pair with Moozify"),
            ("Escribe el PIN que aparece en Configuración, en el equipo donde corre Moozify.",
             "Type the PIN shown in Settings on the computer running Moozify."),
            (">Emparejar<", ">Pair<"),
        ):
            page = page.replace(spanish, english)
    return page


IS_FROZEN = getattr(sys, "frozen", False)
IS_ANDROID = ("ANDROID_ROOT" in os.environ) or ("com.termux" in os.environ.get("PREFIX", ""))
DEFAULT_MOOZIFY_PORT = 8780

if IS_FROZEN:
    BASE_DIR = getattr(sys, "_MEIPASS", os.path.dirname(sys.executable))
    APP_DIR = os.path.dirname(sys.executable)
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    APP_DIR = BASE_DIR

# In the APK the user's data lives apart from the code, which updates replace
if os.environ.get("MOOZIFY_DATA"):
    APP_DIR = os.environ["MOOZIFY_DATA"]
    os.makedirs(APP_DIR, exist_ok=True)

DOWNLOAD_DIR = os.path.join(APP_DIR, "Descargas_Moozify")
OFFLINE_DB_PATH = os.path.join(DOWNLOAD_DIR, "offline_index.json")
LIBRARY_DB_PATH = os.path.join(DOWNLOAD_DIR, "library_db.json")
PLAYBACK_STATE_PATH = os.path.join(DOWNLOAD_DIR, "playback_state.json")
BRANDING_PATH = os.path.join(APP_DIR, "branding.json")
LAN_ACCESS_PATH = os.path.join(APP_DIR, "lan_access.json")
HOME_CACHE_PATH = os.path.join(DOWNLOAD_DIR, "home_cache_v3.json")
LYRICS_CACHE_PATH = os.path.join(DOWNLOAD_DIR, "lyrics_cache_v2.json")
PROFILES_PATH = os.path.join(DOWNLOAD_DIR, "profiles.json")
_profiles_lock = threading.Lock()
_remote_devices: dict[str, dict] = {}


# ---------- "Listening to..." in Discord ----------
# The Discord app on this computer takes it through a local pipe: no library, no account
DISCORD_PATH = os.path.join(APP_DIR, "discord.json")
DISCORD_PIPE = r"\\.\pipe\discord-ipc-"
_discord = {"pipe": None, "client_id": "", "sent": None, "timer": None}
_discord_lock = threading.Lock()


def discord_settings() -> dict:
    try:
        with open(DISCORD_PATH, encoding="utf-8") as f:
            saved = json.load(f)
        return {"enabled": bool(saved.get("enabled")), "client_id": str(saved.get("client_id") or "")}
    except (OSError, ValueError, AttributeError):
        return {"enabled": False, "client_id": ""}


def _discord_drop():
    if _discord["pipe"]:
        try:
            _discord["pipe"].close()
        except OSError:
            pass
    _discord.update(pipe=None, sent=None)


def _discord_exchange(pipe, op: int, payload: dict) -> dict:
    body = json.dumps(payload).encode()
    pipe.write(struct.pack("<II", op, len(body)) + body)

    def read(count):
        data = b""
        while len(data) < count:
            chunk = pipe.read(count - len(data))
            if not chunk:
                raise OSError("Discord cerro la conexion")
            data += chunk
        return data

    answer_op, length = struct.unpack("<II", read(8))
    answer = json.loads(read(min(length, 65536)) or b"{}")
    if answer_op == 2 or answer.get("evt") == "ERROR":
        detail = answer.get("data") or answer
        raise ValueError(detail.get("message") or "Discord lo rechazo")
    return answer


def _discord_connect(client_id: str):
    if _discord["pipe"] and _discord["client_id"] == client_id:
        return _discord["pipe"]
    _discord_drop()
    for number in range(10):
        try:
            pipe = open(f"{DISCORD_PIPE}{number}", "r+b", buffering=0)
        except OSError:
            continue
        try:
            _discord_exchange(pipe, 0, {"v": 1, "client_id": client_id})
        except Exception:
            pipe.close()
            raise
        _discord.update(pipe=pipe, client_id=client_id, sent=None)
        return pipe
    raise OSError("Discord no esta abierto")


def discord_show(activity: dict | None, client_id: str) -> str:
    """Sets (or clears, with None) the activity. Returns "" or why it could not."""
    with _discord_lock:
        if activity is None and not _discord["pipe"]:
            return ""
        for attempt in (1, 2):
            try:
                pipe = _discord_connect(client_id)
                if activity != _discord["sent"]:
                    args = {"pid": os.getpid()}
                    if activity:
                        args["activity"] = activity
                    _discord_exchange(pipe, 1, {"cmd": "SET_ACTIVITY", "args": args, "nonce": str(uuid.uuid4())})
                    _discord["sent"] = activity
                return ""
            except ValueError as e:
                _discord_drop()
                return f"Discord no lo aceptó: {e}"
            except OSError:
                # Discord may have been restarted: once more with a new connection
                _discord_drop()
        return "Discord no está abierto en este equipo."


class DiscordSettings(BaseModel):
    enabled: bool
    client_id: str = ""


class DiscordNow(BaseModel):
    playing: bool = False
    id: str = ""
    title: str = ""
    artist: str = ""
    thumbnail: str = ""
    position: float = 0
    duration: float = 0


@app.get("/api/discord")
def discord_status():
    return {"available": os.name == "nt", **discord_settings()}


@app.put("/api/discord")
def discord_save(settings: DiscordSettings):
    client_id = settings.client_id.strip()
    if settings.enabled and not re.fullmatch(r"\d{15,22}", client_id):
        raise HTTPException(status_code=400, detail="El ID de la aplicación son solo números (unos 19).")
    old = discord_settings()
    if not settings.enabled or client_id != old["client_id"]:
        discord_show(None, old["client_id"])
        with _discord_lock:
            _discord_drop()
    with open(DISCORD_PATH, "w", encoding="utf-8") as f:
        json.dump({"enabled": settings.enabled, "client_id": client_id}, f)
    problem = ""
    if settings.enabled and os.name == "nt":
        with _discord_lock:
            try:
                _discord_connect(client_id)
            except ValueError as e:
                problem = f"Discord no lo aceptó: {e}"
            except OSError:
                problem = "Discord no está abierto en este equipo."
    return {"ok": not problem, "problem": problem}


@app.post("/api/discord")
def discord_now(now: DiscordNow):
    settings = discord_settings()
    if _discord["timer"]:
        _discord["timer"].cancel()
    if not settings["enabled"] or os.name != "nt":
        return {"ok": False}
    activity = None
    if now.playing and now.title:
        # Discord wants at least two letters in each line
        activity = {"type": 2, "details": now.title[:128].ljust(2), "state": (now.artist or "Moozify")[:128].ljust(2)}
        start = int(time.time() - max(now.position, 0))
        # The same song at the same point is not sent again (Discord limits how often)
        last = _discord["sent"]
        if last and last["details"] == activity["details"] and abs(last["timestamps"]["start"] // 1000 - start) <= 3:
            start = last["timestamps"]["start"] // 1000
        activity["timestamps"] = {"start": start * 1000}
        if now.duration > 0:
            activity["timestamps"]["end"] = int(start + now.duration) * 1000
        if now.thumbnail.startswith("https://") and len(now.thumbnail) <= 256:
            activity["assets"] = {"large_image": now.thumbnail, "large_text": activity["details"]}
        if re.fullmatch(r"[\w-]{11}", now.id):
            activity["buttons"] = [{"label": "Escuchar", "url": f"https://youtu.be/{now.id}"}]
        # If the app goes away without saying so, the activity does not stay forever
        _discord["timer"] = threading.Timer(90, discord_show, (None, settings["client_id"]))
        _discord["timer"].daemon = True
        _discord["timer"].start()
    problem = discord_show(activity, settings["client_id"])
    return {"ok": not problem, "problem": problem}


# Family profiles: each one has its own library and "where I was". "" is the original one.
def read_profiles() -> list:
    try:
        with open(PROFILES_PATH, "r", encoding="utf-8") as f:
            saved = [p for p in json.load(f) if isinstance(p, dict) and "id" in p and p.get("name")]
    except FileNotFoundError:
        saved = []
    if not any(p["id"] == "" for p in saved):
        saved.insert(0, {"id": "", "name": "Principal"})
    return saved


def write_profiles(profiles: list):
    os.makedirs(DOWNLOAD_DIR, exist_ok=True)
    with open(PROFILES_PATH + ".tmp", "w", encoding="utf-8") as f:
        json.dump(profiles, f, ensure_ascii=False, indent=2)
    os.replace(PROFILES_PATH + ".tmp", PROFILES_PATH)


def profile_file(profile: str, path: str) -> str:
    if not profile:
        return path
    # Only ids made by this server reach the disk
    if not any(p["id"] == profile for p in read_profiles()):
        raise HTTPException(status_code=404, detail="Ese perfil ya no existe.")
    folder = os.path.join(DOWNLOAD_DIR, "perfiles", profile)
    os.makedirs(folder, exist_ok=True)
    return os.path.join(folder, os.path.basename(path))


class DevicePresenceRequest(BaseModel):
    device_id: str
    device_name: str
    platform: str = "desktop"
    user_email: str = ""
    is_playing: bool = False
    track: dict | None = None
    current_time: float = 0.0
    queue: list[dict] = []
    queue_index: int = -1
    profile: str = ""
    up_next: list[dict] = []
    active_since: float = 0
    shuffle: bool = False
    repeat_mode: str = "all"
    source: dict = {}
    duration: float = 0
    next_id: str = ""


class DeviceTransferCommand(BaseModel):
    target_device_id: str
    from_device_id: str
    type: str = "play_transfer"
    track: dict | None = None
    queue: list[dict] = []
    user_queue: list[dict] = []
    ts: float = 0
    shuffle: bool = False
    repeat_mode: str = ""
    source: dict = {}
    first: bool = False
    queue_index: int = 0
    current_time: float = 0.0
    auto_play: bool = True
    command_id: str = ""


_artwork_cache: dict[str, str] = {}
os.makedirs(DOWNLOAD_DIR, exist_ok=True)

DESKTOP_BRANDING_HOOK = None

DERIVATIVE_KEYWORDS = [
    "reacciona", "reaccion", "reaction", "slowed", "reverb", "sped up", "speed up", "nightcore", "8d audio", "8d",
    "bass boosted", "tiktok remix", "tiktok version", "1 hour", "10 hours",
    "mashup", "karaoke", "chipmunk", "pitched", "doomer", "edit audio"
]

BUNDLE_FILES = [
    "index.html",
    "backend.py",
    "Moozify.pyw",
    "manifest.json",
    "sw.js",
    "version.json",
    "icon.png",
    "icon.ico",
    "icon-celeste.png", "icon-celeste.ico", "icon-lila.png", "icon-lila.ico",
    "logo.svg",
    "iniciar_android.sh",
    "requirements.txt",
    "construir_exe.py",
    "README.md",
]


class DownloadRequest(BaseModel):
    video_id: str
    title: str = ""
    artist: str = ""
    duration: int = 0
    thumbnail: str = ""


class DeleteOfflineRequest(BaseModel):
    video_id: str


class TransferParseRequest(BaseModel):
    source: str
    content: str


class TransferMatchRequest(BaseModel):
    tracks: list[dict]


class TransferMatchOneRequest(BaseModel):
    track: dict


class UpdatePullRequest(BaseModel):
    pc_host: str
    pin: str = ""


class BrandingRequest(BaseModel):
    logo_mode: str = "moozify"
    app_name: str = "Moozify"
    icon_file: str = "icon.ico"
    icon_color: str = "indigo"
    theme_color: str = "#160099"
    bg_color: str = "#06050e"


class CustomLogoUploadRequest(BaseModel):
    data_url: str


class LibrarySyncRequest(BaseModel):
    liked: list[dict] = []
    playlists: list[dict] = []
    # None: an app that does not know these yet, so what is saved stays
    artists: list[dict] | None = None
    podcasts: list[dict] | None = None
    episodes: list[dict] | None = None


LIBRARY_EXTRAS = ("artists", "podcasts", "episodes")


class PlaybackStateRequest(BaseModel):
    queue: list[dict] = []
    queueIndex: int = -1
    currentTime: float = 0.0
    volume: float = 1.0
    shuffle: bool = False
    repeatMode: str = "all"
    currentTrack: dict | None = None
    userQueue: list[dict] = []
    source: dict = {}
    savedAt: float = 0


def read_playback_state(profile: str = "") -> dict:
    path = profile_file(profile, PLAYBACK_STATE_PATH)
    default_state = {
        "queue": [],
        "queueIndex": -1,
        "currentTime": 0.0,
        "volume": 1.0,
        "shuffle": False,
        "currentTrack": None,
    }
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    default_state.update(data)
        except Exception:
            pass
    return default_state


def write_playback_state(data: dict, profile: str = ""):
    path = profile_file(profile, PLAYBACK_STATE_PATH)
    try:
        os.makedirs(DOWNLOAD_DIR, exist_ok=True)
        tmp_path = path + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp_path, path)
    except Exception:
        pass


def read_library_db(profile: str = "") -> dict:
    path = profile_file(profile, LIBRARY_DB_PATH)
    default_lib = {
        "liked": [],
        "playlists": [
            {"id": "pl_default", "name": "Selección Principal", "desc": "", "coverUrl": "", "tracks": []}
        ],
    }
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    if isinstance(data.get("liked"), list):
                        default_lib["liked"] = data["liked"]
                    if isinstance(data.get("playlists"), list) and len(data["playlists"]) > 0:
                        default_lib["playlists"] = data["playlists"]
                    for key in LIBRARY_EXTRAS:
                        if isinstance(data.get(key), list):
                            default_lib[key] = data[key]
        except Exception:
            pass
    return default_lib


def write_library_db(data: dict, profile: str = ""):
    path = profile_file(profile, LIBRARY_DB_PATH)
    try:
        os.makedirs(DOWNLOAD_DIR, exist_ok=True)
        tmp_path = path + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp_path, path)
    except Exception:
        pass


def build_ico_from_png_bytes(png_bytes: bytes, out_ico_path: str):
    try:
        from PIL import Image
        im = Image.open(io.BytesIO(png_bytes)).convert("RGBA")
        w, h = im.size
        side = max(w, h)
        sq = Image.new("RGBA", (side, side), (0, 0, 0, 0))
        sq.paste(im, ((side - w) // 2, (side - h) // 2))
        sq.save(
            out_ico_path,
            format="ICO",
            sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
        )
        return
    except Exception:
        pass
    ico_header = struct.pack("<HHH", 0, 1, 1)
    ico_entry = struct.pack("<BBBBHHII", 0, 0, 0, 0, 1, 32, len(png_bytes), 22)
    with open(out_ico_path, "wb") as f:
        f.write(ico_header + ico_entry + png_bytes)


def clean_track_title(raw_title: str):
    cleaned = re.sub(
        r"\s*[\(\[](official|video|audio|lyrics|letra|hd|4k|visualizer|remastered|en vivo|live|music video|topic).*?[\)\]]",
        "",
        raw_title,
        flags=re.IGNORECASE,
    ).strip()
    if " - " in cleaned:
        artist, track = cleaned.split(" - ", 1)
        return artist.strip(), track.strip()
    return "", cleaned


def _base_title(text: str) -> str:
    """Title without "(Official Video)", "[Remastered]", "- Live" or "feat." extras."""
    t = re.sub(r"\([^)]*\)|\[[^\]]*\]|\{[^}]*\}", " ", text or "")
    t = re.sub(r"\s[-–—]\s*(remaster|live|en vivo|radio edit|single version|official|video|audio).*$", " ", t, flags=re.IGNORECASE)
    t = re.sub(r"\b(ft\.?|feat\.?|featuring)\s.*$", " ", t, flags=re.IGNORECASE)
    return _norm_token(t)


def same_title(a: str, b: str) -> bool:
    return bool(_base_title(a)) and _base_title(a) == _base_title(b)


def same_artist(a: str, b: str) -> bool:
    def names(text):
        parts = re.split(r",|;|&|\bx\b|\by\b|\band\b|\bfeat\.?|\bft\.?", (text or "").lower())
        cleaned = (_norm_token(p).replace(" ", "") for p in parts)
        return [re.sub(r"(vevo|topic|official|oficial)$", "", c) for c in cleaned if c and c != "artista"]

    return any(
        x == y or (min(len(x), len(y)) >= 4 and (x in y or y in x))
        for x in names(a) for y in names(b)
    )


def mentions(text: str, inside: str) -> bool:
    """True when every word of `text` (without extras) appears in `inside`."""
    words = _base_title(text).split()
    haystack = _norm_token(inside)
    compact = haystack.replace(" ", "")
    return bool(words) and all(w in haystack.split() or (len(w) >= 4 and w in compact) for w in words)


def title_artist_pairs(title: str, artist: str) -> list[tuple[str, str]]:
    """Possible (song, artist) readings of a YouTube style title."""
    artist = (artist or "").replace(" - Topic", "").strip()
    pairs = [(title, artist)]
    parts = re.split(r"\s+[-–—]\s+", title or "", maxsplit=1)
    if len(parts) == 2:
        pairs += [(parts[1], parts[0]), (parts[0], parts[1])]
    return [(t, a) for t, a in pairs if t and a]


VERSION_WORDS = r"\b(live|en vivo|remix|acoustic|acustico|acústico|cover|karaoke|instrumental|versi[oó]n)\b"
NOISE_WORDS = {"official", "oficial", "video", "videoclip", "audio", "lyrics", "lyric", "letra", "hd", "hq",
               "4k", "remastered", "remaster", "visualizer", "music", "clip", "mv"}


SUBTITLE_TAIL = re.compile("(subtitulad|sub espa|traducid|traduccion|letra en).*$")


def dedupe_songs(tracks: list, query: str = "", already: list = ()) -> list:
    """One entry per song: drops re-uploads and extra versions (unless the search asks for one)."""
    keep_versions = bool(re.search(VERSION_WORDS, query or "", re.IGNORECASE))

    def signature(title: str) -> str:
        base = _norm_token(title) if keep_versions else _base_title(title)
        base = SUBTITLE_TAIL.sub("", base)
        return " ".join(w for w in base.split() if w not in NOISE_WORDS)

    kept, out = list(already), []
    for tr in tracks:
        sig = signature(tr["title"])
        title_words = set(_norm_token(tr["title"]).split())
        everything = title_words | set(_norm_token(f"{tr['artist']} {tr.get('channel', '')}").split())

        def repeats(other) -> bool:
            other_sig = signature(other["title"])
            if tr["id"] == other["id"]:
                return True
            if not sig or not other_sig:
                return False
            if sig == other_sig and same_artist(tr["artist"], other["artist"]):
                return True
            # Another channel writing the song and the artist in its title
            who = set(_norm_token(other["artist"]).split()[:2])
            return bool(who) and who <= title_words and set(other_sig.split()) <= everything

        if not any(repeats(k) for k in kept):
            kept.append(tr)
            out.append(tr)
    return out


def fetch_square_cover_url(title: str, artist: str = "", fallback_url: str = "") -> str:
    """Square album art from iTunes / Deezer, only when song AND artist match; otherwise the fallback."""
    cache_key = f"{(artist or '').lower()}::{(title or '').lower()}"
    if cache_key in _artwork_cache:
        return _artwork_cache[cache_key] or fallback_url

    pairs = title_artist_pairs(title, artist)
    if not pairs:
        return fallback_url

    def matches(found_title: str, found_artist: str) -> bool:
        return any(same_title(found_title, t) and same_artist(found_artist, a) for t, a in pairs)

    def search(url: str) -> dict:
        req = urllib.request.Request(url, headers={"User-Agent": "Moozify/3.9"})
        with urllib.request.urlopen(req, timeout=3.5) as resp:
            return json.loads(resp.read().decode("utf-8"))

    song, who = pairs[1] if len(pairs) > 1 else pairs[0]
    query = f"{who} {_base_title(song)}"
    reached = False

    try:
        params = urllib.parse.urlencode({"term": query, "media": "music", "entity": "song", "limit": 10})
        for item in search(f"https://itunes.apple.com/search?{params}").get("results") or []:
            art = item.get("artworkUrl100") or ""
            if art and matches(item.get("trackName", ""), item.get("artistName", "")):
                _artwork_cache[cache_key] = re.sub(r"\d+x\d+bb\.", "600x600bb.", art)
                return _artwork_cache[cache_key]
        reached = True
    except Exception:
        pass

    try:
        params = urllib.parse.urlencode({"q": query, "limit": 10})
        for item in search(f"https://api.deezer.com/search?{params}").get("data") or []:
            cover = (item.get("album") or {}).get("cover_big") or ""
            if cover and matches(item.get("title", ""), (item.get("artist") or {}).get("name", "")):
                _artwork_cache[cache_key] = cover
                return cover
        reached = True
    except Exception:
        pass

    if reached:
        _artwork_cache[cache_key] = ""
    return fallback_url


def enrich_tracks_with_square_covers(tracks: list[dict], max_workers: int = 8) -> list[dict]:
    if not tracks:
        return tracks

    def _enrich(tr: dict) -> dict:
        fb = tr.get("thumbnail") or ""
        sq = fetch_square_cover_url(tr.get("title", ""), tr.get("artist", ""), fb)
        if sq:
            tr["thumbnail"] = sq
        return tr

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        list(pool.map(_enrich, tracks))
    return tracks


def _fetch_public_text(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
    with urllib.request.urlopen(req, timeout=12) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def fetch_deezer_playlist(playlist_id: str) -> tuple[str, list[dict]]:
    info = json.loads(_fetch_public_text(f"https://api.deezer.com/playlist/{playlist_id}"))
    if info.get("error"):
        return "", []
    tracks = []
    url = f"https://api.deezer.com/playlist/{playlist_id}/tracks?limit=100"
    while url and url.startswith("https://api.deezer.com/") and len(tracks) < 2000:
        page = json.loads(_fetch_public_text(url))
        for item in page.get("data", []):
            if item.get("title"):
                tracks.append({
                    "title": item["title"],
                    "artist": (item.get("artist") or {}).get("name", ""),
                    "cover": (item.get("album") or {}).get("cover_big", ""),
                    "matched": None,
                })
        url = page.get("next")
    return info.get("title") or "Playlist de Deezer", tracks


def parse_m3u(raw: str) -> list[dict]:
    tracks = []
    for line in raw.splitlines():
        if not line.startswith("#EXTINF:") or "," not in line:
            continue
        label = line.split(",", 1)[1].strip()
        artist, title = label.split(" - ", 1) if " - " in label else ("", label)
        if title.strip():
            tracks.append({"title": title.strip(), "artist": artist.strip(), "matched": None})
    return tracks


# The user's icon in the three blues they can choose from
ICON_SUFFIXES = {"indigo": "", "celeste": "-celeste", "lila": "-lila"}


def brand_icon(ext: str) -> str:
    return f"icon{ICON_SUFFIXES.get(read_branding().get('icon_color'), '')}.{ext}"


def read_branding() -> dict:
    default_b = {
        "logo_mode": "moozify",
        "app_name": "Moozify",
        "icon_file": "icon.ico",
        "icon_color": "indigo",
        "theme_color": "#160099",
        "bg_color": "#06050e",
        "rev": 1,
    }
    if os.path.exists(BRANDING_PATH):
        try:
            with open(BRANDING_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
                default_b.update(data)
        except Exception:
            pass
    return default_b


def write_branding(data: dict):
    try:
        with open(BRANDING_PATH, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


def get_active_port() -> int:
    p = os.environ.get("MOOZIFY_ACTIVE_PORT", "").strip()
    if p.isdigit():
        return int(p)
    return DEFAULT_MOOZIFY_PORT


def read_version_info() -> dict:
    for d in (APP_DIR, BASE_DIR):
        vp = os.path.join(d, "version.json")
        if os.path.exists(vp):
            try:
                with open(vp, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
    return {"version": "3.9.6", "build": 396, "released": "2026-12-06", "default_port": DEFAULT_MOOZIFY_PORT}


def get_local_lan_ips() -> list[str]:
    ips = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        if ip and not ip.startswith("127."):
            ips.add(ip)
    except Exception:
        pass

    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith("127."):
                ips.add(ip)
    except Exception:
        pass
    return sorted(ips)


def load_offline_index() -> list[dict]:
    if not os.path.exists(OFFLINE_DB_PATH):
        return []
    try:
        with open(OFFLINE_DB_PATH, "r", encoding="utf-8") as f:
            items = json.load(f)
        valid = []
        for it in items:
            fpath = os.path.join(DOWNLOAD_DIR, it.get("filename", ""))
            if os.path.exists(fpath):
                valid.append(it)
        if len(valid) != len(items):
            save_offline_index(valid)
        return valid
    except Exception:
        return []


def save_offline_index(items: list[dict]):
    with open(OFFLINE_DB_PATH, "w", encoding="utf-8") as f:
        json.dump(items, f, ensure_ascii=False, indent=2)


def is_unwanted_derivative(title: str, raw_query: str) -> bool:
    t_low = title.lower()
    q_low = raw_query.lower()
    for kw in DERIVATIVE_KEYWORDS:
        if kw in t_low and kw not in q_low:
            return True
    return False


def _clean_music_fragment(text: str) -> str:
    t = re.sub(
        r"\s*[\(\[\{](official|video|audio|lyrics|letra|hd|4k|visualizer|remastered|music video|topic|video oficial|audio oficial|lyric video|con letra|amv|sub\s*español|sub\s*esp|sesiones|slowed|reverb|sped\s*up).*?[\)\]\}]",
        "",
        text or "",
        flags=re.IGNORECASE,
    ).strip()
    t = re.sub(r"\s*(//|\|)\s*(letra|lyrics|amv|audio|video|sub\s*español|oficial).*$", "", t, flags=re.IGNORECASE).strip()
    t = re.sub(r"\s*(ft\.|feat\.|featuring)\s+.*$", "", t, flags=re.IGNORECASE).strip()
    t = re.sub(r"[\U00010000-\U0010ffff\u2600-\u27bf]+", "", t).strip()
    return t


def _norm_token(s: str) -> str:
    s = unicodedata.normalize("NFC", s or "").lower()
    for a, b in (("á", "a"), ("é", "e"), ("í", "i"), ("ó", "o"), ("ú", "u"), ("ü", "u"), ("ñ", "n")):
        s = s.replace(a, b)
    s = re.sub(r"\b(el|la|los|las|the)\b", " ", s)
    return re.sub(r"[\W_]+", " ", s).strip()


def normalize_song_key(title: str, fallback_artist: str = "", raw_query: str = "", is_topic: bool = False, known_artists: frozenset = frozenset()) -> tuple[str, str, str]:
    """Returns (dedup_key, clean_song_title, clean_artist_name)."""
    t = _clean_music_fragment(title)
    art = (fallback_artist or "").replace(" - Topic", "").strip()

    parts = [p.strip() for p in re.split(r"\s*(?:\||//|\s-\s|\s–\s|\s—\s)\s*", t) if p.strip()]
    if len(parts) >= 2:
        p0, p1 = _clean_music_fragment(parts[0]), _clean_music_fragment(parts[1])
        if same_artist(p0, art):
            art, t = p0, p1
        elif same_artist(p1, art):
            art, t = p1, p0
        # "Song - Artist": the second half is a channel seen in these same results
        elif _norm_token(p1) in known_artists and _norm_token(p0) not in known_artists:
            art, t = p1, p0
        # "Topic" channels publish the bare song title, so a dash there belongs to the song
        elif not is_topic and re.search(r"\s[-–—]\s", t):  # the usual "Artist - Song"
            art, t = p0, p1

    t = re.sub(r"\s*[\(\[][^\)\]]*$", "", t).strip() or t  # bracket left open by the split

    # Also strip trailing ", pero ..." / meme reuploads of the same song title
    if "," in t and raw_query:
        first_clause = t.split(",", 1)[0].strip()
        if _norm_token(first_clause) == _norm_token(raw_query):
            t = first_clause

    norm_t = _norm_token(t)
    norm_a = _norm_token(art)
    key = f"{norm_t or title.lower()}::{norm_a}"
    return key, (t or title), (art or fallback_artist or "Artista")


def _is_same_song(cand: dict, kept: dict) -> bool:
    title, artist = cand["dedup_key"].split("::", 1)
    kept_title, kept_artist = kept["dedup_key"].split("::", 1)
    if title != kept_title:
        return False
    # Same title: merge only reuploads or the same artist under another channel name
    return cand["reupload"] or artist in kept_artist or kept_artist in artist


def is_youtube_url(url: str) -> bool:
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    return parts.scheme in ("http", "https") and (
        host == "youtu.be" or host == "youtube.com" or host.endswith(".youtube.com")
    )


def check_video_id(video_id: str):
    if not re.fullmatch(r"[A-Za-z0-9_-]{11}", video_id):
        raise HTTPException(status_code=400, detail="ID de video no válido.")


def extract_yt_entries(
    query: str,
    filter_derivatives: bool = True,
    raw_user_q: str = "",
    square_art: bool = True,
    dedup_by_subs: bool = True,
) -> tuple[list[dict], str | None]:
    is_url = query.startswith(("http://", "https://"))
    ydl_opts = {
        **YDL_BASE_OPTS,
        "quiet": True,
        "no_warnings": True,
        "extract_flat": True,
    }
    with get_ytdlp().YoutubeDL(ydl_opts) as ydl:
        info = ydl.extract_info(query, download=False)
        entries = info.get("entries")
        playlist_title = info.get("title") if entries and is_url else None
        if entries is None:
            entries = [info]

        raw_candidates = []
        seen_ids = set()
        norm_q = _norm_token(raw_user_q)
        known_artists = frozenset(
            _norm_token((e.get("uploader") or e.get("channel") or "").replace(" - Topic", ""))
            for e in entries if e
        ) - {""}

        for entry in entries:
            if not entry:
                continue
            vid_id = entry.get("id")
            if not vid_id or len(vid_id) != 11 or vid_id in seen_ids:
                continue
            title = entry.get("title") or "Sin título"
            if title in ("[Deleted video]", "[Private video]"):
                continue
            if filter_derivatives and not is_url and is_unwanted_derivative(title, raw_user_q):
                continue
            duration = entry.get("duration") or 0
            if not is_url and duration and (duration < 45 or duration > 900):
                continue
            seen_ids.add(vid_id)

            raw_channel = (entry.get("uploader") or entry.get("channel") or "Artista").strip()
            is_topic = raw_channel.endswith(" - Topic")
            clean_channel = raw_channel.replace(" - Topic", "").strip()
            subs = int(entry.get("channel_follower_count") or 0)
            views = int(entry.get("view_count") or 0)

            dedup_key, clean_t, clean_a = normalize_song_key(title, clean_channel, raw_user_q, is_topic, known_artists)
            norm_t = _norm_token(clean_t)
            norm_a = _norm_token(clean_a)
            norm_ch = _norm_token(clean_channel)

            # Penalty for obvious unofficial reuploads (emojis, AMV, //, |, @handles, "pero cada")
            penalty = 0
            if re.search(r"(amv|//|\||letra|lyrics|pero cada|sesiones|@)", title, re.IGNORECASE) or raw_channel.startswith("@"):
                penalty = 40_000_000_000

            # Boost when channel matches artist name or is a Topic channel
            artist_match_boost = 35_000_000_000 if (norm_a and norm_ch and (norm_a in norm_ch or norm_ch in norm_a)) else 0
            exact_q_boost = 60_000_000_000 if (norm_q and norm_t == norm_q) else (25_000_000_000 if (norm_q and norm_q in norm_t) else 0)

            score = (
                subs * 1000
                + views
                + (55_000_000_000 if is_topic else 0)
                + artist_match_boost
                + exact_q_boost
                # Every searched word is in this video: it is what the user asked for
                + (100_000_000_000 if norm_q and mentions(raw_user_q, f"{title} {clean_channel}") else 0)
                - penalty
            )

            raw_candidates.append({
                "id": vid_id,
                "title": clean_t if (dedup_by_subs and not is_url) else title,
                "raw_title": title,
                "artist": clean_a,
                "channel": clean_channel,
                "subs": subs,
                "views": views,
                "score": score,
                "dedup_key": dedup_key,
                "reupload": penalty > 0,
                "duration": int(duration),
                "thumbnail": f"https://i.ytimg.com/vi/{vid_id}/hqdefault.jpg",
            })

        if dedup_by_subs and not is_url:
            results = []
            for cand in sorted(raw_candidates, key=lambda x: x["score"], reverse=True):
                if not any(_is_same_song(cand, kept) for kept in results):
                    results.append(cand)
        else:
            results = raw_candidates

        for r in results:
            r.pop("score", None)
            r.pop("dedup_key", None)
            r.pop("raw_title", None)
            r.pop("reupload", None)

        if square_art and results:
            enrich_tracks_with_square_covers(results[:16])
        return results, playlist_title


def resolve_asset_path(filename: str) -> str:
    for d in (APP_DIR, BASE_DIR):
        p = os.path.join(d, filename)
        if os.path.exists(p):
            return p
    return os.path.join(BASE_DIR, filename)


@app.get("/")
def serve_ui():
    return FileResponse(
        resolve_asset_path("index.html"),
        # The service worker only keeps a copy of the real app, never of the PIN page
        headers={"Cache-Control": "no-store, no-cache, must-revalidate", "X-Moozify-App": "1"},
    )


class ProfileRequest(BaseModel):
    id: str = ""
    name: str = ""


def _clean_profile_name(name: str, profiles: list, own_id=None) -> str:
    name = " ".join(name.split())[:30]
    if not name:
        raise HTTPException(status_code=400, detail="Escribe un nombre.")
    if any(p["name"].lower() == name.lower() and p["id"] != own_id for p in profiles):
        raise HTTPException(status_code=409, detail="Ya hay un perfil con ese nombre.")
    return name


@app.get("/api/profiles")
def list_profiles():
    return read_profiles()


@app.post("/api/profiles")
def create_profile(req: ProfileRequest):
    with _profiles_lock:
        profiles = read_profiles()
        if len(profiles) >= 20:
            raise HTTPException(status_code=400, detail="Ya hay 20 perfiles.")
        profile = {"id": secrets.token_hex(4), "name": _clean_profile_name(req.name, profiles)}
        write_profiles(profiles + [profile])
    return profile


@app.post("/api/profiles/rename")
def rename_profile(req: ProfileRequest):
    with _profiles_lock:
        profiles = read_profiles()
        profile = next((p for p in profiles if p["id"] == req.id), None)
        if not profile:
            raise HTTPException(status_code=404, detail="Ese perfil ya no existe.")
        profile["name"] = _clean_profile_name(req.name, profiles, req.id)
        write_profiles(profiles)
    return profile


@app.post("/api/profiles/delete")
def delete_profile(req: ProfileRequest):
    if not req.id:
        raise HTTPException(status_code=400, detail="El perfil original no se puede eliminar.")
    # Its folder stays on disk, in case it was a mistake
    with _profiles_lock:
        write_profiles([p for p in read_profiles() if p["id"] != req.id])
    return {"status": "ok"}


# ---------- Browsing and podcasts ----------

_browse_cache: dict = {}


def _cached(key: str, seconds: int, build):
    saved = _browse_cache.get(key)
    if saved and time.time() - saved[0] < seconds:
        return saved[1]
    value = build()
    if value:
        if len(_browse_cache) >= 300:
            _browse_cache.pop(next(iter(_browse_cache)), None)
        _browse_cache[key] = (time.time(), value)
    return value


def _served(key: str, seconds: int, build, failure: str):
    try:
        value = _cached(key, seconds, build)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"{failure} ({e})")
    if not value:
        raise HTTPException(status_code=502, detail=failure)
    return value


MUSIC_ROWS = [
    ("Éxitos del momento", "éxitos del momento"), ("Música mexicana", "música mexicana"),
    ("Pop latino", "pop latino"), ("Rock en español", "rock en español"), ("Hip-hop en español", "rap en español"),
    ("Cumbia", "cumbia"), ("Para la fiesta", "fiesta"), ("Para relajarte", "chill"),
    ("Para entrenar", "entrenamiento"),
]


def _music_rows() -> dict | None:
    # The genre pages of ytmusicapi break on some genres, so each row is a search for its playlists
    client = _catalog_client()

    def row(entry):
        title, query = entry
        try:
            lists = client.search(query, filter="featured_playlists", limit=12)
        except Exception:
            return None
        items = [{"id": p["browseId"][2:], "title": p.get("title") or "Playlist",
                  "thumbnail": _square(p.get("thumbnails") or []), "description": p.get("author") or "YouTube Music"}
                 for p in lists[:12] if str(p.get("browseId", "")).startswith("VL")]
        return {"title": title, "items": items} if items else None

    with ThreadPoolExecutor(5) as pool:
        rows = [r for r in pool.map(row, MUSIC_ROWS) if r]
    return {"sections": rows} if rows else None


@app.get("/api/browse/music")
def browse_music():
    return _served("music", 12 * 3600, _music_rows, "No pude cargar las listas de música.")


def check_list_id(list_id: str):
    if not re.fullmatch(r"[A-Za-z0-9_-]{10,80}", list_id):
        raise HTTPException(status_code=400, detail="Lista no válida.")


@app.get("/api/browse/playlist")
def browse_playlist(id: str):
    check_list_id(id)

    def build():
        found = _catalog_client().get_playlist(id, limit=100)
        tracks = [t for t in (_catalog_track(i) for i in found.get("tracks") or []) if t]
        return tracks and {"id": id, "title": found.get("title") or "Playlist",
                           "description": found.get("description") or "",
                           "thumbnail": _square(found.get("thumbnails") or []), "tracks": tracks}

    return _served(f"list:{id}", 3600, build, "No pude abrir esa lista.")


def _podcast_matches(query: str, limit: int = 20) -> list[dict]:
    found = _catalog_client().search(query, filter="podcasts", limit=limit)
    return [{"id": i["browseId"][4:], "title": i.get("title") or "Podcast",
             "thumbnail": _square(i.get("thumbnails") or [])}
            for i in found if str(i.get("browseId", "")).startswith("MPSP")][:limit]


def _feed(playlist_id: str) -> dict:
    """Date and description of the newest 15 videos of a list, which the quick listing lacks."""
    import xml.etree.ElementTree as ET

    ns = {"a": "http://www.w3.org/2005/Atom", "yt": "http://www.youtube.com/xml/schemas/2015",
          "m": "http://search.yahoo.com/mrss/"}
    try:
        with urllib.request.urlopen(f"https://www.youtube.com/feeds/videos.xml?playlist_id={playlist_id}", timeout=8) as r:
            root = ET.fromstring(r.read())
    except Exception:
        return {}
    out = {}
    for entry in root.findall("a:entry", ns):
        video = entry.findtext("yt:videoId", "", ns)
        out[video] = {"title": entry.findtext("a:title", "", ns), "date": entry.findtext("a:published", "", ns)[:10],
                      "description": (entry.findtext("m:group/m:description", "", ns) or "")[:300]}
    return out


YT_SPANISH = {"youtube": {"lang": ["es"]}}


def _podcast(playlist_id: str) -> dict | None:
    # ytmusicapi translates episode titles, so the episodes come from yt-dlp
    opts = {**YDL_BASE_OPTS, "quiet": True, "no_warnings": True, "extract_flat": True,
            "playlistend": 400, "extractor_args": YT_SPANISH}

    def extra():
        try:
            return _catalog_client().get_podcast("MPSP" + playlist_id, limit=1)
        except Exception:
            return {}

    with ThreadPoolExecutor(2) as pool:
        feed_job, extra_job = pool.submit(_feed, playlist_id), pool.submit(extra)
        with get_ytdlp().YoutubeDL(opts) as ydl:
            info = ydl.extract_info(f"https://www.youtube.com/playlist?list={playlist_id}", download=False)
        feed, more = feed_job.result(), extra_job.result()

    episodes = []
    for e in info.get("entries") or []:
        if not e or not e.get("duration"):  # private and removed videos have no length
            continue
        known = feed.get(e["id"], {})
        episodes.append({"id": e["id"], "title": e.get("title") or "Episodio", "duration": int(e["duration"]),
                         "views": e.get("view_count") or 0, "date": known.get("date", ""),
                         "description": known.get("description", ""),
                         "thumbnail": f"https://i.ytimg.com/vi/{e['id']}/hqdefault.jpg"})
    if not episodes:
        return None
    # Some shows add new episodes at the end of their list: put the newest first
    dated = [e["date"] for e in episodes[:15] if e["date"]]
    if len(dated) > 2 and sum(a < b for a, b in zip(dated, dated[1:])) > len(dated) * 0.7:
        episodes.reverse()
    author = (more.get("author") or {}).get("name") or info.get("channel") or info.get("uploader") or ""
    return {"id": playlist_id, "title": info.get("title") or more.get("title") or "Podcast", "author": author,
            "description": more.get("description") or info.get("description") or "",
            "thumbnail": _square(more.get("thumbnails") or []) or episodes[0]["thumbnail"],
            "episodes": episodes}


@app.get("/api/podcast")
def podcast_page(id: str):
    check_list_id(id)
    return _served(f"podcast:{id}", 1800, lambda: _podcast(id), "No pude abrir ese podcast.")


@app.get("/api/podcasts/search")
def podcasts_search(q: str):
    q = q.strip()[:100]
    if not q:
        return {"results": []}
    try:
        return {"results": _cached(f"podq:{q.lower()}", 3600, lambda: _podcast_matches(q))}
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"No se pudo buscar. ({e})")


PODCAST_ROWS = [
    ("Para reírte", "podcast comedia mexico"), ("Entrevistas", "podcast entrevistas en español"),
    ("Historias y misterio", "podcast historias de terror"), ("Aprende algo", "podcast psicologia en español"),
    ("Ciencia y tecnología", "podcast ciencia y tecnologia"),
]


def _discover() -> dict | None:
    def row(entry):
        title, query = entry
        try:
            shows = _podcast_matches(query, 10)
        except Exception:
            return None
        return {"title": title, "shows": shows} if shows else None

    with ThreadPoolExecutor(5) as pool:
        rows = [r for r in pool.map(row, PODCAST_ROWS) if r]
    return {"sections": rows} if rows else None


@app.get("/api/podcasts/discover")
def podcasts_discover():
    return _served("discover", 12 * 3600, _discover, "No pude cargar los podcasts.")


@app.get("/api/podcasts/latest")
def podcast_latest(id: str):
    check_list_id(id)

    def build():
        feed = _feed(id)
        if not feed:
            return None
        video, entry = max(feed.items(), key=lambda kv: kv[1]["date"])
        return {"id": video, "title": entry["title"], "date": entry["date"], "description": entry["description"],
                "thumbnail": f"https://i.ytimg.com/vi/{video}/hqdefault.jpg"}

    return _served(f"latest:{id}", 3600, build, "No pude ver el último episodio.")


CAPTION_NAMES = {"es-orig": "Español (original)", "es": "Español", "en": "Inglés", "fr": "Francés", "pt": "Portugués"}


def _episode(video_id: str) -> dict:
    opts = {**YDL_BASE_OPTS, "quiet": True, "no_warnings": True, "extractor_args": YT_SPANISH,
            "format": "bestaudio[ext=m4a]/bestaudio"}
    with get_ytdlp().YoutubeDL(opts) as ydl:
        info = ydl.extract_info(f"https://www.youtube.com/watch?v={video_id}", download=False)

    # Picture without sound, in the format every phone plays
    videos = {}
    for fmt in info.get("formats") or []:
        if (fmt.get("acodec") == "none" and str(fmt.get("vcodec", "")).startswith("avc1")
                and fmt.get("protocol") == "https" and fmt.get("url") and (fmt.get("height") or 0) <= 1080):
            videos.setdefault(fmt["height"], (fmt["url"], dict(fmt.get("http_headers") or {})))

    manual, automatic = info.get("subtitles") or {}, info.get("automatic_captions") or {}
    original = "es-orig" in automatic
    captions = {}
    for code, name in CAPTION_NAMES.items():
        if code == "es" and original and "es" not in manual:
            continue
        tracks = manual.get(code) or automatic.get(code)
        url = next((t["url"] for t in tracks or [] if t.get("ext") == "json3"), "")
        if url:
            auto = code not in manual and code != "es-orig"
            captions[code] = (name + (" (automático)" if auto else ""), url)

    day = info.get("upload_date") or ""
    return {
        "public": {
            "id": video_id,
            "date": f"{day[:4]}-{day[4:6]}-{day[6:]}" if len(day) == 8 else "",
            "description": info.get("description") or "",
            "duration": info.get("duration") or 0,
            "views": info.get("view_count") or 0,
            "channel": info.get("channel") or info.get("uploader") or "",
            "chapters": [{"start": int(c.get("start_time") or 0), "title": c.get("title") or ""}
                         for c in info.get("chapters") or []],
            "captions": [{"code": code, "name": name} for code, (name, _) in captions.items()],
            "heights": sorted(videos),
        },
        "videos": videos,
        "captions": {code: url for code, (_, url) in captions.items()},
        "headers": dict(info.get("http_headers") or {}),
    }


def _episode_data(video_id: str) -> dict:
    check_video_id(video_id)
    return _served(f"episode:{video_id}", 3 * 3600, lambda: _episode(video_id), "No pude abrir ese episodio.")


@app.get("/api/episode")
def episode_info(id: str):
    return _episode_data(id)["public"]


@app.get("/api/video/{video_id}")
def relay_video(video_id: str, request: Request, h: int = 360):
    data = _episode_data(video_id)
    videos = data["videos"]
    if not videos:
        raise HTTPException(status_code=404, detail="Este episodio no tiene video.")
    height = max((x for x in videos if x <= h), default=min(videos))
    url, headers = videos[height]
    return _relay(url, headers, request, "video/mp4", lambda: _browse_cache.pop(f"episode:{video_id}", None))


def _caption_lines(events: list) -> list[dict]:
    """YouTube cuts speech into scraps: join them into short sentences."""
    lines, text, start, last = [], "", 0.0, 0.0
    for event in events:
        words = "".join(s.get("utf8", "") for s in event.get("segs") or []).replace("\n", " ").strip()
        if not words:
            continue
        at = (event.get("tStartMs") or 0) / 1000
        if text and (at - last > 2.5 or len(text) > 60 or re.search(r'[.?!…]["»]?$', text)):
            lines.append({"time": start, "text": text})
            text = ""
        if not text:
            start = at
        text, last = f"{text} {words}".strip(), at
    if text:
        lines.append({"time": start, "text": text})
    return lines


@app.get("/api/episode/captions")
def episode_captions(id: str, lang: str = "es-orig"):
    data = _episode_data(id)
    url = data["captions"].get(lang)
    if not url:
        raise HTTPException(status_code=404, detail="Este episodio no tiene esos subtítulos.")

    def build():
        with urllib.request.urlopen(urllib.request.Request(url, headers=data["headers"]), timeout=15) as r:
            return _caption_lines(json.load(r).get("events") or [])

    return {"lines": _served(f"captions:{id}:{lang}", 6 * 3600, build,
                             "YouTube no dio los subtítulos ahora. Prueba en un rato.")}


@app.get("/api/episode/comments")
def episode_comments(id: str):
    check_video_id(id)

    def build():
        opts = {**YDL_BASE_OPTS, "quiet": True, "no_warnings": True, "getcomments": True,
                "format": "bestaudio[ext=m4a]/bestaudio",
                "extractor_args": {"youtube": {"lang": ["es"], "max_comments": ["20", "20", "0", "0"],
                                               "comment_sort": ["top"]}}}
        with get_ytdlp().YoutubeDL(opts) as ydl:
            info = ydl.extract_info(f"https://www.youtube.com/watch?v={id}", download=False)
        found = [{"author": c.get("author") or "", "text": c.get("text") or "", "likes": c.get("like_count") or 0,
                  "when": c.get("_time_text") or ""} for c in info.get("comments") or [] if c.get("text")]
        return {"count": info.get("comment_count") or len(found), "comments": found}

    return _served(f"comments:{id}", 1800, build, "No pude cargar los comentarios.")


@app.get("/api/library")
def get_library_db(profile: str = ""):
    return read_library_db(profile)


@app.post("/api/library")
def save_library_db(req: LibrarySyncRequest, profile: str = ""):
    playlists = req.playlists if req.playlists else [
        {"id": "pl_default", "name": "Selección Principal", "desc": "", "coverUrl": "", "tracks": []}
    ]
    data = {
        "liked": req.liked,
        "playlists": playlists,
    }
    before = read_library_db(profile)
    for key in LIBRARY_EXTRAS:
        value = getattr(req, key)
        data[key] = before.get(key, []) if value is None else value
    write_library_db(data, profile)
    return {"status": "ok", "playlists_count": len(playlists), "liked_count": len(req.liked)}


@app.get("/api/playback")
def get_playback_state(profile: str = ""):
    return read_playback_state(profile)


@app.post("/api/playback")
def save_playback_state(req: PlaybackStateRequest, profile: str = ""):
    data = req.model_dump()
    write_playback_state(data, profile)
    return {"status": "ok"}


@app.get("/api/artwork")
def get_square_artwork(title: str, artist: str = "", fallback: str = ""):
    url = fetch_square_cover_url(title, artist, fallback)
    return {"url": url}


def _is_public_http_url(url: str) -> bool:
    try:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return False
        infos = socket.getaddrinfo(parts.hostname, parts.port or 443)
        return all(ipaddress.ip_address(i[4][0].split("%")[0]).is_global for i in infos)
    except Exception:
        return False


class _PublicRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not _is_public_http_url(newurl):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


@app.get("/api/artwork/proxy")
def proxy_square_artwork(url: str = "", title: str = "", artist: str = ""):
    """Serves 1:1 cover image directly over HTTP same-origin so Windows SMTC / MediaSession displays artwork reliably."""
    target = url.strip()
    if not target or "ytimg.com" in target:
        sq = fetch_square_cover_url(title, artist, target)
        if sq:
            target = sq
    fallback = FileResponse(resolve_asset_path(brand_icon("png")), media_type="image/png")
    if not _is_public_http_url(target):
        return fallback
    try:
        req = urllib.request.Request(target, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.build_opener(_PublicRedirects).open(req, timeout=6) as resp:
            ctype = resp.headers.get("Content-Type", "")
            raw = resp.read(8 * 1024 * 1024)
        if not ctype.startswith("image/") or "svg" in ctype:
            return fallback
        return Response(content=raw, media_type=ctype, headers={"Cache-Control": "public, max-age=86400"})
    except Exception:
        return fallback


# ---------- Windows identity ----------
# The window is drawn by Edge or Chrome. Without this, Windows calls it "unknown app" in the
# media controls, Phone Link calls it "Edge" and pinning it pins the browser.

def windows_app_id(browser_exe: str) -> str:
    """The id the browser gives to our app window (profile folder ".app_profile")."""
    prefix = "MSEdge" if "msedge" in os.path.basename(browser_exe).lower() else "Chrome"
    return f"{prefix}.127.0.0.1_/..appprofile.Default"


def find_app_browser() -> str:
    for path in (
        r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe",
        r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe",
        r"%ProgramFiles%\Google\Chrome\Application\chrome.exe",
        r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe",
        r"%LocalAppData%\Google\Chrome\Application\chrome.exe",
    ):
        full = os.path.expandvars(path)
        if os.path.exists(full):
            return full
    return ""


def _windows_folder(csidl: int) -> str:
    import ctypes
    buf = ctypes.create_unicode_buffer(520)
    ctypes.windll.shell32.SHGetFolderPathW(None, csidl, None, 0, buf)
    return buf.value


def write_windows_shortcut(lnk_path, target, args, workdir, icon, description, app_id=""):
    """Writes a .lnk through the shell COM interfaces, which also lets it carry an app id."""
    import ctypes
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("raw", ctypes.c_ubyte * 16)]

        def __init__(self, text):
            super().__init__()
            self.raw[:] = uuid.UUID(text).bytes_le

    class PROPERTYKEY(ctypes.Structure):
        _fields_ = [("fmtid", GUID), ("pid", wintypes.DWORD)]

    class PROPVARIANT(ctypes.Structure):
        _fields_ = [("vt", ctypes.c_ushort), ("r1", ctypes.c_ushort), ("r2", ctypes.c_ushort),
                    ("r3", ctypes.c_ushort), ("value", ctypes.c_wchar_p), ("extra", ctypes.c_void_p)]

    def call(obj, index, *params):
        table = ctypes.cast(obj, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p)))[0]
        types = [ctypes.c_void_p] + [t for t, _ in params]
        method = ctypes.WINFUNCTYPE(ctypes.HRESULT, *types)(table[index])
        method(obj, *[v for _, v in params])

    def query(obj, iid):
        out = ctypes.c_void_p()
        call(obj, 0, (ctypes.c_void_p, ctypes.byref(GUID(iid))), (ctypes.c_void_p, ctypes.byref(out)))
        return out

    ole = ctypes.windll.ole32
    ole.CoInitialize(None)
    try:
        link = ctypes.c_void_p()
        hr = ole.CoCreateInstance(
            ctypes.byref(GUID("00021401-0000-0000-C000-000000000046")), None, 1,
            ctypes.byref(GUID("000214F9-0000-0000-C000-000000000046")), ctypes.byref(link))
        if hr:
            raise OSError(f"CoCreateInstance {hr:#x}")
        text = ctypes.c_wchar_p
        call(link, 20, (text, target))
        call(link, 11, (text, args))
        call(link, 9, (text, workdir))
        call(link, 17, (text, icon), (ctypes.c_int, 0))
        call(link, 7, (text, description))
        if app_id:
            store = query(link, "886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99")
            key = PROPERTYKEY(GUID("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"), 5)
            value = PROPVARIANT(vt=31, value=app_id)
            call(store, 6, (ctypes.c_void_p, ctypes.byref(key)), (ctypes.c_void_p, ctypes.byref(value)))
            call(store, 7)
            call(store, 2)
        saved = query(link, "0000010B-0000-0000-C000-000000000046")
        call(saved, 6, (text, lnk_path), (wintypes.BOOL, True))
        call(saved, 2)
        call(link, 2)
    finally:
        ole.CoUninitialize()


def _shortcut_command() -> tuple[str, str]:
    if IS_FROZEN:
        return sys.executable, ""
    py_exe = sys.executable
    if py_exe.lower().endswith("python.exe"):
        cand = py_exe[:-10] + "pythonw.exe"
        if os.path.exists(cand):
            py_exe = cand
    return py_exe, f'"{os.path.abspath(os.path.join(APP_DIR, "Moozify.pyw"))}"'


def _stable_asset(name: str) -> str:
    path = os.path.abspath(resolve_asset_path(name))
    if IS_FROZEN and path.startswith(os.path.abspath(BASE_DIR)):
        # The bundled files live in a temp folder that disappears on exit
        kept = os.path.join(APP_DIR, "shortcut" + os.path.splitext(path)[1])
        shutil.copy2(path, kept)
        return kept
    return path


def register_windows_identity(browser_exe: str):
    """Start menu entry and display name for the app window, so Windows shows it as Moozify."""
    if os.name != "nt" or not browser_exe:
        return
    import winreg

    app_id = windows_app_id(browser_exe)
    target, args = _shortcut_command()
    programs = _windows_folder(0x02)
    write_windows_shortcut(os.path.join(programs, "Moozify.lnk"), target, args, os.path.abspath(APP_DIR),
                           _stable_asset(brand_icon("ico")), "Moozify", app_id)
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, "Software\\Classes\\AppUserModelId\\" + app_id) as key:
        winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, "Moozify")
        winreg.SetValueEx(key, "IconUri", 0, winreg.REG_SZ, _stable_asset(brand_icon("png")))


@app.post("/api/system/shortcut")
def create_windows_shortcut():
    """Creates a clean Windows Desktop shortcut launching signed pythonw.exe directly (no Smart App Control block)."""
    if os.name != "nt":
        raise HTTPException(status_code=400, detail="Disponible solo en Windows.")
    try:
        b = read_branding()
        app_name = re.sub(r'[\\/:*?"<>|\r\n]', "", b.get("app_name") or "").strip() or "Moozify"
        target, args = _shortcut_command()
        desktop_dir = _windows_folder(0x10)  # follows a Desktop moved into OneDrive
        if not os.path.isdir(desktop_dir):
            desktop_dir = APP_DIR
        lnk_path = os.path.join(desktop_dir, f"{app_name}.lnk")
        browser = find_app_browser()
        write_windows_shortcut(
            lnk_path, target, args, os.path.abspath(APP_DIR),
            _stable_asset(brand_icon("ico") if b.get("icon_file") in (None, "", "icon.ico") else b["icon_file"]),
            app_name, windows_app_id(browser) if browser and app_name == "Moozify" else "")
        register_windows_identity(browser)
        return {"status": "ok", "path": lnk_path, "target": target}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/logo.svg")
def serve_logo():
    return FileResponse(resolve_asset_path("logo.svg"), media_type="image/svg+xml")


@app.get("/icon.png")
def serve_icon():
    return FileResponse(resolve_asset_path(brand_icon("png")), media_type="image/png",
                        headers={"Cache-Control": "no-cache"})


@app.get("/icon-color/{name}.png")
def serve_icon_color(name: str):
    if name not in ICON_SUFFIXES:
        raise HTTPException(status_code=404, detail="No existe ese color.")
    return FileResponse(resolve_asset_path(f"icon{ICON_SUFFIXES[name]}.png"), media_type="image/png")


@app.get("/icon.ico")
def serve_icon_ico():
    return FileResponse(resolve_asset_path(brand_icon("ico")), media_type="image/x-icon",
                        headers={"Cache-Control": "no-cache"})


@app.get("/custom-logo.png")
def serve_custom_logo_png():
    custom_png = os.path.join(APP_DIR, "custom-logo.png")
    path = custom_png if os.path.exists(custom_png) else resolve_asset_path("icon.png")
    return FileResponse(path, media_type="image/png", headers={"Cache-Control": "no-store"})


@app.get("/custom-logo.ico")
def serve_custom_logo_ico():
    custom_ico = os.path.join(APP_DIR, "custom-logo.ico")
    path = custom_ico if os.path.exists(custom_ico) else resolve_asset_path("icon.ico")
    return FileResponse(path, media_type="image/x-icon", headers={"Cache-Control": "no-store"})


@app.get("/manifest.json")
def serve_manifest():
    b = read_branding()
    rev = b.get("rev", 1)
    custom_png = os.path.join(APP_DIR, "custom-logo.png")

    if b.get("logo_mode") == "custom" and os.path.exists(custom_png):
        icon_src = f"/custom-logo.png?v={rev}"
        app_title = b.get("app_name") or "Moozify"
        bg_c = b.get("bg_color") or "#06050e"
        th_c = b.get("theme_color") or "#160099"
    else:
        icon_src = f"/icon.png?v={rev}"
        app_title = b.get("app_name") or "Moozify"
        bg_c = b.get("bg_color") or "#06050e"
        th_c = b.get("theme_color") or "#160099"

    return JSONResponse(
        content={
            "name": app_title,
            "short_name": app_title,
            "start_url": "/",
            "display": "standalone",
            "background_color": bg_c,
            "theme_color": th_c,
            "orientation": "any",
            "icons": [
                {
                    "src": icon_src,
                    "sizes": "192x192",
                    "type": "image/png",
                    "purpose": "any",
                },
                {
                    "src": icon_src,
                    "sizes": "512x512",
                    "type": "image/png",
                    "purpose": "any",
                },
                {
                    "src": icon_src,
                    "sizes": "512x512",
                    "type": "image/png",
                    "purpose": "maskable",
                },
            ],
        },
        media_type="application/manifest+json",
        headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
    )


@app.get("/sw.js")
def serve_sw():
    return FileResponse(
        resolve_asset_path("sw.js"),
        media_type="application/javascript",
        headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
    )


@app.get("/api/system/branding")
def get_system_branding():
    b = read_branding()
    b["has_custom_logo"] = os.path.exists(os.path.join(APP_DIR, "custom-logo.png"))
    return b


@app.post("/api/system/branding")
def set_system_branding(req: BrandingRequest):
    rev = int(time.time())
    mode = "custom" if req.logo_mode == "custom" else "moozify"
    custom_ico = os.path.join(APP_DIR, "custom-logo.ico")
    if mode == "custom" and os.path.exists(custom_ico):
        ico_file = "custom-logo.ico"
    else:
        ico_file = "icon.ico"

    color = req.icon_color if req.icon_color in ICON_SUFFIXES else "indigo"
    color_changed = color != read_branding().get("icon_color")
    data = {
        "icon_color": color,
        "logo_mode": mode,
        "app_name": req.app_name.strip() or "Moozify",
        "icon_file": ico_file,
        "theme_color": req.theme_color or "#160099",
        "bg_color": req.bg_color or "#06050e",
        "rev": rev,
    }
    write_branding(data)
    if color_changed and os.name == "nt":
        # Start menu and media controls follow the chosen colour
        try:
            register_windows_identity(find_app_browser())
        except Exception:
            pass
    if callable(DESKTOP_BRANDING_HOOK):
        try:
            DESKTOP_BRANDING_HOOK(data)
        except Exception:
            pass
    data["has_custom_logo"] = os.path.exists(os.path.join(APP_DIR, "custom-logo.png"))
    return data


@app.post("/api/system/logo")
def upload_system_logo(req: CustomLogoUploadRequest):
    raw = req.data_url.strip()
    if "," in raw:
        raw = raw.split(",", 1)[1]
    try:
        png_bytes = base64.b64decode(raw)
    except Exception:
        raise HTTPException(status_code=400, detail="Imagen base64 no válida.")

    custom_png_path = os.path.join(APP_DIR, "custom-logo.png")
    custom_ico_path = os.path.join(APP_DIR, "custom-logo.ico")
    with open(custom_png_path, "wb") as f:
        f.write(png_bytes)
    build_ico_from_png_bytes(png_bytes, custom_ico_path)

    cur = read_branding()
    rev = int(time.time())
    cur.update({
        "logo_mode": "custom",
        "icon_file": "custom-logo.ico",
        "rev": rev,
    })
    write_branding(cur)
    if callable(DESKTOP_BRANDING_HOOK):
        try:
            DESKTOP_BRANDING_HOOK(cur)
        except Exception:
            pass
    cur["has_custom_logo"] = True
    return cur


class PairRequest(BaseModel):
    pin: str


@app.post("/api/pair")
def pair_device(req: PairRequest, request: Request):
    result = check_pin(request.client.host if request.client else "", req.pin.strip())
    if result == "locked":
        raise HTTPException(status_code=429, detail="Demasiados intentos. Espera 5 minutos.")
    if result != "ok":
        raise HTTPException(status_code=401, detail="PIN incorrecto.")
    response = JSONResponse({"status": "ok"})
    response.set_cookie("moozify_pair", get_lan_access()["token"], max_age=31536000, httponly=True, samesite="strict")
    return response


def _pin_info(renew: bool = False) -> dict:
    port = get_active_port()
    return {"pin": get_lan_access(renew)["pin"], "urls": [f"http://{ip}:{port}" for ip in get_local_lan_ips()]}


@app.get("/api/system/pin")
def get_pairing_pin():
    return _pin_info()


@app.post("/api/system/pin")
def renew_pairing_pin():
    return _pin_info(renew=True)


@app.get("/api/system/ping")
def system_ping():
    return {"ok": True}


@app.post("/api/connect/heartbeat")
def connect_heartbeat(req: DevicePresenceRequest):
    now = time.time()
    existing = _remote_devices.get(req.device_id) or {}
    commands = existing.get("pending_commands", [])
    _remote_devices[req.device_id] = {
        "device_id": req.device_id,
        "device_name": req.device_name,
        "profile": req.profile,
        "platform": req.platform,
        "user_email": req.user_email,
        "is_playing": req.is_playing,
        "track": req.track,
        "current_time": req.current_time,
        "queue": req.queue[:150],
        "queue_index": req.queue_index,
        "up_next": req.up_next[:60],
        "active_since": req.active_since,
        "shuffle": req.shuffle,
        "repeat_mode": req.repeat_mode,
        "source": req.source,
        "duration": req.duration,
        "next_id": req.next_id,
        "last_seen": now,
        "pending_commands": [],
    }
    active = [
        {**{k: v for k, v in d.items() if k != "pending_commands"}, "age": now - d["last_seen"]}
        for d in _remote_devices.values()
        if (now - d.get("last_seen", 0)) < 25.0 and d.get("profile", "") == req.profile
    ]
    return {"devices": active, "commands": commands}


@app.post("/api/connect/transfer")
def connect_transfer_playback(req: DeviceTransferCommand):
    target = _remote_devices.get(req.target_device_id)
    if not target:
        raise HTTPException(status_code=404, detail="Dispositivo no encontrado o desconectado.")
    command = req.model_dump(exclude={"target_device_id"})
    command["queue"] = command["queue"][:300]
    command["user_queue"] = command["user_queue"][:60]
    target.setdefault("pending_commands", []).append(command)
    del target["pending_commands"][:-20]
    return {"status": "ok"}


# ---------- YouTube Music song catalog ----------
# Audio, title, artist and cover of a catalog song come from the same record, so they cannot
# get mixed up. When the library is missing or fails, the video search below is used instead.
_catalog = None
_catalog_lock = threading.Lock()


def _catalog_client():
    global _catalog
    with _catalog_lock:
        if _catalog is None:
            import functools
            import ssl

            import requests
            from requests.adapters import HTTPAdapter
            from ytmusicapi import YTMusic

            class SystemCerts(HTTPAdapter):
                """Trusts the certificates of the system too (antivirus that inspect HTTPS)."""

                def init_poolmanager(self, *args, **kwargs):
                    kwargs["ssl_context"] = ssl.create_default_context()
                    return super().init_poolmanager(*args, **kwargs)

            session = requests.Session()
            session.mount("https://", SystemCerts())
            session.request = functools.partial(session.request, timeout=7)
            _catalog = YTMusic(requests_session=session)
        return _catalog


def _catalog_track(item: dict) -> dict | None:
    artists = ", ".join(a["name"] for a in item.get("artists") or [] if a.get("name"))
    thumbs = item.get("thumbnails") or item.get("thumbnail") or []
    if not (item.get("videoId") and item.get("title") and artists and thumbs):
        return None
    duration = item.get("duration_seconds") or 0
    if not duration and item.get("length"):
        for part in str(item["length"]).split(":"):
            duration = duration * 60 + int(part or 0)
    return {
        "id": item["videoId"],
        "title": item["title"],
        "artist": artists,
        "channel": artists,
        "subs": 0,
        "views": 0,
        "duration": duration,
        "thumbnail": re.sub(r"=w\d+-h\d+", "=w544-h544", thumbs[-1]["url"]),
        "album": (item.get("album") or {}).get("name") or "",
    }


def catalog_songs(query: str, limit: int = 20) -> list[dict]:
    try:
        found = _catalog_client().search(query, filter="songs", limit=limit)
    except Exception:
        return []
    songs = (_catalog_track(item) for item in found[:limit])
    return [s for s in songs if s and not is_unwanted_derivative(s["title"], query)]


def catalog_radio(video_id: str) -> list[dict]:
    """Songs YouTube Music would play after this one."""
    try:
        found = _catalog_client().get_watch_playlist(videoId=video_id, radio=True, limit=25)["tracks"]
    except Exception:
        return []
    return [s for s in (_catalog_track(item) for item in found) if s]


def catalog_find(title: str, artist: str) -> dict | None:
    """The catalog song that is this title by this artist, in the same kind of version."""
    title = re.sub(r"\s+-\s+[^-]*\b(remaster(ed)?|mono|stereo|radio edit|single version)\b.*$", "",
                   title or "", flags=re.IGNORECASE).strip()
    main_artist = re.split(r",|;|&", artist or "")[0].strip()
    if not title or not main_artist:
        return None

    def versions(text: str) -> set:
        return {w.lower() for w in re.findall(VERSION_WORDS, text, re.IGNORECASE)}

    for song in catalog_songs(f"{main_artist} {title}", 10):
        if (same_title(song["title"], title) and versions(song["title"]) == versions(title)
                and (same_artist(song["artist"], main_artist) or mentions(main_artist, song["artist"]))):
            return song
    return None


_album_cache: dict = {}


def _square(thumbs: list) -> str:
    return re.sub(r"=w\d+-h\d+", "=w544-h544", thumbs[-1]["url"]) if thumbs else ""


@app.get("/api/album")
def album_page(video_id: str = "", title: str = "", artist: str = "", album_id: str = ""):
    """The album a song belongs to, with other releases of its artist."""
    try:
        client = _catalog_client()
        if not album_id:
            def album_of(song_id: str):
                entry = client.get_watch_playlist(videoId=song_id, limit=2)["tracks"][0]
                return (entry.get("album") or {}).get("id")

            check_video_id(video_id)
            album_id = album_of(video_id)
            if not album_id:
                song = catalog_find(title, artist)
                album_id = song and album_of(song["id"])
        if not album_id or not re.fullmatch(r"[\w-]{5,80}", album_id):
            raise HTTPException(status_code=404, detail="No encontré el álbum de esta canción.")
        if album_id in _album_cache:
            return _album_cache[album_id]

        data = client.get_album(album_id)
        thumbs = data.get("thumbnails") or []
        tracks = [t for t in (_catalog_track({**item, "thumbnails": thumbs, "album": {"name": data["title"]}})
                              for item in data.get("tracks") or []) if t]
        main = (data.get("artists") or [{}])[0]
        info = {"name": main.get("name") or (tracks[0]["artist"] if tracks else ""), "picture": ""}
        more = []
        if main.get("id"):
            try:
                profile = client.get_artist(main["id"])
                info["picture"] = (profile.get("thumbnails") or [{}])[0].get("url", "")
                for section, kind in (("singles", "Sencillo"), ("albums", "Álbum")):
                    for item in (profile.get(section) or {}).get("results", [])[:4]:
                        if item.get("browseId") != album_id:
                            more.append({"id": item.get("browseId"), "title": item.get("title"),
                                         "year": item.get("year") or "", "kind": item.get("type") or kind,
                                         "thumbnail": _square(item.get("thumbnails") or [])})
            except Exception:
                pass
        kinds = {"Album": "Álbum", "Single": "Sencillo"}
        result = {
            "id": album_id, "title": data["title"], "year": data.get("year") or "",
            "kind": kinds.get(data.get("type"), data.get("type") or "Álbum"),
            "thumbnail": _square(thumbs), "artist": info, "tracks": tracks,
            "more": [m for m in more if m["id"] and m["thumbnail"]],
        }
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=502, detail="No se pudo consultar el álbum.")
    if len(_album_cache) >= 60:
        _album_cache.pop(next(iter(_album_cache)))
    _album_cache[album_id] = result
    return result


_artist_cache: dict = {}


def _count(text: str) -> float:
    """"9.15M" -> 9150000."""
    found = re.match(r"\s*([\d.,]+)\s*([KMB]?)", text or "")
    if not found:
        return 0
    return float(found[1].replace(",", "")) * {"": 1, "K": 1e3, "M": 1e6, "B": 1e9}[found[2]]


@app.get("/api/artist")
def artist_page(name: str = "", artist_id: str = ""):
    """An artist as YouTube Music shows it: listeners, popular songs and releases."""
    try:
        client = _catalog_client()
        if not artist_id:
            found = client.search(name.strip()[:120], filter="artists", limit=5)
            wanted = name.strip().casefold()
            pick = next((a for a in found if (a.get("artist") or "").casefold() == wanted), found[0] if found else None)
            artist_id = pick and pick.get("browseId")
        if not artist_id or not re.fullmatch(r"[\w-]{5,80}", artist_id):
            raise HTTPException(status_code=404, detail="No encontré a este artista.")
        saved = _artist_cache.get(artist_id)
        if saved and time.time() - saved[0] < 6 * 3600:
            return saved[1]

        data = client.get_artist(artist_id)
        thumbs = data.get("thumbnails") or []
        top = data.get("songs") or {}
        items = []
        if top.get("browseId"):
            try:
                items = client.get_playlist(top["browseId"], limit=20).get("tracks") or []
            except Exception:
                pass
        songs = [t for t in (_catalog_track(item) for item in (items or top.get("results") or [])[:20]) if t]

        def releases(section: str, kind: str) -> list:
            return [{"id": m["browseId"], "title": m.get("title"), "year": m.get("year") or "",
                     "kind": m.get("type") or kind, "thumbnail": _square(m.get("thumbnails") or [])}
                    for m in (data.get(section) or {}).get("results", [])
                    if m.get("browseId") and m.get("thumbnails")]

        listeners = data.get("monthlyListeners") or ""
        result = {
            "id": artist_id, "name": data["name"],
            "banner": thumbs[-1]["url"] if thumbs else "",
            "picture": thumbs[0]["url"] if thumbs else "",
            "listeners": listeners, "verified": _count(listeners) > 500,
            "songs": songs, "albums": releases("albums", "Álbum"), "singles": releases("singles", "Sencillo"),
            "related": [{"id": r["browseId"], "name": r.get("title"), "thumbnail": _square(r.get("thumbnails") or [])}
                        for r in (data.get("related") or {}).get("results", []) if r.get("browseId")],
        }
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=502, detail="No se pudo consultar al artista.")
    if len(_artist_cache) >= 60:
        _artist_cache.pop(next(iter(_artist_cache)))
    _artist_cache[artist_id] = (time.time(), result)
    return result


_search_cache: dict = {}


def _search_primary(q_clean: str) -> dict:
    key = q_clean.lower()
    hit = _search_cache.get(key)
    if hit and time.time() - hit[0] < 900:
        return hit[1]
    is_url = q_clean.startswith(("http://", "https://"))
    pl_title = None
    songs = [] if is_url else catalog_songs(q_clean)
    hits = [s for s in songs if mentions(q_clean, f"{s['title']} {s['artist']} {s['album']}")]
    if hits:
        same = [s for s in songs if s not in hits and same_artist(s["artist"], hits[0]["artist"])]
        results = dedupe_songs(hits + same, q_clean)[:12]
    else:
        # Not in the catalog (or no catalog): look through ordinary videos
        results, pl_title = extract_yt_entries(
            q_clean if is_url else f"ytsearch18:{q_clean} official audio",
            filter_derivatives=not is_url,
            raw_user_q=q_clean,
            square_art=False,
            dedup_by_subs=not is_url,
        )
        if not is_url:
            results = dedupe_songs(results[:8] + songs[:6], q_clean)[:12]
    data = {"results": results, "playlist_title": pl_title}
    if results:
        if len(_search_cache) >= 60:
            _search_cache.pop(next(iter(_search_cache)))
        _search_cache[key] = (time.time(), data)
    return data


@app.get("/api/search")
def search_music(q: str):
    q_clean = q.strip()
    if not q_clean:
        return {"results": [], "playlist_title": None}
    if q_clean.startswith(("http://", "https://")) and not is_youtube_url(q_clean):
        raise HTTPException(status_code=400, detail="Solo se admiten enlaces de YouTube.")
    try:
        return _search_primary(q_clean)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/search/related")
def search_related(q: str):
    q_clean = q.strip()
    empty = {"related": [], "related_title": ""}
    if not q_clean or q_clean.startswith(("http://", "https://")):
        return empty
    try:
        primary = _search_primary(q_clean)["results"]
    except Exception:
        return empty
    if not primary:
        return empty

    top_artist = primary[0].get("artist", "").strip()
    radio = dedupe_songs(catalog_radio(primary[0]["id"]), q_clean, primary)[:12]
    if radio:
        return {"related": radio, "related_title": f"Más de {top_artist} y similares"}
    if top_artist and top_artist.lower() not in ("artista", "various artists"):
        title = f"Más de {top_artist} y similares"
        queries = [(f"ytsearch18:{top_artist} mejores canciones official audio", top_artist),
                   (f"ytsearch14:canciones similares a {top_artist} {primary[0]['title']} audio", q_clean)]
    else:
        title = "Canciones del mismo género"
        queries = [(f"ytsearch18:{q_clean} mix canciones similares official audio", q_clean)]

    def fetch(item):
        try:
            return extract_yt_entries(item[0], filter_derivatives=True, raw_user_q=item[1], square_art=False)[0]
        except Exception:
            return []

    with ThreadPoolExecutor(max_workers=2) as pool:
        found = [tr for batch in pool.map(fetch, queries) for tr in batch]
    return {"related": dedupe_songs(found, q_clean, primary)[:12], "related_title": title}


_home_cache = {"ts": 0.0, "key": "", "data": None}
if os.path.exists(HOME_CACHE_PATH):
    try:
        with open(HOME_CACHE_PATH, "r", encoding="utf-8") as _hf:
            _loaded_hc = json.load(_hf)
            if isinstance(_loaded_hc, dict) and _loaded_hc.get("data"):
                _home_cache.update(_loaded_hc)
    except Exception:
        pass


def _refresh_home_background(artists: str):
    cache_key = artists.strip().lower()
    trending = []
    recommended = []
    artist_list = [a.strip() for a in artists.split(",") if a.strip()][:2]
    queries = [("trend", "ytsearch8:top hits musica 2026 official audio", "")]
    if artist_list:
        for art in artist_list:
            queries.append(("rec", f"ytsearch5:{art} official audio", art))
    else:
        queries.append(("rec", "ytsearch6:exitos musicales populares official audio", ""))

    def run_q(item):
        kind, q_str, raw_q = item
        try:
            items, _ = extract_yt_entries(q_str, filter_derivatives=True, raw_user_q=raw_q, square_art=True)
            return kind, items
        except Exception:
            return kind, []

    with ThreadPoolExecutor(max_workers=3) as pool:
        for kind, items in pool.map(run_q, queries):
            if kind == "trend":
                trending.extend(items[:8])
            else:
                recommended.extend(items[:4])

    seen = set()
    unique_rec = []
    for r in recommended:
        if r["id"] not in seen:
            seen.add(r["id"])
            unique_rec.append(r)

    trending = dedupe_songs(trending)
    unique_rec = dedupe_songs(unique_rec, "", trending[:8])
    result = {"trending": trending[:8], "recommended": unique_rec[:8]}
    if trending or unique_rec:
        _home_cache["ts"] = time.time()
        _home_cache["key"] = cache_key
        _home_cache["data"] = result
        try:
            with open(HOME_CACHE_PATH, "w", encoding="utf-8") as _hf:
                json.dump(_home_cache, _hf, ensure_ascii=False)
        except Exception:
            pass


@app.get("/api/home")
def get_home_feed(artists: str = ""):
    cache_key = artists.strip().lower()
    if _home_cache["data"]:
        age = time.time() - _home_cache.get("ts", 0.0)
        if age >= 900 or _home_cache.get("key") != cache_key:
            threading.Thread(target=_refresh_home_background, args=(artists,), daemon=True).start()
        return _home_cache["data"]

    trending = []
    recommended = []
    artist_list = [a.strip() for a in artists.split(",") if a.strip()][:2]

    queries = [("trend", "ytsearch10:top hits musica 2026 official audio", "")]
    if artist_list:
        for art in artist_list:
            queries.append(("rec", f"ytsearch5:{art} official audio", art))
    else:
        queries.append(("rec", "ytsearch8:exitos musicales populares official audio", ""))

    def run_q(item):
        kind, q_str, raw_q = item
        try:
            items, _ = extract_yt_entries(q_str, filter_derivatives=True, raw_user_q=raw_q, square_art=True)
            return kind, items
        except Exception:
            return kind, []

    with ThreadPoolExecutor(max_workers=3) as pool:
        for kind, items in pool.map(run_q, queries):
            if kind == "trend":
                trending.extend(items[:8])
            else:
                recommended.extend(items[:4])

    seen = set()
    unique_rec = []
    for r in recommended:
        if r["id"] not in seen:
            seen.add(r["id"])
            unique_rec.append(r)

    trending = dedupe_songs(trending)
    unique_rec = dedupe_songs(unique_rec, "", trending[:8])
    result = {"trending": trending[:8], "recommended": unique_rec[:8]}
    if trending or unique_rec:
        _home_cache["ts"] = time.time()
        _home_cache["key"] = cache_key
        _home_cache["data"] = result
        try:
            with open(HOME_CACHE_PATH, "w", encoding="utf-8") as _hf:
                json.dump(_home_cache, _hf, ensure_ascii=False)
        except Exception:
            pass
    return result


def resolve_track_names(info: dict, title: str, artist: str) -> tuple[str, str]:
    """Keeps the stored names if they describe this video; otherwise uses the video's own."""
    video_title = info.get("title") or ""
    raw_channel = (info.get("uploader") or info.get("channel") or "Artista").strip()
    channel = raw_channel.replace(" - Topic", "").strip()
    swapped = bool(title and artist) and same_artist(title, channel) and not same_artist(artist, channel)
    if title and not swapped and (
        not video_title or mentions(title, video_title) or same_title(title, info.get("track") or "")
    ):
        return title, artist or channel
    if info.get("track") and info.get("artist"):
        return info["track"], info["artist"]
    _, song, who = normalize_song_key(video_title, channel, "", raw_channel.endswith(" - Topic"))
    return song or "Canción", who


_audio_sources: dict = {}


def _remember_audio(video_id: str, info: dict):
    if len(_audio_sources) >= 100:
        _audio_sources.pop(next(iter(_audio_sources)))
    _audio_sources[video_id] = (time.time(), info.get("url"), dict(info.get("http_headers") or {}))


@app.get("/api/audio/{video_id}")
def relay_audio(video_id: str, request: Request):
    """Passes the audio through this machine, with the byte ranges iPhone asks for."""
    check_video_id(video_id)
    source = _audio_sources.get(video_id)
    if not source or time.time() - source[0] > 3 * 3600:
        opts = {**YDL_BASE_OPTS, "quiet": True, "no_warnings": True, "format": "bestaudio[ext=m4a]/bestaudio"}
        try:
            with get_ytdlp().YoutubeDL(opts) as ydl:
                _remember_audio(video_id, ydl.extract_info(f"https://www.youtube.com/watch?v={video_id}", download=False))
        except Exception as e:
            raise HTTPException(status_code=502, detail=str(e))
        source = _audio_sources[video_id]
    _, url, headers = source
    return _relay(url, headers, request, "audio/mp4", lambda: _audio_sources.pop(video_id, None))


def _relay(url: str, headers: dict, request: Request, kind: str, forget):
    # YouTube slows to a crawl when a whole file is asked at once, so ask for it in pieces
    wanted = re.match(r"bytes=(\d+)-(\d*)", request.headers.get("range", ""))
    start = int(wanted.group(1)) if wanted else 0
    end = int(wanted.group(2)) if wanted and wanted.group(2) else None
    size = 1024 * 1024

    def piece(first: int):
        last = first + size - 1 if end is None else min(end, first + size - 1)
        return urllib.request.urlopen(
            urllib.request.Request(url, headers={**headers, "Range": f"bytes={first}-{last}"}), timeout=20)

    try:
        with piece(start) as upstream:
            head = upstream.read()
            media_type = upstream.headers.get("Content-Type", kind)
            total = int(upstream.headers["Content-Range"].rsplit("/", 1)[1])
    except Exception as e:
        forget()
        raise HTTPException(status_code=502, detail=str(e))
    stop = total - 1 if end is None else min(end, total - 1)

    def chunks():
        position = start + len(head)
        yield head
        while position <= stop:
            with piece(position) as upstream:
                data = upstream.read()
            if not data:
                return
            position += len(data)
            yield data

    # "identity" also keeps the compression middleware away from the file
    out = {"Accept-Ranges": "bytes", "Content-Encoding": "identity", "Cache-Control": "no-store",
           "Content-Length": str(stop - start + 1)}
    if wanted:
        out["Content-Range"] = f"bytes {start}-{stop}/{total}"
    return StreamingResponse(chunks(), status_code=206 if wanted else 200, media_type=media_type, headers=out)


@app.get("/api/stream/{video_id}")
def get_audio_stream(video_id: str, request: Request, title: str = "", artist: str = "", cover: int = 0):
    offline_items = load_offline_index()
    for it in offline_items:
        if it["id"] == video_id:
            sq_thumb = fetch_square_cover_url(it["title"], it["artist"], f"https://i.ytimg.com/vi/{video_id}/hqdefault.jpg")
            return {
                "id": video_id,
                "title": it["title"],
                "artist": it["artist"],
                "duration": it.get("duration", 0),
                "stream_url": f"/api/offline/file/{urllib.parse.quote(it['filename'])}",
                "thumbnail": sq_thumb or it.get("thumbnail", f"https://i.ytimg.com/vi/{video_id}/hqdefault.jpg"),
                "offline": True,
            }

    check_video_id(video_id)
    url = f"https://www.youtube.com/watch?v={video_id}"
    ydl_opts = {
        **YDL_BASE_OPTS,
        "quiet": True,
        "no_warnings": True,
        "format": "bestaudio[ext=m4a]/bestaudio",
    }

    try:
        with get_ytdlp().YoutubeDL(ydl_opts) as ydl:
            info = ydl.extract_info(url, download=False)
            trk_title, trk_artist = resolve_track_names(info, title.strip(), artist.strip())
            stream_url = info.get("url")
            if came_through_proxy(request):
                _remember_audio(video_id, info)
                stream_url = f"/api/audio/{video_id}"
            fb = f"https://i.ytimg.com/vi/{video_id}/hqdefault.jpg"
            sq_thumb = "" if cover else fetch_square_cover_url(trk_title, trk_artist, fb)
            return {
                "id": video_id,
                "title": trk_title,
                "artist": trk_artist,
                "duration": info.get("duration") or 0,
                "stream_url": stream_url,
                "thumbnail": "" if cover else sq_thumb or fb,
                "offline": False,
            }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


_lyrics_mem_cache: dict[str, dict] = {}
if os.path.exists(LYRICS_CACHE_PATH):
    try:
        with open(LYRICS_CACHE_PATH, "r", encoding="utf-8") as _lf:
            _loaded_lc = json.load(_lf)
            if isinstance(_loaded_lc, dict):
                _lyrics_mem_cache.update(_loaded_lc)
    except Exception:
        pass


def pick_lyrics(items: list, pairs: list, duration: int) -> dict:
    good = [
        i for i in items
        if any(same_title(i.get("trackName", ""), t) and same_artist(i.get("artistName", ""), a) for t, a in pairs)
    ]
    gap = lambda i: abs((i.get("duration") or 0) - duration) if duration else 0
    good.sort(key=gap)
    # Timed lyrics only fit a recording of practically the same length
    synced = next((i for i in good if i.get("syncedLyrics") and gap(i) <= 4), None)
    if synced:
        return {"syncedLyrics": synced["syncedLyrics"], "plainLyrics": synced.get("plainLyrics")}
    plain = next((i for i in good if i.get("plainLyrics")), None)
    return {"syncedLyrics": None, "plainLyrics": plain["plainLyrics"] if plain else None}


@app.get("/api/lyrics")
def get_lyrics(title: str, artist: str = "", duration: int = 0):
    empty = {"syncedLyrics": None, "plainLyrics": None}
    pairs = title_artist_pairs(title, artist)
    if not pairs:
        return empty
    l_key = f"{title.lower()}::{artist.lower()}::{duration}"
    if l_key in _lyrics_mem_cache:
        return _lyrics_mem_cache[l_key]

    song, who = pairs[1] if len(pairs) > 1 else pairs[0]
    result = empty
    for query in ({"track_name": _base_title(song), "artist_name": who}, {"q": f"{who} {_base_title(song)}"}):
        try:
            url = f"https://lrclib.net/api/search?{urllib.parse.urlencode(query)}"
            req = urllib.request.Request(url, headers={"User-Agent": "Moozify/3.9"})
            with urllib.request.urlopen(req, timeout=6) as resp:
                result = pick_lyrics(json.loads(resp.read().decode("utf-8")), pairs, duration)
        except Exception:
            continue
        if result["syncedLyrics"] or result["plainLyrics"]:
            _lyrics_mem_cache[l_key] = result
            try:
                with open(LYRICS_CACHE_PATH, "w", encoding="utf-8") as _lf:
                    json.dump(_lyrics_mem_cache, _lf, ensure_ascii=False)
            except Exception:
                pass
            break
    return result


_trackinfo_cache: dict = {}


def _deezer(path: str) -> dict:
    req = urllib.request.Request(f"https://api.deezer.com/{path}", headers={"User-Agent": "Moozify/3.9"})
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


@app.get("/api/trackinfo")
def get_track_info(title: str, artist: str = ""):
    """Artist photo and credits from Deezer. Empty fields rather than data about another song."""
    empty = {"artist": None, "credits": [], "album": "", "year": "", "label": ""}
    pairs = title_artist_pairs(title, artist)
    if not pairs:
        return empty
    key = f"{title.lower()}::{artist.lower()}"
    if key in _trackinfo_cache:
        return _trackinfo_cache[key]

    song, who = pairs[1] if len(pairs) > 1 else pairs[0]
    info = dict(empty)
    try:
        query = urllib.parse.urlencode({"q": f"{who} {_base_title(song)}", "limit": 10})
        found = next((
            i for i in _deezer(f"search?{query}").get("data") or []
            if any(same_title(i.get("title", ""), t) and same_artist((i.get("artist") or {}).get("name", ""), a) for t, a in pairs)
        ), None)
        artist_id = None
        if found:
            track = _deezer(f"track/{int(found['id'])}")
            info["credits"] = [
                {"name": c.get("name", ""), "picture": c.get("picture_medium", ""),
                 "role": "Artista principal" if c.get("role") == "Main" else "Artista invitado"}
                for c in track.get("contributors") or []
            ]
            album = _deezer(f"album/{int(found['album']['id'])}")
            info["album"] = album.get("title", "")
            info["year"] = (album.get("release_date") or "")[:4]
            info["label"] = album.get("label", "")
            artist_id = found["artist"]["id"]
        else:
            main = re.split(r",|;|&", who)[0].strip()
            query = urllib.parse.urlencode({"q": main, "limit": 5})
            match = next((a for a in _deezer(f"search/artist?{query}").get("data") or []
                          if _norm_token(a.get("name", "")) == _norm_token(main)), None)
            artist_id = match["id"] if match else None
        if artist_id:
            data = _deezer(f"artist/{int(artist_id)}")
            info["artist"] = {"name": data.get("name", ""), "picture": data.get("picture_xl", ""), "fans": data.get("nb_fan") or 0}
    except Exception:
        return info
    _trackinfo_cache[key] = info
    return info


@app.post("/api/download")
def download_mp3(req: DownloadRequest):
    check_video_id(req.video_id)
    offline_items = load_offline_index()
    existing = next((x for x in offline_items if x["id"] == req.video_id), None)
    if existing:
        return {"status": "ok", "file": existing["filename"], "already": True}

    url = f"https://www.youtube.com/watch?v={req.video_id}"
    has_ffmpeg = shutil.which("ffmpeg") is not None

    ydl_opts = {
        **YDL_BASE_OPTS,
        "quiet": True,
        "format": "bestaudio[ext=m4a]/bestaudio/best",
        "outtmpl": os.path.join(DOWNLOAD_DIR, "%(title).120B [%(id)s].%(ext)s"),
    }

    if has_ffmpeg:
        ydl_opts["postprocessors"] = [{
            "key": "FFmpegExtractAudio",
            "preferredcodec": "mp3",
            "preferredquality": "192",
        }]

    try:
        with get_ytdlp().YoutubeDL(ydl_opts) as ydl:
            info = ydl.extract_info(url, download=True)
            base_name = os.path.splitext(os.path.basename(ydl.prepare_filename(info)))[0]
            ext = "mp3" if has_ffmpeg else info.get("ext", "m4a")
            filename = f"{base_name}.{ext}"

            t_title = req.title or info.get("title", base_name)
            t_artist = req.artist or (info.get("uploader") or "Artista").replace(" - Topic", "").strip()
            fb = req.thumbnail or f"https://i.ytimg.com/vi/{req.video_id}/hqdefault.jpg"
            sq_thumb = fetch_square_cover_url(t_title, t_artist, fb)

            entry = {
                "id": req.video_id,
                "title": t_title,
                "artist": t_artist,
                "duration": int(req.duration or info.get("duration") or 0),
                "thumbnail": sq_thumb or fb,
                "filename": filename,
            }
            offline_items.insert(0, entry)
            save_offline_index(offline_items)
            return {"status": "ok", "file": filename}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/offline")
def list_offline():
    return {"tracks": load_offline_index()}


@app.get("/api/offline/file/{filename}")
def serve_offline_file(filename: str):
    safe_name = os.path.basename(filename)
    path = os.path.join(DOWNLOAD_DIR, safe_name)
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="Archivo no encontrado")
    return FileResponse(path)


@app.post("/api/offline/delete")
def delete_offline(req: DeleteOfflineRequest):
    items = load_offline_index()
    kept = []
    for it in items:
        if it["id"] == req.video_id:
            fpath = os.path.join(DOWNLOAD_DIR, it["filename"])
            if os.path.exists(fpath):
                try:
                    os.remove(fpath)
                except Exception:
                    pass
        else:
            kept.append(it)
    save_offline_index(kept)
    return {"status": "ok"}


@app.post("/api/transfer/parse")
def parse_transfer_source(req: TransferParseRequest):
    src = req.source.strip().lower()
    raw = req.content.strip()
    if not raw:
        raise HTTPException(status_code=400, detail="Contenido vacío")

    if src == "youtube":
        if not is_youtube_url(raw):
            raise HTTPException(status_code=400, detail="Pega un enlace de YouTube válido.")
        try:
            results, pl_title = extract_yt_entries(raw, filter_derivatives=False, raw_user_q="", square_art=True)
        except Exception:
            raise HTTPException(status_code=422, detail="No se pudo leer la playlist de YouTube. Verifica que sea pública.")
        return {
            "playlist_name": pl_title or "Playlist de YouTube",
            "tracks": [{"title": r["title"], "artist": r["artist"], "matched": r} for r in results],
        }

    if src == "deezer":
        m = re.search(r"playlist/(\d+)", raw)
        if not m:
            raise HTTPException(status_code=400, detail="Pega un enlace como https://www.deezer.com/playlist/123456")
        try:
            name, tracks_out = fetch_deezer_playlist(m.group(1))
        except Exception:
            tracks_out = []
        if not tracks_out:
            raise HTTPException(status_code=422, detail="No se pudo leer la playlist de Deezer. Verifica que sea pública.")
        return {"playlist_name": name, "tracks": tracks_out}

    if src == "csv" and "#EXTINF:" in raw:
        tracks_out = parse_m3u(raw)
        if not tracks_out:
            raise HTTPException(status_code=422, detail="El archivo M3U no tiene canciones con nombre.")
        return {"playlist_name": "Playlist M3U", "tracks": tracks_out}

    if src == "csv":
        reader = csv.DictReader(io.StringIO(raw.lstrip("\ufeff")))
        tracks_out = []
        for row in reader:
            if not row:
                continue
            norm = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
            title = (
                norm.get("track name")
                or norm.get("title")
                or norm.get("song")
                or norm.get("cancion")
                or norm.get("canción")
                or norm.get("nombre")
                or ""
            )
            artist = (
                norm.get("artist name(s)")
                or norm.get("artist name")
                or norm.get("artists")
                or norm.get("artist")
                or norm.get("artista")
                or ""
            )
            if title:
                tracks_out.append({"title": title, "artist": artist.replace(";", ", "), "matched": None})
        if tracks_out:
            return {"playlist_name": "Playlist CSV", "tracks": tracks_out, "mode": "csv"}
        # Not a CSV with known columns: read it as plain "Artist - Song" lines

    lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    tracks_out = []
    for ln in lines:
        if " - " in ln:
            art, tit = ln.split(" - ", 1)
            tracks_out.append({"title": tit.strip(), "artist": art.strip(), "matched": None})
        else:
            tracks_out.append({"title": ln, "artist": "", "matched": None})
    return {"playlist_name": "Playlist Importada", "tracks": tracks_out}


def match_single_track(tr: dict) -> dict | None:
    if tr.get("matched") and tr["matched"].get("id"):
        return tr["matched"]
    title, artist = (tr.get("title") or "").strip(), (tr.get("artist") or "").strip()
    if not title:
        return None
    song = catalog_find(title, artist)
    if song:
        return song
    try:
        res, _ = extract_yt_entries(
            f"ytsearch8:{artist} {title}".strip(), filter_derivatives=True,
            raw_user_q=f"{artist} {title}", square_art=False, dedup_by_subs=False,
        )
    except Exception:
        return None
    main_artist = re.split(r",|;|&", artist)[0].strip()
    for item in res:  # in YouTube relevance order
        everything = f"{item['title']} {item['channel']}"
        if mentions(title, item["title"]) and (not main_artist or mentions(main_artist, everything) or same_artist(artist, item["channel"])):
            item["thumbnail"] = tr.get("cover") or fetch_square_cover_url(title, artist, item["thumbnail"])
            item["title"] = title
            item["artist"] = artist or item["artist"]
            return item
    return None


@app.post("/api/transfer/match_one")
def match_transfer_one(req: TransferMatchOneRequest):
    matched = match_single_track(req.track)
    return {"matched": matched}


@app.post("/api/library/repair_one")
def repair_one(req: TransferMatchOneRequest):
    """What a saved song should be: the catalog record of that name, or the video's real name."""
    tr = req.track
    video_id = (tr.get("id") or "").strip()
    title, artist = (tr.get("title") or "").strip(), (tr.get("artist") or "").strip()
    song = catalog_find(title, artist)
    if song:
        return {"fixed": song, "catalog": True}
    try:
        details = _catalog_client().get_song(video_id)["videoDetails"]
        video_title, channel = details["title"], details["author"]
    except Exception:
        return {"fixed": None, "catalog": False}
    if title and (mentions(title, video_title) or same_title(title, video_title)):
        return {"fixed": None, "catalog": False}
    _, song_name, who = normalize_song_key(
        video_title, channel.replace(" - Topic", ""), "", channel.endswith(" - Topic"))
    thumb = fetch_square_cover_url(song_name, who, f"https://i.ytimg.com/vi/{video_id}/hqdefault.jpg")
    return {"fixed": {"id": video_id, "title": song_name, "artist": who, "thumbnail": thumb}, "catalog": False}


@app.post("/api/transfer/match")
def match_transfer_tracks(req: TransferMatchRequest):
    matched_tracks = []
    for tr in req.tracks:
        m = match_single_track(tr)
        if m:
            matched_tracks.append(m)
    return {"tracks": matched_tracks}


@app.get("/api/system/info")
def system_info():
    v = read_version_info()
    active_port = get_active_port()
    lan_ips = get_local_lan_ips()
    return {
        "app": "Moozify",
        "version": v.get("version", "3.9.6"),
        "build": v.get("build", 370),
        "released": v.get("released", "2026-12-06"),
        "platform": "android" if IS_ANDROID else ("windows" if os.name == "nt" else "desktop"),
        "frozen": IS_FROZEN,
        "apk": bool(os.environ.get("MOOZIFY_APK")),
        "local_ips": lan_ips,
        "lan_urls": [f"http://{ip}:{active_port}" for ip in lan_ips],
        "port": active_port,
    }


def bundle_version_info() -> dict:
    """version.json plus a fingerprint of the files, to know if a device is up to date."""
    info = read_version_info()
    digest, newest = hashlib.sha256(), 0.0
    for fn in BUNDLE_FILES:
        p = resolve_asset_path(fn)
        if fn == "version.json" or not os.path.isfile(p):
            continue
        with open(p, "rb") as f:
            digest.update(fn.encode() + f.read())
        newest = max(newest, os.path.getmtime(p))
    info.update(stamp=digest.hexdigest()[:16], built=int(newest))
    return info


@app.get("/api/update/bundle")
def export_update_bundle():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for fn in BUNDLE_FILES:
            p = resolve_asset_path(fn)
            if fn == "version.json":
                zf.writestr(fn, json.dumps(bundle_version_info()))
            elif os.path.exists(p):
                zf.write(p, arcname=fn)
    buf.seek(0)
    v = read_version_info().get("version", "3.9.6")
    return Response(
        content=buf.getvalue(),
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="Moozify-bundle-{v}.zip"',
            "X-Moozify-Version": str(v),
        },
    )


@app.get("/api/update/discover")
def discover_pc_on_wifi():
    my_ips = get_local_lan_ips()
    if not my_ips:
        return {"found": []}

    ports_to_check = [DEFAULT_MOOZIFY_PORT]
    cur_p = get_active_port()
    if cur_p not in ports_to_check and cur_p != 8765:
        ports_to_check.append(cur_p)

    candidates = set()
    for my_ip in my_ips:
        parts = my_ip.split(".")
        if len(parts) == 4:
            prefix = ".".join(parts[:3])
            for host_num in range(1, 255):
                cand = f"{prefix}.{host_num}"
                if cand != my_ip:
                    for pt in ports_to_check:
                        candidates.add((cand, pt))

    def probe(target: tuple[str, int]):
        ip, pt = target
        url = f"http://{ip}:{pt}/api/system/info"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Moozify-Discovery/3.7"})
            with urllib.request.urlopen(req, timeout=0.35) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                if data.get("app") == "Moozify":
                    return {
                        "ip": ip,
                        "port": pt,
                        "url": f"http://{ip}:{pt}",
                        "version": data.get("version"),
                        "build": data.get("build"),
                        "platform": data.get("platform"),
                    }
        except Exception:
            return None
        return None

    found = []
    with ThreadPoolExecutor(max_workers=48) as pool:
        futures = [pool.submit(probe, t) for t in candidates]
        for fut in as_completed(futures):
            res = fut.result()
            if res:
                found.append(res)

    return {"found": found}


def stage_apk_update(raw_zip_bytes: bytes) -> dict:
    """Saves the new files aside; the app uses them from the next start (see android_entry.py)."""
    target = os.environ.get("MOOZIFY_OTA")
    if not target:
        raise HTTPException(status_code=400, detail="Instala una vez el APK nuevo para activar las actualizaciones.")
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_zip_bytes), "r")
        files = {n: zf.read(n) for n in zf.namelist() if n in BUNDLE_FILES}
        info = json.loads(files["version.json"])
        compile(files["backend.py"], "backend.py", "exec")
        if not files["index.html"] or not info.get("stamp"):
            raise ValueError("incompleto")
    except Exception:
        raise HTTPException(status_code=400, detail="La actualización llegó incompleta o dañada. Inténtalo otra vez.")

    if info["stamp"] == read_version_info().get("stamp"):
        return {"status": "current", "version": info.get("version", "")}

    staging = target + ".nuevo"
    shutil.rmtree(staging, ignore_errors=True)
    os.makedirs(staging)
    for name, data in files.items():
        with open(os.path.join(staging, name), "wb") as f:
            f.write(data)
    with open(os.path.join(staging, ".base"), "w", encoding="utf-8") as f:
        f.write(os.environ.get("MOOZIFY_BASE_STAMP", ""))
    # Removed once the new version opens fine; otherwise the app goes back to the installed one
    with open(os.path.join(staging, ".sin_confirmar"), "w", encoding="utf-8") as f:
        f.write("0")
    shutil.rmtree(target, ignore_errors=True)
    os.rename(staging, target)
    return {"status": "updated", "version": info.get("version", "")}


@app.post("/api/update/confirm")
def confirm_update():
    target = os.environ.get("MOOZIFY_OTA")
    if target:
        try:
            os.remove(os.path.join(target, ".sin_confirmar"))
        except OSError:
            pass
    return {"status": "ok"}


def apply_zip_update(raw_zip_bytes: bytes) -> dict:
    if os.environ.get("MOOZIFY_APK"):
        return stage_apk_update(raw_zip_bytes)
    if IS_FROZEN:
        raise HTTPException(
            status_code=400,
            detail="Modo .exe empaquetado. Ejecuta con Python para actualizar archivos directamente."
        )
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_zip_bytes), "r")
    except Exception:
        raise HTTPException(status_code=400, detail="Archivo ZIP no válido.")

    names = zf.namelist()
    has_index = any(n == "index.html" or n.endswith("/index.html") for n in names)
    has_backend = any(n == "backend.py" or n.endswith("/backend.py") for n in names)
    if not (has_index and has_backend):
        raise HTTPException(status_code=400, detail="El ZIP no contiene los archivos de la aplicación.")

    updated_files = []
    for member in names:
        if member.endswith("/"):
            continue
        clean_name = os.path.basename(member)
        if not clean_name or clean_name not in BUNDLE_FILES:
            continue
        target_path = os.path.join(APP_DIR, clean_name)
        data = zf.read(member)
        with open(target_path, "wb") as out_f:
            out_f.write(data)
        updated_files.append(clean_name)

    new_ver = read_version_info()

    def delayed_restart():
        time.sleep(1.0)
        try:
            cur_port = str(get_active_port())
            script_path = os.path.join(APP_DIR, "Moozify.pyw")
            if IS_ANDROID:
                os.execv(sys.executable, [sys.executable, script_path, "--server", "--port", cur_port])
            popen_kwargs = {"cwd": APP_DIR, "close_fds": True}
            if os.name == "nt":
                popen_kwargs["creationflags"] = (
                    subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
                )
            subprocess.Popen(
                [sys.executable, script_path, "--restart", "--port", cur_port],
                **popen_kwargs,
            )
        except Exception:
            pass
        os._exit(42)

    threading.Thread(target=delayed_restart, daemon=True).start()

    return {
        "status": "ok",
        "updated_files": updated_files,
        "version": new_ver.get("version", "3.9.6"),
    }


@app.post("/api/update/pull")
def pull_update_from_pc(req: UpdatePullRequest):
    host = req.pc_host.strip().rstrip("/")
    if not host:
        raise HTTPException(status_code=400, detail="Ingresa la IP de tu PC.")
    if not host.startswith(("http://", "https://")):
        host = f"http://{host}"
    parsed = urllib.parse.urlparse(host)
    try:
        is_lan = ipaddress.ip_address(parsed.hostname or "").is_private
        port = parsed.port or DEFAULT_MOOZIFY_PORT
    except ValueError:
        is_lan = False
    if not is_lan:
        raise HTTPException(status_code=400, detail="Usa la IP local de tu PC (ej. 192.168.1.50).")
    host = f"http://{parsed.hostname}:{port}"

    bundle_url = f"{host}/api/update/bundle"
    try:
        http_req = urllib.request.Request(bundle_url, headers={
            "User-Agent": "Moozify-Updater/3.7",
            "X-Moozify-Pin": re.sub(r"\D", "", req.pin),
        })
        with urllib.request.urlopen(http_req, timeout=15) as resp:
            raw_zip = resp.read()
    except urllib.error.HTTPError as e:
        if e.code == 401:
            raise HTTPException(status_code=401, detail="Escribe el PIN que muestra la PC en Configuración.")
        raise HTTPException(status_code=502, detail=f"{host} respondió con error {e.code}.")
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Sin conexión con {host}: {e}")

    return apply_zip_update(raw_zip)


@app.post("/api/update/upload")
async def upload_update_zip(request: Request):
    raw = await request.body()
    if not raw:
        raise HTTPException(status_code=400, detail="No se recibió ningún archivo ZIP.")
    return apply_zip_update(raw)
