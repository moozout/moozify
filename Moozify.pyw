import ctypes
import json
import multiprocessing
import os
import socket
import subprocess
import sys
import threading
import time
import traceback
import urllib.request
import webbrowser

if __name__ == "__main__":
    multiprocessing.freeze_support()

IS_FROZEN = getattr(sys, "frozen", False)
IS_ANDROID = ("ANDROID_ROOT" in os.environ) or ("com.termux" in os.environ.get("PREFIX", ""))
SERVER_ONLY = ("--server" in sys.argv) or IS_ANDROID

if IS_FROZEN:
    BASE_DIR = getattr(sys, "_MEIPASS", os.path.dirname(sys.executable))
    APP_DIR = os.path.dirname(sys.executable)
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    APP_DIR = BASE_DIR
    os.chdir(BASE_DIR)

if sys.stdout is None:
    sys.stdout = open(os.devnull, "w", encoding="utf-8")
if sys.stderr is None:
    sys.stderr = open(os.path.join(APP_DIR, "moozify_error.log"), "a", encoding="utf-8")

if os.name == "nt":
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Moozify.Audio.Player.v39")
    except Exception:
        pass

REQUIRED = ["fastapi", "uvicorn", "yt_dlp", "ytmusicapi"] + (["webview"] if "--webview" in sys.argv else [])
PIP_NAMES = {"yt_dlp": "yt-dlp", "webview": "pywebview"}


def get_preferred_port() -> int:
    for i, arg in enumerate(sys.argv):
        if arg == "--port" and i + 1 < len(sys.argv):
            try:
                return int(sys.argv[i + 1])
            except ValueError:
                pass
        if arg.startswith("--port="):
            try:
                return int(arg.split("=", 1)[1])
            except ValueError:
                pass
    env_p = os.environ.get("MOOZIFY_PORT", "").strip()
    if env_p.isdigit():
        return int(env_p)
    return 8780


def is_moozify_running_on_port(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/system/info", timeout=0.35) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data.get("app") == "Moozify"
    except Exception:
        return False


def is_port_free(port: int) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("0.0.0.0", port))
        return True
    except OSError:
        return False


def find_available_port(preferred: int = 8780) -> int:
    if preferred not in (8765, 8766) and is_port_free(preferred):
        return preferred
    for cand in range(8780, 8850):
        if cand in (8765, 8766):
            continue
        if is_port_free(cand):
            return cand
    return preferred


def ensure_packages():
    if IS_FROZEN:
        return
    missing = []
    for mod in REQUIRED:
        try:
            __import__(mod)
        except ImportError:
            missing.append(PIP_NAMES.get(mod, mod))
    if missing:
        py_exe = sys.executable
        if os.name == "nt" and py_exe.lower().endswith("pythonw.exe"):
            cand_py = py_exe[:-11] + "python.exe"
            if os.path.exists(cand_py):
                py_exe = cand_py
        try:
            subprocess.check_call(
                [py_exe, "-m", "pip", "install", "--quiet", *missing],
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
            )
        except (OSError, subprocess.CalledProcessError):
            if missing != ["ytmusicapi"]:
                raise
            log_fatal_error("No se pudo instalar ytmusicapi:\n" + traceback.format_exc())


def log_fatal_error(err_text: str):
    try:
        log_path = os.path.join(APP_DIR, "moozify_error.log")
        with open(log_path, "w", encoding="utf-8") as f:
            f.write(err_text)
    except Exception:
        pass


def wait_for_moozify_http(local_url: str, timeout_sec: float = 15.0) -> bool:
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{local_url}/api/system/ping", timeout=0.35) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.04)
    return False


def app_profile_dir() -> str:
    return os.path.join(APP_DIR, ".app_profile")


def launch_desktop_window(local_url: str):
    if os.name == "nt":
        import backend

        browser = backend.find_app_browser()
        if browser:
            profile_dir = app_profile_dir()
            os.makedirs(profile_dir, exist_ok=True)
            try:
                try:
                    backend.register_windows_identity(browser)
                except Exception:
                    log_fatal_error(traceback.format_exc())
                subprocess.Popen(
                    [
                        browser,
                        f"--app={local_url}",
                        f"--user-data-dir={profile_dir}",
                        "--window-size=1360,840",
                        "--no-first-run",
                        "--no-default-browser-check",
                        "--disable-background-networking",
                        "--disable-background-mode",
                        "--disable-sync",
                    ],
                    close_fds=True,
                )
                return True
            except Exception:
                pass
    webbrowser.open(local_url)
    return False


def window_still_open() -> bool:
    """The browser keeps this file while it runs with our profile."""
    return os.name == "nt" and os.path.exists(os.path.join(app_profile_dir(), "lockfile"))


def exit_when_idle(backend, thread, idle_limit: float = 180.0):
    """Once the window is closed (no pings and no browser), stop the server."""
    previous = time.monotonic()
    backend.last_request = previous
    while thread.is_alive():
        time.sleep(5)
        now = time.monotonic()
        if now - previous > 30:  # the PC was asleep
            backend.last_request = now
        previous = now
        idle = now - backend.last_request
        # A minimised window can be frozen by the browser and stop pinging: it still needs us
        if idle > idle_limit and (not window_still_open() or idle > 12 * 3600):
            return


def main():
    preferred = get_preferred_port()
    use_browser = "--browser" in sys.argv
    is_restart = "--restart" in sys.argv
    if is_restart:
        # Give the previous process time to release the port
        for _ in range(50):
            if is_port_free(preferred):
                break
            time.sleep(0.1)

    # Instant reuse if Moozify backend is already running on preferred port (0ms cold wait)
    if not SERVER_ONLY and is_moozify_running_on_port(preferred):
        url = f"http://127.0.0.1:{preferred}"
        webbrowser.open(url) if use_browser else launch_desktop_window(url)
        return

    port = find_available_port(preferred)
    os.environ["MOOZIFY_ACTIVE_PORT"] = str(port)
    local_url = f"http://127.0.0.1:{port}"

    ensure_packages()

    import logging
    logging.getLogger("asyncio").addFilter(
        lambda record: not (record.exc_info and isinstance(record.exc_info[1], ConnectionError)))

    import uvicorn
    import backend
    from backend import app

    if os.name == "nt" and "--create-shortcut" in sys.argv:
        try:
            backend.create_windows_shortcut()
        except Exception:
            pass

    if SERVER_ONLY:
        print(f"Servidor activo en {local_url}")
        uvicorn.run(app, host="0.0.0.0", port=port, log_config=None, access_log=False)
        return

    server_errors = []

    def start_server():
        try:
            uvicorn.run(app, host="0.0.0.0", port=port, log_config=None, access_log=False)
        except Exception:
            server_errors.append(traceback.format_exc())
            log_fatal_error(server_errors[-1])

    t = threading.Thread(target=start_server, daemon=True)
    t.start()

    if not wait_for_moozify_http(local_url, timeout_sec=15.0):
        err = server_errors[-1] if server_errors else f"Sin respuesta en {local_url}"
        log_fatal_error(err)
        raise RuntimeError(err)

    if "--webview" in sys.argv:
        try:
            import webview
            initial_branding = backend.read_branding()
            win_title = initial_branding.get("app_name") or "Moozify"
            ico_name = initial_branding.get("icon_file") or "icon.ico"
            icon_path = backend.resolve_asset_path(ico_name)
            bg_color = initial_branding.get("bg_color") or "#000000"

            webview.create_window(
                win_title,
                local_url,
                width=1360,
                height=840,
                min_size=(380, 640),
                background_color=bg_color
            )
            webview.start(icon=icon_path if os.path.exists(icon_path) else None)
            return
        except Exception:
            log_fatal_error(traceback.format_exc())

    if use_browser:
        webbrowser.open(local_url)
    elif not is_restart and not launch_desktop_window(local_url):
        # Opened as a normal browser tab: keep serving until the process is closed
        use_browser = True

    if use_browser:
        while t.is_alive():
            time.sleep(1)
    else:
        exit_when_idle(backend, t)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        log_fatal_error(traceback.format_exc())
