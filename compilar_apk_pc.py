import ast
import hashlib
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import traceback
import urllib.request
import zipfile

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TOOLS_DIR = os.path.join(BASE_DIR, "_android_tools")
BUILD_DIR = os.path.join(BASE_DIR, "_android_apk_build")
OUT_APK = os.path.join(BASE_DIR, "Moozify-v3.9.6.apk")

GRADLE_VER = "8.5"
GRADLE_ZIP_URL = f"https://services.gradle.org/distributions/gradle-{GRADLE_VER}-bin.zip"
CMDLINE_TOOLS_URL = "https://dl.google.com/android/repository/commandlinetools-win-11076708_latest.zip"


def download_file(url: str, dest_path: str, label: str):
    print(f"Descargando {label}...")
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=120) as resp, open(dest_path, "wb") as out:
        total = int(resp.headers.get("Content-Length") or 0)
        downloaded = 0
        while True:
            chunk = resp.read(262144)
            if not chunk:
                break
            out.write(chunk)
            downloaded += len(chunk)
            if total > 0:
                pct = int(downloaded * 100 / total)
                print(f"\r  Progreso: {pct}% ({downloaded // (1024*1024)} MB / {total // (1024*1024)} MB)", end="", flush=True)
    print()


def java_info(java_exe: str):
    """Returns (major_version, java_home) or (0, "")."""
    try:
        out = subprocess.run(
            [java_exe, "-XshowSettings:properties", "-version"],
            capture_output=True, text=True, errors="ignore", timeout=30,
        ).stderr
        home = re.search(r"java\.home = (.+)", out).group(1).strip()
        major = int(re.search(r'version "(\d+)', out).group(1))
        return major, home
    except Exception:
        return 0, ""


def find_compatible_java() -> str:
    found = []
    if os.environ.get("JAVA_HOME"):
        found.append(os.path.join(os.environ["JAVA_HOME"], "bin", "java.exe"))
    if shutil.which("java"):
        found.append(shutil.which("java"))
    for base in (
        r"C:\Program Files\Microsoft",
        r"C:\Program Files\Eclipse Adoptium",
        r"C:\Program Files\Java",
        r"C:\Program Files\Android\Android Studio\jbr",
    ):
        for root, dirs, files in os.walk(base):
            if "java.exe" in files:
                found.append(os.path.join(root, "java.exe"))
    for exe in found:
        major, home = java_info(exe)
        # Gradle 8.5 + Android Gradle Plugin 8.2 need JDK 17 to 21
        if 17 <= major <= 21:
            return os.path.join(home, "bin", "java.exe")
    return ""


def find_or_install_java() -> str:
    java = find_compatible_java()
    if java:
        return java
    print("[AVISO] No hay un JDK compatible (17 a 21). Instalando Microsoft OpenJDK 17 con winget...")
    subprocess.run(["winget", "install", "-e", "--id", "Microsoft.OpenJDK.17", "--accept-package-agreements", "--accept-source-agreements"], check=False)
    return find_compatible_java()


def find_python_311() -> str:
    check = "import sys; print(sys.executable if sys.version_info[:2] == (3, 11) else '')"
    for cmd in (["py", "-3.11"], ["python3.11"], ["python"]):
        try:
            out = subprocess.run([*cmd, "-c", check], capture_output=True, text=True, timeout=30)
            if out.returncode == 0 and out.stdout.strip():
                return out.stdout.strip()
        except Exception:
            pass
    return ""


def windows_ca_bundle(build_python: str) -> str:
    """Certificate list for pip: the public ones plus those Windows trusts.

    Antivirus that scans HTTPS (Norton, Avast...) signs with a root that only Windows knows,
    so pip fails with CERTIFICATE_VERIFY_FAILED. Verification stays on.
    """
    if sys.platform != "win32":
        return ""
    certs = []
    try:
        public = subprocess.check_output(
            [build_python, "-c", "import pip._vendor.certifi as c; print(c.where())"], text=True).strip()
        with open(public, encoding="utf-8") as f:
            certs.append(f.read())
        for store in ("ROOT", "CA"):
            for der, encoding, trust in ssl.enum_certificates(store):
                if encoding == "x509_asn" and (trust is True or "1.3.6.1.5.5.7.3.1" in trust):
                    certs.append(ssl.DER_cert_to_PEM_cert(der))
    except Exception as exc:
        print(f"[AVISO] No se pudieron leer los certificados de Windows: {exc}")
        return ""
    os.makedirs(TOOLS_DIR, exist_ok=True)
    path = os.path.join(TOOLS_DIR, "certificados.pem")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(certs))
    return path


def write_version_file(destination: str):
    """version.json with the same fingerprint the PC sends in an update."""
    with open(os.path.join(BASE_DIR, "backend.py"), encoding="utf-8") as f:
        tree = ast.parse(f.read())
    names = next(ast.literal_eval(n.value) for n in tree.body
                 if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "BUNDLE_FILES")
    with open(os.path.join(BASE_DIR, "version.json"), encoding="utf-8") as f:
        info = json.load(f)
    digest, newest = hashlib.sha256(), 0.0
    for fn in names:
        path = os.path.join(BASE_DIR, fn)
        if fn == "version.json" or not os.path.isfile(path):
            continue
        with open(path, "rb") as f:
            digest.update(fn.encode() + f.read())
        newest = max(newest, os.path.getmtime(path))
    info.update(stamp=digest.hexdigest()[:16], built=int(newest))
    with open(destination, "w", encoding="utf-8") as f:
        json.dump(info, f)


def write_launcher_icon(res_dir: str):
    """Adaptive icon (Android 8+), with the PNG as fallback for older phones."""
    files = {
        "drawable/ic_background.xml": """<shape xmlns:android="http://schemas.android.com/apk/res/android">
    <solid android:color="#6A58FF" />
</shape>
""",
        "drawable/ic_foreground.xml": """<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="108dp" android:height="108dp" android:viewportWidth="108" android:viewportHeight="108">
    <group android:translateX="15.43" android:translateY="15.43" android:scaleX="0.4286" android:scaleY="0.4286">
        <path android:pathData="M54,49 Q90,73 126,49" android:strokeColor="#000000" android:strokeWidth="12" android:strokeLineCap="round" android:fillColor="#00000000" />
        <path android:pathData="M43,72 Q90,104 137,72" android:strokeColor="#000000" android:strokeWidth="12" android:strokeLineCap="round" android:fillColor="#00000000" />
        <path android:pathData="M32,95 Q90,137 148,95" android:strokeColor="#000000" android:strokeWidth="12" android:strokeLineCap="round" android:fillColor="#00000000" />
    </group>
</vector>
""",
        "mipmap-anydpi-v26/ic_launcher.xml": """<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">
    <background android:drawable="@drawable/ic_background" />
    <foreground android:drawable="@drawable/ic_foreground" />
</adaptive-icon>
""",
    }
    # The other blues the user can pick in Settings: same arcs, another background
    for name, color in (("celeste", "#3D7BFF"), ("lila", "#8C7DFF")):
        files[f"drawable/ic_background_{name}.xml"] = files["drawable/ic_background.xml"].replace("#6A58FF", color)
        files[f"mipmap-anydpi-v26/ic_launcher_{name}.xml"] = files["mipmap-anydpi-v26/ic_launcher.xml"].replace(
            "@drawable/ic_background", f"@drawable/ic_background_{name}")
    for name, content in files.items():
        path = os.path.join(res_dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
    os.makedirs(os.path.join(res_dir, "mipmap-xxxhdpi"), exist_ok=True)
    for suffix, name in (("", ""), ("-celeste", "_celeste"), ("-lila", "_lila")):
        shutil.copy2(os.path.join(BASE_DIR, f"icon{suffix}.png"),
                     os.path.join(res_dir, "mipmap-xxxhdpi", f"ic_launcher{name}.png"))


def find_or_install_gradle() -> str:
    # Always the tested version: a different system Gradle can break the build
    local_gradle_bat = os.path.join(TOOLS_DIR, f"gradle-{GRADLE_VER}", "bin", "gradle.bat")
    if os.path.exists(local_gradle_bat):
        return local_gradle_bat
    os.makedirs(TOOLS_DIR, exist_ok=True)
    zip_p = os.path.join(TOOLS_DIR, f"gradle-{GRADLE_VER}-bin.zip")
    download_file(GRADLE_ZIP_URL, zip_p, f"Gradle {GRADLE_VER} portable")
    print("Extrayendo Gradle...")
    with zipfile.ZipFile(zip_p, "r") as zf:
        zf.extractall(TOOLS_DIR)
    os.remove(zip_p)
    return local_gradle_bat


def find_or_install_android_sdk(java_exe: str) -> str:
    sdk = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or os.path.expandvars(r"%LOCALAPPDATA%\Android\Sdk")
    if os.path.exists(os.path.join(sdk, "platforms")):
        return sdk
    sdk = os.path.join(TOOLS_DIR, "android_sdk")
    cmdline_bin = os.path.join(sdk, "cmdline-tools", "latest", "bin")
    sdkmanager_bat = os.path.join(cmdline_bin, "sdkmanager.bat")
    if not os.path.exists(sdkmanager_bat):
        os.makedirs(os.path.join(sdk, "cmdline-tools"), exist_ok=True)
        zip_p = os.path.join(TOOLS_DIR, "commandlinetools.zip")
        download_file(CMDLINE_TOOLS_URL, zip_p, "Android SDK Command-Line Tools")
        tmp_extract = os.path.join(TOOLS_DIR, "_tmp_cmdline")
        if os.path.exists(tmp_extract):
            shutil.rmtree(tmp_extract)
        with zipfile.ZipFile(zip_p, "r") as zf:
            zf.extractall(tmp_extract)
        os.remove(zip_p)
        src_folder = os.path.join(tmp_extract, "cmdline-tools")
        dst_folder = os.path.join(sdk, "cmdline-tools", "latest")
        if os.path.exists(dst_folder):
            shutil.rmtree(dst_folder)
        shutil.move(src_folder, dst_folder)
        shutil.rmtree(tmp_extract, ignore_errors=True)

    env = os.environ.copy()
    env["ANDROID_HOME"] = sdk
    env["ANDROID_SDK_ROOT"] = sdk
    java_home = os.path.dirname(os.path.dirname(java_exe))
    if os.path.exists(os.path.join(java_home, "bin", "java.exe")):
        env["JAVA_HOME"] = java_home
    if os.name == "nt":
        # Antivirus that inspect HTTPS: trust what Windows trusts (verification stays on)
        env["JAVA_TOOL_OPTIONS"] = f"{env.get('JAVA_TOOL_OPTIONS', '')} -Djavax.net.ssl.trustStoreType=Windows-ROOT".strip()

    print("Aceptando licencias de Android SDK e instalando Platform 34 + Build-Tools 34.0.0...")
    yes_input = ("y\n" * 30).encode("utf-8")
    subprocess.run([sdkmanager_bat, f"--sdk_root={sdk}", "--licenses"], input=yes_input, env=env, check=False)
    subprocess.check_call([sdkmanager_bat, f"--sdk_root={sdk}", "platform-tools", "platforms;android-34", "build-tools;34.0.0"], env=env)
    return sdk


def main():
    print("==========================================================")
    print("   COMPILADOR AUTOMATICO DE APK - MOOZIFY v3.9.6")
    print("==========================================================\n")

    build_python = find_python_311()
    if not build_python:
        print("[ERROR] Para compilar el APK hace falta Python 3.11 (puede convivir con tu version actual).")
        print("Instalalo con:  winget install -e --id Python.Python.3.11")
        return
    print(f"[OK] Python 3.11 listo: {build_python}")

    java_exe = find_or_install_java()
    if not java_exe or not os.path.exists(java_exe):
        print("\n[ERROR] No se pudo detectar Java JDK 17.")
        print("Descargalo desde: https://aka.ms/download-jdk/microsoft-jdk-17-windows-x64.msi")
        print("Instalalo y vuelve a abrir Compilar_APK.bat.")
        return

    java_home = os.path.dirname(os.path.dirname(java_exe))
    print(f"[OK] Java listo: {java_exe}")

    gradle_bat = find_or_install_gradle()
    print(f"[OK] Gradle listo: {gradle_bat}")

    android_sdk = find_or_install_android_sdk(java_exe)
    print(f"[OK] Android SDK listo: {android_sdk}")

    print("\nPreparando proyecto nativo Android + Python (Chaquopy)...")
    if os.path.exists(BUILD_DIR):
        shutil.rmtree(BUILD_DIR, ignore_errors=True)

    app_src_main = os.path.join(BUILD_DIR, "app", "src", "main")
    py_assets = os.path.join(app_src_main, "python")
    java_pkg = os.path.join(app_src_main, "java", "com", "moozify", "app")
    res_drawable = os.path.join(app_src_main, "res", "drawable")

    for d in (py_assets, java_pkg, res_drawable):
        os.makedirs(d, exist_ok=True)

    bundle_items = [
        "backend.py", "index.html", "manifest.json", "sw.js", "version.json",
        "icon.png", "icon.ico",
        "icon-celeste.png", "icon-celeste.ico", "icon-lila.png", "icon-lila.ico",
        "logo.svg"
    ]
    for item in bundle_items:
        src_p = os.path.join(BASE_DIR, item)
        if os.path.exists(src_p):
            shutil.copy2(src_p, os.path.join(py_assets, item))

    if os.path.exists(os.path.join(BASE_DIR, "icon.png")):
        shutil.copy2(os.path.join(BASE_DIR, "icon.png"), os.path.join(res_drawable, "app_icon.png"))

    write_version_file(os.path.join(py_assets, "version.json"))
    write_launcher_icon(os.path.dirname(res_drawable))

    with open(os.path.join(py_assets, "android_entry.py"), "w", encoding="utf-8") as f:
        f.write("""import json
import os
import shutil
import sys
import threading

HOME = os.environ["HOME"]
CODE = os.path.dirname(os.path.abspath(__file__))
OTA = os.path.join(HOME, "actualizacion")
DATA = os.path.join(HOME, "datos")
os.environ.update(MOOZIFY_APK="1", MOOZIFY_DATA=DATA, MOOZIFY_OTA=OTA)

# Earlier versions kept the downloads next to the code
_old = os.path.join(CODE, "Descargas_Moozify")
_new = os.path.join(DATA, "Descargas_Moozify")
if os.path.isdir(_old) and not os.path.exists(_new):
    os.makedirs(DATA, exist_ok=True)
    shutil.move(_old, _new)


def _read(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return ""


def _installed_stamp():
    try:
        return json.loads(_read(os.path.join(CODE, "version.json"))).get("stamp", "")
    except ValueError:
        return ""


os.environ["MOOZIFY_BASE_STAMP"] = _installed_stamp()


def _load_app():
    # An update copied from the PC wins, unless a different APK was installed afterwards
    if os.path.isfile(os.path.join(OTA, "backend.py")) and _read(os.path.join(OTA, ".base")) == _installed_stamp():
        trial = os.path.join(OTA, ".sin_confirmar")
        tries = 0
        if os.path.exists(trial):
            with open(trial) as f:
                tries = int(f.read() or 0)
            with open(trial, "w") as f:
                f.write(str(tries + 1))
        if tries < 2:
            sys.path.insert(0, OTA)
            try:
                from backend import app
                return app
            except Exception:
                sys.path.remove(OTA)
                sys.modules.pop("backend", None)
        shutil.rmtree(OTA, ignore_errors=True)
    elif os.path.isdir(OTA):
        shutil.rmtree(OTA, ignore_errors=True)
    from backend import app
    return app


_started = False

def start_server(port=8780):
    global _started
    if _started:
        return
    _started = True
    import uvicorn
    app = _load_app()
    t = threading.Thread(
        target=lambda: uvicorn.run(app, host="127.0.0.1", port=int(port), log_config=None, access_log=False),
        daemon=True,
    )
    t.start()
""")

    with open(os.path.join(BUILD_DIR, "settings.gradle"), "w", encoding="utf-8") as f:
        f.write("""pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
        maven { url "https://chaquo.com/maven" }
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        maven { url "https://chaquo.com/maven" }
    }
}
rootProject.name = "Moozify"
include(":app")
""")

    with open(os.path.join(BUILD_DIR, "build.gradle"), "w", encoding="utf-8") as f:
        f.write("""plugins {
    id 'com.android.application' version '8.2.2' apply false
    id 'com.chaquo.python' version '15.0.1' apply false
}
""")

    with open(os.path.join(BUILD_DIR, "gradle.properties"), "w", encoding="utf-8") as f:
        f.write("org.gradle.jvmargs=-Xmx2048m -Dfile.encoding=UTF-8\nandroid.useAndroidX=true\nandroid.enableJetifier=true\n")

    with open(os.path.join(BUILD_DIR, "local.properties"), "w", encoding="utf-8") as f:
        escaped_sdk = android_sdk.replace("\\", "/")
        f.write(f"sdk.dir={escaped_sdk}\n")

    # Chaquopy runs pip isolated (ignores PIP_CERT), so the list goes in as an option
    ca_bundle = windows_ca_bundle(build_python)
    cert_option = 'options "--cert", "{}"'.format(ca_bundle.replace("\\", "/")) if ca_bundle else ""

    with open(os.path.join(BUILD_DIR, "app", "build.gradle"), "w", encoding="utf-8") as f:
        f.write("""plugins {
    id 'com.android.application'
    id 'com.chaquo.python'
}

android {
    namespace 'com.moozify.app'
    compileSdk 34

    defaultConfig {
        applicationId "com.moozify.libre"
        minSdk 24
        targetSdk 34
        versionCode 1005
        versionName "3.9.6"

        ndk {
            abiFilters "arm64-v8a"
        }

        python {
            version "3.11"
            buildPython "__BUILD_PYTHON__"
            pip {
                __CERT_OPTION__
                install "fastapi==0.99.1"
                install "pydantic==1.10.15"
                install "uvicorn==0.22.0"
                install "yt-dlp"
                install "ytmusicapi"
            }
        }
    }

    buildTypes {
        release {
            minifyEnabled false
            signingConfig signingConfigs.debug
        }
    }
    compileOptions {
        sourceCompatibility JavaVersion.VERSION_17
        targetCompatibility JavaVersion.VERSION_17
    }
}

dependencies {
    implementation 'androidx.appcompat:appcompat:1.6.1'
    implementation 'androidx.webkit:webkit:1.10.0'
    implementation 'androidx.media:media:1.7.0'
}
""".replace("__BUILD_PYTHON__", build_python.replace("\\", "/")).replace("__CERT_OPTION__", cert_option))

    with open(os.path.join(app_src_main, "AndroidManifest.xml"), "w", encoding="utf-8") as f:
        f.write("""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />
    <uses-permission android:name="android.permission.ACCESS_WIFI_STATE" />
    <uses-permission android:name="android.permission.FOREGROUND_SERVICE" />
    <uses-permission android:name="android.permission.FOREGROUND_SERVICE_MEDIA_PLAYBACK" />
    <uses-permission android:name="android.permission.POST_NOTIFICATIONS" />
    <uses-permission android:name="android.permission.WAKE_LOCK" />
    <uses-permission android:name="android.permission.DETECT_SCREEN_CAPTURE" />

    <application
        android:allowBackup="true"
        android:icon="@mipmap/ic_launcher"
        android:label="Moozify"
        android:usesCleartextTraffic="true"
        android:theme="@style/Theme.AppCompat.NoActionBar">
        <activity
            android:name=".MainActivity"
            android:exported="true"
            android:configChanges="orientation|screenSize|smallestScreenSize|screenLayout|keyboard|keyboardHidden|navigation|uiMode|density|fontScale|layoutDirection|locale">
        </activity>
        <activity-alias
            android:name=".IconIndigo"
            android:targetActivity=".MainActivity"
            android:icon="@mipmap/ic_launcher"
            android:enabled="true"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity-alias>
        <activity-alias
            android:name=".IconCeleste"
            android:targetActivity=".MainActivity"
            android:icon="@mipmap/ic_launcher_celeste"
            android:enabled="false"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity-alias>
        <activity-alias
            android:name=".IconLila"
            android:targetActivity=".MainActivity"
            android:icon="@mipmap/ic_launcher_lila"
            android:enabled="false"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity-alias>
        <service
            android:name=".PlaybackService"
            android:exported="false"
            android:foregroundServiceType="mediaPlayback" />
    </application>
</manifest>
""")

    with open(os.path.join(java_pkg, "MainActivity.java"), "w", encoding="utf-8") as f:
        f.write("""package com.moozify.app;

import android.Manifest;
import android.annotation.SuppressLint;
import android.content.ComponentName;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.webkit.JavascriptInterface;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;
import com.chaquo.python.Python;
import com.chaquo.python.android.AndroidPlatform;
import java.lang.ref.WeakReference;
import java.net.HttpURLConnection;
import java.net.URL;

public class MainActivity extends AppCompatActivity {
    private WebView webView;
    private ValueCallback<Uri[]> fileCallback;
    private static WeakReference<MainActivity> current = new WeakReference<>(null);

    // A button of the notification, the lock screen or the headphones
    static void command(String name, long positionMs) {
        MainActivity activity = current.get();
        if (activity == null || activity.webView == null) return;
        activity.runOnUiThread(() -> activity.webView.evaluateJavascript(
                "window.moozMedia && window.moozMedia('" + name + "', " + positionMs + ")", null));
    }

    private final ActivityResultLauncher<Intent> filePicker = registerForActivityResult(
            new ActivityResultContracts.StartActivityForResult(), result -> {
                if (fileCallback == null) return;
                fileCallback.onReceiveValue(WebChromeClient.FileChooserParams.parseResult(
                        result.getResultCode(), result.getData()));
                fileCallback = null;
            });

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        if (!Python.isStarted()) {
            Python.start(new AndroidPlatform(this));
        }
        Python py = Python.getInstance();
        py.getModule("android_entry").callAttr("start_server", 8780);

        current = new WeakReference<>(this);
        webView = new WebView(this);
        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setDatabaseEnabled(true);
        ws.setMediaPlaybackRequiresUserGesture(false);
        ws.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);

        webView.setWebViewClient(new WebViewClient());
        webView.addJavascriptInterface(new Bridge(), "MoozNative");
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback, FileChooserParams params) {
                if (fileCallback != null) fileCallback.onReceiveValue(null);
                fileCallback = callback;
                Intent intent = new Intent(Intent.ACTION_GET_CONTENT);
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                String[] types = params.getAcceptTypes();
                boolean imagesOnly = types.length > 0 && types[0].startsWith("image/");
                intent.setType(imagesOnly ? "image/*" : "*/*");
                try {
                    filePicker.launch(intent);
                } catch (Exception e) {
                    fileCallback = null;
                    return false;
                }
                return true;
            }
        });
        setContentView(webView);

        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 1);
        }
        waitForServerAndLoad();
    }

    private class Bridge {
        // Opens in the phone's browser, where signing in to Spotify and downloading work
        @JavascriptInterface
        public void openExportify() {
            runOnUiThread(() -> {
                try {
                    startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("https://exportify.net/")));
                } catch (Exception ignored) {}
            });
        }

        @JavascriptInterface
        public void setIcon(String color) {
            String chosen = "celeste".equals(color) ? "IconCeleste" : "lila".equals(color) ? "IconLila" : "IconIndigo";
            // Enable the new one first so the app never disappears from the launcher
            setAlias(chosen, true);
            for (String alias : new String[]{"IconIndigo", "IconCeleste", "IconLila"}) {
                if (!alias.equals(chosen)) setAlias(alias, false);
            }
        }

        private void setAlias(String alias, boolean enabled) {
            getPackageManager().setComponentEnabledSetting(
                    new ComponentName(getPackageName(), "com.moozify.app." + alias),
                    enabled ? PackageManager.COMPONENT_ENABLED_STATE_ENABLED
                            : PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
                    PackageManager.DONT_KILL_APP);
        }

        @JavascriptInterface
        public void media(String title, String artist, String coverUrl, boolean playing, double position, double duration) {
            PlaybackService.update(title, artist, coverUrl, playing, (long) (position * 1000), (long) (duration * 1000));
            if (playing && !PlaybackService.running()) {
                runOnUiThread(() -> {
                    try {
                        ContextCompat.startForegroundService(MainActivity.this,
                                new Intent(MainActivity.this, PlaybackService.class));
                    } catch (Exception ignored) {}
                });
            }
        }

        // Used after an update: the new files load when the process starts again
        @JavascriptInterface
        public void shareImage(String base64, String text, String target) {
            runOnUiThread(() -> {
                try {
                    Intent send = new Intent(Intent.ACTION_SEND);
                    send.setType("text/plain");
                    if (!base64.isEmpty() && android.os.Build.VERSION.SDK_INT >= 29) {
                        android.content.ContentValues values = new android.content.ContentValues();
                        values.put("_display_name", "moozify_" + System.currentTimeMillis() + ".png");
                        values.put("mime_type", "image/png");
                        values.put("relative_path", "Pictures/Moozify");
                        Uri uri = getContentResolver().insert(
                            android.provider.MediaStore.Images.Media.EXTERNAL_CONTENT_URI, values);
                        try (java.io.OutputStream out = getContentResolver().openOutputStream(uri)) {
                            out.write(android.util.Base64.decode(base64, android.util.Base64.DEFAULT));
                        }
                        send.setType("image/png");
                        send.putExtra(Intent.EXTRA_STREAM, uri);
                        send.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                    }
                    send.putExtra(Intent.EXTRA_TEXT, text);
                    if ("save".equals(target)) {
                        if (send.hasExtra(Intent.EXTRA_STREAM)) {
                            android.widget.Toast.makeText(getApplicationContext(),
                                "Imagen guardada en Pictures/Moozify", android.widget.Toast.LENGTH_LONG).show();
                            return;
                        }
                    } else if ("whatsapp".equals(target)) {
                        send.setPackage("com.whatsapp");
                    } else if ("instagram".equals(target)) {
                        send.setPackage("com.instagram.android");
                    } else if ("story".equals(target)) {
                        send.setClassName("com.instagram.android",
                            "com.instagram.share.handleractivity.StoryShareHandlerActivity");
                    }
                    if (send.getPackage() != null || send.getComponent() != null) {
                        try {
                            startActivity(send);
                            return;
                        } catch (Exception notThere) {
                            send.setComponent(null);
                            send.setPackage(null);
                        }
                    }
                    startActivity(Intent.createChooser(send, "Compartir"));
                } catch (Exception ignored) {
                }
            });
        }

        @JavascriptInterface
        public void restart() {
            runOnUiThread(() -> {
                stopService(new Intent(MainActivity.this, PlaybackService.class));
                Intent open = getPackageManager().getLaunchIntentForPackage(getPackageName());
                open.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
                startActivity(open);
                Runtime.getRuntime().exit(0);
            });
        }
    }

    private void waitForServerAndLoad() {
        new Thread(() -> {
            for (int i = 0; i < 80; i++) {
                try {
                    HttpURLConnection conn = (HttpURLConnection) new URL("http://127.0.0.1:8780/api/system/ping").openConnection();
                    conn.setConnectTimeout(250);
                    conn.setReadTimeout(250);
                    if (conn.getResponseCode() == 200) {
                        new Handler(Looper.getMainLooper()).post(() -> webView.loadUrl("http://127.0.0.1:8780"));
                        return;
                    }
                } catch (Exception ignored) {}
                try { Thread.sleep(150); } catch (InterruptedException ignored) {}
            }
        }).start();
    }

    @Override
    public void onBackPressed() {
        webView.evaluateJavascript("window.moozifyBack ? window.moozifyBack() : false", handled -> {
            // Leaving to the home screen keeps the music playing
            if (!"true".equals(handled)) moveTaskToBack(true);
        });
    }

    // Android 14 and later tell the app that a screenshot was taken: it offers to share what is on screen
    private Object captureCallback;

    @Override
    protected void onStart() {
        super.onStart();
        if (Build.VERSION.SDK_INT < 34) return;
        android.app.Activity.ScreenCaptureCallback callback = () -> webView.evaluateJavascript(
                "window.moozScreenshot && window.moozScreenshot()", null);
        registerScreenCaptureCallback(getMainExecutor(), callback);
        captureCallback = callback;
    }

    @Override
    protected void onStop() {
        if (Build.VERSION.SDK_INT >= 34 && captureCallback != null) {
            unregisterScreenCaptureCallback((android.app.Activity.ScreenCaptureCallback) captureCallback);
            captureCallback = null;
        }
        super.onStop();
    }

    @Override
    protected void onDestroy() {
        stopService(new Intent(this, PlaybackService.class));
        super.onDestroy();
    }
}
""")

    with open(os.path.join(java_pkg, "PlaybackService.java"), "w", encoding="utf-8") as f:
        f.write("""package com.moozify.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.PowerManager;
import android.support.v4.media.MediaMetadataCompat;
import android.support.v4.media.session.MediaSessionCompat;
import android.support.v4.media.session.PlaybackStateCompat;
import androidx.core.app.NotificationCompat;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;

public class PlaybackService extends Service {
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static PlaybackService instance;
    private static String title = "", artist = "", coverUrl = "";
    private static boolean playing;
    private static long position, duration;

    private PowerManager.WakeLock wakeLock;
    private MediaSessionCompat session;
    private Bitmap cover;
    private String loadedCover = "";

    static boolean running() { return instance != null; }

    static void update(String t, String a, String url, boolean isPlaying, long pos, long dur) {
        MAIN.post(() -> {
            title = t; artist = a; coverUrl = url; playing = isPlaying; position = pos; duration = dur;
            if (instance != null) instance.refresh();
        });
    }

    @Override
    public void onCreate() {
        super.onCreate();
        instance = this;
        if (Build.VERSION.SDK_INT >= 26) {
            getSystemService(NotificationManager.class).createNotificationChannel(
                    new NotificationChannel("playback", "Reproduccion", NotificationManager.IMPORTANCE_LOW));
        }
        session = new MediaSessionCompat(this, "Moozify");
        session.setCallback(new MediaSessionCompat.Callback() {
            @Override public void onPlay() { MainActivity.command("play", 0); }
            @Override public void onPause() { MainActivity.command("pause", 0); }
            @Override public void onStop() { MainActivity.command("pause", 0); }
            @Override public void onSkipToNext() { MainActivity.command("next", 0); }
            @Override public void onSkipToPrevious() { MainActivity.command("prev", 0); }
            @Override public void onSeekTo(long pos) { MainActivity.command("seek", pos); }
        });
        session.setSessionActivity(openApp());
        session.setActive(true);
        Notification notification = build();
        if (Build.VERSION.SDK_INT >= 29) {
            startForeground(1, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK);
        } else {
            startForeground(1, notification);
        }
        wakeLock = getSystemService(PowerManager.class)
                .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "moozify:playback");
        wakeLock.setReferenceCounted(false);
        wakeLock.acquire();
        if (!title.isEmpty()) refresh();
    }

    // Paused for a while: stop keeping the phone awake (a short gap happens between songs)
    private final Runnable sleep = () -> {
        if (wakeLock.isHeld()) wakeLock.release();
    };

    private PendingIntent openApp() {
        return PendingIntent.getActivity(this, 0,
                new Intent(this, MainActivity.class).setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_IMMUTABLE);
    }

    private NotificationCompat.Action button(int icon, String label, String command, int code) {
        PendingIntent press = PendingIntent.getService(this, code,
                new Intent(this, PlaybackService.class).setAction(command), PendingIntent.FLAG_IMMUTABLE);
        return new NotificationCompat.Action(icon, label, press);
    }

    private Notification build() {
        NotificationCompat.Builder builder = new NotificationCompat.Builder(this, "playback")
                .setSmallIcon(android.R.drawable.ic_media_play)
                .setContentIntent(openApp())
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
                .setOnlyAlertOnce(true)
                .setOngoing(true);
        if (title.isEmpty()) {
            return builder.setContentTitle("Moozify").setContentText("Activo en segundo plano").build();
        }
        return builder
                .setContentTitle(title)
                .setContentText(artist)
                .setLargeIcon(cover)
                .addAction(button(android.R.drawable.ic_media_previous, "Anterior", "prev", 1))
                .addAction(playing
                        ? button(android.R.drawable.ic_media_pause, "Pausar", "pause", 2)
                        : button(android.R.drawable.ic_media_play, "Reproducir", "play", 3))
                .addAction(button(android.R.drawable.ic_media_next, "Siguiente", "next", 4))
                .setStyle(new androidx.media.app.NotificationCompat.MediaStyle()
                        .setMediaSession(session.getSessionToken())
                        .setShowActionsInCompactView(0, 1, 2))
                .build();
    }

    private void refresh() {
        MAIN.removeCallbacks(sleep);
        if (playing) wakeLock.acquire();
        else MAIN.postDelayed(sleep, 10 * 60 * 1000);
        if (!coverUrl.equals(loadedCover)) {
            loadedCover = coverUrl;
            cover = null;
            loadCover(coverUrl);
        }
        MediaMetadataCompat.Builder meta = new MediaMetadataCompat.Builder()
                .putString(MediaMetadataCompat.METADATA_KEY_TITLE, title)
                .putString(MediaMetadataCompat.METADATA_KEY_ARTIST, artist)
                .putLong(MediaMetadataCompat.METADATA_KEY_DURATION, duration);
        if (cover != null) meta.putBitmap(MediaMetadataCompat.METADATA_KEY_ALBUM_ART, cover);
        session.setMetadata(meta.build());
        session.setPlaybackState(new PlaybackStateCompat.Builder()
                .setActions(PlaybackStateCompat.ACTION_PLAY | PlaybackStateCompat.ACTION_PAUSE
                        | PlaybackStateCompat.ACTION_PLAY_PAUSE | PlaybackStateCompat.ACTION_SKIP_TO_NEXT
                        | PlaybackStateCompat.ACTION_SKIP_TO_PREVIOUS | PlaybackStateCompat.ACTION_SEEK_TO)
                .setState(playing ? PlaybackStateCompat.STATE_PLAYING : PlaybackStateCompat.STATE_PAUSED,
                        position, playing ? 1f : 0f)
                .build());
        getSystemService(NotificationManager.class).notify(1, build());
    }

    private void loadCover(String url) {
        if (url.isEmpty()) return;
        new Thread(() -> {
            try {
                HttpURLConnection conn = (HttpURLConnection) new URL(url).openConnection();
                conn.setConnectTimeout(4000);
                conn.setReadTimeout(8000);
                try (InputStream in = conn.getInputStream()) {
                    Bitmap image = BitmapFactory.decodeStream(in);
                    if (image == null) return;
                    if (image.getWidth() > 512) {
                        image = Bitmap.createScaledBitmap(image, 512, 512 * image.getHeight() / image.getWidth(), true);
                    }
                    Bitmap ready = image;
                    MAIN.post(() -> {
                        if (instance != PlaybackService.this || !url.equals(loadedCover)) return;
                        cover = ready;
                        refresh();
                    });
                }
            } catch (Exception ignored) {}
        }).start();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && intent.getAction() != null) MainActivity.command(intent.getAction(), 0);
        return START_NOT_STICKY;
    }

    @Override
    public void onTaskRemoved(Intent rootIntent) {
        stopSelf();
    }

    @Override
    public void onDestroy() {
        instance = null;
        MAIN.removeCallbacks(sleep);
        session.release();
        if (wakeLock != null && wakeLock.isHeld()) wakeLock.release();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
""")

    env = os.environ.copy()
    env["ANDROID_HOME"] = android_sdk
    env["ANDROID_SDK_ROOT"] = android_sdk
    env["JAVA_HOME"] = java_home
    if os.name == "nt":
        # Antivirus that inspect HTTPS: trust what Windows trusts (verification stays on)
        env["JAVA_TOOL_OPTIONS"] = f"{env.get('JAVA_TOOL_OPTIONS', '')} -Djavax.net.ssl.trustStoreType=Windows-ROOT".strip()

    print("\nCompilando APK (puede tardar 3-6 minutos la primera vez mientras descarga dependencias)...\n")
    subprocess.check_call([gradle_bat, "assembleRelease", "--no-daemon"], cwd=BUILD_DIR, env=env)

    built_apk = os.path.join(BUILD_DIR, "app", "build", "outputs", "apk", "release", "app-release.apk")
    if os.path.exists(built_apk):
        shutil.copy2(built_apk, OUT_APK)
        print(f"\n==========================================================")
        print(f"[EXITO] APK generado en: {OUT_APK}")
        print(f"Pasalo a tu celular e instalalo directamente.")
        print(f"==========================================================")
    else:
        print("[ERROR] Gradle termino pero no se encontro app-release.apk.")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("\n[ERROR INESPERADO]")
        traceback.print_exc()
