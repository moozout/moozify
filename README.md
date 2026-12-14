# Moozify

Reproductor de música libre para tu casa: busca canciones y podcasts, muestra la letra,
guarda para escuchar sin conexión y deja controlar la reproducción desde otro aparato de
la misma red. No necesita cuentas: cada persona tiene su perfil, con su foto y sus playlists,
guardado en tu propio equipo.

## Qué trae

- Interfaz en español e inglés (*English interface available*)
- Playlists, Me gusta, cola, modos de repetición y estadísticas
- Letra sincronizada y tarjetas para compartirla
- Podcasts, con video, capítulos y velocidad
- Descargas para escuchar sin internet
- Traslado de playlists desde otros servicios
- "Escuchando..." en Discord (solo en la PC)

## Instalar

### Windows
Instala Python 3.12 y ejecuta `Moozify.pyw`. La primera vez instala lo que le falta.

### Android
Descarga el APK de la sección **Releases**, o compílalo tú con `Compilar_APK.bat`.

### Servidor Linux (Debian)
```bash
./instalar_servidor_debian.sh
```
Luego abre `http://IP-del-servidor:8780` desde cualquier aparato de tu red y escribe el PIN.

### Termux
```bash
chmod +x iniciar_android.sh
./iniciar_android.sh
```

## Aviso

Moozify no incluye música. Obtiene el audio de fuentes de terceros mediante `yt-dlp` y
`ytmusicapi`; descargarlo o reproducirlo puede ir contra las condiciones de esos servicios.
Úsalo bajo tu responsabilidad y respeta los derechos de autor de tu país.

Moozify no está afiliado a YouTube, Spotify, Discord ni a ningún otro servicio. Las marcas
son de sus dueños.

## Licencia

MIT. Mira el archivo `LICENSE`.
