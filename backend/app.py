"""
PetHub - Prototipo EFSRT
Plataforma para reportar y encontrar mascotas perdidas (Lima)
Stack: Python + Flask + SQLite (pethub.db se crea sola)
"""

import os
import secrets
import time
import hashlib
import hmac
import re
import sqlite3
import uuid
import base64
import json, urllib, urllib.request, urllib.error, urllib.parse, smtplib
from concurrent.futures import ThreadPoolExecutor, as_completed
from io import BytesIO
from email.message import EmailMessage

# Carga opcional de variables locales desde .env sin sobrescribir el entorno de Windows.
def _load_local_env():
    env_path = os.path.join(os.path.dirname(__file__), '.env')
    if not os.path.isfile(env_path):
        return
    try:
        with open(env_path, 'r', encoding='utf-8-sig') as env_file:
            for raw_line in env_file:
                line = raw_line.strip()
                if not line or line.startswith('#') or '=' not in line:
                    continue
                key, value = line.split('=', 1)
                key = key.strip()
                value = value.strip().strip('"').strip("'")
                if key and key.replace('_', '').isalnum():
                    os.environ.setdefault(key, value)
    except OSError:
        pass

_load_local_env()
from PIL import Image
import qrcode
from datetime import datetime
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash
from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, g, send_from_directory, stream_with_context
)

# ---------------------------------------------------------------------------
# Configuración
# ---------------------------------------------------------------------------
app = Flask(__name__)
# La clave puede configurarse mediante variable de entorno en despliegue.
# El valor de respaldo es únicamente para desarrollo local.
app.secret_key = os.environ.get("PETHUB_SECRET_KEY", "pethub-local-dev-key-change-before-deploy")
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=os.environ.get("PETHUB_HTTPS", "0") == "1")
app.config["UPLOAD_FOLDER"] = os.path.join(os.path.dirname(__file__), "static", "uploads")
app.config["MAX_CONTENT_LENGTH"] = 110 * 1024 * 1024  # Hasta 10 imágenes de 10 MB cada una

# Protección CSRF local: cada formulario y petición POST debe enviar un token de sesión.
@app.context_processor
def inject_csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return {"csrf_token": token}

@app.before_request
def protect_post_requests():
    if request.method != "POST":
        return None
    expected = session.get("_csrf_token")
    supplied = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
    if not expected or not supplied or not hmac.compare_digest(str(expected), str(supplied)):
        return ("La solicitud expiró o no es válida. Recarga la página e inténtalo nuevamente.", 400)
    return None


@app.before_request
def control_guest_access():
    """Invitados: solo bienvenida/feed y archivos públicos; el resto exige cuenta."""
    endpoint = request.endpoint or ""
    # Se comprueba primero el modo invitado para evitar que una sesión antigua
    # permita entrar por error a rutas privadas.
    if session.get("guest_mode") and not session.get("user_id"):
        guest_allowed = {"index", "welcome", "continue_as_guest", "login", "registro",
                         "terminos", "privacidad", "robots", "sitemap", "health",
                         "uploaded_file", "static"}
        if endpoint in guest_allowed or endpoint.startswith("static"):
            return None
        flash("Para acceder a esta sección necesitas iniciar sesión o crear una cuenta.", "info")
        return redirect(url_for("login", next=request.path))
    if session.get("user_id"):
        return None
    pre_auth = {"welcome", "continue_as_guest", "login", "registro", "terminos",
                "privacidad", "robots", "sitemap", "health", "uploaded_file", "static",
                "index"}
    if endpoint in pre_auth or endpoint.startswith("static"):
        if endpoint == "index":
            return redirect(url_for("welcome"))
        return None
    if session.get("verification_uid") and endpoint in {
        "verificar_cuenta", "enviar_codigo_verificacion",
        "actualizar_correo_verificacion", "actualizar_telefono_verificacion",
        "reenviar_codigos_verificacion"
    }:
        return None
    return redirect(url_for("welcome"))

# Limitador sencillo para intentos de acceso en el entorno local.
_LOGIN_ATTEMPTS = {}
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}
DEMO_PAYMENTS_ENABLED = False  # Revisión 41: se desactiva el pago simulado

DATABASE = os.path.join(os.path.dirname(__file__), "pethub.db")

# ---------------------------------------------------------------------------
# Base de datos
# ---------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
        g.db.execute("PRAGMA busy_timeout = 5000")
        g.db.execute("PRAGMA cache_size = -16000")
        g.db.execute("PRAGMA temp_store = MEMORY")
    return g.db


@app.teardown_appcontext
def close_db(error):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Crea las tablas si no existen (9 tablas según el DER corregido)."""
    db = get_db()
    db.executescript("""
        CREATE TABLE IF NOT EXISTS rol (
            id_rol INTEGER PRIMARY KEY,
            nombre TEXT NOT NULL UNIQUE
        );

        CREATE TABLE IF NOT EXISTS usuario (
            id_usuario INTEGER PRIMARY KEY AUTOINCREMENT,
            id_rol INTEGER NOT NULL DEFAULT 2,
            nombre TEXT NOT NULL,
            correo TEXT NOT NULL UNIQUE,
            telefono TEXT,
            contrasena TEXT NOT NULL,
            fecha_registro TEXT NOT NULL,
            FOREIGN KEY (id_rol) REFERENCES rol(id_rol)
        );

        CREATE TABLE IF NOT EXISTS distrito (
            id_distrito INTEGER PRIMARY KEY AUTOINCREMENT,
            nombre TEXT NOT NULL UNIQUE
        );

        CREATE TABLE IF NOT EXISTS reporte (
            id_reporte INTEGER PRIMARY KEY AUTOINCREMENT,
            id_usuario INTEGER NOT NULL,
            tipo TEXT NOT NULL CHECK(tipo IN ('perdida', 'encontrada')),
            nombre_mascota TEXT,
            especie TEXT NOT NULL,
            raza TEXT,
            color TEXT,
            sexo TEXT,
            edad_aprox TEXT,
            descripcion TEXT,
            estado TEXT NOT NULL DEFAULT 'activo'
                CHECK(estado IN ('activo', 'observado', 'cerrado')),
            fecha_evento TEXT NOT NULL,
            fecha_publicacion TEXT NOT NULL,
            FOREIGN KEY (id_usuario) REFERENCES usuario(id_usuario)
        );

        CREATE TABLE IF NOT EXISTS ubicacion (
            id_ubicacion INTEGER PRIMARY KEY AUTOINCREMENT,
            id_reporte INTEGER NOT NULL UNIQUE,
            id_distrito INTEGER NOT NULL,
            referencia TEXT,
            FOREIGN KEY (id_reporte) REFERENCES reporte(id_reporte),
            FOREIGN KEY (id_distrito) REFERENCES distrito(id_distrito)
        );

        CREATE TABLE IF NOT EXISTS foto (
            id_foto INTEGER PRIMARY KEY AUTOINCREMENT,
            id_reporte INTEGER NOT NULL,
            url TEXT NOT NULL,
            orden INTEGER NOT NULL DEFAULT 1,
            FOREIGN KEY (id_reporte) REFERENCES reporte(id_reporte)
        );

        CREATE TABLE IF NOT EXISTS contacto (
            id_contacto INTEGER PRIMARY KEY AUTOINCREMENT,
            id_reporte INTEGER NOT NULL,
            id_usuario INTEGER NOT NULL,
            mensaje TEXT NOT NULL,
            fecha TEXT NOT NULL,
            FOREIGN KEY (id_reporte) REFERENCES reporte(id_reporte),
            FOREIGN KEY (id_usuario) REFERENCES usuario(id_usuario)
        );

        CREATE TABLE IF NOT EXISTS alerta (
            id_alerta INTEGER PRIMARY KEY AUTOINCREMENT,
            id_usuario INTEGER NOT NULL,
            id_reporte INTEGER,
            mensaje TEXT NOT NULL,
            leida INTEGER NOT NULL DEFAULT 0,
            fecha TEXT NOT NULL,
            FOREIGN KEY (id_usuario) REFERENCES usuario(id_usuario),
            FOREIGN KEY (id_reporte) REFERENCES reporte(id_reporte)
        );

        CREATE TABLE IF NOT EXISTS reporte_busqueda (
            id_rb INTEGER PRIMARY KEY AUTOINCREMENT,
            id_usuario INTEGER NOT NULL,
            id_distrito INTEGER,
            tipo TEXT,
            especie TEXT,
            color TEXT,
            fecha_generacion TEXT NOT NULL,
            total_resultados INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (id_usuario) REFERENCES usuario(id_usuario),
            FOREIGN KEY (id_distrito) REFERENCES distrito(id_distrito)
        );
    """)

    # Chat privado entre usuarios (mensajes independientes del muro del reporte).
    db.execute("""CREATE TABLE IF NOT EXISTS conversacion (
        id_conversacion INTEGER PRIMARY KEY AUTOINCREMENT,
        id_reporte INTEGER,
        id_usuario1 INTEGER NOT NULL,
        id_usuario2 INTEGER NOT NULL,
        fecha_creacion TEXT NOT NULL,
        UNIQUE(id_reporte, id_usuario1, id_usuario2),
        FOREIGN KEY (id_reporte) REFERENCES reporte(id_reporte),
        FOREIGN KEY (id_usuario1) REFERENCES usuario(id_usuario),
        FOREIGN KEY (id_usuario2) REFERENCES usuario(id_usuario)
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS mensaje_privado (
        id_mensaje INTEGER PRIMARY KEY AUTOINCREMENT,
        id_conversacion INTEGER NOT NULL,
        id_usuario INTEGER NOT NULL,
        mensaje TEXT NOT NULL,
        fecha TEXT NOT NULL,
        FOREIGN KEY (id_conversacion) REFERENCES conversacion(id_conversacion),
        FOREIGN KEY (id_usuario) REFERENCES usuario(id_usuario)
    )""")

    # Solicitudes para ampliar el destacado (prototipo, sin cobro real).
    db.execute("""CREATE TABLE IF NOT EXISTS solicitud_destacado (
        id_solicitud INTEGER PRIMARY KEY AUTOINCREMENT,
        id_reporte INTEGER NOT NULL,
        id_usuario INTEGER NOT NULL,
        fecha_solicitud TEXT NOT NULL,
        estado TEXT NOT NULL DEFAULT 'pendiente' CHECK(estado IN ('pendiente','aprobada','rechazada')),
        fecha_resolucion TEXT,
        FOREIGN KEY (id_reporte) REFERENCES reporte(id_reporte),
        FOREIGN KEY (id_usuario) REFERENCES usuario(id_usuario)
    )""")
    columnas_ubicacion = [row[1] for row in db.execute("PRAGMA table_info(ubicacion)").fetchall()]
    if "latitud" not in columnas_ubicacion:
        db.execute("ALTER TABLE ubicacion ADD COLUMN latitud REAL")
    if "longitud" not in columnas_ubicacion:
        db.execute("ALTER TABLE ubicacion ADD COLUMN longitud REAL")

    columnas_usuario = [row[1] for row in db.execute("PRAGMA table_info(usuario)").fetchall()]
    if "dni_hash" not in columnas_usuario:
        db.execute("ALTER TABLE usuario ADD COLUMN dni_hash TEXT")
    if "vip_hasta" not in columnas_usuario:
        db.execute("ALTER TABLE usuario ADD COLUMN vip_hasta TEXT")

    columnas_reporte = [row[1] for row in db.execute("PRAGMA table_info(reporte)").fetchall()]
    if "destacado_hasta" not in columnas_reporte:
        db.execute("ALTER TABLE reporte ADD COLUMN destacado_hasta TEXT")
    if "destacado_gratis_hasta" not in columnas_reporte:
        db.execute("ALTER TABLE reporte ADD COLUMN destacado_gratis_hasta TEXT")

    # Módulos sociales (perfil, comunidades, publicaciones, reacciones y membresías).
    db.execute("CREATE TABLE IF NOT EXISTS perfil (id_usuario INTEGER PRIMARY KEY, bio TEXT DEFAULT '', distrito TEXT DEFAULT '', foto TEXT DEFAULT '', mostrar_telefono INTEGER NOT NULL DEFAULT 0, notificaciones INTEGER NOT NULL DEFAULT 1, alertas_zona INTEGER NOT NULL DEFAULT 1, FOREIGN KEY(id_usuario) REFERENCES usuario(id_usuario))")
    perfil_cols=[row[1] for row in db.execute('PRAGMA table_info(perfil)').fetchall()]
    if 'mostrar_telefono' not in perfil_cols: db.execute('ALTER TABLE perfil ADD COLUMN mostrar_telefono INTEGER NOT NULL DEFAULT 0')
    if 'notificaciones' not in perfil_cols: db.execute('ALTER TABLE perfil ADD COLUMN notificaciones INTEGER NOT NULL DEFAULT 1')
    if 'alertas_zona' not in perfil_cols: db.execute('ALTER TABLE perfil ADD COLUMN alertas_zona INTEGER NOT NULL DEFAULT 1')
    db.execute("CREATE TABLE IF NOT EXISTS comunidad (id_comunidad INTEGER PRIMARY KEY AUTOINCREMENT, nombre TEXT NOT NULL UNIQUE, descripcion TEXT NOT NULL, categoria TEXT NOT NULL DEFAULT 'Mascotas', creado TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS comunidad_miembro (id_comunidad INTEGER NOT NULL, id_usuario INTEGER NOT NULL, fecha TEXT NOT NULL, PRIMARY KEY(id_comunidad,id_usuario), FOREIGN KEY(id_comunidad) REFERENCES comunidad(id_comunidad), FOREIGN KEY(id_usuario) REFERENCES usuario(id_usuario))")
    db.execute("CREATE TABLE IF NOT EXISTS comunidad_post (id_post INTEGER PRIMARY KEY AUTOINCREMENT, id_comunidad INTEGER NOT NULL, id_usuario INTEGER NOT NULL, texto TEXT NOT NULL, fecha TEXT NOT NULL, FOREIGN KEY(id_comunidad) REFERENCES comunidad(id_comunidad), FOREIGN KEY(id_usuario) REFERENCES usuario(id_usuario))")
    db.execute("CREATE TABLE IF NOT EXISTS reaccion (id_reaccion INTEGER PRIMARY KEY AUTOINCREMENT, id_reporte INTEGER NOT NULL, id_usuario INTEGER NOT NULL, tipo TEXT DEFAULT 'like', UNIQUE(id_reporte,id_usuario), FOREIGN KEY(id_reporte) REFERENCES reporte(id_reporte), FOREIGN KEY(id_usuario) REFERENCES usuario(id_usuario))")
    db.execute("CREATE TABLE IF NOT EXISTS comentario (id_comentario INTEGER PRIMARY KEY AUTOINCREMENT, id_reporte INTEGER NOT NULL, id_usuario INTEGER NOT NULL, texto TEXT NOT NULL, fecha TEXT NOT NULL, FOREIGN KEY(id_reporte) REFERENCES reporte(id_reporte), FOREIGN KEY(id_usuario) REFERENCES usuario(id_usuario))")
    # Juego Fusiona Mascotas y puntos de la comunidad (rankings separados).
    db.execute("CREATE TABLE IF NOT EXISTS pet_game_inventory (id_usuario INTEGER NOT NULL, nivel INTEGER NOT NULL, cantidad INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(id_usuario,nivel), FOREIGN KEY(id_usuario) REFERENCES usuario(id_usuario))")
    db.execute("CREATE TABLE IF NOT EXISTS pet_game_stats (id_usuario INTEGER PRIMARY KEY, puntos INTEGER NOT NULL DEFAULT 0, monedas INTEGER NOT NULL DEFAULT 0, fusiones INTEGER NOT NULL DEFAULT 0, max_nivel INTEGER NOT NULL DEFAULT 1, FOREIGN KEY(id_usuario) REFERENCES usuario(id_usuario))")
    db.execute("CREATE TABLE IF NOT EXISTS comunidad_puntos_evento (id_evento INTEGER PRIMARY KEY AUTOINCREMENT, id_usuario INTEGER NOT NULL, tipo TEXT NOT NULL, referencia TEXT NOT NULL, puntos INTEGER NOT NULL, fecha TEXT NOT NULL, UNIQUE(id_usuario,tipo,referencia), FOREIGN KEY(id_usuario) REFERENCES usuario(id_usuario))")
    db.execute("CREATE TABLE IF NOT EXISTS pet_game_evento (id_evento INTEGER PRIMARY KEY AUTOINCREMENT, id_usuario INTEGER NOT NULL, tipo TEXT NOT NULL, referencia TEXT NOT NULL, puntos INTEGER NOT NULL, fecha TEXT NOT NULL, UNIQUE(id_usuario,tipo,referencia), FOREIGN KEY(id_usuario) REFERENCES usuario(id_usuario))")
    db.execute("CREATE TABLE IF NOT EXISTS pet_game_claim (id_usuario INTEGER PRIMARY KEY, fecha TEXT NOT NULL, FOREIGN KEY(id_usuario) REFERENCES usuario(id_usuario))")
    db.execute("CREATE TABLE IF NOT EXISTS virtual_pet (id_usuario INTEGER PRIMARY KEY, nombre TEXT NOT NULL DEFAULT 'Mi mascota', especie TEXT NOT NULL DEFAULT 'perro', emoji TEXT NOT NULL DEFAULT '🐶', energia INTEGER NOT NULL DEFAULT 80, hambre INTEGER NOT NULL DEFAULT 20, higiene INTEGER NOT NULL DEFAULT 80, felicidad INTEGER NOT NULL DEFAULT 80, fecha_cuidado TEXT NOT NULL DEFAULT '', FOREIGN KEY(id_usuario) REFERENCES usuario(id_usuario))")
    db.execute("CREATE TABLE IF NOT EXISTS pet_achievements (id_usuario INTEGER NOT NULL, logro TEXT NOT NULL, fecha TEXT NOT NULL, PRIMARY KEY(id_usuario,logro), FOREIGN KEY(id_usuario) REFERENCES usuario(id_usuario))")
    virtual_cols=[row[1] for row in db.execute('PRAGMA table_info(virtual_pet)').fetchall()]
    for col in ('last_feed','last_play','last_clean','last_rest'):
        if col not in virtual_cols: db.execute("ALTER TABLE virtual_pet ADD COLUMN " + col + " TEXT DEFAULT ''")
    # La mascota virtual ahora representa la racha de visitas diarias.
    virtual_cols=[row[1] for row in db.execute('PRAGMA table_info(virtual_pet)').fetchall()]
    for col, definition in (('racha_dias', "INTEGER NOT NULL DEFAULT 0"), ('ultimo_ingreso', "TEXT DEFAULT ''"), ('dias_totales', "INTEGER NOT NULL DEFAULT 0")):
        if col not in virtual_cols:
            db.execute(f"ALTER TABLE virtual_pet ADD COLUMN {col} {definition}")
    db.execute("CREATE TABLE IF NOT EXISTS shop_orders (id_pedido INTEGER PRIMARY KEY AUTOINCREMENT, id_usuario INTEGER NOT NULL, productos TEXT NOT NULL, total REAL NOT NULL, estado TEXT NOT NULL DEFAULT 'pendiente de comprobante', fecha TEXT NOT NULL, FOREIGN KEY(id_usuario) REFERENCES usuario(id_usuario))")

    # Revisión 32: suscripciones, pagos Yape, moderación, bloqueos y verificación.
    db.executescript("""
    CREATE TABLE IF NOT EXISTS suscripcion (id_suscripcion INTEGER PRIMARY KEY AUTOINCREMENT, id_usuario INTEGER NOT NULL, inicio TEXT NOT NULL, fin TEXT NOT NULL, estado TEXT NOT NULL DEFAULT 'activa', pago_id INTEGER, FOREIGN KEY(id_usuario) REFERENCES usuario(id_usuario));
    CREATE TABLE IF NOT EXISTS pago_suscripcion (id_pago INTEGER PRIMARY KEY AUTOINCREMENT, id_usuario INTEGER NOT NULL, monto REAL NOT NULL DEFAULT 10, comprobante TEXT, estado TEXT NOT NULL DEFAULT 'pendiente' CHECK(estado IN ('pendiente','aprobado','rechazado')), creado TEXT NOT NULL, resuelto TEXT, resuelto_por INTEGER, FOREIGN KEY(id_usuario) REFERENCES usuario(id_usuario));
    CREATE TABLE IF NOT EXISTS pago_vip (id_pago_vip INTEGER PRIMARY KEY AUTOINCREMENT,id_usuario INTEGER NOT NULL,id_reporte INTEGER NOT NULL,monto REAL NOT NULL DEFAULT 10,metodo TEXT NOT NULL,estado TEXT NOT NULL DEFAULT 'aprobado',creado TEXT NOT NULL,vence TEXT NOT NULL,FOREIGN KEY(id_usuario) REFERENCES usuario(id_usuario),FOREIGN KEY(id_reporte) REFERENCES reporte(id_reporte));
    CREATE TABLE IF NOT EXISTS reporte_denuncia (id_denuncia INTEGER PRIMARY KEY AUTOINCREMENT, id_reporte INTEGER NOT NULL, id_usuario INTEGER NOT NULL, motivo TEXT NOT NULL, detalle TEXT DEFAULT '', estado TEXT NOT NULL DEFAULT 'pendiente', creado TEXT NOT NULL, FOREIGN KEY(id_reporte) REFERENCES reporte(id_reporte), FOREIGN KEY(id_usuario) REFERENCES usuario(id_usuario), UNIQUE(id_reporte,id_usuario));
    CREATE TABLE IF NOT EXISTS usuario_bloqueo (id_bloqueo INTEGER PRIMARY KEY AUTOINCREMENT, bloqueador INTEGER NOT NULL, bloqueado INTEGER NOT NULL, creado TEXT NOT NULL, UNIQUE(bloqueador,bloqueado), CHECK(bloqueador != bloqueado), FOREIGN KEY(bloqueador) REFERENCES usuario(id_usuario), FOREIGN KEY(bloqueado) REFERENCES usuario(id_usuario));
    CREATE TABLE IF NOT EXISTS verificacion_usuario (id_usuario INTEGER PRIMARY KEY, correo_verificado INTEGER NOT NULL DEFAULT 0, telefono_verificado INTEGER NOT NULL DEFAULT 0, actualizado TEXT, requiere_codigos INTEGER NOT NULL DEFAULT 0, FOREIGN KEY(id_usuario) REFERENCES usuario(id_usuario));
    CREATE TABLE IF NOT EXISTS codigo_verificacion (id_codigo INTEGER PRIMARY KEY AUTOINCREMENT, id_usuario INTEGER NOT NULL, canal TEXT NOT NULL CHECK(canal IN ('correo','sms','whatsapp')), codigo_hash TEXT NOT NULL, creado TEXT NOT NULL, vence TEXT NOT NULL, intentos INTEGER NOT NULL DEFAULT 0, usado TEXT, UNIQUE(id_usuario,canal), FOREIGN KEY(id_usuario) REFERENCES usuario(id_usuario));
    CREATE TABLE IF NOT EXISTS recuperacion_clave (id_recuperacion INTEGER PRIMARY KEY AUTOINCREMENT, id_usuario INTEGER NOT NULL, codigo_hash TEXT NOT NULL, creado TEXT NOT NULL, vence TEXT NOT NULL, intentos INTEGER NOT NULL DEFAULT 0, usado TEXT, FOREIGN KEY(id_usuario) REFERENCES usuario(id_usuario));
    CREATE TABLE IF NOT EXISTS auditoria_admin (id_evento INTEGER PRIMARY KEY AUTOINCREMENT, id_admin INTEGER NOT NULL, accion TEXT NOT NULL, objetivo TEXT, fecha TEXT NOT NULL, FOREIGN KEY(id_admin) REFERENCES usuario(id_usuario));
    """)
    db.execute("INSERT OR IGNORE INTO verificacion_usuario(id_usuario) SELECT id_usuario FROM usuario")
    usuario_cols = [row[1] for row in db.execute("PRAGMA table_info(usuario)").fetchall()]
    if "marketing_opt_in" not in usuario_cols:
        db.execute("ALTER TABLE usuario ADD COLUMN marketing_opt_in INTEGER NOT NULL DEFAULT 0")
    if "marketing_opt_in_at" not in usuario_cols:
        db.execute("ALTER TABLE usuario ADD COLUMN marketing_opt_in_at TEXT")
    ver_cols = [row[1] for row in db.execute("PRAGMA table_info(verificacion_usuario)").fetchall()]
    if "requiere_codigos" not in ver_cols:
        db.execute("ALTER TABLE verificacion_usuario ADD COLUMN requiere_codigos INTEGER NOT NULL DEFAULT 0")
    # Las cuentas anteriores a la activación del sistema conservan su acceso; solo las nuevas exigen OTP.
    db.execute("UPDATE verificacion_usuario SET correo_verificado=1,telefono_verificado=1 WHERE requiere_codigos=0 AND actualizado IS NULL")
    report_cols=[row[1] for row in db.execute("PRAGMA table_info(reporte)").fetchall()]
    if "recuperado" not in report_cols:
        db.execute("ALTER TABLE reporte ADD COLUMN recuperado INTEGER NOT NULL DEFAULT 0")
    if "fecha_recuperado" not in report_cols:
        db.execute("ALTER TABLE reporte ADD COLUMN fecha_recuperado TEXT")

    # Perfil extendido sin alterar datos existentes.
    db.execute("INSERT OR IGNORE INTO perfil(id_usuario) SELECT id_usuario FROM usuario")
    grupos = [('Amantes de los perros','Fotos, consejos y experiencias para quienes viven con perritos.','Perros'),('Amantes de los gatos','Comunidad gatuna para compartir cuidados y ocurrencias.','Gatos'),('Rescatistas de Lima','Apoyo comunitario para rescates, hogares temporales y adopciones responsables.','Rescate'),('Mascotas perdidas y encontradas','Ayudemos a compartir avisos y encontrar familias.','Ayuda'),('Veterinaria y cuidados','Consejos generales de bienestar y cuidado animal.','Cuidados')]
    for nombre,desc,cat in grupos:
        db.execute('INSERT OR IGNORE INTO comunidad(nombre,descripcion,categoria,creado) VALUES(?,?,?,?)',(nombre,desc,cat,datetime.now().isoformat(timespec='seconds')))

    # Backfill community ranking for reports created before the ranking module.
    db.execute("INSERT OR IGNORE INTO comunidad_puntos_evento(id_usuario,tipo,referencia,puntos,fecha) SELECT id_usuario,'reporte',CAST(id_reporte AS TEXT),15,fecha_publicacion FROM reporte")
    db.execute("INSERT OR IGNORE INTO comunidad_puntos_evento(id_usuario,tipo,referencia,puntos,fecha) SELECT id_usuario,'comunidad_join',CAST(id_comunidad AS TEXT),5,fecha FROM comunidad_miembro")
    db.execute("INSERT OR IGNORE INTO comunidad_puntos_evento(id_usuario,tipo,referencia,puntos,fecha) SELECT id_usuario,'comunidad_post',CAST(id_post AS TEXT),5,fecha FROM comunidad_post")

    # Roles por defecto
    db.execute("INSERT OR IGNORE INTO rol (id_rol, nombre) VALUES (1, 'administrador')")
    db.execute("INSERT OR IGNORE INTO rol (id_rol, nombre) VALUES (2, 'usuario')")

    # Distritos de Lima (catálogo)
    distritos = [
        "Ate", "Barranco", "Breña", "Carabayllo", "Chaclacayo", "Chorrillos",
        "Cieneguilla", "Comas", "El Agustino", "Independencia", "Jesús María",
        "La Molina", "La Victoria", "Lima", "Lince", "Los Olivos", "Lurigancho",
        "Lurín", "Magdalena del Mar", "Miraflores", "Pachacámac", "Pueblo Libre",
        "Puente Piedra", "Punta Hermosa", "Rímac", "San Borja", "San Isidro",
        "San Juan de Lurigancho", "San Juan de Miraflores", "San Luis",
        "San Martín de Porres", "San Miguel", "Santa Anita", "Santiago de Surco",
        "Surquillo", "Villa El Salvador", "Villa María del Triunfo", "Callao"
    ]
    for d in distritos:
        db.execute("INSERT OR IGNORE INTO distrito (nombre) VALUES (?)", (d,))

    # Usuario administrador de prueba (correo: admin@pethub.pe / clave: admin123)
    admin = db.execute("SELECT id_usuario FROM usuario WHERE correo = ?", ("admin@pethub.pe",)).fetchone()
    if not admin:
        db.execute(
            """INSERT INTO usuario (id_rol, nombre, correo, telefono, contrasena, fecha_registro)
               VALUES (1, 'Administrador', 'admin@pethub.pe', '999000111', ?, ?)""",
            (generate_password_hash(os.environ.get("PETHUB_ADMIN_PASSWORD") or "admin123"), datetime.now().isoformat(timespec="seconds"))
        )

    # Índices para mantener ágiles el feed, mapas, conversaciones y notificaciones.
    db.execute("CREATE INDEX IF NOT EXISTS idx_reporte_estado_fecha ON reporte(estado, fecha_publicacion DESC)")
    db.execute("CREATE INDEX IF NOT EXISTS idx_reporte_usuario_fecha ON reporte(id_usuario, fecha_publicacion DESC)")
    db.execute("CREATE INDEX IF NOT EXISTS idx_ubicacion_distrito ON ubicacion(id_distrito)")
    db.execute("CREATE INDEX IF NOT EXISTS idx_foto_reporte_orden ON foto(id_reporte, orden)")
    db.execute("CREATE INDEX IF NOT EXISTS idx_mensaje_conversacion_fecha ON mensaje_privado(id_conversacion, fecha)")
    alerta_cols = [row[1] for row in db.execute("PRAGMA table_info(alerta)").fetchall()]
    if "enlace" not in alerta_cols:
        db.execute("ALTER TABLE alerta ADD COLUMN enlace TEXT")
    db.execute("CREATE INDEX IF NOT EXISTS idx_alerta_usuario_fecha ON alerta(id_usuario, fecha DESC)")
    db.execute("UPDATE pago_vip SET monto=10 WHERE estado='pendiente'")
    db.execute("CREATE INDEX IF NOT EXISTS idx_comentario_reporte_fecha ON comentario(id_reporte, fecha)")
    db.execute("CREATE INDEX IF NOT EXISTS idx_reaccion_reporte ON reaccion(id_reporte)")
    db.execute("CREATE INDEX IF NOT EXISTS idx_otp_usuario_canal ON codigo_verificacion(id_usuario, canal)")
    db.execute("CREATE INDEX IF NOT EXISTS idx_recuperacion_usuario_fecha ON recuperacion_clave(id_usuario, creado DESC)")
    db.execute("CREATE INDEX IF NOT EXISTS idx_pago_vip_reporte_fecha ON pago_vip(id_reporte, creado DESC)")
    db.executescript("""
        CREATE INDEX IF NOT EXISTS idx_reporte_estado_fecha ON reporte(estado,fecha_publicacion DESC);
        CREATE INDEX IF NOT EXISTS idx_ubicacion_distrito ON ubicacion(id_distrito,id_reporte);
        CREATE INDEX IF NOT EXISTS idx_foto_reporte_orden ON foto(id_reporte,orden);
        CREATE INDEX IF NOT EXISTS idx_alerta_usuario_leida_fecha ON alerta(id_usuario,leida,fecha DESC);
        CREATE INDEX IF NOT EXISTS idx_reaccion_reporte ON reaccion(id_reporte);
        CREATE INDEX IF NOT EXISTS idx_comentario_reporte_fecha ON comentario(id_reporte,id_comentario);
    """)
    db.commit()


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------
def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def process_uploaded_image(file, max_bytes=10 * 1024 * 1024, max_pixels=40_000_000):
    """Validate and re-encode an uploaded image, stripping metadata and unsafe payloads."""
    if not file or not file.filename or not allowed_file(file.filename):
        raise ValueError("Formato no permitido. Usa JPG, JPEG, PNG, GIF o WEBP.")
    try:
        file.stream.seek(0, os.SEEK_END)
        size=file.stream.tell()
        file.stream.seek(0)
        if size <= 0 or size > max_bytes:
            raise ValueError("Cada fotografía debe pesar entre 1 byte y 10 MB.")
        from PIL import Image, ImageOps
        with Image.open(file.stream) as check:
            if check.format not in ("JPEG", "PNG", "GIF", "WEBP"):
                raise ValueError("El archivo no contiene una imagen JPG, PNG, GIF o WEBP válida.")
            if check.width * check.height > max_pixels:
                raise ValueError("La imagen tiene demasiados píxeles. Reduce su resolución e inténtalo de nuevo.")
            check.verify()
        file.stream.seek(0)
        with Image.open(file.stream) as image:
            image.seek(0)  # GIF animado: conservar el primer fotograma.
            image=ImageOps.exif_transpose(image)
            if image.mode in ("RGBA", "LA") or "transparency" in image.info:
                rgba=image.convert("RGBA")
                background=Image.new("RGB",rgba.size,(255,255,255))
                background.paste(rgba,mask=rgba.getchannel("A"))
                image=background
            else:
                image=image.convert("RGB")
            resampling=getattr(Image,"Resampling",Image).LANCZOS
            image.thumbnail((2400,2400),resampling)
            output=BytesIO()
            image.save(output,format="JPEG",quality=88,optimize=True,progressive=True)
            return output.getvalue()
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("No se pudo leer la imagen. Vuelve a guardarla como JPG o PNG y prueba otra vez.") from exc


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            flash("Debes iniciar sesión para continuar.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session or session.get("rol") != 1:
            flash("Solo el administrador puede acceder.", "danger")
            return redirect(url_for("index"))
        return f(*args, **kwargs)
    return decorated


def current_user():
    if "user_id" not in session:
        return None
    db = get_db()
    return db.execute("SELECT * FROM usuario WHERE id_usuario = ?", (session["user_id"],)).fetchone()


@app.context_processor
def nav_context():
    if 'user_id' not in session:
        return {'notificaciones_no_leidas': 0}
    try:
        count = get_db().execute('SELECT COUNT(*) FROM alerta WHERE id_usuario=? AND leida=0',(session['user_id'],)).fetchone()[0]
        return {'notificaciones_no_leidas': count}
    except Exception:
        return {'notificaciones_no_leidas': 0}

def award_community_points(db, user_id, event_type, reference, points):
    """Award points once per user/event key, preventing duplicate refresh awards."""
    cur = db.execute("INSERT OR IGNORE INTO comunidad_puntos_evento(id_usuario,tipo,referencia,puntos,fecha) VALUES(?,?,?,?,?)",
                    (user_id, event_type, str(reference), points, datetime.now().isoformat(timespec="seconds")))
    return cur.rowcount == 1

# ---------------------------------------------------------------------------
# Rutas públicas
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Pantalla de bienvenida y acceso de invitados
# ---------------------------------------------------------------------------
@app.route("/bienvenida")
def welcome():
    if session.get("user_id"):
        return redirect(url_for("index"))
    return render_template("bienvenida.html")


@app.route("/continuar-invitado", methods=["GET", "POST"])
def continue_as_guest():
    session.clear()
    session["guest_mode"] = True
    session["_csrf_token"] = secrets.token_urlsafe(32)
    return redirect(url_for("index"))


@app.route("/", methods=["GET", "POST"])
def index():
    db = get_db()
    tipo = request.args.get("tipo", "")
    especie = request.args.get("especie", "")
    color = request.args.get("color", "")
    distrito = request.args.get("distrito", "")
    imagen_referencia = request.files.get("imagen_referencia") if request.method == "POST" else None
    imagen_ref_path = None
    imagen_hash = None
    if imagen_referencia and imagen_referencia.filename:
        try:
            image_bytes=process_uploaded_image(imagen_referencia)
            os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
            imagen_ref_path = os.path.join(app.config["UPLOAD_FOLDER"], "home_search_" + uuid.uuid4().hex + ".jpg")
            with open(imagen_ref_path,"wb") as image_file: image_file.write(image_bytes)
            imagen_hash = _image_dhash(imagen_ref_path)
        except ValueError as exc:
            flash(str(exc),"warning")
            return redirect(url_for("index"))

    query = """
        SELECT r.*, u.nombre AS autor, d.nombre AS distrito_nombre,
               CASE WHEN r.destacado_hasta IS NOT NULL AND r.destacado_hasta > datetime('now') THEN 1 ELSE 0 END AS destacado_activo,
               (SELECT url FROM foto WHERE id_reporte = r.id_reporte ORDER BY orden LIMIT 1) AS foto,
               (SELECT COUNT(*) FROM reaccion re WHERE re.id_reporte=r.id_reporte) AS likes,
               (SELECT COUNT(*) FROM comentario co WHERE co.id_reporte=r.id_reporte) AS comentarios,
               (SELECT re2.tipo FROM reaccion re2 WHERE re2.id_reporte=r.id_reporte AND re2.id_usuario=?) AS my_reaction
        FROM reporte r
        JOIN usuario u ON u.id_usuario = r.id_usuario
        JOIN ubicacion ub ON ub.id_reporte = r.id_reporte
        JOIN distrito d ON d.id_distrito = ub.id_distrito
        WHERE r.estado = 'activo'
    """
    params = [session.get("user_id", -1)]
    if tipo:
        query += " AND r.tipo = ?"
        params.append(tipo)
    if especie:
        query += " AND r.especie LIKE ?"
        params.append(f"%{especie}%")
    if color:
        query += " AND r.color LIKE ?"
        params.append(f"%{color}%")
    if distrito:
        query += " AND ub.id_distrito = ?"
        params.append(distrito)

    query += " ORDER BY CASE WHEN r.destacado_hasta IS NOT NULL AND r.destacado_hasta > datetime('now') THEN 0 ELSE 1 END, r.fecha_publicacion DESC LIMIT 50"
    reportes = [dict(r) for r in db.execute(query, params).fetchall()]
    if imagen_hash is not None:
        scored=[]
        for r in reportes:
            fp=os.path.join(app.config["UPLOAD_FOLDER"],r.get("foto") or "")
            rh=_image_dhash(fp)
            dist=(imagen_hash ^ rh).bit_count() if rh is not None else 64
            r["similitud_visual"]=max(0,100-int(dist*100/64))
            scored.append((dist,r))
        reportes=[r for _,r in sorted(scored,key=lambda item:item[0])]
        if imagen_ref_path and os.environ.get("GEMINI_API_KEY"):
            candidates=[]
            for r in reportes[:12]:
                fp=os.path.join(app.config["UPLOAD_FOLDER"],r.get("foto") or "")
                if os.path.isfile(fp): candidates.append({"id":r["id_reporte"],"path":fp})
            ranking=_gemini_image_match(imagen_ref_path,candidates)
            if ranking:
                rankmap={int(x["id"]):int(x.get("score",0)) for x in ranking if str(x.get("id","")).isdigit()}
                reportes.sort(key=lambda r:rankmap.get(int(r["id_reporte"]),-1),reverse=True)
                for r in reportes: r["similitud_visual"]=rankmap.get(int(r["id_reporte"]),r.get("similitud_visual",0))
        if imagen_ref_path and os.path.exists(imagen_ref_path): os.remove(imagen_ref_path)
    distritos = db.execute("SELECT * FROM distrito ORDER BY nombre").fetchall()
    top_contributors = db.execute("""SELECT u.nombre,COALESCE(SUM(e.puntos),0) puntos FROM usuario u LEFT JOIN comunidad_puntos_evento e ON e.id_usuario=u.id_usuario GROUP BY u.id_usuario ORDER BY puntos DESC,u.nombre LIMIT 5""").fetchall()

    return render_template(
        "index.html",
        reportes=reportes,
        distritos=distritos,
        top_contributors=top_contributors,
        filtros={"tipo": tipo, "especie": especie, "color": color, "distrito": distrito},
        user=current_user()
    )


def _verification_hash(user_id, channel, code):
    payload = f"{user_id}:{channel}:{code}".encode("utf-8")
    return hmac.new(app.secret_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def _phone_e164(value):
    digits = re.sub(r"\D", "", value or "")
    if len(digits) == 9 and digits.startswith("9"):
        return "+51" + digits
    if value and value.strip().startswith("+"):
        return "+" + digits
    return "+" + digits if digits else ""


def _send_verification_email(address, code):
    host=os.environ.get('SMTP_HOST','').strip(); port=int(os.environ.get('SMTP_PORT','587') or 587)
    username=os.environ.get('SMTP_USER','').strip(); password=os.environ.get('SMTP_PASSWORD','')
    sender=os.environ.get('SMTP_FROM') or username
    if not host or not sender:
        return False
    message=EmailMessage(); message['Subject']='Código de verificación PetHub'; message['From']=sender; message['To']=address
    message.set_content(f'Tu código de verificación de PetHub es: {code}\n\nVence en 10 minutos. Si no solicitaste este código, ignora este mensaje.')
    smtp_class=smtplib.SMTP_SSL if port==465 else smtplib.SMTP
    with smtp_class(host,port,timeout=12) as server:
        if port!=465 and os.environ.get('SMTP_USE_TLS','1')=='1': server.starttls()
        if username: server.login(username,password)
        server.send_message(message)
    return True


def _send_admin_registration_notice(user_name, user_email):
    """Notify the configured admin about a verified signup; never forward OTP codes."""
    recipient = (os.environ.get('ADMIN_NOTIFICATION_EMAIL') or os.environ.get('SMTP_USER') or '').strip()
    if not recipient:
        app.logger.info('ADMIN_NOTIFICATION_EMAIL no configurado; no se envió aviso de nuevo registro.')
        return False
    host=os.environ.get('SMTP_HOST','').strip(); port=int(os.environ.get('SMTP_PORT','587') or 587)
    username=os.environ.get('SMTP_USER','').strip(); password=os.environ.get('SMTP_PASSWORD','')
    sender=os.environ.get('SMTP_FROM') or username
    if not host or not sender:
        return False
    message=EmailMessage()
    message['Subject']='Nuevo usuario verificado en PetHub'
    message['From']=sender; message['To']=recipient
    message.set_content(
        f'Un usuario completó la verificación de su correo en PetHub.\\n\\n'
        f'Nombre: {user_name}\\nCorreo: {user_email}\\n'
        f'No se incluye el código OTP por seguridad. Administra la cuenta desde el panel privado de PetHub.'
    )
    smtp_class=smtplib.SMTP_SSL if port==465 else smtplib.SMTP
    with smtp_class(host,port,timeout=12) as server:
        if port!=465 and os.environ.get('SMTP_USE_TLS','1')=='1': server.starttls()
        if username: server.login(username,password)
        server.send_message(message)
    return True


def _send_twilio_message(to_number, body, whatsapp=False):
    sid=os.environ.get('TWILIO_ACCOUNT_SID','').strip(); token=os.environ.get('TWILIO_AUTH_TOKEN','').strip()
    sender=os.environ.get('TWILIO_WHATSAPP_FROM' if whatsapp else 'TWILIO_FROM','').strip()
    if not sid or not token or not sender:
        return False
    to_value=('whatsapp:' + to_number) if whatsapp else to_number
    from_value=sender if sender.startswith('whatsapp:') or not whatsapp else 'whatsapp:' + sender
    data=urllib.parse.urlencode({'To':to_value,'From':from_value,'Body':body}).encode()
    auth=base64.b64encode(f'{sid}:{token}'.encode()).decode()
    req=urllib.request.Request(f'https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json',data=data,headers={'Authorization':'Basic '+auth,'Content-Type':'application/x-www-form-urlencoded'})
    with urllib.request.urlopen(req,timeout=12) as response:
        return 200 <= response.status < 300


def issue_verification_codes(user_id, correo, telefono, channels=None):
    """Genera y envía únicamente los canales elegidos por el usuario."""
    db=get_db(); now=datetime.now(); expiry=now + __import__('datetime').timedelta(minutes=10)
    channels = ['correo']
    codes={}; delivered=[]; local=[]
    for channel in channels:
        if channel != 'correo':
            continue
        code=f'{secrets.randbelow(1000000):06d}'
        codes[channel]=code
        db.execute("INSERT INTO codigo_verificacion(id_usuario,canal,codigo_hash,creado,vence,intentos,usado) VALUES(?,?,?,?,?,0,NULL) ON CONFLICT(id_usuario,canal) DO UPDATE SET codigo_hash=excluded.codigo_hash,creado=excluded.creado,vence=excluded.vence,intentos=0,usado=NULL",(user_id,channel,_verification_hash(user_id,channel,code),now.isoformat(timespec='seconds'),expiry.isoformat(timespec='seconds')))
    db.commit()
    for channel, code in codes.items():
        try:
            ok = _send_verification_email(correo, code)
            (delivered if ok else local).append(channel)
        except Exception as exc:
            app.logger.warning('PetHub %s delivery failed: %s',channel,str(exc)[:180]); local.append(channel)
    if local:
        app.logger.error('No se pudo entregar el código de verificación por correo. Revisa la configuración SMTP local.')
    return delivered, local


@app.route('/verificar-cuenta', methods=['GET','POST'])
def verificar_cuenta():
    uid=session.get('verification_uid')
    if not uid:
        flash('Primero crea una cuenta o inicia sesión para solicitar la verificación.','warning')
        return redirect(url_for('registro'))
    db=get_db(); user=db.execute('SELECT id_usuario,id_rol,nombre,correo,telefono FROM usuario WHERE id_usuario=?',(uid,)).fetchone()
    if not user:
        session.pop('verification_uid',None); return redirect(url_for('registro'))
    selected=session.get('verification_channel','correo')
    if request.method=='POST':
        channel=request.form.get('canal','correo').strip().lower()
        if channel != 'correo':
            flash('PetHub utiliza únicamente la verificación por correo electrónico.','danger')
            return redirect(url_for('verificar_cuenta'))
        selected=channel
        code=re.sub(r'\D','',request.form.get('codigo',''))
        row=db.execute('SELECT * FROM codigo_verificacion WHERE id_usuario=? AND canal=?',(uid,channel)).fetchone()
        if not code:
            flash('Escribe el código que recibiste por el medio seleccionado.','warning')
        elif not row or row['usado'] or datetime.fromisoformat(row['vence']) < datetime.now() or row['intentos'] >= 5 or not hmac.compare_digest(row['codigo_hash'],_verification_hash(uid,channel,code)):
            if row and not row['usado']:
                db.execute('UPDATE codigo_verificacion SET intentos=intentos+1 WHERE id_codigo=?',(row['id_codigo'],)); db.commit()
            flash('El código es incorrecto, venció o superó los intentos permitidos. Solicita uno nuevo.','danger')
        else:
            used_at=datetime.now().isoformat(timespec='seconds')
            db.execute('UPDATE codigo_verificacion SET usado=? WHERE id_codigo=?',(used_at,row['id_codigo']))
            if channel=='correo':
                db.execute('UPDATE verificacion_usuario SET correo_verificado=1,requiere_codigos=0,actualizado=? WHERE id_usuario=?',(used_at,uid))
            else:
                db.execute('UPDATE verificacion_usuario SET telefono_verificado=1,requiere_codigos=0,actualizado=? WHERE id_usuario=?',(used_at,uid))
            db.commit()
            if channel == 'correo':
                try:
                    _send_admin_registration_notice(user['nombre'], user['correo'])
                except Exception as exc:
                    app.logger.warning('No se pudo enviar aviso administrativo de registro verificado: %s', str(exc)[:160])
            session.pop('verification_uid',None); session.pop('verification_channel',None); session.clear(); session['user_id']=uid; session['rol']=user['id_rol']; session['_csrf_token']=secrets.token_urlsafe(32)
            labels={'correo':'correo electrónico','sms':'SMS','whatsapp':'WhatsApp'}
            flash(f'¡Cuenta verificada! Confirmaste tu {labels[channel]}.','success'); return redirect(url_for('index'))
    return render_template('verificar_cuenta.html',user=None,verification_user=user,selected_channel=selected)


@app.route('/verificar-cuenta/enviar',methods=['POST'])
def enviar_codigo_verificacion():
    uid=session.get('verification_uid')
    if not uid: return redirect(url_for('registro'))
    channel=request.form.get('canal','correo').strip().lower()
    if channel != 'correo':
        flash('PetHub utiliza únicamente la verificación por correo electrónico.','danger'); return redirect(url_for('verificar_cuenta'))
    db=get_db(); user=db.execute('SELECT correo,telefono FROM usuario WHERE id_usuario=?',(uid,)).fetchone()
    if not user: return redirect(url_for('registro'))
    latest=db.execute('SELECT creado FROM codigo_verificacion WHERE id_usuario=? AND canal=?',(uid,channel)).fetchone()
    if latest and (datetime.now()-datetime.fromisoformat(latest['creado'])).total_seconds()<60:
        flash('Espera un minuto antes de solicitar otro código para ese medio.','warning')
    else:
        session['verification_channel']=channel
        delivered,local=issue_verification_codes(uid,user['correo'],user['telefono'],['correo'])
        if delivered:
            flash('Correo enviado correctamente. Revisa tu bandeja de entrada y la carpeta de spam.','success')
        else:
            flash('No se pudo enviar el correo. Revisa la configuración SMTP del archivo .env y vuelve a intentarlo.','danger')
    return redirect(url_for('verificar_cuenta'))


@app.route('/verificar-cuenta/actualizar-correo', methods=['POST'])
def actualizar_correo_verificacion():
    uid=session.get('verification_uid')
    if not uid: return redirect(url_for('registro'))
    correo=request.form.get('correo','').strip().lower()
    if not re.match(r'^[^\s@]+@[^\s@]+\.[^\s@]+$', correo):
        flash('Introduce un correo electrónico válido.','danger'); return redirect(url_for('verificar_cuenta'))
    db=get_db()
    other=db.execute('SELECT id_usuario FROM usuario WHERE lower(correo)=lower(?) AND id_usuario<>?',(correo,uid)).fetchone()
    if other:
        flash('Ese correo ya pertenece a otra cuenta. Usa uno diferente.','danger'); return redirect(url_for('verificar_cuenta'))
    db.execute('UPDATE usuario SET correo=? WHERE id_usuario=?',(correo,uid))
    db.execute("DELETE FROM codigo_verificacion WHERE id_usuario=? AND canal='correo'",(uid,))
    db.execute('UPDATE verificacion_usuario SET correo_verificado=0,requiere_codigos=1,actualizado=? WHERE id_usuario=?',(datetime.now().isoformat(timespec='seconds'),uid))
    db.commit()
    flash('Correo actualizado. Solicita un código nuevo para la dirección corregida.','success')
    return redirect(url_for('verificar_cuenta'))

@app.route('/verificar-cuenta/actualizar-telefono',methods=['POST'])
def actualizar_telefono_verificacion():
    uid=session.get('verification_uid')
    if not uid: return redirect(url_for('registro'))
    telefono=request.form.get('telefono','').strip()
    digits=re.sub(r'\D','',telefono)
    if len(digits)<9 or len(digits)>15:
        flash('Introduce un número válido, incluyendo el código de país si corresponde.','danger')
        return redirect(url_for('verificar_cuenta'))
    db=get_db(); db.execute('UPDATE usuario SET telefono=? WHERE id_usuario=?',(telefono,uid))
    db.execute("DELETE FROM codigo_verificacion WHERE id_usuario=? AND canal IN ('sms','whatsapp') AND usado IS NULL",(uid,)); db.commit()
    flash('Número actualizado. Ya puedes solicitar un nuevo código por SMS o WhatsApp.','success')
    return redirect(url_for('verificar_cuenta'))


@app.route('/verificar-cuenta/reenviar',methods=['POST'])
def reenviar_codigos_verificacion():
    # Compatibilidad con enlaces antiguos: reenvía solo el canal actualmente seleccionado.
    uid=session.get('verification_uid')
    if not uid: return redirect(url_for('registro'))
    channel=session.get('verification_channel','correo')
    db=get_db(); user=db.execute('SELECT correo,telefono FROM usuario WHERE id_usuario=?',(uid,)).fetchone()
    if not user: return redirect(url_for('registro'))
    delivered,local=issue_verification_codes(uid,user['correo'],user['telefono'],['correo'])
    flash('Nuevo código enviado al correo.' if delivered else 'No se pudo enviar el correo. Revisa SMTP en .env.','success' if delivered else 'danger')
    return redirect(url_for('verificar_cuenta'))


@app.route("/registro", methods=["GET", "POST"])
def registro():
    if request.method == "POST":
        nombre = request.form.get("nombre", "").strip()
        correo = request.form.get("correo", "").strip().lower()
        telefono = request.form.get("telefono", "").strip()
        dni = re.sub(r"\D", "", request.form.get("dni", ""))
        distrito = request.form.get("distrito", "").strip()
        clave = request.form.get("contrasena", "")
        clave2 = request.form.get("contrasena2", "")

        if not nombre or not correo or not telefono or len(dni) != 8 or not distrito or not clave:
            flash("Nombre, correo, DNI de 8 dígitos, teléfono, distrito y contraseña son obligatorios.", "danger")
            return render_template("registro.html", user=current_user(), form_nombre=nombre, form_correo=correo, form_telefono=telefono, form_dni=dni)

        if len(clave) < 10:
            flash("La contraseña debe tener al menos 10 caracteres.", "danger")
            return render_template("registro.html", user=current_user(), form_nombre=nombre, form_correo=correo, form_telefono=telefono, form_dni=dni)

        if clave != clave2:
            flash("Las contraseñas no coinciden.", "danger")
            return render_template("registro.html", user=current_user(), form_nombre=nombre, form_correo=correo, form_telefono=telefono, form_dni=dni)

        db = get_db()
        dni_hash = hmac.new(app.secret_key.encode("utf-8"), dni.encode("utf-8"), hashlib.sha256).hexdigest()
        existe = db.execute("SELECT id_usuario FROM usuario WHERE correo = ?", (correo,)).fetchone()
        existe_dni = db.execute("SELECT id_usuario FROM usuario WHERE dni_hash = ?", (dni_hash,)).fetchone()
        if existe:
            flash("Ese correo ya está registrado. Inicia sesión o utiliza otro correo.", "danger")
            return render_template("registro.html", user=current_user(), form_nombre=nombre, form_correo=correo, form_telefono=telefono, form_dni=dni)
        if existe_dni:
            flash("Ese DNI ya está asociado a otra cuenta.", "danger")
            return render_template("registro.html", user=current_user(), form_nombre=nombre, form_correo=correo, form_telefono=telefono, form_dni=dni)

        marketing_opt_in = 1 if request.form.get("marketing_opt_in") == "on" else 0
        try:
            db.execute(
                """INSERT INTO usuario (nombre, correo, telefono, dni_hash, contrasena, fecha_registro, marketing_opt_in, marketing_opt_in_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (nombre, correo, telefono, dni_hash, generate_password_hash(clave),
                 datetime.now().isoformat(timespec="seconds"), marketing_opt_in,
                 datetime.now().isoformat(timespec="seconds") if marketing_opt_in else None)
            )
            nuevo_uid = db.execute("SELECT id_usuario FROM usuario WHERE correo=?", (correo,)).fetchone()[0]
            db.execute("INSERT OR REPLACE INTO perfil(id_usuario,distrito) VALUES(?,?)", (nuevo_uid, distrito))
            db.execute("INSERT OR REPLACE INTO verificacion_usuario(id_usuario,correo_verificado,telefono_verificado,requiere_codigos,actualizado) VALUES(?,0,0,1,?)", (nuevo_uid,datetime.now().isoformat(timespec='seconds'))) 
            db.commit()
        except sqlite3.IntegrityError:
            db.rollback()
            flash("No se pudo crear la cuenta: ese correo ya está registrado o hay datos inválidos. Revisa el correo e intenta con otro.", "danger")
            return render_template("registro.html", user=current_user(), form_nombre=nombre, form_correo=correo, form_telefono=telefono, form_dni=dni)
        except sqlite3.Error as error:
            db.rollback()
            print("Error al registrar usuario:", error)
            flash("La base de datos no pudo guardar la cuenta. Revisa el error en la consola y vuelve a intentarlo.", "danger")
            return render_template("registro.html", user=current_user(), form_nombre=nombre, form_correo=correo, form_telefono=telefono, form_dni=dni)
        session['verification_uid']=nuevo_uid
        session['verification_channel']='correo'
        delivered,local=issue_verification_codes(nuevo_uid,correo,telefono,['correo'])
        if delivered:
            flash('Cuenta creada. Enviamos el código a tu correo.','success')
        else:
            flash('Cuenta creada, pero no pudimos enviar el código. Revisa SMTP en .env y pulsa Enviar código nuevamente.','warning')
        return redirect(url_for("verificar_cuenta"))

    return render_template("registro.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        correo = request.form.get("correo", "").strip().lower()
        clave = request.form.get("contrasena", "")
        ip = request.remote_addr or "local"
        key = ip + "|" + correo
        now = time.time()
        recent = [t for t in _LOGIN_ATTEMPTS.get(key, []) if now - t < 900]
        _LOGIN_ATTEMPTS[key] = recent
        if len(recent) >= 8:
            flash("Demasiados intentos. Espera 15 minutos antes de volver a intentarlo.", "warning")
            return render_template("login.html", user=current_user()), 429
        db = get_db()
        user = db.execute("SELECT * FROM usuario WHERE correo = ?", (correo,)).fetchone()
        if user and check_password_hash(user["contrasena"], clave):
            verification=db.execute('SELECT correo_verificado,telefono_verificado,requiere_codigos FROM verificacion_usuario WHERE id_usuario=?',(user['id_usuario'],)).fetchone()
            if verification and verification['requiere_codigos']:
                session['verification_uid']=user['id_usuario']
                flash('Completa la verificación de tu cuenta mediante uno de los medios disponibles.','warning')
                return redirect(url_for('verificar_cuenta'))
            _LOGIN_ATTEMPTS.pop(key, None)
            session.clear()
            session["user_id"] = user["id_usuario"]
            session["rol"] = user["id_rol"]
            # Genera token CSRF nuevo después de autenticar.
            session["_csrf_token"] = secrets.token_urlsafe(32)
            flash(f"Bienvenido/a, {user['nombre']}.", "success")
            return redirect(url_for("index"))
        recent.append(now)
        _LOGIN_ATTEMPTS[key] = recent
        flash("Correo o contraseña incorrectos.", "danger")
    return render_template("login.html", user=current_user())

@app.route('/recuperar-clave', methods=['GET','POST'])
def recuperar_clave():
    uid=session.get('reset_uid')
    if request.method=='POST' and not uid:
        correo=request.form.get('correo','').strip().lower()
        user=get_db().execute('SELECT id_usuario,correo FROM usuario WHERE correo=?',(correo,)).fetchone()
        # Mensaje neutro para no revelar si una cuenta existe.
        flash('Si el correo está registrado, enviaremos un código de recuperación. Revisa también la ventana CMD en modo local.','info')
        if user:
            db=get_db(); latest=db.execute('SELECT MAX(creado) FROM recuperacion_clave WHERE id_usuario=?',(user['id_usuario'],)).fetchone()[0]
            session['reset_uid']=user['id_usuario']
            if latest and (datetime.now()-datetime.fromisoformat(latest)).total_seconds()<60:
                flash('Espera un minuto antes de solicitar otro código. Si ya lo recibiste, utilízalo.','warning')
            else:
                code=f'{secrets.randbelow(1000000):06d}'; now=datetime.now(); expires=now+__import__('datetime').timedelta(minutes=10)
                db.execute('INSERT INTO recuperacion_clave(id_usuario,codigo_hash,creado,vence,intentos,usado) VALUES(?,?,?,?,0,NULL)',(user['id_usuario'],_verification_hash(user['id_usuario'],'recuperar',code),now.isoformat(timespec='seconds'),expires.isoformat(timespec='seconds'))); db.commit()
                try:
                    if not _send_verification_email(correo,code):
                        print(f'\n[PETHUB - MODO LOCAL] Código de recuperación para {correo}: {code} (vence en 10 minutos)\n')
                except Exception as exc:
                    app.logger.warning('Password recovery email failed: %s',str(exc)[:180]); print(f'\n[PETHUB - MODO LOCAL] Código de recuperación para {correo}: {code}\n')
        return redirect(url_for('recuperar_clave'))
    if request.method=='POST' and uid and request.form.get('accion')=='reenviar':
        db=get_db(); user=db.execute('SELECT correo FROM usuario WHERE id_usuario=?',(uid,)).fetchone()
        latest=db.execute('SELECT MAX(creado) FROM recuperacion_clave WHERE id_usuario=?',(uid,)).fetchone()[0]
        if latest and (datetime.now()-datetime.fromisoformat(latest)).total_seconds()<60:
            flash('Espera un minuto antes de solicitar otro código.','warning')
        elif user:
            code=f'{secrets.randbelow(1000000):06d}'; now=datetime.now(); expires=now+__import__('datetime').timedelta(minutes=10)
            db.execute('INSERT INTO recuperacion_clave(id_usuario,codigo_hash,creado,vence,intentos,usado) VALUES(?,?,?,?,0,NULL)',(uid,_verification_hash(uid,'recuperar',code),now.isoformat(timespec='seconds'),expires.isoformat(timespec='seconds'))); db.commit()
            try:
                if not _send_verification_email(user['correo'],code): print(f'\n[PETHUB - MODO LOCAL] Código de recuperación para {user["correo"]}: {code} (vence en 10 minutos)\n')
            except Exception as exc:
                app.logger.warning('Password recovery resend failed: %s',str(exc)[:180]); print(f'\n[PETHUB - MODO LOCAL] Código de recuperación: {code}\n')
            flash('Se generó un nuevo código. Revisa tu correo o la ventana CMD.','info')
        return redirect(url_for('recuperar_clave'))
    if request.method=='POST' and uid:
        code=re.sub(r'\D','',request.form.get('codigo',''))
        password=request.form.get('contrasena',''); confirm=request.form.get('contrasena2','')
        row=get_db().execute('SELECT * FROM recuperacion_clave WHERE id_usuario=? AND usado IS NULL ORDER BY creado DESC LIMIT 1',(uid,)).fetchone()
        valid=bool(row and row['intentos']<5 and datetime.fromisoformat(row['vence'])>=datetime.now() and hmac.compare_digest(row['codigo_hash'],_verification_hash(uid,'recuperar',code)))
        if not valid:
            if row: get_db().execute('UPDATE recuperacion_clave SET intentos=intentos+1 WHERE id_recuperacion=?',(row['id_recuperacion'],)); get_db().commit()
            flash('El código no es válido, venció o superó los intentos permitidos.','danger')
        elif len(password)<10:
            flash('La nueva contraseña debe tener al menos 10 caracteres.','danger')
        elif password!=confirm:
            flash('Las contraseñas no coinciden.','danger')
        else:
            db=get_db(); db.execute('UPDATE usuario SET contrasena=? WHERE id_usuario=?',(generate_password_hash(password),uid)); db.execute('UPDATE recuperacion_clave SET usado=? WHERE id_recuperacion=?',(datetime.now().isoformat(timespec='seconds'),row['id_recuperacion'])); db.commit()
            session.pop('reset_uid',None); flash('Contraseña actualizada. Ya puedes iniciar sesión.','success'); return redirect(url_for('login'))
    return render_template('recuperar_clave.html',user=None,reset_step=bool(session.get('reset_uid')))


@app.route("/logout")
def logout():
    session.clear()
    flash("Sesión cerrada.", "info")
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# Publicar aviso (pérdida o hallazgo)
# ---------------------------------------------------------------------------
@app.route("/publicar", methods=["GET", "POST"])
@login_required
def publicar():
    db = get_db()
    distritos = db.execute("SELECT * FROM distrito ORDER BY nombre").fetchall()

    if request.method == "POST":
        uid = session["user_id"]
        publicados = db.execute("SELECT COUNT(*) FROM reporte WHERE id_usuario=?", (uid,)).fetchone()[0]
        activo = db.execute("SELECT 1 FROM suscripcion WHERE id_usuario=? AND estado='activa' AND fin > ? ORDER BY fin DESC LIMIT 1", (uid, datetime.now().isoformat(timespec="seconds"))).fetchone()
        es_admin = session.get("rol") == 1
        if not es_admin and publicados >= 1 and not activo:
            flash("Tu primer reporte ya fue utilizado. Para publicar más avisos, activa la suscripción mensual de S/ 10 y espera la aprobación del comprobante.", "warning")
            return redirect(url_for("suscripcion"))
        tipo = request.form.get("tipo")
        nombre_mascota = request.form.get("nombre_mascota", "").strip()
        especie = request.form.get("especie", "").strip()
        raza = request.form.get("raza", "").strip()
        color = request.form.get("color", "").strip()
        sexo = request.form.get("sexo", "")
        edad = request.form.get("edad_aprox", "").strip()
        descripcion = request.form.get("descripcion", "").strip()
        fecha_evento = request.form.get("fecha_evento", "")
        id_distrito = request.form.get("id_distrito")
        referencia = request.form.get("referencia", "").strip()
        latitud = request.form.get("latitud", "").strip()
        longitud = request.form.get("longitud", "").strip()

        if tipo not in ("perdida", "encontrada") or not especie or not id_distrito or not fecha_evento or not latitud or not longitud:
            flash("Tipo, especie, distrito, fecha y ubicación seleccionada en el mapa son obligatorios.", "danger")
            return render_template("publicar.html", distritos=distritos, user=current_user(), form_data=request.form)

        # Validar fotografías obligatorias (mínimo 1 y máximo 10).
        files = [f for f in request.files.getlist("fotos") if f and f.filename]
        if not files:
            flash("Debes subir al menos una fotografía de la mascota para publicar el aviso.", "danger")
            return render_template("publicar.html", distritos=distritos, user=current_user(), form_data=request.form)
        if len(files) > 10:
            flash("Puedes subir como máximo 10 fotografías por aviso.", "danger")
            return render_template("publicar.html", distritos=distritos, user=current_user(), form_data=request.form)
        processed_files=[]
        for file in files:
            try:
                processed_files.append(process_uploaded_image(file))
            except ValueError as exc:
                flash(str(exc), "danger")
                flash("Los datos del formulario se conservaron; vuelve a seleccionar las fotografías.","info")
                return render_template("publicar.html", distritos=distritos, user=current_user(), form_data=request.form)

        # Guardar reporte
        cur = db.execute(
            """INSERT INTO reporte
               (id_usuario, tipo, nombre_mascota, especie, raza, color, sexo,
                edad_aprox, descripcion, fecha_evento, fecha_publicacion, destacado_hasta, destacado_gratis_hasta)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)""",
            (session["user_id"], tipo, nombre_mascota, especie, raza, color, sexo,
             edad, descripcion, fecha_evento,
             datetime.now().isoformat(timespec="seconds"))
        )
        id_reporte = cur.lastrowid

        # Ubicación
        db.execute(
            "INSERT INTO ubicacion (id_reporte, id_distrito, referencia, latitud, longitud) VALUES (?, ?, ?, ?, ?)",
            (id_reporte, id_distrito, referencia, float(latitud), float(longitud))
        )

        # Guardar las fotografías seleccionadas, con nombres aleatorios.
        os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
        for orden, image_bytes in enumerate(processed_files, start=1):
            filename = f"{uuid.uuid4().hex}.jpg"
            with open(os.path.join(app.config["UPLOAD_FOLDER"], filename),"wb") as image_file:
                image_file.write(image_bytes)
            db.execute("INSERT INTO foto (id_reporte, url, orden) VALUES (?, ?, ?)",
                       (id_reporte, filename, orden))

        db.commit()
        award_community_points(db, session["user_id"], "reporte", id_reporte, 15)
        db.commit()

        # Alerta simple a otros usuarios (misma especie + distrito)
        otros = db.execute(
            """SELECT DISTINCT u.id_usuario FROM usuario u
               JOIN reporte r ON r.id_usuario = u.id_usuario
               JOIN ubicacion ub ON ub.id_reporte = r.id_reporte
               WHERE ub.id_distrito = ? AND r.especie LIKE ? AND u.id_usuario != ?
               AND r.estado = 'activo'""",
            (id_distrito, f"%{especie}%", session["user_id"])
        ).fetchall()

        msg = f"Nuevo aviso de {tipo}: {especie} en tu zona."
        for o in otros:
            db.execute(
                "INSERT INTO alerta (id_usuario, id_reporte, mensaje, fecha) VALUES (?, ?, ?, ?)",
                (o["id_usuario"], id_reporte, msg, datetime.now().isoformat(timespec="seconds"))
            )
        db.commit()

        flash("Aviso publicado correctamente.", "success")
        return redirect(url_for("detalle", id_reporte=id_reporte))

    return render_template("publicar.html", distritos=distritos, user=current_user(), form_data=request.form)


@app.route('/reporte/<int:id_reporte>/editar', methods=['GET', 'POST'])
@login_required
def editar_reporte(id_reporte):
    db = get_db()
    reporte = db.execute("""SELECT r.*, ub.id_distrito, ub.referencia, ub.latitud, ub.longitud
                            FROM reporte r JOIN ubicacion ub ON ub.id_reporte=r.id_reporte
                            WHERE r.id_reporte=?""", (id_reporte,)).fetchone()
    if not reporte:
        flash('Aviso no encontrado.', 'warning')
        return redirect(url_for('index'))
    if reporte['id_usuario'] != session['user_id'] and session.get('rol') != 1:
        flash('Solo el propietario o el administrador pueden editar este aviso.', 'danger')
        return redirect(url_for('detalle', id_reporte=id_reporte))
    distritos = db.execute('SELECT * FROM distrito ORDER BY nombre').fetchall()
    fotos_actuales = db.execute('SELECT * FROM foto WHERE id_reporte=? ORDER BY orden', (id_reporte,)).fetchall()
    form_data = dict(reporte)
    if request.method == 'POST':
        tipo = request.form.get('tipo', '').strip()
        especie = request.form.get('especie', '').strip()[:80]
        nombre = request.form.get('nombre_mascota', '').strip()[:100]
        raza = request.form.get('raza', '').strip()[:100]
        color = request.form.get('color', '').strip()[:100]
        sexo = request.form.get('sexo', '').strip()
        edad = request.form.get('edad_aprox', '').strip()[:60]
        descripcion = request.form.get('descripcion', '').strip()[:3000]
        fecha_evento = request.form.get('fecha_evento', '').strip()
        id_distrito = request.form.get('id_distrito', '').strip()
        referencia = request.form.get('referencia', '').strip()[:250]
        latitud = request.form.get('latitud', '').strip()
        longitud = request.form.get('longitud', '').strip()
        form_data = request.form
        def volver_edicion():
            return render_template('publicar.html', distritos=distritos, user=current_user(), form_data=form_data,
                                   editing_report=reporte, existing_photos=fotos_actuales)
        try:
            lat = float(latitud); lon = float(longitud); distrito_id = int(id_distrito)
            if not (-90 <= lat <= 90 and -180 <= lon <= 180): raise ValueError
        except (TypeError, ValueError):
            flash('Selecciona una ubicación válida en el mapa y un distrito.', 'danger')
            return volver_edicion()
        if tipo not in ('perdida', 'encontrada') or not especie or not fecha_evento or sexo not in ('', 'macho', 'hembra'):
            flash('Revisa el tipo, la especie, la fecha y los demás datos obligatorios.', 'danger')
            return volver_edicion()
        if not db.execute('SELECT 1 FROM distrito WHERE id_distrito=?', (distrito_id,)).fetchone():
            flash('El distrito seleccionado no es válido.', 'danger')
            return volver_edicion()
        files = [f for f in request.files.getlist('fotos') if f and f.filename]
        if len(files) > 10:
            flash('Puedes subir como máximo 10 fotografías.', 'danger')
            return volver_edicion()
        processed=[]
        for file in files:
            try: processed.append(process_uploaded_image(file))
            except ValueError as exc:
                flash(str(exc), 'danger')
                return volver_edicion()
        db.execute('UPDATE reporte SET tipo=?,nombre_mascota=?,especie=?,raza=?,color=?,sexo=?,edad_aprox=?,descripcion=?,fecha_evento=? WHERE id_reporte=?',
                   (tipo, nombre, especie, raza, color, sexo, edad, descripcion, fecha_evento, id_reporte))
        db.execute('UPDATE ubicacion SET id_distrito=?,referencia=?,latitud=?,longitud=? WHERE id_reporte=?',
                   (distrito_id, referencia, lat, lon, id_reporte))
        old_files=[]
        if processed:
            old_files=[row['url'] for row in fotos_actuales]
            db.execute('DELETE FROM foto WHERE id_reporte=?', (id_reporte,))
            os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
            for order, image_bytes in enumerate(processed, 1):
                filename=uuid.uuid4().hex+'.jpg'
                with open(os.path.join(app.config['UPLOAD_FOLDER'], filename), 'wb') as image_file: image_file.write(image_bytes)
                db.execute('INSERT INTO foto(id_reporte,url,orden) VALUES(?,?,?)', (id_reporte, filename, order))
        db.commit()
        for filename in old_files:
            try:
                path=os.path.join(app.config['UPLOAD_FOLDER'], filename)
                if os.path.isfile(path): os.remove(path)
            except OSError: pass
        flash('Tu aviso fue actualizado correctamente.', 'success')
        return redirect(url_for('detalle', id_reporte=id_reporte))
    return render_template('publicar.html', distritos=distritos, user=current_user(), form_data=form_data,
                           editing_report=reporte, existing_photos=fotos_actuales)


@app.route("/reporte/<int:id_reporte>")
def detalle(id_reporte):
    db = get_db()
    reporte = db.execute(
        """SELECT r.*, u.nombre AS autor, u.correo AS autor_correo,
                  d.nombre AS distrito_nombre, ub.referencia, ub.latitud, ub.longitud,
                  CASE WHEN r.destacado_hasta IS NOT NULL AND r.destacado_hasta > datetime('now') THEN 1 ELSE 0 END AS destacado_activo
           FROM reporte r
           JOIN usuario u ON u.id_usuario = r.id_usuario
           JOIN ubicacion ub ON ub.id_reporte = r.id_reporte
           JOIN distrito d ON d.id_distrito = ub.id_distrito
           WHERE r.id_reporte = ?""",
        (id_reporte,)
    ).fetchone()

    if not reporte:
        flash("Aviso no encontrado.", "warning")
        return redirect(url_for("index"))

    fotos = db.execute(
        "SELECT * FROM foto WHERE id_reporte = ? ORDER BY orden", (id_reporte,)
    ).fetchall()

    comentarios_publicos = db.execute("SELECT co.*,u.nombre autor,p.foto FROM comentario co JOIN usuario u ON u.id_usuario=co.id_usuario LEFT JOIN perfil p ON p.id_usuario=u.id_usuario WHERE co.id_reporte=? ORDER BY co.id_comentario DESC LIMIT 50", (id_reporte,)).fetchall()
    mensajes = []
    if "user_id" in session:
        mensajes = db.execute(
            """SELECT c.*, u.nombre AS autor_msg
               FROM contacto c JOIN usuario u ON u.id_usuario = c.id_usuario
               WHERE c.id_reporte = ? ORDER BY c.fecha""",
            (id_reporte,)
        ).fetchall()

    return render_template(
        "detalle.html",
        reporte=reporte,
        fotos=fotos,
        mensajes=mensajes,
        comentarios_publicos=comentarios_publicos,
        demo_payments_enabled=DEMO_PAYMENTS_ENABLED,
        user=current_user()
    )


# ---------------------------------------------------------------------------
# Contacto interno
# ---------------------------------------------------------------------------
@app.route("/reporte/<int:id_reporte>/mensaje", methods=["POST"])
@login_required
def enviar_mensaje(id_reporte):
    mensaje = request.form.get("mensaje", "").strip()
    if not mensaje:
        flash("El mensaje no puede estar vacío.", "warning")
        return redirect(url_for("detalle", id_reporte=id_reporte))

    db = get_db()
    db.execute(
        "INSERT INTO contacto (id_reporte, id_usuario, mensaje, fecha) VALUES (?, ?, ?, ?)",
        (id_reporte, session["user_id"], mensaje, datetime.now().isoformat(timespec="seconds"))
    )

    # Alerta al dueño del reporte
    dueño = db.execute("SELECT id_usuario FROM reporte WHERE id_reporte = ?", (id_reporte,)).fetchone()
    if dueño and dueño["id_usuario"] != session["user_id"]:
        db.execute(
            """INSERT INTO alerta (id_usuario, id_reporte, mensaje, fecha)
               VALUES (?, ?, ?, ?)""",
            (dueño["id_usuario"], id_reporte,
             f"Nuevo mensaje sobre tu aviso #{id_reporte}.",
             datetime.now().isoformat(timespec="seconds"))
        )
    db.commit()
    flash("Mensaje enviado.", "success")
    return redirect(url_for("detalle", id_reporte=id_reporte))


# ---------------------------------------------------------------------------
# Mensajería privada tipo chat
# ---------------------------------------------------------------------------
@app.route("/mensajes")
@login_required
def mensajes():
    db = get_db()
    uid = session["user_id"]
    chats = db.execute("""
        SELECT c.id_conversacion, c.id_reporte, c.fecha_creacion,
               CASE WHEN c.id_usuario1 = ? THEN u2.nombre ELSE u1.nombre END AS otra_persona,
               (SELECT mp.mensaje FROM mensaje_privado mp WHERE mp.id_conversacion=c.id_conversacion ORDER BY mp.id_mensaje DESC LIMIT 1) AS ultimo_mensaje,
               (SELECT mp.fecha FROM mensaje_privado mp WHERE mp.id_conversacion=c.id_conversacion ORDER BY mp.id_mensaje DESC LIMIT 1) AS fecha_ultimo,
               r.nombre_mascota, r.especie, r.tipo
        FROM conversacion c
        JOIN usuario u1 ON u1.id_usuario=c.id_usuario1
        JOIN usuario u2 ON u2.id_usuario=c.id_usuario2
        LEFT JOIN reporte r ON r.id_reporte=c.id_reporte
        WHERE c.id_usuario1=? OR c.id_usuario2=?
        ORDER BY COALESCE(fecha_ultimo,c.fecha_creacion) DESC
    """, (uid, uid, uid)).fetchall()
    return render_template("mensajes.html", chats=chats, user=current_user())

@app.route("/mensajes/iniciar/<int:id_reporte>", methods=["GET", "POST"])
@login_required
def iniciar_chat(id_reporte):
    db = get_db()
    reporte = db.execute("SELECT id_usuario, estado FROM reporte WHERE id_reporte=?", (id_reporte,)).fetchone()
    if not reporte:
        flash("No se encontró el reporte.", "warning")
        return redirect(url_for("index"))
    otro = reporte["id_usuario"]
    uid = session["user_id"]
    if otro == uid:
        flash("No puedes iniciar un chat contigo mismo.", "warning")
        return redirect(url_for("detalle", id_reporte=id_reporte))
    uno, dos = sorted((uid, otro))
    chat = db.execute("SELECT id_conversacion FROM conversacion WHERE id_reporte=? AND id_usuario1=? AND id_usuario2=?", (id_reporte, uno, dos)).fetchone()
    if not chat:
        db.execute("INSERT INTO conversacion (id_reporte,id_usuario1,id_usuario2,fecha_creacion) VALUES (?,?,?,?)", (id_reporte, uno, dos, datetime.now().isoformat(timespec="seconds")))
        db.commit()
        chat = db.execute("SELECT id_conversacion FROM conversacion WHERE id_reporte=? AND id_usuario1=? AND id_usuario2=?", (id_reporte, uno, dos)).fetchone()
    return redirect(url_for("chat_privado", id_conversacion=chat["id_conversacion"]))

@app.route("/mensajes/<int:id_conversacion>", methods=["GET", "POST"])
@login_required
def chat_privado(id_conversacion):
    db = get_db()
    uid = session["user_id"]
    chat = db.execute("""SELECT c.*, u1.nombre AS nombre1, u2.nombre AS nombre2, r.nombre_mascota, r.especie
                       FROM conversacion c JOIN usuario u1 ON u1.id_usuario=c.id_usuario1
                       JOIN usuario u2 ON u2.id_usuario=c.id_usuario2 LEFT JOIN reporte r ON r.id_reporte=c.id_reporte
                       WHERE c.id_conversacion=? AND (c.id_usuario1=? OR c.id_usuario2=?)""", (id_conversacion, uid, uid)).fetchone()
    if not chat:
        flash("No tienes acceso a este chat.", "danger")
        return redirect(url_for("mensajes"))
    if db.execute("SELECT 1 FROM usuario_bloqueo WHERE (bloqueador=? AND bloqueado=?) OR (bloqueador=? AND bloqueado=?)", (uid, chat["id_usuario1"] if chat["id_usuario1"] != uid else chat["id_usuario2"], chat["id_usuario1"] if chat["id_usuario1"] != uid else chat["id_usuario2"], uid)).fetchone():
        flash("La conversación está bloqueada.", "warning")
        return redirect(url_for("mensajes"))
    if request.method == "POST":
        texto = request.form.get("mensaje", "").strip()
        if texto and len(texto) <= 2000:
            fecha_mensaje = datetime.now().isoformat(timespec="seconds")
            cur = db.execute("INSERT INTO mensaje_privado (id_conversacion,id_usuario,mensaje,fecha) VALUES (?,?,?,?)", (id_conversacion, uid, texto, fecha_mensaje))
            recipient_id = chat["id_usuario2"] if chat["id_usuario1"] == uid else chat["id_usuario1"]
            sender = db.execute("SELECT nombre FROM usuario WHERE id_usuario=?", (uid,)).fetchone()
            db.execute("INSERT INTO alerta(id_usuario,id_reporte,mensaje,fecha,enlace) VALUES(?,?,?,?,?)",
                       (recipient_id, chat["id_reporte"], f"💬 {sender['nombre']} te envió un mensaje privado.", fecha_mensaje, url_for('chat_privado', id_conversacion=id_conversacion)))
            db.commit()
            if request.headers.get("X-Requested-With") == "fetch":
                return {"ok": True, "id_mensaje": cur.lastrowid, "id_usuario": uid, "mensaje": texto, "fecha": fecha_mensaje}
        elif texto:
            if request.headers.get("X-Requested-With") == "fetch": return {"ok": False, "error": "Mensaje demasiado largo."}, 400
            flash("El mensaje es demasiado largo (máximo 2000 caracteres).", "warning")
        if request.headers.get("X-Requested-With") == "fetch": return {"ok": True}
        return redirect(url_for("chat_privado", id_conversacion=id_conversacion))
    mensajes_chat = db.execute("SELECT mp.*, u.nombre FROM mensaje_privado mp JOIN usuario u ON u.id_usuario=mp.id_usuario WHERE mp.id_conversacion=? ORDER BY mp.id_mensaje", (id_conversacion,)).fetchall()
    otro_nombre = chat["nombre2"] if chat["id_usuario1"] == uid else chat["nombre1"]
    return render_template("chat_privado.html", chat=chat, mensajes_chat=mensajes_chat, otro_nombre=otro_nombre, user=current_user())


# ---------------------------------------------------------------------------
# Extensión de destacado: solicitud de demo, sin procesar pagos
# ---------------------------------------------------------------------------
@app.route('/reporte/<int:id_reporte>/vip-solicitar', methods=['POST'])
@login_required
def solicitar_vip_manual(id_reporte):
    db=get_db(); reporte=db.execute('SELECT * FROM reporte WHERE id_reporte=?',(id_reporte,)).fetchone()
    if not reporte: flash('Aviso no encontrado.','warning'); return redirect(url_for('index'))
    if reporte['id_usuario']!=session['user_id'] or reporte['estado']!='activo':
        flash('Solo el autor puede solicitar VIP para un aviso activo.','danger'); return redirect(url_for('detalle',id_reporte=id_reporte))
    now=datetime.now().isoformat(timespec='seconds')
    pending=db.execute("SELECT id_pago_vip FROM pago_vip WHERE id_usuario=? AND id_reporte=? AND estado='pendiente'",(session['user_id'],id_reporte)).fetchone()
    if not pending:
        db.execute("INSERT INTO pago_vip(id_usuario,id_reporte,monto,metodo,estado,creado,vence) VALUES(?,?,10,'yape','pendiente',?,?)",(session['user_id'],id_reporte,now,now))
        user_for_alert=db.execute('SELECT nombre FROM usuario WHERE id_usuario=?',(session['user_id'],)).fetchone()
        admins=db.execute('SELECT id_usuario FROM usuario WHERE id_rol=1').fetchall()
        for admin_row in admins:
            db.execute("INSERT INTO alerta(id_usuario,id_reporte,mensaje,fecha,enlace) VALUES(?,?,?,?,?)",
                       (admin_row['id_usuario'],id_reporte,f"Solicitud VIP pendiente de {user_for_alert['nombre']} para el aviso #{id_reporte}. Revisa el comprobante de Yape.",now,url_for('admin')))
        db.commit()
    user=db.execute('SELECT nombre FROM usuario WHERE id_usuario=?',(session['user_id'],)).fetchone(); pet=reporte['nombre_mascota'] or reporte['especie']
    msg=f"Hola, soy {user['nombre']} de PetHub. Acabo de realizar el pago Yape de S/ 10 por el destacado VIP del aviso #{id_reporte} ({pet}). Adjunto mi comprobante para revisión."
    flash('Solicitud VIP registrada como pendiente. Envía el comprobante por WhatsApp; el administrador activará el destacado después de verificar el pago.','success')
    return redirect('https://wa.me/51930406783?text='+urllib.parse.quote(msg))

@app.route('/admin/vip-pago/<int:id_pago_vip>/<accion>', methods=['POST'])
@admin_required
def resolver_pago_vip(id_pago_vip, accion):
    if accion not in ('aprobar','rechazar'): return redirect(url_for('admin'))
    db=get_db(); pago=db.execute("SELECT * FROM pago_vip WHERE id_pago_vip=? AND estado='pendiente'",(id_pago_vip,)).fetchone()
    if not pago: flash('La solicitud VIP ya fue resuelta o no existe.','warning'); return redirect(url_for('admin'))
    if accion=='aprobar':
        now=datetime.now(); current=db.execute('SELECT destacado_hasta FROM reporte WHERE id_reporte=?',(pago['id_reporte'],)).fetchone()
        from datetime import timedelta
        try: base=max(datetime.fromisoformat(current['destacado_hasta']),now) if current and current['destacado_hasta'] else now
        except Exception: base=now
        expiry=(base+timedelta(days=30)).isoformat(timespec='seconds')
        db.execute('UPDATE reporte SET destacado_hasta=? WHERE id_reporte=?',(expiry,pago['id_reporte']))
        db.execute("UPDATE pago_vip SET estado='aprobado',vence=? WHERE id_pago_vip=?",(expiry,id_pago_vip))
        db.execute("INSERT INTO alerta(id_usuario,id_reporte,mensaje,fecha) VALUES(?,?,?,?)",
                   (pago['id_usuario'], pago['id_reporte'], "⭐ Tu solicitud VIP fue aprobada. Tu aviso está destacado durante 30 días.", now.isoformat(timespec='seconds')))
        flash('Pago verificado: destacado VIP activado por 30 días.','success')
    else:
        motivo = (request.form.get('motivo_rechazo') or '').strip()[:500]
        if not motivo:
            flash('Escribe el motivo del rechazo para informar al usuario.', 'warning')
            return redirect(url_for('admin'))
        db.execute("UPDATE pago_vip SET estado='rechazado' WHERE id_pago_vip=?",(id_pago_vip,))
        texto = "Tu solicitud VIP fue rechazada. Motivo de administración: " + motivo
        db.execute("INSERT INTO alerta(id_usuario,id_reporte,mensaje,fecha) VALUES(?,?,?,?)",
                   (pago['id_usuario'], pago['id_reporte'], texto, datetime.now().isoformat(timespec='seconds')))
        flash('Solicitud VIP rechazada. Se notificó al usuario con el motivo indicado.','info')
    db.execute("UPDATE alerta SET leida=1 WHERE id_usuario IN (SELECT id_usuario FROM usuario WHERE id_rol=1) AND id_reporte=? AND mensaje LIKE 'Solicitud VIP pendiente%'",
               (pago['id_reporte'],))
    db.commit(); return redirect(url_for('admin'))


@app.route("/reporte/<int:id_reporte>/destacar", methods=["POST"])
@login_required
def solicitar_destacado(id_reporte):
    db = get_db()
    reporte = db.execute("SELECT * FROM reporte WHERE id_reporte = ?", (id_reporte,)).fetchone()
    if not reporte:
        flash("Aviso no encontrado.", "warning")
        return redirect(url_for("index"))
    if reporte["id_usuario"] != session["user_id"]:
        flash("Solo quien publicó el aviso puede solicitar la extensión.", "danger")
        return redirect(url_for("detalle", id_reporte=id_reporte))
    if reporte["estado"] != "activo":
        flash("Solo los avisos activos pueden destacarse.", "warning")
        return redirect(url_for("detalle", id_reporte=id_reporte))
    month_key = datetime.now().strftime("%Y-%m")
    used = db.execute("SELECT 1 FROM solicitud_destacado WHERE id_usuario=? AND estado='aprobada' AND substr(fecha_resolucion,1,7)=? LIMIT 1", (session["user_id"], month_key)).fetchone()
    if used:
        flash("Ya utilizaste tu ampliación gratuita este mes. Podrás solicitar otra el próximo mes.", "warning")
        return redirect(url_for("detalle", id_reporte=id_reporte))
    pending = db.execute("SELECT id_solicitud FROM solicitud_destacado WHERE id_usuario = ? AND estado = 'pendiente'", (session["user_id"],)).fetchone()
    if pending:
        flash("Ya tienes una solicitud de destacado pendiente.", "info")
    else:
        db.execute("INSERT INTO solicitud_destacado (id_reporte, id_usuario, fecha_solicitud) VALUES (?, ?, ?)",
                  (id_reporte, session["user_id"], datetime.now().isoformat(timespec="seconds")))
        db.commit()
        flash("Solicitud registrada. La extensión por 7 días requiere aprobación administrativa; no se realizó ningún cobro.", "success")
    return redirect(url_for("detalle", id_reporte=id_reporte))

@app.route("/admin/destacado/<int:id_solicitud>/<accion>", methods=["POST"])
@admin_required
def resolver_destacado(id_solicitud, accion):
    if accion not in ("aprobar", "rechazar"):
        return redirect(url_for("admin"))
    db = get_db()
    solicitud = db.execute("SELECT * FROM solicitud_destacado WHERE id_solicitud = ? AND estado = 'pendiente'", (id_solicitud,)).fetchone()
    if not solicitud:
        flash("La solicitud ya fue resuelta o no existe.", "warning")
        return redirect(url_for("admin"))
    now = datetime.now().isoformat(timespec="seconds")
    if accion == "aprobar":
        db.execute("UPDATE reporte SET destacado_hasta = CASE WHEN destacado_hasta > datetime('now') THEN datetime(destacado_hasta, '+7 days') ELSE datetime('now', '+7 days') END WHERE id_reporte = ?", (solicitud["id_reporte"],))
        estado = "aprobada"
        flash("Extensión gratuita aprobada por 7 días.", "success")
    else:
        motivo = (request.form.get("motivo_rechazo") or "").strip()[:500]
        if not motivo:
            flash("Escribe el motivo del rechazo para informar al usuario.", "warning")
            return redirect(url_for("admin"))
        estado = "rechazada"
        flash("Solicitud rechazada. Se notificó al usuario con el motivo indicado.", "info")
    db.execute("UPDATE solicitud_destacado SET estado = ?, fecha_resolucion = ? WHERE id_solicitud = ?", (estado, now, id_solicitud))
    texto_alerta = "Tu solicitud de ampliación gratuita fue aprobada por 7 días." if accion == "aprobar" else ("Tu solicitud de ampliación gratuita fue rechazada. Motivo: " + motivo)
    db.execute("INSERT INTO alerta(id_usuario,id_reporte,mensaje,fecha) VALUES(?,?,?,?)",
               (solicitud["id_usuario"], solicitud["id_reporte"], texto_alerta, now))
    db.commit()
    return redirect(url_for("admin"))

# ---------------------------------------------------------------------------
# Cerrar aviso
# ---------------------------------------------------------------------------
@app.route("/reporte/<int:id_reporte>/cerrar", methods=["POST"])
@login_required
def cerrar(id_reporte):
    db = get_db()
    reporte = db.execute("SELECT * FROM reporte WHERE id_reporte = ?", (id_reporte,)).fetchone()
    if not reporte:
        flash("Aviso no encontrado.", "warning")
        return redirect(url_for("index"))

    if reporte["id_usuario"] != session["user_id"] and session.get("rol") != 1:
        flash("Solo el autor o el administrador pueden cerrar el aviso.", "danger")
        return redirect(url_for("detalle", id_reporte=id_reporte))

    db.execute("UPDATE reporte SET estado = 'cerrado' WHERE id_reporte = ?", (id_reporte,))
    db.commit()
    flash("Aviso cerrado. Ya no aparecerá en las búsquedas.", "success")
    return redirect(url_for("index"))


@app.route('/reporte/<int:id_reporte>/recuperado',methods=['POST'])
@login_required
def marcar_recuperado(id_reporte):
    db=get_db(); reporte=db.execute('SELECT * FROM reporte WHERE id_reporte=?',(id_reporte,)).fetchone()
    if not reporte: flash('Aviso no encontrado.','warning'); return redirect(url_for('index'))
    if reporte['id_usuario']!=session['user_id'] and session.get('rol')!=1:
        flash('Solo el autor o el administrador pueden actualizar este aviso.','danger'); return redirect(url_for('detalle',id_reporte=id_reporte))
    now=datetime.now().isoformat(timespec='seconds')
    db.execute("UPDATE reporte SET estado='cerrado',recuperado=1,fecha_recuperado=? WHERE id_reporte=?",(now,id_reporte))
    interested=db.execute('SELECT id_usuario FROM comentario WHERE id_reporte=? UNION SELECT id_usuario FROM contacto WHERE id_reporte=?',(id_reporte,id_reporte)).fetchall()
    for item in interested:
        if item['id_usuario']!=reporte['id_usuario']:
            db.execute('INSERT INTO alerta(id_usuario,id_reporte,mensaje,fecha) VALUES(?,?,?,?)',(item['id_usuario'],id_reporte,f'La mascota del aviso #{id_reporte} fue marcada como recuperada. ¡Gracias por ayudar!',now))
    db.commit(); flash('¡Qué alegría! El aviso quedó marcado como mascota recuperada y salió de las búsquedas activas.','success')
    return redirect(url_for('detalle',id_reporte=id_reporte))


@app.route('/reporte/<int:id_reporte>/reabrir',methods=['POST'])
@login_required
def reabrir_reporte(id_reporte):
    db=get_db(); reporte=db.execute('SELECT * FROM reporte WHERE id_reporte=?',(id_reporte,)).fetchone()
    if not reporte: flash('Aviso no encontrado.','warning'); return redirect(url_for('index'))
    if reporte['id_usuario']!=session['user_id'] and session.get('rol')!=1:
        flash('Solo el autor o el administrador pueden reabrir este aviso.','danger'); return redirect(url_for('detalle',id_reporte=id_reporte))
    db.execute("UPDATE reporte SET estado='activo',recuperado=0,fecha_recuperado=NULL WHERE id_reporte=?",(id_reporte,)); db.commit()
    flash('Aviso reabierto y visible nuevamente en las búsquedas.','success'); return redirect(url_for('detalle',id_reporte=id_reporte))


def _image_dhash(path):
    try:
        im = Image.open(path).convert("L").resize((9, 8))
        px = list(im.getdata())
        bits = []
        for y in range(8):
            for x in range(8):
                bits.append(px[y*9+x] > px[y*9+x+1])
        return sum((1 << i) for i, b in enumerate(bits) if b)
    except Exception:
        return None

def _make_qr_data(url):
    qr = qrcode.QRCode(box_size=5, border=2)
    qr.add_data(url); qr.make(fit=True)
    im = qr.make_image(fill_color="black", back_color="white")
    bio = BytesIO(); im.save(bio, format="PNG")
    return "data:image/png;base64," + base64.b64encode(bio.getvalue()).decode("ascii")

def _gemini_image_match(reference_path, candidates):
    """Rank candidate pet-report photos using Gemini with model fallback."""
    key=os.environ.get("GEMINI_API_KEY")
    if not key or not candidates: return None
    import mimetypes
    def image_part(path):
        with open(path,"rb") as f: raw=f.read()
        mime=mimetypes.guess_type(path)[0] or "image/jpeg"
        return {"inline_data":{"mime_type":mime,"data":base64.b64encode(raw).decode()}}
    parts=[{"text":"Compara la foto de referencia de una mascota con las fotos de avisos numerados. Considera especie, color/patrón, rasgos, tamaño aparente y pelaje. No inventes. Devuelve JSON estricto: {\"ranking\":[{\"id\":numero,\"score\":0-100,\"reason\":\"breve\"}]} . Foto de referencia:"},image_part(reference_path)]
    for item in candidates: parts.extend([{"text":"Aviso ID "+str(item["id"])+":"},image_part(item["path"])])
    payload={"contents":[{"parts":parts}],"generationConfig":{"responseMimeType":"application/json","temperature":0}}
    configured=os.environ.get("GEMINI_IMAGE_MODEL", "gemini-3.8-flash").strip()
    models=[]
    for candidate in [configured,"gemini-3.8-flash","gemini-3.5-flash","gemini-3.5-flash-lite"]:
        if candidate and candidate not in models: models.append(candidate)
    for index,model in enumerate(models):
        url="https://generativelanguage.googleapis.com/v1beta/models/"+model+":generateContent"
        req=urllib.request.Request(url,data=json.dumps(payload).encode(),headers={"Content-Type":"application/json","x-goog-api-key":key})
        try:
            with urllib.request.urlopen(req,timeout=15) as resp: data=json.loads(resp.read())
            text=data["candidates"][0]["content"]["parts"][0]["text"]
            return json.loads(text).get("ranking",[])
        except urllib.error.HTTPError as exc:
            app.logger.warning("Gemini image match failed model=%s http=%s",model,exc.code)
            if exc.code not in (400,404,429,500,502,503,504) or index>=1: break
        except Exception as exc:
            app.logger.warning("Gemini image match failed model=%s error=%s",model,type(exc).__name__)
            if index>=1: break
    return None


# ---------------------------------------------------------------------------
# Reporte de búsqueda (HU-07)
# ---------------------------------------------------------------------------
@app.route("/buscar", methods=["GET", "POST"])
@login_required
def buscar():
    db = get_db()
    distritos = db.execute("SELECT * FROM distrito ORDER BY nombre").fetchall()

    if request.method == "POST":
        telefono_afiche=request.form.get("telefono_afiche", "").strip()
        if not telefono_afiche:
            flash("Para generar un afiche imprimible, escribe un número de contacto. Este campo es obligatorio.", "warning")
            return render_template("buscar.html", distritos=distritos, user=current_user(), form_telefono_afiche="")
        tipo = request.form.get("tipo") or None
        especie = request.form.get("especie", "").strip() or None
        color = request.form.get("color", "").strip() or None
        id_distrito = request.form.get("id_distrito") or None
        nombre = request.form.get("nombre", "").strip() or None
        raza = request.form.get("raza", "").strip() or None
        imagen_referencia = request.files.get("imagen_referencia")
        imagen_hash = None
        imagen_ref_path = None
        if imagen_referencia and imagen_referencia.filename:
            temp_img = os.path.join(app.config["UPLOAD_FOLDER"], "busqueda_" + uuid.uuid4().hex + ".jpg")
            os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
            try:
                imagen_referencia.save(temp_img)
                imagen_hash = _image_dhash(temp_img)
                imagen_ref_path = temp_img
            except Exception:
                imagen_hash = None

        query = """
            SELECT r.*, d.nombre AS distrito_nombre,
                   (SELECT url FROM foto WHERE id_reporte = r.id_reporte ORDER BY orden LIMIT 1) AS foto
            FROM reporte r
            JOIN ubicacion ub ON ub.id_reporte = r.id_reporte
            JOIN distrito d ON d.id_distrito = ub.id_distrito
            WHERE r.estado = 'activo'
        """
        params = []
        if tipo:
            query += " AND r.tipo = ?"
            params.append(tipo)
        if especie:
            query += " AND r.especie LIKE ?"
            params.append(f"%{especie}%")
        if color:
            query += " AND r.color LIKE ?"
            params.append(f"%{color}%")
        if nombre:
            query += " AND r.nombre_mascota LIKE ?"
            params.append(f"%{nombre}%")
        if raza:
            query += " AND r.raza LIKE ?"
            params.append(f"%{raza}%")
        if id_distrito:
            query += " AND ub.id_distrito = ?"
            params.append(id_distrito)

        query += " ORDER BY r.fecha_publicacion DESC"
        resultados = db.execute(query, params).fetchall()
        resultados = [dict(r) for r in resultados]
        if imagen_hash is not None:
            scored=[]
            for r in resultados:
                fp=os.path.join(app.config["UPLOAD_FOLDER"],r.get("foto") or "")
                rh=_image_dhash(fp); dist=(imagen_hash ^ rh).bit_count() if rh is not None else 64
                r["similitud_visual"]=max(0,100-int(dist*100/64)); scored.append((dist,r))
            resultados=[r for _,r in sorted(scored,key=lambda x:x[0])]
            # Reconocimiento/comparación semántica multimodal real, si hay API configurada.
            if imagen_ref_path and os.environ.get("GEMINI_API_KEY"):
                candidates=[]
                for r in resultados[:5]:
                    path=os.path.join(app.config["UPLOAD_FOLDER"],r.get("foto") or "")
                    if os.path.isfile(path): candidates.append({"id":r["id_reporte"],"path":path})
                ranked=_gemini_image_match(imagen_ref_path,candidates)
                if ranked:
                    rankmap={int(x["id"]):int(x.get("score",0)) for x in ranked if str(x.get("id","")).isdigit()}
                    resultados.sort(key=lambda r:rankmap.get(int(r["id_reporte"]),-1),reverse=True)
                    for r in resultados: r["similitud_visual"]=rankmap.get(int(r["id_reporte"]),r.get("similitud_visual",0))
            if imagen_ref_path and os.path.exists(imagen_ref_path): os.remove(imagen_ref_path)

        # Guardar el reporte de búsqueda
        cur = db.execute(
            """INSERT INTO reporte_busqueda
               (id_usuario, id_distrito, tipo, especie, color, fecha_generacion, total_resultados)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (session["user_id"], id_distrito, tipo, especie, color,
             datetime.now().isoformat(timespec="seconds"), len(resultados))
        )
        db.commit()
        id_rb = cur.lastrowid

        for r in resultados:
            detail_url = request.url_root.rstrip("/") + url_for("detalle", id_reporte=r["id_reporte"])
            r["qr"] = _make_qr_data(detail_url)
            r["detail_url"] = detail_url
            r["telefono_afiche"] = telefono_afiche

        return render_template(
            "reporte_busqueda.html",
            resultados=resultados,
            criterios={"tipo": tipo, "especie": especie, "color": color, "id_distrito": id_distrito, "nombre": nombre, "raza": raza},
            distritos=distritos,
            id_rb=id_rb,
            total=len(resultados),
            user=current_user()
        )

    return render_template("buscar.html", distritos=distritos, user=current_user(), form_telefono_afiche="")



@app.route("/ayuda/chat", methods=["POST"])
@login_required
def pethub_help_chat():
    question=request.json.get("message","").strip() if request.is_json else request.form.get("message","").strip()
    if not question: return {"answer":"Escribe tu consulta para poder ayudarte."},400
    key=os.environ.get("GEMINI_API_KEY")
    if not key:
        q = question.lower()
        faq = [
            (("publicar", "reporte", "aviso"), "Para publicar, entra en Publicar, completa los datos, marca la ubicación en el mapa y adjunta al menos una fotografía."),
            (("buscar", "afiche", "poster"), "En Afiches de búsqueda puedes filtrar por tipo, especie, color y distrito. Selecciona un aviso para generar su afiche con QR."),
            (("chat", "mensaje", "contactar"), "Abre Chats desde el menú o usa Contactar en un aviso. Las conversaciones se guardan en tu cuenta."),
            (("contraseña", "clave", "login", "entrar"), "Si no puedes entrar, verifica tu correo y contraseña. La recuperación automática por correo aún requiere configurar un proveedor de correo."),
            (("mapa", "veterinaria", "refugio"), "En Mapa puedes revisar reportes y consultar veterinarias, refugios y tiendas registradas en OpenStreetMap."),
            (("tienda", "carrito", "comprar"), "En Tienda puedes añadir productos al carrito y probar un pago simulado. El modo de demostración no realiza cobros reales."),
        ]
        for words, answer in faq:
            if any(word in q for word in words): return {"answer": answer}
        return {"answer":"Puedo orientarte sobre publicaciones, búsqueda de mascotas, afiches, chats, mapa y tienda. ¿Sobre cuál sección necesitas ayuda?"}
    guide="PetHub permite crear cuenta, publicar avisos de mascotas perdidas/encontradas con fotos y ubicación en mapa, marcar mascotas recuperadas y reabrir avisos, buscar avisos, generar afiches con QR, ver mapa, enviar mensajes, comunidades, ranking, notificaciones y opciones de destacado VIP/gratuito. Explica en español claro, pasos breves y no inventes funciones. Si pregunta sobre casos de emergencia o privacidad, recomienda no publicar datos sensibles."
    payload={"contents":[{"parts":[{"text":"Eres el asistente de soporte de PetHub. Responde en español claro, breve y práctico. "+guide+"\nConsulta: "+question}]}],"generationConfig":{"temperature":0.2,"maxOutputTokens":350}}
    configured_model=os.environ.get("GEMINI_CHAT_MODEL", "gemini-3.8-flash").strip()
    models=[]
    for candidate in [configured_model, "gemini-3.8-flash", "gemini-3.5-flash", "gemini-3.5-flash-lite"]:
        if candidate and candidate not in models: models.append(candidate)
    last_error=None; error_codes=[]
    for model_index,model in enumerate(models):
        req=urllib.request.Request("https://generativelanguage.googleapis.com/v1beta/models/"+model+":generateContent",data=json.dumps(payload).encode(),headers={"Content-Type":"application/json","x-goog-api-key":key})
        try:
            with urllib.request.urlopen(req,timeout=12) as resp: data=json.loads(resp.read())
            return {"answer":data["candidates"][0]["content"]["parts"][0]["text"]}
        except urllib.error.HTTPError as exc:
            try: detail=exc.read().decode("utf-8",errors="replace")
            except Exception: detail=str(exc)
            last_error=(exc.code,detail,model); error_codes.append(exc.code)
            app.logger.warning("Gemini help request failed model=%s http=%s",model,exc.code)
            if exc.code not in (400,404,429,500,502,503,504) or (exc.code in (429,500,502,503,504) and model_index>=1): break
        except Exception as exc:
            last_error=(0,str(exc),model)
            app.logger.warning("Gemini help request failed model=%s error=%s",model,type(exc).__name__)
            if model_index>=1: break
    if any(code in (401,403) for code in error_codes):
        return {"answer":"Gemini rechazó la clave (401/403). Comprueba que GEMINI_API_KEY sea una clave de Google AI Studio y que Gemini API esté habilitada."},502
    if error_codes and all(code in (400,404) for code in error_codes):
        return {"answer":"El modelo Gemini configurado no está disponible para esta clave. Se intentaron los modelos alternativos. Revisa GEMINI_CHAT_MODEL y la disponibilidad del modelo en Google AI Studio."},502
    if any(code in (429,503) for code in error_codes):
        return {"answer":"Gemini está temporalmente saturado o alcanzó la cuota. PetHub probó el modelo alternativo; espera unos segundos y vuelve a intentarlo."},503
    if any(code in (500,502,504) for code in error_codes):
        code=next(code for code in reversed(error_codes) if code in (500,502,504))
        return {"answer":"Gemini está devolviendo un error temporal del servidor (HTTP %s). PetHub intentó modelos alternativos; espera unos segundos y vuelve a consultar." % code},503
    return {"answer":"No se pudo conectar con Gemini. Comprueba Internet y la configuración local de GEMINI_API_KEY."},502


# ---------------------------------------------------------------------------
# Moderación (admin)
# ---------------------------------------------------------------------------
@app.route("/admin")
@admin_required
def admin():
    db = get_db()
    reportes = db.execute(
        """SELECT r.*, u.nombre AS autor, d.nombre AS distrito_nombre
           FROM reporte r
           JOIN usuario u ON u.id_usuario = r.id_usuario
           JOIN ubicacion ub ON ub.id_reporte = r.id_reporte
           JOIN distrito d ON d.id_distrito = ub.id_distrito
           ORDER BY r.fecha_publicacion DESC"""
    ).fetchall()
    solicitudes_destacado = db.execute("""SELECT sd.*, r.nombre_mascota, r.especie, u.nombre AS solicitante
        FROM solicitud_destacado sd JOIN reporte r ON r.id_reporte = sd.id_reporte
        JOIN usuario u ON u.id_usuario = sd.id_usuario
        WHERE sd.estado = 'pendiente' ORDER BY sd.fecha_solicitud""").fetchall()
    usuarios_vip = db.execute("SELECT id_usuario, nombre, correo, vip_hasta FROM usuario ORDER BY nombre").fetchall()
    usuarios_registrados = db.execute("SELECT id_usuario,nombre,correo,fecha_registro,marketing_opt_in FROM usuario ORDER BY fecha_registro DESC LIMIT 250").fetchall()
    pagos_pendientes = db.execute("SELECT p.*,u.nombre,u.correo FROM pago_suscripcion p JOIN usuario u ON u.id_usuario=p.id_usuario WHERE p.estado='pendiente' ORDER BY p.creado").fetchall()
    pagos_vip_pendientes = db.execute("SELECT pv.*,u.nombre,u.correo,r.nombre_mascota,r.especie FROM pago_vip pv JOIN usuario u ON u.id_usuario=pv.id_usuario JOIN reporte r ON r.id_reporte=pv.id_reporte WHERE pv.estado='pendiente' ORDER BY pv.creado").fetchall()
    usuarios_verificacion = db.execute("SELECT u.id_usuario,u.nombre,u.correo,u.telefono,v.correo_verificado,v.telefono_verificado FROM usuario u JOIN verificacion_usuario v ON v.id_usuario=u.id_usuario WHERE v.correo_verificado=0 OR v.telefono_verificado=0 ORDER BY u.nombre").fetchall()
    denuncias = db.execute("SELECT d.*,r.nombre_mascota,r.especie,u.nombre AS denunciante FROM reporte_denuncia d JOIN reporte r ON r.id_reporte=d.id_reporte JOIN usuario u ON u.id_usuario=d.id_usuario WHERE d.estado='pendiente' ORDER BY d.creado").fetchall()
    pedidos = db.execute("SELECT o.*,u.nombre,u.correo FROM shop_orders o JOIN usuario u ON u.id_usuario=o.id_usuario ORDER BY o.fecha DESC LIMIT 50").fetchall()
    return render_template("admin.html", reportes=reportes, solicitudes_destacado=solicitudes_destacado, usuarios_vip=usuarios_vip, pagos_pendientes=pagos_pendientes, pagos_vip_pendientes=pagos_vip_pendientes, denuncias=denuncias, usuarios_verificacion=usuarios_verificacion, pedidos=pedidos, usuarios_registrados=usuarios_registrados, user=current_user())


@app.route('/admin/pedido/<int:id_pedido>/estado',methods=['POST'])
@admin_required
def actualizar_estado_pedido(id_pedido):
    estados={'pendiente de comprobante','pagado','preparando','en_camino','entregado','cancelado'}
    estado=request.form.get('estado','')
    if estado not in estados:
        flash('Estado de pedido no válido.','warning'); return redirect(url_for('admin'))
    db=get_db(); cur=db.execute('UPDATE shop_orders SET estado=? WHERE id_pedido=?',(estado,id_pedido))
    if cur.rowcount:
        flash(f'Pedido #{id_pedido} actualizado: {estado.replace("_"," ")}.','success')
    else: flash('No se encontró el pedido.','warning')
    db.commit(); return redirect(url_for('admin'))


@app.route("/admin/vip/<int:id_usuario>/<accion>", methods=["POST"])
@admin_required
def gestionar_vip(id_usuario, accion):
    if accion not in ("activar", "desactivar"):
        return redirect(url_for("admin"))
    db = get_db()
    if accion == "activar":
        db.execute("UPDATE usuario SET vip_hasta = CASE WHEN vip_hasta > datetime('now') THEN datetime(vip_hasta, '+30 days') ELSE datetime('now', '+30 days') END WHERE id_usuario = ?", (id_usuario,))
        flash("VIP activado o ampliado por 30 días tras la verificación manual del pago.", "success")
    else:
        db.execute("UPDATE usuario SET vip_hasta = NULL WHERE id_usuario = ?", (id_usuario,))
        flash("VIP desactivado.", "info")
    db.commit()
    return redirect(url_for("admin"))

@app.route("/admin/suscripcion/<int:id_pago>/<accion>", methods=["POST"])
@admin_required
def resolver_pago_suscripcion(id_pago, accion):
    if accion not in ("aprobar", "rechazar"):
        return redirect(url_for("admin"))
    db=get_db(); pago=db.execute("SELECT * FROM pago_suscripcion WHERE id_pago=? AND estado='pendiente'",(id_pago,)).fetchone()
    if not pago:
        flash("El pago ya fue resuelto o no existe.","warning"); return redirect(url_for("admin"))
    now=datetime.now().isoformat(timespec="seconds")
    if accion == "aprobar":
        fin=db.execute("SELECT MAX(fin) FROM suscripcion WHERE id_usuario=? AND estado='activa' AND fin>?",(pago["id_usuario"],now)).fetchone()[0]
        from datetime import timedelta
        inicio=max(datetime.fromisoformat(fin),datetime.now()) if fin else datetime.now()
        nuevo_fin=(inicio+timedelta(days=30)).isoformat(timespec="seconds")
        cur=db.execute("INSERT INTO suscripcion(id_usuario,inicio,fin,estado,pago_id) VALUES(?,?,?,'activa',?)",(pago["id_usuario"],inicio.isoformat(timespec="seconds"),nuevo_fin,id_pago))
        db.execute("UPDATE pago_suscripcion SET estado='aprobado',resuelto=?,resuelto_por=? WHERE id_pago=?",(now,session['user_id'],id_pago))
        db.execute("INSERT INTO auditoria_admin(id_admin,accion,objetivo,fecha) VALUES(?,?,?,?)",(session['user_id'],'Aprobó suscripción',str(id_pago),now))
        db.execute("INSERT INTO alerta(id_usuario,id_reporte,mensaje,fecha,enlace) VALUES(?,?,?,?,?)",(pago['id_usuario'],None,"Tu suscripción fue aprobada por 30 días. Ya puedes publicar avisos.",now,url_for('publicar')))
        flash("Suscripción aprobada por 30 días.","success")
    else:
        db.execute("UPDATE pago_suscripcion SET estado='rechazado',resuelto=?,resuelto_por=? WHERE id_pago=?",(now,session['user_id'],id_pago))
        db.execute("INSERT INTO alerta(id_usuario,id_reporte,mensaje,fecha,enlace) VALUES(?,?,?,?,?)",(pago['id_usuario'],None,"Tu comprobante de suscripción fue rechazado. Contacta con administración si necesitas ayuda.",now,url_for('suscripcion')))
        flash("Pago rechazado.","info")
    applicant_name=db.execute("SELECT nombre FROM usuario WHERE id_usuario=?",(pago["id_usuario"],)).fetchone()
    if applicant_name:
        db.execute("UPDATE alerta SET leida=1 WHERE id_usuario IN (SELECT id_usuario FROM usuario WHERE id_rol=1) AND mensaje LIKE ?",
                   (f"Comprobante de suscripción pendiente de {applicant_name['nombre']}%",))
    db.commit(); return redirect(url_for("admin"))

@app.route("/admin/comprobante/<path:filename>")
@admin_required
def ver_comprobante_suscripcion(filename):
    if not re.fullmatch(r"pago_[a-f0-9]{32}\.(png|jpg|jpeg|webp|gif)", filename.lower()):
        return "Archivo no válido", 404
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename)

@app.route("/admin/denuncia/<int:id_denuncia>/<accion>", methods=["POST"])
@admin_required
def resolver_denuncia(id_denuncia, accion):
    if accion not in ("revisada", "ocultar"):
        return redirect(url_for("admin"))
    db=get_db(); row=db.execute("SELECT * FROM reporte_denuncia WHERE id_denuncia=?",(id_denuncia,)).fetchone()
    if not row: return redirect(url_for("admin"))
    estado='revisada' if accion=='revisada' else 'resuelta'
    if accion=='ocultar': db.execute("UPDATE reporte SET estado='observado' WHERE id_reporte=?",(row['id_reporte'],))
    db.execute("UPDATE reporte_denuncia SET estado=? WHERE id_denuncia=?",(estado,id_denuncia)); db.commit()
    flash("Denuncia procesada.","success"); return redirect(url_for("admin"))

@app.route("/admin/verificacion/<int:id_usuario>/<campo>", methods=["POST"])
@admin_required
def verificar_usuario(id_usuario,campo):
    if campo not in ('correo_verificado','telefono_verificado'): return redirect(url_for('admin'))
    db=get_db(); db.execute("UPDATE verificacion_usuario SET "+campo+"=1,actualizado=? WHERE id_usuario=?",(datetime.now().isoformat(timespec='seconds'),id_usuario)); db.commit()
    flash("Dato marcado como verificado por administración.","success"); return redirect(url_for('admin'))

@app.route("/suscripcion", methods=["GET"])
@login_required
def suscripcion():
    db=get_db(); uid=session['user_id']; now=datetime.now().isoformat(timespec='seconds')
    activa=db.execute("SELECT * FROM suscripcion WHERE id_usuario=? AND estado='activa' AND fin>? ORDER BY fin DESC LIMIT 1",(uid,now)).fetchone()
    pagos=db.execute("SELECT * FROM pago_suscripcion WHERE id_usuario=? ORDER BY creado DESC LIMIT 10",(uid,)).fetchall()
    pagos_vip=db.execute("SELECT pv.*,r.nombre_mascota,r.especie FROM pago_vip pv JOIN reporte r ON r.id_reporte=pv.id_reporte WHERE pv.id_usuario=? ORDER BY pv.creado DESC LIMIT 10",(uid,)).fetchall()
    reportes=db.execute("SELECT COUNT(*) FROM reporte WHERE id_usuario=?",(uid,)).fetchone()[0]
    return render_template('suscripcion.html',user=current_user(),activa=activa,pagos=pagos,pagos_vip=pagos_vip,reportes=reportes,demo_payments_enabled=DEMO_PAYMENTS_ENABLED,yape_qr=url_for('static',filename='img/yape_vip_qr.jpeg'))

@app.route("/suscripcion/pago-demo", methods=["POST"])
@login_required
def suscripcion_pago_demo():
    if not DEMO_PAYMENTS_ENABLED:
        return "Los pagos de demostración están desactivados.", 403
    db=get_db(); uid=session['user_id']; now=datetime.now().isoformat(timespec='seconds')
    active=db.execute("SELECT 1 FROM suscripcion WHERE id_usuario=? AND estado='activa' AND fin>? LIMIT 1",(uid,now)).fetchone()
    if active:
        flash("Tu suscripción ya está activa.","info"); return redirect(url_for('suscripcion'))
    method=request.form.get('metodo','yape').lower()
    if method not in ('yape','plin','tarjeta'): method='yape'
    cur=db.execute("INSERT INTO pago_suscripcion(id_usuario,monto,comprobante,estado,creado,resuelto,resuelto_por) VALUES(?,10,?,'aprobado',?,?,NULL)",(uid,'DEMO-'+method,now,now))
    payment_id=cur.lastrowid
    fin=db.execute("SELECT MAX(fin) FROM suscripcion WHERE id_usuario=? AND estado='activa' AND fin>?",(uid,now)).fetchone()[0]
    from datetime import timedelta
    inicio=max(datetime.fromisoformat(fin),datetime.now()) if fin else datetime.now()
    nuevo_fin=(inicio+timedelta(days=30)).isoformat(timespec='seconds')
    db.execute("INSERT INTO suscripcion(id_usuario,inicio,fin,estado,pago_id) VALUES(?,?,?,'activa',?)",(uid,inicio.isoformat(timespec='seconds'),nuevo_fin,payment_id))
    db.commit()
    flash(f"Pago de DEMOSTRACIÓN aprobado automáticamente mediante {method.upper()}. Suscripción activa por 30 días. No se realizó ningún cobro real.","success")
    return redirect(url_for('suscripcion'))


@app.route("/suscripcion/solicitar", methods=["POST"])
@login_required
def solicitar_suscripcion():
    db=get_db(); uid=session['user_id']; now=datetime.now().isoformat(timespec='seconds')
    active=db.execute("SELECT 1 FROM suscripcion WHERE id_usuario=? AND estado='activa' AND fin>? LIMIT 1",(uid,now)).fetchone()
    if active: flash("Ya tienes una suscripción activa.","info"); return redirect(url_for('suscripcion'))
    pending=db.execute("SELECT 1 FROM pago_suscripcion WHERE id_usuario=? AND estado='pendiente' LIMIT 1",(uid,)).fetchone()
    if pending: flash("Ya tienes un pago pendiente de revisión.","info"); return redirect(url_for('suscripcion'))
    f=request.files.get('comprobante'); filename=None
    if not f or not f.filename or not allowed_file(f.filename):
        flash("Adjunta la captura del comprobante (PNG, JPG o WEBP).", "danger"); return redirect(url_for('suscripcion'))
    os.makedirs(app.config['UPLOAD_FOLDER'],exist_ok=True); ext=f.filename.rsplit('.',1)[1].lower(); filename='pago_'+uuid.uuid4().hex+'.'+ext; f.save(os.path.join(app.config['UPLOAD_FOLDER'],filename))
    db.execute("INSERT INTO pago_suscripcion(id_usuario,monto,comprobante,estado,creado) VALUES(?,10,?,'pendiente',?)",(uid,filename,now))
    applicant=db.execute('SELECT nombre FROM usuario WHERE id_usuario=?',(uid,)).fetchone()
    for admin_row in db.execute('SELECT id_usuario FROM usuario WHERE id_rol=1').fetchall():
        db.execute("INSERT INTO alerta(id_usuario,id_reporte,mensaje,fecha,enlace) VALUES(?,?,?,?,?)",
                   (admin_row['id_usuario'],None,f"Comprobante de suscripción pendiente de {applicant['nombre']}. Revisa Administración.",now,url_for('admin')))
    db.commit()
    flash("Comprobante recibido. La suscripción se activará cuando administración verifique el pago.","success"); return redirect(url_for('suscripcion'))

@app.route("/api/reportes/similares")
@login_required
def reportes_similares():
    especie=request.args.get('especie','').strip()[:40]; color=request.args.get('color','').strip()[:40]; distrito=request.args.get('distrito','').strip()[:80]
    sql="SELECT r.id_reporte,r.nombre_mascota,r.especie,r.color,r.tipo,r.fecha_publicacion,d.nombre AS distrito, (SELECT f.url FROM foto f WHERE f.id_reporte=r.id_reporte ORDER BY f.orden LIMIT 1) AS foto FROM reporte r JOIN ubicacion ub ON ub.id_reporte=r.id_reporte JOIN distrito d ON d.id_distrito=ub.id_distrito WHERE r.estado='activo'"
    args=[]
    if especie: sql+=" AND lower(r.especie) LIKE ?"; args.append('%'+especie.lower()+'%')
    if color: sql+=" AND lower(coalesce(r.color,'')) LIKE ?"; args.append('%'+color.lower()+'%')
    if distrito: sql+=" AND lower(d.nombre) LIKE ?"; args.append('%'+distrito.lower()+'%')
    sql+=" ORDER BY r.fecha_publicacion DESC LIMIT 30"
    rows=get_db().execute(sql,args).fetchall()
    return {"results":[dict(x) for x in rows]}

@app.route("/reporte/<int:rid>/denunciar", methods=["POST"])
@login_required
def denunciar_reporte(rid):
    motivo=request.form.get('motivo','').strip()[:100]; detalle=request.form.get('detalle','').strip()[:500]
    if not motivo: flash("Selecciona un motivo para denunciar.","warning"); return redirect(url_for('detalle',id_reporte=rid))
    db=get_db(); db.execute("INSERT OR IGNORE INTO reporte_denuncia(id_reporte,id_usuario,motivo,detalle,creado) VALUES(?,?,?,?,?)",(rid,session['user_id'],motivo,detalle,datetime.now().isoformat(timespec='seconds'))); db.commit()
    flash("Gracias. Tu denuncia fue enviada al equipo de moderación.","success"); return redirect(url_for('detalle',id_reporte=rid))

@app.route("/usuario/<int:uid>/bloquear", methods=["POST"])
@login_required
def bloquear_usuario(uid):
    if uid==session['user_id']: return redirect(url_for('index'))
    db=get_db(); db.execute("INSERT OR IGNORE INTO usuario_bloqueo(bloqueador,bloqueado,creado) VALUES(?,?,?)",(session['user_id'],uid,datetime.now().isoformat(timespec='seconds'))); db.commit()
    flash("Usuario bloqueado. Esta acción queda registrada en tu cuenta.","success"); return redirect(request.referrer or url_for('index'))

@app.route("/admin/estado/<int:id_reporte>", methods=["POST"])
@admin_required
def cambiar_estado(id_reporte):
    nuevo = request.form.get("estado")
    if nuevo not in ("activo", "observado", "cerrado"):
        flash("Estado no válido.", "danger")
        return redirect(url_for("admin"))

    db = get_db()
    db.execute("UPDATE reporte SET estado = ? WHERE id_reporte = ?", (nuevo, id_reporte))
    db.commit()
    flash(f"Estado cambiado a '{nuevo}'.", "success")
    return redirect(url_for("admin"))


# ---------------------------------------------------------------------------
# Alertas del usuario
# ---------------------------------------------------------------------------
@app.route("/alertas")
@login_required
def alertas():
    db = get_db()
    lista = db.execute(
        """SELECT a.*, r.nombre_mascota, r.especie
           FROM alerta a
           LEFT JOIN reporte r ON r.id_reporte = a.id_reporte
           WHERE a.id_usuario = ?
           ORDER BY a.fecha DESC LIMIT 30""",
        (session["user_id"],)
    ).fetchall()
    # Las alertas de pagos pendientes permanecen sin leer hasta que se resuelva el trámite.
    db.execute("""UPDATE alerta SET leida=1
                  WHERE id_usuario=?
                    AND mensaje NOT LIKE 'Solicitud VIP pendiente%'
                    AND mensaje NOT LIKE 'Comprobante de suscripción pendiente%'""",
               (session["user_id"],))
    db.commit()
    return render_template("alertas.html", alertas=lista, user=current_user())


# ---------------------------------------------------------------------------
# Mapa, perfil, comunidades, feed social y chat actualizado sin recargar.
# ---------------------------------------------------------------------------
@app.route('/alertas/stream')
@login_required
def alertas_stream():
    """Stream open for newly-created alerts; initial badge is rendered server-side."""
    uid=session['user_id']
    after=get_db().execute('SELECT COALESCE(MAX(id_alerta),0) FROM alerta WHERE id_usuario=?',(uid,)).fetchone()[0]
    @stream_with_context
    def events():
        import time, json
        last=after
        while True:
            db=sqlite3.connect(DATABASE,timeout=5);db.row_factory=sqlite3.Row
            rows=db.execute('SELECT id_alerta,id_reporte,mensaje,fecha,enlace FROM alerta WHERE id_usuario=? AND id_alerta>? ORDER BY id_alerta',(uid,last)).fetchall();db.close()
            for row in rows:
                payload=dict(row);last=payload['id_alerta']
                yield 'id: %s\ndata: %s\n\n' % (last,json.dumps(payload,ensure_ascii=False))
            if not rows: yield ': keep-alive\n\n'
            time.sleep(1.0)
    return app.response_class(events(),mimetype='text/event-stream',headers={'Cache-Control':'no-cache','X-Accel-Buffering':'no'})

# Búsqueda de servicios comunitarios en OpenStreetMap con proxy del servidor.
_MAP_POI_CACHE = {}
_MAP_POI_TTL = 90

@app.route('/api/mapa/servicios')
def mapa_servicios_api():
    kind=(request.args.get('kind') or '').strip().lower()
    if kind not in {'shelter','vet','shop'}: return {'error':'Categoría no válida','items':[]},400
    try:
        south=max(-90.0,min(90.0,float(request.args.get('south','-12.25')))); west=max(-180.0,min(180.0,float(request.args.get('west','-77.25'))))
        north=max(-90.0,min(90.0,float(request.args.get('north','-11.80')))); east=max(-180.0,min(180.0,float(request.args.get('east','-76.75'))))
    except (TypeError,ValueError): return {'error':'Coordenadas no válidas','items':[]},400
    if south>=north or west>=east or (north-south)*(east-west)>2.5: return {'error':'Acerca el mapa para buscar en una zona más pequeña','items':[]},400
    bbox=','.join(f'{v:.5f}' for v in (south,west,north,east)); key=(kind,bbox)
    cached=_MAP_POI_CACHE.get(key)
    if cached and time.time()-cached[0]<_MAP_POI_TTL: return {'items':cached[1],'cached':True}
    # Etiquetas habituales y nombres alternativos en español para mejorar la cobertura local.
    selectors={
      'vet':'nwr[amenity=veterinary]({B});nwr[healthcare=veterinary]({B});nwr[veterinary=yes]({B});nwr[healthcare:speciality~"veterinary",i]({B});nwr[office=veterinarian]({B});nwr[name~"veterinaria|veterinario|clinica veterinaria|cl[ií]nica veterinaria|hospital veterinario",i]({B})',
      'shop':'nwr[shop=pet]({B});nwr[shop=pet_supplies]({B});nwr[shop=pet_grooming]({B});nwr[shop=animal_feed]({B});nwr[shop=agrarian]({B});nwr[shop=pet_food]({B});nwr[name~"tienda de mascotas|mascotas|pet shop|pet store|alimento para mascotas|veterinaria",i]({B})',
      'shelter':'nwr[amenity=animal_shelter]({B});nwr[amenity=dog_pound]({B});nwr[animal_shelter=yes]({B});nwr[social_facility=animal_shelter]({B});nwr[animal_boarding=yes]({B});nwr[amenity=animal_boarding]({B});nwr[office=animal_welfare]({B});nwr[name~"perrera|refugio|albergue|canil|rescate animal|proteccion animal",i]({B})'
    }
    query='[out:json][timeout:35];('+selectors[kind].replace('{B}',bbox)+';);out center tags 150;'
    endpoints=['https://overpass-api.de/api/interpreter','https://overpass.kumi.systems/api/interpreter','https://overpass.nchc.org.tw/api/interpreter']
    last_error='Los servidores Overpass no respondieron dentro del tiempo límite'; empty_payload=None
    def fetch(endpoint):
        req=urllib.request.Request(endpoint,data=urllib.parse.urlencode({'data':query}).encode(),headers={'Content-Type':'application/x-www-form-urlencoded; charset=UTF-8','User-Agent':'PetHub/1.2 (community lost-pet finder; local demo)'})
        with urllib.request.urlopen(req,timeout=18) as response:
            if response.status!=200: raise RuntimeError(f'HTTP {response.status}')
            return json.loads(response.read().decode('utf-8'))
    def nominatim_fallback():
        # Consultas breves separadas: Nominatim suele interpretar mejor términos
        # locales sencillos que una frase larga con varias categorías mezcladas.
        terms={'vet':['veterinaria','clínica veterinaria'],
               'shop':['tienda de mascotas','pet shop'],
               'shelter':['refugio de animales','perrera'] }[kind]
        found={}
        for term in terms:
            params={'q':term,'format':'jsonv2','limit':'20','bounded':'1',
                    'viewbox':f'{west},{north},{east},{south}'}
            req=urllib.request.Request('https://nominatim.openstreetmap.org/search?'+urllib.parse.urlencode(params),
                headers={'User-Agent':'PetHub/1.3 (community lost-pet finder; contact: pethub.notificaciones@gmail.com)','Accept-Language':'es'})
            with urllib.request.urlopen(req,timeout=7) as response:
                nom=json.loads(response.read().decode('utf-8'))
            for place in nom:
                lat=place.get('lat'); lon=place.get('lon')
                if not lat or not lon: continue
                key=(round(float(lat),5),round(float(lon),5))
                found[key]={'lat':float(lat),'lon':float(lon),
                    'name':str(place.get('name') or place.get('display_name','Lugar en OpenStreetMap').split(',')[0])[:120],
                    'address':str(place.get('display_name',''))[:180],'phone':'','website':'','kind':kind}
            if len(found)>=30: break
        return list(found.values())[:50]

    # No nos quedamos con el primer servidor que falla: esperamos cualquier respuesta válida.
    from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError as FuturesTimeout
    pool=ThreadPoolExecutor(max_workers=len(endpoints)); futures=[pool.submit(fetch,e) for e in endpoints]
    try:
        for future in as_completed(futures,timeout=17):
            try:
                payload=future.result(); items=[]
                for el in payload.get('elements',[])[:150]:
                    center=el.get('center') or {}; lat=el.get('lat',center.get('lat')); lon=el.get('lon',center.get('lon'))
                    if lat is None or lon is None: continue
                    tags=el.get('tags') or {}; name=tags.get('name') or {'vet':'Veterinaria sin nombre','shop':'Tienda de mascotas sin nombre','shelter':'Refugio de animales sin nombre'}[kind]
                    addr=', '.join(x for x in [tags.get('addr:street'),tags.get('addr:housenumber'),tags.get('addr:suburb'),tags.get('addr:city')] if x)
                    web=(tags.get('website') or tags.get('contact:website') or '').strip()
                    if web and not web.startswith(('http://','https://')): web='https://'+web
                    items.append({'lat':float(lat),'lon':float(lon),'name':str(name)[:120],'address':addr[:180],'phone':(tags.get('phone') or tags.get('contact:phone') or '')[:50],'website':web[:250],'kind':kind})
                if items:
                    _MAP_POI_CACHE[key]=(time.time(),items)
                    return {'items':items,'cached':False,'source':'OpenStreetMap'}
                empty_payload=payload
            except Exception as exc: last_error=str(exc)[:200]
        if empty_payload is not None:
            try:
                items=nominatim_fallback()
                _MAP_POI_CACHE[key]=(time.time(),items)
                return {'items':items,'cached':False,'source':'OpenStreetMap / Nominatim'}
            except Exception as nom_error:
                last_error=str(nom_error)[:200]
            _MAP_POI_CACHE[key]=(time.time(),[])
            return {'items':[],'cached':False,'source':'OpenStreetMap','detail':last_error}
        try:
            items=nominatim_fallback()
            _MAP_POI_CACHE[key]=(time.time(),items)
            return {'items':items,'cached':False,'source':'OpenStreetMap / Nominatim'}
        except Exception as nom_error:
            last_error=str(nom_error)[:200]
        return {'error':'Los servidores de OpenStreetMap no respondieron. Intenta nuevamente o acerca el mapa.','detail':last_error,'items':[]},503
    except FuturesTimeout:
        try:
            items=nominatim_fallback()
            _MAP_POI_CACHE[key]=(time.time(),items)
            return {'items':items,'cached':False,'source':'OpenStreetMap / Nominatim'}
        except Exception as nom_error:
            return {'error':'La búsqueda de servicios tardó demasiado. Acerca el mapa e inténtalo nuevamente.','detail':str(nom_error)[:200],'items':[]},503
    finally:
        for f in futures:
            if not f.done(): f.cancel()
        pool.shutdown(wait=False,cancel_futures=True)


@app.route('/mapa')
def mapa():
    db=get_db()
    rows=db.execute("""SELECT r.id_reporte,r.tipo,r.especie,r.nombre_mascota,r.descripcion,r.fecha_publicacion,d.nombre distrito,ub.latitud,ub.longitud,
      (SELECT url FROM foto WHERE id_reporte=r.id_reporte ORDER BY orden LIMIT 1) foto
      FROM reporte r JOIN ubicacion ub ON ub.id_reporte=r.id_reporte JOIN distrito d ON d.id_distrito=ub.id_distrito
      WHERE r.estado='activo' ORDER BY r.fecha_publicacion DESC""").fetchall()
    # Centros aproximados por distrito para el mapa; no se exponen domicilios exactos.
    coords={'Ate':(-12.026,-76.920),'Barranco':(-12.148,-77.021),'Breña':(-12.057,-77.050),'Carabayllo':(-11.853,-77.037),'Chaclacayo':(-11.982,-76.767),'Chorrillos':(-12.171,-77.018),'Cieneguilla':(-12.083,-76.765),'Comas':(-11.939,-77.058),'El Agustino':(-12.043,-76.999),'Independencia':(-11.997,-77.050),'Jesús María':(-12.071,-77.048),'La Molina':(-12.083,-76.938),'La Victoria':(-12.065,-77.030),'Lima':(-12.046,-77.043),'Lince':(-12.083,-77.036),'Los Olivos':(-11.984,-77.070),'Lurigancho':(-11.936,-76.990),'Lurín':(-12.270,-76.875),'Magdalena del Mar':(-12.091,-77.073),'Miraflores':(-12.119,-77.029),'Pachacámac':(-12.231,-76.865),'Pueblo Libre':(-12.076,-77.062),'Puente Piedra':(-11.865,-77.076),'Punta Hermosa':(-12.337,-76.822),'Rímac':(-12.028,-77.035),'San Borja':(-12.101,-76.999),'San Isidro':(-12.097,-77.035),'San Juan de Lurigancho':(-11.970,-76.998),'San Juan de Miraflores':(-12.163,-76.963),'San Luis':(-12.075,-76.997),'San Martín de Porres':(-12.018,-77.080),'San Miguel':(-12.077,-77.090),'Santa Anita':(-12.043,-76.972),'Santiago de Surco':(-12.135,-76.990),'Surquillo':(-12.115,-77.012),'Villa El Salvador':(-12.210,-76.940),'Villa María del Triunfo':(-12.160,-76.920),'Callao':(-12.056,-77.118)}
    data=[]
    for r in rows:
        latlon=coords.get(r['distrito'],(-12.046,-77.043))
        lat=float(r['latitud']) if r['latitud'] is not None else latlon[0]
        lon=float(r['longitud']) if r['longitud'] is not None else latlon[1]
        data.append(dict(id=r['id_reporte'],tipo=r['tipo'],especie=r['especie'],nombre=r['nombre_mascota'] or r['especie'],distrito=r['distrito'],fecha=r['fecha_publicacion'],lat=lat,lon=lon,foto=r['foto'],foto_url=(url_for('static', filename='uploads/'+r['foto']) if r['foto'] else None),url=url_for('detalle', id_reporte=r['id_reporte'])))
    return render_template('mapa.html',reportes=data,user=current_user())

@app.route('/perfil',methods=['GET','POST'])
@login_required
def perfil():
    db=get_db(); uid=session['user_id']
    if request.method=='POST':
        action=request.form.get('action','profile')
        if action=='settings':
            mostrar=1 if request.form.get('mostrar_telefono')=='on' else 0
            notificaciones=1 if request.form.get('notificaciones')=='on' else 0
            alertas_zona=1 if request.form.get('alertas_zona')=='on' else 0
            marketing_opt_in=1 if request.form.get('marketing_opt_in')=='on' else 0
            marketing_at=datetime.now().isoformat(timespec='seconds') if marketing_opt_in else None
            db.execute('UPDATE usuario SET marketing_opt_in=?,marketing_opt_in_at=? WHERE id_usuario=?',(marketing_opt_in,marketing_at,uid))
            db.execute('UPDATE perfil SET mostrar_telefono=?,notificaciones=?,alertas_zona=? WHERE id_usuario=?',(mostrar,notificaciones,alertas_zona,uid))
            db.commit(); flash('Configuración guardada.','success'); return redirect(url_for('perfil'))
        bio=request.form.get('bio','').strip()[:500]
        distrito=request.form.get('distrito','').strip()[:80]
        foto_file=request.files.get('foto_perfil')
        foto_path=None
        if foto_file and foto_file.filename:
            try:
                image_bytes=process_uploaded_image(foto_file)
                foto_path='perfil_'+uuid.uuid4().hex+'.jpg'
                os.makedirs(app.config['UPLOAD_FOLDER'],exist_ok=True)
                with open(os.path.join(app.config['UPLOAD_FOLDER'],foto_path),'wb') as image_file: image_file.write(image_bytes)
            except ValueError as exc:
                app.logger.warning('Profile image upload rejected for user %s: %s', uid, str(exc)[:180])
                flash(str(exc),'warning')
                return redirect(url_for('perfil'))
        if foto_path:
            db.execute('UPDATE perfil SET bio=?,distrito=?,foto=? WHERE id_usuario=?',(bio,distrito,foto_path,uid))
        else:
            db.execute('UPDATE perfil SET bio=?,distrito=? WHERE id_usuario=?',(bio,distrito,uid))
        db.commit(); flash('Perfil actualizado.','success'); return redirect(url_for('perfil'))
    user=db.execute('SELECT u.*,p.bio,p.distrito,p.foto,p.mostrar_telefono,p.notificaciones,p.alertas_zona FROM usuario u LEFT JOIN perfil p ON p.id_usuario=u.id_usuario WHERE u.id_usuario=?',(uid,)).fetchone()
    posts=db.execute("""SELECT r.*,d.nombre distrito,(SELECT url FROM foto WHERE id_reporte=r.id_reporte ORDER BY orden LIMIT 1) foto FROM reporte r JOIN ubicacion ub ON ub.id_reporte=r.id_reporte JOIN distrito d ON d.id_distrito=ub.id_distrito WHERE r.id_usuario=? ORDER BY r.fecha_publicacion DESC""",(uid,)).fetchall()
    report_count=db.execute('SELECT COUNT(*) FROM reporte WHERE id_usuario=?',(uid,)).fetchone()[0]
    community_points=db.execute('SELECT COALESCE(SUM(puntos),0) FROM comunidad_puntos_evento WHERE id_usuario=?',(uid,)).fetchone()[0]
    game_stats=db.execute('SELECT puntos,monedas,fusiones,max_nivel FROM pet_game_stats WHERE id_usuario=?',(uid,)).fetchone()
    community_place=db.execute('SELECT COUNT(*)+1 FROM (SELECT id_usuario,SUM(puntos) puntos FROM comunidad_puntos_evento GROUP BY id_usuario HAVING SUM(puntos) > ?) ',(community_points,)).fetchone()[0]
    return render_template('perfil.html',profile=user,posts=posts,report_count=report_count,community_points=community_points,game_stats=game_stats,community_place=community_place,user=current_user())

@app.route('/comunidades')
@login_required
def comunidades():
    db=get_db(); groups=db.execute("""SELECT c.*, (SELECT COUNT(*) FROM comunidad_miembro cm WHERE cm.id_comunidad=c.id_comunidad) miembros,
      (SELECT COUNT(*) FROM comunidad_miembro cm WHERE cm.id_comunidad=c.id_comunidad AND cm.id_usuario=?) unido FROM comunidad c ORDER BY c.nombre""",(session['user_id'],)).fetchall()
    return render_template('comunidades.html',groups=groups,user=current_user())

@app.route('/comunidad/<int:gid>',methods=['GET','POST'])
@login_required
def comunidad_detalle(gid):
    db=get_db(); group=db.execute('SELECT * FROM comunidad WHERE id_comunidad=?',(gid,)).fetchone()
    if not group: return redirect(url_for('comunidades'))
    if request.method=='POST':
        action=request.form.get('action')
        if action=='join':
            cur=db.execute('INSERT OR IGNORE INTO comunidad_miembro VALUES(?,?,?)',(gid,session['user_id'],datetime.now().isoformat(timespec='seconds')))
            if cur.rowcount: award_community_points(db,session['user_id'],'comunidad_join',gid,5)
        elif action=='leave': db.execute('DELETE FROM comunidad_miembro WHERE id_comunidad=? AND id_usuario=?',(gid,session['user_id']))
        elif action=='post':
            text=request.form.get('texto','').strip()[:2000]
            member=db.execute('SELECT 1 FROM comunidad_miembro WHERE id_comunidad=? AND id_usuario=?',(gid,session['user_id'])).fetchone()
            if text and member:
                cur=db.execute('INSERT INTO comunidad_post(id_comunidad,id_usuario,texto,fecha) VALUES(?,?,?,?)',(gid,session['user_id'],text,datetime.now().isoformat(timespec='seconds')))
                award_community_points(db,session['user_id'],'comunidad_post',cur.lastrowid,5)
            else: flash('Únete al grupo para publicar.','warning')
        db.commit(); return redirect(url_for('comunidad_detalle',gid=gid))
    joined=db.execute('SELECT 1 FROM comunidad_miembro WHERE id_comunidad=? AND id_usuario=?',(gid,session['user_id'])).fetchone()
    posts=db.execute('SELECT cp.*,u.nombre autor FROM comunidad_post cp JOIN usuario u ON u.id_usuario=cp.id_usuario WHERE cp.id_comunidad=? ORDER BY cp.id_post DESC',(gid,)).fetchall()
    return render_template('comunidad_detalle.html',group=group,joined=bool(joined),posts=posts,user=current_user())


# Fusiona Mascotas - tablero de juego arcade, progreso e historial
@app.route('/mascotas/jugar')
@login_required
def fusiona_full():
    return render_template('fusiona_full.html', user=current_user())

@app.route('/api/fusiona/guardar', methods=['POST'])
@login_required
def fusiona_save():
    data=request.get_json(silent=True) or {}
    try: score=max(0,min(10000000,int(data.get('score',0))))
    except (TypeError,ValueError): score=0
    try: max_level=max(1,min(200,int(data.get('max_level',1))))
    except (TypeError,ValueError): max_level=1
    try: reached=max(1,min(200,int(data.get('reached',1))))
    except (TypeError,ValueError): reached=1
    db=get_db(); uid=session['user_id']
    db.execute('CREATE TABLE IF NOT EXISTS fusiona_history(id INTEGER PRIMARY KEY AUTOINCREMENT,id_usuario INTEGER NOT NULL,score INTEGER NOT NULL,reached INTEGER NOT NULL,fecha TEXT NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS fusiona_progress(id_usuario INTEGER PRIMARY KEY,best_score INTEGER NOT NULL DEFAULT 0,max_level INTEGER NOT NULL DEFAULT 1,points INTEGER NOT NULL DEFAULT 0,FOREIGN KEY(id_usuario) REFERENCES usuario(id_usuario))')
    db.execute('INSERT INTO fusiona_progress(id_usuario) VALUES(?) ON CONFLICT(id_usuario) DO NOTHING',(uid,))
    db.execute('INSERT INTO fusiona_history(id_usuario,score,reached,fecha) VALUES(?,?,?,?)',(uid,score,reached,datetime.now().isoformat(timespec='seconds')))
    db.execute('UPDATE fusiona_progress SET best_score=MAX(best_score,?),max_level=MAX(max_level,?),points=MAX(points,?) WHERE id_usuario=?',(score,reached,score,uid))
    db.commit(); row=db.execute('SELECT best_score,max_level,points FROM fusiona_progress WHERE id_usuario=?',(uid,)).fetchone()
    milestones=[m for m in [10,25,50,100,150,200] if max_level>=m]
    return {'ok':True,'best_score':row['best_score'],'max_level':row['max_level'],'points':row['points'],'emblems':milestones}

@app.route('/api/fusiona/record')
@login_required
def fusiona_record():
    db=get_db(); uid=session['user_id']
    db.execute('CREATE TABLE IF NOT EXISTS fusiona_progress(id_usuario INTEGER PRIMARY KEY,best_score INTEGER NOT NULL DEFAULT 0,max_level INTEGER NOT NULL DEFAULT 1,points INTEGER NOT NULL DEFAULT 0,FOREIGN KEY(id_usuario) REFERENCES usuario(id_usuario))')
    row=db.execute('SELECT best_score,max_level,points FROM fusiona_progress WHERE id_usuario=?',(uid,)).fetchone()
    return dict(row) if row else {'best_score':0,'max_level':1,'points':0}

# ---------------------------------------------------------------------------
# Mini juego Fusiona Mascotas + clasificaciones independientes
# ---------------------------------------------------------------------------
PET_LEVEL_NAMES = {1:'Bebé',2:'Cachorro',3:'Perrito',4:'Perrito juguetón',5:'Perrito aventurero',6:'Compañero',7:'Mascota especial'}
PET_LEVEL_NAMES.update({nivel: f'Mascota nivel {nivel}' for nivel in range(8, 51)})
PET_LEVEL_EMOJIS = {nivel: ['🐶','🐱','🐰','🐹','🦊','🐻','🐼','🐨','🐸','🐵'][((nivel-1)//2)%10] for nivel in range(1,51)}


@app.route('/mascotas', methods=['GET', 'POST'])
@login_required
def mascotas_juego():
    # Mantiene la ruta antigua para enlaces guardados, pero dirige al juego principal.
    return redirect(url_for('fusiona_full'))

# Juego de mascota virtual, logros y tienda PetHub
VIRTUAL_PETS=[('perro','🐶','Perro'),('gato','🐱','Gato'),('conejo','🐰','Conejo'),('hamster','🐹','Hámster'),('tortuga','🐢','Tortuga'),('loro','🦜','Loro'),('zorro','🦊','Zorro'),('panda','🐼','Panda'),('capibara','🦫','Capibara'),('dragon','🐲','Dragón fantástico')]
SHOP_PRODUCTS=[
 {'id':'collar','category':'Paseo','name':'Collar Trixie New Premium','price':18,'emoji':'🦮','desc':'Collar regulable de nylon para paseos y uso diario.','image':'https://www.trixie.es/WebRoot/StoreWeb/Shops/Trixie/5D98/39C2/4F8D/ADB4/EFD3/0A6E/0E02/48A9/PHO_PRO_CLIP_Premium-201621-1.jpg'},
 {'id':'correa','category':'Paseo','name':'Kit de paseo para mascotas','price':22,'emoji':'🪢','desc':'Correa con mosquetón para paseos seguros.','image':'https://yiwusrc.com/images/custom/pet-supplies.jpg'},
 {'id':'plato','category':'Alimentación','name':'Plato de acero inoxidable','price':12,'emoji':'🥣','desc':'Plato de acero inoxidable con base antideslizante.','image':'https://cdn10.plentymarkets.com/mrt54q44tptl/item/images/7911/full/Hundefutternapf-Edelstahl-NEU.jpg'},
 {'id':'cama','category':'Descanso','name':'Kit de descanso EzyDog','price':45,'emoji':'🛏️','desc':'Cama acolchada para descanso de perros y gatos.','image':'https://ezydog.com.au/cdn/shop/files/LargeDog_EB_BeddingBundle.jpg?v=1748487531&width=2048'},
 {'id':'juguete','category':'Juguetes','name':'Hueso mordedor','price':10,'emoji':'🦴','desc':'Juguete mordedor resistente para entretenimiento supervisado.','image':'https://s7d2.scene7.com/is/image/PetSmart/5351188'},
 {'id':'cepillo','category':'Higiene','name':'Cepillo de aseo para perro y gato','price':16,'emoji':'🪮','desc':'Cepillo para retirar pelo suelto y mantener el pelaje cuidado.','image':'https://images-na.ssl-images-amazon.com/images/I/61dShD7xC7L.jpg'},
 {'id':'transportador','category':'Transporte','name':'Kennel transportador L60','price':65,'emoji':'🧳','desc':'Transportadora ventilada para traslados y visitas veterinarias.','image':'https://media.falabella.com/falabellaPE/130288782_1/w%3D1500%2Ch%3D1500%2Cfit%3Dcover'},
 {'id':'arena','category':'Higiene','name':'Arena sanitaria Clean Super Premium 4 kg','price':25,'emoji':'🐈','desc':'Arena aglomerante para el arenero de tu gato.','image':'https://bichourbano.cdn.magazord.com.br/img/2025/04/produto/1758/01-granulado-sanitario-clean-super-premium-c-carvao-ativado-e-bicarbonato-de-sodio-4-kg.png'},
 {'id':'gps','category':'Tecnología','name':'Tractive GPS Dog 4','price':120,'emoji':'📍','desc':'Localizador GPS para seguimiento; verifica compatibilidad y conectividad.','image':'https://cdn.pacifiko.com/image/cache/catalog/p/ZWYzMjc4M2-500x500.jpg'},
 {'id':'alimento-perro','category':'Alimentación','name':'Ricocan Adultos Original 15 kg','price':38,'emoji':'🐕','desc':'Alimento seco para perros; revisa la etapa de vida indicada.','image':'https://media.falabella.com/tottusPE/41896809_1/w%3D1200%2Ch%3D1200%2Cfit%3Dcover'},
 {'id':'alimento-gato','category':'Alimentación','name':'Ricocat Adultos 9 kg','price':32,'emoji':'🐈','desc':'Alimento para gatos en distintas etapas de vida.','image':'https://media.falabella.com/sodimacPE/4163710_03/w%3D1500%2Ch%3D1500%2Cfit%3Dcover'},
 {'id':'arena-premium','category':'Higiene','name':'Arena sanitaria con carbón activado','price':35,'emoji':'🐾','desc':'Arena absorbente para higiene del arenero.','image':'https://bichourbano.cdn.magazord.com.br/img/2025/04/produto/1758/01-granulado-sanitario-clean-super-premium-c-carvao-ativado-e-bicarbonato-de-sodio-4-kg.png'}
]

@app.route('/mascota-virtual', methods=['GET', 'POST'])
@login_required
def mascota_virtual():
    db = get_db()
    uid = session['user_id']
    today = datetime.now().date()
    today_s = today.isoformat()
    db.execute("INSERT OR IGNORE INTO virtual_pet(id_usuario) VALUES(?)", (uid,))
    pet = db.execute('SELECT * FROM virtual_pet WHERE id_usuario=?', (uid,)).fetchone()

    if request.method == 'POST':
        if request.form.get('action') == 'adopt':
            species = request.form.get('especie', 'perro')
            found = next((x for x in VIRTUAL_PETS if x[0] == species), VIRTUAL_PETS[0])
            name = request.form.get('nombre', 'Mi mascota').strip()[:30] or 'Mi mascota'
            db.execute('UPDATE virtual_pet SET nombre=?,especie=?,emoji=? WHERE id_usuario=?',
                       (name, found[0], found[1], uid))
            db.commit()
            flash('¡Tu compañero virtual está listo! Tu racha diaria se conserva.', 'success')
        else:
            flash('La mascota virtual ahora acompaña tu racha diaria. No necesita acciones de alimentación o limpieza.', 'info')
        return redirect(url_for('mascota_virtual'))

    # Una visita por día. Si se omite un día, la racha vuelve a 1.
    pet = db.execute('SELECT * FROM virtual_pet WHERE id_usuario=?', (uid,)).fetchone()
    last = (pet['ultimo_ingreso'] or '')[:10]
    streak = int(pet['racha_dias'] or 0)
    total_days = int(pet['dias_totales'] or 0)
    if last != today_s:
        if last:
            try:
                previous = datetime.strptime(last, '%Y-%m-%d').date()
                streak = streak + 1 if (today - previous).days == 1 else 1
            except ValueError:
                streak = 1
        else:
            streak = 1
        total_days += 1
        db.execute('UPDATE virtual_pet SET racha_dias=?,ultimo_ingreso=?,dias_totales=? WHERE id_usuario=?',
                   (streak, today_s, total_days, uid))
        db.commit()

    milestones = [1, 3, 7, 10, 14, 21, 30, 45, 60, 75, 90, 100, 125, 150, 175, 200, 225, 250, 300, 365]
    for milestone in milestones:
        if streak >= milestone:
            db.execute('INSERT OR IGNORE INTO pet_achievements(id_usuario,logro,fecha) VALUES(?,?,?)',
                       (uid, f'Racha de {milestone} días', today_s))
    db.commit()
    pet = db.execute('SELECT * FROM virtual_pet WHERE id_usuario=?', (uid,)).fetchone()
    achievements = db.execute('SELECT logro,fecha FROM pet_achievements WHERE id_usuario=? ORDER BY fecha DESC', (uid,)).fetchall()
    next_milestone = next((m for m in milestones if m > streak), 365)
    pet_level = min(200, 1 + streak // 7)
    return render_template('mascota_virtual.html', pet=pet, pets=VIRTUAL_PETS,
                           achievements=achievements, streak=pet['racha_dias'],
                           total_days=pet['dias_totales'], milestones=milestones,
                           next_milestone=next_milestone, pet_level=pet_level, user=current_user())

@app.route('/tienda',methods=['GET','POST'])
@login_required
def tienda():
 cart=session.get('shop_cart',{})
 if request.method=='POST':
  action=request.form.get('action'); pid=request.form.get('product'); product=next((x for x in SHOP_PRODUCTS if x['id']==pid),None)
  if action=='add' and product: cart[pid]=int(cart.get(pid,0))+1
  elif action=='remove' and product: cart[pid]=max(0,int(cart.get(pid,0))-1);
  cart={k:v for k,v in cart.items() if v>0}; session['shop_cart']=cart
  if request.headers.get('X-Requested-With') == 'fetch':
   items=[dict(p,quantity=int(cart.get(p['id'],0))) for p in SHOP_PRODUCTS if cart.get(p['id'])]; total=sum(p['price']*p['quantity'] for p in items)
   return {'ok':True,'items':items,'total':total,'cart_count':sum(x['quantity'] for x in items)}
  return redirect(url_for('tienda'))
 cart_items=[dict(p,quantity=int(cart.get(p['id'],0))) for p in SHOP_PRODUCTS if cart.get(p['id'])]; total=sum(p['price']*p['quantity'] for p in cart_items)
 order_message=session.pop('shop_order_message',None) if request.args.get('order') else None
 order_demo=session.pop('shop_order_demo',False) if request.args.get('order') else False
 order_method=session.pop('shop_order_method',None) if request.args.get('order') else None
 orders=get_db().execute('SELECT * FROM shop_orders WHERE id_usuario=? ORDER BY fecha DESC LIMIT 10',(session['user_id'],)).fetchall() if session.get('user_id') else []
 return render_template('tienda.html',products=SHOP_PRODUCTS,cart=cart_items,total=total,orders=orders,order_message=order_message,order_demo=order_demo,order_method=order_method,demo_payments_enabled=DEMO_PAYMENTS_ENABLED,yape_qr=url_for('static',filename='img/yape_vip_qr.jpeg'),user=current_user())

@app.route('/tienda/checkout',methods=['POST'])
@login_required
def shop_checkout():
 cart=session.get('shop_cart',{}); items=[p for p in SHOP_PRODUCTS if cart.get(p['id'])];
 if not items: flash('Tu carrito está vacío.','warning'); return redirect(url_for('tienda'))
 total=sum(p['price']*int(cart[p['id']]) for p in items); summary='; '.join(f'{p["name"]} x{int(cart[p["id"]])} (S/ {p["price"]*int(cart[p["id"]]):.2f})' for p in items)
 db=get_db(); cur=db.execute('INSERT INTO shop_orders(id_usuario,productos,total,fecha) VALUES(?,?,?,?)',(session['user_id'],summary,total,datetime.now().isoformat(timespec='seconds'))); db.commit(); order_id=cur.lastrowid
 session['shop_order_message']=f'Hola PetHub, quiero coordinar mi pedido #{order_id}: {summary}. Total S/ {total:.2f}. Enviaré mi comprobante de Yape y quedo pendiente de entrega.'
 return redirect(url_for('tienda',order=order_id))

@app.route('/tienda/checkout-demo',methods=['POST'])
@login_required
def shop_checkout_demo():
 if not DEMO_PAYMENTS_ENABLED:
  flash('Los pagos de demostración están desactivados.','warning'); return redirect(url_for('tienda'))
 cart=session.get('shop_cart',{}); items=[p for p in SHOP_PRODUCTS if cart.get(p['id'])]
 if not items: flash('Tu carrito está vacío.','warning'); return redirect(url_for('tienda'))
 method=request.form.get('metodo','yape').lower()
 if method not in ('yape','plin','tarjeta'): method='yape'
 total=sum(p['price']*int(cart[p['id']]) for p in items)
 summary='; '.join(f'{p["name"]} x{int(cart[p["id"]])}' for p in items)
 db=get_db(); cur=db.execute("INSERT INTO shop_orders(id_usuario,productos,total,estado,fecha) VALUES(?,?,?,'pagado_demo',?)",(session['user_id'],summary,total,datetime.now().isoformat(timespec='seconds')))
 order_id=cur.lastrowid; db.commit(); session['shop_cart']={}
 session['shop_order_message']=f'Pedido de demostración #{order_id}: {summary}. Total S/ {total:.2f}. Método de prueba: {method.upper()}.'
 session['shop_order_demo']=True; session['shop_order_method']=method
 return redirect(url_for('tienda',order=order_id))


@app.route('/logros')
@login_required
def logros():
 db=get_db(); uid=session['user_id']; report_count=db.execute('SELECT COUNT(*) FROM reporte WHERE id_usuario=?',(uid,)).fetchone()[0]; joined=db.execute('SELECT COUNT(*) FROM comunidad_miembro WHERE id_usuario=?',(uid,)).fetchone()[0]; posts=db.execute('SELECT COUNT(*) FROM comunidad_post WHERE id_usuario=?',(uid,)).fetchone()[0]; stats=db.execute('SELECT fusiones,max_nivel FROM pet_game_stats WHERE id_usuario=?',(uid,)).fetchone()
 stats=stats or {'fusiones':0,'max_nivel':1}
 achieved=[('Primer reporte','Publicaste tu primer aviso',report_count>=1),('Protector de mascotas','Publicaste 5 avisos',report_count>=5),('Amigo de la comunidad','Te uniste a una comunidad',joined>=1),('Conversador','Publicaste en una comunidad',posts>=1),('Fusionador','Fusionaste 10 mascotas',stats['fusiones']>=10),('Evolución','Alcanzaste nivel 5 de fusión',stats['max_nivel']>=5)]
 for title,desc,ok in achieved:
  if ok: db.execute('INSERT OR IGNORE INTO pet_achievements(id_usuario,logro,fecha) VALUES(?,?,?)',(uid,title,datetime.now().isoformat()))
 db.commit(); saved=db.execute('SELECT logro,fecha FROM pet_achievements WHERE id_usuario=?',(uid,)).fetchall(); return render_template('logros.html',achieved=achieved,saved=saved,user=current_user())

@app.route('/ranking')
def ranking_comunidad():
    db=get_db()
    ranking=db.execute('SELECT u.id_usuario,u.nombre,COALESCE(SUM(e.puntos),0) puntos,COUNT(e.id_evento) aportes FROM usuario u LEFT JOIN comunidad_puntos_evento e ON e.id_usuario=u.id_usuario GROUP BY u.id_usuario ORDER BY puntos DESC,aportes DESC,u.nombre LIMIT 100').fetchall()
    return render_template('ranking.html',ranking=ranking,user=current_user())

@app.route('/reporte/<int:rid>/reaccion',methods=['POST'])
@login_required
def reaccion(rid):
    allowed={'like':'👍','love':'❤️','haha':'😂','wow':'😮','sad':'😢'}
    kind=request.form.get('tipo','like')
    if kind not in allowed: kind='like'
    db=get_db(); exists=db.execute('SELECT tipo FROM reaccion WHERE id_reporte=? AND id_usuario=?',(rid,session['user_id'])).fetchone()
    changed = not exists or exists['tipo'] != kind
    db.execute('INSERT INTO reaccion(id_reporte,id_usuario,tipo) VALUES(?,?,?) ON CONFLICT(id_reporte,id_usuario) DO UPDATE SET tipo=excluded.tipo', (rid,session['user_id'],kind))
    if changed:
        owner=db.execute('SELECT id_usuario FROM reporte WHERE id_reporte=?',(rid,)).fetchone()
        if owner and owner['id_usuario'] != session['user_id']:
            actor=db.execute('SELECT nombre FROM usuario WHERE id_usuario=?',(session['user_id'],)).fetchone()
            db.execute('INSERT INTO alerta(id_usuario,id_reporte,mensaje,fecha) VALUES(?,?,?,?)',(owner['id_usuario'],rid,f"{allowed[kind]} {actor['nombre']} reaccionó a tu aviso.",datetime.now().isoformat(timespec='seconds')))
    db.commit()
    if request.headers.get('X-Requested-With')=='fetch':
        counts={row['tipo']:row['n'] for row in db.execute('SELECT tipo,COUNT(*) n FROM reaccion WHERE id_reporte=? GROUP BY tipo',(rid,)).fetchall()}
        selected=db.execute('SELECT tipo FROM reaccion WHERE id_reporte=? AND id_usuario=?',(rid,session['user_id'])).fetchone()
        return {'ok':True,'counts':counts,'selected':selected['tipo'] if selected else None,'total':sum(counts.values())}
    return redirect(request.referrer or url_for('index'))

@app.route('/api/reporte/<int:rid>/comentarios', methods=['GET'])
def listar_comentarios(rid):
    db=get_db()
    if not db.execute('SELECT 1 FROM reporte WHERE id_reporte=?',(rid,)).fetchone(): return {'error':'Aviso no encontrado'},404
    rows=db.execute("SELECT co.id_comentario,co.texto,co.fecha,u.id_usuario,u.nombre,p.foto FROM comentario co JOIN usuario u ON u.id_usuario=co.id_usuario LEFT JOIN perfil p ON p.id_usuario=u.id_usuario WHERE co.id_reporte=? ORDER BY co.id_comentario ASC LIMIT 100",(rid,)).fetchall()
    return {'items':[dict(x) for x in rows]}

@app.route('/reporte/<int:rid>/comentario',methods=['POST'])
@login_required
def comentar(rid):
    texto=request.form.get('texto','').strip()[:1000]
    if not texto:
        if request.headers.get('X-Requested-With')=='fetch': return {'error':'Escribe un comentario.'},400
        flash('Escribe un comentario.','warning'); return redirect(request.referrer or url_for('detalle',id_reporte=rid))
    db=get_db(); reporte=db.execute('SELECT estado FROM reporte WHERE id_reporte=?',(rid,)).fetchone()
    if not reporte: return {'error':'Aviso no encontrado'},404
    if reporte['estado']!='activo': return {'error':'Este aviso está cerrado.'},400
    fecha=datetime.now().isoformat(timespec='seconds')
    cur=db.execute('INSERT INTO comentario(id_reporte,id_usuario,texto,fecha) VALUES(?,?,?,?)',(rid,session['user_id'],texto,fecha))
    owner=db.execute('SELECT id_usuario FROM reporte WHERE id_reporte=?',(rid,)).fetchone()
    if owner and owner['id_usuario'] != session['user_id']:
        actor=db.execute('SELECT nombre FROM usuario WHERE id_usuario=?',(session['user_id'],)).fetchone()
        db.execute('INSERT INTO alerta(id_usuario,id_reporte,mensaje,fecha) VALUES(?,?,?,?)',
                   (owner['id_usuario'],rid,f"💬 {actor['nombre']} comentó tu aviso.",fecha))
    db.commit()
    if request.headers.get('X-Requested-With')=='fetch':
        user=db.execute('SELECT nombre FROM usuario WHERE id_usuario=?',(session['user_id'],)).fetchone()
        return {'ok':True,'item':{'id_comentario':cur.lastrowid,'texto':texto,'fecha':fecha,'id_usuario':session['user_id'],'nombre':user['nombre'],'foto':db.execute('SELECT foto FROM perfil WHERE id_usuario=?',(session['user_id'],)).fetchone()['foto']}}
    return redirect(request.referrer or url_for('detalle',id_reporte=rid))

@app.route('/mensajes/<int:cid>/stream')
@login_required
def chat_stream(cid):
    uid = session['user_id']
    allowed = get_db().execute('SELECT 1 FROM conversacion WHERE id_conversacion=? AND (id_usuario1=? OR id_usuario2=?)', (cid, uid, uid)).fetchone()
    if not allowed:
        return {'error': 'forbidden'}, 403
    try:
        after = max(0, int(request.args.get('after', 0)))
    except (TypeError, ValueError):
        after = 0

    @stream_with_context
    def events():
        import time, json
        last = after
        while True:
            db = sqlite3.connect(DATABASE, timeout=5)
            db.row_factory = sqlite3.Row
            rows = db.execute('SELECT mp.id_mensaje,mp.id_usuario,mp.mensaje,mp.fecha,u.nombre FROM mensaje_privado mp JOIN usuario u ON u.id_usuario=mp.id_usuario WHERE mp.id_conversacion=? AND mp.id_mensaje>? ORDER BY mp.id_mensaje', (cid, last)).fetchall()
            db.close()
            for row in rows:
                payload = dict(row)
                last = payload['id_mensaje']
                yield 'id: %s\ndata: %s\n\n' % (last, json.dumps(payload, ensure_ascii=False))
            if not rows:
                yield ': keep-alive\n\n'
            time.sleep(0.45)
    return app.response_class(events(), mimetype='text/event-stream', headers={'Cache-Control':'no-cache','X-Accel-Buffering':'no'})


@app.route('/mensajes/<int:cid>/nuevos')
@login_required
def chat_nuevos(cid):
    db=get_db(); uid=session['user_id']; after=int(request.args.get('after',0))
    allowed=db.execute('SELECT 1 FROM conversacion WHERE id_conversacion=? AND (id_usuario1=? OR id_usuario2=?)',(cid,uid,uid)).fetchone()
    if not allowed: return {'error':'forbidden'},403
    rows=db.execute('SELECT mp.id_mensaje,mp.id_usuario,mp.mensaje,mp.fecha,u.nombre FROM mensaje_privado mp JOIN usuario u ON u.id_usuario=mp.id_usuario WHERE mp.id_conversacion=? AND mp.id_mensaje>? ORDER BY mp.id_mensaje',(cid,after)).fetchall()
    return {'messages':[dict(x) for x in rows]}

@app.route('/privacidad')
def politica_privacidad():
    return render_template('legal.html',user=current_user(),legal_page='privacidad')


@app.route('/terminos')
def terminos_uso():
    return render_template('legal.html',user=current_user(),legal_page='terminos')


@app.route('/health')
def health_check():
    try:
        get_db().execute('SELECT 1').fetchone()
        database_status='ok'
    except Exception:
        database_status='error'
    return {'status':'ok' if database_status=='ok' else 'degraded','database':database_status,'gemini':'configured' if bool(os.environ.get('GEMINI_API_KEY')) else 'not_configured','payments':'demo' if DEMO_PAYMENTS_ENABLED else 'manual','uploads':'ok' if os.path.isdir(app.config['UPLOAD_FOLDER']) else 'missing'}


@app.route('/robots.txt')
def robots_txt():
    body="User-agent: *\nAllow: /\nDisallow: /admin\nDisallow: /perfil\nDisallow: /mensajes\nDisallow: /api/\nDisallow: /ayuda/\nDisallow: /health\nSitemap: "+request.url_root.rstrip('/')+"/sitemap.xml\n"
    return body,200,{'Content-Type':'text/plain; charset=utf-8'}


@app.route('/sitemap.xml')
def sitemap_xml():
    base=request.url_root.rstrip('/')
    urls=[base+'/',base+'/privacidad',base+'/terminos']
    body='<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'+''.join('<url><loc>'+u+'</loc></url>' for u in urls)+'</urlset>'
    return body,200,{'Content-Type':'application/xml; charset=utf-8'}


# ---------------------------------------------------------------------------
# Archivos subidos
# ---------------------------------------------------------------------------
@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename)


# ---------------------------------------------------------------------------
# Arranque
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    with app.app_context():
        init_db()
    print("=" * 50)
    print("  PetHub listo → puerto único 8000 (PC y celulares en la misma red)")
    print("  Admin de demostración: admin@pethub.pe (clave local: admin123 si no configuraste PETHUB_ADMIN_PASSWORD)")
    print("=" * 50)
    app.run(host="0.0.0.0", port=8000, debug=False, threaded=True)
