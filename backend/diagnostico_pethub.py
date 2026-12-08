"""Diagnóstico local de PetHub; no imprime claves ni valores privados."""
from pathlib import Path
import importlib.util
import os
import sqlite3
import sys

ROOT = Path(__file__).resolve().parent
DB = ROOT / "pethub.db"
UPLOADS = ROOT / "static" / "uploads"

# Lee solo las variables de .env; nunca imprime sus valores.
ENV_FILE = ROOT / ".env"
if ENV_FILE.exists():
    for line in ENV_FILE.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip("\"\'").split("  #", 1)[0])


def check(label, ok, detail=""):
    status = "OK" if ok else "REVISAR"
    print(f"[{status}] {label}" + (f" — {detail}" if detail else ""))
    return bool(ok)


def main():
    critical = True
    for module in ("flask", "werkzeug", "PIL", "qrcode"):
        exists = importlib.util.find_spec(module) is not None
        critical = check(f"Dependencia {module}", exists) and critical
    check("Archivo .env local", (ROOT / ".env").exists(), "opcional; no se muestran sus valores")
    check("Clave Gemini", bool(os.environ.get("GEMINI_API_KEY")), "configurada" if os.environ.get("GEMINI_API_KEY") else "asistente remoto usará ayuda básica")
    check("SMTP", bool(os.environ.get("SMTP_HOST") and os.environ.get("SMTP_FROM")), "configurado" if os.environ.get("SMTP_HOST") and os.environ.get("SMTP_FROM") else "códigos de prueba aparecerán en CMD")
    check("Twilio SMS", bool(os.environ.get("TWILIO_ACCOUNT_SID") and os.environ.get("TWILIO_AUTH_TOKEN") and os.environ.get("TWILIO_FROM")))
    check("Twilio WhatsApp", bool(os.environ.get("TWILIO_ACCOUNT_SID") and os.environ.get("TWILIO_AUTH_TOKEN") and os.environ.get("TWILIO_WHATSAPP_FROM")))
    check("Pagos", os.environ.get("PETHUB_DEMO_PAYMENTS", "1") == "1", "modo local de demostración; no cobra dinero")
    check("Carpeta de fotografías", UPLOADS.exists())
    if not DB.exists():
        critical = check("Base de datos", False, "no se encontró pethub.db") and critical
    else:
        try:
            con = sqlite3.connect(DB)
            integrity = con.execute("PRAGMA integrity_check").fetchone()[0]
            tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            required = {"usuario", "reporte", "ubicacion", "foto", "alerta", "verificacion_usuario", "codigo_verificacion", "recuperacion_clave", "pago_vip"}
            missing = sorted(required - tables)
            check("Integridad SQLite", integrity == "ok", integrity)
            check("Tablas principales", not missing, "faltan: " + ", ".join(missing) if missing else f"{len(tables)} tablas")
            if "reporte" in tables and "foto" in tables:
                missing_photos = []
                for (filename,) in con.execute("SELECT url FROM foto"):
                    if not (UPLOADS / filename).is_file():
                        missing_photos.append(filename)
                check("Fotografías referenciadas", not missing_photos, f"faltan {len(missing_photos)} archivo(s)" if missing_photos else "todas las rutas encontradas")
            con.close()
        except Exception as exc:
            critical = check("Base de datos", False, type(exc).__name__) and critical
    print("\nDiagnóstico terminado. Las integraciones externas requieren sus propias cuentas y credenciales.")
    return 0 if critical else 1


if __name__ == "__main__":
    raise SystemExit(main())
