"""Crea una copia local consistente de la base de datos y las fotografías de PetHub."""
from datetime import datetime
from pathlib import Path
import sqlite3
import zipfile

ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / "pethub.db"
UPLOADS = ROOT / "static" / "uploads"
BACKUP_DIR = ROOT / "backups"


def main():
    if not DB_PATH.exists():
        raise SystemExit("No se encontró pethub.db. Ejecuta PetHub al menos una vez.")
    BACKUP_DIR.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    target = BACKUP_DIR / f"PetHub_respaldo_{stamp}.zip"
    temp_db = BACKUP_DIR / f"pethub_{stamp}.db"
    source = sqlite3.connect(DB_PATH)
    destination = sqlite3.connect(temp_db)
    try:
        source.backup(destination)
    finally:
        destination.close()
        source.close()
    try:
        with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.write(temp_db, "pethub.db")
            if UPLOADS.exists():
                for file in UPLOADS.rglob("*"):
                    if file.is_file():
                        archive.write(file, str(Path("static") / "uploads" / file.relative_to(UPLOADS)))
    finally:
        temp_db.unlink(missing_ok=True)
    old = sorted(BACKUP_DIR.glob("PetHub_respaldo_*.zip"), key=lambda f: f.stat().st_mtime, reverse=True)
    for file in old[10:]:
        file.unlink(missing_ok=True)
    print(f"Respaldo creado: {target}")
    print(f"Copias conservadas: {min(len(old), 10)}")


if __name__ == "__main__":
    main()
