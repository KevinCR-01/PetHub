# PetHub — Revisión 46

Aplicación web de búsqueda y publicación de avisos de mascotas. Esta versión está preparada para subir el código fuente a GitHub.

## Estructura

```text
PetHub/
├── frontend/
│   └── README.md
├── backend/
│   ├── app.py
│   ├── requirements.txt
│   ├── templates/
│   └── static/
├── database/
│   └── README.md
├── docs/
│   ├── CAMBIOS_REVISION_46.md
│   └── FUENTES_IMAGENES_TIENDA.md
├── .gitignore
└── README.md
```

**Nota de arquitectura:** el proyecto original utiliza Flask con plantillas Jinja. Para mantenerlo funcionando, las plantillas y los recursos estáticos permanecen dentro de `backend/`; `frontend/` documenta esa organización y no contiene una aplicación separada de React/Vue.

## Requisitos
- Windows 10/11 o sistema compatible.
- Python 3.10 o posterior.
- Conexión a Internet para instalar dependencias y consultar servicios externos.

## Ejecutar en Windows

Abre CMD dentro de `backend/` y ejecuta:

```bash
py -m venv .venv
.venv\Scripts\activate
py -m pip install -r requirements.txt
copy .env.example .env
py app.py
```

Después abre `http://127.0.0.1:8000`.

## Configuración privada

1. Copia `backend/.env.example` a `backend/.env`.
2. Completa tus claves y credenciales solo en el archivo `.env` local.
3. **Nunca subas `.env`, contraseñas, claves API ni tokens a GitHub.**
4. El asistente Gemini solo estará disponible en una instalación que tenga configurada su propia `GEMINI_API_KEY`.

## Datos locales que no se publican

Por privacidad y seguridad, este repositorio no contiene:
- `pethub.db` (puede contener usuarios, avisos, mensajes y correos).
- Fotografías privadas de `static/uploads/`.
- `.env` ni credenciales.
- El QR personal de Yape (`backend/static/img/yape_vip_qr.jpeg`).

Si necesitas conservar el QR de Yape en tu instalación local, coloca tu copia en esa ruta después de descargar el repositorio. No lo publiques en un repositorio público.

## Importante sobre pagos
Las solicitudes VIP se validan manualmente. El administrador debe comprobar el abono en su cuenta antes de aprobarlo. No hay conexión automática con Yape.

## Documentación
Consulta `docs/` para el resumen de cambios y las fuentes de imágenes.

## Estado
Prototipo académico local. Antes de desplegarlo públicamente, revisa autenticación, configuración de secretos, privacidad, copias de seguridad y pruebas funcionales.
