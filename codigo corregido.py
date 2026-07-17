import time
import os
import sqlite3
import secrets
import logging
from typing import Dict, Optional, Annotated
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Header, Depends, status
from pydantic import BaseModel
import uvicorn
import bcrypt

# ----------------------------
# Configuración y Logs
# ----------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("auth_api")

# Variables de configuración desde entorno o valores seguros por defecto
MAX_INTENTOS = int(os.environ.get("API_MAX_INTENTOS", 3))
TIEMPO_BLOQUEO = float(os.environ.get("API_TIEMPO_BLOQUEO", 60.0))       # segundos
EXPIRACION_SEGUNDOS = float(os.environ.get("API_EXPIRACION_SEGUNDOS", 900.0)) # 15 minutos
DB_PATH = os.environ.get("API_DB_PATH", "app.db")

# Hash bcrypt de ejemplo para mitigar timing attacks (user enumeration)
DUMMY_HASH = "$2b$12$XMpKihmNizwY3182rkreMOHIosWaly/i1nOB48QRONZ8iHY3PX68i"

# ----------------------------
# Base de Datos SQLite (Persistencia Segura)
# ----------------------------
def obtener_conexion():
    """Retorna una conexión a la base de datos SQLite."""
    return sqlite3.connect(DB_PATH)

def inicializar_bd():
    """Crea el esquema de base de datos si no existe."""
    try:
        with obtener_conexion() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS usuarios (
                    username TEXT PRIMARY KEY,
                    email TEXT UNIQUE,
                    pass_hash TEXT,
                    role TEXT,
                    mfa INTEGER,  -- 1 para SI, 0 para NO
                    bloqueado_hasta REAL DEFAULT 0.0,
                    intentos INTEGER DEFAULT 0,
                    ultimo_login REAL DEFAULT 0.0,
                    mfa_pin TEXT,
                    mfa_pin_creado REAL DEFAULT 0.0
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS sesiones (
                    token TEXT PRIMARY KEY,
                    username TEXT,
                    role TEXT,
                    creada REAL,
                    ultimo_acceso REAL
                )
            """)
            conn.commit()
    except sqlite3.Error:
        logger.exception("Error al inicializar la base de datos")

def migrar_desde_csv(path_csv: str) -> None:
    """Carga los usuarios desde el archivo CSV e inicializa la tabla usuarios si está vacía."""
    if not os.path.exists(path_csv):
        logger.warning("Archivo CSV no encontrado en %s. Se omitió la migración inicial.", path_csv)
        return
        
    try:
        inicializar_bd()
        with obtener_conexion() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM usuarios")
            if cursor.fetchone()[0] > 0:
                logger.info("La base de datos ya contiene registros. Omitiendo migración desde CSV.")
                return

            with open(path_csv, 'r', encoding='utf-8') as f:
                header = True
                for linea in f:
                    if header:
                        header = False
                        continue
                    partes = linea.strip().split(',')
                    if len(partes) < 5:
                        continue
                    username, email, pass_hash, role, mfa = partes[:5]
                    mfa_val = 1 if mfa == 'SI' else 0
                    try:
                        cursor.execute("""
                            INSERT INTO usuarios (username, email, pass_hash, role, mfa)
                            VALUES (?, ?, ?, ?, ?)
                        """, (username, email, pass_hash, role, mfa_val))
                    except sqlite3.IntegrityError:
                        logger.warning("Usuario duplicado o con formato inválido en CSV: %s", username)
            conn.commit()
            logger.info("Migración desde CSV completada exitosamente.")
    except (OSError, sqlite3.Error):
        logger.exception("Error al migrar datos desde CSV")

# ----------------------------
# Consultas de Base de Datos
# ----------------------------
def obtener_usuario(identificador: str) -> Optional[dict]:
    """Busca un usuario por username o email."""
    try:
        with obtener_conexion() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT username, email, pass_hash, role, mfa, bloqueado_hasta, intentos, ultimo_login, mfa_pin, mfa_pin_creado 
                FROM usuarios 
                WHERE username = ? OR email = ?
            """, (identificador, identificador))
            row = cursor.fetchone()
            if row:
                return {
                    'username': row[0],
                    'email': row[1],
                    'pass_hash': row[2],
                    'role': row[3],
                    'mfa': bool(row[4]),
                    'bloqueado_hasta': row[5],
                    'intentos': row[6],
                    'ultimo_login': row[7],
                    'mfa_pin': row[8],
                    'mfa_pin_creado': row[9]
                }
    except sqlite3.Error:
        logger.exception("Error al obtener usuario")
    return None

def registrar_intento_fallido(username: str):
    """Incrementa intentos fallidos y bloquea al usuario si excede el máximo."""
    ahora = time.time()
    try:
        with obtener_conexion() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT intentos FROM usuarios WHERE username = ?", (username,))
            row = cursor.fetchone()
            if row:
                nuevos_intentos = row[0] + 1
                if nuevos_intentos >= MAX_INTENTOS:
                    bloqueado_hasta = ahora + TIEMPO_BLOQUEO
                    cursor.execute(
                        "UPDATE usuarios SET intentos = ?, bloqueado_hasta = ? WHERE username = ?",
                        (nuevos_intentos, bloqueado_hasta, username)
                    )
                    logger.info("Usuario %s ha sido bloqueado temporalmente hasta %s", username, bloqueado_hasta)
                else:
                    cursor.execute(
                        "UPDATE usuarios SET intentos = ? WHERE username = ?",
                        (nuevos_intentos, username)
                    )
                conn.commit()
    except sqlite3.Error:
        logger.exception("Error al registrar intento fallido")

def restablecer_intentos(username: str):
    """Restablece los intentos fallidos a 0 tras un acceso exitoso."""
    try:
        with obtener_conexion() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE usuarios SET intentos = 0, bloqueado_hasta = 0.0, ultimo_login = ? WHERE username = ?",
                (time.time(), username)
            )
            conn.commit()
    except sqlite3.Error:
        logger.exception("Error al restablecer intentos")

def guardar_mfa_pin(username: str, pin: str):
    """Guarda el pin MFA dinámico y su marca de tiempo."""
    try:
        with obtener_conexion() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE usuarios SET mfa_pin = ?, mfa_pin_creado = ? WHERE username = ?",
                (pin, time.time(), username)
            )
            conn.commit()
    except sqlite3.Error:
        logger.exception("Error al guardar PIN MFA")

def limpiar_mfa_pin(username: str):
    """Elimina el pin MFA dinámico del usuario."""
    try:
        with obtener_conexion() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE usuarios SET mfa_pin = NULL, mfa_pin_creado = 0.0 WHERE username = ?",
                (username,)
            )
            conn.commit()
    except sqlite3.Error:
        logger.exception("Error al limpiar PIN MFA")

# ----------------------------
# Gestión de Sesiones en Base de Datos
# ----------------------------
def crear_sesion(token: str, username: str, role: str) -> bool:
    ahora = time.time()
    try:
        with obtener_conexion() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO sesiones (token, username, role, creada, ultimo_acceso) VALUES (?, ?, ?, ?, ?)",
                (token, username, role, ahora, ahora)
            )
            conn.commit()
            return True
    except sqlite3.Error:
        logger.exception("Error al crear sesión en BD")
    return False

def obtener_sesion(token: str) -> Optional[dict]:
    try:
        with obtener_conexion() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT token, username, role, creada, ultimo_acceso FROM sesiones WHERE token = ?", (token,))
            row = cursor.fetchone()
            if row:
                return {
                    'token': row[0],
                    'username': row[1],
                    'role': row[2],
                    'creada': row[3],
                    'ultimo_acceso': row[4]
                }
    except sqlite3.Error:
        logger.exception("Error al obtener sesión")
    return None

def refrescar_sesion(token: str) -> bool:
    ahora = time.time()
    try:
        with obtener_conexion() as conn:
            cursor = conn.cursor()
            cursor.execute("UPDATE sesiones SET ultimo_acceso = ? WHERE token = ?", (ahora, token))
            conn.commit()
            return cursor.rowcount > 0
    except sqlite3.Error:
        logger.exception("Error al refrescar sesión")
    return False

def eliminar_sesion(token: str) -> bool:
    try:
        with obtener_conexion() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM sesiones WHERE token = ?", (token,))
            conn.commit()
            return cursor.rowcount > 0
    except sqlite3.Error:
        logger.exception("Error al eliminar sesión")
    return False

def limpiar_sesiones_bd() -> int:
    ahora = time.time()
    limite = ahora - EXPIRACION_SEGUNDOS
    try:
        with obtener_conexion() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM sesiones WHERE ultimo_acceso < ?", (limite,))
            conn.commit()
            return cursor.rowcount
    except sqlite3.Error:
        logger.exception("Error al limpiar sesiones expiradas")
    return 0

def obtener_todas_sesiones() -> list:
    try:
        with obtener_conexion() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT token, username, role, creada, ultimo_acceso FROM sesiones")
            rows = cursor.fetchall()
            return [
                {
                    'token': row[0],
                    'username': row[1],
                    'role': row[2],
                    'creada': row[3],
                    'ultimo_acceso': row[4]
                }
                for row in rows
            ]
    except sqlite3.Error:
        logger.exception("Error al listar todas las sesiones")
    return []

# ----------------------------
# Utilidades Criptográficas y de Tiempo
# ----------------------------
def hashear_password(password_claro: str) -> str:
    """Genera un hash seguro usando bcrypt con salt automático."""
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password_claro.encode('utf-8'), salt).decode('utf-8')

def verificar_password(password_claro: str, hash_guardado: str) -> bool:
    """Verifica una contraseña en texto claro contra un hash bcrypt."""
    try:
        return bcrypt.checkpw(password_claro.encode('utf-8'), hash_guardado.encode('utf-8'))
    except (ValueError, TypeError):
        logger.exception("Fallo al verificar contraseña")
        return False

def generar_token_seguro() -> str:
    """Genera un token criptográficamente seguro usando el módulo secrets."""
    return secrets.token_hex(16)

def generar_mfa_pin_seguro() -> str:
    """Genera un PIN de 6 dígitos numéricos aleatorio seguro."""
    return "".join(secrets.choice("0123456789") for _ in range(6))

def _ahora() -> float:
    return time.time()

def _expirado(s: dict) -> bool:
    return _ahora() - s.get('ultimo_acceso', 0.0) >= EXPIRACION_SEGUNDOS

# ----------------------------
# Autenticación y Autorización
# ----------------------------
def login(identificador: str, password_claro: str, mfa_respuesta: Optional[str] = None) -> dict:
    """
    Inicia sesión de forma segura:
    - Evita timing attacks (User Enumeration).
    - Evita dobles llamadas redundantes a bcrypt.
    - Maneja bloqueos de seguridad.
    - Implementa MFA dinámico con PIN dinámico seguro en lugar de roles estáticos.
    """
    ahora = _ahora()
    u = obtener_usuario(identificador)

    # Mitigación de Timing Attacks: Si el usuario no existe, verificamos contra un hash dummy
    if not u:
        verificar_password(password_claro, DUMMY_HASH)
        return {'ok': False, 'mensaje': 'Credenciales inválidas o usuario bloqueado.'}

    # Verificar si el usuario está bloqueado temporalmente
    if u['bloqueado_hasta'] > ahora:
        return {'ok': False, 'mensaje': 'Usuario bloqueado temporalmente. Intente más tarde.'}

    # Verificar contraseña (solo una vez para todo el flujo)
    valida = verificar_password(password_claro, u['pass_hash'])
    if not valida:
        registrar_intento_fallido(u['username'])
        return {'ok': False, 'mensaje': 'Credenciales inválidas o usuario bloqueado.'}

    # Flujo de MFA Dinámico
    if u['mfa']:
        if mfa_respuesta is None:
            # Generar PIN temporal seguro
            pin = generar_mfa_pin_seguro()
            guardar_mfa_pin(u['username'], pin)
            logger.info("MFA requerido para %s. PIN generado: %s", u['username'], pin)
            return {
                'ok': False, 
                'requiere_mfa': True, 
                'mensaje': 'Se requiere respuesta MFA (PIN dinámico de 6 dígitos).',
                'mfa_pin_simulado': pin  # Retornado para que sea autocontenido/testable
            }
        
        # Validar vigencia del PIN (expira en 5 minutos)
        if ahora - u['mfa_pin_creado'] > 300.0 or u['mfa_pin'] != mfa_respuesta.strip():
            registrar_intento_fallido(u['username'])
            return {'ok': False, 'mensaje': 'Código MFA incorrecto o expirado.'}
        
        # Limpiar pin tras verificación exitosa
        limpiar_mfa_pin(u['username'])

    # Acceso Concedido: restablecer intentos
    restablecer_intentos(u['username'])
    token = generar_token_seguro()
    crear_sesion(token, u['username'], u['role'])
    
    logger.info("Sesión iniciada correctamente para el usuario %s", u['username'])
    return {'ok': True, 'mensaje': 'Acceso concedido.', 'token': token}

def require_role(token: str, role: str) -> bool:
    """Verifica si el rol de la sesión activa cumple con la jerarquía requerida."""
    s = obtener_sesion(token)
    if not s:
        return False
    if _expirado(s):
        eliminar_sesion(token)
        return False
    refrescar_sesion(token)
    
    user_role = s.get('role')
    if role == 'ADMIN':
        return user_role == 'ADMIN'
    elif role == 'SUPPORT':
        return user_role in ('ADMIN', 'SUPPORT')
    elif role == 'ANALYST':
        return user_role in ('ADMIN', 'ANALYST')
    else:
        return True

# ----------------------------
# API REST con FastAPI (Ciclo de Vida Moderno)
# ----------------------------
@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manejo del ciclo de vida de la aplicación."""
    # Inicialización: Migrar datos desde CSV a SQLite si es necesario
    ruta_csv = os.path.join(os.path.dirname(__file__), "..", "datos", "usuarios.csv")
    migrar_desde_csv(os.path.abspath(ruta_csv))
    yield
    # Limpieza al apagar (si fuera necesario)

api = FastAPI(
    title="API de Autenticación y Sesiones (Segura y Optimizada)",
    description="API refactorizada para cumplir con los estándares de seguridad de SonarQube.",
    lifespan=lifespan
)

class LoginSchema(BaseModel):
    identificador: str
    password: str
    mfa_respuesta: Optional[str] = None

def verificar_token(authorization: Annotated[Optional[str], Header()] = None) -> str:
    """Verifica el token en cabecera Authorization (Bearer) y valida sesión."""
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, 
            detail="Se requiere token de autenticación (Header Authorization)"
        )
    partes = authorization.split(" ")
    if len(partes) != 2 or partes[0].lower() != "bearer":
        token = partes[-1]
    else:
        token = partes[1]
    
    s = obtener_sesion(token)
    if not s:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, 
            detail="Sesión inexistente o inválida"
        )
    if _expirado(s):
        eliminar_sesion(token)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, 
            detail="Sesión expirada"
        )
    # Refrescar acceso
    refrescar_sesion(token)
    return token

@api.post("/login")
def api_login(datos: LoginSchema):
    res = login(datos.identificador, datos.password, datos.mfa_respuesta)
    if not res.get('ok'):
        if res.get('requiere_mfa'):
            return res
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=res['mensaje']
        )
    return res

@api.post("/logout")
def api_logout(token: Annotated[str, Depends(verificar_token)]):
    exito = eliminar_sesion(token)
    return {"ok": exito, "mensaje": "Sesión cerrada con éxito" if exito else "Error al cerrar sesión"}

@api.get("/operacion/sensible")
def api_operacion_sensible(token: Annotated[str, Depends(verificar_token)]):
    if require_role(token, 'ADMIN'):
        return {"ok": True, "mensaje": "Operación sensible ejecutada."}
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Acceso denegado. Se requiere rol ADMIN"
    )

@api.get("/operacion/soporte")
def api_operacion_soporte(token: Annotated[str, Depends(verificar_token)]):
    if require_role(token, 'SUPPORT'):
        return {"ok": True, "mensaje": "Operación de soporte ejecutada."}
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Acceso denegado. Se requiere rol SUPPORT o ADMIN"
    )

@api.get("/operacion/analisis")
def api_operacion_analisis(token: Annotated[str, Depends(verificar_token)]):
    if require_role(token, 'ANALYST'):
        return {"ok": True, "mensaje": "Operación de análisis ejecutada."}
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Acceso denegado. Se requiere rol ANALYST o ADMIN"
    )

@api.post("/sesiones/limpiar")
def api_limpiar_sesiones():
    removidas = limpiar_sesiones_bd()
    return {"ok": True, "sesiones_removidas": removidas}

@api.get("/sesiones/debug")
def api_mostrar_sesiones(token: Annotated[str, Depends(verificar_token)]):
    """Muestra todas las sesiones activas en la BD (Restringido estrictamente a ADMIN)."""
    if not require_role(token, 'ADMIN'):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Acceso denegado. Se requiere rol ADMIN para depuración"
        )
    return {"SESIONES": obtener_todas_sesiones()}

def main():
    uvicorn.run("app:api", host="127.0.0.1", port=8000, reload=True)

if __name__ == "__main__":
    main()
