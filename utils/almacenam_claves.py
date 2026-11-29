import base64
import binascii
import json
import logging
import os
import stat
import tempfile
import unicodedata
from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from trabajofinal.utils.exceptions import KeyStorageError


logger = logging.getLogger("evoto.keys")

VERSION = 1
LONGITUD_SALT = 16
LONGITUD_NONCE = 12 #Tamaño estándar AES-GCM
LONGITUD_CLAVE = 32 #AES-256

PARAMETROS_KDF = {"time_cost": 3, "memory_cost": 64 * 1024, "parallelism": 4}

# límites para evitar que fichero manipulado consuma demasiados recursos
LIMITES_KDF = {
    "time_cost": (1, 10),
    "memory_cost": (8 * 1024, 512 * 1024),
    "parallelism": (1, 16)
}

ERROR_CARGA = "No se pudo abrir la clave: contraseña incorrecta o fichero dañado"
ERROR_FORMATO = "Formato de fichero de clave no válido"


def _convertir_password(password) -> bytes:
    #comprobamos contraseña válida y a bytes
    if not isinstance(password, str) or not password:
        raise KeyStorageError("La contraseña no puede estar vacía")

    password_normalizada = unicodedata.normalize("NFKC", password)
    return password_normalizada.encode("utf-8")


def _generar_clave(password: str, salt: bytes, parametros: dict) -> bytes:
    #   GENERACION CLAVE DEL CIFRADO
    return hash_secret_raw(
        secret=_convertir_password(password),
        salt=salt,
        time_cost=parametros["time_cost"],
        memory_cost=parametros["memory_cost"],
        parallelism=parametros["parallelism"],
        hash_len=LONGITUD_CLAVE,
        type=Type.ID,
    )


def _crear_aad(cabecera: dict) -> bytes:
    #cabecera a bytes (poder usarla como dato autenticado)
    return json.dumps(cabecera, sort_keys=True, separators=(",", ":")).encode()


def save_private_key(private_key, path: str, password: str, kdf_params: dict | None = None) -> None:
    """Cifra y guarda la clave privada en un fichero."""

    parametros = dict(PARAMETROS_KDF if kdf_params is None else kdf_params)

    #comprobacion limites parametros
    for nombre, (minimo, maximo) in LIMITES_KDF.items():
        if not (minimo <= parametros.get(nombre, -1) <= maximo):
            raise KeyStorageError(f"Parámetro de KDF fuera de rango: {nombre}")

    #nuevos valores aleatorios CADA VEZ QUE SE GUARDA LA CLAVE
    salt = os.urandom(LONGITUD_SALT)
    nonce = os.urandom(LONGITUD_NONCE)

    cabecera = {
        "version": VERSION,
        "cipher": "AES-256-GCM",
        "kdf": "argon2id",
        **parametros,
        "salt": base64.b64encode(salt).decode(),
    }

    # clave privada en formato DER (SIN CIFRAR AÚN)
    datos_originales = private_key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    #gen clave de cifrado y ciframos los datos originales
    clave = _generar_clave(password, salt, parametros)
    datos_cifrados = AESGCM(clave).encrypt(nonce, datos_originales, _crear_aad(cabecera))

    #preparacion contenido a guardar en el fichero
    contenido = {
        **cabecera,
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(datos_cifrados).decode()
    }

    #FICHERO TEMPORAL por si error al guardar
    directorio = os.path.dirname(os.path.abspath(path))
    fd, ruta_temporal = tempfile.mkstemp(dir=directorio, prefix=".key_", suffix=".tmp")

    try:
        with os.fdopen(fd, "w") as fichero:
            json.dump(contenido, fichero)
            fichero.flush()
            os.fsync(fichero.fileno())

        #permisos --> solo el propietario puede acceder al fichero
        os.chmod(ruta_temporal, 0o600)

        #fichero anterior por el nuevo
        os.replace(ruta_temporal, path)

    except Exception:
        #fallo --> se elimina el fichero temporal
        if os.path.exists(ruta_temporal):
            os.remove(ruta_temporal)
        raise

    logger.info(
        "Clave %s guardada: AES-256-GCM, KDF Argon2id (t=%d, m=%d KiB, p=%d)",
        type(private_key).__name__,
        parametros["time_cost"],
        parametros["memory_cost"],
        parametros["parallelism"]
    )


def load_private_key(path: str, password: str):
    """Carga y descifra una clave privada guardada."""

    try:
        permisos = stat.S_IMODE(os.stat(path).st_mode)

        if os.name == "posix" and permisos & 0o077:
            logger.warning("El fichero de clave tiene permisos demasiado abiertos (%o)", permisos)

        #lectura contenido del fichero
        with open(path, "r") as fichero:
            contenido = json.load(fichero)

        #datos para descifrar la clave
        salt = base64.b64decode(contenido["salt"], validate=True)
        nonce = base64.b64decode(contenido["nonce"], validate=True)
        datos_cifrados = base64.b64decode(contenido["ciphertext"], validate=True)

        parametros = {nombre: contenido[nombre] for nombre in LIMITES_KDF}

        cabecera = {
            nombre: valor for nombre, valor in contenido.items()
            if nombre not in ("nonce", "ciphertext")
        }

        #comprobacion algoritmos y versión
        if (contenido["version"] != VERSION
                or contenido["cipher"] != "AES-256-GCM"
                or contenido["kdf"] != "argon2id"):
            raise ValueError("Versión o algoritmos no soportados")

        #compr tamaño de salt y nonce
        if len(salt) != LONGITUD_SALT or len(nonce) != LONGITUD_NONCE:
            raise ValueError("Longitudes incorrectas")

        for nombre, (minimo, maximo) in LIMITES_KDF.items():
            if not isinstance(parametros[nombre], int) or not (minimo <= parametros[nombre] <= maximo):
                raise ValueError("Parámetros de KDF fuera de rango")

    except FileNotFoundError:
        raise KeyStorageError("No existe el fichero de clave")

    except (OSError, ValueError, KeyError, TypeError, binascii.Error):
        raise KeyStorageError(ERROR_FORMATO)

    #generar clave a partir de la contraseña introducida
    clave = _generar_clave(password, salt, parametros)

    try:
        #descifrar los datos y comprobar que no han sido modificados
        datos_originales = AESGCM(clave).decrypt(
            nonce,
            datos_cifrados,
            _crear_aad(cabecera)
        )

    except InvalidTag:
        raise KeyStorageError(ERROR_CARGA)

    try:
        # recup clave privada a partir de los datos descifrados
        return serialization.load_der_private_key(datos_originales, password=None)

    except ValueError:
        raise KeyStorageError(ERROR_CARGA)




