import logging
import re
import secrets
import threading
import time
import unicodedata
from dataclasses import dataclass

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from trabajofinal.utils.crypto_utils import CryptoUtils
from trabajofinal.utils.exceptions import AlreadyVotedError, AuthError, CertificateAlreadyIssuedError, RegisterError


logger = logging.getLogger("evoto.auth")


# Parámetros Argon2id (proteger las contraseñas)
ARGON2_TIEMPO = 3
ARGON2_MEMORIA_KIB = 64 * 1024  # 64 MiB
ARGON2_PARALELISMO = 4
LONGITUD_HASH = 32
LONGITUD_SALT = 16

#configuración contraseñas y acceso a las cuentas
LONGITUD_MIN_PASSWORD = 12
LONGITUD_MAX_PASSWORD = 128
MAX_INTENTOS_FALLIDOS = 5
SEGUNDOS_BLOQUEO = 300
DURACION_RETO = 60
DURACION_SESION = 600
LONGITUD_RETO = 32

#formato identificadores de usuario
FORMATO_ID_USUARIO = re.compile(r"^[A-Za-z0-9._-]{3,64}$")

ERROR_GENERICO = "Credenciales incorrectas"


def validar_contrasena(password, user_id=None):
    """Comprueba requisitos de la contraseña"""

    if not isinstance(password, str):
        raise RegisterError("La contraseña debe ser texto")

    if len(password) < LONGITUD_MIN_PASSWORD:
        raise RegisterError(
            f"La contraseña debe tener al menos {LONGITUD_MIN_PASSWORD} caracteres"
        )

    if len(password) > LONGITUD_MAX_PASSWORD:
        raise RegisterError(
            f"La contraseña no puede superar {LONGITUD_MAX_PASSWORD} caracteres"
        )

    #tres tipos de caracteres diferentes
    tipos_caracteres = sum([
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(not c.isalnum() for c in password)
    ])

    if tipos_caracteres < 3:
        raise RegisterError(
            "La contraseña debe mezclar al menos 3 de: minúsculas, mayúsculas, dígitos, símbolos"
        )

    if user_id and user_id.lower() in password.lower():
        raise RegisterError("La contraseña no puede contener el nombre de usuario")


class PasswordManager:
    """Generar y comprobar los hashes de las contraseñas"""

    def __init__(self):
        self._ph = PasswordHasher(
            time_cost=ARGON2_TIEMPO,
            memory_cost=ARGON2_MEMORIA_KIB,
            parallelism=ARGON2_PARALELISMO,
            hash_len=LONGITUD_HASH,
            salt_len=LONGITUD_SALT,
        )

    @staticmethod
    def _normalizar(password: str) -> str:
        #normalizacion contraseña
        return unicodedata.normalize("NFKC", password)

    def hash(self, password: str) -> str:
        #hash de la contraseña antes de guardarla
        return self._ph.hash(self._normalizar(password))

    def verify(self, hash_guardado: str, password: str) -> bool:
        #comprobar si la contraseña introducida coincide con el hash guardado
        try:
            return self._ph.verify(hash_guardado, self._normalizar(password))
        except (VerificationError, InvalidHashError):
            return False

    def needs_rehash(self, hash_guardado: str) -> bool:
        #comprobar si el hash necesita actualizarse
        return self._ph.check_needs_rehash(hash_guardado)



def sign_login_challenge(private_key, election_id: str, user_id: str, challenge: bytes) -> bytes:
    """Firma el reto de inicio de sesión utilizando la clave privada del votante"""
    # IMPORTANTE: Esta función se usa para testear el proceso de autenticación, no en el flujo real de la aplicación.

    firma, _ = CryptoUtils().sign_data(
        private_key,
        CryptoUtils().build_login_message(election_id, user_id, challenge)
    )

    return firma


@dataclass
class Votante:
    user_id: str
    password_hash: str
    public_key: rsa.RSAPublicKey
    has_voted: bool = False
    issued_certificate: bool = False  # Indica si se ha emitido un certificado de firma para este votante


class RegistroCenso:
    """Gestiona censo de votantes y el proceso de autenticación
    Guarda el hash de la contraseña, la clave pública y si el usuario ya ha votado
    NO puede acceder al contenido del voto
    """

    def __init__(self, election_id: str, time_fn=time.monotonic):
        self.election_id = election_id
        self._time = time_fn
        self._crypto = CryptoUtils()
        self._pw = PasswordManager()
        self._votantes: dict[str, Votante] = {}
        self._intentos_fallidos: dict[str, list] = {}
        self._retos: dict[str, tuple] = {}
        self._sesiones: dict[str, tuple] = {}
        self._lock = threading.Lock()
        self._hash_falso = self._pw.hash(secrets.token_urlsafe(16))

    #-----REGISTRO DE VOTANTES ----------------

    def register(self, user_id: str, password: str, public_key_pem: bytes) -> None:
        #identificador --> formato valido
        if not isinstance(user_id, str) or not FORMATO_ID_USUARIO.fullmatch(user_id):
            raise RegisterError(
                "Identificador inválido (3-64 caracteres: letras, números, . _ -)"
            )

        validar_contrasena(password, user_id)

        #carga de la clave publica (que se ha proporcionado)
        try:
            clave_publica = serialization.load_pem_public_key(public_key_pem)
        except (ValueError, TypeError):
            raise RegisterError("Clave pública mal formada")

        #comprobacion clave RSA con tamaño y exponente adecuados
        if not isinstance(clave_publica, rsa.RSAPublicKey):
            raise RegisterError("Se exige una clave RSA")

        if clave_publica.key_size < 2048:
            raise RegisterError("Clave RSA demasiado corta (mínimo 2048 bits)")

        if clave_publica.public_numbers().e != 65537:
            raise RegisterError("Exponente público no permitido (se exige 65537)")

        #guarda HASH DE LA CONTRASEÑA
        hash_contrasena = self._pw.hash(password)

        with self._lock:
            if user_id in self._votantes:
                raise RegisterError("El usuario ya está registrado")

            self._votantes[user_id] = Votante(
                user_id,
                hash_contrasena,
                clave_publica
            )

        logger.info(
            "Votante registrado (hash Argon2id, clave RSA-%d)",
            clave_publica.key_size
        )

    #--- INICIO DE SESION---------------------------------

    def begin_login(self, user_id: str, password: str) -> bytes:
        """Comprueba contraseña y devuelve un reto para verificar identidad"""

        #comprobación formato de los datos introducidos
        if (not isinstance(user_id, str) or not isinstance(password, str)
                or len(password) > LONGITUD_MAX_PASSWORD or len(user_id) > 64):
            raise AuthError(ERROR_GENERICO)

        with self._lock:
            self._comprobar_bloqueo(user_id)
            votante = self._votantes.get(user_id)

        #si el usuario no existe
        hash_guardado = votante.password_hash if votante else self._hash_falso

        #comprobacion contraseña
        contrasena_correcta = self._pw.verify(hash_guardado, password)

        with self._lock:
            if votante is None or not contrasena_correcta:
                self._registrar_fallo(user_id)
                raise AuthError(ERROR_GENERICO)

            # acceso es correcto --> eliminamos los intentos fallidos anteriores
            self._intentos_fallidos.pop(user_id, None)

            # param seguridad ha cambiado --> actualizar hash
            if self._pw.needs_rehash(hash_guardado):
                votante.password_hash = self._pw.hash(password)

            # generación de reto aleatorio que tendrá que firmar el votante
            reto = secrets.token_bytes(LONGITUD_RETO)

            self._retos[user_id] = (
                reto,
                self._time() + DURACION_RETO
            )

        return reto

    #----COMPROBACION INICIO DE SESION-----------------

    def complete_login(self, user_id: str, signature: bytes) -> str:
        """Verifica la firma del reto y devuelve un token para iniciar la sesión."""

        with self._lock:
            self._comprobar_bloqueo(user_id)

            #eliminacion del reto para que no se pueda volver a utilizar
            datos_reto = self._retos.pop(user_id, None)
            votante = self._votantes.get(user_id)

        #comprobacion reto existe y no ha caducado
        if (datos_reto is None or votante is None
                or self._time() > datos_reto[1]):
            raise AuthError(ERROR_GENERICO)

        reto = datos_reto[0]

        mensaje = self._crypto.build_login_message(
            self.election_id,
            user_id,
            reto
        )

        #verificacion firma corresponde a la clave publica del votante
        if (not isinstance(signature, bytes)
                or not self._crypto.verify_signature(
                    votante.public_key,
                    signature,
                    mensaje
                )):
            with self._lock:
                self._registrar_fallo(user_id)

            raise AuthError(ERROR_GENERICO)

        #todo correcto --> token para la nueva sesion
        token = secrets.token_urlsafe(32)

        with self._lock:
            self._sesiones[token] = (
                user_id,
                self._time() + DURACION_SESION
            )

        return token

    #SESIONES----------

    def session_user(self, token: str) -> str:
        with self._lock:
            return self._obtener_sesion(token)

    def claim_vote_right(self, token: str) -> None:
        """Marca que el votante ya ha votado y consume su sesión."""

        with self._lock:
            user_id = self._obtener_sesion(token)
            votante = self._votantes[user_id]

            if votante.has_voted:
                raise AlreadyVotedError(
                    "Este votante ya ha ejercido su derecho a voto"
                )

            #marcar voto como realizado y eliminar sesion
            votante.has_voted = True
            self._sesiones.pop(token, None)

        logger.info("Derecho de voto consumido")

    def has_voted(self, user_id: str) -> bool:
        with self._lock:
            votante = self._votantes.get(user_id)
            return bool(votante and votante.has_voted)
        
    def claim_certificate_right(self, token: str, public_key) -> str:
        """Marca que el votante ya ha recibido un certificado de firma tras las comprobaciones pertinentes.
        La clave de inicio de sesión no se guarda en el certificado de firma, por lo que no se puede correlacionar la identidad del votante con su voto."""

        with self._lock:
            # Comprobar que el token es válido y obtener el user_id del votante
            user_id = self._obtener_sesion(token)
            votante = self._votantes[user_id]
            
            if self._crypto.public_key_to_pem(votante.public_key) == self._crypto.public_key_to_pem(public_key):
                raise RegisterError("La clave de voto debe ser distinta de la clave de inicio de sesión")

            if votante.issued_certificate:
                raise CertificateAlreadyIssuedError(
                    "Este votante ya ha recibido un certificado de firma"
                )

            # Marcar certificado como emitido
            votante.issued_certificate = True

        logger.info("Certificado de firma emitido")
        return user_id
    
    def release_certificate_right(self, user_id: str) -> None:
        """Si el proceso de emisión de certificado falla, se puede liberar el derecho a recibir un certificado para que el votante pueda intentarlo de nuevo."""
        
        with self._lock:
            votante = self._votantes[user_id]

            # Liberar el derecho a recibir un certificado
            votante.issued_certificate = False

        logger.info("Derecho a recibir certificado liberado para el votante: %s", user_id)

    #-------------FUNCIONES AUXILIARES---------------------------------------------------

    #(se ejecutan mientras el bloqueo esta activo)

    def _obtener_sesion(self, token):
        sesion = self._sesiones.get(token) if isinstance(token, str) else None

        #comprobar sesion existe y no caducado
        if sesion is None or self._time() > sesion[1]:
            self._sesiones.pop(token, None)
            raise AuthError("Sesión no válida o caducada")

        return sesion[0]

    def _comprobar_bloqueo(self, user_id):
        intento = self._intentos_fallidos.get(user_id)

        if intento and intento[1] > self._time():
            raise AuthError(
                "Demasiados intentos fallidos. Inténtalo más tarde"
            )

    def _registrar_fallo(self, user_id):
        intento = self._intentos_fallidos.setdefault(user_id, [0, 0.0])
        intento[0] += 1

        #se supera el número permitido de intentos --> BLOQUEAR CUENTA
        if intento[0] >= MAX_INTENTOS_FALLIDOS:
            intento[0] = 0
            intento[1] = self._time() + SEGUNDOS_BLOQUEO

            logger.warning("Cuenta bloqueada temporalmente por intentos fallidos")
