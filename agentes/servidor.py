from collections import Counter
import os
import threading

from trabajofinal.utils.crypto_utils import CryptoUtils
from cryptography.hazmat.primitives import serialization
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.x509.oid import ExtensionOID
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes
import datetime
import logging
from trabajofinal.utils.exceptions import RegisterError
import json, base64
from trabajofinal.utils.almacenam_claves import save_private_key, load_private_key
from cryptography.exceptions import InvalidSignature, InvalidTag

logger = logging.getLogger("evoto.crypto")

class Servidor:
    def __init__(self, election_id: str, password: str, keys_dir: str | None = None):
        self.crypto = CryptoUtils()
        self.election_id = election_id

        if keys_dir is not None:
            os.makedirs(keys_dir, exist_ok=True)

        # PAR DE FIRMA. Par de claves usadas para firmar comunicaciones
        self.sign_private_key, self.sign_public_key = self._cargar_o_crear_clave(
            os.path.join(keys_dir, f"{election_id}_sign.key") if keys_dir is not None else None,
            password,
            "firma"
        )
        

        # PAR DE CIFRADO. La clave pública del servidor se va a reutilizar para cifrar todos los votos de una convocatoria electoral. La clave privada del servidor se va a reutilizar para descifrar todos los votos.
        self.encryption_private_key, self.encryption_public_key = self._cargar_o_crear_clave(
            os.path.join(keys_dir, f"{election_id}_encryption.key") if keys_dir is not None else None,
            password,
            "cifrado"
        )

        # SOLICITUDES DE CERTIFICADOS: claves de firma y claves de cifrado. La junta electoral debe de comprobar que la solicitud es legítima y que cumple con una serie de requisitos antes de emitir el certificado.
        self.encryption_request = self.create_certificate_request(self.encryption_public_key, "encryption")
        self.signature_request = self.create_certificate_request(self.sign_public_key, "signature")
        
        # CERTIFICADOS OBTENIDOS: certificado de confianza preinstalado, certificado de firma y certificado de cifrado.
        self.root_certificate = self.crypto.load_trusted_root_certificate()
        self.encryption_certificate = None
        self.signature_certificate = None
        
        # ALMACENAMIENTO y CONTROL DE VOTOS: Se almacenan los votos cifrados y se controla que cada votante solo pueda votar una vez.
        self._lock = threading.Lock()
        self._voted_hashes: set[str] = set()  # Almacena los hashes de las claves públicas correspondientes a los certificados de los votantes. La junta comprueba que solo se emite un certificado por votante que todavía no ha votado.
                                              # Un set se elimina al reiniciar el servidor, pero es apropiado para los requisitos de la práctica.
        self._votes: list[dict] = []  # Almacena los votos cifrados junto con el nonce y la clave simétrica cifrada. Cada voto se almacena como un diccionario con las claves: "encrypted_key", "nonce", "ciphertext", "associated_data"

    @staticmethod
    def _build_name(common_name: str) -> x509.Name:
        return x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Junta Electoral"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ])
    
    def _cargar_o_crear_clave(self, path: str | None, password: str | None, uso: str):
        """Genera un par RSA-2048 o lo recarga de disco (cifrado con Argon2id + AES-256-GCM)."""
        if path is None:
            priv, pub = self.crypto.generate_long_term_asymmetric_key_pair()
            logger.info("Servidor: clave de %s creada (RSA-2048)", uso)
            return priv, pub
        if not password:
            raise ValueError("Hace falta una contraseña para proteger la clave privada")
        if os.path.exists(path):
            priv = load_private_key(path, password)
            return priv, priv.public_key()
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        priv, pub = self.crypto.generate_long_term_asymmetric_key_pair()
        logger.info("Servidor: clave de %s creada (RSA-2048)", uso)
        save_private_key(priv, path, password)
        return priv, pub
    
    def decrypt_symmetric_key(self, encrypted_symmetric_key):
        # Descifrar la clave simétrica utilizando la clave privada del servidor
        return self.crypto.decrypt_symmetric_key(self.encryption_private_key, encrypted_symmetric_key)

    def decrypt_vote(self, symmetric_key, nonce, ciphertext, associated_data):
        # Descifrar el voto utilizando la clave simétrica
        vote = self.crypto.decrypt_vote(symmetric_key, nonce, ciphertext, associated_data)
        return vote
    
    # TESTEAR: Función usada para TESTEAR: simplifica el proceso de envío porque no hace falta verificar el certificado
    # -----------------------------------------------------------------------------------------------------------------------------------
    def send_public_key(self):
        """Función usada para TESTEAR: simplifica el proceso de envío porque no hace falta verificar el certificado."""
        return self.encryption_public_key
    
    def send_encryption_public_key(self):
        if self.encryption_certificate is None:
            raise ValueError("El certificado de cifrado no ha sido emitido aún.")
        return self.encryption_public_key, self.encryption_certificate.public_bytes(serialization.Encoding.PEM)
    #------------------------------------------------------------------------------------------------------------------------------------
    
 
    def create_certificate_request(self, public_key, type: str):
        """Crea una solicitud de certificado sobre la clave pública de firma y cifrado. Esta solicitud será validada por la junta electoral.
        Si todo esta correcto, la junta electoral emite el certificado y el usuario puede empezar a firmar sus comunicaciones"""
        if type == "encryption" and public_key == self.encryption_public_key:
            private_key = self.encryption_private_key
            key_usage = x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,   
                key_encipherment=True,  # Para cifrar la clave simétrica de sesión
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            )
        elif type == "signature" and public_key == self.sign_public_key:
            private_key = self.sign_private_key
            key_usage = x509.KeyUsage(
                digital_signature=True,  # Para firmar comunicaciones
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            )
        else:
            raise ValueError("Tipo de certificado inválido o clave pública no coincide con el tipo especificado.")
        eku = None
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, self.election_id)])) # Omitimos un gran número de atributos porque la gran mayoría de ellos serán establecidos por la junta electoral. Copiar atributos del soliciante sería una vulnerabildiad.
            .add_extension(key_usage, critical=True)
            .sign(private_key, hashes.SHA256()) # Se firma con la clave privada, lo que a su vez prueba su posesión al servidor                           # type: ignore
        )
        return csr.public_bytes(serialization.Encoding.PEM)
    
    def validate_recieved_certificate(self, cert_pem: bytes):
        """Validar los certificados recibidos por la junta electoral(firma y cifrado)"""
        self.crypto.verify_certificate(cert_pem, self.root_certificate.public_bytes(serialization.Encoding.PEM))
        # Si validación es correcta, se almacena el certificado en el servidor. Se comprueba si es un certificado de cifrado o de firma y se almacena en la variable correspondiente.
        cert = x509.load_pem_x509_certificate(cert_pem)
        key_usage = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
        if isinstance(key_usage, x509.KeyUsage) and not key_usage.digital_signature and not key_usage.key_encipherment:
            raise ValueError("El certificado recibido no tiene un uso de clave válido.")
        if isinstance(key_usage, x509.KeyUsage) and key_usage.key_encipherment:
            if self.crypto.public_key_to_pem(cert.public_key()) != self.crypto.public_key_to_pem(self.encryption_public_key):
                raise ValueError("El certificado de cifrado no corresponde a la clave pública del servidor.")
            self.encryption_certificate = cert
        elif isinstance(key_usage, x509.KeyUsage) and key_usage.digital_signature:
            if self.crypto.public_key_to_pem(cert.public_key()) != self.crypto.public_key_to_pem(self.sign_public_key):
                raise ValueError("El certificado de firma no corresponde a la clave pública del servidor.")
            self.signature_certificate = cert
        else:
            raise ValueError("El certificado recibido no tiene un uso de clave válido.")
        return True
    
    def recieve_validate_client_message(self, message: bytes):
        """Recibe un mensaje del cliente, que contiene el payload, la firma y el certificado del cliente. Valida la firma y el certificado del cliente"""
        message_data: dict[str, str] = json.loads(message)
        payload_bytes = base64.b64decode(message_data["payload"])
        signature = base64.b64decode(message_data["signature"])
        cert_pem = base64.b64decode(message_data["certificate"])
        
        # Validar el certificado del cliente
        self.crypto.verify_certificate(cert_pem, self.root_certificate.public_bytes(serialization.Encoding.PEM)) # Verificar que el certificado ha sido emitido por la junta electoral
        self.crypto.verify_certificate_porpuse(cert_pem, "signature")  # Verificar que el certificado es de firma        
        # Cargar el certificado del cliente
        cert = x509.load_pem_x509_certificate(cert_pem)
        public_key = cert.public_key()
        
        # Validar la firma del mensaje
        if not self.crypto.verify_signature(public_key, signature, payload_bytes):
            raise InvalidSignature("Firma inválida")
        
        return payload_bytes, public_key
    
    def recieve_vote(self, message: bytes):
        """Valida el mensaje y, si es el primer voto de ese certificado, lo mete en la urna"""
        payload_bytes, public_key = self.recieve_validate_client_message(message) # Valida certificado y firma del mensaje del voto.
        payload = json.loads(payload_bytes)
        
        # Comprobar que el payload contiene los campos esperados y que el associated_data corresponde al election_id del servidor
        CAMPOS = ("encrypted_key", "nonce", "ciphertext", "associated_data")
        if not isinstance(payload, dict) or not all(isinstance(payload.get(k), str) for k in CAMPOS):
            raise ValueError("Formato de voto no válido")
        
        aad = base64.b64decode(payload["associated_data"])
        if aad != self.election_id.encode():
            raise ValueError("El voto no corresponde a esta convocatoria")
        
        huella = self.crypto.public_key_fingerprint(public_key)
        voto = { k: payload[k] for k in ("encrypted_key", "nonce", "ciphertext", "associated_data") }
        
        with self._lock:
            if huella in self._voted_hashes: # Si el votante ya ha votado, se rechaza el voto
                raise ValueError("Este votante ya ha emitido su voto")
            self._voted_hashes.add(huella)
            self._votes.append(voto)

    def count_votes(self) -> dict[str, int]:
        """Descifra todos los votos almacenados en la urna y devuelve el recuento por opción"""
        resultados = Counter()
        expected_aad = self.election_id.encode()

        with self._lock:
            votos_copia = list(self._votes)

        for voto in votos_copia:
            try:
                encrypted_key = base64.b64decode(voto["encrypted_key"])
                nonce = base64.b64decode(voto["nonce"])
                ciphertext = base64.b64decode(voto["ciphertext"])
                
                # Desciframos la clave simétrica con la clave privada RSA del servidor
                symmetric_key = self.decrypt_symmetric_key(encrypted_key)
                
                # Desciframos el voto forzando el election_id del servidor como AAD
                # Si alguien manipuló el ciphertext, el nonce o el election_id, lanzará InvalidTag
                opcion = self.decrypt_vote(symmetric_key, nonce, ciphertext, expected_aad)
                resultados[opcion] += 1
            except (InvalidTag, ValueError, TypeError, KeyError) as e:
                logger.warning("Error al descifrar un voto (contabilizado como nulo): %s", e)
                resultados["Voto nulo"] += 1
                continue

        return dict(resultados)

        
    
    
    
 
    
