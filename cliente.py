import os
from inspect import signature

from crypto_utils import CryptoUtils
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtensionOID, NameOID
from cryptography.hazmat.primitives import hashes
import json, base64
import logging
from almacenam_claves import save_private_key, load_private_key

from autenticacion import LONGITUD_RETO

logger = logging.getLogger("evoto.crypto")

class Cliente:
    def __init__(self, name: str, key_path: str | None = None, password: str | None = None):
        self.crypto = CryptoUtils()
        # PAR DE FIRMA e INICIO DE SESIÓN. Par de claves para firmar las comunicaciones(voto y clave simétrica encriptada) e iniciar sesión en censo. 
        # Si se proporciona ruta y contraseña, la clave privada se almacena cifrada con Argon2id + AES-256-GCM
        if key_path is not None:
            if not password:
                raise ValueError("Hace falta una contraseña para proteger la clave privada")
            if os.path.exists(key_path):
                self.signature_private_key = load_private_key(key_path, password)
                self.signature_public_key = self.signature_private_key.public_key()
            else:
                os.makedirs(os.path.dirname(os.path.abspath(key_path)), exist_ok=True)
                self.signature_private_key, self.signature_public_key = self.crypto.generate_rsa_key_pair()
                logger.info("Votante '%s': clave privada de firma creada (RSA-2048)", name)
                save_private_key(self.signature_private_key, key_path, password)
        else:
            self.signature_private_key, self.signature_public_key = self.crypto.generate_rsa_key_pair() 
            logger.info("Votante '%s': clave privada de firma creada (RSA-2048)", name)

        # CLAVE DE CIFRADO SIMÉTRICO. Clave usada para encriptar el voto emitido
        self.symmetric_key = self.crypto.generate_sesion_symmetric_key() # Esta clave no se puede reutilizar para cifrar dos votos distintos. La clave simétrica se va a generar de manera aleatoria para cada voto que se quiera cifrar.
        self.encrypted_session_symmetric_key = None

        # PARÁMETROS DEL CLIENTE. Estos atributos se usarán para especificar los atributos de los certificados x509
        self.name = name
        
        # CERTIFICADOS OBTENIDOS: certificado de confianza preinstalado y certificado de firma.
        self.root_certificate = self.crypto.load_trusted_root_certificate()
        self.signature_certificate = None


        
    
    def b64(self, x: bytes) -> str:
        return base64.b64encode(x).decode()
    
    def build_vote_message(self, nonce, ciphertext, election_id: str) -> bytes:
        """Función que construye el mensaje que se va a enviar al servidor. 
        Este mensaje contiene el voto cifrado, el nonce y la clave simétrica cifrada con la clave pública del servidor. El mensaje se firma y se adjunta el certificado de firma emitido."""
        
        if ciphertext is None or nonce is None or self.encrypted_session_symmetric_key is None or self.signature_certificate is None:
            raise ValueError("El voto, el nonce o la clave simétrica cifrada no pueden ser None.")
        
        payload = {
            "election_id": election_id, # CREO QUE ESTO SE DEBERÍA ELIMINAR.
            "encrypted_key": self.b64(self.encrypted_session_symmetric_key),
            "nonce": self.b64(nonce),
            "ciphertext": self.b64(ciphertext),
            "associated_data": self.b64(election_id.encode()),  # Se envía el election_id como associated_data para que el servidor pueda verificar la integridad del mensaje y que no se ha modificado el election_id.
     }
        payload_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()

        signature, _ = self.crypto.sign_data(self.signature_private_key, payload_bytes)

        message = {
            "payload": self.b64(payload_bytes),   # se envía tal cual se firmó
            "signature": self.b64(signature),
            "certificate": self.b64(self.signature_certificate.public_bytes(serialization.Encoding.PEM)),
        }
        return json.dumps(message).encode()
    

    def encrypt_vote_key(self, vote, server_public_key, election_id: str | None = None):
        """Cifrar el voto utilizando la clave simétrica"""
        self.symmetric_key = self.crypto.generate_sesion_symmetric_key()
        if election_id is not None:
            aad = election_id.encode()
        else:
            aad = None
        nonce, ciphertext = self.crypto.encrypt_vote(self.symmetric_key, vote, associated_data=aad)

        # Cifrar la clave simétrica utilizando la clave pública del servidor
        self.encrypted_session_symmetric_key = self.crypto.encrypt_symmetric_key(server_public_key, self.symmetric_key)
        logger.info("Votante '%s': clave simétrica de sesión creada (AES-256) y cifrada con RSA-OAEP", self.name)

        return nonce, ciphertext

    # FUNCIONES QUE SE QUEDAN DE MOMENTO PARA TESTEAR.
    # ---------------------------------------------------------------- #
    def send_encrypted_session_symmetric_key(self):
        """Envía la clave simétrica cifrada al servidor, firmada con la clave privada del votante"""
        signature, data = self.crypto.sign_data(self.signature_private_key, self.encrypted_session_symmetric_key)
        return signature, data

    def send_encrypted_vote(self, nonce, ciphertext):
        """Envía el voto cifrado al servidor, firmado con la clave privada del votante"""
        signature, data = self.crypto.sign_data(self.signature_private_key, nonce + ciphertext)
        return signature, data
    # ------------------------------------------------------------------------------------------------- #

    def create_certificate_request(self):
        """Crea una solicitud de certificado sobre la clave pública de firma. Esta solicitud será validada por la junta electoral.
        Si todo esta correcto, la junta electoral emite el certificado y el usuario puede empezar a firmar sus comunicaciones"""
        key_usage = x509.KeyUsage(
            digital_signature=True, # La clave se va a usar para firmar comunicaciones
            content_commitment=False,   
            key_encipherment=False,  
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False,
        )
        csr = (
            x509.CertificateSigningRequestBuilder()
            .add_extension(key_usage, critical=True)
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, self.name)])) # Omitimos un gran número de atributos porque la gran mayoría de ellos serán establecidos por la junta electoral. Copiar atributos del soliciante sería una vulnerabildiad.
            .sign(self.signature_private_key, hashes.SHA256()) # Se firma con la clave privada, lo que a su vez prueba la posesión de la clave pública a la junta electoral                        # type: ignore
        )
        return csr.public_bytes(serialization.Encoding.PEM)
    
    def validate_recieved_certificate(self, cert_pem: bytes):
        """Validar el certificado de firma emitido por la junta electoral al votante"""
        # Esta función solo se utiliza cuando se recibe únicamente un certificado
        self.crypto.verify_certificate(cert_pem, self.root_certificate.public_bytes(serialization.Encoding.PEM))
        # Si la validación es correcta, se almacena el certificado en el cliente
        if self.signature_certificate is None:
            cert = x509.load_pem_x509_certificate(cert_pem)
            self.validate_key_certificate_pair(cert_pem, self.signature_public_key) # Comprobamos que el certificado recibido corresponde a la clave pública del votante
            # Comprobamos que el certificado recibido es un certificado de firma
            self.crypto.verify_certificate_porpuse(cert_pem, "signature")
            self.signature_certificate = cert
        return True
        
    def validate_key_certificate_pair(self, cert_pem: bytes, public_key):
        """Validar que el certificado recibido corresponde a la clave pública recibida"""
        # Esta función solo se utiliza cuando se recibe un certificado y una clave pública
        self.crypto.verify_certificate(cert_pem, self.root_certificate.public_bytes(serialization.Encoding.PEM)) 
        cert = x509.load_pem_x509_certificate(cert_pem)
        if cert.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo) != public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo):
            raise ValueError("El certificado recibido no corresponde a la clave pública recibida.")
        return True
    
    def sign_login_challenge(self, election_id: str, user_id: str, challenge: bytes) -> bytes:
        """Firma el reto de inicio de sesión con la clave privada de firma del votante.
        Devuelve solo la firma, que es lo que espera RegistroCenso.complete_login"""

        if not isinstance(challenge, bytes) or len(challenge) != LONGITUD_RETO:
            raise ValueError("El reto recibido no es válido")

        signature, _ = self.crypto.sign_data(
            self.signature_private_key,
            self.crypto.build_login_message(election_id, user_id, challenge),
        )
        return signature
