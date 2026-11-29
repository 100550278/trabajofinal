from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtensionOID
import datetime
import os
import logging

from trabajofinal.utils.exceptions import RegisterError

logger = logging.getLogger("evoto.crypto")

class CryptoUtils:
    def __init__(self):
        self.aesgcm = AESGCM

    def generate_sesion_symmetric_key(self):
        # Generar una clave simétrica aleatoria de 256 bits
        symmetric_key = self.aesgcm.generate_key(bit_length=256)
        return symmetric_key

    def encrypt_vote(self, key, vote, associated_data: bytes | None = None):
            aesgcm = self.aesgcm(key) # La clave simétrica debe de ser proporcionada por el votante. Dentro del esquema de cifrado híbrido, la clave simétrica debe de ser cifrada con la clave pública del servidor. 

            nonce = os.urandom(12)  # Generar un nonce aleatorio de 12 bytes. Se usa os por recomendación de la documentación oficial de cryptography.

            ciphertext = aesgcm.encrypt(nonce, vote.encode(), associated_data)
    
            return nonce, ciphertext

    def decrypt_vote(self, key, nonce, ciphertext, associated_data):
        aesgcm = self.aesgcm(key)
        plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data)

        return plaintext.decode()

    def generate_rsa_key_pair(self):
        # Generar una clave privada RSA
        private_key = rsa.generate_private_key(
            public_exponent=65537, # Generamos e, un exponente público comúnmente utilizado en RSA 
            key_size=2048,
        )
        # Generar la clave pública correspondiente
        public_key = private_key.public_key()
        
        return private_key, public_key

    def generate_long_term_asymmetric_key_pair(self):
        # Generar una clave privada RSA que la junta electoral va a usar para generar los certificados de las claves públicas de los votantes. 
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=4096,
        )
        # Generar la clave pública correspondiente. Esta clave viene preinstalada en todos los clientes y se utiliza para verificar el certificado emitido por la junta electoral
        public_key = private_key.public_key()
        
        return private_key, public_key


    def encrypt_symmetric_key(self, public_key, symmetric_key):
        # Cifrar la clave simétrica utilizando la clave pública RSA
        encrypted_key = public_key.encrypt(
            symmetric_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            ) # Añadimos padding OAEP para evitar ataques de texto en plano elegido. 
        )
        return encrypted_key 

    def decrypt_symmetric_key(self, private_key, encrypted_key):
        # Descifrar la clave simétrica utilizando la clave privada RSA
        symmetric_key = private_key.decrypt(
            encrypted_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return symmetric_key

    def sign_data(self, private_key, data):
        # Firmar los datos utilizando la clave privada RSA
        signature = private_key.sign(
            data,
            padding.PSS( # PSS (Probabilistic Signature Scheme) es un esquema de firma probabilístico recomendado por la documentación oficial de cryptography. Se utiliza para firmar los datos de manera segura y evitar ataques de texto en plano elegido.
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256() # Se hace la firma sobre el hash del mensaje porque criptografía asimétrica es lenta, especialmente con mensajes grandes.
        ) # RSA requiere un padding para firmar los datos. Se utiliza PSS (Probabilistic Signature Scheme) que es un esquema de firma probabilístico recomendado por la documentación oficial de cryptography.
        return signature, data

    def verify_signature(self, public_key, signature, data):
        # Verificar la firma utilizando la clave pública RSA
        try:
            public_key.verify(
                signature,
                data,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True
        except Exception as e:
            return False
    
    def load_trusted_root_certificate(self):
        """Cargar el certificado raíz autofirmado de la junta electoral desde un archivo. Este certificado se preinstala en todos los clientes para que puedan verificar la autenticidad de los certificados emitidos por la junta electoral"""
        try:
            with open("root_certificate.pem", "rb") as f:
                root_cert_pem = f.read()
        except Exception as e:
            raise RegisterError(f"Error al cargar el certificado raíz: {e}")
        root_cert = x509.load_pem_x509_certificate(root_cert_pem)
        return root_cert
    
    def verify_certificate(self, cert_pem: bytes, trusted_root_pem: bytes):
        """Verifica que un certificado ha sido firmado por el de confianza(preinstalado en todos los clientes), que no ha caducado y que tiene un uso de clave válido (firma o cifrado)"""
        cert = x509.load_pem_x509_certificate(cert_pem)
        root = x509.load_pem_x509_certificate(trusted_root_pem)  # el PREINSTALADO

        # Lanza excepción si no lo firmó la raíz de confianza
        cert.verify_directly_issued_by(root)
        
        if cert != root:
            try:
                bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            except x509.ExtensionNotFound:
                bc = None
            if bc and bc.ca:
                raise ValueError("Un certificado de entidad final no puede ser CA")
            
        try:
            key_usage = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
        except x509.ExtensionNotFound as e:
            raise RegisterError("El certificado no contiene la extensión KeyUsage") from e

        if not isinstance(key_usage, x509.KeyUsage):
            raise RegisterError("La extensión KeyUsage no es válida")

        if key_usage.crl_sign or key_usage.key_agreement or key_usage.data_encipherment or key_usage.content_commitment:
            raise RegisterError("El certificado no tiene un uso de clave válido para un certificado de firma o cifrado")
            
        # REVOCACIÓN?
        # Aquí se podría implementar la lógica para verificar si el certificado ha sido revocado.

        # Verifica la fecha de expiración 
        now = datetime.datetime.now(datetime.timezone.utc)
        if not (root.not_valid_before_utc <= cert.not_valid_before_utc <= root.not_valid_after_utc):
            raise ValueError("Certificado emitido fuera del periodo de validez del certificado raíz")
        if not (root.not_valid_before_utc <= now <= root.not_valid_after_utc):
            raise ValueError("Certificado raíz caducado o aún no válido")
        if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
            raise ValueError("Certificado caducado o aún no válido")

        # Retorna la clave pública del certificado que hemos comprobado. 
        return cert.public_key()
    
    def verify_certificate_porpuse(self, cert_pem: bytes, expected_key_usage: str):
        """Verifica que un certificado tiene el uso de clave esperado"""
        cert = x509.load_pem_x509_certificate(cert_pem)

        # Verifica el uso de clave
        try:
            key_usage = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
        except x509.ExtensionNotFound:
            raise ValueError("El certificado no contiene la extensión KeyUsage.")

        if not isinstance(key_usage, x509.KeyUsage):
            raise ValueError("La extensión KeyUsage no es válida.")

        if expected_key_usage == "signature":
            if not key_usage.digital_signature:
                raise ValueError("El certificado no es un certificado de firma válido.")
        elif expected_key_usage == "encryption":
            if not key_usage.key_encipherment:
                raise ValueError("El certificado no es un certificado de cifrado válido.")
        else:
            raise ValueError(f"Uso de clave esperado no válido: {expected_key_usage}")

        # Retorna la clave pública del certificado que hemos comprobado. 
        return cert.public_key()
    
    def public_key_to_pem(self, public_key):
        """Convierte una clave pública a formato PEM"""
        pem = public_key.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return pem
    
    def build_login_message(self, election_id: str, user_id: str, challenge: bytes) -> bytes:
        """Prepara mensaje que debe firmar el votante durante el inicio de sesión"""

        #prefijo para que la firma no pueda usarse en otro contexto
        return (
            b"EVOTE-LOGIN-v1|"
            + election_id.encode()
            + b"|"
            + user_id.encode()
            + b"|"
            + challenge
        )
        
    def public_key_fingerprint(self, public_key) -> str:
        """Huella SHA-256 de la clave pública asociada a un certificado
        Se usa para evitar el doble voto"""
        der = public_key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        digest = hashes.Hash(hashes.SHA256())
        digest.update(der)
        return digest.finalize().hex()
