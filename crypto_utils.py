from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography import x509
import datetime
import os

class CryptoUtils:
    def __init__(self):
        self.aesgcm = AESGCM

    def generate_sesion_symmetric_key(self):
        # Generar una clave simétrica aleatoria de 256 bits
        symmetric_key = self.aesgcm.generate_key(bit_length=256)
        return symmetric_key

    def encrypt_vote(self, key, vote):
            aesgcm = self.aesgcm(key) # La clave simétrica debe de ser proporcionada por el votante. Dentro del esquema de cifrado híbrido, la clave simétrica debe de ser cifrada con la clave pública del servidor. 

            nonce = os.urandom(12)  # Generar un nonce aleatorio de 12 bytes. Se usa os por recomendación de la documentación oficial de cryptography.

            associated_data = None # PROVISIONAL. Los datos asociados deben de ser conocidos por la junta electoral a la hora de descifrar.  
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
            padding.PSS(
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
            print("Error al verificar la firma:", e)
            return False

    def verify_encryption_certificate(self, cert_pem: bytes, trusted_root_pem: bytes):
        """Verifica que un certificado ha sido firmado por el de confianza(preinstalado en todos los clientes)"""
        cert = x509.load_pem_x509_certificate(cert_pem)
        root = x509.load_pem_x509_certificate(trusted_root_pem)  # el PREINSTALADO

        # Lanza excepción si no lo firmó la raíz de confianza
        cert.verify_directly_issued_by(root)

        # Verifica la fecha de expiración 
        now = datetime.datetime.now(datetime.timezone.utc)
        if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
            raise ValueError("Certificado caducado o aún no válido")

        # Retorna la clave pública del certificado que hemos comprobado. 
        return cert.public_key()

    ### FUNCIONES PARA SIMULAR LA MODIFICACIÓN DE LAS FIRMAS Y DE LOS VOTOS CIFRADOS POR UN ATACANTE ###
    def modify_encrypted_vote(self, ciphertext):
        # Simular la modificación del voto cifrado por un atacante
        modified_ciphertext = bytearray(ciphertext)
        modified_ciphertext[0] ^= 0x01  # Modificar el primer byte del voto cifrado
        return bytes(modified_ciphertext)

