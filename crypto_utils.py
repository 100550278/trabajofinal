from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric import rsa, padding
import os

class CryptoUtils:
    def __init__(self):
        self.aesgcm = AESGCM

    def generate_sesion_symmetric_key(self):
        # Generar una clave simétrica de 256 bits
        symmetric_key = self.aesgcm.generate_key(bit_length=256)
        return symmetric_key

    def encrypt_vote(self, key, vote):
            aesgcm = self.aesgcm(key) # La clave simétrica debe de ser proporcionada por el votante. Dentro del esquema de cifrado híbrido, la clave simétrica debe de ser cifrada con la clave pública del servidor. 

            nonce = os.urandom(12)  # Generar un nonce aleatorio de 12 bytes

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