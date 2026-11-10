from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import os
class CryptoUtils:
    def __init__(self):
        pass
    
    def generate_primes(self):
    # Generar un número primo grande p y un generador g para el intercambio de claves Diffie-Hellman
        parameters = dh.generate_parameters(generator=2, key_size=2048)

        return parameters

    def generate_dh_parameters(self, parameters):
        # Generar la clave privada y pública para el servidor y el cliente 
        private_key = parameters.generate_private_key()
        public_key = private_key.public_key()

        return public_key, private_key

    def derive_shared_key(self, public_key, private_key):
        # Derivar la clave compartida utilizando la clave privada y la clave pública del otro lado
        shared_key = private_key.exchange(public_key)
        derived_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b'handshake data',
        ).derive(shared_key)

        return derived_key

    def encrypt_message(self, key, plaintext):
        aesgcm = AESGCM(key)
        nonce = os.urandom(12)  # Generar un nonce aleatorio de 12 bytes
        associated_data = None
        ciphertext = aesgcm.encrypt(nonce, plaintext.encode(), associated_data)

        return nonce, ciphertext, associated_data

    def decrypt_message(self, key, nonce, ciphertext, associated_data):
        aesgcm = AESGCM(key)
        plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data)

        return plaintext.decode()