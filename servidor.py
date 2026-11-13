from crypto_utils import CryptoUtils
from cryptography.hazmat.primitives import serialization

class Servidor:
    def __init__(self):
        self.crypto = CryptoUtils()
        self.certificate_private_key, self.certificate_public_key = self.crypto.generate_long_term_asymmetric_key_pair() # Par de claves usadas para emitir y validar certificados. 
        self.encryption_private_key, self.encryption_public_key = self.crypto.generate_rsa_key_pair() # La clave pública del servidor se va a reutilizar para cifrar todos los votos de una convocatoria electoral. La clave privada del servidor se va a reutilizar para descifrar todos los votos.

    def decrypt_symmetric_key(self, private_key, encrypted_symmetric_key):
        # Descifrar la clave simétrica utilizando la clave privada del servidor
        return self.crypto.decrypt_symmetric_key(self.encryption_private_key, encrypted_symmetric_key)

    def decrypt_vote(self, symmetric_key, nonce, ciphertext, associated_data):
        # Descifrar el voto utilizando la clave simétrica
        vote = self.crypto.decrypt_vote(symmetric_key, nonce, ciphertext, associated_data)
        return vote

    def send_public_key(self):
        # Enviar la clave pública del servidor al cliente
        return self.encryption_public_key

    def emmit_certificate(self, client_public_key):
        pass

    def validate_certificate(self, client_certificate):
        pass

    
