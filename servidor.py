from crypto_utils import CryptoUtils

class Servidor:
    def __init__(self):
        self.crypto = CryptoUtils()
        self.session_private_key, self.session_public_key = self.crypto.generate_rsa_key_pair() # La clave pública del servidor se va a reutilizar para cifrar todos los votos de una convocatoria electoral. La clave privada del servidor se va a reutilizar para descifrar todos los votos de una convocatoria electoral.

    def decrypt_symmetric_key(self, private_key, encrypted_symmetric_key):
        # Descifrar la clave simétrica utilizando la clave privada del servidor
        return self.crypto.decrypt_symmetric_key(self.session_private_key, encrypted_symmetric_key)

    def decrypt_vote(self, symmetric_key, nonce, ciphertext, associated_data):
        # Descifrar el voto utilizando la clave simétrica
        vote = self.crypto.decrypt_vote(symmetric_key, nonce, ciphertext, associated_data)
        return vote

    def send_public_key(self):
        # Enviar la clave pública del servidor al cliente
        return self.session_public_key