from crypto_utils import CryptoUtils

class Cliente:
    def __init__(self):
        self.crypto = CryptoUtils()
        self.symmetric_key = self.crypto.generate_sesion_symmetric_key() # Esta clave no se puede reutilizar para cifrar dos votos distintos. La clave simétrica se va a generar de manera aleatoria para cada voto que se quiera cifrar.
        self.encrypted_session_symmetric_key = None

    def encrypt_vote(self, vote, server_public_key):
        # Cifrar el voto utilizando la clave simétrica
        nonce, ciphertext = self.crypto.encrypt_vote(self.symmetric_key, vote)

        # Cifrar la clave simétrica utilizando la clave pública del servidor
        self.encrypted_session_symmetric_key = self.crypto.encrypt_symmetric_key(server_public_key, self.symmetric_key)

        return nonce, ciphertext

    def send_encrypted_session_symmetric_key(self):
        # Enviar la clave simétrica cifrada al servidor
        return self.encrypted_session_symmetric_key