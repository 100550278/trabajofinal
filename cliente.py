from crypto_utils import CryptoUtils

class Cliente:
    def __init__(self):
        self.crypto = CryptoUtils()
        self.signature_private_key, self.signature_public_key = self.crypto.generate_rsa_key_pair() # Par de claves usadas para firmar y verificar la autenticidad de los votos y de las claves simétricas cifradas.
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
        # Hace falta firmar la clave simétrica cifrada con la clave privada del votante para que el servidor pueda verificar que la clave simétrica cifrada es auténtica y no ha sido modificada por un atacante.
        return self.encrypted_session_symmetric_key

    # IMPORTANTE: hay que implemtar la función en main.py
    def send_encrypted_vote(self, nonce, ciphertext):
        # Enviar el voto cifrado al servidor
        # Hace falta firmar el voto cifrado con la clave privada del votante para que el servidor pueda verificar que el voto cifrado es auténtico y no ha sido modificado por un atacante.
        return nonce, ciphertext

    def validate_server_certificate(self, server_certificate):
        # Validar el certificado del servidor utilizando la clave pública de la junta electoral
        pass
