from unittest import TestCase
from trabajofinal.crypto_utils import CryptoUtils
from trabajofinal.cliente import Cliente
from trabajofinal.servidor import Servidor

class TestCrypto(TestCase):
    def setUp(self):
        self.crypto = CryptoUtils()
        self.cliente = Cliente("test")
        self.servidor = Servidor("test")
    
    def test_encryption_decryption(self):
        message = b"Test"
        server_public_key = self.servidor.send_public_key()
        nonce, voto_cifrado = self.cliente.encrypt_vote(message, server_public_key)
        
        server_encrypted_symmetric_key = self.cliente.send_encrypted_session_symmetric_key()  
        server_decrypted_symmetric_key = self.servidor.decrypt_symmetric_key(server_encrypted_symmetric_key) 
        
        decrypted_message = self.servidor.decrypt_vote(server_decrypted_symmetric_key, nonce, voto_cifrado, None)
        self.assertEqual(decrypted_message, message.decode())
        
    
        
        

    