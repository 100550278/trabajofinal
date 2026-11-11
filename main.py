from crypto_utils import CryptoUtils
from cliente import Cliente
from servidor import Servidor

DEBUG = False # Se activa si queremos saber el estado de las variables en cada paso del proceso de cifrado y descifrado.
# TESTING DE CIFRADO DE VOTOS

crypto = CryptoUtils()
cliente = Cliente() 
servidor = Servidor() # La clase servidor crea un par de claves RSA al inicialiciarse

voto = "Candidato A"


### CIFRADO DEL VOTO Y DE LA CLAVE DE SESIÓN SIMÉTRICA ###
client_public_key = servidor.send_public_key()  # Obtener la clave pública del servidor
nonce, voto_cifrado = cliente.encrypt_vote(voto, client_public_key)  # Cifrar el voto utilizando la clave pública del servidor
print("Voto cifrado:", voto_cifrado)
print("\n-----------------------------------------------------")
if DEBUG:
    print("Clave pública del servidor:", client_public_key)
    

### DESCIFRADO DE LA CLAVE SIMÉTRICA Y DEL VOTO EN EL SERVIDOR ###
server_encrypted_symmetric_key = cliente.send_encrypted_session_symmetric_key()  # Obtener la clave simétrica cifrada del cliente
server_decrypted_symmetric_key = servidor.decrypt_symmetric_key(servidor.session_private_key, server_encrypted_symmetric_key)  # Descifrar la clave simétrica en el servidor
if DEBUG:
    print("Clave simétrica cifrada en el servidor:", server_encrypted_symmetric_key)

### DESCIFRADO DEL VOTO EN EL SERVIDOR ###
voto_descifrado = servidor.decrypt_vote(server_decrypted_symmetric_key, nonce, voto_cifrado, None)  # Descifrar el voto en el servidor

print("Voto descifrado:", voto_descifrado)

