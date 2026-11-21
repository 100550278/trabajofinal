from cliente import Cliente
from servidor import Servidor

DEBUG = False # Se activa si queremos saber el estado de las variables en cada paso del proceso de cifrado y descifrado.
# TESTING DE CIFRADO DE VOTOS

cliente = Cliente("test") # La clase cliente crea una clave simétrica de sesión al autenticarse. 
servidor = Servidor("test") # La clase servidor crea un par de claves RSA al inicialiciarse

voto = "Candidato A" # Voto a cifrar. En un escenario real, el voto sería proporcionado por el votante y no estaría hardcodeado en el código fuente.
voto = "Candidato A" # Voto a cifrar. En un escenario real, el voto sería proporcionado por el votante y no estaría hardcodeado en el código fuente.


### CIFRADO DEL VOTO Y DE LA CLAVE DE SESIÓN SIMÉTRICA ###
server_public_key = servidor.send_encryption_certificate()  # Obtener la clave pública del servidor
nonce, voto_cifrado = cliente.encrypt_vote(voto, server_public_key)  # Cifrar el voto utilizando la clave simétrica y cifrar la clave simétrica utilizando la clave pública del servidor
server_public_key = servidor.send_encryption_certificate()  # Obtener la clave pública del servidor
nonce, voto_cifrado = cliente.encrypt_vote(voto, server_public_key)  # Cifrar el voto utilizando la clave simétrica y cifrar la clave simétrica utilizando la clave pública del servidor
print("Voto cifrado:", voto_cifrado)
print("\n-----------------------------------------------------")
if DEBUG:
    print("Nonce:\n\n", nonce)
    print("Clave pública del servidor:", server_public_key)
    print("Nonce:\n\n", nonce)
    print("Clave pública del servidor:", server_public_key)
    

### DESCIFRADO DE LA CLAVE SIMÉTRICA Y DEL VOTO EN EL SERVIDOR ###
server_encrypted_symmetric_key = cliente.send_encrypted_session_symmetric_key()  # Obtener la clave simétrica cifrada del cliente
server_decrypted_symmetric_key = servidor.decrypt_symmetric_key(server_encrypted_symmetric_key)  # Descifrar la clave simétrica en el servidor
if DEBUG:
    print("Clave simétrica cifrada en el servidor:", server_encrypted_symmetric_key)
    print("Clave simétrica descifrada en el servidor:", server_decrypted_symmetric_key)
    print("Clave simétrica descifrada en el servidor:", server_decrypted_symmetric_key)

### DESCIFRADO DEL VOTO EN EL SERVIDOR ###
voto_descifrado = servidor.decrypt_vote(server_decrypted_symmetric_key, nonce, voto_cifrado, None)  # Descifrar el voto en el servidor

print("Voto descifrado:", voto_descifrado)

