import logging
import os
import tempfile
from autenticacion import RegistroCenso
from junta_electoral import JuntaElectoral
from servidor import Servidor
from cliente import Cliente
from exceptions import AuthError


ELECTION_ID = "elecciones-2026"
OPCIONES = ["Candidatura A", "Candidatura B", "Candidatura C"]

# Votantes de la simulación: (nombre, contraseña, voto)
VOTANTES = [
    ("fernando", "Fer123435690848743", "Candidatura A"),
    ("federica", "LaFede25r346895900544", "Candidatura B"),
    ("elisa", "ElisPower675439085908908654356", "Candidatura A"),
    ("gabriel", "GabiCripto54u9546Pro", "Candidatura C"),
    ("pedro", "PedritoC2465630ki6", "Candidatura A"),
]


def titulo(texto: str) -> None:
    print(f"\n=== {texto} ===")


def preparar_servidor(junta: JuntaElectoral, servidor: Servidor) -> None:
    """El servidor solicita a la junta electoral un certificado de firma y otro de cifrado
    Los certificados recibidos se validan contra el certificado raíz preinstalado antes de almacenarlos"""

    cert_firma = junta.issue_server_certificate(servidor.signature_request, 365)
    servidor.validate_recieved_certificate(cert_firma)

    cert_cifrado = junta.issue_server_certificate(servidor.encryption_request, 365)
    servidor.validate_recieved_certificate(cert_cifrado)

    print("Servidor: certificados de firma y cifrado emitidos y validados")


def registrar_votante(
    censo: RegistroCenso,
    junta: JuntaElectoral,
    nombre: str,
    password: str,
    key_path: str,
) -> tuple[Cliente, str]:
    """Registra al votante en el censo, inicia sesión con reto-respuesta y obtiene su certificado de firma
    Devuelve el cliente (con certificado ya instalado) y el token de sesión"""

    cliente = Cliente(nombre, key_path=key_path, password=password)

    # REGISTRO. Se guarda el hash de la contraseña y la clave pública de firma del votante
    clave_publica_pem = cliente.crypto.public_key_to_pem(cliente.signature_public_key)
    censo.register(nombre, password, clave_publica_pem)

    # INICIO DE SESIÓN. Contraseña + reto firmado con la clave privada del votante
    reto = censo.begin_login(nombre, password)
    firma = cliente.sign_login_challenge(ELECTION_ID, nombre, reto)
    token = censo.complete_login(nombre, firma)

    # CERTIFICADO DE FIRMA. Junta lo emite sobre un pseudónimo, no sobre el nombre del votante
    csr = cliente.create_certificate_request()
    cert_pem = junta.issue_voter_certificate(token, csr)
    cliente.validate_recieved_certificate(cert_pem)

    print(f"{nombre}: registrado, sesión iniciada y certificado de firma instalado")
    return cliente, token


def emitir_voto(censo: RegistroCenso, servidor: Servidor, cliente: Cliente, token: str, voto: str) -> bytes:
    """El votante comprueba el certificado de cifrado del servidor, cifra su voto y lo envía firmado.
    Devuelve el mensaje enviado para poder reutilizarlo en las pruebas de doble voto"""

    # El cliente NO se fía de la clave pública del servidor hasta comprobar que la junta ha emitido su certificado
    clave_servidor, cert_servidor_pem = servidor.send_encryption_public_key()
    cliente.validate_key_certificate_pair(cert_servidor_pem, clave_servidor)
    cliente.crypto.verify_certificate_porpuse(cert_servidor_pem, "encryption")

    nonce, ciphertext = cliente.encrypt_vote_key(voto, clave_servidor, ELECTION_ID)
    mensaje = cliente.build_vote_message(nonce, ciphertext, ELECTION_ID)

    # El censo marca que ya ha votado y consume la sesión. Después el servidor guarda el voto cifrado en la urna
    censo.claim_vote_right(token)
    servidor.recieve_vote(mensaje)

    print("Voto cifrado recibido en la urna")
    return mensaje


def probar_doble_voto(censo: RegistroCenso, servidor: Servidor, token: str, mensaje: bytes) -> None:
    """Comprueba que un votante no puede votar dos veces, ni en el censo ni en el servidor"""

    # Intento 1: pedir de nuevo el derecho a voto con la misma sesión (ya consumida)
    try:
        censo.claim_vote_right(token)
        print("ERROR: el censo ha permitido votar dos veces")
    except AuthError as e:
        print(f"Censo rechaza el segundo voto: {e}")

    # Intento 2: reenviar el mismo mensaje firmado al servidor
    try:
        servidor.recieve_vote(mensaje)
        print("ERROR: el servidor ha aceptado un voto repetido")
    except ValueError as e:
        print(f"Servidor rechaza el voto repetido: {e}")

def configurar_log_cripto(ruta_log: str = "cripto.log") -> logging.Logger:
    """Redirigir todos los mensajes criptográficos, de claves y autenticación a un archivo"""
    logger_evoto = logging.getLogger("evoto")
    logger_evoto.setLevel(logging.INFO)
    logger_evoto.propagate = False  # Que no salgan en la terminal
    logger_evoto.handlers.clear()

    handler = logging.FileHandler(ruta_log, mode="w", encoding="utf-8")
    handler.setLevel(logging.INFO)
    handler.setFormatter(
        logging.Formatter("%(asctime)s [%(name)s] %(message)s", datefmt="%H:%M:%S")
    )
    logger_evoto.addHandler(handler)
    return logging.getLogger("evoto.crypto")

def main():
    logger = configurar_log_cripto("cripto.log")
    print("Bienvenido al sistema ClaveVoto")
    
    with tempfile.TemporaryDirectory() as tmpdir:
        pwd_sistema = "Sistema-Demo-2026!"

        # CREACIÓN DE ENTIDADES. La junta debe crearse primero porque genera el certificado raíz
        titulo("PREPARACIÓN DE LA CONVOCATORIA")
        logger.info("=== FASE 1: CREACIÓN DE ENTIDADES Y CLAVES DE INFRAESTRUCTURA ===")
        censo = RegistroCenso(ELECTION_ID)
        junta = JuntaElectoral(
            ELECTION_ID,
            censo,
            key_path=os.path.join(tmpdir, "junta.key"),
            password=pwd_sistema,
        )
        servidor = Servidor(
            ELECTION_ID,
            keys_dir=os.path.join(tmpdir, "servidor"),
            password=pwd_sistema,
        )
        print(f"Convocatoria '{ELECTION_ID}' creada. Opciones: {', '.join(OPCIONES)}")

        titulo("CERTIFICADOS DEL SERVIDOR")
        logger.info("=== FASE 2: EMISIÓN DE CERTIFICADOS DEL SERVIDOR ===")
        preparar_servidor(junta, servidor)

        titulo("REGISTRO E INICIO DE SESIÓN DE LOS VOTANTES")
        logger.info("=== FASE 3: CREACIÓN DE CLAVES Y CERTIFICADOS DE VOTANTES ===")
        sesiones: dict[str, tuple[Cliente, str]] = {}
        for nombre, password, _ in VOTANTES:
            key_path = os.path.join(tmpdir, "votantes", f"{nombre}.key")
            sesiones[nombre] = registrar_votante(censo, junta, nombre, password, key_path)

        titulo("VOTACIÓN")
        logger.info("=== FASE 4: CIFRADO Y FIRMA DE VOTOS ===")
        mensajes: dict[str, bytes] = {}
        for nombre, _, voto in VOTANTES:
            cliente, token = sesiones[nombre]
            mensajes[nombre] = emitir_voto(censo, servidor, cliente, token, voto)

        titulo("INTENTO DE DOBLE VOTO")
        nombre_repetido = VOTANTES[0][0]
        probar_doble_voto(censo, servidor, sesiones[nombre_repetido][1], mensajes[nombre_repetido])

        titulo("ESCRUTINIO")
        resultados = servidor.count_votes()
        for opcion in OPCIONES:
            print(f"{opcion}: {resultados.get(opcion, 0)} votos")
        print(f"Total de votos: {sum(resultados.values())}")

        # COMPROBACIÓN FINAL. El recuento debe coincidir con los votos emitidos
        esperado = {}
        for _, _, voto in VOTANTES:
            esperado[voto] = esperado.get(voto, 0) + 1
        print("Recuento correcto" if resultados == esperado else "ERROR: el recuento no coincide")


if __name__ == "__main__":
    main()