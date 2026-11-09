from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def generate_dh_parameters(p, g):
    # Generar parámetros de Diffie-Hellman con los valores proporcionados de p y g
    public_paramethers = dh.DHParameterNumbers(p, g).parameters()

    # Generar la clave privada y pública para el servidor y el cliente 
    private_key = public_paramethers.generate_private_key()
    public_key = private_key.public_key()

    return public_key, private_key


def derive_shared_key(public_key, private_key):
    shared_key = private_key.exchange(public_key)
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'handshake data',
    ).derive(shared_key)

    return derived_key


def encrypt_message(key, plaintext):
    aesgcm = AESGCM(key)
    nonce = AESGCM.generate_nonce()
    associated_data = None
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode(), associated_data)

    return nonce, ciphertext, associated_data
