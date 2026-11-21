class RegisterError((Exception)):
    def __init__(self, context):
        super().__init__(context)
        self.context = context


class AuthError(Exception):
    """Error en la autenticación"""
    def __init__(self, context="Credenciales incorrectas"):
        super().__init__(context)
        self.context = context


class AlreadyVotedError(AuthError):
    """La persona ya ha votado """


class KeyStorageError(Exception):
    """Error guardar/ cargar clave privada protegida"""
    def __init__(self, context):
        super().__init__(context)
        self.context = context