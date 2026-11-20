class RegisterError((Exception)):
    def __init__(self, context):
        super().__init__(context)
        self.context = context


