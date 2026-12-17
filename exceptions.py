class AppSecurityError(Exception):
    def __init__(self, message, status_code=400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class InvalidInputError(AppSecurityError):
    def __init__(self, message="Invalid input. Please check your entries."):
        super().__init__(message, status_code=400)


class UnauthorizedError(AppSecurityError):
    def __init__(self, message="Invalid username or password."):
        super().__init__(message, status_code=401)


class ForbiddenError(AppSecurityError):
    def __init__(self, message="You do not have permission to access this resource."):
        super().__init__(message, status_code=403)


class ConflictError(AppSecurityError):
    def __init__(self, message="This resource already exists."):
        super().__init__(message, status_code=409)