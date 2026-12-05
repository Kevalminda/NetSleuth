"""Shared structured service errors for jobs and datasets."""
from api.schemas import APIError


class ServiceError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.error = APIError(code=code, message=message)
