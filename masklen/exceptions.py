from __future__ import annotations


class MasklenError(Exception):
    """Raised when the masklen.dev API returns an error response."""

    def __init__(self, status_code: int, error_code: str, error_message: str) -> None:
        self.status_code = status_code
        self.error_code = error_code
        self.error_message = error_message
        super().__init__(f"[{status_code}] {error_code}: {error_message}")
