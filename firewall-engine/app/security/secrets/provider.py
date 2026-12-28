import os
from abc import ABC, abstractmethod


class SecretProvider(ABC):
    @abstractmethod
    def get_secret(self, reference: str) -> str:
        ...

    @abstractmethod
    def health_check(self) -> bool:
        ...


class EnvSecretProvider(SecretProvider):
    """Local development secret provider. Not for production KMS usage."""

    def get_secret(self, reference: str) -> str:
        if not reference.startswith("env://"):
            raise ValueError("Invalid env secret reference")
        key = reference[len("env://"):]
        val = os.environ.get(key)
        if not val:
            raise KeyError(f"Secret not found for reference: {reference}")
        return val

    def health_check(self) -> bool:
        return True
