"""Record router and backend provenance where the renderer emits them."""

from typing import Any


class RenderedRouting:
    def __init__(self) -> None:
        self.routers: dict[str, Any] = {}
        self.backends: dict[str, Any] = {}
        self.router_owners: dict[str, str | None] = {}
        self.backend_owners: dict[str, str | None] = {}

    @staticmethod
    def _register(definitions, owners, key, definition, owner):
        if key in definitions and (owners[key] != owner or definitions[key] != definition):
            owner = None
        definitions[key] = definition
        owners[key] = owner

    def router(self, key: str, definition: dict, owner: str | None = None) -> None:
        self._register(self.routers, self.router_owners, key, definition, owner)

    def backend(self, key: str, definition: dict, owner: str | None = None) -> None:
        self._register(self.backends, self.backend_owners, key, definition, owner)
