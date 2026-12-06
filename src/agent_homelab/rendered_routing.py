"""Record router and backend provenance where the renderer emits them."""

from ipaddress import IPv4Address, IPv6Address, ip_address
from typing import Any


def canonical_ip(host: str) -> IPv4Address | IPv6Address:
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    address = ip_address(host)
    if isinstance(address, IPv6Address):
        if address.scope_id is not None:
            raise ValueError("scoped address has no unambiguous offline identity")
        if address.ipv4_mapped is not None:
            return address.ipv4_mapped
    return address


def canonical_host(host: str) -> str:
    try:
        return str(canonical_ip(host))
    except ValueError:
        return host


def endpoint_authority(host: str, port: int) -> str:
    host = canonical_host(host)
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"{host}:{port}"


class RenderedRouting:
    def __init__(self) -> None:
        self.routers: dict[str, Any] = {}
        self.backends: dict[str, Any] = {}
        self.backend_sources: dict[str, dict | None] = {}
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

    def backend(
        self, key: str, definition: dict, owner: str | None = None, *, upstream: dict | None = None,
    ) -> None:
        if key in self.backend_sources and self.backend_sources[key] != upstream:
            owner = None
        self._register(self.backends, self.backend_owners, key, definition, owner)
        self.backend_sources[key] = upstream
