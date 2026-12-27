"""
MCP Server data model
Represents an MCP server and its metadata
"""

from datetime import datetime
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, PrivateAttr


class MCPServer(BaseModel):
    """Represents an MCP server"""

    # Connection details
    host: str = Field(description="Server hostname or IP")
    port: int = Field(description="Server port")
    protocol: str = Field(default="http", description="Protocol (http/https)")
    path: str = Field(default="", description="Path of the MCP endpoint")

    # Credentials. Excluded from repr and from every serialised report.
    query: str = Field(default="", exclude=True, repr=False)
    auth_token: Optional[str] = Field(default=None, exclude=True, repr=False)
    # How to start it, for stdio servers. Both can hold credentials too.
    command: List[str] = Field(default_factory=list, exclude=True, repr=False)
    command_env: Dict[str, str] = Field(default_factory=dict, exclude=True, repr=False)
    #: The command for display, with secrets masked
    display: str = Field(default="", exclude=True)

    # How to talk to it
    verify_ssl: bool = Field(default=True, description="Verify TLS certificates")
    active_probing: bool = Field(
        default=False, description="Every tool may be called"
    )
    allowed_tools: List[str] = Field(
        default_factory=list, description="Tools that may be called even if the scan is not active"
    )
    transport: str = Field(default="streamable-http", description="streamable-http, sse or stdio")
    protocol_version: Optional[str] = Field(default=None, description="Negotiated MCP version")

    # Server information
    name: Optional[str] = Field(default=None, description="Server name")
    version: Optional[str] = Field(default=None, description="Server version")
    description: Optional[str] = Field(default=None, description="Server description")

    # Capabilities
    capabilities: Optional[Dict[str, Any]] = Field(
        default=None, description="Capabilities the server advertised"
    )
    tools: List[str] = Field(default_factory=list, description="Available tool names")
    resources: List[str] = Field(default_factory=list, description="Available resources")
    tool_schemas: Dict[str, Any] = Field(
        default_factory=dict, description="inputSchema per tool from tools/list"
    )
    tool_descriptions: Dict[str, str] = Field(
        default_factory=dict, description="description per tool from tools/list"
    )
    tool_annotations: Dict[str, Any] = Field(
        default_factory=dict, description="annotations per tool from tools/list"
    )

    # Security posture
    has_authentication: bool = Field(default=False, description="Has authentication")
    login_required: bool = Field(
        default=False, description="The scanner could not get past the login"
    )
    has_encryption: bool = Field(default=False, description="Uses TLS/SSL")

    # Metadata
    discovered_at: datetime = Field(default_factory=datetime.now)
    last_scanned: Optional[datetime] = Field(default=None)
    metadata: Dict[str, Any] = Field(default_factory=dict)

    # Negotiated session, owned by utils.transport
    _session: Any = PrivateAttr(default=None)

    @property
    def origin(self) -> str:
        """Scheme, host and port, without a path"""
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.protocol}://{host}:{self.port}"

    @property
    def url(self) -> str:
        """Server URL for display. The query string is left out: it may hold a key."""
        if self.command:
            return f"stdio:{self.display}"
        return f"{self.origin}{self.path}"

    @property
    def endpoint(self) -> str:
        """Full URL to send requests to. May contain secrets, so never print it."""
        return f"{self.url}?{self.query}" if self.query else self.url

    @property
    def is_secure(self) -> bool:
        """Check if server has basic security"""
        return self.has_authentication and self.has_encryption

    def to_dict(self) -> dict:
        """Convert to dictionary"""
        return {**self.model_dump(), "url": self.url}

    @classmethod
    def from_url(cls, url: str, **fields: Any) -> "MCPServer":
        """Create server from URL"""
        parts = urlsplit(url)
        scheme = parts.scheme or "http"
        return cls(
            host=parts.hostname or "localhost",
            port=parts.port or (443 if scheme == "https" else 80),
            protocol=scheme,
            path=parts.path,
            query=parts.query,
            has_encryption=scheme == "https",
            **fields,
        )
