# Provenance and dependencies

The implementation and handbook are newly authored for this package. No upstream
project files, Git objects/history, deployment configuration, real identities or
credentials are distributed. The design uses general messaging, OAuth PKCE,
SQLite outbox and signed-webhook concepts.

There are no third-party Python runtime packages, bundled JS libraries, external
fonts, images or copied assets. Python and its standard library are provided by
the operator under the Python Software Foundation license; SQLite is public domain.
Build tooling uses setuptools (MIT) through PEP 517, not vendored here.
The optional container uses the official Python image (PSF Python atop Debian;
Debian package notices remain in the image). Pin and review an image digest for
production. The Python suite runs independently of Docker.

CI references pinned `actions/checkout` v4.2.2 and `actions/setup-python` v5.6.0,
both MIT-licensed; neither is vendored. Review action updates before changing pins.

Protocol references (implementations are not copied):
- [MCP 2025-06-18 Streamable HTTP](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports)
- [MCP 2025-06-18 authorization](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization)
- [Standard Webhooks](https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md)

This package targets the named MCP revision. It does not claim conformance with
later revisions or a universal, standardized MCP event/wake facility.
