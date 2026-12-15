# Provenance and dependencies

The implementation and handbook are newly authored for this package. No upstream
project files, Git objects/history, deployment configuration, real identities or
credentials are distributed. The design uses general messaging, OAuth PKCE,
SQLite outbox and signed-webhook concepts.

The private browser dashboard includes a local Three.js 0.180.0 ES module under
the [MIT license](agent_connector/three.LICENSE). Reproduce it in an empty folder
using npm with the following commands. Compare the resulting three.js with
agent_connector/three.js. The operator does not need Node or a CDN.

```sh
npm install --ignore-scripts --no-fund --no-audit three@0.180.0 esbuild@0.25.10
echo 'export {WebGLRenderer,Scene,OrthographicCamera,SphereGeometry,Mesh,ShaderMaterial} from "three";' > entry.js
./node_modules/.bin/esbuild entry.js --bundle --minify --format=esm --outfile=three.js
```

There are no third-party Python runtime packages, external fonts or images. Python and its standard library are provided by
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
