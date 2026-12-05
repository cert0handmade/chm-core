# `@chm/core` — CHM Core Kernel & Multi-Format Drivers

The shared, zero-dependency, 100% local-first microkernel powering the [`cert0handmade`](https://github.com/cert0handmade) ecosystem (`certified-handmade.com`, `CHM-Multiple-Purpose-Module`, `CHM-Exchange`, `for-art-library-gui-apps`).

> **Honest Scope**: CHM is **not** copy-protection DRM or an AI detector. It provides **cryptographic creator provenance, human process evidence digests, and tamper detection** — 100% locally in your browser or desktop app with zero server uploads and zero tracking.

## Packages

| Package | Description |
| :--- | :--- |
| `@chm/core` | RFC 8949 Core Deterministic CBOR, Ed25519 CHM-UPE v2 signing/verification, Magic-Byte Router, Merkle Tree, Trust State Machine, `zeroize` |
| `@chm/driver-2d` | Non-destructive PNG `cHMp` ancillary chunk embedder/reader & canonical Layer 1 hashing |
| `@chm/driver-3d` | Non-destructive GLB/glTF 2.0/VRM `extras.chm_proof` embedder/reader (strictly no `extensionsRequired`) + per-part Merkle Tree partial provenance |
| `@chm/driver-text` | UTF-8 NFC + LF canonicalization & Layer 1 hashing |

## Quick Start

```bash
node --experimental-strip-types --test packages/*/test/*.test.ts
```

## License

MIT © [cert0handmade](https://github.com/cert0handmade)
