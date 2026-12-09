# ML-DSA-44 authoritative foundation qualification

This is test-only infrastructure. Build the server using the exact library production revision `558c88490a098cb21b9d4f8ce1afabdea4f6a0be` (TechnitiumLibrary PR #85), then execute the console qualification on Linux and Windows. Generated keys are ephemeral test material; no private key is logged or retained.

The initial checks cover key generation, DNSKEY flags and sizes, DS identity, private-key round trips, production RRset signing with library verification, and seed-retaining versus expanded-only PKCS#8 import. Reflection invokes existing internal signing and persistence methods without modifying production visibility.

A successful foundation run does not qualify zone lifecycle, rollover timing, network transport, independent cryptographic interoperability, Web API/UI behaviour or server performance. Those remain separate qualification stages.
