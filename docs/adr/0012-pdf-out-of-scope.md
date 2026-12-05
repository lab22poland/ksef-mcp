# ADR-0012: PDF rendering out of scope

- **Status:** Accepted (2026-12-05, decided by the maintainer)
- **Date:** 2026-12-05

## Context
The API serves only FA XML. MF declined a PDF endpoint (ksef-api#12), and its official renderer
(ksef-pdf-generator) is TypeScript. The downstream workflow sometimes falls back to the KSeF PDF.

## Decision
v1 delivers XML and parsed key fields only. Users download PDFs from Aplikacja Podatnika when needed.

## Consequences
No PDF in the sync output. Documented as a limitation in the README.

## Alternatives considered
Rust PDF renderer: large effort with layout fidelity risk.
