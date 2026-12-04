# szl-receipt-verifier

Receipts-native verification for governed AI: a small, dependency-free
structural verifier for DSSE in-toto receipt envelopes (`szl.receipt/v1`),
the envelope format the SZL Holdings estate uses for its receipts-everything
doctrine.

**Status: 0.0.1 SKELETON — NOT yet published on PyPI.** The first PyPI release
is owner-gated. This package verifies envelope **structure only**; it does
not verify signatures and is not a security boundary.

## What it checks (0.0.1)

- envelope is a JSON object with `payloadType` and `payload`
- `payloadType` is `application/vnd.in-toto+json` (DSSE in-toto)
- `payload` is valid base64 decoding to a JSON in-toto statement
- the statement carries a `subject[0].digest.sha256` artifact binding
- DSSE PAE (pre-authentication encoding) construction, exposed for the
  signature rung

It reports honestly: `signature_verified: false`, with an explicit `limits`
list in every report.

## What it does NOT check

Signature verification (public-key binding, key IDs, PAE signing and
verification) is the next rung, deliberately owner-gated. Until then the
verifier must not be treated as a security boundary.

## Install (from source; not yet on PyPI)

```bash
pip install git+https://github.com/szl-holdings/governed-receipt-spec.git#subdirectory=python/szl-receipt-verifier
```

## Usage

```python
from szl_receipt_verifier.verify import verify_structure

report = verify_structure(envelope_json)
print(report["ok"])                    # True (structure only)
print(report["checks"]["signature_verified"])  # False — honest
```

## Tests

```bash
pip install -e ".[test]"
pytest -q
```

7 structural tests (valid envelope, wrong payload type, invalid base64,
non-JSON payload, missing fields, PAE byte-exactness, digest-absent
reporting).

## Roadmap (owner-gated)

- [ ] 0.1.0 — DSSE signature verification (key binding + PAE verify)
- [ ] 0.1.0 — CLI (`szl-receipt-verify envelope.json`)
- [ ] 0.1.0 — first PyPI release (name confirmed by owner)
- [ ] SCITT profile alignment notes (IETF SCITT AI-agent action receipts)

## License

Apache-2.0 (repository-level LICENSE of `governed-receipt-spec` applies).
