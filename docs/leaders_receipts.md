# Receipt Leaders Study: AI Inference Attestation and Agentic Provenance

Lap date: 2026-12-09. Seat: Vibe CTO orchestrating seat. Domain pick: verifiable
receipts for AI inference decisions. This is the estate-core domain: everything
the estate ships (wave-logs, eval receipts, governed receipts) is an instance
of this problem class, so we study the field leaders and absorb what wins.

## Leaders

### 1. IETF draft-chueayen-attestation-receipts (Enforcement Attestation Receipts for AI Inference Decisions)

Primary: https://datatracker.ietf.org/doc/html/draft-chueayen-attestation-receipts-02
(Internet-Draft, August 2026, expires February 2027.)

A compact JSON attestation receipt for an AI inference decision. Binds an
outcome to a request hash under a published Ed25519 public key, verifiable
offline by anyone holding the key. Directly the estate's governed-receipt lane.

Absorbed doctrine (see ietf_chueayen_alignment.md for the full map):

- Version field `v` names the COMPLETE cryptographic suite, not just layout.
  Verifier MUST select algorithm from `v`, MUST NOT infer from signature
  length. Unknown suite: reject, never guess. (Fail-closed. Estate-aligned.)
- `request_hash` = SHA-256 over the request body canonicalised with the SAME
  algorithm as the receipt payload, including the number rule. A verifier
  holding the original request can reproduce it; one without treats it as an
  opaque commitment.
- String canonicalisation: literal UTF-8. Escaping non-ASCII as \\uXXXX
  produces different canonical bytes and MUST NOT be done. Mainstream JSON
  serialisers disagree by default.
- Numbers in exponential range (temperature, top_p) SHOULD be rounded before
  hashing.
- Verification is a MUST-list: required fields well-typed, request_hash 64
  lowercase hex, public_key and signature checked, suite from `v`.

### 2. Justin Cappos / NYU Secure Systems Lab (in-toto)

- Lab: https://ssl.engineering.nyu.edu/
- Publications: https://ssl.engineering.nyu.edu/personalpages/jcappos/publications.htm
- in-toto: https://in-toto.io / https://github.com/in-toto/in-toto

Leader of the supply-chain integrity framework that the estate's layout
certificates and link-record chains are cousins of. Recent flagship output:
NDSS 2026 and EUROS&P 2026 papers, all carrying Artifact Available / Functional
/ Reproduced badges ([NYU SSL publications](https://ssl.engineering.nyu.edu/personalpages/jcappos/publications.htm)),
which is exactly the receipt culture the estate runs. Estate absorb: their
layout/link model separates "what was supposed to happen" from "what happened"
the same way the estate's prereg vs receipt split does. Keep that split
hard: preregs are in-toto layouts, receipts are link records.

### 3. Bob Callaway (Sigstore / SLSA)

- GitHub: https://github.com/bobcallaway
- Sigstore: https://github.com/sigstore/sigstore
- SLSA: https://slsa.dev

Leader of the signing/keyless-PKI and build-provenance frameworks. Estate
absorb: Sigstore's keyless identity model is the long-term answer to "who
signed this receipt" without shipping private keys into edge devices; SLSA
levels discipline how we describe receipt generation rigidity.

### 4. Responsible Agentic AI Requires Explicit Provenance

arXiv 2605.17169. Argues agentic systems need explicit provenance records for
tool calls and decisions. (arXiv blocks automated fetch from our seat; title,
venue and citations captured, full text via device browser at owner
convenience.)

### 5. TRACER: Verifiable Generative Provenance for Multimodal Tool-Using Agents

arXiv 2605.09934. Verifiable provenance for agents that call tools and
generate media. Relevant to the estate's agent-trace lane (Nemotron wiring,
guardrail receipts).

### 6. AgentProv: Auditing Agentic LLM API Providers via Tool-use Policy Probes

arXiv 2609.00052. Auditing API providers through policy probes. The estate's
probe-first rail doctrine is the same posture applied to our own estate.

Also noted: CSA Agentic AI registry work
(https://labs.cloudsecurityalliance.org/agentic/agentic-agent-registry-specification-v1/),
whose Trust Profile encodes certification status, evaluated capability set,
known limitations and re-certification conditions, plus a Lineage Tracking
model recording chain of custody from foundation model through framework to
runtime action logs; composed with SPIFFE/SPIRE, W3C Verifiable Credentials
and the CSA STAR for AI program. And the MCP specification GA
(https://github.com/modelcontextprotocol/modelcontextprotocol, spec 2026-07-28),
plus draft IETF attestation-receipts iterations -00 through -05.

## Estate mapping

| Leader artifact | Estate counterpart | Action |
| --- | --- | --- |
| chueayen receipt v-field suite agility | governed-receipt-spec version fields | Align: suite-named versions, reject unknown |
| chueayen request_hash commitment | receipt request digests | Implement canonicalisation + digest module |
| in-toto layout/link split | prereg vs receipt split | Keep hard; document |
| Sigstore keyless identity | edge-device key handling | Future lane, not this lap |
| Explicit-provenance papers | agent trace receipts | Next domain lap |

## What we do NOT absorb

- Anything requiring issuer contact at verification time. Estate receipts verify
  offline, always.
- Trial-decryption / lenient parse fallbacks of any kind. Fail-closed.
- Opaque claim payloads. Estate receipts keep claim sets readable and
  hash-pinned.
