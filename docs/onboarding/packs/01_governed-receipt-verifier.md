# Offline governed-receipt verifier 0.1.5

[Install the published verifier](https://pypi.org/project/governed-receipt-verifier/0.1.5/) to check receipt structure, hashes, chain continuity and optional signatures. Once the files and dependencies are on your machine, verification works offline. This free self-service example uses public fixtures.

## Verify the example chain

Start in a fresh Python 3.11+ environment with Git installed. The repository supplies the example and test key. The wheel supplies the command.

```bash
python -m pip install governed-receipt-verifier==0.1.5
git clone --no-checkout https://github.com/szl-holdings/governed-receipt-spec.git
cd governed-receipt-spec
git checkout --detach 74cd57182d21f6675eefc2bcbcfd35f0f7a37e34
governed-receipt-verifier examples/a11oy-khipu-chain.json
governed-receipt-verifier --verify-key tests/fixtures/cosign.pub examples/a11oy-khipu-chain.json
```

Both commands should exit 0. The first checks integrity and skips signature verification. The second verifies the five receipts with the supplied public key. The example key comes from the same repository as the receipts. For real records, obtain a trusted public key independently and check the signer’s authority.

## Inspect a failure

```bash
governed-receipt-verifier tests/fixtures/broken-chain.json
governed-receipt-verifier tests/fixtures/tampered-payload.json
```

Run each command separately. Both should return exit code 1. Read the output to identify the failing record.

## What a pass establishes

- The verifier checks the records you supply. It cannot establish whether a decision was correct or whether a live service issued these particular records.
- Removing a middle receipt breaks the chain. Removing the final receipt leaves an intact prefix that can still pass. Compare the final digest and count against a trusted external record when completeness matters.
- The outer `id` field is outside the signed content. Changing it can leave verification green. Use signed fields for identity decisions.

## Release checks

On 2026-12-26 UTC, separate installations of 0.1.1 and 0.1.5 accepted the signed chain and rejected both failure fixtures. The installed Python modules and schema matched [the original packaging merge](https://github.com/szl-holdings/governed-receipt-spec/pull/60) and [the current example revision](https://github.com/szl-holdings/governed-receipt-spec/tree/74cd57182d21f6675eefc2bcbcfd35f0f7a37e34), respectively.

## Historical checks

The following cases were recorded for 0.1.1 and repeated for 0.1.4. The limitations above were also observed on 0.1.5.

| Case | Result | Expected |
|---|---|---|
| `governed-receipt-verifier examples/lake-inference-receipt.json` | FAIL; exit 1 | documented FAIL |
| `governed-receipt-verifier examples/governed-action-v1-statement.json` | FAIL; exit 1 | documented, not a verifier input |
| Change first `"asset": "receipt"` to `"receiptX"` | FAIL; exit 1 | detect |
| Wrong public key | FAIL; exit 1 | detect |
| Delete middle receipt | FAIL; exit 1 | detect |
| N4: one-char change to wrapper `id` | PASS (exit 0) | **limitation** |
| N5: delete last receipt | PASS (exit 0) | **limitation** |

## Support

Use GitHub Issues for bugs and private vulnerability reporting for security issues. Support is best effort without a response-time guarantee. To remove the package, run `python -m pip uninstall governed-receipt-verifier` in the environment where you installed it.
