# OpenShell receipts 0.3.3

Use [szl-openshell-receipts](https://pypi.org/project/szl-openshell-receipts/0.3.3/) to convert an audit log into a receipt chain. The example below runs offline after installation and requires no repository access.

## Verify two events

Run these commands in an empty directory with a fresh Python environment. The log and policy are synthetic. The all-zero commit marks example data.

```bash
python -m pip install szl-openshell-receipts==0.3.3
printf '%s\n' 'HTTP:GET ALLOWED host=example.invalid' 'HTTP:POST DENIED host=example.invalid' > demo.log
printf '%s\n' '{"mode":"audit"}' > demo-policy.json
szl-openshell-receipts ingest-log demo.log --policy demo-policy.json \
  --commit 0000000000000000000000000000000000000000 --out demo.jsonl
szl-openshell-receipts verify demo.jsonl
```

Expect `verified 2 receipts`. One records an allowed request and the other records a denial. Both receipts are unsigned. The verifier checks the chain and digests. It cannot authenticate the log source.

## Using your own data

Keep your log and policy under the working directory. Replace the example paths and the all-zero commit with your own paths and source revision. Choose a new output filename for each run. Use a trusted copy of the policy.

The wheel omits the repository’s `examples/` and `governance/` directories. The additional `delta` and `controls` examples in the project README require those files or equivalent inputs. Access to the project repository is restricted.

## Verification and support

On 2026-12-26 UTC, the published wheel produced two receipts with zero skipped lines. After a change to the first decision, verification returned exit code 1 with `digest mismatch at 0`. This exercise uses synthetic events and establishes no live sandbox coverage.

Support is best effort. Repository members can file a GitHub issue. Keep sensitive logs and credentials out of reports.
