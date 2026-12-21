# Experimental SRAC inspection

Related to [issue #224](https://github.com/scanoss/scanoss.py/issues/224).

These are synthetic, fictional safety-related examples. They do not assert
the safety of any real component. The assertion is externally authored; the
inspector neither classifies software nor approves a safety or impact decision.

From the repository root, after installing the package, run this portable example:

```python
import hashlib
import subprocess
from pathlib import Path

sidecar = Path("examples/srac/synthetic.srac.json")
digest = hashlib.sha256(sidecar.read_bytes()).hexdigest()
for kind in ("spdx", "cdx"):
    subprocess.run([
        "scanoss-py", "inspect", "srac",
        "--sbom", f"examples/srac/synthetic.{kind}.json",
        "--assertions", str(sidecar),
        "--assertion-sha256", digest,
        "--output", f"synthetic-{kind}-report.json",
    ], check=True)
```

Both reports have status `matched` and identify the package URL and version
used for correlation. For real inputs, obtain the expected digest from a
trusted publisher through an independent channel. Computing it from the
received file, as this synthetic example does, demonstrates the interface
but provides no authenticity assurance.

## Input and matching contract

The command accepts one assertion per invocation using the bundled, unmodified
S-CORE `0.2-draft` JSON schema, pinned to reference_integration commit
`8b9a5f09904b6a2ab3873cef8be3c9faa2fded16`. The schema and its Apache-2.0
license and attribution are shipped in `scanoss/inspection/data/`.
This is an experimental schema, not a released normative safety standard.

Supported SBOM inputs are SPDX 2.2/2.3 and CycloneDX 1.4/1.5/1.6 JSON.
Validation checks the identity-bearing SBOM structure; it is not a complete
SBOM conformance validator. Nested CycloneDX components and metadata.component
are included.

Package URLs are parsed and normalized with packageurl-python. Type, namespace,
name, qualifiers and subpath must match exactly after normalization; version
must match the assertion's concrete version. A versionless package URL may use
the explicit component version. Conflicting embedded and explicit versions
are invalid. Names alone never establish identity. Duplicate component
references invalidate the SBOM; distinct components with the same identity
are ambiguous. Array locations distinguish components without references.

The report preserves the complete assertion object and original bytes (base64),
its supplied and calculated SHA-256, and the input SBOM digest. Provenance,
evidence, review state and optional impact records retain their original meaning.
Evidence URLs and source-of-truth documents are not fetched or verified.
Schema validation does not establish the truth or semantic consistency of
the author's safety assertions.

## Outcomes

- `matched`: exactly one component matches; exit 0.
- `unmatched`: no component with the package identity exists; exit 1.
- `ambiguous`: multiple components match; exit 1.
- `stale`: the same package identity has a different version, or the assertion
  is withdrawn or superseded; exit 1. No elapsed-time freshness policy is inferred.
- `invalid`: integrity, schema, JSON or identity structure fails; exit 1.

Reports contain no generated timestamp and use sorted JSON keys. Identical
input bytes and arguments yield identical report content. Input/output path
collisions are rejected. File access errors go to stderr and return 1.

This first experiment leaves SBOMs unchanged. SBOM reference or artifact digest
matching, batch sidecars, evidence verification and emitting sidecar references
are future extensions, subject to maintainer agreement.

Run the offline regression suite with:

```shell
python -m unittest tests.test_srac
```
