"""Offline regression tests for the experimental SRAC inspection."""
import base64
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

from scanoss.inspection.srac import correlate


class TestSrac(unittest.TestCase):
    def setUp(self):
        self.assertion = {"schemaVersion":"0.2-draft","assertionId":"synthetic-monitor-001","subject":{"name":"synthetic-monitor","purl":"pkg:generic/synthetic-monitor@1.0.0","version":"1.0.0"},"safetyRelevance":{"status":"safety-related","classification":"ASIL-B"},"rationale":"Synthetic demonstration only; no safety claim about a real component or product.","evidence":[{"id":"synthetic-test","type":"verification-report","uri":"https://example.com/synthetic/test"}],"assertion":{"status":"draft","author":{"name":"Synthetic Author"},"created":"2026-01-01T00:00:00Z"}}
        self.component = {'type': 'library', 'bom-ref': 'monitor', 'name': 'synthetic-monitor',
                          'version': '1.0.0', 'purl': 'pkg:generic/synthetic-monitor@1.0.0'}
        self.sbom = {'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'components': [self.component]}

    def report(self, sbom=None, assertion=None):
        raw = json.dumps(self.assertion if assertion is None else assertion).encode()
        return correlate(json.dumps(self.sbom if sbom is None else sbom).encode(),
                         raw, hashlib.sha256(raw).hexdigest())

    def test_both_sbom_formats(self):
        spdx = {'spdxVersion': 'SPDX-2.3', 'packages': [
            {'SPDXID': 'SPDXRef-monitor', 'versionInfo': '1.0.0', 'externalRefs': [
                {'referenceType': 'purl', 'referenceLocator': self.component['purl']}]}]}
        for sbom in (self.sbom, spdx):
            with self.subTest(sbom=sbom):
                report = self.report(sbom)
                self.assertEqual(report['status'], 'matched')
                self.assertEqual(report['matchedComponents'][0]['matchedBy'], 'purl-and-version')
                self.assertEqual(report['assertion'], self.assertion)
                self.assertEqual(json.loads(base64.b64decode(report['assertionBase64'])), self.assertion)
                self.assertEqual(report, self.report(sbom))

    def test_unmatched(self):
        self.component['purl'] = 'pkg:generic/another@1.0.0'
        self.assertEqual(self.report()['status'], 'unmatched')

    def test_ambiguous_components_without_references(self):
        self.component.pop('bom-ref')
        self.sbom['components'].append(deepcopy(self.component))
        self.assertEqual(self.report()['status'], 'ambiguous')

    def test_stale_version_and_withdrawal(self):
        self.component.update(version='2.0.0', purl='pkg:generic/synthetic-monitor@2.0.0')
        self.assertEqual(self.report()['status'], 'stale')
        self.assertion['assertion']['status'] = 'withdrawn'
        self.component.update(version='1.0.0', purl=self.assertion['subject']['purl'])
        self.assertEqual(self.report()['status'], 'stale')

    def test_integrity_failure(self):
        raw = json.dumps(self.assertion).encode()
        report = correlate(json.dumps(self.sbom).encode(), raw, '0' * 64)
        self.assertEqual(report['status'], 'invalid')
        self.assertFalse(report['matchedComponents'])

    def test_schema_failure_and_malformed_inputs(self):
        for field in ('subject', 'evidence', 'assertion'):
            assertion = deepcopy(self.assertion)
            assertion.pop(field)
            self.assertEqual(self.report(assertion=assertion)['status'], 'invalid')
        for raw in (b'{', b'{"x":1,"x":2}', b'NaN', b'null', b'[]', b'\xff'):
            with self.subTest(raw=raw):
                report = correlate(b'{}', raw, hashlib.sha256(raw).hexdigest())
                self.assertEqual(report['status'], 'invalid')
        self.sbom['components'] = 'malformed'
        self.assertEqual(self.report()['status'], 'invalid')

    def test_conflicting_versions_and_duplicate_references(self):
        self.component['version'] = '2.0.0'
        self.assertEqual(self.report()['status'], 'invalid')
        self.component['version'] = '1.0.0'
        self.sbom['components'].append(deepcopy(self.component))
        self.assertEqual(self.report()['status'], 'invalid')

    def test_nested_and_metadata_components(self):
        self.sbom['components'] = [{'type': 'library', 'components': [self.component]}]
        self.assertEqual(self.report()['status'], 'matched')
        self.sbom['components'] = []
        self.sbom['metadata'] = {'component': self.component}
        self.assertEqual(self.report()['status'], 'matched')

    def test_cli_exit_codes_and_input_protection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sbom = root / 'sbom.json'
            sidecar = root / 'assertion.json'
            output = root / 'report.json'
            sbom.write_text(json.dumps(self.sbom), encoding='utf-8')
            raw = json.dumps(self.assertion).encode()
            sidecar.write_bytes(raw)
            command = [sys.executable, '-m', 'scanoss.cli', 'inspect', 'srac', '--sbom', str(sbom),
                       '--assertions', str(sidecar), '--assertion-sha256', hashlib.sha256(raw).hexdigest(),
                       '--output', str(output)]
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(output.read_text())['status'], 'matched')
            command[-3] = '0' * 64
            self.assertEqual(subprocess.run(command, capture_output=True).returncode, 1)
            self.assertEqual(json.loads(output.read_text())['status'], 'invalid')
            command[-1] = str(sidecar)
            self.assertEqual(subprocess.run(command, capture_output=True).returncode, 1)
            self.assertEqual(sidecar.read_bytes(), raw)


if __name__ == '__main__':
    unittest.main()
