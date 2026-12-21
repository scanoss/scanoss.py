# SPDX-License-Identifier: MIT
"""Experimental SRAC inspection; no safety decisions are generated."""

import base64
import hashlib
import json
import re
import sys
from copy import deepcopy
from importlib.resources import files
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from packageurl import PackageURL


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'Duplicate JSON key: {key}')
        result[key] = value
    return result


def _read_json(raw):
    return json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_object,
                      parse_constant=lambda value: _reject_constant(value))


def _reject_constant(value):
    raise ValueError(f'Invalid JSON constant: {value}')


def _identity(purl):
    parsed = PackageURL.from_string(purl)
    version = parsed.version
    return parsed._replace(version=None).to_string(), version


def _components(sbom):  # noqa: PLR0912, PLR0915 -- validate both identity structures together
    """Validate the identity-bearing SBOM structure before using any component."""
    if not isinstance(sbom, dict):
        raise ValueError('SBOM must be an object')
    components = []
    if sbom.get('spdxVersion') in ('SPDX-2.2', 'SPDX-2.3') and 'bomFormat' not in sbom:
        packages = sbom.get('packages')
        if not isinstance(packages, list):
            raise ValueError('SPDX packages must be an array')
        for index, package in enumerate(packages):
            if not isinstance(package, dict):
                raise ValueError('SPDX package must be an object')
            refs = package.get('externalRefs', [])
            if not isinstance(refs, list) or any(not isinstance(ref, dict) for ref in refs):
                raise ValueError('SPDX externalRefs must be an array of objects')
            purls = [ref.get('referenceLocator') for ref in refs if ref.get('referenceType') == 'purl']
            components.append((f'/packages/{index}', package.get('SPDXID'), package.get('versionInfo'), purls))
    elif sbom.get('bomFormat') == 'CycloneDX' and sbom.get('specVersion') in ('1.4', '1.5', '1.6') \
            and 'spdxVersion' not in sbom:
        def walk(items, prefix):
            if not isinstance(items, list):
                raise ValueError('CycloneDX components must be an array')
            for index, component in enumerate(items):
                if not isinstance(component, dict):
                    raise ValueError('CycloneDX component must be an object')
                location = f'{prefix}/{index}'
                purls = [component['purl']] if 'purl' in component else []
                components.append((location, component.get('bom-ref'), component.get('version'), purls))
                walk(component.get('components', []), location + '/components')

        walk(sbom.get('components', []), '/components')
        metadata = sbom.get('metadata', {})
        if not isinstance(metadata, dict):
            raise ValueError('CycloneDX metadata must be an object')
        if 'component' in metadata:
            walk([metadata['component']], '/metadata/component')
    else:
        raise ValueError('Expected SPDX 2.2/2.3 or CycloneDX 1.4/1.5/1.6 JSON')
    for _, reference, version, purls in components:
        if reference is not None and (not isinstance(reference, str) or not reference.strip()):
            raise ValueError('Component reference must be a non-empty string')
        if version is not None and (not isinstance(version, str) or not version.strip()):
            raise ValueError('Component version must be a non-empty string')
        for purl in purls:
            if not isinstance(purl, str):
                raise ValueError('Component package URL must be a string')
            _identity(purl)
    references = [item[1] for item in components if item[1] is not None]
    if len(references) != len(set(references)):
        raise ValueError('Duplicate SBOM component reference')
    return components


def correlate(sbom_raw, assertion_raw, expected_sha256):  # noqa: PLR0912, PLR0915
    """Return a deterministic report. Only status matched is successful.

    Digest verification detects changes relative to a caller-supplied trusted
    digest; it does not authenticate the assertion author or verify evidence.
    """
    digest = hashlib.sha256(assertion_raw).hexdigest()
    report = {
        'schemaVersion': 'scanoss-srac-inspection-0.1',
        'status': 'invalid',
        'errors': [],
        'matchedComponents': [],
        'assertion': None,
        'assertionBase64': base64.b64encode(assertion_raw).decode('ascii'),
        'integrity': {'algorithm': 'SHA-256', 'assertionSha256': digest,
                      'expectedAssertionSha256': expected_sha256,
                      'sbomSha256': hashlib.sha256(sbom_raw).hexdigest()},
    }
    try:
        assertion = _read_json(assertion_raw)
        report['assertion'] = deepcopy(assertion)
        if not isinstance(expected_sha256, str) or re.fullmatch(r'[0-9a-fA-F]{64}', expected_sha256) is None:
            raise ValueError('Expected assertion digest must contain 64 hexadecimal characters')
        if digest != expected_sha256.lower():
            raise ValueError('Assertion SHA-256 integrity check failed')
        schema = json.loads(files('scanoss.inspection').joinpath('data/srac.schema.json').read_text(encoding='utf-8'))
        validator = Draft202012Validator(schema, format_checker=FormatChecker())
        errors = sorted(error.message for error in validator.iter_errors(assertion))
        if errors:
            report['errors'] = errors
            return report
        subject = assertion['subject']
        identity, embedded_version = _identity(subject['purl'])
        version = subject['version']
        if embedded_version is not None and embedded_version != version:
            raise ValueError('Assertion package URL version conflicts with subject.version')
        if version.lower() in ('unknown', 'noassertion', '*'):
            raise ValueError('Assertion requires a concrete version')
        candidates = _components(_read_json(sbom_raw))
        exact, related = [], []
        for location, reference, candidate_version, purls in candidates:
            matches = [_identity(purl) for purl in purls if _identity(purl)[0] == identity]
            if not matches:
                continue
            related.append(location)
            if any(purl_version not in (None, candidate_version) for _, purl_version in matches) \
                    and candidate_version is not None:
                raise ValueError('SBOM package URL version conflicts with component version')
            if any((purl_version or candidate_version) == version for _, purl_version in matches):
                exact.append({'location': location, 'reference': reference,
                              'matchedBy': 'purl-and-version', 'purl': subject['purl'], 'version': version})
        report['matchedComponents'] = sorted(exact, key=lambda item: item['location'])
        if len(exact) > 1:
            report['status'] = 'ambiguous'
        elif assertion['assertion']['status'] in ('superseded', 'withdrawn'):
            report['status'] = 'stale'
        elif exact:
            report['status'] = 'matched'
        else:
            report['status'] = 'stale' if related else 'unmatched'
    except (ValueError, TypeError, UnicodeError) as error:
        report['errors'] = [str(error)]
    return report


def inspect_srac(_parser, args):
    """Execute an offline inspection and fail closed."""
    try:
        inputs = (Path(args.sbom).resolve(), Path(args.assertions).resolve())
        if args.output and Path(args.output).resolve() in inputs:
            raise ValueError('Output must differ from both input files')
        report = correlate(inputs[0].read_bytes(), inputs[1].read_bytes(), args.assertion_sha256)
        rendered = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + '\n'
        if args.output:
            Path(args.output).write_text(rendered, encoding='utf-8')
        else:
            sys.stdout.write(rendered)
    except (OSError, ValueError) as error:
        print(f'ERROR: {error}', file=sys.stderr)
        sys.exit(1)
    sys.exit(0 if report['status'] == 'matched' else 1)
