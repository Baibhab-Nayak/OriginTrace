# Security Policy

## Supported Versions

Security updates are provided for the current release series:

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in OriginTrace, please report it responsibly rather than opening a public issue.

Send a description of the issue and steps to reproduce it via:

- **GitHub Private Vulnerability Reporting**: [https://github.com/Baibhab-Nayak/OriginTrace/security/advisories/new](https://github.com/Baibhab-Nayak/OriginTrace/security/advisories/new)
- **Email**: `thebaibhab@gmail.com`

Please allow time for investigation and remediation before disclosing the issue publicly.

## Security Model Notes

- **Cryptographic primitives**: OriginTrace uses Ed25519 signatures and SHA-256 hashes via the Python `cryptography` library and standard library `hashlib`.
- **Key management**: Private signing keys must never be committed to version control, logged, or exposed in API responses.
- **Privacy**: GPS EXIF tags and binary MakerNote blobs are stripped during metadata extraction and are not stored in provenance records.
- **What verification means**: A passing verification confirms byte-for-byte identity with a registered file and a valid Ed25519 signature; it does not evaluate whether an image's visual content is authentic or truthful.
