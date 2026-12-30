# Offline Package Mirror Placeholder

Slice 11 does not implement RPM/DEB mirroring. Production installation must not assume online package repositories on the target.

Future bundle work must define:

- Supported Linux distributions and versions.
- RPM and/or DEB package lists.
- Package checksum and signature verification.
- Internal mirror layout for fully air-gapped targets.
