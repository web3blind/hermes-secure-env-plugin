# Changelog

## 0.8.8

### Added

- Explicit protected signup password confirmation through `secure_login_fill(mode="confirmation")`, requiring a narrow selector and exactly one eligible password-confirmation input. Ordinary login and new-password exclusion remain unchanged.
- Protected encrypted recovery-seed backup through `secure_seed_backup`, with exact parent/page/node retention, a one-use HTTPS consent/password form, encrypted download and profile-local artifact, and a self-contained offline restore helper.
- Synthetic coverage for confirmation-purpose refusal, seed encryption/authentication and offline restore, session/owner/origin binding, node replacement, cancellation/revocation and restore races.

### Packaging and documentation

- Ship both installed local extensions together in the stable package. Root and runtime manifests list the seed tool.
- Include the offline restore HTML and seed-backup guide in the wheel and source distribution.
- Document bearer-link export authority, strong independent backup passwords, off-server retention, unknown outcomes and unsupported wallet layouts. No live wallet, signing or financial operation is part of installation or testing.

### Compatibility and verification limits

- Python 3.11+ and Linux/POSIX remain required. The declared minimum Hermes version is unchanged; public captured-CDP and trusted synchronous dispatch guards remain necessary.
- Release validation uses isolated synthetic profiles, HTTPS pages, Chromium and native registration/unload. It does not establish physical-device screen-reader acceptance, compatibility with every wallet DOM, off-server human retention, or protection from a compromised runtime account.

## 0.8.7

- Align retained login, OTP and payment destination policy with native Hermes Browser Vault while preserving exact-parent, profile/owner/session and captured-dispatch boundaries.
