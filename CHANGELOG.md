# Changelog

## v0.1.0

Initial experimental release of zkeyring for Zephyr and MCUboot.

### Firmware signing and encryption

- Sign MCUboot `.bin` images during a Zephyr Sysbuild build or in a separate
  signing job.
- Use ECDSA P-256, RSA-PSS 2048 or 3072, or Ed25519 with compatible backends.
- Encrypt secondary-slot updates with ECIES P-256 and AES-128. An encrypted
  profile pins the recipient public key. Sysbuild produces a signed factory
  image and a signed, encrypted update.

### Key management

- Configure signing backends in `zkeyring.yaml` and pin the signing public key
  by its SHA-256 fingerprint.
- Use the OS keyring, SOPS, environment variables, GitLab secrets, Vault KV,
  Vault Transit, OpenBao, Infisical KMS or PKCS#11.
- Use `west zkeyring` or the standalone `zkeyring` CLI for signing, public key
  export, fingerprinting and sessions with compatible backends.

### Validation and compatibility

- Includes a signed firmware sample and QEMU tests for booting signed firmware
  and installing encrypted updates.
- The development workspace uses the Zephyr revision pinned in
  [`west-dev.yml`](west-dev.yml). Weekly CI checks Zephyr 3.7 LTS and Zephyr
  `main`.
- Zephyr 3.7.2 is currently incompatible. Its bundled MCUboot `imgtool` lacks
  the `--sha` option and `keyinfo` command used by zkeyring.
- The [security policy](SECURITY.md) describes coordinated disclosure and the
  threat model. The [contribution guide](CONTRIBUTING.md) lists the project checks.
