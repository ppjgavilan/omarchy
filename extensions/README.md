# Optional FIDO2 login for Omarchy

Experimental source preview. Applying this patch adds source and documentation only. No installation runs during an Omarchy update or fresh install.

- [KeyLogin](keylogin/) provides a local graphical login using greetd, PAM and Quickshell. It can run independently.
- [KeyBoot](keyboot/) unlocks a LUKS2 root volume and passes a single-use login to KeyLogin. It requires the matching portable KeyLogin installation.
- [Configuration and validation](../docs/fido2-authentication.md) covers prerequisites, recovery and release tests.

Run the following from the repository root as an ordinary user with Python 3.11 or later and a C compiler.

```bash
python3 -B extensions/keylogin/test_local.py
python3 -I extensions/keyboot/portable_test.py
python3 -I extensions/keyboot/check.py
```

On Linux the second command also builds the C bridge against the system libraries. The third command loads a hidden Quickshell controller on an Omarchy desktop. These tests do not activate the installed bootloader or PAM stack.

Do not deploy over an existing installation. The portable preview has separate paths, no automated migration and no completed Linux cold-boot validation. No keys, enrollment files, local policies, EFI images or backups belong in this repository.
