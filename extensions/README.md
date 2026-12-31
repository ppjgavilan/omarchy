# FIDO2 sign-in for a shared Omarchy computer

**One key, one PIN and a touch to get from power-on to your own desktop.** This experimental extension connects two decisions that usually happen separately. Can this key unlock the encrypted disk? Which local account should start a session?

## Why this exists

Imagine Alice and Bob share an encrypted laptop. Alice administers it. Bob has a standard account. Both have a security key enrolled for the same disk. Unlocking the disk gives Linux access to the operating system, but it does not select Alice or Bob. A fixed automatic login always opens the same account. A separate login screen asks the person who just unlocked the disk to authenticate again.

KeyBoot uses the enrollment that actually unlocked the disk to identify the intended account. A successful check lets the login service start that account’s session without asking for the PIN again. Linux still determines what the signed-in user can do.

## What happens at power-on

Connect one registered key and start the computer. Check the name on the boot screen, enter the key’s PIN and touch the key when prompted. If the name is wrong, cancel before entering the PIN and have the enrollment mapping checked.

```mermaid
flowchart TD
  A["Alice connects her key"] --> K["KeyBoot displays the mapped account"]
  B["Bob connects his key"] --> K
  K --> P["Enter PIN and touch the key"]
  P --> D["Matching enrollment unlocks the shared disk"]
  D --> H{"Which account passes the login check?"}
  H -->|Alice| U["Alice’s desktop"]
  H -->|Bob| V["Bob’s desktop"]
  H -->|Neither| L["KeyLogin asks for sign-in"]
  R["F2 at boot and disk passphrase"] -->|Disk unlocked| L
```

The example shows two people. A person can have more than one mapped enrollment. Only one key should be connected during startup.

| When | What you see |
|---|---|
| Start with a recognized key | KeyBoot shows the mapped account. A successful unlock and login check take you directly to that desktop. |
| Start without a usable key | Press **F2** at KeyBoot and enter the disk recovery passphrase. Then sign in separately at KeyLogin. |
| Sign out or switch users after logout | KeyLogin appears. Press **F2** to cycle through accounts before signing in with a registered key or the account password. |
| The disk opens but the login check fails | KeyLogin offers a fresh sign-in. Unlocking the disk alone never selects a desktop through this handoff. |

## Choose the components

- **[KeyLogin](keylogin/)** adds graphical sign-in for existing local accounts. Use it alone to keep your current disk unlock process. It also handles sign-in after logout and recovery.
- **[KeyBoot](keyboot/)** adds the early boot prompt and one-time handoff. It requires the matching portable KeyLogin installation and a separate mapping of disk enrollments to accounts.

**Who should share a disk?** Only people you trust with its full contents. Linux account permissions apply while the operating system is running. Anyone who can independently unlock the shared disk can access it offline. This extension does not provide per-user disk encryption, grant administrator privileges, or manage screen locking after login.

[Explore the architecture](../docs/fido2-authentication.md#architecture) · [Check prerequisites](../docs/fido2-authentication.md#platform) · [Review recovery and maintenance](../docs/fido2-authentication.md#recovery-and-maintenance)

## Try the offline checks

This branch is an experimental source preview. Checking it out does not install either component. Use a disposable machine for integration tests.

Run the following from the repository root as an ordinary user with Python 3.11 or later and a C compiler.

```bash
python3 -B extensions/keylogin/test_local.py
python3 -I extensions/keyboot/portable_test.py
python3 -I extensions/keyboot/check.py
```

On Linux the second command also builds the C bridge against the system libraries. The third command loads a hidden Quickshell controller on an Omarchy desktop. These tests do not activate the installed bootloader or PAM stack.

Do not deploy over an existing installation. The portable preview has separate paths, no automated migration and no completed Linux cold-boot validation. No keys, enrollment files, local policies, EFI images or backups belong in this repository.
