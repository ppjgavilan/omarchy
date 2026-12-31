# FIDO2 authentication on Omarchy

This optional preview is for review and testing on a disposable Omarchy system. The source does not install itself, create users, change privileges, enroll keys or modify a LUKS header. Keep an independent recovery medium, a tested disk passphrase and an encrypted offline header backup. Verify console access before changing login settings.

## Platform

Use Python 3.11 or later, the Omarchy graphical splash sources in /usr/share/omarchy/default/splash, Quickshell, Hyprland, systemd, greetd with its standard omarchy-login service on VT1, PAM and pam-u2f. The scripts validate the expected launcher and PAM layout and stop on incompatible changes.

KeyBoot also needs Limine with a numbered default and BLAKE2b-verified UKI under /boot/EFI/Linux, a mounted /boot, mkinitcpio with BusyBox ash and the Omarchy splash and encrypt hooks, pacman, a C compiler, libcryptsetup, the systemd FIDO2 token plugin, libfido2 and its tools, OpenSSL and json-c with development headers. The loader must match packaged Limine. Signed-image deployment is outside this preview. Do not disable Secure Boot to try it.

The supported root layout has one direct LUKS2 mapping. The menu and UKI must identify the same root mapper and backing device using cryptdevice and root arguments. Accepted selectors include the LUKS UUID, GPT PARTUUID, their corresponding /dev/disk links and the exact live backing device path. KeyBoot checks the partition identity against the running system before building an image. Stacked LVM, RAID, detached headers, systemd-only initramfs unlock and other bootloaders require separate integration. Match the kernel by UKI contents. Keep only one matching installed kernel package. A supported security key must allow credential discovery without a PIN, report retry counts and support systemd FIDO2 enrollment with PIN and touch.

## KeyLogin

Use existing normal local accounts and a root-controlled /etc/fido2/fido2 mapping with distinct PAM key registrations. Registration for PAM is independent of disk enrollment. Use /etc/keylogin.toml, owned by root and readable by the desktop user for the initial check. Copy the example from extensions/keylogin only on a fresh test system. Never overwrite an existing policy.

- Put at least one account in admin and any additional accounts in user. List each account once. The first admin is initially highlighted. No group memberships change.
- Administrators use PIN and touch for key authentication. Standard accounts use the user_pin setting. The default is true. Setting it to false requests touch only for standard accounts at KeyLogin. This never changes the disk PIN requirement.
- The underlying Omarchy password path remains available to roster accounts. This preview does not enforce key-only authentication across the operating system. Test the password path with the key removed.
- The timeout is configurable from 15 to 120 seconds. F2 cycles accounts before sign-in. Enter submits and Esc cancels an active attempt.

From extensions/keylogin run `python3 -I keylogin.py check` as a desktop user. If it passes, review the generated policy and source before running `sudo /usr/bin/python3 -I keylogin.py install` from a trusted copy on a test system. Save work and reboot. Check `python3 -I keylogin.py status`. Test sign-in, cancellation, logout and the password fallback before evaluating KeyBoot. The installer snapshots the policy into /etc/keylogin-portable. Changing the template alone does not update the installed roster.

## KeyBoot

Use existing FIDO2 LUKS2 enrollments with PIN, user presence and no built-in user verification requirement. Use a separate verified passphrase slot for recovery. A slot without an associated token is only a candidate. Verify your recovery passphrase independently before proceeding.

1. From extensions/keyboot run `sudo /usr/bin/python3 -I keyboot.py inventory`. Keep the output private. It lists token IDs, slots and credential fingerprints without requesting a PIN. Sudo may authenticate separately.
2. Establish the owner of each credential from trusted enrollment records. A fingerprint identifies an enrollment and cannot establish who owns the physical device. If uncertain, stop. A mistaken binding could sign someone into another account.
3. Create /etc/keyboot.toml from keyboot.example.toml with root ownership and mode 0600. Set recovery_slot to the verified integer. In the accounts table associate each quoted fingerprint with its quoted KeyLogin username. Map only authorized credentials. Connect one key at a time. Multiple matching enrollments on the same device are rejected. At PIN submission the bridge checks the account and token number again. A different enrollment requires a fresh scan even when it belongs to the same account. The initramfs contains account names and credential fingerprints, which can be visible on the boot partition.
4. Run `sudo /usr/bin/python3 -I keyboot.py test`. This builds a temporary image and tests the private PAM handoff. No enrollment or menu installation occurs. Stop on any failure.
5. On a disposable test machine only, run `sudo /usr/bin/python3 -I keyboot.py install` from a trusted copy. It makes KeyBoot the default and places the original Omarchy entry immediately afterwards. Verify the fallback entry before rebooting.
6. Boot with a mapped key. Check the displayed account, enter the key PIN and touch the key. Run `sudo /usr/bin/python3 -I /var/lib/keyboot-portable/keyboot.py status`. Confirm that the desktop opened for the correct account with one PIN. The boot claim expires after 30 seconds and is consumed on first use, including a rejected claim.
7. Test removing the key, an unmapped key, two connected keys, cancellation and separate recovery. Use simulated failures for retry tests. Never deliberately exhaust a hardware PIN counter. The boot interface permits at most three submissions and reserves the final reported hardware retry.

## Recovery and maintenance

F2 at KeyBoot opens disk recovery. Enter the disk passphrase only at that prompt. A separate KeyLogin sign-in follows. F2 at KeyLogin changes the selected account. If the graphical boot path fails, select the original Omarchy entry in Limine. Keep recovery instructions accessible off the machine.

Use the installed /var/lib/keyboot-portable/keyboot.py with sudo and isolated Python for status, refresh, enable-updates, disable-updates and uninstall. Enable updates only after verifying the selected image and recovery on the test machine. Inspect `journalctl -u keyboot-refresh.service -b` after package transactions. Check selection and the successful handoff again after reboot. The A/B images protect the previous build during refresh. They do not implement automatic rollback. Account, volume and enrollment changes invalidate the binding and require a reviewed rebuild. Do not edit receipts or bypass mismatch checks.

Remove KeyBoot first with the installed uninstall command. Verify a stock boot. To remove the KeyLogin override, use `sudo /usr/bin/python3 -I keylogin.py rollback` from the KeyLogin source directory. Verify the original greetd configuration first because rollback can restore automatic login. The command retains /etc/keylogin-portable. Do not remove the fallback or the disk recovery enrollment.

## Security boundary and remaining tests

Every authorized disk key can unlock the whole shared volume. An offline user with disk access can read other users' files outside the running OS. A single-use login does not prevent offline access or protect an unsigned boot chain against physical tampering. Give disk access only to people trusted with the full volume.

Before release, verify the Linux bridge build, Quickshell display, per-account cold boots with separate physical keys, removal and replacement during a prompt, password recovery, a failed claim, logout, disabled accounts, package-driven kernel updates, both EFI slots and uninstall on a disposable system. Results from older machine-specific builds do not validate this preview.
