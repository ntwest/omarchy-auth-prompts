---
kind: plan
status: draft
last_verified: 2026-09-16
---

# M2/M3: FIDO2 setup and key manager

Status: **stub.** Nothing built.

## Gaps in Omarchy 4.0.4 (checked in the source)

1. `omarchy-setup-security-fido2` registers a key only when `/etc/fido2/fido2` does not exist; on a
   second run it prints "FIDO2 device already registered." There is no way to add a key.
2. It calls `pamu2fcfg`, which always registers the first device libfido2 lists (see
   [pam-u2f.md](pam-u2f.md)). With two keys plugged in it silently picks one, possibly an
   already-registered key.
3. `omarchy-remove-security-fido2` removes the PAM lines, all of `/etc/fido2`, and the packages.
   One lost key cannot be removed on its own.
4. The authfile (`user:cred:cred…`) has no names. The only way to tell entries apart is to ask each
   physical key, and a lost key cannot be asked.
5. File order decides which key is asked (and blinks) first, and nothing shows it.
6. The polkit stack it writes when `/etc/pam.d/polkit-1` is missing drops `system-auth`
   (faillock among it).

## Shape

Setup > Security > Fido2 becomes a menu in the terminal, in the style of Omarchy's other setup
scripts.

- **List**: name, position, PIN or not, plugged in now. "Plugged in" is a silent assertion per
  device (`fido2-assert -G -t up=false`): no touch, any vendor.
- **Add**: exactly one FIDO device plugged in (`fido2-token -L`) until `pamu2fcfg` can take a device;
  ask for a name; after registering, confirm the credential is on that device and not a duplicate;
  append with Omarchy's staged write (root-owned, mode 644).
- **Remove**: by name, so a lost key can go. Refuse to remove the last key in a two-factor setup.
- **Order**: move the key that is usually plugged in to the front.
- **Test**: a real touch (and PIN) per key.
- **Setup**: 1, 1b, 2a or 2b from [README.md](README.md). Two-factor requires 2+ registered keys that
  passed the test, and the password path is removed only after that.
- **PIN policy**: for all keys (`pinverification=1` on the PAM line) or per key (`pamu2fcfg -N` adds
  `+pin` to the credential). Warn when keys have different PINs: a second PIN prompt is for the
  other key.
- **polkit-1**: add the key line on top of Arch's stock stack (`include system-auth`) instead of a
  bare one.

## Names

A root-owned sidecar, for example `/etc/fido2/labels`, keyed by a hash of each credential's key
handle. The authfile stays in the format pam-u2f reads.

## Delivery

Tower repo first, then a PR to `omarchy-setup-security-fido2` and `omarchy-remove-security-fido2`.
Registration needs root, so this cannot be a shell plugin.

## Open

- [ ] Where names live, and whether Omarchy wants a sidecar at all.
- [ ] Menu tool: `gum`, as Omarchy's other interactive scripts use (check).
- [ ] How far to go before pamu2fcfg has `--device`: "one key plugged in" versus writing the
      credential line with `fido2-cred` ourselves (format must match pam-u2f's native format exactly).
- [ ] Lock screen and TTY login: out of scope for Omarchy's FIDO2 today; decide whether the setups
      cover them.
