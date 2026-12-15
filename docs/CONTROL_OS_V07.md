# TelegramGuard Control OS 0.7 — recovery candidate

Existing firewall, SSH trust, approval broker, audit and service screens are preserved.
The new emergency center and command panel operate independently of SSH, provided
the OS, Telegram connection, bot and local helper are alive.

## Screens
/start → Аварийный центр: host, available RAM/disk, load, 2FA/broker/firewall,
SSH configuration and service state, memory, disk/inodes, top process names,
failed units, listening ports and SSH event counters.
Восстановить SSH validates sshd configuration before queuing a systemd restart.
It never disables authentication or rewrites firewall rules.

/commands or /cmd opens the command palette. Supported text:
uptime, free -h, df -h /, ps, top, ss -lntu, who, systemctl --failed,
systemctl status ssh, sshd -t, journalctl -u ssh (summary),
systemctl restart ssh, systemctl status/start/restart NAME.service, reboot.
These map to typed operations rather than running the supplied text.
Service names must already be approved in local MANAGED_SERVICES.
For custom operations, a local administrator may provision a narrowly scoped
systemd oneshot service and approve its name; do not allow arbitrary user input.
No arbitrary shell, filesystem editor, Docker socket, or credentials in Telegram.

## Power
Reboot defaults OFF; set ALLOW_HOST_REBOOT=yes in the existing root-owned
/etc/telegram-guard/helper.env only after validating provider-console access.
Restart only the helper through a working console to load the setting.
The bot requires a private authorized admin chat and one-use confirmation
(expiry 90 seconds). A fixed systemd timer schedules normal reboot after
30 seconds. Cancellation is available before the timer fires. A queued
request is not a guarantee of successful restart. Verify host status afterward.

## Safe upgrade
This is a candidate branch, not an installed release. Require green CI and
manual integration on a disposable Ubuntu system with systemd. Test real
Telegram callbacks, sshd syntax validation, systemd timer scheduling and
cancellation, and startup after reboot. Keep a working SSH session plus
provider VNC/KVM console. Back up existing configuration and state locally;
never copy credentials into Git or Telegram. Do not overwrite live env files.
Do not install while SSH is your only failing access path.

No new runtime dependencies. No changes to PAM, nftables policy, capabilities,
or the existing systemd sandbox. If the helper is unavailable the bot should
display a recovery-console instruction rather than claim control is working.
