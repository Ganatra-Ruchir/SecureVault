# SecureVault Ready

A separate nontechnical offline digital safety guide. Four situations:
preparation, missing phone, suspected account takeover, computer failure.
Each has six inspectable actions with session-only checkmarks and next-step
guidance. No account names, passwords, codes, device identifiers, contact
details, background checks, device controls or external requests. Export
a generic blank action plan to keep separately; progress is never exported.
Run securevault-ready or python readiness_desktop.py. The Windows bundle is
an unsigned preview; no production trust claim.

Guidance was adapted from FTC consumer phone safety and account recovery
articles and official Android lost-device support (references embedded in
the plan). Device/provider-specific details must be checked with official
support. General computer-failure precautions are project guidance, not a
claim that FTC phone guidance covers every recovery situation. No automatic
erase or recovery. A complete checklist is not a security score. Independent
human usability testing and professional review are still outstanding.

## Measured local checks

Choose Verify a safety step. Create a new harmless random practice file,
back it up through the user's own provider, restore a separate copy and
select it for byte comparison. The session retains only the challenge digest
and original file identity/path to reject the original or hardlink aliases.
It does not retain personal files or prove backup origin, coverage, or actual
provider recovery. No automatic delete or overwrite. Keep the window open.
The second check reads one documented local Windows inactivity-lock policy
without elevation or writes. Missing, unsupported and zero values are not
proof that other locking methods are disabled. Configured is not tested
behavior. Reference: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/interactive-logon-machine-inactivity-limit
Account recovery and MFA remain manual; the app does not access accounts.
Neither check marks a checklist step complete automatically.
