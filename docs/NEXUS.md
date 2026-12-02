# SecureVault Nexus: personal security center

Start with securevault-nexus or python nexus_desktop.py. One dashboard
links six practical workflows. Vault, Ready and investigation run in separate
local processes using a fixed workspace allowlist, no user-provided command
arguments. They retain their existing explicit file-selection and security
boundaries; closing Nexus does not close or lock a child. Open children
separately and close them when finished.

Device review is opt-in. On Windows a fixed local PowerShell query reads
the ActiveStore firewall profiles, and the existing inactivity-lock policy
reader checks one documented setting. No elevation, remote queries or policy
changes. Failure or unsupported platforms are not verified. A configuration
is not proof of effective network protection. Other device checks are manual.

Scam review parses pasted HTTP(S) URL structure locally without resolving,
visiting, fetching or retaining it. No raw URL in results; clear input after
inspection. Structural indicators are incomplete and absence is not safety.
The warning-sign checklist uses user choices, never message text. No phishing
detection accuracy claim. Privacy/family page is session-only manual guidance,
not permission enumeration, monitoring, parental controls or a security score.

References:
- https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallprofile
- https://consumer.ftc.gov/articles/how-recognize-avoid-phishing-scams
- https://support.microsoft.com/en-us/windows/privacy/windows-privacy-settings-that-apps-use

Unsigned experimental preview. Independent human testing, comprehensive
device support, browser integration, independent audit and trusted signing
are outstanding. Existing ML experiments remain research-only.

The Action plan tab combines current-session observations into a prioritized
set of next steps. Export is explicit, new-file-only, and omits URLs and
individual policy values. The plan may still imply that a review is needed;
share it only intentionally. There is no security score or stored history.
Windows policy queries run off the GUI thread and distinguish NotConfigured
from disabled. The Windows executable path is derived from the system API,
and frozen child processes use an independent PyInstaller environment.
