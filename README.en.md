# CA-Optimizer v1.0.4

**Conditional Access Optimization Toolkit for Microsoft Entra ID**

![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207.x-5391FE?logo=powershell&logoColor=white)
![Graph](https://img.shields.io/badge/Microsoft%20Graph-v1.0-0E8C8C)
![Version](https://img.shields.io/badge/version-1.0.4-0E2A47)

Conditional Access (CA) policies pile up over the years: copies of copies, per-user exceptions, the same control split by department, child-group policies hidden under a parent-group policy. When a new admin inherits the tenant, nobody can tell which policies are actually needed.

**CA-Optimizer** is a single PowerShell menu launcher that reads every CA policy through Microsoft Graph, finds duplicate and overlapping settings (including the ones hidden by **nested groups**), analyses any user / group / device, and proposes a **smaller, verified policy set** — without changing a single sign-in.

<img width="1920" height="1160" alt="CA-Optimizer_v1 0 4_overview_en" src="https://github.com/user-attachments/assets/9033ab1d-114b-4408-8107-12541334da08" />

---

## Key features

| # | Feature | Output |
|---|---|---|
| **Request 1** | Tenant-wide duplicate / overlap analysis | HTML |
| **Request 2** | Analysis for specific users, groups, devices (any Entra object) and **user × device sign-in simulation** | HTML |
| **Request 3** | Optimal policy proposal combining 1 + 2, with a Before/After cross-check for every target | HTML + JSON |
| Demo | Creates sample users, nested groups and 10 duplicate CA policies, then runs the full analysis | 3 HTML reports |
| Cleanup | Removes everything the script created, in dependency order, and verifies it | Console summary |

### What the duplicate analysis finds (menu 4)

| Finding | Meaning |
|---|---|
| Exact duplicate | Same conditions, same controls |
| Redundant (inclusion) | Policy A is fully covered by policy B — evaluated with **transitive (nested) group membership** |
| Grant merge | Same targets and apps, different controls that can live in one policy |
| Scope merge | Same controls and apps, different users/groups that can be combined |
| App merge | Same targets and controls, different cloud apps |
| Block shadow | A policy that never matters because a block policy already covers it |
| Partial overlap | The same control repeated on overlapping users and resources |
| Hygiene | Missing break-glass exclusion, references to deleted objects, disabled / Report-only policies |
| **Zero Trust baseline (9 checks)** | Legacy auth block, admin-role MFA, all-users MFA, Azure management MFA, guest MFA, sign-in risk, user risk, compliant / hybrid-joined device, device code flow block |

**v1.0.4 — scope-aware baseline:** a check is **Met** only when an **On** policy covers the required scope (for example *All users*, break-glass exclusions allowed). A policy that targets only some groups, or is only Report-only, is shown as **Partial**, with the reason.

### Target analysis input (menu 5)

Separate several targets with `,` or `;`, or give a CSV/TXT file path.

| Input | Example |
|---|---|
| User UPN | `user01@contoso.com` |
| Group (display name) | `group:Sales Team` |
| Device (display name) | `device:LAPTOP-001` |
| ObjectId / deviceId | `00000000-0000-0000-0000-000000000000` (type detected automatically) |
| Simulated device | `simdevice:displayName=KIOSK-01&operatingSystem=Windows&trustType=AzureAD&isCompliant=false` |
| **User × device (v1.0.4)** | `user01@contoso.com \| device:LAPTOP-001` |
| File | `C:\temp\targets.csv` (column `Identity`, `Id` or `UserPrincipalName`) or `.txt` (one per line) |

Example — three targets in one run:

```text
user01@contoso.com, group:Sales Team, user01@contoso.com | device:LAPTOP-001
```

> A device analysed on its own does not evaluate user conditions, so it may count more policies than a real sign-in would. Use the `user | device` form to evaluate both together (AND), as Entra does at sign-in.

---

## Menu

```text
 [Prepare]
   0   Local PowerShell pre-check (version / module / policy / network)
   1   Connect to Microsoft Graph - read-only (analysis)
   2   Connect to Microsoft Graph - write (demo / deploy / cleanup)
   3   Back up current CA policies (JSON snapshot)
 [Analyse / Optimise]
   4   [Request 1] Tenant-wide duplicate / overlap analysis  -> HTML
   5   [Request 2] User / group / device (Entra object) analysis -> HTML
   6   [Request 3] Optimal CA policy proposal (1 + 2)        -> HTML + JSON
   7   Deploy the proposal as Report-only (optional)
 [Demo / Cleanup / Other]
   D   Customer demo menu
   C   Cleanup menu
   S   Show state / where to check results in the portal
   Q   Quit
```

**Demo menu (D):** 1 create 4 users / 3 nested groups · 2 create 10 duplicate CA policies (Report-only) · 3 run the 3 analyses · 4 one-click end-to-end · 5 presenter script with expected results.

**Cleanup menu (C):** 1 demo objects (CA → groups → users → permanent delete from recycle bin → verify) · 2 deployed proposal policies · 3 local files · 4 everything (1 + 2 + disconnect + installed module + 3).

---

## Requirements

| Item | Requirement |
|---|---|
| PowerShell | Windows PowerShell **5.1** or PowerShell **7.x** (Windows, macOS, Linux) |
| Module | `Microsoft.Graph.Authentication` v2.x only (menu 0 offers to install it for CurrentUser) |
| License | Microsoft Entra ID P1 or higher |
| Graph scopes — analysis | `Policy.Read.All`, `Directory.Read.All`, `Application.Read.All` |
| Graph scopes — demo / deploy / cleanup | the above + `Policy.ReadWrite.ConditionalAccess`, `User.ReadWrite.All`, `Group.ReadWrite.All` |
| Entra role — analysis | Global Reader or Security Reader |
| Entra role — demo | Conditional Access Administrator + User Administrator + Groups Administrator (or Global Administrator) |

## Quick start

```powershell
# 1. Download CA-Optimizer_v1.0.4.ps1 (keep it saved as UTF-8 with BOM)
Unblock-File .\CA-Optimizer_v1.0.4.ps1

# 2. Allow scripts for this session only
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

# 3. Run
.\CA-Optimizer_v1.0.4.ps1
# Options
.\CA-Optimizer_v1.0.4.ps1 -WorkRoot D:\CAOPT -Prefix CAOPT -NoAutoOpen
```

| Parameter | Default | Purpose |
|---|---|---|
| `-WorkRoot` | `$HOME\CAOptimizer` | Folder for state, reports, snapshots and log |
| `-Prefix` | `CAOPT` | Name prefix of every object the script creates (cleanup search key) |
| `-NoAutoOpen` | off | Do not open HTML reports automatically |

### Recommended order

| Scenario | Menu order |
|---|---|
| Analyse a customer tenant | `0 → 1 → 3 → 4 → 5 → 6` (read-only, nothing is changed) |
| Customer demo | `0 → 2 → D→5 → D→4 → S → C→1` |
| Validate the proposal | `6 → 7` → review in the portal (Report-only, What If, sign-in logs) → `C→2` |

---

## State management

`state.json` in the work folder records the completion time of each step, the connected tenant, the ID of every object the script created and the path of every report. You can close the script and continue later; the menu shows `[done yyyy-MM-dd HH:mm]` next to finished steps. Cleanup deletes only objects that appear **both** in the state record **and** in a prefix search (`CAOPT-…`).

## Safety by design

- **Analysis is read-only** and uses least-privilege scopes.
- Demo and proposal policies are always created as **Report-only** (`enabledForReportingButNotEnforced`), so they never block or prompt a user.
- Demo users are created **disabled** (`accountEnabled = false`).
- Every destructive action requires typing **`YES`** in capitals.
- Run menu **3** (snapshot) before any change — it is your rollback source.
- Reports are a static analysis of the current configuration. Always validate a proposal with Report-only mode, the What If tool and sign-in logs before turning it **On**.

## Output files

```text
$HOME\CAOptimizer\
├─ Reports\     CA_DuplicateAnalysis_*.html, CA_TargetAnalysis_*.html,
│               CA_OptimizationProposal_*.html / .json
├─ Snapshots\   per-policy JSON, full JSON, named locations, auth strengths
├─ CAOptimizer.log
└─ state.json
```

## Where to check results in the portal

Microsoft Entra admin center (entra.microsoft.com):

- **Conditional Access > Policies** — search `CAOPT`, state *Report-only*
- **Users > All users / Groups > All groups** — search `CAOPT-Demo`
- **Users > Deleted users / Groups > Deleted groups** — confirm cleanup
- **Monitoring & health > Sign-in logs > Report-only** tab, and **Audit logs**

## Demo result (lab)

| Item | Result |
|---|---|
| Policies analysed | 10 demo policies (Report-only) |
| Findings | 1 exact duplicate, 6 redundant, 3 merge candidates |
| Proposal | **10 → 5 policies (−50%)**: 6 removed / replaced, 1 new merged policy |
| Cross-check | All 5 targets (user, 2 groups, simulated kiosk, user × kiosk) keep the same controls |

## Version history

| Version | Changes |
|---|---|
| 1.0.1 | Choice of sign-in method |
| 1.0.2 | Built-in device code sign-in and automatic token refresh |
| 1.0.3 | Precise exclusion evaluation, review candidates |
| **1.0.4** | ① Scope-aware Zero Trust baseline (Met / Partial / Not met) · ② `user \| device` combined sign-in simulation in menu 5 |

## Notes

- Keep the file encoded as **UTF-8 with BOM**; otherwise Korean text breaks in Windows PowerShell 5.1.
- Membership is evaluated as it is now (active roles; PIM-eligible roles are not included).
- Not an official Microsoft product. Provided as-is, without warranty. Test in a non-production tenant first.

## License

MIT — see `LICENSE`.
