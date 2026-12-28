# FaceAccess interface design

Step 114 specifies the shared layout for the protected React entries. The navigation map incorporates later changes. The illustrations below remain design examples. [Approved scope](DECISIONS.md#step-114--uiux-design)

## Navigation and screen map

The administrator opens on **Overview**. Keep the active organization and sign-out in the shell. Order the desktop rail and mobile menu the same way. A menu entry provides navigation only. Each API independently enforces live authorization and MFA.

| Group | Workspace | Content and boundaries |
|---|---|---|
| Overview | Authorization statistics | Total, granted and denied counts, dated series, access-point and method breakdown. Label these as decisions. Exclude individual identities from aggregates. |
| Administration | Organization profile, People and Roles | Profile editing requires the protected administrator binding. No platform lifecycle authority. Search and paginate users, edit profiles, review contact verification, assign authorized roles and confirm lifecycle changes. Protect system roles. Show contact presence and verification without revealing destinations. |
| Resources | Facilities and Devices | Navigate locations, zones and access points. Show IANA time zones and inherited inactivity. Devices show assigned points, status and isolated enrollment handoff. Keep device secrets transient. |
| Access | Entitlements → Plans, Subscriptions and Zone permissions | Use authorized selectors. Preserve exact price, validity, timezone and overnight schedule semantics. Summarize independent direct and plan grants. Explicitly confirm suspension, retirement and revocation. |
| Access | Biometrics → Consent and templates | Show authorized status and safe metadata. Confirm removal. Keep images, embeddings and subject authentication outside the administrator workspace. |
| Reports | Access decisions, Gate commands, Gate events and Notifications | Keep each source separate. Filters stay next to results. Show simulated provenance, acknowledgement and completion independently. For notifications, distinguish sent/accepted, delivered, failed and cancelled. |
| Reports | Administrative audit | The audit view uses view_audit_logs, fresh MFA and an independent response allowlist. |
| Simulation | Manual gate console | Expose only when the isolated server configuration enables it. Show the selected point, operation, mandatory reason and explicit confirmation. Explain that commands operate the simulator. |

Receptionists use /operator at the administration origin with separate sign-in and a restricted read-only access report. They cannot use administrative navigation. Keep the three independent audiences on their current separate HTTPS origins. **Subject** offers biometric consent, synthetic enrollment and access-password management. **Notification preferences** offers per-channel verification and opt-in or withdrawal. **Terminal** offers an explicit choice between synthetic face and password. Leave password fallback accessible during biometric failures. The terminal reports an access decision. It does not expose actuation controls.

## Annotated layouts

```text
1440 px desktop
┌ FaceAccess ───────── Organization ───────────── Sign out ┐
│ Overview        │ Entitlements / Zone permissions       │
│ Administration  │ Title and concise help    Add grant   │
│ Resources       │ Search and bounded filters            │
│ Access          │ Results and page control │ Details    │
│   Biometrics    │                           │ Confirm    │
│ Reports         │ Persistent status and recovery action │
└─────────────────┴──────────────────────────────────────┘

390 px mobile
┌ Menu ── FaceAccess ── Org ── Sign out ┐
│ Entitlements / Zone permissions     │
│ Title and help                      │
│ Add grant · Filters                 │
│ Results [labeled scroll region]     │
│ Next page                           │
│ Selected item opens a full-width    │
│ detail view with Return to results  │
└─────────────────────────────────────┘
```

The desktop detail panel shares space with a bounded results list. Mobile places the same fields and actions in a single column. Keep the page within the viewport and allow horizontal scrolling inside a keyboard-focusable region for dense data only. Preserve visible filters and the selected record on explicit return where the server session still permits. At zoom or small widths, let header and form actions wrap without overlap. Use existing colors, type scale and neutral surfaces. Prefer text to badge-only or color-only state cues.

## Reusable components and states

| Component | Interaction and accessibility |
|---|---|
| Shell and menu | Keep one skip link, named navigation and main landmark. Use visible active state plus aria-current. Mobile menu exposes aria-expanded, closes on Escape and returns focus to its trigger. Move focus to the destination heading on deliberate workspace navigation. Preserve the sign-out position and focus cue. |
| List and filters | Provide explicit labels, submit and reset actions. Label each focusable scroll region and use a table caption and scoped headers. Keep selection keyboard reachable. Upon pagination, preserve filters and announce the returned row count without reading every cell. |
| Editor and selectors | Use shared labeled fields and existing authorized search/selection. Attach error text to its field and move focus to the first validation failure. Clear transient contact, password and enrollment inputs after submission or loss of authorization. |
| Confirmation | Title the dialog or focused inline panel after the action. State the exact target and consequence. Put Cancel in the keyboard order, trap focus for a modal and restore the originating focus on close. Keep manual gate reason and simulation label visible through confirmation. |
| Status and recovery | Announce loading politely and mark the results region busy. Empty uses a helpful next action. Denied hides protected results and gives generic guidance. Expired requests fresh sign-in and clears stale protected state. Unavailable allows a deliberate retry of reads. Uncertain mutations require authoritative reload and an explicit new decision. Use a concise alert for errors and text plus a non-color cue for status. |

Verify normal text at 4.5:1 and large text at 3:1, including primary controls and status text. Preserve a distinct focus ring against surrounding surfaces. Check keyboard order from skip link through navigation, filters, list and actions. Test dismissal, error announcements and recovery with the same keyboard path. Respect reduced-motion preferences when transitions are added.

## Baseline review and pending work

The baseline uses one wrapped administrator navigation, shared form controls, labeled report regions and separate audience entries. Step 114 reviews these through the browser at 1440 px and 390 px. The grouped menu, destination-heading focus, consistent detail layout and state refinements above are design specifications. The postponed Step 12 record stays historical. Step 114 supplies its design continuation without creating a second completed step.

The baseline Chrome review found no page-level horizontal overflow in 21 workspace or subview checks at either width. Contrast samples were 15.58:1 for body ink, 6.60:1 for muted text and 6.86:1 for the primary control. The keyboard reached the skip link, showed a visible ring and activated People from the navigation. Focus stayed on the workspace control after activation. Destination-heading focus is therefore an explicit implementation follow-up, together with the grouped mobile menu and systematic dialog focus and error-state checks. Audit has a protected API and requires its own later view. The isolated manual console retained its simulation warning.

## Step 116 architecture review

One Vite build supplies four HTTPS roots. Administration (main.tsx) owns workspace selection, session.ts owns memory tokens, tab coordination and organization scope. Management editors share management.tsx fields, pickers, read cancellation, mutation guards and inline ConfirmAction. Dashboard supplies DataTable, filters and report state. GateConsole remains mounted while hidden so navigation preserves uncertain commands. Subject (subject.tsx), preferences (notification-preferences.tsx) and terminal (password-terminal.tsx) own separate forms and requests. Their superficially similar fetch calls carry different authentication and evidence contracts. Keep them separate and share style.css. No shared credential store, router or additional client is required.

Workspace changes focus the visible report heading, including navigation by keyboard. The shared inline confirmation group returns focus on Cancel or Escape. It has no modal overlay. The original Step 114 observations remain baseline evidence. Administrative audit navigation belongs to Step 119.

### Step 119 navigation

The desktop rail groups management, reporting and simulation. Below 52 rem the Menu button exposes the same navigation with its expanded state. Selecting a workspace closes the menu and focuses the heading. Administrative audit has its own filters, UTC times and cursor paging. Keep audit outcomes separate from authorization, simulated gate activity and notification status. Step 119 supersedes the original focus and audit findings.

### Step 132 responsive review

At narrow widths the header wraps and fields shrink within their panels. Keep wide data inside named keyboard regions. Order Overview, Organization profile and People before Roles. The menu collapses after selection and focus moves to the heading. Use -BrowserStep 132 for automated bounds, status, contrast samples and keyboard checks. Manual assistive-technology review remains open.

## Step 12 recovery — original design disposition

The [archive](roadmap-archive-2026-12-21.md) records only a postponed UI/UX title at 12. No separate deliverable or visual rubric is specified. Use the [Step 133 evidence register](FrontendEvidence.md) for the exact fixtures and commits per interaction and the [user manual](UserManual.md) for current labels. The screen map above corrects historical drift. Earlier audit and navigation observations describe the Step 114 baseline only.

| Original need | Current experience and boundary | Disposition |
|---|---|---|
| FR01–07, FR29–31 | Signed-in organization, administrator People, Roles, profile and resource forms. Capability-limited actions and private contact changes. Visitor records do not imply dashboard rights. | 116–124 and 149 cover selection, delayed responses, denied edits, revisions, focus and authentication. Platform lifecycle remains outside the tenant UI. |
| FR08–14, FR18 | Authorized Entitlements selectors and confirmations. Expiry is derived by the server. | 125–126 cover schedules, restrictions and independent grants. No background expiry screen needed. |
| FR03–04, FR15–19, FR33–34 | Subject consent, synthetic capture and password setup on the subject origin. Terminal reports safe results and explicit fallback. Administrators see metadata only. | 123, 130 and 179. No matching scores, liveness internals or private capture data in public responses. Participant validation remains separate. |
| FR20–24 | Explicit confirmation in the simulation-only console. Authorization, acknowledgement and movement are distinct. | 131 covers duplicate and uncertain commands. Local closing, obstruction and emergency release remain controller tasks. |
| FR25–28, FR30–31 | Overview chart and table, separate access, gate and audit filters. Operator history is read-only and narrower. | 119–120, 127–128. No audit access from access history alone. |
| FR32 and FR32.1–6 | Separate subject preferences and protected administration history. Distinguish channel consent, queued, accepted and failed states. | 112, 129. Provider authorization, queue execution and retention have no direct user control. |
| NFR01–12 | NFR03–07 and 09–10 govern privacy, errors, reflow, safety and tenant context across all roots. Performance, accuracy, capacity, maintainability, hardware compatibility and provider security require separate subsystem evidence. | 132–133, 147–150 and scripted 158 support the UI review only. No production, device or attended usability claim. |

Across these rows keep pending reads separate from empty results. On denied or expired access clear protected views, sign in again when appropriate and never widen privileges. Show unavailable reads with explicit recovery. Reconcile uncertain writes against current state or history before any new submission. Reuse 69/122, 120, 131 and 147 for these representative cases. Exhaustive screen/state combinations, actual toolbar zoom, screen readers and independent user observation remain unverified.

**Recommendation.** Accept 12 separately for recovering traceability, correcting the map and closing the Escape/focus defect in the collapsed navigation. Retain Step 114 as the original layout and component evidence. No new screen requirement was found. Management must decide historical closure independently of the outstanding manual checks.
