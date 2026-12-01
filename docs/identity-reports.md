# Native identity report API

An authorized hardware-passkey session reads `/api/auth/reports` for the named
reports, then `/api/auth/reports/<name>` for JSON. Names are `mfa-enrollment`,
`terminated-people`, `administrators`, `dormant-accounts`,
`joiner-leaver-timeliness` and `connector-health`. Add `format=csv` or
`export=1` for a downloaded CSV or JSON export. Reading requires `audit.view`;
exporting separately requires `audit.export` and the session's fresh local
email confirmation. Every export is recorded under `reports.export` with its
report, capture time, filters and row count. A view-only role cannot export.
These are human administration APIs, not additional admin service scopes.

Reports remain within the current employer's isolated namespace and the
reader's published people/group/app resources. Filters are `group`,
`workerType` (`employee`, `contractor`, `service`) and `department`.
`dormantDays` is an integer from 1 to 3650 (default 90). Duplicate/unknown
filters are refused. Connector health is app-scoped and refuses person
filters. Resource sets in the administrators report omit identifiers outside
the reader's scope; absence of an omitted identifier grants no authority.

## Leaver timeliness

Download the report from a passkey session with export permission and a
fresh email confirmation.

```text
/api/auth/reports/joiner-leaver-timeliness?from=2027-01-01&to=2027-01-31&format=csv
```

The optional `from` and `to` dates are inclusive UTC calendar dates. Either
may be omitted to leave that side of the period open. The period selects
termination events. Verification after the end date still counts if Auth
recorded it by the export's capture time. Rehired people keep their earlier
termination rows. Group, worker type and department filters use the current
directory.

The CSV contains one `leaver` row per termination and a trailing `summary`
row, even when the period is empty. The summary gives the selected period,
total leavers, counts verified within one hour and 24 hours, and percentages
on a 0–100 scale. The percentages use every selected leaver as the denominator,
including unresolved leavers and those with incomplete evidence. An empty
period leaves the percentages blank. The JSON response exposes the same
totals in `summary`. The row count and export audit count leaver rows.

The termination audit captures local denial and the affected company apps
when the directory change commits. Each visible app in the `apps` JSON cell
shows its queue event, first dispatch and first verified SCIM removal.
The Activity log retains those dispatch and verification timestamps with the
termination record, including when the provisioning queue is excluded from
an installation archive. Restoring an archive preserves recorded timings.
Queue entries still awaiting dispatch and older timings stored only in the
queue can lose their timestamps on restore.
Completion requires local denial and verified removal for every affected
company app in that record. Apps without verified removal remain listed in
`unresolvedApps`. An app outside the reader's scope is omitted and its
timing contributes no completion credit. Older records with incomplete
evidence retain their observed facts and show unknown completion. Joiner
timing, source receipt and back-channel logout delivery need separate evidence.

Each JSON response declares `columns`, `asOf`, `rowCount`, `directoryCount`,
`filters`, `rows`, `epoch` and `gaps`. CSV columns stay defined even for an
empty report; arrays/objects use JSON cells and formula-leading strings are
escaped for spreadsheets. The response headers repeat the row count and
capture time. Additional factor/session/provisioning facts are read together
in a D1 transaction; a live authority/directory epoch fence refuses concurrent
role, person, factor, group or field changes. `asOf` identifies this captured
current view, not an arbitrary historical reconstruction. The per-person
roster count uses the same authorized directory filter and report eligibility.
Connector rows have no directory-person count.

The native slice exposes these facts without inferring missing evidence:

- MFA enrollment includes every scoped person, enrolled Auth passkeys with
  dates/last use, and no-factor people marked non-compliant. Password-only
  state is unknown. An enrolled passkey is an observed fact, not a verified
  employer MFA-policy result: positive compliance remains unknown until the
  policy and supported factor qualification exist.
- Terminated people use the same offboarding evidence for the currently
  terminated roster.
- Administrators include live built-in and published custom administrator
  grants and effective privileged app roles. Grant provenance is shown where
  retained and within scope; unmeasured last-use/provenance stays unknown.
- Dormant accounts include active people whose last retained successful Auth
  session is older than the chosen threshold. A person with no retained
  successful sign-in is explicitly marked history unknown, not given an
  invented date. Current held apps are scoped.
- Native SCIM connector health shows observed sync and reconciliation times,
  failures and unknowns.

AUTH-REPORTS-001 stays partial: the exact 15 passkey/push, 3 password-only and
2 no-factor acceptance dataset, employer-policy compliance, timing audit
reconciliation beyond native directory terminations and SCIM, every connector,
scheduled email, scoped machine exports and compliance/Evidence delivery remain
unproved. Reading or exporting a report leaves delivery and retention settings
as configured.
