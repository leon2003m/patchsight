# Contextual assessment: does this CVE really affect us?

This page explains how a person tells PatchSight that a known security hole does not hurt one host. It also explains
the optional AI help and the bulk tool for container images. Read it if you decide which security alerts are real.
Developers find the code details in the "For developers" parts at the end of each part.

Words in this page have short meanings:

| Word | Meaning |
|---|---|
| [CVE](GLOSSARY.md#cve) | A public ID for one known security hole, for example `CVE-2026-0001`. |
| [finding](GLOSSARY.md#finding) | One CVE that PatchSight found on one host. |
| [host](GLOSSARY.md#host) | One computer, virtual machine or container host that PatchSight watches. |
| [tenant](GLOSSARY.md#tenant) | One group of hosts and users, kept apart from other groups. See [TENANTS.md](TENANTS.md). |
| assessment | A person's written decision about one CVE on one host. |
| fact | A short true statement about a host, for example "GitLab has no public repositories". |
| `not_affected` | The assessment state that says: this CVE cannot hurt this host. |

Status: the design was decided on 2026-11-11. All three parts are built.

| Part | What it is | Status |
|---|---|---|
| Part 1 | A person assesses a CVE on a host and records facts. A chat message confirms it. | Built. See "Part 1: for developers". |
| Part 2 | A local AI reads the CVE text and suggests which facts matter. | Built. See "Part 2: for developers". |
| Part 3 | The same assessment for container images, and one form for many hosts at once. | Built. See "Part 3: for developers". |

Build order was: part 1 first, then part 2.

## The idea in one example

Why: many security alerts do not apply to every host. One decision, made once, can explain many later alerts.

A critical GitLab bug (a remote code execution, "RCE": an attacker runs code on your computer from far away) only hits
GitLab servers that have public repositories. Without context, the alert is loud for every GitLab host.
With the fact "GitLab: no public repos", one person decides once. The next CVE with the same condition arrives
already explained.

## Flow (notify only, no inbound chat bot)

Why: the chat tool only tells people. All decisions happen in the web UI, where login is checked.

1. PatchSight sends a message to chat ([Rocket.Chat](GLOSSARY.md#rocket-chat) or [Matrix](GLOSSARY.md#matrix) are chat
   programs). The message has a link to the finding in the web UI.
2. Open the link. The UI is behind [Keycloak](GLOSSARY.md#keycloak) (the login service) and
   [oauth2-proxy](GLOSSARY.md#oauth2-proxy) (the gate that checks your login before it lets you in).
3. Make the assessment in the UI.
4. PatchSight sends a confirmation to chat. It goes to the chat targets of the host's tenant and to the global targets.
   Routing is the same as for proposal messages. A proposal is a ready plan to fix the findings of one host.

## Part 1: human assessment and facts

### Assessment per CVE and host

Why: a fixed list of states and reasons keeps decisions clear and checkable later. The list follows
[VEX](GLOSSARY.md#vex), a standard way to say "this product is or is not hurt by this CVE".

An assessment has one of three states:

| State | Meaning | Extra input |
|---|---|---|
| `affected` | The CVE hurts this host. | None. |
| `not_affected` | The CVE does not hurt this host. | A justification and a note are required. |
| `under_investigation` | Nobody knows yet. | None. |

A justification is the reason for `not_affected`. Use one of the five names from the CISA VEX list:

- `component_not_present`;
- `vulnerable_code_not_present`;
- `vulnerable_code_not_in_execute_path`;
- `vulnerable_code_cannot_be_controlled_by_adversary`;
- `inline_mitigations_already_exist`.

The note is a short free text that explains the choice.

Rules:

- "Fixed" is not an assessment. It comes from scans.
- The history is append-only: PatchSight adds new rows and never edits or deletes old ones. This way anybody can see
  who decided what and when.
- The current assessment is the latest row for one pair of (CVE, host).
- Each row records who decided, when, the expiry and the facts it relies on. "Relies on" means: if one of those facts
  changes, the decision may be wrong.

### Expiry

Why: a decision can become wrong over time. Expiry forces a second look.

- The key `default_expiry` in the `[assessment]` section of the TOML config file sets the default. See
  [CONFIG.md](CONFIG.md).
- The default is 90 days. The maximum is 365 days.
- When an assessment expires, the finding is open again. The UI shows "expired, reassess".

### Who can assess

- An admin of the host's tenant can assess. A global admin can assess any host.
- A viewer can see an assessment but cannot change it.
- Reads and writes are limited to the tenant, like everything else. See [TENANTS.md](TENANTS.md), step 2.

### Effect

Why: only a human decision may make a finding less important. A machine guess could hide a real danger.

- A current `not_affected` is the only thing that removes a finding from the open lists and open counts. Only a human
  decision can set it.
- The finding stays visible. The "Vulnerabilities" tab of the host, the vulns page and the proposal page show it in an "assessed not
  affected" section. The section shows who, when, why and the expiry.
- The finding leaves the attention and priority marking.
- The finding leaves the open counters of the [status API](GLOSSARY.md#status-api). The status API is the small
  read-only web interface that Zabbix polls for counts. It gets a new `not_affected` count. The global endpoint has the
  count, and the tenant endpoint has the count for its own hosts.
- Proposals do not change. A fix that exists is still proposed.
- Maintainer VEX (see [MAINTAINER-VEX.md](MAINTAINER-VEX.md)) works in a different way. It only moves an image finding
  to the lowest tier. The finding is still counted and still open.

### Facts

Why: a fact is the reusable part of a decision. A later CVE with the same condition can use it.

A fact is a short statement about a host, for example `gitlab.public_repos = false`. A fact has these fields:

| Field | Rule |
|---|---|
| key | Matches `^[a-z0-9][a-z0-9_.-]{0,63}$`. |
| value | Up to 200 characters. PatchSight always escapes it on output. |
| source | `human`. The value `system` exists for later (no checker is built yet). |
| confirmed by, date, expiry | Set when an admin records the fact. |

- The fact form on the host page has a key list in three groups. Each known key has a plain question as label and the
  key itself, for example "Is this host reachable from the internet?" (`host.internet_reachable`). The last choice,
  "Custom key", uses the text field. A custom key follows the key rule above.
  - Exposure: `host.internet_reachable`, `host.web_ui_public`, `host.internal_only`, `host.behind_proxy`.
  - Access: `ssh.present`, `ssh.password_login`, `host.untrusted_local_users`.
  - Applications: `gitlab.public_repos`, `gitlab.public_signup`.
- The part of a key before the first dot is a product name. The AI hint uses a fact only when that product is a package
  of the finding. A `host.` key is about the whole host, so it does not match a package. The Go list `store.KnownFacts` holds the known keys. The form and the
  check of the value both use it.
- A known key can allow only some values. Today the known keys take `true` or `false`. The form shows them as
  "Yes" and "No". The form rejects any other
  value for a known key. A custom key takes any value. The assessment and precondition logic reads any key, so
  this check is for the form only.
- A small script (`static/factform.js`) shows only the fields that fit the chosen key: the custom key field for a
  custom key, and the value list for a known key. It also turns off the days field when "Never expires" is checked.
- The form works without JavaScript. All fields are visible then. Choose a value in the value list, or leave it and
  type a value in the text field.
- "Never expires" records a fact with no expiry. It is valid until an admin revokes or changes it. The table shows
  "never". The expiry sweep, the check "relies on a fact" and the precondition match treat a missing expiry as
  not expired. The host report shows an empty `expires_at`.
- An admin records facts while making an assessment. An admin can revoke or change them later.
- When a fact changes, is revoked or expires, every assessment that relies on it goes back to
  `under_investigation`. The reason is "fact X changed". A chat alert goes out.
- A system check (for example, asking the GitLab API "no public repos") is better than a claimed fact.
  A claimed fact is a value that a person typed. The system re-checks it on every inventory refresh, when a new host
  report arrives. Part 1 keeps only the `source` field ready. No checker is built yet.

### Chat confirmation

Why: the team sees every decision in the chat room without opening the UI.

1. A person saves or reopens an assessment.
2. PatchSight queues an event.
3. A delivery loop sends the event. Backoff and tenant routing are the same as for proposal messages.
   Backoff means: after a failed send, PatchSight waits longer before the next try, per chat target.
4. The text is short. It has the CVE, host, state, justification, who, and a link.

## Part 2: the local AI (optional)

Why: the AI saves admins from reading long CVE texts. It never decides.

The AI runs on your own server. It is optional. If it is off or down, part 1 works as before.

- **CVE text.** PatchSight stores the CVE description once per CVE ID. The limit is 4 KB. PatchSight treats it as
  untrusted. [Trivy](GLOSSARY.md#trivy), the scanner PatchSight uses, has the text. Before part 2, PatchSight dropped it.
- **Precondition extraction.** A precondition is a condition that must be true so that the CVE can hurt a host. The AI
  reads the CVE text and lists the preconditions. It runs through [OWUI](GLOSSARY.md#open-webui) (Open WebUI, a program that
  serves local AI models) and the existing `internal/llm` client, with structured output. Each precondition has three
  parts:
  - a fact key;
  - a plain question for the admin;
  - the matching "safe" value, the value that makes the host safe.

  PatchSight caches the result per CVE.
- **Matching** against the host's facts has three cases:

| Case | What the UI shows |
|---|---|
| All preconditions have a fact with the safe value. | "Probably not affected because of fact X". The finding stays visible. One click confirms it as a normal human assessment. The chat message names it in one line. Its severity is not lowered. |
| A precondition has no fact. | The AI's question. The answer records the fact. |
| Anything else. | Nothing changes. |

**The AI never sets an assessment and never lowers anything by itself.** Its output is display only, or a pre-filled
form.

## Part 3: container images and bulk assessment

Why: one container image can run on many hosts. A bulk form lets an admin assess all of them in one step.

A container image is a packed program with everything it needs. Its repository name looks like `registry/repo`. A
registry is a server that stores images. See the "For developers" part for the exact rules.

- An image assessment covers one CVE in one image repository on one host.
- The bulk page lists every host and image where the CVE is a current finding, inside your admin scope.
- You select targets with check boxes. One form saves the same assessment on all selected targets.
- One bad target stops the whole save, and nothing is written.

## Part 1: for developers

Migration `0023_assessments.sql`. Code: `internal/store/assessment.go`, `internal/web/assess.go`,
`internal/proposalnotify/assessment.go`, `cmd/patchsight/assessment.go`.

- **Data.** `assessments` is the append-only history. Its columns include state, justification, note, actor, expiry,
  the fact keys it relies on, `source` (`human` or `system`) and `reason`. The current assessment of (host, CVE) is its
  highest id. `host_facts` holds the current value of each fact (key, value, `source`, confirmed by/at, expiry).
  Changes and revocations are in the audit log. `assessment_events` and `assessment_cursor` queue and track the chat
  messages. `source` on both tables is where part 2 plugs in. Part 1 writes only `human` and `system`. Rows that
  `system` writes are the automatic reopen rows.
- **What counts.** An assessment applies to the host's findings: one CVE, every source build and package of it on that
  host. Part 1 looks only at the host's package findings. Container image findings are assessable since part 3.
- **Validation.** The function `normalizeAssess` checks input. The store enforces it, so no route can skip it.
  - The state is one of the three.
  - `not_affected` needs one of the five VEX justifications and a note. The other states take no justification.
  - A note is folded to one line. It has at most 500 runes (characters) and no control characters.
  - A fact key matches `^[a-z0-9][a-z0-9_.-]{0,63}$`. A fact value has 1 to 200 characters.
  - One assessment has at most 10 facts. One host has at most 50.
  - Expiry in a request is 1 to 365 days.
  - If the request leaves expiry blank, PatchSight uses `[assessment] default_expiry`. The default is 90 days. The
    allowed range of that key is 24h to 365 days.
  - Invalid input returns HTTP 400 with a fixed text. Nothing is written.
  - The CVE must be a current finding of the host. The host must be in the user's admin scope. Both checks run inside
    the write transaction. Otherwise the answer is 404.
  - Another tenant's object returns 404. Audit entries carry the tenant tag. New routes fall under the existing
    route-table leak tests, which prove that one tenant cannot read another tenant's data.
- **Expiry** applies to `not_affected` only. PatchSight judges it at read time: `expires_at > now`, in SQL for the
  counts and in Go for the lists. An expired assessment is open again at once and shows "expired, reassess". No
  sweep is needed for that.
- **Expired assessments send no chat alert.** This is a decision: the first design did not ask for one. It is also
  listed in "Not covered" below, as a possible later feature.
- **Reopen.** A reopen happens when a fact changes value, is revoked, or expires. The same value again only renews the
  expiry. Every current `affected` or `not_affected` assessment of that host that relies on the fact, and has not
  expired, gets a new system row: state `under_investigation`, reason `fact K changed|revoked|expired`, actor `system`.
  - Each reopen is audited (`assessment_reopened`) and queues a chat event.
  - Assessing a CVE with a fact that the assessment itself changes does not reopen that CVE.
  - `SweepAssessments` sweeps fact expiry every minute, and once at startup. It also drops events older than 90 days.
- **Effect.** Only a current, unexpired `not_affected` lowers a finding. `groupedSQL` is the shared SQL for grouped
  counts. It feeds the host list counts, kernel build counts, the status API and the diagnostics snapshot (a debug
  record of internal numbers). It leaves those findings out.
  - The host, `/vulns`, proposal and language-package lists split them into "Assessed not affected" tables. The tables
    show who, when, why and expiry. They are outside the open totals, tier counts and unknown counts.
  - `affected`, `under_investigation` and expired assessments stay in the open lists with a mark.
  - Proposals are unchanged.
- **UI.** A route is one web address that the server answers. `GET /hosts/{name}/assess?cve=ID` (role viewer) shows
  the finding, the current assessment, the facts and the history. For an admin of the host's tenant it also shows the
  form: state, justification, note, expiry, facts to rely on, and up to three new facts.
  - `POST /hosts/{name}/assess` saves an assessment (admin).
  - `POST /hosts/{name}/facts` saves or revokes a fact (admin). Its `action` is `set` or `revoke`.
  - Both exist in analysis-only mode too, because they start nothing. The analysis-only tests were narrowed to allow
    exactly these two routes.
  - Facts are added and revoked on the "Facts & assessments" tab of the host page.
  - All three routes go through the route table, so the leak tests walk them.
- **Chat.** The events go through the existing `proposalnotify.Loop`.
  - It uses the same targets, the same per-target backoff in `notify_backoff`, and the same tenant routing from
    `hosts.tenant_id` at delivery time.
  - Tenant targets and global targets get the message. An unassigned or ambiguous host goes to the global targets only.
    PatchSight fails closed: if it cannot read the assignment, it sends to no tenant target.
  - A new target starts at the end of the history. Events older than the loop's maximum age are skipped.
  - The text has CVE, host, state, justification, actor, the note cut to 120 characters, and the link to the assessment
    page. A reopen carries the reason. The reason names the fact key and never its value.
- **Status API.** Every host has `not_affected`: the count of assessed findings, in the same unit as `findings`.
  `findings` no longer includes them. The global golden file (a stored expected output that tests compare) changed on
  purpose: one new field per host. The tenant endpoint counts only the tenant's hosts, filtered in SQL.
- **Tests.** `internal/store/assessment_test.go`, `internal/web/assess_test.go`,
  `internal/proposalnotify/assessment_test.go`, `internal/statusapi/assessment_test.go`,
  `internal/config/assessment_test.go`, `cmd/patchsight/assessment_test.go`.
- **Not covered:** chat alerts for an assessment that only expired; editing a fact's expiry without recording the value
  again.
- **Lab check.** The `lab` directory holds the test setup. `make -C lab/auth assess-notify` drives the real login
  (Keycloak and oauth2-proxy). It checks the confirmations and reopen messages in real Rocket.Chat and Matrix rooms.
  The checks are: tenant room plus global room, never the other tenant's; no fact value; the note cut to 120
  characters. See `lab/auth/README.md`.

## Part 2: for developers

Migration `0024_preconditions.sql`. Code: `internal/llm/precond.go`, `internal/store/precond.go`,
`cmd/patchsight/preconditions.go`, `internal/web/aihint.go`, `internal/proposalnotify/suggest.go`.

There is no new config option. The setting `[llm] enabled = false` switches all of part 2 off. There is no worker, no
hint and no chat line. Pages and messages are then exactly part 1. "llm" means large language model, the kind of AI
that reads and writes text.

- **Description.** PatchSight keeps Trivy's description per CVE ID in `cve_descriptions`.
  - It stores a SHA-256 hash, at most 4096 bytes, control characters and invalid UTF-8 replaced by spaces, and
    whitespace folded. The store bounds it again.
  - Only the first finding of a CVE in a report carries it. A report holds at most 8 MB of descriptions.
  - Container image findings do not store it.
  - It is untrusted. It only feeds the prompt. PatchSight never renders it and never sends it to chat.
  - Rows of CVEs that are no longer a finding are pruned with the hosts' scan data.
- **Extraction** is a background worker (`startExtraction`).
  - It runs one pass a minute. The first pass starts after 30 seconds.
  - A pass handles at most 5 CVEs. Each CVE is bounded by `[llm] timeout`.
  - The worker has its own `llm.Client`, so it can run next to the summary requests. Two requests at most run together.
  - Candidates are CVEs that are current findings of a host in the inventory, have a description, and have no valid
    result. The order is highest severity first, then newest.
  - Two consecutive failures end a pass.
- **Cache.** `cve_preconditions` is keyed by the CVE ID and the hash of the description it was made for.
  - A changed description is extracted again at once. The old result is not used meanwhile.
  - PatchSight caches a failure with a backoff: 5 minutes, doubling each time, at most 6 hours. It also caches a bounded
    error text.
  - After 5 consecutive failures for the same description, PatchSight stops retrying. The row stays `failed`. A changed
    description is tried at once anyway.
  - PatchSight drops a result if the description changed while the model worked.
  - A prompt change does not invalidate old results. That would need a version in the key.
- **Output validation.** `ParsePreconditions` checks the AI answer, and the store checks it again.
  - The answer is one JSON object with exactly the schema fields and at most 5 preconditions.
  - The fact key must match the part-1 key rule.
  - The question and the safe value are one line, at most 200 characters, with no control characters and no addresses
    (`://`, `www.`).
  - **Any** invalid precondition discards the whole answer. This counts as a failure with backoff. Dropping only that
    one would leave the rest looking complete. That would make "probably not affected" easier to reach.
  - An empty list is valid. It means no precondition and never a hint.
  - The prompt declares the CVE text as data between BEGIN and END lines that carry a random nonce (a one-time random
    string). The summary prompt does the same. This stops text in the CVE from acting as an instruction.
- **Matching** is `store.MatchPreconditions`, plain Go code without AI.
  - A fact satisfies a precondition only if it is not expired and its value equals the safe value. PatchSight trims the
    values and compares them without case.
  - "Probably not affected" needs at least one precondition, and all must be satisfied.
  - The product part of every satisfied fact key must equal a package name or source package name of that CVE's
    findings on the host. The product part is the text before the first `.`. The comparison ignores case, a `lib`
    prefix and the suffixes `-dev`, `-common`, `-bin` and `-data`.
  - If this check fails, the question stays but there is no hint. Without this check, an advisory text could steer the
    model to a question that is always true.
  - A CVE on the CISA KEV list (known to be attacked now) never gets the hint. A CVE with an EPSS score (the chance of
    attack in the next 30 days) at or above `vex.epss_floor` never gets it either. The key `vex.epss_floor` is in the
    TOML config file.
  - Missing facts, with no contradicting fact, become questions.
  - A fact with another value gives no hint. An unsatisfiable mix of preconditions gives no hint either.
  - A **current human assessment** (source `human`, not expired, any state) turns the hint into context only. The assess
    page lists the preconditions. The host page and the chat leave them out.
  - An expired assessment does not suppress the hint. The system's own `under_investigation` row does not suppress it
    either.
- **UI.** `SuggestionsScoped` checks the host against the user's scope first. There is no new route, so the route-table
  leak tests cover it.
  - The assess page has an "AI hint" section. The "Vulnerabilities" tab of the host marks a finding with an "AI hint" tag that links to the assess page, and the Status filter "With AI hint" lists them. The AI text and the forms are on the assess page only.
  - A probable hint reads: "probably not affected because of fact X (AI suggestion, not an assessment)".
  - For an admin of the host's tenant, a probable hint has a form to the existing `POST /hosts/{name}/assess`. The
    state is `not_affected`. `relies` holds the matched fact keys. The justification
    `vulnerable_code_not_in_execute_path` is preselected. The admin still has to choose or confirm, because the select
    is required. The note is pre-filled from fact keys and the admin's own fact values only.
  - A question shows the AI's question and a small form to `POST /hosts/{name}/facts` with action `set` and an empty
    value. The admin answers. The AI's expected value is only a placeholder.
  - Viewers see the same text and no forms.
  - PatchSight escapes AI text and labels it as AI-generated.
  - A GET request never writes.
- **Chat.** A "proposal opened" message with probable findings keeps its severity. The hint can never lower it. One
  line is added before the AI summary block, with 3 CVEs named:

  `AI: probably not affected: CVE-... (fact key, key); ... and N more. Confirm in the UI.`

  - The line carries only CVE IDs and fact keys. It never carries the description, the question or a fact value.
  - The AI summary's `needs_attention` field is parsed and validated but not used. `llm.Raise` has no caller. So the AI
    never raises or lowers the severity of a message. The severity comes from the targets only.
  - Every line of the AI summary in chat starts with `| `. The summary is validated to have no empty lines. So no line
    of it reads as a PatchSight statement.
  - Assessment events are unchanged.
- **Unchanged:** the status API, all counts, the proposals and the golden files. A probable finding is still open and
  still proposed. Nothing the AI wrote sets an assessment or a fact.
- **Diagnostics.** With the diagnostics snapshot on and `[llm]` enabled, there is one `diag.extraction` record. Its
  fields are `cached`, `failed`, `pending`, `last_error` and `last_error_at`. `last_error` is our own error text, never
  CVE text.
- **Tests.** `internal/llm/precond_test.go`, `internal/store/precond_test.go`, `internal/vuln/description_test.go`,
  `cmd/patchsight/preconditions_test.go`, `internal/proposalnotify/suggest_test.go`, `internal/web/aihint_test.go`,
  `internal/statusapi/suggestion_test.go`, `internal/diag/extraction_test.go`.
- **Not covered:**
  - a live run against OWUI (tests use an `httptest` fake server);
  - sharing fact keys between CVEs. The prompt asks for `product.setting` keys but does not show the keys already in
    use. So two CVEs may name one condition differently, and the admin then answers twice;
  - hints for container image findings;
  - hints on the `/vulns` and proposal pages;
  - prompt-version invalidation of cached results.

## Part 3: for developers

Migration `0032_assess_images.sql`. Code: `internal/store/assess_image.go` (new), `internal/store/assessment.go`,
`internal/store/images.go`, `combined.go`, `containers_inv.go`, `status.go`, `internal/web/assess.go`,
`internal/web/templates/assess_bulk.html`, `internal/proposalnotify/assessment.go`.

- **Image scope.** `assessments` and `assessment_events` have a column `image` with default `''`.
  - `''` means the host's package findings, exactly as before. Every old row keeps it.
  - Otherwise the column holds the image **repository**: `registry/repo`. It has no tag (a version label such as
    `:29`) and no digest (a hash such as `@sha256:...` that names one exact build).
  - One function derives it from `containers.scan_ref`: `ImageRepoOfScanRef`. It takes the text before `@sha256:`, and
    only if that text is a plain lower-case repository name.
  - The current assessment is the newest row per (host, image, CVE).
  - An image assessment covers that CVE in every digest of that repository that runs on that host. So it survives an
    image update as long as the CVE is still in the new build. When the CVE is gone, it lowers nothing and cannot be
    saved again.
  - Expiry, the host's facts, reopen on a fact change, revoke or expiry, and validation are the code of part 1.
    `normalizeAssess` also validates the repository. The reopen covers image assessments too.
- **Current finding.** For an image assessment, "is a current finding" means: the CVE is in `image_findings` of a digest
  with a successful scan, and a container of that host with that repository runs that digest now. PatchSight checks it
  in the write transaction, with the host checked against the admin scope, like a package finding.
- **Effect.** A current, unexpired `not_affected` for (host, repository, CVE) moves that host's container finding out of
  the open lists and counts, into "Assessed not affected". The table shows who, when, why and expiry. This applies to:
  - the "Containers" tab of the host page (open counts per container) and its "Facts & assessments" tab (the assessed list);
  - `/vulns` (`ListedFinding.Image`, `CombinedList.Assessed`, the tier and fix counts);
  - `/containers`;
  - the status API. `findings` no longer counts it and `not_affected` does, one per container and finding, like the
    open count.

  Details:
  - The golden files did not change, because no fixture has an image assessment.
  - One digest on several hosts is lowered only on the hosts with their own assessment.
  - On `/containers`, a reference that runs on several hosts counts a finding as assessed only when **every** container
    that runs it is assessed. Otherwise the finding stays in the open counts. This follows the rule "prefer a false
    alarm over a missed vulnerability", see [the doubt rule](../SECURITY.md#when-in-doubt-raise-the-alarm). The hosts' own pages show the
    assessed ones.
  - PatchSight never lowers anything ambiguous: no `scan_ref`, no digest, an unparseable reference, an unknown digest or
    an empty repository. The SQL match needs a non-empty repository equal to the assessment's. A package assessment
    (`image=''`) can never match an image finding, and an image assessment can never match a package finding.
  - The AI hints of part 2 are unchanged. They ignore image assessments and image findings.
- **Single assess.** `GET` and `POST /hosts/{name}/assess` take an optional `image` (the repository). The page shows
  the findings of the CVE per container and digest. A bad repository, or one that does not run on the host, gives 404
  (on GET and on the finding check of POST). A malformed one gives 400. Container rows on the host page and on `/vulns`
  link to it.
- **Bulk.** `GET /vulns/assess?cve=ID` is linked from the `/vulns` CVE cell and from the single page.
  - It lists every target in the **admin** scope of the user where the CVE is a current finding. A target is a pair of
    (host, package findings) or (host, image repository).
  - It shows the current assessment and the host's facts. Each target has one check box. None is preselected. The
    parameter `&all=1` preselects all.
  - A user without admin scope gets 404. A CVE with no target in that scope also gets 404.
  - One form takes: state, justification, note, expiry, existing fact keys to rely on, and up to three new facts. It sets
    them on every selected host.
  - `POST /vulns/assess` is in the route table with the admin role, CSRF and origin checks like every POST.
  - `AssessBulkScoped` writes all selected targets in **one transaction**. Every target goes through the same
    `normalizeAssess`, host-in-admin-scope and current-finding checks as `AssessScoped` (the same `assessTx`). One bad
    target (another tenant's host, a missing finding, an invalid fact reference) fails the whole request with 404 or
    400 and writes nothing.
  - A request has at most 200 distinct targets. More than 200 returns HTTP 400.
  - Target values are `p:HOST` for package findings and `i:HOST|REPO` for an image repository.
  - The routes start nothing and exist in analysis-only mode. The analysis-only test allows exactly the three assess
    routes.
- **Chat.** `assessment_events` have `image` and `batch`. `batch` is a random ID per bulk save. It is `''` for single
  saves and for system reopens outside a bulk save.
  - All events of a bulk save carry the ID. This includes reopens that the save caused through a changed fact. The page
    size never cuts them.
  - The delivery loop treats the events of one batch as one unit.
  - Per target, the visible `assessed` events become **one** message. It has CVE, state, justification, actor, the note
    cut to 120 characters, the number of hosts, at most 5 host names ("and N more"), at most 3 image repositories, and a
    link to the bulk page.
  - Each visible reopen of the batch is its own message, as before.
  - Visibility is the tenant routing of part 1:
    - tenant targets see their own hosts only;
    - global targets see all hosts;
    - unassigned or ambiguous hosts go to global targets only;
    - a target with no visible host of the batch gets nothing;
    - PatchSight fails closed: if it cannot read the assignment, nothing goes to a tenant target.
  - A send failure keeps the cursor before the unit, so PatchSight retries the whole unit. A message of that unit that
    already went out may be sent again. This is at-least-once delivery, as before.
  - Single saves and reopens read as before. An image event names `HOST (image REPO)` and links with `&image=`.
- **Tests.** `internal/store/assess_image_test.go`, `internal/web/assess_image_test.go`,
  `internal/proposalnotify/assessment_batch_test.go`. The leak fixture (`internal/web/leak_test.go`) now has a shared
  image on every host and one image on only the other side. The route walk requests the new routes and the image
  variants.
- **Not covered:**
  - AI hints for image findings;
  - image assessments in the MCP API (`ListAssessedScoped` lists package findings only). MCP is the interface that
    lets an AI assistant read PatchSight data;
  - image assessments in the diagnostics snapshot. It counts open findings only, which now excludes assessed ones;
  - a finding that is assessed on some of the hosts that run one reference on `/containers`. It stays open there;
  - a select-all control. The page has none, and `&all=1` preselects;
  - a bulk save of more than 200 targets. Do it in rounds.
