# Shared identity across the apps: notes

Status: **ideas only, nothing decided.** First written 2026-12-08, bringing together what had come up in dyner.z, intertainment and the learning projects.

## What "shared identity" means here

Manzoor has called this "Single Sign-On" or "a shared user". It means **one identity across the apps**: the same person is recognisably the same account in dyner.z, intertainment, microlearn and so on.

It does **not** mean:

- **a shared session**: signing in to one app doesn't sign you in to the others;
- **shared data**: each app keeps its own data and decides what it shares.

## Why it keeps coming up

- **The main reason: reliable links between apps.** intertainment logs dyner.z visits for the right dyner.z user, and later it may do the same with microlearn and learningpath (intertainment#17).
- **User management isn't the product.** It's a foundation every app needs, and it keeps costing time in each app. The feeling is that there's a better way than solving it again everywhere.
- **Managing users from one place** (added 2026-12-08). Today each app has its own admin screens and its own copy of every account. One place to see and manage everyone across the apps would replace that.
- **Fewer package versions to keep in step** (added 2026-12-08). Nine apps pin this package, each at its own version, and every release means a bump in each app's own session (v0.9.1, for example, is still rolling out). Security fixes have to reach every app one by one.
- **One password across the apps would be nice,** but it isn't what's driving this.

## How it works today

- **Shared code, separate databases.** Every app installs this package, but each has its own database. A user ID in one app means nothing in another, and passwords don't carry across.
- **dyner.z ↔ intertainment links accounts by email.** intertainment finds the person's dyner.z account by their email and makes its dyner.z calls on that account's behalf, server to server (intertainment-be#75).
- **microlearn ↔ learningpath share one database and one JWT secret,** so they already have one identity. That works for two sibling apps, but it ties their storage together.
- **intertainment ↔ microlearn would follow the dyner.z pattern** (email matching), as planned in intertainment#17.
- **Orbit (#70, v0.8.0) goes the other way.** Scopes let the same email have separate accounts per tenant. Only Orbit turns them on.

### The intrnauts sites

One backend serves the five intrnauts websites, with one database, so **a single account already works on all five sites**. It's a small version of shared identity inside one app.

- **Whether to keep that is open** (sites#29): scopes (#70) could give each site its own accounts instead. That's the same pull as Orbit's.
- **It carries its own fix to the package's behaviour.** After a password reset, the package marks the address verified but leaves the account `pending` (#24), so that a reset can't skip an admin's approval. The sites have no approval step, so they replace the reset-confirm route to make the account active as well. That's the kind of per-app fix a central service would make once. A smaller fix in the package would also retire it: when `auto_activate_on_verify` is on, a reset could activate the account, as verifying does. Nothing is filed for that yet.
- **It shows the version drift.** The sites were still on v0.8.1 when v0.9.1 came out; the upgrade is sites#33.

### Where email matching is weak

- **Changing an email breaks the link**, on either side.
- **Different emails in different apps** never match.
- **An unverified email can link to the wrong person** if an app doesn't require email verification.
- **The trust sits between the apps, not with the user.** The calling app is trusted to act for its users; the user never approves the link.
- Email case once broke lookups too. That's fixed now with `normalize_email()`.

## A road considered once and not taken

intertainment's notes (2026-06-03) say running `intrnauts-users` as a **central shared service** was considered before and **decided against**. Manzoor's recollection (2026-12-08): mostly **to keep things simple**, and because it wasn't yet clear what the service would be or how it would help the other projects. Neither is a hard objection. The second has changed since: the reasons above are now concrete.

## What a proper version could look like

From least to most change:

1. **Harden email matching.** Match only verified emails. After the first match, store the other app's user ID and use it from then on, instead of matching by email every time. Small, and it fixes broken links after an email change. The app-to-app trust stays as it is.
2. **Explicit account linking.** From intertainment, the user signs in to dyner.z once and approves the link, much like "Sign in with Google". intertainment stores the dyner.z user ID and a token limited to that user, instead of relying on app-to-app trust. Each app keeps its own accounts, but links are deliberate, reliable and approved by the user. This meets the main reason above without a new service.
3. **A central identity service** (`id.intrnauts.io` or `users.intrnauts.io`, name not chosen; built from this package). It owns accounts and passwords and gives each person one permanent ID, using a standard protocol (OpenID Connect). Each app keeps its own sessions and data, and its local `users` row becomes a profile keyed by that ID. Links between apps use the ID. This is the "proper" endgame, and it also gives one password.
   - The package becomes a service to run and keep up, not only a library. If it's down, nobody can sign in anywhere.
   - Existing accounts would need merging: the same email in several apps, with different passwords and IDs.
   - Scopes (#70) would need a place: Orbit's per-tenant accounts versus one global identity.
   - Signing in with Google or Apple (dyner.z#12) fits on top of it.
   - **It's the only option that gives one place to manage users and fewer versions to track.** Apps would still need a small client library to check the service's tokens, so versions don't go away, but that library changes far less often than the full package. Security fixes to sign-up, login and passwords would land once, in the service.
   - **Suspension should take effect at once** (leaning, 2026-12-08). Waiting for the next token check feels too slow for something as serious as suspending someone. So the apps can't rely on tokens alone: either the service tells each app, or each app asks the service.
   - **Decided 2026-12-08: the service holds accounts, status and suspension; roles and permissions stay in each app.** "One place" means one place to see everyone, and to suspend or reactivate them. Each app keeps deciding what a person may do inside it. Moving roles into the service may come later, but not now.
4. **One shared database for every app** (the learn approach, extended). It isn't a good fit: it ties every app's storage and deploys together.

Option 2 can be a step toward 3: the stored linked ID is the same thing a central `sub` would be later. But only option 3 meets all three reasons (links, one place to manage users, fewer versions). Options 1 and 2 meet only the first.

## Open questions

- Is "keep it simple" still worth more than managing users in one place and keeping fewer versions in step?
- How would each app hear about a suspension at once: the service calling each app, or each app checking with the service on every request?
- Which links matter first: dyner.z ↔ intertainment, then intertainment ↔ learning?
- Should linking always need the user's approval, or is "same verified email" enough?
- How would Orbit's scopes and a global identity live side by side? The same question for the sites, if they move to separate accounts per site (sites#29).
- The name: `id.intrnauts.io` or `users.intrnauts.io`?
- Hosting: would it sit on the Dokploy VPS with the apps?

## When it's time to build

Not started, and not planned yet. Building it isn't only work in this repo: every app that uses the package will need its own changes (signing in through the service, keying its data by the new ID, merging existing accounts, reacting to suspensions). When the time comes, track it as one parent issue here with a sub-issue in each app's repo.

## Related

- users: #70 (scopes), #24 (a reset marks the address verified)
- intertainment: #17 (microlearn integration), intertainment-be#75 (passing the dyner.z `user_id`)
- dyner.z: #12 (Google / Apple sign-in)
- sites: #29 (separate accounts per site), #33 (upgrade to v0.9.1)
