# Shared identity across the apps: notes

Status: **a direction, nothing being built yet.** The order is set (2026-12-24): links between the apps first, social sign-in after. Whether to build a central service is still open. First written 2026-12-08, bringing together what had come up in dyner.z, intertainment and the learning projects.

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
3. **A central identity service** (`users.intrnauts.io`, name chosen 2026-12-31; built on this package). It owns accounts and passwords and gives each person one permanent ID, using a standard protocol (OpenID Connect). Each app keeps its own sessions and data, and its local `users` row becomes a profile keyed by that ID. Links between apps use the ID. This is the "proper" endgame, and it also gives one password.
   - The package becomes a service to run and keep up, not only a library. If it's down, nobody can sign in anywhere.
   - Existing accounts would need merging: the same email in several apps, with different passwords and IDs.
   - Scopes (#70) would need a place: Orbit's per-tenant accounts versus one global identity.
   - Signing in with Google or Apple (dyner.z#12) fits on top of it.
   - **It's the only option that gives one place to manage users and fewer versions to track.** Apps would still need a small client library to check the service's tokens, so versions don't go away, but that library changes far less often than the full package. Security fixes to sign-up, login and passwords would land once, in the service.
   - **Suspension should take effect at once** (leaning, 2026-12-08). Waiting for the next token check feels too slow for something as serious as suspending someone. So the apps can't rely on tokens alone: either the service tells each app, or each app asks the service.
   - **Decided 2026-12-08: the service holds accounts, status and suspension; roles and permissions stay in each app.** "One place" means one place to see everyone, and to suspend or reactivate them. Each app keeps deciding what a person may do inside it. Moving roles into the service may come later, but not now.
4. **One shared database for every app** (the learn approach, extended). It isn't a good fit: it ties every app's storage and deploys together.

Option 2 can be a step toward 3: the stored linked ID is the same thing a central `sub` would be later. But only option 3 meets all three reasons (links, one place to manage users, fewer versions). Options 1 and 2 meet only the first.

## Direction: OAuth, links first (2026-12-24)

OAuth 2.0 is wanted for two things, in this order:

1. **Reliable links between the apps** (the higher need). One app issues logins or permissions that another accepts, as in options 2 and 3 above.
2. **Social sign-in:** Apple, Google, perhaps GitHub and others, not all of them (dyner.z#12).

OAuth covers permission. OpenID Connect, the layer on top of it, covers identity. The links need both.

The rest of this section is the proposed way to get there. The details get settled when the work is picked up.

### One module for options 2 and 3

The provider side could be one opt-in module in this package. Turned on in dyner.z, it gives option 2. Turned on in a central service, it gives option 3. So a dyner.z ↔ intertainment pilot isn't wasted if the central service comes later. *(Proposed 2026-12-31 to replace this: the provider lives in the service's own repo, not in the package. See "The plan taking shape" below.)* Use an established library (Authlib, for example) for the protocol, and keep the accounts, rules and screens here.

### One "linked identities" table

It records "this account is also user X at provider Y", where the provider is one of our apps, Google, Apple or GitHub. Designed for all of them from the start, it makes social sign-in later mostly a matter of adding providers, plus two changes:

- **Accounts without a password.** `hashed_password` is required today.
- **A safe rule for joining an existing account.** A matching email isn't enough: it must be verified on both sides.

### Why links come before social sign-in

Apple's "Hide My Email" gives a person a relay address. Someone who uses it in one app never matches their account in another by email, so social sign-in would make email matching weaker than it is now.

### Apple's rule

App Store guideline 4.8 covers App Store apps, not websites. An app that uses a third-party login for the main account must also offer one that collects only name and email, lets people hide their email, and doesn't track them for advertising without consent. Sign in with Apple qualifies. So an iOS app would add it in the same release as its first social login. Linking an existing account to another of our apps shouldn't trigger the rule, since it isn't how the person signs in. **Reread the current text before building:** the exact wording wasn't confirmed on 2026-12-24.

### Before the pilot

- **CI** (#12).
- **Revoking tokens** (#7) and **rate limiting** (#6). Both matter more once one login opens several apps.
- **Public/private key signing** for tokens other apps check. Tokens are signed with a shared secret (HS256) by default, and anyone who can check such a token can also forge one.

### Releasing it to a few apps first

- **Off by default,** like scopes (#70), so other apps see no change.
- **A pre-release** (`v0.10.0rc1`, for example) pinned only by the pilot apps. The others stay on the stable release.
- **No long-lived second branch:** every security fix would have to be made twice.
- A database migration still reaches every app that upgrades, even with the feature off.

### Descope as a checklist

[Descope](https://www.descope.com) is a commercial identity service. Switching to it isn't the plan, since building our own is the point of this package, but its feature list is a useful checklist. A feature gets added only when one of the apps needs it.

- **Worth borrowing:** acting as an identity provider, merging duplicate accounts, an audit log, passkeys or magic links, authenticator-app MFA (at least for admins).
- **Not needed:** a visual flow builder, company SSO and SCIM, fine-grained authorization, connectors.
- **Maybe later:** logins for AI agents (MCP), which build on OAuth.

## A small service first, or the full one at once? (2026-12-31, undecided)

On 2026-12-29 we suggested running the pilot through "a small version" of the central service rather than making dyner.z the provider. Manzoor asked what "small" would leave out, and whether building the full service at once makes more sense. This section compares the two. **Nothing is decided yet.**

### What "small" can and can't mean

Taken literally, "small" is a service that gives each person a permanent ID and lets dyner.z and intertainment link accounts through it, and nothing more. That doesn't quite work. To approve a link, the person signs in to the service, so they need an account there. If that account has its own password, they now have a third one, which is the opposite of the goal.

So the realistic small version is **option 3 for two apps only**: dyner.z and intertainment sign in through the service, and the other apps stay as they are. The useful split isn't fewer features now and more later. It's **the full model, rolled out one app at a time.**

### Hard to change later: decide before the pilot

These shape every later app, so they should be designed for the full service even if they're built minimally:

- **The permanent ID's format and the service's address (issuer).** Links and every app's profile rows are keyed on them.
- **Key signing and rotation:** how apps check tokens. This is the contract between the client library and every app.
- **The rule for joining an existing account:** the email must be verified on both sides. Merges are hard to undo.
- **How a suspension reaches the apps:** the service tells each app, or each app asks the service. The leaning is toward immediate (2026-12-08). This shapes the client library, even with only two apps using it.
- **Where Orbit's per-tenant accounts fit (#70).** It doesn't need solving now, but the ID model shouldn't rule it out.

### Can safely come later

- The other apps, one at a time, each in its own session.
- Merging duplicate accounts across all the apps.
- One place to see and manage every user.
- Social sign-in, which builds on the linked-identities table.
- Passkeys, authenticator-app MFA and an audit log.

### The two strategies

**The full service in one go:**

- One password and one admin view sooner, in theory.
- But every app changes at once, every app's accounts are merged at once, and nothing is usable until the whole thing is done.
- It becomes the single point of failure for every login before it has proved itself.
- It cuts against the workspace rule that each project's changes happen in its own session.

**Staged (the pilot first, then one app at a time):**

- The first step puts only two apps at risk, and tests the hard parts with real users: the protocol, key signing, linking and suspension.
- Each later app is a routine upgrade, like a package release rolling out.
- The risk is drift. A shortcut taken in the pilot (a hard-coded ID, skipped key rotation, no plan for suspension) becomes something every later app inherits. The guard is the "decide before the pilot" list above.

**Either way,** once dyner.z signs in through the service, the service is production-critical. A small version still needs backups, monitoring, and a plan for when it's down.

### Suggestion (not decided)

Treat it as one decision: **build the central service, staged by app.** Settle the "decide before the pilot" list, then build only what the pilot needs. That would also answer the earlier question in favour of the central service rather than dyner.z as the provider. dyner.z as the provider only makes sense if the central service might never be built, and the three reasons above (links, one place to manage users, fewer versions) suggest it will be.

## The plan taking shape (2026-12-31, proposed, close to decided)

Manzoor agrees with "the full model, rolled out one app at a time" and with treating it as one decision: **build the central service, staged by app**. The points below aren't final yet, except the name.

### The name: `users.intrnauts.io` (decided 2026-12-31)

### Rollout order

The first step is no longer a "dyner.z ↔ intertainment pilot". Instead, apps join the service one at a time:

1. **intertainment.** It's already on v0.10.0, low stakes (Manzoor's own app) and already where suspension and deletion fixes get tested. Its iOS app tests native sign-in early.
2. **A simple second app, probably chakri.** It's web only and upgrades quickly. It probably shares at least one account with intertainment, so the rule for joining an existing account gets a small first test before dyner.z.
3. **dyner.z.** It's the most complex app (many clients, its own tokens, roles coming in dyner.z#689) and probably has the most outside users, so it joins a service that has already been proven.
4. **The rest in any order.** sites waits until sites#29 settles whether accounts are per site, which is the same question as Orbit's scopes. learn waits until it's on Python 3.12 and caught up generally.

What this order costs:

- **Links between apps are first used at app 3.** Until then, nothing calls another app on a user's behalf. The design for app-to-app tokens must still be settled before app 1, or its gaps would show up only after two apps depend on it. Meanwhile intertainment keeps its email-based link to dyner.z, then switches to the shared ID when dyner.z joins.
- **Social sign-in for dyner.z (dyner.z#12) comes no earlier than app 3.**

Each app must be on the current release when it joins. Finishing the v0.10.0 rollout (dyner.z#688, sites) can happen in parallel.

### Its own repo and board

The service is a deployed app, not a library, so it gets its own **private** repo, **`users-service`** (name decided 2026-12-31), and GitHub Projects board, following the workspace standard: owned by `intrnauts`, issues first, session records, merged branches deleted automatically.

- It installs this package at a pinned version, like every other app.
- Deployment details (domain, Dokploy setup, which apps it trusts) stay out of this public repo.
- The rollout's parent issue could live there, with a sub-issue in each app's repo.
- Hosting it is work for the dokploy project (`apps.json`, backups, monitoring), done before intertainment depends on it.
- The repo has to exist before work on the service starts. Key signing (below) doesn't need it.

### What goes in the package and what goes in the service

Since no app will be the provider, the provider no longer needs to be a module in this package:

- **This package:** accounts, passwords and email as today, plus the **client piece** every app uses to check the service's tokens (public/private key signing) and to receive suspensions.
- **The service repo:** the OpenID Connect provider (built on an established library such as Authlib), the one place to manage users, and the deployment.

That keeps the package smaller for the apps that pin it, and the client piece should change less often than the full package. The trade-off is that the provider code needs its own CI in the service repo.

### OpenID Connect from the start

The service talks OpenID Connect from day one: no home-grown protocol first, and no app acting as the provider. Two different meanings of "opt-in":

- **In the service:** not optional. Signing in through OpenID Connect is the only way in. It's what the service is for.
- **In the package:** the client piece stays **off by default** until each app turns it on, like scopes (#70). Otherwise a single release would force every app onto the service at once, which is the "all at once" approach this plan avoids.
- **Once an app has joined:** its own password login is switched off, so there aren't two ways in with two sets of rules. How admins get in when the service is down is still to be settled.

## Open questions

- Is "keep it simple" still worth more than managing users in one place and keeping fewer versions in step?
- How would each app hear about a suspension at once: the service calling each app, or each app checking with the service on every request?
- Which links matter first: dyner.z ↔ intertainment (proposed as the pilot), then intertainment ↔ learning?
- Should linking always need the user's approval, or is "same verified email" enough?
- How would Orbit's scopes and a global identity live side by side? The same question for the sites, if they move to separate accounts per site (sites#29).
- ~~The name: `id.intrnauts.io` or `users.intrnauts.io`?~~ **Decided 2026-12-31: `users.intrnauts.io`.**
- ~~The service repo's name (`users` is the package's).~~ **Decided 2026-12-31: `users-service`, private.**
- Hosting: would it sit on the Dokploy VPS with the apps?

## When it's time to build

Not started, and not planned yet. Building it isn't only work in this repo: every app that uses the package will need its own changes (signing in through the service, keying its data by the new ID, merging existing accounts, reacting to suspensions). When the time comes, track it as one parent issue here with a sub-issue in each app's repo.

## Related

- users: #103 (the issue for this), #12 (CI), #7 (revoking tokens), #6 (rate limiting), #70 (scopes), #24 (a reset marks the address verified)
- intertainment: #17 (microlearn integration), intertainment-be#75 (passing the dyner.z `user_id`)
- dyner.z: #12 (Google / Apple sign-in)
- sites: #29 (separate accounts per site), #33 (upgrade to v0.9.1)
