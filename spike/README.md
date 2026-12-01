# The spaces spike, on a laptop

Spike tooling, not for `main`. It runs `featherreader --spaces-spike` (see
[`src/spaces_spike.rs`](../src/spaces_spike.rs)) against a real PDS, from a
Docker container on your laptop, to answer the questions the atproto spaces
documentation leaves open before FeatherReader's private-feed design is frozen.

**What it touches:** one throwaway account. Each round writes a test
subscription (a fake private-feed URL, never fetched) into a personal space in
that account and deletes it again; the cleanup round deletes the space.

## How it signs in

The app runs with `FEATHERREADER_PUBLIC_URL=http://127.0.0.1:8080`, which makes
it atproto's **loopback dev client**: a public client whose `client_id` is
`http://localhost?redirect_uri=…&scope=…`. The PDS never fetches anything from
your laptop, so there is no tunnel and no published metadata. Your browser
follows the redirect back to `127.0.0.1`.

The image's Caddy front end is skipped (it refuses every request that lacks
the edge proxy's secret header); the app is started directly instead.

## You need

- Docker (Docker Desktop, OrbStack, Colima or plain Docker on Linux) with
  BuildKit, which is the default.
- `openssl` and `curl`.
- A **throwaway account** on a PDS with spaces enabled. bsky.social has them
  (public beta, 2026-12-01). You need its **DID**, not its handle: it is on
  the account's profile in most clients, or
  `curl -s "https://bsky.social/xrpc/com.atproto.identity.resolveHandle?handle=<handle>"`.
- Port 8080 free on 127.0.0.1, or set `SPIKE_PORT`.

## Run it

From the repository root, on the spike branch:

```sh
spike/run.sh build                    # featherreader:spike from this checkout
spike/run.sh setup did:plc:…          # spike/work/ with fresh secrets
spike/run.sh round a
spike/run.sh round b
spike/run.sh round c
spike/run.sh round d                  # untick the spaces permission at consent
spike/run.sh round cleanup
spike/run.sh results                  # the five results.md files
```

Each round starts the app, waits while you sign in at `http://127.0.0.1:8080`,
runs the probes, then waits while you **sign out** (that revokes the round's
session) and stops the app.

| Round | Scope (`rounds/*.env`) | At consent | Why |
|---|---|---|---|
| a | `atproto transition:generic` | approve | Today's scope: what a space call does without a grant |
| b | a + every space parameter explicit | approve | The scope the feature would ship; creates the space |
| c | a + bare `space:community.lexicon.rss.library` | approve | The defaults, against the space b left |
| d | as b | **untick spaces** | What a declined grant looks like |
| cleanup | as b | approve | Deletes the space |

Order matters: c's bare scope cannot create a space, so b runs first.

## What comes out

`spike/work/data/spaces-spike/<round>-<time>/`:

- `results.md`: the probe table, with what a pass looks like for each.
- `NN-<call>.json`: every request and response. Tokens and DPoP proofs travel
  only in headers and are never written.

The app's log for each round is in `spike/work/logs/`. Send the `results.md`
files (and the captures, if a probe needs a closer look) back for the
write-up.

## Afterwards

```sh
spike/run.sh teardown                 # deletes spike/work/: secrets, sessions, captures
```

Copy the results out first. Then delete the throwaway account if you like.
The session tokens were DPoP-bound to keys that teardown deletes, so they are
unusable even before they expire.

`spike/work/` is git-ignored: `base.env` holds the cookie secret and the
session encryption key.
