# Handoff: run the atproto spaces spike in a cloud container

You are running a one-off experiment for FeatherReader, a Rust feed reader that
stores each user's subscriptions as records in their atproto PDS. atproto
**spaces** (permissioned, non-public records) reached public beta on
2026-12-01. This spike answers the questions the spaces docs leave open,
against a real PDS. **You run all of it, sign-ins included, inside your own
container, and you change no code.**

This replaces `spike/HANDOFF.md` for a cloud run. That file assumed a Mac with
Docker and a human at the browser; read it for background, but follow this one.

## Why everything runs in your container

The app signs in as atproto's **loopback dev client**: after consent, the
authorization server redirects the browser to `http://127.0.0.1:<port>/…`. So
the browser and the app must be on the same machine. Run the app, a headless
browser and the probes all in your container. Do not try to reach anyone's
laptop, a tunnel or a public URL.

## Where things are

- Repo: `github.com/justin-stanley/feather-reader`, branch
  `claude/spaces-integration-plan-gg4lrp`, at its head.
- The spike code is as of `45b34d7`. Later commits change only documentation.
  If `git diff 45b34d7 -- src spike/run.sh spike/rounds Dockerfile` prints
  anything, stop and report.
- Read first: `spike/README.md` (the runbook and round table), `spike/run.sh`
  (what each round does; you replicate it without Docker, below), and the top
  of `src/spaces_spike.rs` (probes P1 to P12).

## The account

- Handle `infinitetavern.gg`, DID **`did:plc:vxwgn77hp5ikvbiggm5es3rv`**, on
  `https://stropharia.us-west.host.bsky.network` (a bsky.social PDS). It is an
  unused bot account the owner has approved for this spike. Use no other.
- The password is in the environment variable **`SPIKE_BSKY_PASSWORD`**. Type
  it only into the password field of the Bluesky sign-in page. Never print,
  log, screenshot, commit or write it to a file. Take no screenshot while the
  field is filled in. If the variable is unset, stop and report.
- If sign-in asks for an email code or any second factor, stop and report:
  nobody can supply it.

## What the container needs

- Rust 1.99 (what the Dockerfile builds with) and a C toolchain.
- `openssl`, `curl`, `python3`.
- A headless Chromium you can drive, e.g. Playwright for Python
  (`pip install playwright && playwright install --with-deps chromium`).
- Outbound HTTPS to: `bsky.social`, `*.bsky.network`, `plc.directory`,
  `crates.io` and `static.crates.io`, `github.com`, and whatever host your
  browser install downloads from. If any is blocked, stop and report which.

## Steps

1. **Build:** `cargo build --release --locked --bin featherreader` from the
   repo root. Several minutes.
2. **Setup:** `spike/run.sh setup did:plc:vxwgn77hp5ikvbiggm5es3rv`. It needs
   only `openssl` and writes `spike/work/base.env` with fresh secrets. Never
   print, paste or commit that file.
3. **Rounds, in this order: `a`, `b`, `c`, `d`, `cleanup`.** Order matters:
   c's scope cannot create a space, so it uses the one b made, and cleanup
   deletes it. Scope file: `a.env`, `b.env`, `c.env`; `b.env` for `d` and
   `cleanup`.

### One round, without Docker

`R` is the round, `SCOPE` its file, `PORT=8080` (any free port; use it
everywhere). Run from the repo root so the app finds `static/`.

```sh
DID="$(sed -n 's/^FEATHERREADER_ALLOWED_DIDS=//p' spike/work/base.env)"
mkdir -p spike/work/data spike/work/logs
set -a; . spike/work/base.env; . "spike/rounds/$SCOPE"; set +a
export FEATHERREADER_BIND=127.0.0.1:$PORT \
       FEATHERREADER_PUBLIC_URL=http://127.0.0.1:$PORT \
       FEATHERREADER_DB=$PWD/spike/work/data/featherreader.db \
       FEATHERREADER_OAUTH_KEY_PATH=$PWD/spike/work/data/oauth-signing-key.json \
       FEATHERREADER_ENV=prod \
       FEATHERREADER_TRUSTED_IP_HEADER=cf-connecting-ip \
       RUST_LOG=info
LABEL="$R-$(date -u +%Y%m%dT%H%M%SZ)"
target/release/featherreader > "spike/work/logs/$LABEL.log" 2>&1 &
APP=$!
until curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null; do sleep 1; done
```

Note: `base.env` sets `FEATHERREADER_BIND=0.0.0.0:8080` for Docker. The
`export` after it overrides that to loopback; keep that order.

Then:

1. **Sign in with the browser.** Open `http://127.0.0.1:$PORT` (not
   `localhost`), start sign-in, enter the handle, then the password on the
   Bluesky page. At the **consent screen**: save a screenshot and the page
   text as `spike/work/logs/$LABEL-consent.png` and `.txt` (P2 evidence:
   what the account holder is shown), then
   - rounds **a, b, c, cleanup:** approve everything asked;
   - round **d:** untick the spaces permission and approve the rest. If the
     screen offers no separate spaces option, record that, approve nothing,
     and skip d.
2. **Wait for the app** to log `OAuth login OK; session cookie set`.
3. **Probe** (add `--cleanup` only in the cleanup round), with the same
   environment exported:
   ```sh
   target/release/featherreader --spaces-spike "$DID" \
     --out "spike/work/data/spaces-spike/$LABEL"
   ```
   Do not use the app in the browser while the probes run; the two share one
   session row.
4. **Sign out** with the app's own sign-out control in the browser. It revokes
   the round's session at the PDS; wait for `rust OAuth session revoked at the
   PDS` (or `revoke failed`, which you record) in the log.
5. **Stop the app** (`kill $APP; wait $APP`) and use a **fresh browser
   context** for the next round, so no cookie or PDS sign-in carries over.
6. **Read that round's `results.md`** and check the stop conditions before the
   next round.

## Stop conditions

Stop and report straight away if:

- **P9 shows a privacy failure:** "public repo.getRecord" or "space.getRecord,
  no auth" answered **200**, or "public repo.listRecords" says the rkey was
  **FOUND**. Then run only the cleanup round, so nothing stays in the account,
  and report.
- **The probes exit 2 twice in a row** for the same round. "no OAuth session"
  means the sign-in didn't complete; one retry is fine.
- **Repeated 5xx answers** from the PDS, or anything that touches an account
  other than `did:plc:vxwgn77hp5ikvbiggm5es3rv`.

These are results, not failures. Record them and carry on: a refusal from
`createSpace`, `listSpaces` or `deleteSpace`; P8's write to an undeclared
collection being refused; round a refused on every space call.

The spike guesses three request shapes the docs did not confirm: the
`listSpaces` query parameters, the `deleteSpace` body, and the personal-policy
`$type`. If one fails, **do not edit the code to make it pass.** Report it.

## Before you report

- `grep -rlE "DPoP |eyJ" spike/work/data/spaces-spike spike/work/logs` must
  print nothing (no tokens in captures or logs).
- `grep -rlF "$SPIKE_BSKY_PASSWORD" spike/work` must print nothing.

## The report

Your final message is the report; the owner reads it in your transcript. Give:

1. The commit you built from (`git rev-parse --short HEAD`), the PDS
   (`session.aud` in `results.md`) and the date.
2. For each round: the requested and granted scopes, what the consent screen
   listed (from your saved text), and the full `results.md` table.
3. A short per-probe answer, citing rounds:
   - P2: what was granted, against what was requested?
   - P3: what does a space call get with no space grant?
   - P5: which `createSpace` body worked?
   - P6: was `community.lexicon.rss.library` accepted, unpublished?
   - P7: did the record lifecycle work?
   - P8: was the undeclared collection refused?
   - P9: did anything leak to the public?
   - P11: does the authorization server advertise spaces?
   - P12: did cleanup work?
   - Round d: what does a declined grant look like?
4. Anything you skipped, and why.

## Do not

- Push, tag, open a PR, or commit anything. `spike/work/` must never leave the
  container.
- Change `src/` or `spike/` files.
- Touch staging (`staging.feather-reader.com`), production or the homelab.
- Run `--revoke-all-sessions`. Signing out in the browser revokes each round.
- Use any account but `did:plc:vxwgn77hp5ikvbiggm5es3rv`.
