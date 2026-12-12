# Handoff: run the atproto spaces spike on this Mac

You are running a one-off experiment for FeatherReader, a Rust feed reader that
stores each user's subscriptions as records in their atproto PDS. atproto
**spaces** (permissioned, non-public records) reached public beta on
2026-12-01. FeatherReader wants to put private feed URLs in a space, and the
spaces docs leave several questions open. This spike answers them against a
real PDS. Your job: build the image, run five rounds with the human, collect
the results and report them. **You are not changing code.**

## Where things are

- Repo: `github.com/justin-stanley/feather-reader`
- Branch: `claude/spaces-integration-plan-gg4lrp`. Check out its head. The
  spike code is as of `45b34d7`; later commits on the branch, this handoff
  included, change only documentation. If `git diff 45b34d7 -- src spike/run.sh
  spike/rounds Dockerfile` prints anything, stop and ask the human.
- Read first, in this order:
  1. `spike/README.md`, the runbook.
  2. `spike/run.sh`, the commands you will run or replicate.
  3. The top of `src/spaces_spike.rs`, which lists probes P1 to P12 and the
     question each answers.

## Who does what

| Step | Who |
|---|---|
| Create a throwaway account on bsky.social; give you its DID | **Human** |
| `build`, `setup`, starting and stopping the app, running the probes | You |
| Sign in at `http://127.0.0.1:8080` and answer the consent screen, each round | **Human** |
| Sign out in the browser, each round | **Human** |
| Collect and summarise results | You |

Never ask for, type or store the account's password. Use only the throwaway
account, never the human's main account.

## The catch: `run.sh round` needs a terminal

`spike/run.sh round <x>` pauses twice with `read -r _ </dev/tty`. Your shell
has no terminal, so that call fails. Pick one of these:

- **A (simplest):** the human runs `spike/run.sh round <x>` in their own
  Terminal.app window, and you handle build, setup and results.
- **B:** you run each round as the three steps below, asking the human to
  sign in between steps 1 and 2, and to sign out between steps 2 and 3. They
  are exactly what `run.sh` does.

Option B, with `R` the round (`a`, `b`, `c`, `d` or `cleanup`) and `SCOPE`
its file: `a.env`, `b.env` or `c.env`; `b.env` for both `d` and `cleanup`.

```sh
cd <repo root>
DID="$(sed -n 's/^FEATHERREADER_ALLOWED_DIDS=//p' spike/work/base.env)"

# 1. start, then wait for health
docker rm -f fr-spike 2>/dev/null
docker run -d --name fr-spike --user "$(id -u):$(id -g)" \
  -p 127.0.0.1:8080:8080 \
  --env-file spike/work/base.env --env-file "spike/rounds/$SCOPE" \
  -e FEATHERREADER_PUBLIC_URL=http://127.0.0.1:8080 \
  -v "$PWD/spike/work/data:/data" \
  --entrypoint /app/featherreader featherreader:spike
until curl -fsS http://127.0.0.1:8080/health; do sleep 1; done
#    -> ask the human to sign in now; wait for them to say it's done

# 2. probe (add --cleanup ONLY for the cleanup round)
LABEL="$R-$(date -u +%Y%m%dT%H%M%SZ)"
docker exec fr-spike /app/featherreader --spaces-spike "$DID" \
  --out "/data/spaces-spike/$LABEL"
docker logs fr-spike > "spike/work/logs/$LABEL.log" 2>&1
#    -> ask the human to sign out in the browser; wait

# 3. stop
docker rm -f fr-spike
```

## Steps

1. **Prerequisites.** Docker Desktop (or OrbStack or Colima) running, plus
   `openssl` and `curl`. Nothing listening on `127.0.0.1:8080`
   (`lsof -iTCP:8080 -sTCP:LISTEN`); if something is, set `SPIKE_PORT`
   and use that port everywhere, including `FEATHERREADER_PUBLIC_URL`.
2. **Build:** `spike/run.sh build`. A release build, several minutes on
   Apple Silicon; it builds natively for arm64.
3. **Get the DID.** Ask the human for the throwaway account's handle, then
   look it up:
   `curl -s "https://bsky.social/xrpc/com.atproto.identity.resolveHandle?handle=<handle>"`.
   Confirm the DID with the human before going on.
4. **Setup:** `spike/run.sh setup <did>`. This writes `spike/work/base.env`
   with fresh secrets. Never print, paste or commit that file.
5. **Rounds, in this order: `a`, `b`, `c`, `d`, `cleanup`.** Order matters:
   c's scope cannot create a space, so it uses the one b made, and cleanup
   deletes it. Tell the human what to choose at consent each time:
   - **a, b, c, cleanup:** approve everything.
   - **d:** untick the spaces permission, approve the rest. If the consent
     screen has no separate spaces option, say so in the report and skip d.
   - The human must open **`http://127.0.0.1:8080`**, not `localhost`. The
     sign-in redirect only works on `127.0.0.1`.
6. **After each round,** read that round's `results.md` (path below) before
   starting the next one, and check the stop conditions.

## Stop conditions

Stop and report straight away if any of these happen:

- **P9 shows a privacy failure:** "public repo.getRecord" or
  "space.getRecord, no auth" answered **200**, or "public repo.listRecords"
  says the rkey was **FOUND**. Then run only the cleanup round, so nothing
  stays in the account, and report.
- **The probes exit 2 twice in a row** for the same round. "no OAuth session"
  means the sign-in didn't complete; one retry is fine.
- **Repeated 5xx answers** from the PDS, or anything that looks like it
  touched an account other than the throwaway one.

These are results, not failures. Record them and carry on:

- A refusal from `createSpace`, `listSpaces` or `deleteSpace`.
- P8's write to an undeclared collection being refused.
- Round a being refused on every space call.

The spike guesses three request shapes that the docs did not confirm: the
`listSpaces` query parameters, the `deleteSpace` body, and the
personal-policy `$type`. If one of those calls fails, **do not edit the code
to make it pass.** Report the error; the planning session decides the fix.

## What to collect

- Each round's results: `spike/work/data/spaces-spike/<round>-<time>/results.md`.
  `spike/run.sh results` lists them.
- Each round's captures: `NN-<call>.json` in the same folder. Tokens are never
  written to them, but check anyway: `grep -rl "DPoP \|eyJ" spike/work/data/spaces-spike`
  should print nothing.
- Each round's app log: `spike/work/logs/`.

## The report

Reply to the human with:

1. The commit you built from (`git rev-parse --short HEAD`), the PDS (`session.aud` in `results.md`)
   and the date.
2. For each round: the requested and granted scopes, and the full
   `results.md` table.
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

Keep `spike/work/` until the human has the report. Then, with their OK,
run the teardown: `docker rm -f fr-spike; rm -rf spike/work`. The `run.sh
teardown` command pauses for Enter, so don't use it from your shell.

## Do not

- Push, tag, open a PR, or commit anything. `spike/work/` must never be
  committed; it is git-ignored.
- Touch staging (`staging.feather-reader.com`), production or the homelab.
- Change `src/` or `spike/` files.
- Run `--revoke-all-sessions`. It refuses the dev client by design; signing
  out in the browser is how each round's session is revoked.
- Use any account but the throwaway one.
