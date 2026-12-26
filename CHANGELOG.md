# Changelog

Engineering detail, newest first. Covers everything since
0.3.0. Work that has landed on `main` but is not yet tagged appears under
**Unreleased**, when there is any.

Each entry says what changed, the mechanism, and — where a defect is involved —
how it was established rather than assumed. Several entries record that a test
passed while proving less than its name; those are noted, because the
measurement is the load-bearing part.

Versions are git tags (`vX.Y.Z`). A tag publishes to crates.io and ghcr.io;
deploying is separate.

---

## 0.5.3 — 2026-11-27

Moving around the app no longer reloads the page (#345): the next page is
swapped in, and the sidebar keeps its place. **Fixes "Mark all read" in a
folder, which marked every feed read** (#347); it now marks exactly the list
on screen and returns to it. Adds an **All feeds** entry to the sidebar (#346).
Also clears six RustSec advisories (#367), among them a sanitizer fix in
`ammonia`, the only XSS defence for article bodies, and replaces the
unmaintained `chrono` with `jiff`. **Refused private feed URLs no longer reach
the log** (#378): turning a paid feed away had logged its token. Three more
advisories in `serde_json` are cleared (#379), and the production image builds
on Rust 1.100. No schema change: **rolling back to 0.5.2 is seamless.**
Shipped to staging first (#294) as `v0.5.3-rc.1`, then `v0.5.3-rc.2` with the
log fix and the dependency updates, then `v0.5.3-rc.3` with a second `ammonia`
advisory (#398), a stricter log guard (#385) and more dependency updates.

### Upgrade notes

- **No migration, nothing to do.** Nothing since 0.5.2 changes the schema or
  how anything is stored. Timestamps are written byte-for-byte as before
  (pinned by 50 cases recorded from chrono before it was removed; see
  Security), so 0.5.2 reads everything 0.5.3 writes, and back.
- The upgrade-boot gate starts from 0.5.2 (#357), the release production runs.

### Fixes

- **"Mark all read" in a folder marked every feed read** (#347). The form
  carried only a feed scope, so a folder view posted a bare `/read-all`, which
  the handler reads as "everything". The form now carries the list's whole
  scope (feed or folder) and view, and the handler resolves it through the
  same `scope_urls_for` / `scoped_feed_ids` as the list it sits on, so it
  marks exactly the feeds on screen. It then returns to that same list rather
  than to `/` or `/?feed=`, which dropped the folder and the view. Established
  by a test that marks a folder read with feeds in another folder and outside
  any folder: it marked all three before the fix and one after. The scope,
  the redirect and the form's action were each mutated in isolation, and each
  mutation fails the tests.
- **The rail keeps its scroll position across page loads** (#345, #347).
  Every navigation is a full page load, which rebuilt the rail scrolled to the
  top, so picking a feed far down a long list, or marking all read, threw the
  reader back to the top of it. `keyboard.js` saves the position per tab
  (`sessionStorage`) on `pagehide` and puts it back on load; without storage
  the rail starts at the top, as before. Checked in Chromium across a real
  navigation.
- **Refused private feed URLs were written to the log, token included**
  (#378). Refusing a private or paid feed kept its token out of the cache
  and the PDS, then logged the URL in the line saying so. Nine sites in
  `web.rs` did it or could:
  - the privacy refusals at add, after autodiscovery (the resolved URL, the
    likeliest real token), at rename, and on OPML import;
  - the non-storable refusals at repoint and after autodiscovery;
  - both `at://` paste refusals;
  - the add path's resolve failure, whose error also quotes the input.

  `feed::LoggedUrl` prints `<private feed url>` unless the URL is
  recognisably public: an `at://` URI, or one that parses as http(s), that
  the classifier calls public. It fails closed because the classifier
  doesn't: it calls a string it can't parse public, so a tokened URL pasted
  without its scheme was logged in full. The sites that have just matched
  `Private` log the marker directly. Each site's test captures that
  request's log output and asserts the refusal was logged, the token is
  absent and the marker is present; all failed before the fix.

  **Anything but printable ASCII is redacted too, since rc.3** (#385).
  `LoggedUrl` prints the raw string, but `url::Url` strips tabs and newlines
  before parsing, so `https://e.example/feed\nWARN …` classified public and
  could forge a log line; bidi overrides and U+2028/2029 survive the parse and
  reorder or split one. A non-ASCII public URL now loses its log line's URL,
  and nothing else. Three seeded tests sample 50,000 inputs, and removing the
  guard or a key from the classifier fails them. Found in
  planning private feeds (`design/SPACES-INTEGRATION.md` on the spaces
  branch). Other log lines that print feed URLs are left to that work, which
  brings private URLs into the cache.

### Changes

- **Moving around the app no longer reloads the page** (#345). The reader's
  list, an entry and the manage page boost their links and forms with the
  htmx already in the page: the next page is fetched and swapped in, and the
  address bar and history follow. The rail keeps its place across the swap.
  `HX-Boosted` requests get the response a plain browser gets, so a handler's
  fragment branch can never blank a page (a test sends one to the mark-read
  handler, and fails with the old check). htmx keeps no page snapshots:
  they would copy article text into localStorage, so back and forward reload
  the page. The OPML export, a download, is not boosted; links that open
  elsewhere never were. `keyboard.js` now looks its elements up when an
  event fires, since a swap replaces them. Checked in Chromium on the real
  router: no reload across feed, entry, mark-all-read and back to the list;
  `m` and `?` work on swapped-in pages; the mobile drawer opens and closes
  before and after a swap; back reloads; a 404 shows its page.
  What a page load gave for free is put back by hand (found in review of
  #369):
  - **Focus** moves to the new page's heading, so a screen reader announces
    it and Tab starts there.
  - **Loading feedback:** a thin bar and a dimmed page while the next page
    loads, after a short delay so a fast swap doesn't flicker.
  - **A form that gets no answer** says so, in an alert at the top of the
    page. A link that gets none falls back to a real navigation.
  - **A POST answered with a page** (an error) keeps the address the reader
    was on, so a reload never GETs a POST-only URL and lands on a 405.

- **An "All feeds" entry at the top of the rail** (#346), with the total
  unread count. Leaving a feed or folder scope used to take clicking the brand
  logo. It keeps the current view (All / Unread / Starred).

### CI

- **A browser smoke test** (`Browser smoke (boosted navigation)`): the web
  router on a test fixture, driven in Chromium by
  `scripts/browser-smoke.mjs`. `keyboard.js` and the boost run only in a
  browser, so no Rust test reaches them. Playwright is installed at an exact
  version, outside the tree, with no lifecycle scripts. Removing any one of
  the fixes above fails it. Locally:
  `cargo test --lib browser_smoke -- --ignored --nocapture`.
- **`Swatinem/rust-cache` pinned to its v2.9.3 release commit** (#380). The
  five steps were pinned to a commit no upstream tag carries, and Dependabot
  proposed `master`'s head, also untagged, both labelled `# v2`. The pin is
  now the commit the `v2` tag resolves to, so Dependabot proposes releases.

### Security

- **Six RustSec advisories cleared (#367).** `cargo audit -D warnings` had
  been failing every Dependabot PR since mid-November; `main` had not run CI
  since 2026-10-31, before the advisories were published.
  - **`ammonia` 4.2.4 → 4.2.5 (RUSTSEC-2026-0533).** It sanitizes every
    article body, at ingest and again at render, and the result is emitted
    unescaped, so a mutation-XSS in its SVG/MathML handling was reachable from
    any subscribed feed.
  - `libsqlite3-sys` → 0.40.0 (-0459; `sqlx` 0.9.0 → 0.9.1, and `rusqlite`
    0.43 in the invite bot), `quinn-udp` 0.5.15 → 0.5.16 (-0538), `url`
    2.5.8 → 2.5.9 (-0592, all three workspaces), `rustix` 1.1.4 → 1.1.6
    (-0486, invite bot).
  - **`chrono` is gone (-0543, unmaintained)**, replaced by `jiff` in all
    three workspaces rather than ignored. `feed-rs` 3.0 → 3.1, which already
    uses `jiff`, and `sqlx`'s `chrono` feature dropped. Every timestamp is
    formatted and parsed in one module, `src/time.rs`, because the store
    compares them as strings: a stray fractional second would sort wrong and
    fail nowhere. chrono's behaviour was recorded before removal, as 50 cases
    the parser still has to match. Two differences, both deliberate: a leap
    second (`:60`) reads as `:59`, and `9999-12-31T23:59:59Z`, past `jiff`'s
    range, is refused rather than clamped.
- **`serde_json` → 1.0.157 (RUSTSEC-2026-0649, -0650, -0659; #379)**, in all
  three workspaces: root and bench were on 1.0.154, the invite bot on 1.0.150.
  The advisories (2026-12-06): parsing a `Value` from untrusted input can
  overflow the stack (-0650), which is the reader's case, since feeds, PDS
  records and OAuth metadata are all untrusted JSON; a `RawValue` read from a
  map skips validation (-0649); a `bool` map key can produce a non-UTF-8 error
  message (-0659).
- **Yanked releases replaced (#379):** `serde`, `serde_core` and
  `serde_derive` 1.0.229 → 1.0.230, `pin-project-lite` 0.2.17 → 0.2.19,
  `ecdsa` 0.17.0 → 0.17.1. `cargo audit -D warnings` fails on a yanked
  version, which had turned every PR's audit jobs red.

- **`ammonia` 4.2.6 → 4.2.7 (RUSTSEC-2026-0716; #398), for rc.3.** A
  `javascript:` URL gets through when a sanitizer allows the `math` and `set`
  tags and `href` on `set`. FeatherReader calls `ammonia::clean`, whose
  defaults allow neither tag, so it was not exposed; the update keeps
  `cargo audit -D warnings` green.

### Dependencies

- Production image (#358, #359): `debian:bookworm-slim` and `rust:1.99-bookworm`
  re-pinned to new digests. CI doesn't build the production image, so the rc
  tag's `release-image.yml` run is the first build on them.
- Bench image (#360, #361): the same two bases, re-pinned.
- Actions (#366): eight updates, among them `docker/login-action` 4.7.0 →
  4.8.0 and `ossf/scorecard-action` 2.5.0 → 2.6.0; `github/codeql-action`,
  `actions/dependency-review-action` and `taiki-e/install-action` re-pinned.
- **Production image, for rc.2 (#382, #375):** the build stage moves from
  `rust:1.99-bookworm` to `rust:1.100-bookworm`, so 0.5.3 is compiled by a
  newer Rust than rc.1 was; `caddy` 2.11.7 → 2.11.9; `debian:bookworm-slim`
  re-pinned again.
- Crates (#381): `ammonia` 4.2.5 → 4.2.6, `anyhow` 1.0.105, `flate2` 1.1.11,
  `hickory-resolver` 0.26.4, `jiff` 1.1.1, and `rcgen` 0.14.12 (tests only).
- Actions (#372): `github/codeql-action` 4.39.3 → 4.39.5,
  `taiki-e/install-action` 2.90.6 → 2.90.11, `anchore/sbom-action` 0.24.3 →
  0.24.4.
- **Crates, for rc.3 (#400):** `tokio` 1.54.1 → 1.55.0 (with `mio` 1.2.1 →
  1.2.6), `tracing` 0.1.45, `tracing-subscriber` 0.3.24, `siphasher` 1.0.5,
  `libc` 0.2.192.
- Actions, for rc.3 (#393): `github/codeql-action` and `taiki-e/install-action`
  re-pinned.

### Docs

- **The release-candidate procedure is written down** (#294, #401), in the
  README's Releasing section.
- `docs/lexicon.md` said a rename drops another client's fields from a
  subscription. It hasn't since #272; only readState still loses them (#401).
- The three `unsafe` blocks' SAFETY comments now argue their contracts (#395).

## 0.5.2 — 2026-10-31

Article bodies are now stored compressed only (#336, step 2 of 2), and a
one-time sweep after boot converts the older rows. Bodies take about 2.8×
less space, and they are most of the database, so the same space holds far
more feeds. Nothing a reader sees changes.
**Roll back to 0.5.1, not 0.5.0.** Also clears three RustSec advisories, among
them a non-constant-time bignum in the OAuth signing key's curve crate (#354),
and brings the build and CI images and actions up to date. **Fixes sign-in**,
which did nothing in Chrome and on iOS: the sign-in form's redirect to the
PDS was blocked by the app's own CSP. Shipped to staging first (#294) as
`v0.5.2-rc.1`, where the sign-in bug was found, then `v0.5.2-rc.2`.

### Upgrade notes

- **Bodies are stored compressed only (#336, step 2 of 2). Roll back to 0.5.1,
  not 0.5.0.** New bodies go into `entries.content_z` alone, tagged as the
  only copy, with `content_html` NULL. A one-time sweep, three minutes after
  boot, converts every older row the same way and then reclaims the space.
  - **Rolling back to 0.5.1 works**: it reads compressed-only rows (step 1
    already did), and its own writes go back to storing both copies, which
    this release sweeps again on its next boot.
  - **Rolling back to 0.5.0 is not supported once 0.5.2 has run at all**, not
    only once the sweep has: from the first poll, every body 0.5.2 stores is
    compressed-only, and 0.5.0 never reads `content_z`. Under 0.5.0 those
    bodies show as empty. It doesn't crash and deletes nothing, but a re-poll
    doesn't reliably bring a body back: a `304` changes nothing, and an item
    that has left its feed is never re-stored. **The recovery is upgrading
    again** (to 0.5.1 or 0.5.2), which shows every body. One thing is not
    undone: a body the publisher removed while 0.5.0 ran reappears, because
    0.5.0 leaves the compressed copy behind and a sole copy can't be told from
    a current one. The upgrade-boot gate tests 0.5.1, which is where
    production is.
  - **Cost:** one short write per stored body, in batches of 200 with a pause
    between, and one compression each (~70 µs). On feather-reader.com that is
    a few thousand rows and seconds. Leftover copies are cleared first, in a
    separate pass of 200-row windows. A boot with no plain body left to
    convert does neither, so a converted database pays one scan of the
    entries' row headers per boot and reads no bodies.
  - **A plain body over 2 MiB stays plain.** Only a row stored before the
    ingest bound (#205) can be that large. The reader decodes a compressed
    body only up to that bound, so converting one would destroy it.
  - **Where the space comes back:** in an `auto_vacuum = INCREMENTAL` database
    (new databases, or after `--migrate-auto-vacuum`), `reclaim` shrinks the
    file. In `NONE` mode the freed pages stay on the freelist and are reused by
    later writes; the DB-size watermark measures used pages, so the capacity
    comes back either way, but the file on disk only shrinks in INCREMENTAL.

### Changed

- **Stored bodies are compressed only (#336, step 2 of 2).** `insert_entries`
  writes `content_z` with `body_codec::encode_sole` (tag `2`, "the only copy")
  and `content_html` NULL. A one-shot task (`run_body_compaction`, not a loop:
  once every row is converted there is nothing left to do) first checks that
  any plain body is left to convert (`store::compressible_plain_bodies_exist`)
  and otherwise does nothing. It then clears leftover beside-copies whose
  plain copy is gone, in id windows of 200 (`store::clear_beside_copies_batch`;
  telling the tags apart reads each compressed body, so one statement would
  read nearly the whole table under the write lock), then pages through rows
  that still have a plain body within the 2 MiB bound with
  `store::compact_bodies_batch`: it **re-derives** each
  compressed copy from the plain one (an existing tag-1 copy may be stale from
  a rollback), compresses on the blocking pool, and converts a row only if its
  plain copy is still the one it read, so a concurrent poll's write wins. It
  checks for shutdown between batches and resumes on the next boot; when it
  finishes it runs `reclaim`. A test plants a poll's write between the
  sweep's read and its write and checks the newer body survives; without the
  guard it doesn't. Seven mutations of the write path and the sweep each fail a
  test, and three more for the review fixes (no size bound, no gate, an empty
  clearing window). Tests that read stored bodies now read them
  through `Entry`, the way the reader does; two whose fixtures assumed plain
  storage were adjusted (an over-size body is planted as a plain row, which is
  the only way one can exist; the reclaim test uses incompressible bodies).

### Fixed

- **Sign-in did nothing after "Continue"** in Chrome, and on iOS (WebKit).
  `POST /login` answered with a `303` straight to the PDS's authorization
  endpoint, and the CSP's `form-action 'self'` applies to where a form
  submission ends up, redirects included. So the browser refused the
  cross-origin hop silently and the sign-in page stayed put. A comment in
  `start_oauth` had assumed the directive ignores redirects. It now answers
  with a page (`continue_to_pds`, `login_continue.html`) that sends the browser
  on with a meta refresh, plus a link. A refresh is a new navigation, not the
  form's, so the CSP stays as strict as it was. The page is `no-store`, since
  its URL carries the login's `request_uri`.
  - **Found on staging** (2026-10-31): each attempt pushed its authorization
    request, and the PDS accepted it (`201`), but no callback ever came back.
    In Chrome, the page's `securitypolicyviolation` event reported
    `form-action`, enforced.
  - **Checked in Chrome** against the same CSP: the `303` is blocked, and the
    rendered page goes through to the URL with its query intact.
  - **Production (0.5.1) has the same code and CSP**, so the same failure is
    expected there for new sign-ins in these browsers. Existing sessions are
    unaffected.
  - Tests drive `oauth_started`, the success branch of `start_oauth`: the
    answer is `200` with no `Location`, it carries the `SameSite=Lax`
    browser-binding cookie, both the refresh and the link decode to exactly
    the PDS's URL, it is `no-store`, and a hostile URL stays inside its
    attributes. `GET /login?handle=` takes the same path.

### Security

- **RUSTSEC-2026-0385, -0386 and -0387 (#354).** `cargo audit` failed every
  run from 2026-10-25.
  - `crypto-bigint` 0.5.5 (-0387, timing variability in operations meant to
    be constant-time) came in through `p256` 0.13, the OAuth client's ES256
    signing key. **`p256` 0.13 → 0.14**, on `crypto-bigint` 0.7.
  - `ctutils` 0.4.2 → 0.4.7 (-0385, via `digest`).
  - `tokio` 1.53.0 → 1.54.1 in the invite bot (-0386).
- `p256` 0.14 dropped the `jwk` feature, so the key file's JWK encoding moved
  into `src/oauth/keys.rs`. Coordinates are decoded and `d` encoded with
  constant-time `base64ct`, as 0.13 did, and a private JWK whose `x`/`y`
  don't match `d` is still refused. **The key file format is unchanged.**
  Tests pin the encoding byte-for-byte to a key `jose` exported, and cover
  leading-zero coordinates, non-canonical and padded base64, and every
  malformed member. The signing code compiled unchanged.

### CI

- **The upgrade-boot gate starts from 0.5.1 (#343)**, the release production
  runs.
- **The upgrade-boot gate now checks that bodies render, not just that the
  app boots.** Step 2 seeds a plain body as releases before 0.5.2 stored it.
  After the candidate migrates, a compressed-only body is planted as 0.5.2
  stores it. The candidate boot and the rollback boot must each serve both
  entry pages with their bodies, fetched as `FEATHERREADER_DEV_DID` (given
  beta access and a cached `sub_ref`, since the gate has no network). Before
  this, the seeded entry had no body and the scheduler was off, so nothing
  read a stored body. Checked both ways: 0.5.1 → 0.5.1 passes, and with 0.5.0
  as the previous release it fails on the compressed-only body, which is the
  unsupported rollback the upgrade notes describe. The compressed-only row is
  written by the script (Python's `zlib`, raw deflate), so the gate checks the
  stored format a rollback must read, not this build's own encoder; unit tests
  cover `encode_sole`. Each page fetch now has a timeout.

### Dependencies

- Build images (#350): `rust` 1.94 → 1.99 (bookworm), `caddy` 2 → 2.11.7
  (alpine), `debian:bookworm-slim` re-pinned, all by digest. Dependabot now
  watches them.
- `tokio` 1.53.3 → 1.54.1, `flate2` 1.1.9 → 1.1.10, `libc` 0.2.190 → 0.2.191
  (#351).
- Actions (#352): `taiki-e/install-action` 2.87.29 → 2.87.32,
  `github/codeql-action` 4.39.0 → 4.39.1, `rust-lang/crates-io-auth-action`
  1.0.5 → 1.0.6, `docker/login-action` 4.6.0 → 4.7.0. `Swatinem/rust-cache`
  re-pinned (#353).

## 0.5.1 — 2026-10-20

Article bodies are now also stored compressed, beside the plain copy (#336,
step 1 of 2): deflate at level 6, about 2.8× smaller on real bodies. Nothing
reads the compressed copy yet while the plain one exists, so this release
changes nothing a reader sees; it puts the codec and the second copy in place
so the next release can drop the plain copy and get the space back. One schema
column, which 0.5.0 never names. Also records the #263 capacity results and
the production evidence for `private_key_jwt` and revocation (#262). Shipped
as `v0.5.1-rc.1` to staging first (#294).

### Upgrade notes

- **Schema: `entries.content_z` (#336).** Added by `ALTER TABLE` on first boot,
  a nullable `BLOB`: each body compressed (a tag byte, then deflate). This
  release writes it **beside** `content_html`, not instead of it; rows written
  before it keep only `content_html`. **Rolling back to 0.5.0 works**: it never
  names the column and finds every body in `content_html`. **Upgrading again
  after a rollback is safe too.** 0.5.0 updates only the plain copy, editing
  a body or clearing one the publisher removed, and leaves the compressed copy
  behind. So the plain copy is always the body when there is one, and a
  compressed copy is the body on its own only if its tag says it was written
  as the only copy, which this release never does (step 2 will). **Cost:** new rows store each body twice for
  one release, about a quarter more database per new entry (bodies are ~73% of
  the file and compress ~2.8×); on feather-reader.com that is ~20 MB, far under
  the 768 MiB watermark. The next release stops writing `content_html` and
  compresses older rows (#336 step 2), which is where the space comes back.

### Changed

- **Stored bodies are also written compressed (#336, step 1 of 2).** `body_codec` stores a body as one tag byte then
  deflate at level 6 (`flate2` on its pure-Rust `miniz_oxide` backend, already
  in the tree). #336's spike measured 2.78× on 3,190 real bodies from 50 feeds,
  ~70 µs to compress a typical body and under a millisecond to decompress the
  worst; zstd was no smaller without a dictionary and needs a C library.
  `insert_entries` compresses every body on the blocking pool before its
  transaction, so neither the write lock nor an async worker is held while
  deflating (a body may be 2 MiB), and keep-stored keeps or replaces both
  columns together. `Entry` is read by hand: **the plain copy is the body
  whenever there is one** (and the compressed copy isn't even decoded then,
  so a view does no extra inflating), and `content_z` alone only where
  `content_html` is NULL **and** its tag says it was written as the only copy. The tag byte now
  carries that as well as the codec: `1` is "beside a plain copy" (written
  here, never the body on its own), `2` is "the only copy" (step 2's rows,
  already decoded here so a rollback from step 2 reads them). Two reviews found
  what each half rules out, both left by 0.5.0 after a rollback: an edited body
  re-stored only in the plain copy (preferring `content_z` showed the
  pre-rollback article), and a body the publisher removed, cleared only in the
  plain copy (treating any NULL plain copy as "compressed only" brought it
  back). Decoding is **complete or
  nothing**: the stream must reach its end marker and use every input byte,
  within `MAX_CONTENT_HTML_BYTES`, and be UTF-8; anything else is no body,
  logged, and the plain copy is used. Two bugs in the first draft were caught
  by its tests: `flate2`'s `Read` adapter returned a truncated stream's prefix
  as if it were the whole body, and decoding with `FlushDecompress::Finish`
  failed for any body bigger than the first output buffer. A fixture of the
  0.5.0 schema, generated from the released image, joins the upgrade tests.

### CI

- **The upgrade-boot gate starts from 0.5.0 (#339)**, the release production
  runs: each candidate is proven to upgrade from it and roll back to it.

### Dependencies

- `taiki-e/install-action` 2.87.28 → 2.87.29 (#332).

## 0.5.0 — 2026-10-20

**The Node OAuth sidecar is gone; Rust is the only backend (#311).**
feather-reader.com has run the Rust backend since the 2026-09-13 cutover and
sees no change; an instance still on the sidecar must set an encryption key
first, and its readers sign in once (upgrade notes). The image is
`debian:bookworm-slim` with no Node in it. Also: `readThrough` is a published
date and is applied on import (#287 PR 3), and `saved.entryId` follows the
item-id rule (#290), so read state and stars carry across readers more
completely. Hardening: rate limiting is on by default for every route (#261),
a feed URL can't reach the shared table unvetted (#260), hostile feeds can no
longer simply hold every sanitize permit (#275), the last publication refusals
are filed under what the PDS sent (#280), renames keep fields other clients
added (#272), a malformed record no longer charges its siblings' documents to a
shared read (#284), and OAuth client authentication and `iss` checks leave
evidence in the log (#262). One schema change, which 0.4.10 can still boot on.
Also patches TLS certificate validation (RUSTSEC-2026-0381, -0382, -0383). Shipped as `v0.5.0-rc.2` to staging first (#294).

### Upgrade notes

- **Schema: `read_cursor.watermark_basis` and `feeds.first_fetched_at` (#287
  PR 3).** Added by `ALTER TABLE` on first boot, in one transaction with a
  one-time repair of every read cursor: its `readThrough` is recomputed on the
  published basis (never above the old value, never over an unread dated
  entry), and every read entry the new watermark does not cover is put back in
  `readIds`, dirtying the cursor so the next flush writes it. **Cost: a write
  per such cursor on the first flush after the upgrade.** `first_fetched_at` is
  back-filled from the earliest fetch time stored. Rolling back to 0.4.10
  works: it never names either column.

- **The Node OAuth sidecar is removed (#311). Rust is the only backend.**
  feather-reader.com has run `rust` since the 2026-09-13 cutover and sees no
  change. An instance on the sidecar, i.e. with `FEATHERREADER_REPO_BACKEND`
  unset (which selected it until now) or set to `sidecar`:
  - **`FEATHERREADER_REPO_BACKEND=sidecar` refuses to start**, with a message
    naming this release. Unset it or set it to `rust`. `rust` is accepted and
    changes nothing; any other value is refused, as before.
  - **A production-like bind refuses to start without
    `FEATHERREADER_OAUTH_ENCRYPTION_KEY`** (at least 32 random bytes;
    `openssl rand -hex 32`). Set it first.
  - **Every reader signs in again once.** The sidecar's sessions live in
    `SIDECAR_DB`, which nothing reads, and nothing revokes them, so those
    grants stay live at the readers' PDSes until they expire.
  - **`SIDECAR_PUBLIC_URL`, `SIDECAR_INTERNAL_URL` and
    `SIDECAR_INTERNAL_SECRET` are no longer read.** The server warns at boot
    while any is set. **But keep the secrets until you no longer want a
    rollback:** 0.4.x on the rust backend refuses to boot in production without
    a strong `SIDECAR_INTERNAL_SECRET`, so unsetting it first turns a rollback
    into a boot loop. Then `fly secrets unset SIDECAR_INTERNAL_SECRET
    SIDECAR_ENC_KEY SIDECAR_PUBLIC_URL SIDECAR_APP_CALLBACK_URL` (or your
    equivalent), and delete the sidecar's leftover `/data/oauth-sidecar.db*` and
    `/data/oauth-sidecar.db.jwk.json`.
  - **Keep `FEATHERREADER_REPO_BACKEND=rust` set** (as feather-reader.com's
    `fly.toml` does) for the same reason: a rollback runs the older image with
    the current environment, and on 0.4.x an unset variable means the sidecar.
  - **The image is `debian:bookworm-slim`**, not `node:24-bookworm-slim`, with
    no Node and no sidecar in it; Caddy routes `/oauth/*` to the app, with no
    routing chosen at start. `deploy/teardown.sh` no longer revokes sidecar
    sessions, refuses `FEATHERREADER_REPO_BACKEND=sidecar` (use the 0.4.x
    script there), and wipes a leftover sidecar store unrevoked, with a
    warning.
  - **Rolling back to 0.4.10 signs everyone out again**: there an unset
    variable means the sidecar, which never reads the Rust sessions. Set
    `FEATHERREADER_REPO_BACKEND=rust` on the release you roll back to.
  - Metric rows 0.4.x recorded under the `sidecar` backend stay in the
    database and are skipped when read.

- **Record format: `saved.entryId` (#290).** New saved records carry the
  publisher's id, a standard.site document's `at://` URI, or the link, rather
  than FeatherReader's own stand-in, and omit it for an item with no portable
  id. Records already written keep resolving: an old stand-in still matches.
  Rolling back to 0.4.10 keeps reading the new records, which it matches by
  `url`.

- **Rate limiting covers every route by default (#261).** Nothing the reader's
  pages send is newly limited. What is: `HEAD` on `/login`, `/claim` and
  `/oauth/callback`, a GET to a POST-only route, methods other than GET, HEAD
  and POST, and a POST that matched no route. A script that polls one of these
  may now see `429`s.

- **Capacity defaults are unchanged** (`max_feeds_global`, the poll batch, the
  DB watermark). They are measured on this rc (#263) and any change ships in a
  later release.

### Removed

- **The sidecar backend, from the Rust code (#311, 0.5.0 step 3).**
  `atproto::SidecarClient` and its types (`RevokeResult`, `RepoAction`,
  `WriteOp::to_sidecar_json`), `config::SidecarConfig` and every `SIDECAR_*`
  read, the `repo_backend` setting and `Backend::Sidecar`, the sidecar arms of
  `repo::dispatch!`, `has_session`, `start_oauth`, the OAuth callback (the
  `session_id` handoff) and `revoke_everywhere`. The OAuth runtime is built
  unconditionally, and failing to build it is fatal; the client signing key
  is always loaded or created for a confidential client. **Kept on purpose:**
  the at-rest encryption domain string `featherreader-sidecar-enc:v1:` and the
  key file format, which every stored session and the signing key were sealed
  with. `/health` still prints `backend: rust`, which monitors match.
  - **Tests:** those of sidecar code went with it (the `SidecarClient` walk,
    envelope and chunking tests; sidecar config validation; the sidecar
    revoke metric); each had an equivalent on the OAuth client in
    `oauth::xrpc`, or one was added. The bulk-import one-chunk failure message
    test moved there. The vet-on-the-wire tests (a hostile `siteUrl` or saved
    URL never reaches the PDS) now capture what the Rust backend sends. The
    dual-backend loops run Rust only. Three web tests on a production-like
    URL now use a temporary signing key: a confidential client creates one on
    boot, and the relative default had put real key material in the working
    directory.
  - The image no longer bakes `SIDECAR_TRUSTED_IP_HEADER`, `SIDECAR_HOST`,
    `SIDECAR_PORT`, `SIDECAR_INTERNAL_URL` or `SIDECAR_DB`: nothing reads
    them, and a baked value would trip the leftover-variable warning on every
    start with nothing the operator could unset.
- **The sidecar, from the image, deploy and CI (#311, 0.5.0 step 4).**
  `oauth-sidecar/` is deleted (about 3,000 lines of TypeScript and its tests).
  The Dockerfile drops the Node build stage and the sidecar copy, and its
  runtime base is `debian:bookworm-slim` (the builder's Debian release; tini,
  gosu, bash and ca-certificates as before). The entrypoint no longer chooses
  a backend, starts Node or installs a routing: Caddy's `/oauth/*` rule is
  inline in `deploy/Caddyfile`, `caddy-oauth-{rust,sidecar}.conf` are deleted,
  and the `/internal/*` block that guarded the sidecar's API goes with it.
  `fly.toml` drops the `SIDECAR_*` `[env]` and the cutover notes, and keeps
  `FEATHERREADER_REPO_BACKEND = "rust"` for rollback. `deploy/teardown.sh`
  loses its sidecar revoke step (see the upgrade notes); its tests pin the
  refusal and that a leftover store is found at the default path
  (mutation-checked). CI loses the `OAuth sidecar` job, the npm Dependabot
  group and CodeQL's `javascript-typescript` leg (Rust carries the per-PR
  CodeQL check-run, #313); the Caddyfile job validates the one file.
  `.gitleaks.toml` keeps the sidecar's lockfile allowlisted, because the scan
  covers history.
- **The sidecar, from the docs and copy (#311, 0.5.0 step 5).** The README
  describes one process and a Rust-only build, drops `FEATHERREADER_REPO_BACKEND`
  from the settings table, and replaces "Choosing an OAuth backend" with
  "Upgrading from the sidecar backend" (what to set first, what to keep for a
  rollback, what to delete). CONTRIBUTING and SECURITY drop the sidecar; the
  about and terms pages say "a single static binary". The runtime diagram
  (`design/architecture/runtime.mmd` and its PNGs) shows one app process,
  re-laid out top to bottom so no edge label overlaps another.

### Changed

- **A feed URL can't reach the `feeds` table unvetted (#260).** Every new row's
  URL comes from outside (a typed URL after autodiscovery, an OPML `xmlUrl`, a
  subscription record any atproto client can write), and two checks must pass
  first: storable (http(s), or an at-URI with standard.site on) and not private.
  Each caller ran them by hand. `NewFeed.url` is now a `FeedUrl`, whose only
  constructor is `FeedUrl::vetted` (both checks, with a typed refusal). It lives
  in `vetted.rs`, so its field is private to a module nothing else is in, not to
  `store.rs`, where rows are written. `NewFeed` has no `Default` outside tests,
  so production code builds one with `NewFeed::new(url)`. The subscribe, OPML
  import, subscription-resolve and rename paths use `vetted` in place of their
  hand-written pair, with the same refusals and messages.
  The poll paths (RSS, the 304 path, publications) re-stamped the row they had
  polled with an upsert by URL; they now write by id with `store::record_poll`,
  which never creates a row, so a poll needs no `FeedUrl` at all. A first draft
  let them turn a `Feed`'s URL back into a `FeedUrl`, and review showed twice
  that a `Feed` can't vouch for its URL (its fields are `pub`, it is `Clone`,
  and `FromRow` builds one from any `SELECT`), so that constructor is gone.
  `set_next_poll` was an upsert too, so rescheduling a URL with no row would
  have created one past both checks; every caller reschedules a row it just
  read, and it is now an `UPDATE`. Compile-fail doctests pin that a string can't
  become a `FeedUrl` by conversion or construction; dropping either check from
  `vetted`, or letting `set_next_poll` or `record_poll` insert, fails the tests.

- **OAuth client authentication and `iss` checks leave evidence in the log
  (#262).** A successful login didn't show that `private_key_jwt` was the method
  used, and revocation logged only its failures, so neither could be shown from
  production (design/ROLLOUT-0.3.0.md, Stage 4). Every PAR, token, refresh and
  revocation request now logs `oauth client authentication` with its `step`, the
  `client_auth` method and `assertion_type` read from the form actually sent
  (never the assertion), the endpoint's host (never its path) and the status;
  the callback logs when the authorization response's `iss` matched (RFC 9207).
  A test recording every evidence call checks a revocation's line carries its
  status and no token, assertion or path, and fails with the line removed. The
  `live_pds` discovery run against `justin-stanley.com` was re-run and recorded
  (check 4); checks 1 and 2 are captured on staging at `v0.5.0-rc.1`.

- **Rate limiting is on by default for every route (#261).** It was an
  allowlist of limited paths that a new route had to be added to by hand, which
  was missed three times (`/saved/`, `/oauth/callback`, `/logout`). Now the
  limiter classifies the route a request MATCHED (`MatchedPath`), and every
  POST, and every GET not on `RATE_LIMIT_EXEMPT_READS`, is limited. The
  exemptions are read-only navigation and public documents. A read that matched
  no route, a 404 or a `/static` file, is not limited, so it costs a visitor
  nothing. `HEAD` counts as `GET`, so `HEAD /login`, `/claim` and
  `/oauth/callback` are now limited like their GETs. So is any request that is
  neither an exempt read nor a no-route read: a GET to a POST-only route (which
  then answers 405), any other method (`OPTIONS`, `PUT`), and a POST that
  matched no route. Each costs only its caller's tokens, and nothing the
  reader's pages send changes. `rate_limit_exemptions_match_the_router` reads the route
  table from `router()`'s source and fails on an unclassified GET route or a
  stale exemption (checked by adding one), and
  `the_limiter_keys_on_the_matched_route_through_the_router` drives the real
  router with a real peer, which is how the `/static` case was measured.

- **Rust is the default backend (#311, 0.5.0 step 2).** (Superseded by its
  removal, above; kept for the history of the test move.) `Config::default()`,
  the container entrypoint and `deploy/teardown.sh` read an unset
  `FEATHERREADER_REPO_BACKEND` as `rust`. `sidecar` still selects the sidecar
  until 0.5.0 removes it. The tests that drove the app through sidecar fakes
  (`/internal/repo`) now drive it through a fake PDS on the Rust backend
  (`spawn_pds`, and a real-TLS PDS and issuer for the revoke paths), so the
  rename, listing, shrink, import, export, saved, sign-out and account-deletion
  tests exercise the backend production runs. The sign-out and account-deletion
  tests now prove an RFC 7009 revocation reached the issuer, not that the
  sidecar was called. Tests that meant "the PDS is down" use a session at a
  PDS that drops every connection; they had relied on the default sidecar URL
  being unserved. The read-state and rename-race tests still run on both
  backends while `sidecar` can be selected. `atproto::SidecarSession` is `LoginSession`: the Rust login
  callback returns it, and it outlives the sidecar.

### Fixed

- **A malformed record no longer charges its siblings' documents to a shared
  read (#284).** Several publications in one repo share one walk of its
  documents (`standard_site::fetch_repo`), and the filter keeps only the
  requested ones. A page holding a malformed record was charged its whole wire
  size, which counts every sibling document the filter dropped, so a handful
  of malformed records across pages could run a quiet publication out of
  budget long before its own documents did; its re-read alone (#281) saw the
  same pages and stopped in the same place. Such a page is now charged what it
  keeps plus what its malformed records retain, measured the same way as kept
  records (`json_bytes`): the parser keeps each malformed entry as a value
  long enough to size it (the whole body has already passed the structure
  bound). A page of only junk still costs its junk, so junk pages still can't
  walk for free; the test for that now asserts the walk was stopped by the
  budget, since it also passed with junk charged nothing (the stub ran out of
  pages). `a_malformed_record_does_not_charge_its_siblings_documents` reads five
  pages of a quiet document, a 200 KB sibling and a malformed record under a
  300 KB budget in full; the old charge cut it short.

- **`GET /static` and `GET /static/` are no longer rate-limited (review of
  #323).** The limiter keys on the route a request matched, and files under a
  nested service match none, so `/static/style.css` was never limited. But axum
  also registers the nested service's prefix, with and without its slash, as
  routes of their own (measured), so those two paths were limited, and the
  test that checks every GET route is classified never saw them, because its
  scan of `router()` skipped `.nest_service`. Both paths are now exempt, the
  scan reads `.nest_service("/prefix", …)` as GETs of `/prefix` and
  `/prefix/`, and the through-the-router test requests both. Dropping either
  exemption, or the scan's `.nest_service` case, fails the tests.

- **Hostile feeds can no longer simply hold every sanitize permit (#275).**
  A timed-out sanitize can't be cancelled and keeps its permit until ammonia
  returns, which for a hostile body can be minutes; four hostile feeds (four
  URL variants of one) held all four, and every other poll deferred until they
  finished. Now one of the four permits is reserved for raw bodies of at most
  16 KiB (`SANITIZE_RESERVE_MAX_BYTES`), and a bigger body never takes it, so
  big hostile bodies can hold at most three. Small bodies take whichever permit
  comes free first. The limit rests on measurement, not proof: ammonia's cost
  grows with input size, and the worst shapes found (release, M-series Mac) are
  unclosed `<div>`s (186 ms at 64 KiB) and, found in review, differently
  attributed `<b>`s that the tree builder re-opens for every later block (3.6 MB
  of output and 185 ms at 16 KiB, 57 MB and 1.84 s at 64 KiB). That second shape
  is why the limit is 16 KiB, not the 64 first proposed: ~27x under the 5 s
  timeout, leaving room for a slower shared vCPU also running the three
  abandoned threads. A body of an unknown shape that is slower still could pin
  the reserve; only a cancellable sanitizer closes that. Nearly every real body
  fits (p99 17.5 KB); in the starved state a bigger one still defers, as before.
  Only a shared permit clears the starvation clock, so that deferral still
  raises the alert and shows in `/stats`; counting the reserve as relief hid it
  (found in review). `hostile_feeds_cannot_hold_every_permit` makes four hostile
  feeds hang their sanitizes (three hold every shared permit, the fourth
  defers) and an ordinary feed then stores all its bodies, with the starvation
  still recorded; with the reserve off, the same poll defers. Letting big
  bodies take the reserve, never using it, or counting it as relief each fails
  the test.

- **The last publication refusals are filed under what the PDS sent (#280).**
  Three refusals were still plain strings, so a publication read filed them as
  `Fetch` ("the request never produced a response"), and `/stats` showed a
  server that had answered as unreachable. Each is now a typed error with its
  log text unchanged, and `publication_failure_kind` maps it: a body past the
  structure bound (`StructureExplosion`) is `Parse`, a body that stopped
  part-way (`net::BodyReadFailed`, which wraps only the chunk read, so a
  connection that never answered stays `Fetch`) is `Body`, and a repeated
  cursor (`UnreadableListing::RepeatedCursor`, raised by both walks that refuse
  one) is `Parse`, as an answer no one can walk. Publication reads don't reach
  the repeated-cursor refusal today (theirs report themselves partial instead),
  so it is typed for when one does. The issue's sidecar row went with the
  sidecar. #279's table test gained the two reachable cases, served by a
  listing past the bound and by a raw socket that promises more bytes than it
  sends; the repeated-cursor tests assert the variant and its kind. Each new
  arm and each raising site was mutated and the tests failed.

- **`readThrough` means a published date, here and on import (#287 PR 3).**
  Compaction compared it against `COALESCE(published, fetched_at)`, and
  `fetched_at` is when THIS instance first saw an entry, so the same watermark
  covered different entries on different instances; for the same reason a
  record's `readThrough` was never applied on import, and reads another
  instance had compacted into its watermark never arrived (the limit #286
  stated). Now compaction builds the watermark from published dates only, an
  undated read always stays in `readIds`, and an import marks every unread
  local entry published at or before the record's `readThrough` read, except
  one the record lists in `unreadIds`, one the id path's conflict rule keeps
  unread, and one marked unread here more recently than the record's
  `updatedAt` (a tie goes to local). **It covers only entries the writer could
  have seen:** fetched here at or before the record's `updatedAt`, or in this
  instance's first fetch of the feed (`feeds.first_fetched_at`, its starting
  backlog, so a fresh database still imports). A back-dated or late-found post
  fetched in a later poll stays unread; `docs/lexicon.md` now says readers do
  this. The record format is unchanged. A watermark 0.4.x stored on fetch time
  is recomputed on upgrade, and the reads it had absorbed are restored as ids
  (see the upgrade notes): without that, an undated read folded into it, or a
  dated one above the recomputed mark, would exist only locally.
  Feeds with no publication dates cannot compact, so past 1000 reads their
  oldest drop off the record, as the spec's Caps section states; the reads stay
  correct locally. Tests: `an_undated_read_stays_an_id_through_compaction`,
  `a_remote_read_through_marks_dated_entries_read_and_leaves_undated_ones`,
  `a_read_through_spares_the_records_unread_ids_and_a_newer_local_unread`,
  `a_newer_records_read_through_covers_an_older_local_unread`,
  `a_read_through_does_not_override_the_id_paths_conflict_decision`,
  `a_read_through_skips_a_post_fetched_after_the_record`,
  `a_fresh_database_shows_reads_compacted_elsewhere`,
  `the_upgrade_repairs_a_fetch_time_watermark` (each mutation-checked).

- **`saved.entryId` follows the item-id rule (#290).** Starring wrote the
  stored entry id, which for an item with no publisher id is FeatherReader's
  own stand-in (a feed-rs hash or `featherreader:synthetic:…`): a name no other
  reader can compute, so one matching saved records by `entryId` missed every
  link-only item starred here. Now it is the publisher's id, a standard.site
  document's `at://` URI, else the link, by the same query the read-state
  flush names items with (`store::guids_for_entry_ids`), and omitted for an
  item with no portable id (a link two id-less items of one fetch share).
  Reading, a record's `entryId` also matches a cached item's link in the
  starred view, when un-saving clears the local star, and when un-starring
  deletes the saved records naming the item (by `url`, or an `entryId` that is
  its guid or item id), and old stand-ins still match, so records already
  written keep resolving. `docs/lexicon.md`'s
  status note is updated. Tests: `starring_writes_the_publishers_id_as_entry_id`,
  `starring_a_link_only_item_writes_its_link_as_entry_id`,
  `starring_an_item_with_no_portable_id_omits_entry_id`,
  `a_saved_record_matches_its_cached_item_by_item_id`,
  `unsaving_by_a_link_entry_id_clears_the_link_only_items_star`,
  `unstarring_deletes_a_saved_record_matched_by_its_entry_id` (each
  mutation-checked).

- **A rename writes nothing the reader did not change (#272).** Two narrow
  cases from the #267/#269 work:
  - **A subscription rename kept only the fields `lexicon::Subscription`
    names.** It had no catch-all, so a rename's `putRecord` of the whole record
    dropped every field another client had added. It now has
    `#[serde(flatten)] extra`, as `Folder` got in #268. A subscription this
    build creates writes only `$type`, `url` and `createdAt`, and a round trip
    writes every key once.
  - **An untouched Save of a name or title holding a line break rewrote it.**
    A browser strips CR/LF from a text input's value but posts a hidden
    `seen_name`/`seen_title` as written, so the two differed and the stripped
    value was written over the stored one. The folder and subscription merges
    now compare ignoring line breaks, so only a real edit counts; the folder
    merge's conflict check does too, or a real edit of such a name was refused
    as a conflict. Line breaks are not otherwise normalised: a stored name
    keeps them.

  Tests: `renaming_a_subscription_keeps_fields_this_build_does_not_know`,
  `a_subscription_round_trips_unknown_fields_and_creates_none`,
  `an_untouched_save_of_a_multi_line_title_keeps_it`,
  `an_untouched_save_of_a_multi_line_folder_name_writes_nothing`,
  `a_real_edit_of_a_multi_line_folder_name_still_lands` (mutation-checked).

- **Deleting your data also deletes your in-flight logins (#259).**
  `store::purge_did_data` removed every per-DID table except `oauth_state`,
  which holds a login in progress: its sealed PKCE verifier and DPoP key,
  keyed by the DID. Those rows outlived the account until the expiry sweep, a
  window of minutes. The purge now deletes them in the same transaction, and
  `PurgeCounts` (and the `account/delete` log line) reports `oauth_state`. A
  login still in progress in another browser fails at its callback and starts
  again. `oauth_session` is unchanged: the revoke path deletes it after
  revoking the tokens at the PDS. Test:
  `purge_did_data_removes_only_the_callers_rows` now seeds an `oauth_state`
  row for both DIDs and checks only the victim's goes.

### Security

- **TLS certificate validation: `rustls-webpki` 0.103.15 → 0.103.16 and
  `webpki-roots` / `webpki-root-certs` 1.0.8 → 1.0.10.** RUSTSEC-2026-0382
  (2026-10-20): certificate verification could accept distrusted
  intermediates. RUSTSEC-2026-0381 / -0383 (2026-10-19): the bundled roots
  trusted distrusted emSign intermediates. Every outbound fetch (feeds, PDSes,
  OAuth) validates certificates through these. Patch-level updates; the invite
  bot's lockfile is updated too.

### Dependencies

- **`basic-toml` is gone from the tree (RUSTSEC-2026-0374, unmaintained).** It
  came in only through askama's `config` feature, on by default, which reads an
  `askama.toml` this repo doesn't have. `askama` now has default features off
  and `derive`, `std` and `urlencode` on, which drops `basic-toml` (and `glob`)
  from `Cargo.lock`, with no ignore entry. Templates and their output are
  unchanged: with no `askama.toml`, askama used its built-in defaults before
  and still does.
- tokio bumped (#318); the GitHub Actions minor and patch group, 4 updates
  (#319).

### CI

- **A capacity bench, `bench/` (#263).** A standalone crate, like `bot/`:
  `synthfeeds` serves N deterministic RSS feeds with production-like body
  sizes, churn, `304`s and a fixed share of slow, 404, 500 and oversized feeds,
  and prints the SQL that registers them; `collect.sh` samples a running
  instance's memory, CPU and database (read-only) into CSV. Its documents are
  checked against the app's own parser (feed-rs). A new CI job gives it the
  bot's gates (build, test, clippy, fmt, deny, audit). The measurement itself
  runs on staging on `v0.5.0-rc.1`; see `bench/README.md`.

- **The upgrade-boot gate runs no Node in an image (#311).** It health-checked
  the candidate with `docker exec … node -e fetch(…)` and seeded the previous
  release's database with `node:sqlite` from the previous image. 0.5.0 removes
  Node from the image, so a 0.5.0 candidate would fail step 4, and 0.5.0 as the
  release upgraded from would fail step 2. The database is now a host directory
  bind-mounted at `/data`, seeded with the host's `sqlite3` (installed by both
  workflows that run the gate), and checked: the seed must land, or the gate
  fails. `/health` is read over bash's `/dev/tcp` in the container; the
  containers run as the invoking user. Checked by running the gate from 0.4.9 to
  0.4.10 with Node deleted from **both** images: the new script passes, and the
  old one fails at step 4 with `exec: "node": executable file not found`.
- **An upgrade test from a 0.4.10 database (#311).** `schema-v0.4.10.sql` is
  dumped from the v0.4.10 binary, the release 0.5.0 upgrades from.
  `assert_upgrades_from` takes whether the release predates the #287 columns,
  and requires the fixture to agree, so a mislabelled fixture fails instead of
  skipping the check.

- **A final tag creates its GitHub release.** Releases were made by hand, and
  0.4.9 shipped without one, so the releases page still showed 0.4.8 as
  Latest. `release-image` now ends by calling `github-release.yml` for a
  `vX.Y.Z` tag, after the upgrade-boot gate passed and the image was pushed
  and attested. The notes are the tag's CHANGELOG section
  (`scripts/release-notes.sh`), under the image digest to deploy and the crate
  version. The digest must verify against `release-image.yml`'s provenance
  for that tag first. A release candidate gets none, as for the crate (#299).
  An existing release is left alone, and "Latest" goes only to the highest
  final tag, so a hotfix on an older line cannot take it. Dispatching the
  workflow with a tag backfills a missing release, reading the digest from
  GHCR. The script runs from the workflow's commit and only the CHANGELOG is
  read from the tag, so a dispatch from `main` works for a tag older than the
  script. A tag on a commit from before this workflow (`v0.4.9`, and
  `v0.4.10` on its rc commit) runs that commit's `release-image`, which has no
  release job, so it needs the dispatch. Test:
  `scripts/test-release-notes.sh` (CI job `release-notes`) pins the section
  extracted, the anchor, the refusals, and that the version in `Cargo.toml`
  has a section. The notes unwrap the CHANGELOG's 80-column lines, one line per
  paragraph and list item: GitHub renders every newline in a release body as
  a line break, which made the first automatic release (the v0.4.9 backfill)
  read as ragged lines. Rules, setext underlines and deliberate hard breaks
  keep their lines. Checked against GitHub's own renderer: every versioned
  section renders to the same HTML as in the file, and the release body has
  no `<br>`.

## 0.4.10 — 2026-10-17

The reader's read button now shows whether an entry is read, so a second
click no longer un-reads it by mistake (#300). `ammonia` is patched for a
new RustSec advisory (#306). A release candidate tag no longer dispatches
the crates.io publish (#299). Routine dependency bumps. No
schema change. Shipped as `v0.4.10-rc.1` to staging first (#294).

### Upgrade notes

- **None.** No schema, config or record-format change since 0.4.9; rolling
  back to 0.4.9 is a plain image swap.

### Security

- **`ammonia` 4.2.3 → 4.2.4 for RUSTSEC-2026-0373 (#306).** A quoted CSS
  `url("")` was matched case-sensitively, so `URL("")` skipped URL filtering
  in `style` attributes; `cargo audit` began failing on `main` when it was
  published on 2026-10-16. FeatherReader sanitizes feed HTML with
  `ammonia::clean`, the default allowlist, which admits no `style` attribute,
  so it is not believed reachable; patched regardless. Lockfile-only, and the
  invite bot does not depend on `ammonia`.

### Fixed

- **The reader's read button shows whether the entry is read (#300).** On the
  reader's action bar, the only sign of "read" was a colour shift on a thin
  checkmark, too faint to tell apart, so readers clicked again and un-read the
  entry. The access log of a staging soak showed it: four toggles, ending
  unread, twice. A read entry's button is now a filled accent disc with a
  heavier check, as distinct as the star's fill, in both themes. Both toggles
  carry a `title` matching their `aria-label`, so the state reads on hover or
  focus. Only the button the handler just changed carries `data-toggled`, which
  the stylesheet animates once. A click is confirmed on the control it changed:
  marking read does not pulse the star, and a page load pulses nothing.
  `prefers-reduced-motion` turns the animation off. The list view is
  unchanged: its row already restyles with `is-read`. Test:
  `actionbar_read_button_shows_state_and_confirms_a_toggle`.
- **Dependencies:** tokio 1.53.2, serde_json 1.0.154, libc 0.2.190 (#297);
  sidecar `@atproto/api` 0.24.3, `@atproto/oauth-client-node` 0.5.9,
  `@fastify/rate-limit` 11.2.1, oxlint 1.87.0 (#292; the sidecar is not the
  production backend); CI action pins, including scorecard-action 2.5.0
  (#301).

### CI

- **A pre-release tag never dispatches or publishes the crate (#299).**
  `release-image`'s `dispatch-crate` job dispatched `release-crate.yml` for
  every `v*` tag, so `v0.4.9-rc.1` left a red run, saved only by the
  tag-vs-`Cargo.toml` version check; had `Cargo.toml` carried the rc version,
  the rc would have reached crates.io, where a publish can only be yanked. The
  job now skips any tag containing `-`, and `release-crate.yml` refuses one
  itself, first, so a hand dispatch is refused too. The image is still built,
  attested and pushed for an rc: staging deploys it.

## 0.4.9 — 2026-10-16

What you have read now carries across FeatherReader instances by ids any
reader can compute (#246, #287): a publisher's id, a standard.site
document's `at://` URI, else the item's link — never a hash only
FeatherReader knows. The `community.lexicon.rss.*` records are written down
as Lexicon JSON with a spec (#287). Three dependencies are patched for new
RustSec advisories (#296). Two schema columns are added; read the upgrade
notes. Shipped as `v0.4.9-rc.1` to staging first (#294).

### Upgrade notes

- **`readState` records change format (#246).** They now carry
  `idType: "guid"` and entry GUIDs in `readIds` / `unreadIds`, instead of
  this instance's SQLite row ids. Existing records are rewritten in the new
  format on each feed's next flush; until then they are read as legacy (see
  below). The database still keeps row ids; the one local schema change is
  below.
- **Each flush round with dirty read state lists the reader's `readState`
  collection once** before writing — one more bounded repo walk per DID per
  round that has something to write. Rounds with nothing dirty do not list.
- **Schema: `entries.guid_synthesized` (#287).** One column, `INTEGER NOT NULL
  DEFAULT 0`, added by `ALTER TABLE` on first boot. Existing rows read 0, "the
  publisher's id", which is what every flush assumed before; a row still in
  its feed gets the right value on the feed's next poll, because the entry
  upsert refreshes it. **A feed answering 304 is never re-parsed**, so the
  same migration step that adds the column also clears every feed's stored
  `etag` and `last_modified` (only when it adds the column: once per
  database, never on a later boot). **Cost: one full fetch per feed, once,
  after the upgrade.** Without it an id-less item on a quiet feed would keep
  being written as a feed-rs hash. The column holds `0` (publisher id), `1`
  (a stand-in, named by its link) or `2` (a stand-in whose link another id-less
  *distinct* item in the same fetch shares: no item id, local-only).
  **Deliberate exception:** rows already gone from their feed's document at
  upgrade are never re-parsed, so they keep `0`, and an id-less one among them
  is still named by its stored guid — a feed-rs hash — until retention removes
  it. They cannot be told apart from rows with a real publisher id without
  guessing from the guid's shape, and the set only shrinks. Rolling back to 0.4.8 works: that binary never names
  the column, and SQLite fills the default. Checked by the upgrade test from a
  0.4.8 schema (`tests/fixtures/schema-v0.4.8.sql`) and by the upgrade-boot
  gate, which now seeds an entry row too.
- **Schema: `entry_state.read_marked_at` (#287).** One nullable `TEXT`
  column, no default, no index, added by `ALTER TABLE` on first boot. It is
  when the row was last marked read or unread; starring does not move it
  (`updated_at` does, which is why it is not used). An import sets it to the
  remote record's `updatedAt`. **No back-fill:** existing rows stay NULL, "no
  known mark", and a NULL loses against a known time and ties to unread. So
  the first flush after the upgrade, for an item id shared by rows on both
  sides, can only say unread until those rows are marked again. Rolling back
  to 0.4.8 works: it never names the column.

### Security

- **`ammonia`, `rustls` and `quinn-proto` patched for new RustSec advisories
  (#296).** `cargo audit` began failing on `main` once these were published:
  `ammonia` 4.2.0 → 4.2.3 (RUSTSEC-2021-0157, CSS `url("")` escaping in
  `style`; RUSTSEC-2021-0158, XSS via SVG `animate*`), `rustls` 0.23.45 →
  0.23.46 (RUSTSEC-2026-0346 to -0349) and `quinn-proto` 0.11.16 → 0.11.19
  (RUSTSEC-2026-0338 to -0342), the last two in the invite bot as well.
  FeatherReader sanitizes feed HTML with `ammonia::clean`, the default
  allowlist, which admits neither `style` attributes nor SVG, so the two
  `ammonia` issues are not believed reachable; patched regardless.
  Lockfile-only: nothing else moved, and `cargo audit` is clean for both
  lockfiles.

### Added

- **The `community.lexicon.rss.*` schema is written down (#287).** Lexicon
  JSON for `subscription`, `folder`, `saved` and `readState` under
  `lexicons/community/lexicon/rss/`, and `docs/lexicon.md` with the semantics:
  what a `readState` record asserts, the item-id rule, what `readThrough` is
  compared against, `updatedAt` as the tie-break, the 1000-id and 64 KiB caps,
  and read-merge-write as the writer's duty. A test
  (`lexicon::lexicon_json_tests`) serializes a full sample of each serde type
  and checks it against its JSON both ways, so a field added to one and not
  the other fails the build. No record changes format in this entry. The
  item-id rule it states lands in #287's second PR, before 0.4.9; the
  `readThrough` basis in its third. Until then FeatherReader writes what the
  #246 entry below describes.

### Changed

- **Copy no longer claims portability to "any reader" (#285).** The README
  and the landing, login, manage and beta pages said your records are
  portable to "any reader that speaks the lexicon". FeatherReader is the
  lexicon's only implementation, so the copy now says FeatherReader
  instances can read them, and so can any reader that adopts the lexicon.
  `Cargo.toml`'s description names standard.site publications, and the
  site's meta/OG description leads with what is true today: it keeps your
  place, and your subscriptions and reads are records in your own PDS.

### Fixed

- **A fresh or restored database, or another client, no longer has its read
  state overwritten by the next flush (#246).** A flush wrote the local
  `read_cursor` over whatever the PDS held, with `#update` replacing the whole
  record. So a new instance, a rebuilt database, or another atproto reader
  marking articles read in the same feed lost those reads the next time
  FeatherReader flushed that feed, and the articles came back unread. Worse,
  the ids in the record were `entries.id` row ids, meaningful only to the
  database that wrote them: no other instance, and no fresh database of this
  one, could have used them even if it had read them.

  **The format.** `community.lexicon.rss.readState` gains `idType`. This is a
  change to the user's own lexicon, which FeatherReader is the only known
  writer of. FeatherReader writes `"guid"`, and the arrays hold `entries.guid`
  values: the publisher's id, or FeatherReader's fixed-key SipHash stand-in
  (`featherreader:synthetic:` / `featherreader:long-guid:`), or the `at://`
  URI for standard.site documents. Each is the same on every instance. A
  record without `idType` is **legacy**: its id arrays are ignored, never
  imported and never written back. Its `readThrough` is a timestamp and still
  merges. Row ids are translated to GUIDs only at the PDS boundary, in one
  `json_each` query per feed, so an id whose entry was swept drops out.

  **The merge.** `flush_did` lists the DID's records once, then for each
  dirty cursor:
  - **`pds_created` is set from the listing**, so a fresh database's first
    flush is an `#update` rather than a refused `#create` and a reconcile.
    The #241 reconcile stays as the fallback, for a failed listing or a
    record created or deleted between the listing and the write.
  - **Remote GUIDs this instance has an entry for are imported into
    `entry_state`**, which is what every view reads, and projected into the
    cursor as a mark-read is. Remote `readThrough` is not applied to local
    entries: undated entries compare by `fetched_at`, which is
    instance-local.
  - **A conflict goes to the newer `updatedAt`.** A conflict is an entry
    read on one side and explicitly unread on the other. The remote side's
    time is its record's `updatedAt`, the local side's is the cursor's
    `updated_at`, and a tie goes to local. Times are compared as parsed
    instants, not strings.
  - **Every remote GUID that did not lose a conflict is carried into the
    written record**, whether or not this instance has its entry. The
    written read set is the local read GUIDs plus all remote read GUIDs,
    minus those that lost to a newer local unread; the unread set likewise.
    Remote GUIDs are not stored locally unless imported. Dropping them was
    the core of the bug: it erased reads made on another instance. Carrying
    only the unresolved ones was not enough. A GUID whose entry is read here
    but has been compacted out of `read_ids` would vanish, since no other
    instance applies a `readThrough` to its entries. So would one in a feed
    the reader has left, which the import refuses.
  - **`readThrough` is the later of the two.**
  - **Size.** Compaction still runs on the local cursor, after the import.
    At `ReadState::MAX_IDS` the carried GUIDs go first and that is logged:
    those with no local entry (which this instance cannot vouch for, and
    which look exactly like GUIDs it has swept), then those it has an entry
    for, each oldest first. Then the existing tail-keeping cap applies to
    the local GUIDs. **A record is also capped at 64 KiB of serialized
    JSON**, trimmed in the same order across both sets (local GUIDs last,
    oldest first) and logged. GUIDs run to 2,048 bytes and are often
    80–200, so 1,000 carried ids could make one record 150 KiB or more. A
    PDS still on the 150 KiB `jsonLimit` refused that op, the chunked write
    stopped there, and that feed, and every feed sorted after it, failed
    every round. 64 KiB is half the per-call `applyWrites` budget, so one
    such op always fits a call with room to spare.

  **Timestamps.** A cursor's `updated_at` is when its content last changed.
  It is written as the record's `updatedAt` and compared in conflicts. A
  local mark stamps the current time. An import stamps the later of the
  cursor's own time and the record's `updatedAt`, never the import time. If
  the import stamped now, older state would look newer. Suppose instance A
  read X at 09:00, and instance B marked X unread at 10:00 but has not
  flushed. A then imports another client's read at 10:00:30. If that import
  stamped 10:00:30, A's record would make the 09:00 read beat B's 10:00
  unread. A would also never import B's record, because 10:00 is not later
  than its cursor. The same `updated_at` is the row version the flusher's
  conditional dirty-clear compares. That still holds: the flusher re-reads
  the row after an import, and a mark-read during the write stamps the
  current time. **A written record's `updatedAt` is never earlier than the
  record it merged** (the later of the two, in UTC). Carrying remote GUIDs
  does not change the cursor, so a record stamped with the cursor's time
  could go backwards: B writes a read at 05:00, A (cursor at 03:00) carries
  it and rewrites the record at 03:00, and C's 04:00 unread then beats B's
  later read. Only the record takes the later stamp; the cursor's
  `updated_at` still moves only when its content does.

  **An import re-checks what it decided from.** The decision reads
  `entry_state`, and the import writes it in a later transaction, with the
  flush's PDS round trips between. Each entry is written only if its
  `entry_state` (`read`, `updated_at`, or no row) is still what the decision
  saw, so a mark made in that window, newer than the remote record, is not
  overwritten by it. The cursor is re-read after `entry_state` for the same
  reason: the flush's own copy predates its listing.

  Clean cursors import too: in the same listing, a clean feed whose record
  is newer than its cursor imports that record's reads. **A subscribed feed
  with a GUID record and no cursor gets one.** It is created clean,
  `pds_created`, stamped with the record's `updatedAt`, and then imported
  into. On a fresh database only the feeds read there have cursors, so
  without this every other feed's PDS reads stayed unread until the reader
  marked something in that feed. Feeds the reader does not subscribe to get
  no cursor. `store::import_remote_read_state` keeps the cursor's `dirty`
  flag, so an import costs no write. The imported reads are already on the
  PDS, and re-dirtying would write them straight back. Convergence is
  pinned: after a merging flush, a second flush with no new local reads
  lists nothing and writes nothing.

  **A listing that fails does not overwrite a record.** Without it there is
  nothing to merge, and writing local state over an existing record would
  erase other clients' reads and could move `readThrough` backwards, which
  is this bug again. So only cursors whose record is believed not to exist
  (`pds_created` false) are written, as `#create`; one that collides falls
  into the #241 reconcile. The rest stay dirty for the next round, and the
  counts are logged.

  **Limits.** `applyWrites` has no per-record compare-and-swap here. A write
  from another client between the listing and this write is lost until that
  client's next flush, which reads and merges in turn if it is FeatherReader.
  Clean feeds, and feeds with no cursor yet, import only on rounds that
  list, which means rounds where the DID has some dirty cursor. A carried
  GUID can't be told apart from one this instance wrote and has since
  swept, so such GUIDs persist in the record until the cap drops them. A
  record has one `updatedAt`, so a conflict is settled per record, not per
  entry. Once an import moves the cursor's time forward, an older local
  unread in the same record is judged at that time. Compaction keeps the
  cursor's time: it changes how reads are written down, not what was read
  (`store::compaction_keeps_the_cursors_updated_at`). Local reads compacted into `readThrough`
  before they were ever written are not in the record, and other instances
  do not learn them.

  Tests in `readstate::tests`, run against both repo backends:
  - a fresh database merges into an existing record as one `#update`;
  - another client's reads survive between two flushes;
  - an unresolved remote GUID survives a write;
  - a remote read compacted out of `read_ids` here stays in the record;
  - a remote read in a feed the reader has left stays in the record;
  - an import does not let an older read beat a newer unread, and does not
    hide a later remote unread from the next round;
  - a subscribed feed with a record and no cursor imports it, unwritten,
    and an unsubscribed one gets no cursor;
  - remote reads are imported, and the import converges;
  - a clean feed imports without being dirtied or written;
  - a legacy record's ids are ignored but its `readThrough` merges;
  - an all-digit GUID is treated as a GUID;
  - a read/unread conflict goes to the newer side, in all four cases;
  - unresolved GUIDs are dropped first at the cap;
  - compaction still bounds a merged record;
  - a listing failure still writes.

  Each is red against the pre-change code. Mutations that each fail at least
  one test: removing the merge, treating legacy ids as GUIDs, dropping the
  carry, carrying only the unresolved GUIDs, skipping the import, skipping
  the clean-feed import, skipping the no-cursor import, creating a cursor
  without the `sub_ref` check, stamping an import with the import time,
  letting an import dirty a clean cursor, skipping `pds_created` from the
  listing, flipping the conflict rule, and capping without dropping carried
  GUIDs first.

  The #241 reconcile tests now fail the pre-write listing on purpose, since
  the listing would otherwise correct the flag before the write, and they
  count it as one more walk.

- **An item with no publisher id is named by its link in `readState`, not by
  a hash only FeatherReader computes (#287).** For an RSS, Atom or JSON Feed
  item without a `guid`/`id`, `feed::entry_id` stores feed-rs's SipHash of the
  link and title as the row's guid. Every FeatherReader computes the same
  value, so #246's records already agreed between instances, but no other
  reader could, and a title edit changed it. `docs/lexicon.md` now states the
  item-id rule — publisher id, else a standard.site document's `at://` URI,
  else the link URL — and the flush follows it.

  **Ingest** records whether a row's guid was synthesized
  (`entries.guid_synthesized`): `true` for the link+title hash and for
  `featherreader:synthetic:` (an item with no link either), `false` for a
  publisher id, a `featherreader:long-guid:` stand-in (the publisher did give
  an id) and a standard.site URI. The hash case is detected by recomputing
  `feed::entry_id` from the parsed entry, which is exact because feed-rs
  generates an id only for an empty one, before it sanitises text.

  **Write.** `store::guids_for_entry_ids` returns the `url` for a synthesized
  row and the guid for any other. A synthesized row with no `url` is not
  written: an item with neither an id nor a link has no name another reader
  could use, and is covered only by `readThrough` when it has a date.

  **Read.** `store::entries_for_guids` matches an incoming id against
  `entries.guid`, or against `entries.url` for a synthesized row. So a record
  that still holds a hash — written by an instance between #246 and this
  change — resolves, and the next flush rewrites it as the link. A link that
  several rows share (a title edit on an id-less item makes a second row)
  resolves to all of them. Links are compared exactly, as stored; no
  normalisation on either side, because a rule two independent readers must
  agree on cannot have one.

  **One side per id.** Several rows can name one link, so a read row and an
  explicitly unread row can map to the same item id. `build_record` keeps
  such an id on the side the reader marked most recently
  (`entry_state.read_marked_at`, the latest of each side's rows; one batched
  query), and a tie or a missing stamp goes to unread, so an explicit unread
  is never lost to another row's read. The time is the read/unread mark's own,
  not `updated_at`: starring a row moves `updated_at` and must not make an old
  read look new. A record from an older writer that lists an id in both sets
  is read as unread (`docs/lexicon.md`), and that is decided on the rows the
  ids resolve to: an old hash and a new link naming one row, one in each
  array, leave the row unread (applied to the strings it ended read, every
  round). Tests, both backends, each red first: read earlier / unread later,
  unread earlier / read later, a tie, a remote id in both sets, a hash and a
  link naming one row in opposite sets (and a stable second round), and a
  star after the marks (store level); always-read, always-unread,
  both-sets-as-read, `updated_at` as the mark time, a star moving
  `read_marked_at`, an import not stamping the remote time, and the rule back
  on strings each fail one.

  **Tests (upgrade validators), red first:** `the_upgrade_clears_http_validators_once`
  (0.4.8 fixture with a feed holding both validators: NULL after the
  migration; validators set afterwards survive a second boot) and
  `a_fresh_database_keeps_its_http_validators`. Never clearing fails the
  first; clearing on every boot fails both.

  **Not changed:** stored guids (the dedup key) are byte-identical; `idType`
  stays `"guid"`, documented as "item id"; `saved.entryId` still writes the
  stored guid (follow-up).

- **A link shared by several id-less items in one fetch is no item id (#287
  review).** Naming an id-less item by its link collided when a feed gives many
  items the same link (a status or notification feed linking its homepage):
  reading one wrote the link, and every other instance marked **all** of them
  read — an explicit unread un-read all of them. Ingest now sees each fetch
  whole, and when two or more id-less items in it share a link, stores
  `guid_synthesized = 2` for them: the flush leaves them out of the record and
  an incoming record's link is never applied to them, so their read state
  stays local. A title edit is unaffected — its old and new rows share a link
  across fetches, not within one — and `docs/lexicon.md` states the rule for
  other readers. **Limit:** siblings that never share a fetch (a feed holding
  only its latest status item) still look like one edited item and collide;
  `docs/lexicon.md` documents it. A feed repeating one item within a fetch is
  counted once, so it keeps its link id (review 5). Tests: per-fetch flagging and its refresh, the writer and
  reader queries, and both directions end to end (including that no feed-rs
  hash stands in for the dropped link).

- **Compaction keeps every `unreadIds` exception (#287).** It kept only the
  ones at or below the local `readThrough`, but the written record carries
  the later of the local and the remote mark, so an exception above the local
  one and below the remote one is what keeps that entry unread everywhere.
  It was dropped before the write, and the record asserted the entry read.
  Harmless so far only because nothing applies `readThrough` locally yet;
  the next change makes FeatherReader honour it, so records written from
  this release on must already be right. An exception now leaves the cursor
  only when the reader reads the entry or the entry is swept; the 1000-id
  and 64 KiB caps still bound the record. Tests: `compaction_keeps_explicit_unread_exceptions`,
  and on both backends `an_explicit_unread_below_a_later_remote_mark_stays_in_the_record`,
  each red first; filtering `unreadIds` again fails both.

  Tests, each red first: the flag at ingest for the three guid shapes and for
  a standard.site document; the upsert refreshing the flag; the write-side
  mapping (publisher id, link, nothing for a synthetic row); the read-side
  mapping (guid, link only for a synthesized row, several rows per link, exact
  comparison); on both backends, a link-only item written as its link, a
  synthetic item not written, a remote link id imported, a hash-era record
  still resolving, two rows sharing a link both imported, and an explicit
  unread on one of them blocking the import. Mutations each fail at least one
  test: the flag never set, the upsert not refreshing it, the CASE always
  returning the guid, the `url IS NOT NULL` guard dropped, either leg of the
  matching query dropped, the synthesized guard dropped from the link leg,
  and the per-row loop replaced by the first row.

## 0.4.8 — 2026-10-08

A PDS that ends a listing early can no longer drop a reader's
subscriptions (#203), a publication read that fails is filed under what
the PDS actually sent (#227), and a quiet publication is no longer starved
by big siblings in the same repo (#229).

### Upgrade notes

- **No schema change, no new settings.** Upgrading from 0.4.7 is a deploy;
  rolling back to 0.4.7 is a redeploy.
- **A subscription listing that repeats its cursor is refused**, and the
  reader sees their last-known list, as for any listing failure.
- **A refresh that would drop 3 or more of a reader's feeds reads the list
  twice** and applies it only if both reads agree; otherwise the reader
  sees their last-known list with an alert, and nothing is removed.
- **`/stats` "why they are failing" shifts** for publications: listing
  failures that were counted as `fetch` now count as `parse`, `status` or
  `body`, by what the PDS sent.
- **A repo whose publications exhaust the shared read budget** re-reads
  the starved ones alone, within the existing read deadline.

### Security

- **Two more ways a short subscription list could pass for a complete one
  (#203).** The walks that feed `store::replace_sub_refs` — which DELETEs a
  reader's whole `sub_ref` projection, the per-DID authorization set, and
  rewrites it — had two non-advancing exits that returned `Ok` with what
  they held: (a) a page carrying a cursor and no records, and (b) a page
  with records whose cursor repeated the previous one. Either drops every
  subscription past the cut, given a broken or hostile PDS. Not reachable
  without one; #200 closed the case that needed no server misbehaviour.

  **(b) is refused at the walk.** All three walks that reach `sub_ref` —
  `PdsClient::list_all_records_within`, the sidecar's, and the OAuth
  client's — now return `Err` naming the collection and "repeated cursor",
  which takes `resolve_subscriptions`' existing fail-closed branch.
  `list_all_records_stops_on_a_repeated_cursor`, which asserted the old
  `Ok` with two records, is now `…_refuses_a_repeated_cursor`, with twins for
  the sidecar and OAuth walks. The stranger-repo walk (`RecordWalk`) still
  keeps what it read, but now reports itself partial rather than complete.

  **(a) is checked at the destination.** The walk cannot refuse it: this
  project's own PDS returns a cursor alongside its last page. Instead,
  `resolve_subscriptions` now counts how many current `sub_ref` feeds the
  new list drops; at 3 or more (`SUB_REF_SHRINK_CORROBORATE` — unsubscribing
  here is one feed at a time, and a mass drop is the shape an early-ended
  walk produces) it lists subscriptions a second time. If both listings
  name the same URLs the change is applied; if they differ or the second
  read fails, `sub_ref` is left untouched and the reader sees their
  last-known list with an alert, via the same cached fallback as a failed
  listing. Each mutation — repeated cursor back to `Ok` in each walk, the
  corroboration skipped, the threshold removed or moved by one — fails a
  test.

  **The limit, stated:** a server that truncates identically twice is
  indistinguishable from a reader who really unsubscribed from those feeds,
  and is applied.

### Fixed

- **A publication's PDS that answered badly was filed as unreachable
  (#227).** Several `listRecords` refusals were bare `anyhow::bail!`
  strings, so `feed::publication_failure_kind` could not branch on them and
  they fell through to `Fetch`, documented as "the request never produced a
  response". `/stats` then counted them under "why they are failing" as
  network failures, and the backoff detail said the same. Probed through a
  real poll: a 200 with an empty body or no `records` field is now `Parse`;
  a 200 carrying an error envelope (`{"error":"RepoDeactivated"}`) is
  `Status`, as the same answer on a 400 already was; a walk that runs out of
  pages is `Body`. Found by reading, and also `Body` now: a byte-budget or
  record-cap refusal, and a response over `net::read_capped`'s cap.

  **Mechanism.** Two error types in `atproto`, `UnreadableListing`
  (`NoRecords`, `ErrorEnvelope`) and `ListingTooLarge` (`Pages`, `Bytes`,
  `MalformedBytes`, `Records`), and `net::BodyTooLarge`, raised where the
  strings were, in all three clients' walks. Their messages are the old
  strings. `publication_failure_kind` maps them by walking the error chain,
  as it already did for the others. Each mapping arm and each raising site
  was reverted in turn, and each reversion fails a test.

- **Big siblings could starve a quiet publication in the same repo
  (#229).** Up to 16 publications of one repo share one walk of its
  documents and one `MAX_LIST_BYTES` budget. Big siblings could spend it,
  the walk then ended before a quiet publication's documents, and that
  publication failed every poll with "stopped before its first document".
  Latent: reaching it needs about four publications near the 2,000-document
  cap in one repo; the measured corpus is 449 documents in total.

  **Mechanism.** A group read now marks a member `cut_short_by_group` when
  the shared walk ran out of BYTES before the member reached its own cap —
  never for a lone publication, and not when the walk stopped at the page
  limit, a repeated cursor or the combined record cap, which stop a read
  alone at the same place (`RecordWalk::out_of_budget` says which). After every group read is stored and dropped,
  `feed::poll_publication_group` re-reads each such member alone, one at a
  time, so memory stays one budget at a time, and stores it; entries upsert
  on `(feed_id, guid)`, so the overlap with what the group stored is not
  duplicated. The re-reads share the existing `publication_read_deadline`,
  measured from the group read's start, starved members first (fewest
  entries from the group); when it runs out, the rest keep the group's
  outcome. A static per-publication share was tried before and
  broke two cases that regression tests pin; re-reading alone can never
  read a publication worse than reading it alone, by construction. A
  re-read that fails keeps the group's outcome. The former `#[ignore]`d test now runs at
  the poller level. Removing the re-read, never setting the flag, setting
  it for a lone publication or a member at its own cap, and ignoring the
  deadline's remainder each fail a test.

  **Not fixed:** a page carrying a malformed record still charges its whole
  wire size to the shared budget, siblings' documents included.

## 0.4.7 — 2026-10-07

Hostile feed bodies are contained. The reader renders stored article bodies
through a type that can only be built by sanitizing, not through `|safe`
(#151), and ingest sanitizes off the async runtime under a timeout, so a body
the sanitizer is slow on can no longer stall the poller (#226).

### Upgrade notes

- **No schema change, no new settings.** Upgrading from 0.4.6 is a deploy;
  rolling back to 0.4.6 is a redeploy.
- **Rendering an article re-sanitizes its stored body**, cached in memory
  (256 bodies / 8 MiB). Ordinary bodies cost microseconds and render
  identically. A body over 2 MiB, one that cannot get one of 2 render
  permits within 2 s, or one already found slow to clean shows a short
  note and the link to the original instead.
- **A feed whose body times out sanitizing (5 s)** keeps any bodies already
  stored, stores new entries without one, does not save its `ETag` /
  `Last-Modified`, and backs off as a `Body` failure.
- **`/stats` gains a row** when polls are deferred for want of a sanitize
  permit — the sign that slow bodies' sanitizes hold all four (#275 tracks
  preventing it).
- **Shutdown waits at most 5 s** for blocking work after the server and
  schedulers drain, so an abandoned sanitize cannot hold a deploy past
  Fly's `kill_timeout`.

### Security

- **The reader no longer renders a stored article body with `|safe` (#151).**
  `EntryTemplate.content_html` was the stored `entries.content_html` string,
  emitted into `entry.html` unescaped. It was safe only because ingest had
  run `ammonia` over it in `feed.rs` — a procedural guard on another code
  path, the same shape `SafeLink` replaced for the entry's links. Not a live
  hole: ingest is the only writer and its sanitizing is tested.

  **The type.** New module `sanitized_html` with `SanitizedHtml`: a private
  field, no `From<String>`, no `Deref`. Its only constructor runs ingest's
  own `feed::sanitize_html` (one policy, pinned byte for byte by a test), and
  it implements askama's `HtmlSafe`, so `entry.html` renders it with no
  `|safe` at all. The guarantee cannot ride through SQLite `TEXT`, so the
  handler re-cleans the stored body at render, on tokio's blocking pool. Two
  `compile_fail` doctests, pinned to E0451 and E0277, show a raw string
  cannot become one. A test that writes `<script>`, `onerror` and a
  `javascript:` link straight into the column, bypassing ingest, failed
  before the change: all three reached the page.

  **Measured cost.** On 545 real bodies from 20 public feeds (release build),
  re-cleaning took p50 31 µs, p99 1.1 ms, max 3.5 ms (a 561 KB body), and is
  idempotent on all 545: identical bytes, so readers see no change. Two
  known exceptions, both the same page to a browser, each pinned by a test:
  a literal U+00A0 in a standard.site plain-text summary comes back as
  `&nbsp;`, and a table whose `<tfoot>` the policy stripped gains the
  `<tbody>` a browser builds around those rows anyway.

  **Threat model, stated plainly.** The sanitizer is quadratic on shapes
  any feed can serve, and ingest can store them (#226, which is fixed
  separately): measured as stored, 2 MiB of nested `<div>`s re-cleans in
  ~37 s, a 2 MiB `&` run in 2.4 s, a U+00A0 run in 3.4 s. Such rows may
  already exist in databases upgraded from 0.4.6 or earlier, and after
  #226's fix a body that sanitizes under its timeout can still be slow here.
  So render assumes nothing about a stored body's cost. It bounds what one
  slow body can cost everyone else (`BodyRenderer`):
  - **Size cap.** A stored body over the bound ingest enforces
    (`MAX_CONTENT_HTML_BYTES`, 2 MiB) is not given to the sanitizer; the
    page shows a short note and the link to the original.
  - **Concurrency limit.** A process-wide semaphore of 2 permits around the
    clean. A request waits up to 2 s for a permit (asynchronously; no worker
    thread is blocked), then shows a "temporarily unavailable" note. Real
    cleans take microseconds, so the wait is only reached while two slow
    bodies are being cleaned at once — each for the first time.
  - **Single flight.** Concurrent views of the same uncached body share one
    clean: the first leads it as its own task (so a client that disconnects
    neither cancels it nor strands anyone), the rest wait for its result and
    take no permit; the in-flight entry is removed however the clean ends.
  - **Cache.** Cleaned output is cached in memory, keyed by the SHA-256 of
    the stored body (`ring`, already a dependency; a fast hash's collisions
    would show one entry's body on another's page), least recently used
    out first, bounded at 256 bodies and 8 MiB of output. A clean that
    finishes between a request's cache miss and its turn at the in-flight
    table is found by a second lookup under that table's lock, not repeated.
  - **Slow set.** A body whose clean used over 500 ms of CPU time (the
    thread's own, so a clean merely stalled by a busy host does not count) is
    remembered by hash (up to 4,096, oldest out first), apart from the cache. The cache evicts
    by size, so a few slow ~2 MiB bodies viewed in turn would push each
    other out and pay ~37 s per view; instead, once a slow body's output has
    left the cache, its page shows "too complex to display" and the link to
    the original, and it is not cleaned again until restart.

  Together: a fast body is cleaned again only after it leaves the cache, a
  slow one at most once per process, either holding one of two permits; a
  slow body's own readers wait its full cost once (~37 s worst measured),
  other readers' uncached bodies wait at most 2 s
  and then see the note, and cached bodies render regardless. Two slow
  bodies at once is the worst case for everyone else; a third is queued.

  **Why not a pre-scan.** Earlier revisions of this change bounded the cost
  with a linear scan in front of the sanitizer that modelled html5ever's
  open-element stack and text nodes (nesting depth, a text-cost budget for
  `&` and U+00A0, attribute limits, implicit-close rules) and cut the body
  where the model ran out. Three review rounds each found a mismatch between
  the model and the parser; the last found it cutting articles ingest
  legitimately stores: `<li>` in `<li>` after ammonia strips a `<section>`
  (and `p`/`a`/`h2` likewise), an unhighlighted `<pre><code>` XML listing
  of ~245 KB, and `<rt>` inside a `<span>` in `<ruby>`. Re-implementing the
  parser's rules in front of the parser can only reopen a slow path or
  truncate real articles, so the scan is gone and those shapes are pinned by
  a test that renders each in full.

  The other `|safe` in the templates, in `manage.html`, renders the
  compile-time constant `FEED_URL_PATTERN`, not content, and is unchanged.

---

- **A feed body could stall the poller for minutes (#226).** Ingest
  sanitizing (ammonia, via `feed::sanitize_html_bounded`) ran on the poll's
  async task, and ammonia is super-linear on some inputs — measured in release
  on an M-series Mac, 2 MiB of `&` runs took ~2.4 s, U+00A0 runs ~3.4 s,
  nested `<div>`s ~37 s, and 8 MiB of `&` did not finish in ten minutes. Any
  feed author could serve such a body and hold a tokio worker, and the
  poller, for that long. Each entry body is now sanitized on tokio's blocking
  pool (`spawn_blocking`), under a process-wide semaphore of 4 permits (the
  default poll concurrency) that the blocking closure holds until ammonia
  returns, with a 5 s timeout on the permit wait and on the sanitize (real
  bodies take ≤ ~3.5 ms). On a timeout the poll sanitizes no further bodies
  for that feed: the entry and those after it keep the body already stored,
  or are stored without one if new (the reader shows the title and a link to
  the original); nothing degraded is built in its place. The poll does not
  save its `ETag` / `Last-Modified`, so the next poll is a full fetch rather
  than a `304`, and it is reported as a `Body` failure so the feed backs off
  and `/stats` says why. While any sanitize of a feed's is still running,
  that feed is given no other, so one hostile feed holds at most one thread
  however often it is polled (found in review: retries, overlapping polls
  and polls dropped mid-sanitize otherwise each started another until one
  feed held all four permits). The count starts when the sanitize does and
  ends when ammonia returns; a poll that finds its feed's sanitize given up
  on fails as a `Body` failure, and one that finds it merely in progress
  defers. It is tracked by feed, not by body hash: a hash let a feed dodge
  the refusal by changing its bytes each fetch, and refused other feeds
  carrying the same article for a timeout that was not theirs. A poll that cannot get a
  permit at all — every one held by other feeds' abandoned sanitizes — is
  not that feed's fault: it stores nothing (no bodiless entries, no
  validators), records no failure and keeps its cadence
  (`PollOutcome::Deferred`). **Known limit:** four hostile feeds (four URL
  variants of one will do) can still hold all four permits until their
  sanitizes finish, and every other poll defers meanwhile. That is made
  visible rather than prevented: `/stats` gains a row counting polls deferred
  for want of a permit and, while none has come free, "stalled" and since
  when; after 5 minutes each deferral logs at error level. A structural fix
  is tracked in #275. Ordinary bodies are stored byte-for-byte as before
  (#224's sanitize-then-bound order is unchanged). The server now builds its
  runtime itself and shuts it down with a 5 s bound, because a dropped tokio
  runtime waits without limit for blocking work such as an abandoned
  sanitize, which could outlast Fly's 45 s `kill_timeout`. Tested with a
  loopback feed serving a slow body: a timer on a current-thread runtime
  stalled 2.9 s during the poll before this change; the stored-body,
  validator and permit behaviours each have a test that fails when that part
  is removed.

## 0.4.6 — 2026-10-06

Renames no longer lose data. Renaming a subscription is a compare-and-swap
write that cannot erase another atproto client's concurrent edit (#149), and
renaming a folder changes only its name instead of rebuilding the record
(#268).

### Upgrade notes

- **No schema change, no new settings.** Upgrading from 0.4.5 is a deploy;
  rolling back to 0.4.5 is a redeploy.
- **Rename writes carry `swapRecord`.** A rename that races another client's
  edit is retried once against the fresh record, keeping that client's
  change, and otherwise shows "changed elsewhere … Reload and try again"
  instead of reporting success. A folder rename that fails now shows an
  error; it used to redirect as if it had worked.
- **The manage page posts the values it showed** (`seen_url`, `seen_title`,
  `seen_folder`, `seen_name`), so a change made elsewhere after the page
  loaded is detected too. A form posted without them still works.

### Fixed

- **Renaming a folder overwrote the folder record (#268).** `POST
  /folders/:rkey/rename` put `Folder::new(name, now)` over the existing
  record. Every rename reset `position` (the sort hint another
  `community.lexicon.rss` client may have set), replaced `createdAt` with the
  rename time, and dropped any field another client had added, because
  `lexicon::Folder` had no catch-all. A failed rename only logged a warning
  and redirected as if it had worked.

  **Mechanism.** `Folder` gains `extra`, a `#[serde(flatten)]` map of every
  field it does not name. The named fields are consumed first, so the map
  never holds `$type`, `name`, `position` or `createdAt`, and a serialized
  record never has a duplicate key. It is empty for a folder this build
  creates (`POST /folders`, OPML import), so those records are unchanged. A
  new `list_folders_with_cids` on the Rust client, the app-password client
  and the sidecar client, through `dispatch!`, returns each folder's CID, as
  `list_subscriptions_with_cids` does. There is no single-record `get`,
  because the sidecar has no `get` action. `rename_folder` takes
  `swap_record` on every backend.

  **The rename.** The handler reads the folder and its CID, changes only
  `name`, and writes it back with `swapRecord` set to that CID. On
  `InvalidSwap` it reads again and does a three-way merge on the name, using
  #149's retry bound. The ancestor is `seen_name`, which the manage page now
  posts and which holds the record's own name, or the first read when the
  form has no `seen_name`:
  - the reader left the name as shown: success, nothing written;
  - the record already has the reader's name (a double-submitted Save):
    success, nothing written;
  - the record still has the ancestor's name: the fresh record is renamed,
    so another client's concurrent change to `position` or anything else
    is kept;
  - someone else renamed it differently: nothing is written, and the
    reader sees "This folder was changed elsewhere … Reload and try again".

  Because `seen_name` is the exact record name, unlike a subscription's
  display title, it also catches a rename made elsewhere between page load
  and the first read. A second refusal is reported as the conflict. A folder
  that is no longer in the repo is reported as such and is not recreated:
  a put at a missing rkey would create it. A failed read or a failed write
  shows an error flash and writes nothing.

  Tested on both backends through the handler, against the swap-enforcing
  fake repo from #149: the exact record put on a rename, a concurrent
  `position` change kept across the retry, both renaming differently, both
  renaming the same, every swap refused, a 502, a missing folder, a failed
  read, the page-load window with `seen_name`, an unchanged name, the folder
  CID listing on each client, the catch-all round trip, and a new folder
  carrying no extra keys. Each test failed before the fix. All 20 mutants
  were killed, among them the record rebuilt with `Folder::new`, the
  catch-all dropped, the swap hardcoded to `None` on each backend, no retry,
  a conflict reported as success, agreement reported as a conflict, the
  error swallowed, a missing folder recreated, and the CID dropped from each
  listing.

  `Subscription` has no such catch-all either. A subscription rename keeps
  every field `Subscription` names (#147), but drops fields it does not
  name. That is left as a follow-up.

- **Renaming a subscription could erase another client's concurrent edit to
  it (#149).** Since #147 the rename handler reads the subscription record,
  applies the form's fields, and `putRecord`s the whole record back. Nothing
  tied the write to the read, so if another atproto client wrote the same
  record in between, our put replaced theirs and their change was gone with
  nothing to say so.

  **Mechanism.** `putRecord` now takes an optional `swap_record` on all three
  write paths — the Rust OAuth client, the app-password `PdsClient`, and the
  sidecar client — sent as `swapRecord` (the CID the caller read) and omitted
  when `None`. The sidecar's `put` action validates it as a CID string and
  passes it to `agent.com.atproto.repo.putRecord`. The PDS refuses a stale
  swap with `400 InvalidSwap`; `atproto::is_invalid_swap` recognises that from
  each client's structured `AtProtoError::Xrpc` by error name, including under
  a context and under `ApplyWritesIncomplete`. A new
  `list_subscriptions_with_cids` returns each record's CID, on both backends
  and through `dispatch!`; `list_subscriptions_sorted` and its callers are
  unchanged.

  **The rename.** It reads with the CID and writes with `swapRecord` set to
  it. On `InvalidSwap` it reads again and **merges**: a three-way merge of the
  form against the record as first read. The manage row always posts every
  input, so replaying the form would have put back fields the reader never
  touched — a review caught the retry repointing a record another client had
  just moved back to its old URL, and clearing that client's `siteUrl`. Now,
  per field (`url`, `title`, `folder`, and a posted `site_url`):
  - untouched by the reader: the fresh value stands;
  - changed by the reader only: their value is applied;
  - changed by both to the same value: agreement, not a conflict. When every
    change the reader made is already in the record, as with a
    double-clicked Save whose first request landed, the rename reports
    success and writes nothing;
  - changed by both, differently: nothing is written and the reader is told.

  The folder select renders only when the page has folders to list, so a
  rename posted with neither `folder` nor `seen_folder` leaves the folder
  alone. Reading that as "no folder" un-foldered every subscription retitled
  from such a page.

  #147's preservation of the other fields still holds. Whether a rename is a
  repoint, which drops the old feed's `siteUrl` and `fetchHint`, follows the
  reader's change. The gates re-run against the merged record, and the write
  goes under the new CID. A second refusal, or a field both sides changed, is
  reported as "This subscription was changed elsewhere … Reload and try
  again", never as success. Any other failure behaves as before: no retry,
  same message. A PDS that lists a record without a CID (outside the lexicon)
  gets the old unconditional write and a `warn` line.

  **What the reader changed.** The manage row now posts `seen_url`,
  `seen_title` and `seen_folder`: the values its inputs were pre-filled with.
  The title input shows a display fallback for an untitled record, so the
  record alone cannot say whether the reader edited it. With them, a field
  another client changed between page load and the first read is no longer
  mistaken for the reader's edit. Without them (a hand-made POST, or a page
  from an older build), the first read stands in. What remains: a field
  changed by both the reader and another client, where the other change
  landed before the first read, is last-writer-wins on that field. The
  conflict check compares against the first read, not the page-load record.

  **The cache follows the PDS.** The rename wrote the local `feeds` cache
  (the new title, or a new row for a repoint's URL) before the PDS write. A
  rename the PDS refused, whether a failed save or both attempts of a lost
  race, still left that behind, including a row the poller would fetch for
  no subscriber. The cache is now written only after the PDS write lands.
  Every gate on the URL still runs before it.

  **Other writers audited.** The read-state writes are blind writes, not
  read-modify-writes, so they have no CID to compare and are unchanged.
  Folder rename was a blind write too, one that rebuilt the record; the
  entry above (#268) makes it a compare-and-swap edit of the stored record. The other read-then-write paths — unstar, OPML folder
  creation, and the read-state reconcile — delete, create, or read existence
  only.

  Tested on both backends, end to end through the handler, against a fake
  repo that enforces `swapRecord` the way the reference PDS does. One case
  lands another client's edit between the read and the write: the edit
  survives and the rename lands. One refuses every swap: at most two puts,
  then the conflict message. Others cover a concurrent repoint or retitle the
  reader did not make, a title both sides changed, a repoint before the first
  read, a rename that did not land leaving the cache alone, a double-submitted
  Save, the same edit on both sides, and a page with no folder select. The
  wire tests show `swapRecord` present when given and absent otherwise on
  each client and on the sidecar. Each guard was mutated (39 mutants, including the swap
  hardcoded to `None` on each backend, the merge measured against the fresh
  record, and the cache written before the put), and every mutation failed a
  test.

## 0.4.5 — 2026-10-06

A teardown can now revoke the `rust` backend's sessions (#257): a new
`featherreader --revoke-all-sessions` signs every stored session out at its
PDS, and `deploy/teardown.sh` runs it before the wipe. Closing the races that
work exposed also changes how a token refresh and a sign-out write the session
row. Plus the documentation refresh.

### Upgrade notes

- **No schema change, no new settings.** Upgrading from 0.4.4 is a deploy;
  rolling back to 0.4.4 is a redeploy.
- **Session writes are now conditional.** A token refresh updates the session
  row only if it still holds the tokens the refresh started from, and never
  re-creates a row that a sign-out deleted. A sign-out deletes the row only if
  it is unchanged since it was read. Login still writes unconditionally. Users
  see no difference. A refresh that loses such a race revokes the tokens it
  could not store; if that revocation fails, a `warn` line says so ("a session
  changed or was signed out during its refresh").
- **`--revoke-all-sessions` is an operator tool, not a routine operation:**
  it signs every user out. See `deploy/teardown.md` for when and how to run
  it, its exit codes and its pre-flight checks.

### Security

- **A teardown now revokes the `rust` backend's sessions before the wipe
  (#257).** `deploy/teardown.sh` read DIDs only from `SIDECAR_DB`. On
  `FEATHERREADER_REPO_BACKEND=rust`, which production runs, it revoked
  nothing: wiping `FEATHERREADER_DB` dropped every refresh token unrevoked,
  live at each PDS until it expired.

  **The revoke command.** New operator flag `featherreader
  --revoke-all-sessions`, built like `--migrate-auto-vacuum`: it exits before
  binding a port or starting a scheduler, and skips `argv[0]`. It lists every
  `oauth_session` row with `oauth::store::list_session_subs`, which reads
  `sub` only, so rows that no longer decrypt are listed too. Each row goes
  through `sign_out_discovering`, the same sign-out `/logout` uses: a bounded
  RFC 7009 revocation, then a delete whatever the PDS said. A failure does not stop
  the walk. The clock is read **per session**, because each sign-out mints a
  client assertion that is valid for 60 s. A single timestamp taken at the
  start would have expired every assertion sent after the first minute, so
  those revocations would have been rejected while their rows were deleted.

  **Exit codes.** `0` means all revoked. `3` means some revocations failed;
  their rows are deleted anyway, except one that kept rotating or reappearing.
  `2` means nothing was done, and in that
  case nothing is deleted either. The causes of `2`:

  - bad configuration;
  - a missing database: it refuses rather than creating one and reporting
    "0 sessions" about the wrong file;
  - an unreadable store;
  - a missing signing key at `FEATHERREADER_OAUTH_KEY_PATH`: this mode loads
    the key and never creates one, since a fresh key is one no PDS can verify;
  - sessions stored with no buildable OAuth runtime;
  - sessions stored while the client is not the production one: a loopback
    or unset public URL, no encryption key, or no signing key. An incomplete
    environment does not fail to start; it starts as atproto's public dev
    client, or with a codec that cannot read a row. Every revocation would
    then fail while every row was deleted;
  - sessions stored while the secrets are present but **not the production
    ones**, checked in a pre-flight before the first sign-out:
    - no stored row decrypts with the encryption key (wrong or rotated);
    - the loaded signing key's thumbprint and `kid` are not in the JWKS the
      app serves at `/oauth/jwks.json`, as with a relative key path resolved
      in the wrong directory;
    - that JWKS cannot be fetched on the main pass. The post-stop
      `--revoke-all-sessions --sweep`, which `teardown.sh` appends, tolerates
      an unreachable JWKS but not a mismatch. The JWKS is the operator's own
      configuration, so it is fetched with a plain bounded client: https only,
      no redirects, 10 s, 64 KiB. Going through the SSRF guard made a
      split-horizon or LAN self-host fail the main pass every time.

    `--accept-unreadable` (`FR_ACCEPT_UNREADABLE=1` in `teardown.sh`)
    overrides only the "no row decrypts" refusal, for a store that is
    legitimately all unreadable: only pre-AAD rows, or a deliberate key
    rotation with no logins since. The unreadable rows are deleted and
    reported as failed (exit 3). Their tokens cannot be revoked by anyone.

  A completed run prints a last line,
  `revoke-all-sessions: revoked=N no_session=M failed=K`. Partial failure is
  deliberately not `1`. An older binary that ignores the flag exits 1 when its
  server fails to bind, and a failing wrapper exits 1 too; neither prints that
  line.

  **Teardown order.** The script runs: the sidecar revoke, then the Rust
  revoke **while the app still serves**, then the stop, then a Rust sweep,
  then the wipe. The wipe now also removes `FEATHERREADER_OAUTH_KEY_PATH`.
  The sweep runs only if `FEATHERREADER_DB` still holds Rust sessions, counted
  directly with `sqlite3`. It uses `FR_SWEEP_CMD` when set. A main-pass
  command that needs the running service (`docker compose exec`) cannot run
  after the stop, and used to abort every container teardown at this step;
  for Docker the sweep is `docker compose run --rm`.
  The main pass runs before the stop for a measured reason. A PDS
  authenticates a confidential client before revoking
  (`@atproto/oauth-provider` 0.23.1, `revoke()` → `authenticateClient`),
  using our `client-metadata.json` and `jwks.json`. The app serves both, and
  PDSes cache them for only 600 s, so a revocation after the stop would be
  rejected at most PDSes.

  **Refusals and failures.** The script refuses, before anything
  irreversible, when the backend is `rust` (or `FEATHERREADER_DB` holds Rust
  sessions) and there is no revoke command. A Rust pass proceeds only on exit
  `0` with `failed=0`, or exit `3` with `failed>0` (which warns), and only if
  the sentinel is the last line of output. Anything else aborts before the
  wipe. `\r` is stripped first, so a TTY wrapper's CRLF output still matches.
  The `SIDECAR_*` variables are optional on the `rust` backend when no
  `SIDECAR_DB` exists. On the `sidecar` backend the Rust step runs only if
  `FEATHERREADER_DB` holds Rust sessions, not merely because a revoke command
  is available. A DB `sqlite3` cannot read (corrupt, locked, unreadable) is
  counted as "unknown", never 0. The Rust step then runs, or the script
  refuses if there is no revoke command, instead of being silently skipped.

  **Sign-out vs. a concurrent refresh.** This changes `/logout` and
  `/account/delete` too. The app refreshes a session under an in-process lock;
  a sign-out does not take it, and the operator's revoke-all runs in another
  process. Two interleavings left a live token behind:

  - **Rotate, then delete.** The sign-out read R1. The refresh rotated the row
    to R2. The PDS answered 200 for the stale R1, and the sign-out then deleted
    the row holding R2, which was reported revoked and never revoked. The
    sign-out's delete is now a compare-and-delete (`DELETE … WHERE` the stored
    ciphertexts match what was read). On a mismatch it re-reads and revokes
    the new tokens, up to 3 attempts. Past that it reports a failure and
    **leaves** the newest tokens on record rather than deleting them unrevoked.
    Discovery follows the row: every read is revoked at the endpoint
    discovered, issuer-checked, for **its own** `(aud, issuer)`. A row
    re-read at another issuer (a re-login after a PDS migration) used to have
    its new refresh token posted to the old authorization server. That server
    answered 200 for an unknown token, so the session was reported revoked
    and its row deleted while the grant stayed live.
  - **Delete, then rotate (resurrection).** The refresh's write was an upsert,
    so a refresh in flight across a sign-out re-created the deleted session
    with fresh tokens. It is now a conditional `UPDATE` against the version
    the refresh started from. If the row is gone, the fresh tokens are revoked
    (best-effort, bounded) and the caller gets "no session". If another writer
    (a re-login: a new grant) replaced the row, theirs is kept and returned,
    so no update is lost. Our fresh tokens, from the old grant and stored
    nowhere, are revoked too. Login's write is still an upsert.

  As defence in depth, `revoke_all` lists the store again after its walk and
  walks anything new, up to 2 extra passes. Anything still stored after that
  is reported as failed. The report holds one **final** outcome per DID, so a
  DID that failed and was then revoked by the re-list is reported revoked.
  `late` lists only DIDs absent from the first listing.

  **Tests.** New `scripts/test-teardown.sh`, 83 assertions, runs the real
  script against throwaway SQLite files with stub commands. It is wired into
  CI (new `teardown` job) and `scripts/ci.sh`. Against the original script, 21
  of the first 30 failed. Each later round's cases failed first against the
  script before that round's fix: the sentinel cases (17), the sidecar-backend
  cases (6), the CRLF cases (5), the post-stop sweep cases (6), the
  unreadable-DB cases (4), `--sweep` (2) and `FR_ACCEPT_UNREADABLE` (3).

  Tests against a real-TLS fake authorization server cover:

  - revoke-all: every session revoked, one server failing, an unreadable row,
    an empty store;
  - each assertion's `iat` coming from its own clock reading;
  - a refresh against a deleted row (no resurrection, fresh token revoked) and
    against another writer's replacement (no lost update, our fresh token
    revoked, theirs not);
  - the pre-flight against a fake JWKS: matching, mismatching (main pass and
    sweep), and unreachable (main pass refused, sweep allowed). Also a wrong
    encryption key, a Null codec that passes everything else, a partly
    unreadable store, a JWKS on loopback (passes), an http JWKS URL (refused),
    and `--accept-unreadable` (passes an all-unreadable store, does not
    bypass the client or signing-key checks);
  - a session that moves issuer mid sign-out, against two fake authorization
    servers: the old one never receives the new token.

  Injected-hook tests cover a rotation between read and delete, a row that
  keeps rotating, a row deleted concurrently, sessions created during the
  walk, the bounded re-list, and one final outcome per DID (fail then succeed
  is revoked only; failing every pass is one entry). Main-binary tests cover
  the dev-client, Null-codec, keyless and wrong-encryption-key refusals,
  `--sweep` and `--accept-unreadable` parsing, and `--accept-unreadable` end
  to end (2 without it, 3 with every row deleted).

  Each new guard was broken on its own and a test failed every time (66 of
  66).
  `deploy/teardown.md` gains the procedure, including Fly's.

### Docs

- **The GitHub-facing docs describe 0.4.4.** `src/config.rs`'s settings
  table, which the README calls the complete list, was missing ten variables
  the code reads (`FEATHERREADER_ENV`, `FEATHERREADER_BETA_CAP`, and the eight
  scheduler knobs in `scheduler.rs`); they are added with the defaults the
  code uses. `deploy/teardown.md` implied the kill script revokes every
  session; on the `rust` backend it revokes none, since it reads only
  `SIDECAR_DB` and the Rust client has no fleet-wide revoke, and it now says
  so. The OAuth sidecar's README said the Rust server never does OAuth itself,
  untrue since 0.3.0. `.github/workflows/README.md` gains the three release
  and gate workflows. `ci.yml` counted five jobs (there are seven), and
  `release-image.yml`'s header stated a claim about `:latest` and then
  contradicted it. `dependabot.yml` waited for a Dockerfile under `deploy/`
  (it is at the root, digest-pinned). The README says a large read-state
  flush is split into calls of 200 writes / 128 KiB (#242). The design
  docs get status lines: standard.site shipped in 0.4.0 with the flag on in
  production, the network spec's adoption probe shipped in 0.2.8, and the
  older plans that called capacity work and open registration "0.4.0 work" are
  marked historical. `SECURITY.md` gets a supported-versions table, and
  `CONTRIBUTING.md` lists the CI gates `scripts/ci.sh` does not run.
- **Every doc audited against the code, and the open risks tracked.** Four
  audits went through every Markdown doc. `NETWORK-SPEC.md` now says what is
  built (the adoption probe, the `PdsClient` guard) and what is not; its §7.2
  privacy copy, which promised a `/network/opt-out` route that does not exist,
  is labelled a draft; and §8's claim that `PdsClient` bypasses the SSRF guard,
  false since v0.2.8, is corrected. `STANDARD-SITE-0.4.0.md` carries its final
  status and per-step PRs, `DESIGN.md` its shipped state, and every item in the
  review and rollout docs its state today, with issues #257–#263 filed for the
  open ones. The operational docs were checked by running them: a local sidecar
  needs `SIDECAR_DEV=true`; the `rust` backend still requires
  `SIDECAR_INTERNAL_SECRET` on a production-like instance; teardown needs
  `FR_STOP_CMD`, and on the `rust` backend it revokes no sessions (#257).
  `deploy/upgrade-from` is 0.4.4, and the ownership diagram is re-rendered with
  the chunked `applyWrites` flusher. A final sweep checked the numbers, line
  references and forward-looking statements in docs and comments: the scheduler
  and `main` module docs named two background tasks where there are eight; the
  `web.rs` route list lacked thirteen routes and said OAuth always goes through
  the sidecar; the `Cargo.toml` base64 note still called the second copy
  pending, though it landed with reqwest 0.13.5 and the pin is 0.23;
  `upsert_feed` has eight non-test callers, not "about 20"; the workflow
  comments still waited for the repo to go public; and stale `file:line`
  references in the review docs, the Caddy configs and two code comments now
  name the function instead (comment-only changes in code).

## 0.4.4 — 2026-10-05

The feed parser moves to feed-rs 3.0 with entry ids and permalinks unchanged,
real RSS bylines, and a parser panic contained as a parse failure; the SSRF
guard refuses the reserved and documentation ranges it missed.

### Upgrade notes

- **No schema change, no new settings.** Upgrading from 0.4.3 is a deploy;
  rolling back to 0.4.3 is a redeploy.
- **What changes on the next poll of each feed:** bylines. RSS items that
  showed "author" (or an Atom author that showed "unknown") get the real name,
  or none when only an address is given. Entry ids, titles, links, dates and
  content do not change: a differential run over 27 live feeds (774 entries)
  found no difference in any of them.
- **A feed whose author field makes feed-rs 3.0 panic** (a multi-byte
  character touching the email address) now fails as a parse error with
  backoff, until the item leaves the feed. 2.4 parsed it. None of the 27
  sampled feeds does this.
- **Dependencies:** tokio-rustls 0.26.6; sidecar `@atproto/api` 0.22 (the
  sidecar is not the production backend); CI action pins.

### Security

- **The SSRF guard refuses the reserved and documentation ranges it was
  missing** (closes #217): IPv4 `240.0.0.0/4` (RFC 1112 §4; `is_broadcast()`
  covered only its top address), `192.0.2.0/24`, `198.51.100.0/24` and
  `203.0.113.0/24` (RFC 5737), and IPv6 `fec0::/10` (RFC 3879), `100::/64`
  (RFC 6666) and `2001:db8::/32` (RFC 3849). None can host a public feed. The
  IPv4 ranges are refused inside every IPv6 form the guard already unwraps,
  because both paths call the one IPv4 check; a test wraps each in all eight
  forms so that stays true. The doc comment on `net::is_forbidden_ip` is now
  the complete list, with RFCs. Each new range was deleted in turn and a test
  failed every time. The ISATAP fixtures moved from `2001:db8::` to a real
  global prefix, since under a refused prefix they would pass without the
  ISATAP decoder.

- **A local `docker build` no longer sends the app's OAuth signing key to the
  Docker daemon** (#218). `.dockerignore` excluded the sidecar's `*.jwk.json`
  but not the Rust app's `oauth-signing-key.json`, which is gitignored and
  present in local checkouts; it now excludes `**/oauth-signing-key*.json`, and
  `.claude` (local worktree copies). Measured with a probe build that copies the
  whole context: before, the key and `.claude` were in it (50.8 MB); after,
  neither (4.0 MB). Shipped images were never affected: the Dockerfile copies
  named paths only, and release images build from a clean CI checkout.

### Changed

- **feed-rs 2.4 → 3.0, with entry ids and permalinks held to their 2.4
  values** (#249). 3.0 adds `<comments>` and `wfw:commentRss` URLs to
  `entry.links`, and its default id generator hashes the *first* link. An
  id-less item listing its comments link before `<link>` would have got a new
  guid (stored a second time for every reader) and the comments page as its
  permalink. Feeds are now parsed through `parse_feed`, whose id generator
  hashes the first non-comments link with the same feed-rs function 2.4 used,
  and comments links are never candidates for the permalink or
  `stable_guid`. An entry with no guid and no permalink used to get a random
  UUID from feed-rs, so it was a new row on every poll; it now gets the
  deterministic `stable_guid`.
  **Bylines are names.** 2.4 named every RSS `<author>` "author" and an Atom
  author with an empty `<name>` "unknown", and those words were stored as the
  byline. 3.0 separates the name from the address; FeatherReader strips the
  parentheses 3.0 leaves on the RSS `address (Name)` form, and an author given
  only as an address has no byline; the byline is the first author that has
  a name (an item may give `<author>` as an address and the name in
  `<dc:creator>`). Because the entry upsert refreshes `author`, entries still
  in a feed get the real name on their next poll.
  **A panic inside feed-rs is a parse failure.** 3.0 panics when a multi-byte
  character touches an author address (`jose@example.com（José）`,
  `Zoë «zoe@example.com»`) in RSS `<author>`, `<dc:creator>`,
  `<managingEditor>`, `<webMaster>`, RSS 1.0 `<dc:creator>` or a JSON Feed
  author: its name/address splitter slices on a byte that is not a character
  boundary. Uncaught, the panic escaped `poll_feed` and killed the poll task
  after the scheduler had moved `next_poll`, recording nothing — the feed
  stopped updating silently. `parse_feed` now catches it, and the poll
  records `FailureKind::Parse` ("feed parser panicked: …") and backs off. The
  whole feed fails until the item leaves it; none of the 27 live feeds
  triggers it.
  **Dedup-key hashes no longer depend on the Rust release.** `stable_guid` and
  `bound_guid` used std's `DefaultHasher`, whose algorithm std leaves
  unspecified, so a toolchain bump could have re-keyed those entries and
  stored each again. They use `siphasher`'s SipHash-1-3 with zero keys (a new
  direct dependency, already in the tree) — what `DefaultHasher` is today, so
  stored values are unchanged; tests pin values produced by the old code.
  feed-rs's own id generation already used fixed-key `siphasher`.
  **Measured, not assumed:** a throwaway harness parsed the same bytes with
  both versions through FeatherReader's field choices — the 10 feed fixtures
  in the tests, 11 edge-case fixtures, and 27 live feeds (RSS 2.0, RSS 1.0,
  Atom, JSON Feed; 774 entries). On the live feeds: 0 differences in guid,
  title, permalink, published/updated date, or content; 123 bylines in 6
  feeds changed, all from "author"/"unknown" to the name (or none). On edge
  fixtures 3.0 also parses `Jun 05 2020 10:00:00 GMT` dates and RSS
  `<atom:updated>`, and strips the wrapper `div` from Atom `type="xhtml"`
  text. **One regression stays:** in invalid RSS with unescaped markup inside
  `<title>`, `<description>` or `<content:encoded>`, 3.0 keeps only the text
  before the first child element (2.4 kept the markup), and an id-less item
  with such a title gets a new generated id. None of the live feeds does
  this. Ten tests pin the above. Seven failed before their fix; the three
  that passed pin values (2.4's generated id, the stored hash keys) and each
  fails when the code under it is mutated.

## 0.4.3 — 2026-10-05

Two write-path fixes that apply on any PDS: `applyWrites` is sent in calls of
at most 200 writes and 128 KiB, and a read-state flush whose local
`pds_created` flag disagrees with the PDS now reconciles instead of failing
every round. Found while evaluating vlpds.

### Upgrade notes

- **No schema change, no new settings.** Upgrading from 0.4.2 is a deploy;
  rolling back to 0.4.2 is a redeploy.
- **What to look for after deploying:** a reader whose read-state sync was
  already stuck recovers on the next flush, with one `readState` listing. An
  OPML import of more than 200 feeds now succeeds, or reports how many of them
  landed.
- **`deploy/upgrade-from` moves to `0.4.2`,** the release deployed before this
  one, so the upgrade-boot gate tests from it.

### Fixed

- **A read-state flag that disagreed with the PDS stopped a reader's
  read-state sync for good (#241).** The flusher picks `#create` or `#update`
  per feed from `read_cursor.pds_created`, which it learned only from a
  successful flush, and all of a DID's ops ride one atomic `applyWrites`. A
  success whose answer was lost, or a fresh or restored database against a
  repo already holding the records (the rkeys are stable), left the flag false
  over a record that exists; a record deleted elsewhere left it true over one
  that does not. One op failed, the batch failed, and every later flush sent
  the same batch. Now a failure that could be that triggers one listing of the
  DID's `readState` collection, sets `pds_created` to what is there, and
  retries once if anything changed — never more, and never when the listing
  fails or changes nothing. What the reference PDS sends was read from its
  source: with no `swapRecord`, the collision surfaces in `@atproto/repo`'s MST
  (`There is already a value at key` / `Could not find a record with key`), a
  plain `Error` that xrpc-server answers as **500 `InternalServerError`** with
  the message stripped, so there is no narrower signal; 400
  `InvalidRequest`/`InvalidSwap`/`RecordNotFound` and 409 are also matched,
  for a PDS that checks explicitly. Transport failures, 401/403, 429 and
  502/503/504 are returned as before, without a listing. The match is on the
  structured error, so the Rust client now attaches
  `AtProtoError::Xrpc { status, error }` to a rejection as the sidecar client
  already did; its message is unchanged. Tested end to end on both backends
  against a stateful fake repo with the reference's create/update semantics,
  including a batch that landed in part; each added guard was mutated and
  every mutation failed a test.
- **A read-state flush split by #240 that failed part-way starved every
  cursor after the failure.** The calls go in rkey order and stop at the first
  failure, but `flush_did` settled cursors only on full success, so call 1's
  committed creates stayed dirty with `pds_created` false, went out again as
  `#create`, were refused, and stopped the run at the same place every round.
  On any flush error carrying `ApplyWritesIncomplete`, the landed prefix is now
  marked created and cleaned (the same conditional `updated_at` clear as a
  success) before anything else is decided, and the reconcile retries only
  what did not land; a retry that part-lands is settled the same way. The
  mismatch match now also walks `ApplyWritesIncomplete`'s own cause, because
  that error's `source()` skips its cause's top layer — on the sidecar client
  that layer IS the `AtProtoError`, and every sidecar reconcile test went red
  on the merge until it did. A retry that fails again now carries the PDS's
  reason in its message, so the flusher's and sign-out's `%err` log lines say
  why, not only "failed again".

- **An OPML import of more than 200 feeds failed outright, and a large
  read-state flush could too (#240).** `add_subscriptions_bulk` sent one
  `applyWrites` create per feed in a single call (up to the 500-feed per-DID
  cap), and `flush_read_states` sent every dirty cursor for a DID in one call.
  The reference PDS refuses more than 200 writes a call (`Too many writes.
  Max: 200`, in `packages/pds/src/api/com/atproto/repo/applyWrites.ts`; the
  lexicon itself sets no `maxLength`), and before atproto#4989 (2026-05-21) it
  also refused an `applyWrites` body over its 150 KiB `jsonLimit`.
  `atproto::apply_writes_chunked` now sits under every client's
  `apply_writes` — OAuth, sidecar and direct — and sends calls of at most 200
  writes and 128 KiB of serialized writes, in input order, stopping at the
  first failure. A split batch is atomic per call, not as a whole, so the
  error carries `atproto::ApplyWritesIncomplete`: the first `landed` writes
  committed, the failed call's writes are in doubt, and nothing after it was
  sent. The OPML import now reports a part-landed import as "Imported 200 of
  450 feeds…" rather than "nothing was imported". The read-state flusher still
  treats any error as a failed flush; the landed prefix is there for it to use
  (#241). An empty batch on the direct client now sends nothing, as the other
  two clients already did. Established with a fake PDS that refuses what the
  reference PDS refuses, on all three clients and through `POST /opml`; the
  refusals were confirmed red before the fix, not assumed.

### Docs

- **The README describes 0.4.2.** It still described a reader of RSS feeds
  alone, said the hosted instance ran the `sidecar` OAuth backend (it has run
  `rust` since the 2026-09-13 cutover; `fly.toml` says so), promised a manual
  dark-mode toggle that no template renders, and said nothing about the
  publication poller, link cards, the upgrade-boot gate or deploying by digest.
  Rewritten against the code: standard.site publications beside RSS, the
  invite-only beta as the templates state it, a configuration table that points
  at `src/config.rs` as the source of truth, the CI gates as `ci.yml` runs them,
  and the release pipeline. The two architecture diagrams become four, drawn
  from `fly.toml`, the `Dockerfile`, the Caddyfile, `store.rs`, `scheduler.rs`,
  `standard_site.rs` and the release workflows — architecture, data ownership,
  polling, and the release pipeline (#244). They are light/dark PNGs rendered
  from `design/architecture/*.mmd` and embedded with `<picture>` (#245), not
  inline Mermaid: the GitHub mobile app and crates.io show inline Mermaid as
  raw code. Every relative link was checked to resolve.

---

## 0.4.2 — 2026-10-04

A public feature page for standard.site, a latest-releases call-out, and link
cards, so a feather-reader.com link posted to Bluesky unfurls with a
description and an image.

### Upgrade notes

- **No schema change, no new settings.** Upgrading from 0.4.1 is a deploy;
  rolling back to 0.4.1 is a redeploy.
- **Link cards build absolute URLs from `FEATHERREADER_PUBLIC_URL`**, the
  setting OAuth already uses. Left unset it is `http://localhost:8080`, and
  link cards then point there; set it to the public origin.

### Added

- **A public feature page for standard.site, at `/standard-site`.** What a
  publication is (a `site.standard.publication` record whose articles are
  `site.standard.document` records in the author's repo), what FeatherReader
  shows from one (title, date, link, plain-text summary from `description` or
  `textContent`; never the per-platform `content`), that the subscription is
  the same portable `community.lexicon.rss.subscription` record re-read on the
  same interval on its own loop, how to subscribe, and the limits: summaries
  only, public repos only, reading only (no `site.standard.graph.subscription`),
  the 30 s read deadline, and that a non-publication `at://` row is kept as
  `unsupported`. **The how-to-subscribe section is conditional on
  `FEATHERREADER_STANDARD_SITE`** exactly as the landing and about pages are
  (#234): with it off, the page says the instance isn't accepting new
  publication subscriptions and that the ones it already follows are still
  read. Public and cacheable like `/about` (`public, max-age=300`). Linked
  from the landing page's publications point, from `/about`, and from the
  shared footer. Every claim on the page was checked against
  `standard_site.rs`, `feed.rs`, `web::add_subscription` and
  `design/STANDARD-SITE-0.4.0.md`.
- **A "latest releases" call-out** on `/standard-site` and the landing page,
  summarising 0.4.1 and 0.4.0 in a sentence or two each and linking each
  GitHub release page and its CHANGELOG section. **The data lives in one
  place, `web::RELEASES`** (a `const` slice of `web::Release { version, date,
  summary }`): the two URLs are derived from `version` and `date`, and
  `templates/releases.html` renders whatever the slice holds, so announcing
  the next release is one new entry at the top. A test pins the shape (newest
  first, `YYYY-MM-DD` dates, the tag and changelog-anchor URL forms).

### Link cards for posted links

- **A feather-reader.com link now unfurls with a description and an image.**
  Measured before the change with Bluesky's own card service:
  `cardyb.bsky.app/v1/extract?url=https://feather-reader.com/` returned
  `{"title":"FeatherReader — read, quietly","description":"","image":""}`,
  because `<title>` was the only tag in `base.html` it could use. Every page
  now carries a `web::Card` — `<meta name="description">`, the Open Graph
  set (`og:type`, `og:site_name`, `og:title`, `og:description`, `og:url`,
  `og:image` with type, width, height and alt), `twitter:card`
  (`summary_large_image`) and `<link rel="canonical">`. Card fetchers read
  the initial HTML server-side, run no JS, send no cookies and resolve
  nothing relative, so `og:url` and `og:image` are absolute on
  `Config::public_url` (`FEATHERREADER_PUBLIC_URL`; production's is
  `https://feather-reader.com`). Each signed-out page — `/`, `/about`,
  `/privacy`, `/terms`, `/stats`, `/login`, `/beta/redeem` — has its own
  title and description; a page that renders a session's private view
  (`/`, `/manage`, `/entries/:id`) carries the site's generic card pointing
  at the front door, plus `noindex`, so no heading, feed name or handle
  reaches `<head>`.
- **The share image** is `static/social-card.png`, 1200×630 (the ~1.91:1
  Bluesky renders), 69 KB, served from `/static` with the same
  `public, max-age=300` as the other assets. Its source is
  `static/social-card.svg` — the favicon's feather in spruce beside the
  wordmark and tagline, in the light-scheme tokens from `style.css` — and
  `scripts/social-card.sh` regenerates the PNG with whichever of
  `rsvg-convert`, `sips` (macOS, built in) or headless Chrome is present;
  no Rust dependency, no font fetched.
- Tests (router level, each failing before the change): the landing page
  and `/about` render the card with absolute `https` URLs; the origin
  follows the configured public URL; every public page has its own
  description and `og:url`; the image is served as `image/png`, under 1 MB,
  with a PNG header whose dimensions match the tags; private views carry the
  generic card, `noindex`, and neither the handle nor the DID in `<head>`.
- Not verifiable before a deploy: the cardyb check above, re-run against
  production.

---

## 0.4.1 — 2026-10-04

The public pages say what 0.4.0 does, and the subscribe form can submit the
DID form of a publication URI, which browsers refused in 0.4.0.

### Upgrade notes

- **No schema change, no new settings.** Upgrading from 0.4.0 is a deploy;
  rolling back to 0.4.0 is a redeploy.
- **What changes depends on `FEATHERREADER_STANDARD_SITE`.** With it off, the
  subscribe input is the same as in 0.4.0 (`type="url"`, same attributes), and the landing and about pages
  describe publications and say this instance isn't accepting new publication
  subscriptions. With it on, the pages and the form say how to subscribe, and
  the subscribe input accepts `at://did:…`.

### Added

- **The website says what 0.4.0 does.** The landing page and `/about` describe
  standard.site publications beside RSS feeds — what a publication is (a
  `site.standard.publication` record whose articles are
  `site.standard.document` records in the author's repo), what is shown (title,
  date, link, plain-text summary; never the per-platform `content`), that the
  subscription is the same portable `community.lexicon.rss.subscription`
  record, and how to subscribe. The subscribe form on `/manage` gains a hint
  with both accepted spellings, `at://did:plc:…/site.standard.publication/…`
  and the handle form. **Every how-to-subscribe line is conditional on
  `FEATHERREADER_STANDARD_SITE`**: with it off, `add_subscription` refuses
  every `at://` paste, so the pages say the instance is not accepting new
  publication subscriptions instead of advertising a form that would be
  refused. The flag is threaded into `LandingTemplate`, `AboutTemplate` and
  `ManageTemplate`; `web` tests pin both states of each page.

### Fixed

- **The DID form of a publication URI could not be submitted from a browser.**
  The subscribe input was `type="url"`, which browsers validate with the WHATWG
  URL parser — and that parser rejects `at://did:plc:…/…` (the colons in the
  DID read as a port), the same failure `url::Url::parse` has that
  `feed::is_storable_feed_url` works around. So the form #230 added accepted
  the DID form on the server and refused it client-side, with no request
  sent. Established with Node's WHATWG `URL` (`ERR_INVALID_URL` for the DID
  form; the handle form parses). With the flag on the input is now
  `type="text"` with `inputmode="url"`; with it off it is unchanged. A text
  input loses the browser's scheme check, so it carries a `pattern`
  (`web::FEED_URL_PATTERN`) that still asks for `http(s)://` or `at://`, in
  any case and with surrounding whitespace allowed (a text input, unlike
  `type="url"`, does not trim before checking); otherwise `example.com/blog`
  reached the handler and came back as "Couldn't find a feed".

### CI

- **The crate publish is dispatched by `release-image`, not triggered by
  `workflow_run`.** crates.io Trusted Publishing refuses the `workflow_run`
  event ("does not support the `workflow_run` event trigger due to security
  concerns"), so the ordering #223 added failed the first real release: v0.4.0's
  automatic publish was rejected, and 0.4.0 was published by dispatching
  `release-crate.yml` against the tag by hand. `release-image` now ends with a
  job that dispatches it, after the gate passes and the image is pushed; the
  order is unchanged.

## 0.4.0 — 2026-10-03

**standard.site support.** FeatherReader now reads standard.site publications
(`site.standard.publication` / `site.standard.document` records in their
authors' atproto repos) as subscriptions, alongside RSS. The 19 publication
subscriptions already stored in production start delivering when this version
is deployed. Plan and measurements: `design/STANDARD-SITE-0.4.0.md`.

### Upgrade notes

- **No schema change.** Upgrading from 0.3.10 is a deploy. Rolling back to
  0.3.10 is safe: it re-derives `feeds.kind` from the URL at start (so the new
  `unsupported` kind becomes `publication` again, which it does not poll).
- **Two data fixes run at every start, both no-ops once done:** `feeds.kind` is
  re-derived from the URL, as since 0.3.9, now with a third kind, `unsupported`
  (below). And any entry stored with a `published` date more than two days in
  the future has that date cleared (#213).
- **A stored publication is polled whatever `FEATHERREADER_STANDARD_SITE` says.**
  The flag decides what may be STORED: with it on, a publication can also be
  pasted into the subscribe form. With it off, nothing new is stored, but the
  rows already stored are read.
- **New settings:** `FEATHERREADER_PUBLICATION_READ_DEADLINE_SECS` (default
  `30`, must be at least 1): the longest one publication read may take. It is
  kept under Fly's 45 s `kill_timeout`, so the read in flight at shutdown can
  finish.
- **Stricter settings:** `FEATHERREADER_POLL_INTERVAL=0` is now refused at
  startup. It made a healthy feed due again the moment it was read.
- **A new background loop**, the publication poller, starts 75 s after boot.
  `FEATHERREADER_STARTUP_DELAY_SECS` shortens it like the others.

### Added

- **Publications are polled** (#225). They have their own loop
  (`scheduler::run_publication_poller`), separate from the RSS poller, so a
  slow publication can never hold up RSS. It reads due publications as they
  come, checks shutdown and the DB-size watermark before each read, and reads a
  row at most once per pass.
- **Each publisher's repo is read once per pass, however many of its
  publications are due** (#228). Up to 16 per read, each with its own document
  cap, so a busy publication cannot starve a quiet sibling of documents.
- **Subscribe from the form** (#230). With the flag on, paste
  `at://did:plc:…/site.standard.publication/…` or the handle form
  `at://alice.example.com/site.standard.publication/…`. The handle is resolved
  to its DID before storing. The first poll runs at once, so articles appear
  immediately.
- **A new feed kind, `unsupported`** (#225), for any `at://` row that is not a
  well-formed publication: another collection, a handle, a non-canonical
  spelling, an invalid DID. Such rows are never polled, and are counted as
  unpollable on `/admin/metrics`.

### Security

- **Every stored field from a feed or a publication has a size bound** (#224,
  closes #205), set from production's 4,389 real entries: title 5,000 bytes,
  author 1,000, URL 8,192, stored body 2 MiB, entry id 2,048 (an over-long id
  becomes a stable hash). Over-long values are truncated, never refused. A body
  is sanitised first and bounded after, so markup the sanitiser strips never
  counts against it. Plain text is bounded exactly in one pass.
- **One malformed record no longer costs a whole page** (#224, closes #177).
  In a reader's own repo, the listing is REFUSED (skipping would silently drop a
  subscription) and the reading and manage pages show an alert. In a
  publisher's repo the record is skipped, counted, and charged to the walk's
  byte budget.
- **A publication read has an overall deadline** (#225), so a slowly paging
  repo cannot hold the publication loop for hours.

### Changed

- **Publication failures are filed under what happened** (#225). A deleted
  publication record, a tombstoned DID (PLC 404), `RepoNotFound` or
  `RepoDeactivated` is `status` or `parse`, not `fetch`, in the `/stats` cause
  histogram. `fetch` is kept for answers that never arrived.

### API (breaking, for users of the `feather-reader` crate)

- `atproto::AtProtoError::DidResolution` gains a `cause:
  atproto::DidResolutionCause` field (`#[non_exhaustive]`).
- `atproto::ListRecordsResponse` gains `malformed` and `wire_bytes`;
  `atproto::RecordWalk` gains `malformed`. Code constructing either by struct
  literal must set them.
- New: `atproto::MalformedRecords`, `standard_site::fetch_repo`,
  `standard_site::NotAPublication`, `feed::poll_feed_by_kind`,
  `feed::poll_publication_group`, `store::due_feeds_of_kind`,
  `store::stagger_unscheduled`.

### Known, not fixed here

- **#226:** ammonia's time is quadratic in some inputs (`&`, deep nesting,
  U+00A0), and sanitising runs on the poller's async task. Predates 0.4.0.
- **#227:** some answered-but-bad publication reads are still filed as `fetch`
  (an empty body, a 200 error envelope, running out of pages).
- **#229:** a one-repo group shares one byte budget, so in principle big
  siblings can starve a quiet publication of bytes. It is not reachable at
  measured scale.
- **Recorded decisions:** a group of up to 16 publications shares one 30 s
  deadline, and checks the watermark once. A publication needing ~80 pages
  (~2,000 documents) would miss the deadline; today's largest is 7.

### CI

- **An upgrade-boot gate, and nothing publishes until it passes.** 0.3.9
  passed every check, was tagged, published to crates.io and ghcr.io, and
  crash-looped production on its first boot. `scripts/upgrade-boot.sh` runs the
  real previous release's image to create and seed a database, then the
  candidate image against it (migrate, then a full boot that must answer
  `/health`), then a full boot of the previous image again to prove rollback.

  - On pull requests touching the app, `upgrade-boot.yml` builds the candidate
    and runs it.
  - In `release-image.yml` it runs **before** the push, so a failure pushes no
    image and moves no tag. The image pushed and attested is the one the gate
    tested, not a second build that matches it only on a warm cache.
  - `release-crate.yml` now runs after `release-image` succeeds for the same
    tag, instead of in parallel, so a failed gate publishes no crate either.
  - The previous release is read from `deploy/upgrade-from` (now `0.3.10`), not
    from the newest tag, which can be a yanked release. Bump it once a new
    version is deployed and healthy.

  Verified locally: `0.3.8 → 0.3.9` fails at the migrate step with `no such
  column: kind`, the production error; `0.3.8 → 0.3.10` passes all five steps.

- **The `:latest` comment in `release-image.yml` was wrong.** It said a hotfix
  on an older line could never move `:latest` backward. `latest=auto` emits
  `:latest` for every non-prerelease version tag, so it can. Corrected; deploys
  are by digest regardless.

### Fixed

- **A future-dated RSS item was unsweepable and permanently first in the reading
  list** (#188). `feed::entry_time` was `e.published.or(e.updated)` with no upper
  bound, so an item dated in the year 2999 was stored verbatim and then became
  permanent: both retention sweeps test `COALESCE(published, fetched_at) <
  cutoff` and a future date is never less than either, the per-feed keep-set
  orders on the same expression `DESC` where it is rank one forever, and every
  list view puts it at the top. One item in one feed, there for good.

  Discarded rather than clamped to now, which is the rule the publication path
  already follows (#186) and the reasoning transfers: the entry upsert refreshes
  `published` every poll but stamps `fetched_at` once, so a clock-derived value
  is rewritten every cycle and the row can never age. Undated is the honest
  answer, and `fetched_at` then dates it and holds still.

  Each candidate is judged separately rather than the winner of `or`, so a feed
  with a bogus `pubDate` beside a credible `atom:updated` keeps the good date —
  that is the ordinary shape of a broken-clock feed, not a rare one. The ceiling is two days, deliberately looser than the publication path's
  five-minute grace (see the last paragraph below).

- **An undated entry was the newest row to the cap and the oldest to the reading
  list** (#187). The per-feed keep-set and both sweeps order on
  `COALESCE(published, fetched_at)` — correctly, or a feed of undated items
  would trim its own freshest rows. `list_entries` and the id projection behind
  "mark this page read" ordered on bare `e.published DESC`, and in SQLite `NULL`
  sorts LAST under `DESC`. So one undated entry was at once safe from eviction
  and parked at the bottom of every list below years of read articles, where no
  reader would see it. `site.standard.document` makes `publishedAt` optional, so
  publication feeds reach this far more readily than RSS ever did.

  The index worry was measured on the query the app actually sends (a LEFT
  JOIN on `entry_state` and an EXISTS on `sub_ref`), and the existing
  `(feed_id, published)` index serves the new ordering as well as it served the
  old one. A `(feed_id, published, fetched_at)` replacement meant to keep the
  queries covering was tried and removed in review: the default prev/next query
  never chose it, and with the old index dropped that query ran about 3.8x
  slower (34 ms against 9 ms at 40 feeds x 1,000 entries). **No schema
  change.**

  **Rows already stored with a future date are re-dated at startup**: their
  `published` is cleared, so `fetched_at` dates them. Otherwise an item dated
  2999 that has already left its feed would never be polled again to be
  corrected, and would stay first in the list and survive the per-feed cap.

  The future-date bound is **two days**, not the publication path's five-minute
  clock-skew grace, and the asymmetry is deliberate. There a refused
  `publishedAt` falls back to the record key's TID — a real write time — so a
  tight bound costs almost nothing. In a feed there is no such fallback, and the
  ordinary cause of a future `pubDate` is a local time stamped `+0000` (up to 14
  hours out) or a post scheduled slightly ahead; refusing those would leave real
  articles with no date on screen. What the bound must prevent is a date that can
  never become past, and two days clears the whole UTC offset range while still
  refusing the year 2999 by a wide margin.

---

## 0.3.10 — 2026-10-03

**0.3.9 does not start against any existing database. 0.3.10 is 0.3.9 with
that fixed.** Upgrade from 0.3.8 or earlier straight to 0.3.10; everything
under 0.3.9 below ships here, including its schema change.

**Schema: one additive column and one index**, both from #184 and both applied
automatically at start: `feeds.kind`
(`ALTER TABLE feeds ADD COLUMN kind TEXT NOT NULL DEFAULT 'rss'`) and
`idx_feeds_kind`. Every row's `kind` is re-derived from its URL on each start.
No `fly.toml` change.

**One new optional setting:** `FEATHERREADER_PUBLICATION_RETENTION_DAYS`
(default 3650), from #206. It bounds standard.site publication entries only.

**This is the first deployable build of everything under 0.3.9.** That is 31
files, much of it on the live Rust OAuth backend and the atproto layer, so
expect these on the first boot:
- if any `at://` rows exist, one `feeds.kind re-derived` log line, with
  `to_unpollable` counting them as they move to `publication`. Without such
  rows the column is backfilled silently, and no line is NOT a failed
  migration: `PRAGMA table_info(feeds)` showing `kind` is the check;
- `/stats` counts changing for the same reason, and only on such instances;
- a reader whose repository exceeds the record-walk page budget now gets an
  error instead of a silently truncated subscription list.

**Do not deploy the 0.3.9 image** (`sha256:6a3c3996…`). It stays on ghcr.io,
because the registry has no yank and the failed Fly release references it.

Rolling back to 0.3.8 is safe. 0.3.8 never reads `kind`, and the column's
default keeps 0.3.8's inserts valid, so it runs against the migrated database
unchanged. A feed added while rolled back gets `'rss'` whatever it is, and the
next 0.3.10 start corrects it.

### Fixed

- **0.3.9 crash-looped on its first boot in production: `no such column:
  kind`** (#219). The base `SCHEMA` batch created `idx_feeds_kind ON feeds
  (kind)`. On an existing database `CREATE TABLE IF NOT EXISTS feeds` is a
  no-op, so the column is not there until `apply_migrations` adds it, and
  `apply_migrations` runs after the batch. Startup failed before it got there.
  The index is now created in `apply_migrations`, directly after the column.

  It is the 0.2.2 `intended_did` bug (B1) again, on a different table, with the
  warning about it a hundred lines further down the same string. On Fly the
  machine exhausted its restart budget and stopped. The deploy has no automatic
  rollback, so the site was down until v26 (0.3.8) was redeployed by digest.

  **The crashed boot wrote nothing.** The three statements ahead of the failing
  one are `PRAGMA foreign_keys = ON`, `CREATE TABLE IF NOT EXISTS feeds` and
  `CREATE INDEX IF NOT EXISTS idx_feeds_next_poll`. On a 0.3.8 database the
  table and index already exist, and the PRAGMA only sets the connection. The
  0.3.8 binary booted against the same volume with `db: ok`.

  A database 0.3.9 created from empty was never affected: there the column is in
  the CREATE TABLE. It upgrades to 0.3.10 as a no-op.

### Tests

- **Every test started from an empty file, so none could see this.** In a fresh
  database the column is in the CREATE TABLE, and the order of the index and the
  migration cannot matter. B1's regression test hand-built one table's old
  shape, so it guarded only that table.

  Two upgrade tests now start from schemas that released binaries created,
  dumped with `sqlite3 .schema` rather than transcribed:
  - `tests/fixtures/schema-v0.3.8.sql`, the release before the bug;
  - `tests/fixtures/schema-v0.2.0.sql`, the oldest released shape and the one
    migrations do the most work on.

  Each seeds an RSS row and an `at://` row the way the old binary inserted
  them, runs the current `init_schema`, and asserts:
  - the backfill;
  - `idx_feeds_kind` exists and is on `kind`;
  - a second run is a no-op;
  - **the upgraded schema matches a fresh one.** That means every column with
    its type, NOT NULL, default and pk, and every index with its columns. This
    also catches the other half of the bug class: a column added to a CREATE
    TABLE with no migration behind it.

  Mutation-checked:
  - 0.3.9's shape fails both tests with the production error.
  - A column added to `SCHEMA` without a migration fails both, with the diff
    naming it.
  - Dropping the `last_error_kind` migration fails only the v0.2.0 test, which
    is what the second fixture is for.

  End to end, a review built all 19 tags from v0.2.0 to v0.3.9 and had each
  create and seed a database. The 0.3.10 binary upgraded every one. As a
  control, the 0.3.9 binary failed on the v0.2.0 and v0.3.8 databases with the
  production error. A database 0.3.10 has upgraded still boots under 0.3.8.

---

## 0.3.9 — 2026-10-03 — YANKED

**Yanked: it does not start against an existing database.** See 0.3.10, which
ships everything below with the fix. The schema note for this release has moved
there.

The release commit described this release as migration-free — "no ALTER TABLE
… no schema change anywhere in it". That was wrong: the claim was checked
against the PRs listed in these notes, and #183 and #184 were missing from
them.

### Changed

- **A feed records what it IS, instead of re-deriving it from its URL each time
  it is read** (#184). "Can the poller fetch this?" was
  `lower(substr(url, 1, 5)) = 'at://'` spliced into five statements, and a
  review found a sixth reader, `count_feeds`, that had already drifted from
  them. `feed::FeedKind` now decides it once, in Rust, at insert, and the new
  `feeds.kind` column stores the answer. `due_feeds`, both `/stats` aggregates,
  `failing_feeds` and `unpollable_feeds` read that value, so SQL cannot disagree
  with the fetcher about what a row is. `FeedKind::POLLABLE` is the one list the
  scheduler selects from, and `POLLABLE_KINDS_SQL` is pinned equal to it by a
  test.

  It behaves the same: no feed changes what the poller does with it. Rows from
  before the column are backfilled from their URL. Two bugs were found while
  making it, both caught by existing tests:
  - The failure histogram's `AS kind` alias collided with the new column, so
    `GROUP BY kind` folded every failing feed into one bucket. It is
    `failure_kind` now.
  - A test helper seeded `at://` rows with the column's `'rss'` default. It now
    goes through `upsert_feed`.

- **`cargo doc` is now a CI gate, and the 45 warnings behind it are fixed**
  (#214, closing #190). This codebase puts its reasoning in doc comments and routes a reader
  between them by intra-doc link, so a dangling link is not cosmetic: it renders
  as plain text and the reference silently stops being one. #189 deleted a
  constant that four doc comments pointed at and nothing noticed, because no job
  ran `cargo doc`.

  Two families. Roughly ten were **unresolved** — items renamed or removed.
  Three of those were `[vet]` in `repo.rs`, pointing at the free function #150
  retired; they now point at `crate::vetted::VettedSubscription`, which is
  genuinely public, so the navigation is restored rather than deleted. The rest
  were fixed to their real targets (`SidecarConfig::internal_secret`,
  `Subscription::private`, and `XrpcError` re-pointed at
  `AtProtoError::Xrpc`), or demoted to prose where no linkable item exists
  (`offset_for` is historical; `tid` is an atproto concept, not an item here;
  `axum::Router` is an external crate's item and is now backticked
  instead of linked).

  The other ~33 were a **public item's docs linking to a private item**, which
  rustdoc renders as plain text. Those are unlinked, keeping the name in
  backticks — the honest shape, since that is already what the output showed.
  Visibility was NOT widened to satisfy a docs lint: in this crate `pub` is a
  guarantee (see `safe_link.rs`, `vetted.rs`), and `pub(crate)` would not
  silence the lint anyway, so the only way to keep those links would have been
  to publish internals like `resolve_and_check` and `pinned_client`.

  The gate is `cargo doc --no-deps --locked` with `RUSTDOCFLAGS="-D warnings"`,
  and it was verified to FAIL rather than merely pass: an injected dangling link
  and a re-linked private item each exit non-zero.

  **It does not catch everything, and review found where.** A reference into a
  crate that sets no `html_root_url` resolves — so the gate stays green — but
  renders with literal brackets, `[<code>reqwest::Client</code>]`, which is the
  same defect by a different door. Measured: `axum`, `reqwest`, `sqlx`,
  `ammonia` and `askama` produce zero `docs.rs` hrefs in the rendered output
  while `anyhow` produces 237. Fourteen such references are demoted to prose
  here, on the same reasoning as the private-item ones. `--extern-html-root-url`
  would make them real links instead, at the cost of one flag per dependency
  that nothing gates — worth considering separately, not silently. What remains
  in the rendered docs (`[Span]`, `[WithDispatch]`, `[Action::Follow]`) comes
  from dependencies' own doc comments via blanket trait impls, not from this
  crate.

- **A standard.site publication is retained by COUNT, not by age — because
  measurement says the age window stores nothing at all.** Read three real
  publications through `standard_site::fetch` on 2026-09-27: the newest document
  Standard.site offered was **131 days** old, Annotated's **109** (its oldest
  373), minus listens' **241**. Against the instance default `retention_days = 14`
  every one of them stored **zero rows** — a successful poll, an empty feed, and
  an info log as the only trace that anything was dropped. Long-form publishing is
  not news-paced, and an ingest floor that mirrors an age-based sweep faithfully
  reproduces that.

  So `FeedKind::AGED` now names the kinds the rolling window and the hard ceiling
  apply to (RSS), both sweep passes are scoped to it, and a publication is bounded
  by `max_entries_per_feed` in `insert_entries` instead — the newest N plus up to
  N starred, which is a real bound and the one that suits a source whose value is
  its archive.

  A third, generous ceiling (`FEATHERREADER_PUBLICATION_RETENTION_DAYS`, default
  **3650**) keeps "not aged out" from meaning "immortal": the per-feed trim only
  runs when a poll stores something, so entries of a feed nobody polls any more
  have nothing else to reap them. Ten years is longer than the protocol itself, so
  it cannot truncate an archive that exists today. It is scoped the other way
  (`kind NOT IN` the aged kinds) so that a kind added later inherits a bound
  rather than immortality — and that scoping is pinned, because dropping it left
  all 909 tests passing while quietly re-enabling age eviction for RSS on an
  instance whose operator had set both RSS knobs to zero.

  `Config::retention_for(kind)` is the single home for which window applies to
  which kind. The sweep decides what to delete and `standard_site::ingest_floor`
  decides what is worth storing; written independently they drift, and a drift
  here is the resurrection cycle — a row the store keeps, the sweep deletes, and
  the next poll re-inserts unread. Both read the same function.

  Nothing polls a publication yet, so no reader sees a difference; this is the
  retention half of that wiring, landed first because without it the feature
  demonstrably delivers empty feeds. One operator-visible change: the sweeper's
  "retention disabled entirely" early return now requires all THREE knobs to be
  zero, so an instance running `RETENTION_DAYS=0 RETENTION_HARD_DAYS=0` starts a
  daily sweeper where it previously logged and returned. On an all-RSS instance
  that sweep deletes nothing — the one pass it runs is scoped to kinds that
  instance has no rows for.

### Security

- **Two advisories in the sidecar's dependency graph, four days apart, both
  about deciding whether a target is what it looks like.**

  `ip-address` 10.4.0 → 10.7.2 (#209). A moderate GHSA: before 10.5.1 the
  classifier does not recognise the NAT64 local-use range `64:ff9b:1::/48`, so
  it answers "public" for an address that reaches the host's own network. The
  advisory's framing is SSRF and trust-boundary bypass. Transitive via
  `@fastify/rate-limit`, so lockfile-only — done with
  `npm update ip-address --package-lock-only` rather than `npm install`, which
  would have added a direct dependency on a package the sidecar does not import.
  `package.json` untouched; the diff is three lines.

  `fast-uri` 3.1.7 → 3.1.8 and 4.1.4 → 4.2.1 (#212). GHSA-hrr3-gc8f-f4qj,
  medium: inconsistent host case normalisation via percent-encoded octets.

  Neither touches `net::is_forbidden_ip`, which is Rust and uses neither
  package — the affected code is the sidecar rate limiter's view of which
  addresses are local. But checking the *class* against our own guard is what
  found the five IPv6 embedding families below, which is the half that mattered.

  Worth recording that both landed in the Node sidecar, the component production
  has not run since the 2026-09-13 cutover. It is not only dead weight; it is a
  continuing source of advisories.

- **Five families of IPv6 address that embed a forbidden IPv4 one were reaching
  the fetcher.** `net::is_forbidden_v6` unwrapped the IPv4-mapped
  (`::ffff:a.b.c.d`) and IPv4-compatible (`::a.b.c.d`) forms, because that is
  where `std`'s `to_ipv4()` stops. It did not unwrap **NAT64** (`64:ff9b::/32`,
  RFC 6052's well-known prefix and RFC 8215's local-use one), **6to4**
  (`2002::/16`, RFC 3056), **IPv4-translated** (`::ffff:0:0:0/96`, RFC 2765),
  **Teredo** (`2001::/32`, RFC 4380, whose client address is obfuscated by XOR
  with all-ones) or **ISATAP** (RFC 5214).

  So `64:ff9b::a9fe:a9fe` and `2002:a9fe:a9fe::` both name the cloud metadata
  service, and both passed the guard. Verified against the shipped code before
  the fix: ten such addresses, every one allowed.

  Whether a given deployment routes them depends on a translator being on the
  path — but the attacker needs only to try, not to know, and an IPv6-only
  network with DNS64 is now ordinary rather than exotic. A hostile DNS answer for
  a subscribed feed's host is enough: `resolve_and_check` checks every answer, and
  these passed.

  Decoded rather than blanket-refused: these prefixes carry public addresses too,
  and refusing them wholesale would take out ordinary traffic —
  `allows_ipv6_that_embeds_a_public_ipv4` holds that line.

  That matters most for NAT64, where an earlier revision of this change refused
  the whole `64:ff9b::/32` and so **broke feed fetching on the very network it
  was written for.** A DNS64 resolver (RFC 6147) synthesises a
  well-known-prefix AAAA for every IPv4-only host, that synthesised address is
  the only answer there is, and `first_vetted` rejects a whole DNS answer set if
  any member is forbidden — so every IPv4-only publisher became unfetchable on
  an IPv6-only network. RFC 6052 §3.1 defines the well-known prefix as a `/96`,
  so inside it the embedded IPv4 is unambiguous and is now decoded;
  `64:ff9b::a9fe:a9fe` still refuses, because 169.254.169.254 refuses on its own
  merits. The rest of the `/32`, including RFC 8215's local-use
  `64:ff9b:1::/48`, stays refused outright: RFC 6052 §2.2 allows six embedding
  lengths, and guessing which one a local deployment used could read the wrong
  bits and render an internal target as a public-looking address.

  **ISATAP is the odd one out and was found by review**, after the first four
  landed: it has **no prefix to anchor on.** The IPv4 is the low 32 bits behind
  the IANA-reserved `00-00-5E-FE` OUI under ANY /64, so `2606:4700::5efe:c0a8:1`
  is an entirely ordinary-looking global address that names 192.168.0.1. A
  link-local ISATAP address was already refused for being `fe80::/10`; one under
  a global prefix was not refused at all. Because it matches on the interface
  identifier it reaches INSIDE the other prefixes, which is why the decoders
  accumulate candidates rather than returning the first match. An early return
  on the 6to4 arm was a live bypass found by review: 6to4 delegates
  `2002:<site-v4>::/48` to whoever owns that IPv4, so a site running ISATAP in
  its own 6to4 space produces `2002:808:808:0:0:5efe:a9fe:a9fe` — site address
  8.8.8.8 and tunnel endpoint 169.254.169.254, two readings of disjoint bits,
  both true, and only the public one was being checked. Teredo is the single
  exception and still returns, because its client address occupies the same
  groups 6-7 the identifier does, complemented, so there the two readings
  contradict rather than complement each other. Because it matches on the
  identifier it is also read LOOSELY — only the OUI is tested, not RFC 5214's
  reserved bits — because two earlier drafts tried to be spec-exact and the
  first was bypassable by setting the identifier's `g` bit, and because reading
  the marker strictly costs a total bypass against any tunnel driver more
  lenient than the RFC while reading it loosely costs nothing a real interface
  identifier would hit. And because it matches on the identifier rather than a
  prefix it can match inside another family's prefix, so it is tested **last**
  and the prefix wins — an address in IANA-assigned Teredo space is
  read as Teredo, which `a_teredo_address_is_read_as_teredo_not_as_isatap`
  pins, since the two readings disagree and refusing it would be a false
  positive.

  **Found while bumping a JavaScript dependency**, whose advisory was this exact
  class — "no classifier recognizes the NAT64 local-use range `64:ff9b:1::/48`".
  Ours did not either, and ours is the guard this project leans on hardest.

- **A record walk that runs out of pages now refuses instead of returning a
  truncated list as a success.** All three refusing walks fell out of
  `for _ in 0..MAX_LIST_PAGES` into a bare `Ok(out)`, so a repository larger than
  the page budget produced a short list indistinguishable from a complete one.
  `web::resolve_subscriptions` needs an `Err` to take its fail-closed branch;
  given `Ok` it hands the short list to `store::replace_sub_refs`, which DELETEs
  the reader's entire `sub_ref` projection and reinserts only what it was given.
  Everything past the cap was gone from their account, on an ordinary poll, with
  no attacker involved.

  `extend_bounded`'s refusal could not catch it: `MAX_LIST_PAGES` multiplied by
  the 100 records each request asks for is `MAX_LIST_RECORDS` on both clients, so
  against a server that honours the limit the page budget runs out first and that
  refusal was unreachable.

  **The cap is on requests, so the record count it bites at is the server's page
  size times the budget — not a number our constants fix.** A PDS answering 50 a
  page reaches half as far; one answering more than asked trips `extend_bounded`
  instead. And the last allowed page is a *false* refusal: terminating costs one
  extra request when a short page still carries a cursor — this project's own PDS
  does that — so a walk holding every record it was ever going to hold refuses
  anyway, on the strength of a cursor it never followed. With `limit=100` honoured
  that window is a repository of roughly 19 901 to 20 000 records. Safe direction,
  but a false refusal, and neither the clean boundary nor the fixed record window
  earlier drafts of this entry claimed. Found by a cold adversarial review of the
  walk budget, filed as #196.

  The new failure mode is a reader whose repository exceeds the budget being
  served their cached projection on every request rather than losing feeds. The
  correct direction, and worse than "stale" makes it sound: the fallback branch
  has no record keys, and the manage page gates its rename and unsubscribe forms
  on having one — so that reader loses the only in-app way to shrink the
  repository back under the cap. Recovery needs an operator or another atproto
  client. Raising the caps, or paging past them, is separate work.

  The two backends also disagree about where this bites. `backend=rust` caps at
  50 pages and 5 000 records, a quarter of the direct client's, so the same
  reader refuses at about 4 900 records there and works to about 19 900 on the
  sidecar. `Saved` walks the same path with one record per starred article, where
  4 900 is a plausible number for a real reader rather than a pathological one.

  **`Saved` should not be on this path at all, and that is filed rather than
  fixed here (#204).** Un-starring works by listing the collection to find the
  record's key, so a reader over the budget cannot see their saved records *and*
  cannot remove any — while un-starring is the only thing that lowers the count.
  The refusal is right where a short list is written back as a deletion, as
  `sub_ref` is, and wrong where it is not.

  **One caller turned the refusal into data loss and is fixed here:**
  `GET /opml/export` read both of its walks through `unwrap_or_default()`, so a
  refusal became `200 OK` carrying a zero-feed `featherreader-subscriptions.opml`
  — a blank backup, handed over at exactly the moment a locked-out reader reached
  for one, down the route this entry points them at. Both arms now refuse the
  export and say so, rather than exporting nothing and calling it a success.

- **A `listRecords` body is bounded before it is parsed, not after.** Every other
  limit is consulted once `serde_json` has already built the page, which cannot
  prevent the allocation it exists to prevent. Measured: one response of `{"":0}`
  objects at `net::MAX_BODY_BYTES` — 8 MiB, the most `read_capped` admits —
  retained **824 MB**, a 98x wire-to-heap amplification, on a 512 MB box.

  (An earlier draft of this entry said 787 MB. Both numbers are real and they
  describe the same shape at different sizes: 789 MB at 8 MB decimal, 824 MB at
  8 MiB. The figure quoted everywhere is now the second one, because 8 MiB is what
  the code actually permits.) The record cap does not see it —
  the page holds one record. The page cap does not see it — there is one request.
  The byte budget does not see it until the memory is spent.

  A cheap linear scan of the raw bytes now bounds how many nodes the body can ask
  for, counting the structural characters that introduce a value **outside
  strings**. Skipping strings is the whole difficulty: counting naively would
  refuse a legitimate article containing a million commas.

  The cap is **640 000**, from measurement: the worst shape reaches 210 bytes per
  counted character, so 640 000 is about the 128 MiB this claims. An earlier draft
  said two million on a 32-bytes-a-node model — which this same file already
  rejects two hundred lines above, where a single-entry object is charged 680
  bytes — and two million admitted **400 MB**, more than the attack it was written
  to stop. Re-measured when a review put the worst shape at 221 B instead: it does
  not reproduce. Sweeping nesting depths 10, 50, 100 and 120 against a counting
  allocator, the worst is 210.6 B per counted character and peak equals retained;
  depth cannot be pushed further to raise it, because `serde_json`'s own recursion
  limit of 128 refuses a deeper body before this guard would matter.

  Tests bracket the cap from **both** sides: the densest page the lexicons permit
  must fit, and the attack must not. The dense page is a full `readState` listing
  — 100 records each carrying `readIds` **and** `unreadIds` at
  `ReadState::MAX_IDS`, which counts about 403 000 nodes. Filling only `readIds`
  counted 203 503, so a cap as low as 300 000 passed every test while refusing the
  page the floor exists to protect; verified both ways, 300 000 and 2 000 000 now
  each fail that test.

  **Every path that turns an outside body into a `Value` is covered, and it took
  three rounds to make that sentence true.** The first round guarded the shared
  listing parse. The second added `SidecarClient::repo` — twelve lines from the
  listing path, the response for every create, put, delete and batch, where the
  identical attack retained 786 MB — and `PostOutcome::json`, the `backend=rust`
  funnel carrying the repo writers' responses, the PAR response, the token
  response and the session refresh. A third review round found **three more**, and
  they were the ones that mattered most:

  - `oauth::fetch::get_json`, which returns a `Value` from a host chosen by
    whoever typed the handle — a `did:web` document, or an authorization server's
    metadata — **before anyone is authenticated.** A stranger could spend most of
    a 512 MB box by submitting a handle. Bounded by structure, because these
    bodies are legitimately structural.
  - `xrpc::Repo::error_fields`, the ERROR twin of the `send` whose success branch
    had just been guarded: a hostile PDS answering **500** instead of 200 with the
    same explosion got the whole amplification, on every write and every listing
    failure. The guard was bypassed by a status code.
  - `token::classify_refresh_failure`, which parses a `400` body looking for
    `invalid_grant` — unattended, on every failed refresh.

  The last two are error peeks, so they take a LENGTH bound rather than a
  structural one: an error document is a few dozen bytes, and refusing to read a
  large one is fail-safe (the session stays, the request fails). `dpop` already had
  exactly that guard and exactly that reasoning for the nonce challenge; its 10 KiB
  constant now lives in `oauth` with one predicate and three callers, instead of
  being the only copy.

  **And the cap on the response funnel is now the endpoint's own.** 640 000 was
  sized by the densest page the lexicons permit, which is not what a token response
  is: at 210 B per counted character it admitted about 134 MB on a path whose
  largest legitimate body is 120 kB. Measured the real traffic — a 500-op
  `applyWrites` result counts 8 514 — and set 64 000, which is 7.5x headroom and
  ten times tighter.

  Filed as #197 from a cold adversarial review, which also established that the
  wire cap alone cannot close this — at a hundredfold amplification no single byte
  limit both permits long-form prose and bounds the attack.

  **The scanner is no longer called a node count**, because it is not one.
  `{"a":1}` counts three characters and builds two `Value`s, since a map key is a
  `String` in the map rather than a value — so the count can over-report by one per
  entry, as well as under-report by one on an array. Neither bound holds, and the
  old name (`node_lower_bound`) and error message ("would build at least N nodes")
  both claimed one did. The arithmetic is untouched: the cap is calibrated in these
  same units, 210 B per counted character, measured with this function doing the
  counting. Over-counting is also the safe direction for a guard.

  Two figures were wrong in the first draft of this entry, both found by review:
  the ordinary-traffic floor ("a page of 100 documents measures 40 000" — it counts
  **4 003**, and the test that was meant to hold it served a single record and would
  have passed with the cap at 1 000), and the 787-vs-824 MB discrepancy above.

- **A `listRecords` page is parsed once, not twice.** The body went through
  `serde_json::Value` and then into the typed struct, and `from_value` rebuilds
  rather than moves — so both copies are live at the same time.

  Measured on this branch with a counting allocator, before and after, on two
  8 MB pages. A page of 480 prose articles: peak 8.5 MB before, 8.2 MB after —
  a 4% saving, because long strings dominate and the wire size and the tree size
  are nearly the same. A page whose bulk is structure rather than text: peak
  256.0 MB before, 128.0 MB after — **exactly halved**, and the retained figure
  is 128 MB either way.

  So this buys almost nothing on honest traffic and halves the transient peak on
  the shapes an attacker picks, which is the only place it was ever needed.

  This is the one allocation a byte budget cannot cover, because the budget is
  charged on records that exist only once the body has already been parsed. The
  all three clients deserialise straight from the bytes, the sidecar included:
  its page arrives nested inside an envelope, so the envelope is typed too rather
  than read as a `Value`.

  The two invariants move with it rather than being dropped: an `error` present
  on a 2xx is a failure and not an empty page, and `records` **absent** is not
  `records` empty. They live in one function over one wire struct, which all
  three clients now deserialise into — the sidecar included, which means it is
  no longer the odd one out. That also makes them stricter: a duplicated
  `records` key, which a `Value` resolves last-wins and could therefore use to
  smuggle an empty page past a proxy, is a hard refusal everywhere.

  An empty body is refused with one reason across all three callers. An earlier
  draft of this entry said "the same reason it always carried", which was true
  only of the OAuth client; the direct client used to say "EOF while parsing".
  It is a unification, not a preservation.

- **The envelope guard fired only on a string `error`.** So a PDS answering
  `{"error":404,"records":[]}` walked past it and read as a healthy empty page —
  the exact shape that makes `replace_sub_refs` delete every `sub_ref` a reader
  has. Any type is an envelope now, and the field is typed as a `Value` so the
  refusal reports as an envelope rather than as "invalid type", which is the
  right reason for the one shape this guard exists for.

  Absent, `null`, `false` and `0` are the four spellings of "no error". The last
  two are a proxy convention, and treating them as envelopes would fail a good
  page of a thousand records outright. The name is also truncated before it
  reaches a log, because the PDS chooses it and the log already carries the DID.

- **Every response body in the atproto layer is now capped. Five were not.**
  `SidecarClient::repo` buffered `/internal/repo` with `resp.json()`,
  which reads whatever arrives. That endpoint proxies the account's PDS, so the
  length is chosen by a host the reader picked and we did not, and the sidecar
  is the default backend — so the one path with no byte bound of any kind was
  the one most deployments run. Both the success and error paths now go through
  `net::read_capped`, the same 8 MB ceiling the direct client has always had.
  Found by review of a change that set out to bound the *record walks* and
  missed the transport underneath one of them.

  Review of **that** fix then found four more of the same shape, two of them on
  hosts an attacker picks rather than merely influences: the DID document, whose
  host for a `did:web:` comes straight out of the DID, so whoever supplies the
  DID chooses the server; `resolveHandle`, against a resolver base this code's
  own comment calls user-influenced; and the sidecar's two session reads. The
  SSRF guard covers where those requests go, not how much comes back.

  The original entry claimed the sidecar body was capped "like every other body
  this codebase reads" and the pull request said the same of that client's
  siblings. Neither was true when written; both are now.
- **A sidecar error whose body cannot be read keeps its HTTP status.** Reading
  the body before branching on the status was the obvious shape and it swallowed
  the status on an over-cap or truncated error body, turning a `404` into a bare
  "body exceeded the cap". `xrpc_error_from` already makes the opposite choice
  deliberately, for this reason.
- **A record walk is bounded in retained bytes, across all four walks.** Every
  walk capped how many records it would accumulate, against a measured ~17 KB
  document, and `MAX_LIST_PAGES` bounds requests rather than memory. A PDS whose
  records are not that shape satisfies every count and still exhausts the box.

  The bound charges what a parsed value **retains**, not what it takes on the
  wire. A first attempt charged serialized length and was wrong by up to 42x: a
  parsed value is a tree of 32-byte nodes in vectors that over-allocate, so
  `[[],[],…]` costs three bytes of JSON and well over a hundred in memory.
  Measured against that estimate, a budget reporting 119 MiB held a process at
  5.6 GiB. Every arm now charges at least the node itself, and an object charges
  for its backing node — `serde_json::Map` is a `BTreeMap` whose leaf carries
  room for eleven pairs and is allocated whole, so a one-key object costs what
  an eleven-key one does. Charging it as an ordinary container under-reported
  object-shaped records by about half: the same failure two orders of magnitude
  smaller, caught by a later review round.

  **128 MiB of accumulation per read, which is not 128 MiB of memory.** Every
  charge is taken after the page is already built, so the true peak is the ceiling
  plus one page's tree — and a page's tree is not small: an 8 MB response of
  one-key objects retains 824 MB, 98x its wire size. A bound consulted after the
  allocation cannot prevent it. What it does prevent is accumulation across pages
  and across the walks of one read. The single-page case needs a smaller wire cap
  or a counting parser, and is filed as #197 rather than implied here.

  A caller passes one budget into every walk it makes, so a publication read —
  which runs a second walk while still holding the first's records — is bounded
  once rather than twice; two independent ceilings put about 384 MB of
  accumulation in flight. Only that one caller threads it today and it has no
  production entry point yet, so every live read still builds a ceiling per walk
  and nothing bounds concurrent requests.

  The figure differs in effect per walk, because the record caps do. The
  subscription walks cap at 20 000 records and a real subscription charges
  2 188 bytes here — 2 764 with a folder and a fetch hint — so a full repo is 42
  to 53 MB and the count binds first. That matters most on those walks because
  their verdict is a refusal, which drops the reader into the fail-closed branch.
  The publication walk caps at 2 000 documents, about 37 MB at the measured ~17 KB
  article; above roughly 66 KB per article the budget binds first and the walk
  truncates early. So it is not true that nothing truncates that did not truncate
  before, and an earlier draft of this entry said so — as it also said 64 MiB,
  30 MB and 33 KB, all of which this work has since corrected.

  The two verdicts differ. The three walks feeding `replace_sub_refs` refuse,
  since a short list there is revoked access. The publication read truncates and
  reports `complete: false`, which it already models.

### Fixed

- **An at-URI is recognised whatever the case of its scheme** (#183). A
  mixed-case `At://` row was handed to the poller, which could only fail on it,
  every tick, forever. It then showed up in the `/stats` `fetch` bucket as an
  unreachable publisher. URL schemes are case-insensitive, so recognition is
  now too: `atproto::strip_at_prefix` in Rust and `lower(substr(...))` in SQL.
  A non-canonical spelling is refused at storage time, because `feeds.url` is
  UNIQUE and two spellings of one publication would be two rows. Only a legacy
  row could have this shape; nothing can store one today.

  **The feed ceiling's use now shows up somewhere.** `count_feeds`
  deliberately counts unpollable rows, because the ceiling bounds storage. But
  that usage appeared nowhere, so an instance could sit at its cap refusing
  subscriptions while every public number said otherwise. `/admin/metrics` now
  shows feeds cached, the ceiling, and how many feeds are unpollable.

- **A certificate test no longer turns latency into a verdict about a
  certificate.** `the_test_ca_is_trusted_and_still_validates_hostnames` asserts
  that the test CA is trusted and that a host outside the leaf's SAN list is
  still refused. It was observed failing on the first HTTPS request in a freshly
  linked test binary — 11.7 s and 20.3 s measured on one macOS machine, against
  the 15 s per-read bound `build_pinned_client` sets.

  **The cause is not pinned, and this entry no longer claims it is.** Nine later
  attempts on the same machine, three of them under a load average of ~120,
  measured that first request at 8–17 ms. The leading candidate is CPU starvation
  with ~900 tests in flight.

  So the test asks again when the only answer is a timeout, up to three times. A
  timeout is not a verdict about a chain; a verdict is returned on the first ask,
  so a genuine validation failure is never retried or masked. No production bound
  changes.

  **Two earlier attempts were wrong, and both are worth naming.** The first
  raised the per-read timeout under `cfg(test)`: the production constant became
  invisible to every test, so the assertion said to protect it protected nothing
  and setting it to an hour left the suite green; the effective relaxation was 30
  seconds rather than the 120 claimed, because the total request timeout caps it.
  Filed as #195. The second warmed the platform verifier once per process, on the
  claim that reqwest switches to `rustls_platform_verifier` only when an extra
  root is present — **that claim is false.** reqwest builds the platform verifier
  on both arms of `if config.root_certs.is_empty()`
  (`reqwest-0.13.5/src/async_impl/client.rs:758`), so there was no test-only path
  to warm and production takes the same one. That attempt also failed silently
  (its builder and its request both discarded their outcome, and the `OnceCell`
  recorded success either way), omitted the `.no_proxy()` this module documents
  at length, and issued a real request into whichever caller's captured request
  log libtest happened to schedule first.

- **A retention window too large to be a date stopped the sweeper instead of
  being ignored.** Every retention knob parses from a `u32` with no upper bound,
  and both `chrono::Duration::days` and `DateTime - TimeDelta` panic out of range
  — measured, anything past roughly 96 million days, and `u32::MAX` is. A unit
  slip is enough to reach it: seconds or milliseconds typed into a field that
  means days.

  The failure was quiet, which is what makes it worth a line. The sweep runs in a
  spawned task, so tokio caught the panic and the retention sweeper simply stopped
  for the life of the process — silently, permanently, and taking with it the
  release valve for `db_size_watermark_bytes`, which is the one thing that stops
  polling for every reader on the instance.

  An unrepresentable window now disables the pass it belongs to and says so in a
  warning naming the knob. That is also what `standard_site::ingest_floor` already
  answered for the same input, and `Config::retention_for` exists to keep the two
  agreeing — so this ends a disagreement where unrepresentable meant "store
  everything" on one side and "panic" on the other. Found reviewing #206, which
  added the third knob and therefore a third way in.

- **Publication entries get a stable date instead of one that resets itself.** `site.standard.document`
  makes `publishedAt` optional, and an entry stored without a date takes
  `fetched_at` at insertion instead. Retention and the per-feed cap both order on
  `COALESCE(published, fetched_at)`, so an undated entry is swept once it is
  `retention_days` old, re-inserted by the next poll with a fresh `fetched_at`
  and a new `entries.id`, loses its read state to the cascade, and comes back
  unread — on that cycle, indefinitely. A document with no usable `publishedAt`
  is now dated from the TID in its record key, which is the microsecond the
  record was written.

  **This narrows the cycle; it does not end it.** A date that no longer resets
  itself is a precondition for ending it, not a cure: for a document whose write
  time is already older than the retention window, a fixed date is permanently
  past the cutoff, so it is swept on every sweep and re-listed on every poll —
  faster than before, not slower. What ends it is refusing to insert what is
  already past the floor, which belongs with the retention floor still to come.
  Nothing stores publication entries yet, so the order of the two changes is a
  sequencing requirement rather than a live defect.
- **A stated date in the future is discarded, not used.** Retention deletes rows
  older than the cutoff and the cap keeps the newest, so a document claiming the
  year 2999 was never swept and permanently held the top of the reading list.
- **`feeds.kind` is re-derived from the URL rather than translated once.** The
  column is a cache of `FeedKind::of`, and it was populated by a one-time SQL
  `UPDATE` carrying its own copy of the rule as a string predicate. That
  translated `rss` to `publication` and never the reverse, so a row whose stored
  kind disagreed with its URL in the other direction stayed wrong permanently:
  an http feed marked as a publication is excluded from every poll, forever,
  and nothing re-reads it. The classification is now asked of the Rust function
  on every start, in both directions, and `upsert_feed`'s conflict clause
  carries `kind` so re-subscribing re-derives it too.
- **Taking a feed out of the poller now clears the poll state it orphans.** A
  backoff horizon and an error count belong to a row the scheduler selects; on
  one it will never select again they are hidden from `/stats` and the cause
  histogram, which filter on kind, so they rot unseen — and a later rule change
  that readmits the row resumes it at a backoff earned under a classification
  that no longer applies. Seven prior errors meant a first retry ten hours out
  instead of five minutes.
- **An unreadable `feeds` row no longer stops the process from starting.** The
  re-derivation runs on the boot path, and reading `url` as text turns a row the
  old SQL predicate evaluated happily into a hard startup failure — trading a
  wedged poller for a site that will not come up, and on a deploy, a failed
  health gate. Such a row is skipped with a warning instead. Nothing this
  codebase writes can produce one; reaching it means the file was edited by
  hand, which is precisely when refusing to boot helps least.
- The string predicate is gone. It agreed with `FeedKind::of` on the day it was
  written and had no way to notice if it stopped — which is how one reader came
  to drift from it unnoticed, recorded in this file at the time. Its reasoning
  moved onto `FeedKind`, which is where the question is now asked.

### Added

- **`standard_site::store_publication`** — the half of 0.4.0 that was missing.
  The reader could fetch a publication and turn its documents into entries;
  nothing wrote them anywhere. Three poll semantics, each of which a reviewer of
  the abandoned first attempt had to find:
  - **Starvation is keyed on what the read OFFERED, not on what survived the
    retention floor.** A truncated read that produced nothing means the walk gave
    up before its first record, and that is a failure. A truncated read whose
    entries are merely older than the window is a healthy poll of an old
    publication; calling it a failure puts it into a backoff that widens forever.
  - **A failed poll does not stamp `last_polled`.** The natural way to write this
    upserts the feed first and returns the failure after, which makes a broken
    publication read as freshly polled on `/stats`.
  - **An entry already older than the window is not stored.** Storing it means the
    next sweep deletes it, the next poll re-inserts it with a new row id, and it
    arrives unread — on that cycle, forever.

    "The window" is the one the **sweep** would use, and getting that right took
    three attempts. Keying on the rolling window alone left a hole in a supported
    configuration, since `retention_days = 0` disables the rolling window while the
    ceiling stays alive: with 0 and 180 nothing was floored and the ceiling
    reinstated the cycle — a worse one, because the ceiling spares nothing, so a
    starred entry came back unstarred rather than merely unread. Reaching for the
    **shorter** of the two then over-corrected. `prune_old_entries` honours the
    ceiling only when it is strictly older than the window (a ceiling inside the
    window is logged and ignored there, since the hard delete would take exactly
    the rows the soft delete spares), so at `days = 180, hard = 30` nothing is
    deleted before 180 days while the floor discarded five months of a publisher's
    archive that nothing would ever have deleted. The rule is now: the window when
    there is one, the ceiling only when there is not.

    **And for a publication the pair is not the RSS window at all.** #206 landed
    `Config::retention_for(kind)`, which gives a publication `(0,
    publication_retention_days)` — no rolling window, a generous archive ceiling —
    because a 14-day window stored zero rows from every real publication measured.
    Fed that pair, the rule above falls through to the ceiling, which is exactly
    the sweep pass that can delete such a row.
    `a_publications_floor_is_its_archive_ceiling_not_the_rss_window` asserts the
    two halves agree, and fails if either is changed alone.

    An **unrepresentable** window is no floor, said directly. `RETENTION_DAYS`
    parses into a `u32` with no upper bound and `u32::MAX` days is an operator
    saying "keep everything"; the previous shape fell back to a sentinel instant
    and left the outcome resting on the row comparison being lexicographic —
    `fmt_time` renders an out-of-range year with a sign, which sorts either side of
    a 4-digit year by ASCII accident. Verified: swapping that fallback to
    `MAX_UTC`, a floor of the year 262143 that should have discarded every entry in
    existence, changed nothing at all.
- **An entry with no date is stored anyway**, which is a decision rather than an
  oversight. It is dated by `fetched_at`, which does not move, and the alternative
  is discarding an article the reader can never see. Three consequences, all
  documented on the function rather than the first one alone: it resurrects once
  per retention window; under the hard ceiling it comes back **unstarred** as well,
  because the ceiling spares nothing; and until then it **outranks** the
  publication's real articles, since both the sweep and the per-feed cap order on
  `COALESCE(published, fetched_at)` — so a publication of mostly undated documents
  can push dated articles out of `max_entries_per_feed`. `new_entries` is likewise
  an upper bound rather than a count of survivors: `insert_entries` reports what it
  inserted and the per-feed cap trims within the same call.
- The floor also logs what it dropped. A complete read of three year-old posts and
  a complete read of an empty publication both return zero new entries, stamp the
  feed and look green, so a subscriber to an archived blog got a blank feed and
  nothing said why.
- `fetch` now returns whether the walk finished instead of logging it and dropping
  it. A truncated read and a quiet blog produce identical entries, so only the
  caller can tell "this publication has nine articles" from "this reader gave up
  after nine" — and the caller was never told.

- `atproto::decode_s32_tid`, the inverse of the existing encoder, and
  `tid_timestamp`, which refuses a TID decoding far into the future or to before
  atproto existed, with five minutes of grace for a PDS whose clock runs ahead
  of ours.
- Those bounds are **not** a slug detector, and a test now says so by name.
  Thirteen lowercase alphanumerics is an ordinary filename shape and also a
  valid `s32` value, so `3hoursinparis` reads as 2020-11-24 and `3ideasforjune`
  as 2021-08-12, indistinguishable from record keys written then. Telling them
  apart would mean asking the PDS when the record was written, which the listing
  does not report. What the bounds do guarantee is that a mis-read date is an
  ordinary past instant rather than an unsweepable future one — worth having,
  and not harmless: a slug reading as 2020 is older than any realistic retention
  window, so the row is swept, re-listed on the next poll, and arrives unread
  again. That is the cycle the retention floor closes, for a mis-read slug and a
  genuine archive alike.

### Tests

- **Dating**: fourteen, each mutation-checked, taking the library suite from 859
  tests to 873. One of them pins a store invariant the change rests on: an
  upsert refreshes `published` from every poll but never refreshes `fetched_at`.
  It was not pinned before, and it is the reason the fix is what it is.
- **Classifier**: six more, all mutation-checked, two of them red first — a kind that
  disagrees with its URL is corrected in either direction, and a second
  subscription to the same URL re-derives rather than preserving. Four mutations
  (reverting to a one-directional back-fill, disabling the write, dropping
  `kind` from the conflict clause, and preserving the stored value there), each
  killed by one of them. Four more for the operational findings: leaving
  orphaned poll state, keeping `next_poll` on an unpollable row, aborting the
  boot on an unreadable row, and abandoning the pass at one.
- The suite stands at **906 tests**: 903 pass, two are ignored, and one is the
  load-sensitive TLS failure filed as #195. Measured on the merged branch, not
  carried forward — drafts of this line have said 877, 884, 885, 888, 889, 891
  and 893, none of them measured when written.

- **A mock that serves a different body per request**, which this suite did not
  have. The fixed-body servers answer every request identically, so a paging
  walk sees the same cursor twice and its repeat-detection guard stops it at two
  pages — which makes anything that only happens *across* pages unreachable.
  That is how a cap that was per-page rather than per-walk, and therefore 200x
  weaker, once passed an entire suite unnoticed.
- Eleven for the walk budget, each mutation-checked. One asserts against heap
  figures that were taken with a counting allocator, which is what catches an
  under-charge the node-count property cannot see — but it hardcodes them rather
  than measuring, so it is a tripwire for the estimate changing and not for the
  real cost changing. Another computes that a full subscription repo fits the
  budget twice over, which is the calculation a reviewer found stated wrongly in
  a comment because nothing computed it.
  Twenty mutations, all killed by a named test — including the five from the
  second review round and the two from the third. One is not: `standard_site::fetch`
  passing a single budget to both its walks is unpinned, because reaching it needs
  a mock serving the PLC directory and two collections. The sharing mechanism is
  pinned; that one call site is not. The rest: the per-page budget in each of the four walks, dropping the
  recursion into arrays and into objects, charging scalars nothing, the
  exact-fit fence-post, a refusal resetting the running total, an uncharged uri
  and cid, removing the check from the live walk entirely, charging a map as an
  ordinary container, and halving its backing node.

### Corrected in review

Four defects in the first version of this change, all found by review before it
merged and all recorded here rather than quietly rewritten.

- **The first fix clamped a future date to "now". That was wrong**, and the
  reason is the invariant above: `published` is rewritten on every poll, so a
  clamped row is re-dated to the current hour forever. It can never age past the
  retention cutoff, can never be outranked in the per-feed cap, and sits at the
  top of the reading list showing today's date. Clamping moved the defect and
  made it harder to see — the literal `2999` was at least a visible symptom.
  A non-credible date is now discarded like an unparseable one, falling through
  to the record key and then to undated; every one of those values holds still.
- **Two tests named for the rkey fallback passed with the fallback deleted.**
  Both minted a fresh TID and asserted the result was "about now", which any
  source of the current time satisfies — including a fallback replaced outright
  by `Utc::now()`. Both now use a fixed record key from a real repo and assert
  the exact instant it decodes to. Three further mutations that survived the
  original tests die against the new ones.
- **A round-trip test cannot catch a consistently wrong alphabet.** Swapping two
  `s32` symbols round-trips perfectly and misreads every real record key. The
  decoder is now pinned to a known answer computed outside this code.
- **`the_decoder_rejects_rkeys_that_are_not_tids` claimed more than it proved.**
  The decoder accepts any 13-character `s32` string, slugs included; refusing an
  implausible instant is `tid_timestamp`'s job. Renamed, and the function's own
  doc comment corrected to match. The end-to-end test now covers a slug-shaped
  key as well as a punctuated one, so the bound is exercised through the mapper
  and not only as a unit.

Two wrong numbers in the first draft of this entry, both since computed rather
than estimated: the slug `abcdefghijklm` decodes to 2192, not 2183, and a TID's
leading character is `3` between 2005-09-05 and 2041-05-10, not 2004 and 2038.

### Corrected in a second review round

A cold pass over the corrections above — the one commit nobody had read — found
four more. The first version of this entry claimed the slug bound stopped slugs
from being read as dates; it stops only those landing outside 2020-to-now, which
is a minority of them. It claimed publication entries "stop resurrecting"; for a
document older than the retention window the cycle gets faster, not slower. A
doc comment for an unrelated store test was captured by the test inserted above
it, leaving that test undocumented and this one described by a paragraph about
`If-None-Match`. And `Entry.published`'s own field comment still described the
old rule, in a change whose review discipline is precisely that.

### Corrected in a third review round

- **One clock, two answers.** The five-minute skew allowance was written for the
  record key only, so a stated `publishedAt` was judged against a bare `now`. A
  publisher whose clock runs a few seconds ahead had a perfectly good date
  discarded, and with a slug-shaped record key the entry was then stored
  undated — which, ordered on a bare `published DESC`, buries the newest post at
  the bottom of the list. Both sources now share one ceiling, and the constant
  is no longer named after TIDs.
- **A comment contradicted the entry above it.** `TID_FLOOR_MICROS` claimed a
  mis-read date "costs a reader ordering and nothing worse", which is false for
  exactly the slugs the same comment says will be misread: one reading as 2020
  is past any realistic retention window, so it costs repeated loss of read
  state. The changelog said as much two paragraphs away. The in-code comment is
  the one a future reader consults when deciding whether the floor is still
  needed, so it was the more damaging of the two.

### Considered and declined

A third finding asked for a lower bound on stated dates, since `1970-01-01` is a
routine "missing date" default from static-site generators and lands permanently
past the retention cutoff. Declined: the cycle it describes is driven by the date
being older than the retention window, not by it being wrong, so a floor would
have to reject genuine archive content to catch the garbage — trading a known
limitation for real data loss, and making the rejected entries undated and
therefore invisible. The ingest floor closes both cases at once and is the right
place for it.

### Known, not fixed here

- **The walk budget is per-walk, and walks nest.** `standard_site::fetch` holds
  the publication walk's records alive while the document walk runs, and the
  login path runs four list walks and retains all four results, so the real
  process ceiling is a multiple of one walk's budget. The constant's own doc
  calls it "the memory one walk may retain", which is accurate and easy to
  over-trust.
- **A page is charged only after it has been materialised.** The refusing walks
  charge the whole page and the truncating walk now refuses any single page
  larger than the budget, so the transient is bounded — but it is bounded after
  the allocation, not before it. Bounding it earlier means not parsing the page
  until its size is known, which is a change to the transport rather than to the
  walk.

- Admitting a new kind to `FeedKind::POLLABLE` makes a whole population of rows
  due at once: `due_feeds` sorts unscheduled rows ahead of every scheduled one,
  and rows that were never pollable have no schedule. Measured at a batch of
  fifty, a block of N such rows outranks every regular feed for `ceil(N / 50)`
  ticks while `/stats` shows a climbing backlog and nothing logs why. Bounded
  and harmless at ninety feeds, not at ten thousand. A note on `POLLABLE` says
  so; seeding or staggering `next_poll` belongs with the change that admits the
  kind.

- An undated entry is the newest row in the feed to the per-feed cap and the
  oldest to the reading list, which orders on bare `published DESC` where SQLite
  sorts NULL last. It is therefore safe from eviction and invisible to the
  reader at the same time. Pre-existing, affects RSS equally, filed as #187.
- The same future-date hole is still open for RSS, where `feed::entry_time` has
  no upper bound at all. The guard landed in the atproto mapper rather than in
  the shared layer that would cover both paths. Filed as #188.

---

## 0.3.8 — 2026-09-20

Fourteen PRs. Two additive nullable columns, no `fly.toml` change, one new
config flag (`FEATHERREADER_STANDARD_SITE`, off by default, gating storage
only).

**The headline is not a feature.** Six of the fourteen changed no behaviour at
all: they replaced 35 tests that stayed green with the code they named deleted,
each found by mutating the implementation and watching the suite pass. A
seventh added CI validation, and an eighth changed only a type bound.

This file's preamble says entries should record where a test proved
less than its name; most of this release is that.

### Security

**A vacuous test is a guard nobody would notice breaking.** Each of these
stayed green against the *whole* suite with the code it names removed:

| guard | the mutation that passed | what it hid |
|---|---|---|
| `guarded_get_no_redirect` | follow `MAX_REDIRECTS` instead of `0` | OAuth metadata, `plc.directory` and `did:web` documents read from wherever a `302` points, while `issuer` is compared against the URL that was asked for — the authorization-server mix-up defence |
| per-hop privacy re-check | check the first hop only | a public feed `30x`-ing to a tokened Substack/Patreon URL is fetched and streamed into the UI before storage refuses it |
| add-path privacy gate | *(no test existed)* | a token-bearing URL reaches the network on subscribe |
| rate limiter | key on `X-Forwarded-For` | unlimited `/login` and `/beta/redeem` by rotating one header value |
| CSP | `default-src * 'unsafe-inline'` | the XSS backstop gutted |
| `mark_cursor_pds_created` | delete its `WHERE` | every DID's cursors flagged as created, so their readState records are never created and every later flush updates nothing |
| session AAD | drop the column from the binding | `access_token` ↔ `refresh_token` swapped inside one row, both still authenticating |

Each is now driven through the real route or client and asserts on something
the mutation changes — a request log that must be empty, the bytes a client
sent, a bystander row that must not move (#170, #171, #172, #173).

**The generic write primitives are private, and the 0.3.7 entry below
overclaimed.** That entry says "the eight low-level writers across both backends
demand the vetted type" and backs it with three compiled bypasses. Two things
were wrong with it when it shipped, and they are corrected here rather than
edited there, because the shipped record should show what was believed at the
time.

First, there were nine writers, not eight: `SidecarClient::create_subscriptions_batch`
took a raw `&[Subscription]` straight into `applyWrites`. It had no callers and
so drew no attention. Deleted (#169).

Second — and this is the general case the first was one instance of —
`create_record`, `put_record` and `apply_writes` are generic over
`T: Serialize`, and `lexicon::Subscription` derives `Serialize`. Any handler
holding `state.sidecar` could write an unvetted record through them with no
more effort than the deleted function required. Verified by compiling it.

Those three are now **private** on `PdsClient` and `SidecarClient`. Not
`pub(crate)` — that was the first attempt, and a self-review caught it stopping
nothing that mattered: a handler in `web.rs` is in this crate. Both were
verified by compiling a probe from `web.rs`:

```
pub(crate)   builds clean          — the handler can still write unvetted
private      3 "private method" errors
```

The three on `oauth::xrpc::Repo` stay `pub`: `examples/oauth_spike.rs` is a
separate crate target and drives them against a scratch collection. So a
handler in this crate can still write an unvetted record through the OAuth repo.
**Narrower than before, not absent.** Ending the class means removing
`Serialize` from `lexicon::Subscription`; that needs a hand-written impl for
the `#[serde(transparent)]` `VettedSubscription` plus a wire-format test, and
was tracked rather than done — **closed later in this release by #178**, which
gets the same guarantee from a sealed trait instead, leaving the derive alone.

The claim "there is nothing to hand them that skipped the check" has now been
wrong in three consecutive corrections. Each enumerated what was in front of it
and described the result as the population.

**An unvetted record no longer type-checks** (#178). The 0.3.7 entry below
claimed this; the correction under it narrowed the claim to "narrower than
before, not absent" and named removing `Serialize` from `lexicon::Subscription`
as the way to end the class — then recorded that as blocked, because
`VettedSubscription` is `#[serde(transparent)]` over it and a hand-written impl
could silently migrate every reader's repo.

`vetted::WritableRecord` is a **sealed** marker trait: implementing it requires
a trait private to that module, so its implementors are the whole list — the
vetted wrappers, plus `Folder` and `ReadState`, which carry no field rendered as
an href. `create_record` and `put_record` take that bound, so
`create_record(nsid::SUBSCRIPTION, &raw_subscription)` no longer compiles, and
the wire format still comes from one derive.

The evidence is a `compile_fail` doctest, which CI runs. A `compile_fail` that
passes for the wrong reason is the trap here, so it is mutation-checked: adding
`Subscription` to the implementor list makes its snippet compile and the doctest
fails.

`apply_writes` stays reachable — `WriteOp::Create.value` is a
`serde_json::Value`, so a hand-built record goes through. That is a deliberate
two-step rather than an accidental one-liner, and `repo.rs` now names it instead
of implying the class is closed.

**The OPML upload cap is the route's own** (#176). `OPML_BODY_LIMIT` was exactly
2 MiB — axum's `DefaultBodyLimit` — so the route's layer was a no-op, and the
test named for it was really testing axum. Lowered to 1 MiB, which is the
direction that makes the layer mean something: raising it above the default
would have made it testable by *weakening* the bound. One outline is ~92 bytes,
so 1 MiB carries ~11 000 of them against a per-DID cap of 500 the import trims
to anyway. A compile-time assertion keeps it under the framework default.

### Added

**`/stats` says WHY feeds are failing, and `/admin/metrics` says which**
(#166). `feeds` recorded `consecutive_errors` and nothing else, so a systematic
defect across sixty feeds was indistinguishable from sixty dead blogs — which is
exactly what 0.3.7's #159 was. `PollOutcome::Failed` now carries a closed
`FailureKind` (`fetch | status | body | parse`) and a detail capped at 300
characters, in two additive nullable columns.

The public page gets a cause histogram: counts only, never which feed and never
whose. Had it existed, #159 would have read `60 fetch` on a page anyone could
load. Rows that predate the columns, or carry a kind this build does not know,
fold into `unknown` rather than vanishing — so the breakdown always sums to the
`Failing` figure beside it. `/admin/metrics` (ALLOWED_DIDS only) names the
failing feeds with kind, detail and count.

**standard.site publications, dormant** (#164, #165). `FEATHERREADER_STANDARD_SITE`
(default off) lets an `at://…/site.standard.publication/…` subscription be
**stored** — one arriving by OPML import or written by another client. The
subscribe form cannot take one: the add path must fetch what is pasted and
nothing fetches `at://`.

Nothing polls one either, and that is by exclusion rather than by the flag:
`due_feeds`, `/stats`, the admin list and a boot-time clearing all share one
predicate, so an `at://` row is **skipped, not failed**. Handing one to the
poller would manufacture a permanent failure per row and publish it as an
unreachable publisher — the conflation the cause histogram exists to end. The
19 such rows on this instance predate the scheme check and are cleared by a step
that touches only rows never polled successfully.

`src/standard_site.rs` reads a publication and its documents (#165), reusing
everything that makes the fetch safe rather than rebuilding it. Only
`textContent` / `description` are read — `content` is an open union, six
wrappers and twenty-two block types across 449 measured documents — and they are
**escaped, not sanitised**: both are plain text, and `ammonia::clean` parses its
input as markup, so `"if x<y then z"` comes back as `"if x"`. Documents are
filtered by the URI the PDS minted, the guid is the record URI rather than the
mutable `path`, and a walk that stops early says so. **Not wired to the poller**
— that is the next release.

### Fixed

**A feed failing its first fetch is now backed off** (#166). The scheduler
bumped the error count *and* wrote `next_poll`; the direct poll on subscribe did
only the first, so the backoff the counter implied was never applied — the
scheduler picked the feed up on the next tick anyway, because a NULL `next_poll`
is due. Both callers go through one settle path.

**A `listRecords` walk is bounded by records, not just pages** (#168). The page
cap bounded requests; a server ignoring `limit=100` could still return
gigabytes. `extend_bounded` refuses past 20 000 records rather than truncating,
because its caller feeds `replace_sub_refs` — where a short list is revoked
access, not a short list.

**A 2xx carrying an error envelope is not an empty page** (#165). `records` is
`#[serde(default)]`, so `{"error": …}` on a 200 deserialised as zero records —
and on the OAuth path that reaches `resolve_subscriptions` as "this DID follows
nothing", which `sync_sub_refs` writes through, deleting the reader's whole
`sub_ref` projection. One shared parse now enforces both invariants (no error
envelope, `records` present) for all three clients, and the four write paths
refuse an envelope too. An empty body is refused for the same reason.

### Tests

Thirty-five vacuous tests replaced or retired across #170–#175, each proven by
breaking the implementation and showing the suite still passed. Besides the
security guards above: six `store.rs` queries that passed with their `WHERE` or
`ORDER BY` deleted — including a starred-entry trim that, with its ordering
flipped, spares the *oldest* starred articles and evicts the newest on every
poll; bulk-write tests that built the `applyWrites` ops themselves and never
called the function; a `ReadState` cap that was unit-tested but never proven to
be applied; OPML escaping exercised only on the display label.

Three pieces of dead code were deleted rather than tested: a `did:web`
IP-literal branch whose every case the numeric-TLD rule already refused, a host
conjunct in `is_storable_feed_url` that no input could reach, and two sort
helpers left behind by tautological tests. Two of the hunt's own findings were
wrong, and saying so is the point: both were verified by probe before anything
was removed.

### CI

`deploy/Caddyfile` is validated against both OAuth routings (#161), so a syntax
error or a routing change that breaks one of them fails the build rather than
the deploy.

---

## 0.3.7 — 2026-09-19

Eight PRs. No features, no schema change, no `fly.toml` change. One config
change — the Caddy log filter — which is baked into the image and so takes
effect on deploy, not on the running machine.

**The headline is #159:** the poller was recording "nothing new" as a failure,
which is most of why 68 of 111 feeds read as failing on `/stats`.

### Security

**The unvetted record write no longer type-checks** (#150, closes #140 and
#142). 0.3.6 routed every subscription write through a vet and made the
macro-generated writers private, but the layer below stayed reachable:
`AppState.sidecar` is a `pub` field and both `SidecarClient` and
`oauth::xrpc::Repo` expose their own writers. The 0.3.6 entry below records that
honestly as "the vetted path, not the only possible path" — a convention, and
#138's own argument is that conventions are worth what their tests measure.

`src/vetted.rs` now holds `VettedSubscription` and `VettedSaved`, in their own
module for the `safe_link.rs` reason: a private field is private to the MODULE,
and `repo.rs` is where every record write is assembled, so a type declared beside
its own constructor would be forgeable again. The eight low-level writers across
both backends demand the vetted type.

Verified by writing the bypass out and compiling it:

```
before                                      after
state.sidecar.add_subscription(did, sub)    error: expected `&VettedSubscription`
state.sidecar.add_saved(did, saved)         error: expected `&VettedSaved`
xrpc_repo.add_subscription(sub)             error: expected `&VettedSubscription`
```

`VettedSaved` is fallible where `VettedSubscription` is not, and the asymmetry is
forced: `url` is required on `community.lexicon.rss.saved`, so unlike an optional
`siteUrl` there is no honest resting place for a rejected value.

**The reader view's two `href`s take a checked type** (#152, closes #115).
`EntryTemplate.url` was a raw `Option<String>` assigned straight off the
`entries.url` column — a remote feed's `<link>`.

```
before   url: Option<String>     any non-empty string reaches both `href`s
after    url: Option<SafeLink>   http/https only; None takes the no-link branch
```

Not a live hole — `feed.rs`'s `entry_link` scheme-checks at ingest, and that
wiring is tested. What made it worth doing is that the guard is procedural and
sits a long way from the `href`: it holds only while every future writer to
`entries.url` remembers to route through `feed.rs`, which is the same shape of
defence that, on the saved-record row, turned out to be deletable with a green
suite.

One user-visible narrowing, deliberate: a stored URL with any other scheme now
loses its link, relative URLs included. `feed.rs:707` is the only production
writer to that column and there is no `UPDATE` touching it, so only a pre-0.2.7
row can be affected — and a stored `/foo` used to render as a same-origin link
into the reader app rather than to the article, so the refusal is a fix.

Established by mutation: `external_opt` forced to `Some`, forced to `None`, and
the whole wiring reverted — each in isolation, each `745 passed; 1 failed`, the
single failure being the new test every time. The render side had no other
coverage, which is the issue's claim, now measured rather than asserted.

**The OAuth authorization code and `state` are redacted from the access log**
(#155). The Caddy log filter redacted two headers and left `uri` alone, so every
`/oauth/callback` line carried the PDS's single-use `code` and the `state` that
binds it to the pending row, verbatim — into `fly logs`, any drain, and the
scrollback of anyone tailing the app.

```
before   "uri": "/oauth/callback?state=SENTINEL_STATE_VALUE&code=SENTINEL_CODE_VALUE"
after    "uri": "/oauth/callback?code=REDACTED&iss=https%3A%2F%2F…&state=REDACTED"
```

Not an open hole: the code is one-shot and the exchange also demands the PKCE
verifier, a DPoP proof and `private_key_jwt`, so a reader of the logs cannot
replay it. But the argument for redacting `X-Origin-Auth` — already made at
length in that file — is the argument for redacting these.

`replace` rather than `delete`, matching the existing reasoning: the field
survives with its value gone, so a failed callback still shows which parameters
arrived. `iss`, `error` and `error_description` are deliberately untouched —
they are not secrets and are most of the diagnostic value of those lines.
Applied to **both** log blocks, because `origin_errors` is a separate logger that
inherits nothing from the site log.

Verified against caddy v2.11.4 — the version the pinned `caddy:2-alpine` digest
resolves to, read from the image config blob — by running the config and probing
the callback with sentinel values, with a negative control confirming the probe
can fail.

### Fixes

**A `304 Not Modified` was read as a malformed redirect, failing every unchanged
feed** (#159). `guarded_get_inner` gated its redirect branch on
`is_redirection()` — `300..=399`, which includes 304. A 304 carries no
`Location` by definition, so it fell through to *"redirect response without a
usable Location header"* and failed the whole fetch. `feed.rs` sends
`If-None-Match`/`If-Modified-Since` on every poll and has a correct 304 branch
that was therefore **unreachable**.

The effect: "nothing new" became a recorded failure. `consecutive_errors`
bumped, `touch_polled` never ran, the feed backed off exponentially — so the
feeds punished hardest were the ones implementing conditional GET *properly*,
and the quieter a feed was the more it was ignored.

```
before   9to5mac.com/feed/ -> HTTP 304 -> "redirect response without a usable
                                           Location header" -> error, backoff
after    9to5mac.com/feed/ -> HTTP 304 -> PollOutcome::NotModified, normal cadence
```

Found from production logs, against `9to5mac.com`, `proton.me` and `kodi.tv` —
all live and serving. `/stats` reported 68 of 111 feeds failing while its own
copy explained them away as "usually gone rather than flaky". **The metric had
inverted:** a backing-off feed leaves the backlog smaller, so the dashboard
improved as the bug spread, which is why it went unexamined for so long.

Only 304 is carved out; every other `3xx` stays inside the branch, because
`guarded_get_no_redirect` documents that it "refuses redirects outright" and the
OAuth mix-up defence rests on that. Of the relocating statuses only
`301|302|303|307|308` are followed — the rest are **refused rather than
returned**, since `web::resolve_feed_url` reads the body straight into feed
autodiscovery without checking the status, so a `305` error page carrying a
`<link rel="alternate">` could otherwise have become a subscription. That also
makes `305` stricter than before: it carries a `Location`, so it used to be
*followed*, routing the request through a proxy the response chose.

Confirmed red first and again after review restructured it: mutating the guard
back to a bare `is_redirection()` fails the new 304 test and nothing else — 44
passed, 1 failed — so this path had no coverage at all. The test asserts the hop
count as well as the status, because returning the 304 while still looping would
satisfy a status-only assertion and re-fetch every unchanged feed.

**Not fixed here:** `feeds` stores `consecutive_errors` and no error text, which
is why a systematic failure across sixty feeds was indistinguishable from sixty
dead blogs.

**A rename no longer destroys four fields of the subscription record** (#147,
closes #141). `update_subscription` is a `putRecord`, and a putRecord replaces
the whole record. The handler built a fresh
`Subscription::new(feed_url, now_rfc3339())`, so every field the form does not
carry was written back as its default — and `manage_row.html` posts `url`,
`title` and `folder`, nothing else.

```
field        stored value                    after a rename, before this fix
siteUrl      whatever the feed advertised    gone
fetchHint    as set                          gone
private      as set                          gone
createdAt    original subscribe time         reset to now
```

Four fields, not the three #141 names — `private` is the one the issue missed,
because `Subscription::new` sets it to `None` and the handler never assigns it.
`createdAt` is the worst of them: it is the reader's subscribe time, the sort key
for "when did I subscribe", it lives in *their* repo rather than our cache, and
once overwritten it is gone with nothing in the UI to say so.

Now a read-modify-write. There is no single-record read on `Repo`, so this lists
and filters by rkey; a `get_subscription` drops in behind the same handler logic
if it ever measures badly.

### Test and CI integrity

**Three capture-based tests now mean what their names say** (#148, closes #144
and #146). Test-only; no production behaviour changed.

- `spawn_http` reads to content-length instead of a single 8 KB read, so the
  negative assertions over the capture can no longer be satisfied by truncation.
  A positive anchor on the cross-origin credential test makes an empty capture
  fail loudly.
- A contended sweep is reported as `Contended` rather than an error, matching
  what `scheduler.rs` already does in production. `is_sqlite_busy` masks with
  `& 0xFF` so the WAL extended codes (261/517/773) classify correctly, and
  `a_non_busy_sweep_error_still_fails` stops the tolerance widening again.
- `the_public_jwk_and_jwks_never_contain_the_private_scalar` asserted against a
  literal from a *different* key, so it could never match; now derived from the
  key under test.

### Documentation

- **The comment describing the unvetted-write bypass is corrected** (#154). It
  still said `Repo` is "the vetted path, not the only possible path" and pointed
  at #140 as open, after #150 had closed it — directing a reader to guard
  something the compiler already guards, and advertising a surface that no longer
  exists. Also corrects `AppState.sidecar`'s field doc, which called the sidecar
  "the live repo-op path" after the 2026-09-13 cutover selected `rust`.
- **`Choosing an OAuth backend` gains the measured comparison, and the process
  count is made honest** (#156). Production `/admin/metrics` latencies for the
  three operations both backends have run, stated with their limits: the two were
  measured *sequentially*, not side by side — `sidecar` before the cutover,
  `rust` after — over different weeks and a different cache size, with small and
  unequal samples. Separately, the runtime heading said "three processes"
  unconditionally, which has been false on `rust` since the cutover, and
  contradicted "Build & run"'s "one or two" eleven lines later; the two counted
  Caddy differently and neither said so. The diagram itself needed nothing —
  `runtime.mmd` was updated at the cutover and already marks the sidecar
  conditional.

---

## 0.3.6 — 2026-09-19

Four commits. No features, no schema change, no config change.

### Security

**`siteUrl` stored-XSS class, closed at both boundaries.** The two halves
landed separately and neither is sufficient alone.

- **Write side** (#138, closes #114). `siteUrl` reached the
  `community.lexicon.rss.subscription` record on the user's PDS with no scheme
  check. This was never an XSS against our own UI — nothing in `templates/`
  renders the field. The exposure is that we are the *writer*: a feed serving
  `<link>javascript:alert(1)</link>` got that string published into the user's
  own repo, under their authorship, into a field the lexicon invites other
  clients to render as a link.

  The check sits at the write boundary rather than at each ingest. That is a
  trade, not a free win — a guard at ingest is safe against every future sink
  and exposed to a new ingest; a guard at the exit is the mirror image. The
  writers are enumerable and closed, the ingests are open-ended.

  The three writers are private `*_unvetted` methods behind wrappers of the
  same name. That makes `Repo` the vetted path, not the only possible path:
  `AppState.sidecar` is a `pub` field and the low-level writers are public, so
  a handler can still take the short path. Nothing does. #140 tracks the type
  that would make it a guarantee.

- **Read side** (#143, closes #139). OPML export emitted `htmlUrl` XML-escaped
  but not scheme-checked, from records read back from the PDS — so a hostile
  record written by any other atproto client became a `javascript:` URL in a
  file the user downloads and imports into some other reader. We were still the
  publisher of that file. A `deserialize_with` on the field closes it at the
  point a record crosses into the process, which also cleans the `feeds` cache
  row fed from the same read.

Together: a `Subscription` that entered this process from outside cannot carry
a `javascript:` URL, and one leaving for the PDS cannot either.

Still uncovered, deliberately: `feeds.site_url` written by the poller
(`feed.rs`), which builds `NewFeed` straight from `feed_metadata` and never
constructs a `Subscription`. Not a sink today — verified, no template
references it — so hygiene rather than exposure.

### Behaviour changes

- **A scheme-less `siteUrl` is now dropped rather than published.**
  `net::safe_link` requires an absolute URL, so `htmlUrl="www.example.com/blog"`
  — not unusual in OPML exported by other readers — becomes `None` on import.
  Consistent with how entry links have always been treated; the alternative
  invents a scheme the file did not carry.
- **Round-trip fidelity is deliberately lost.** Reading a record holding a
  hostile `siteUrl` and re-putting it rewrites it cleaned rather than
  preserving another client's payload. That heals the user's repo instead of
  propagating someone else's script URL.

### Tests

- **A TLS test CA, closing an adapter gap in the login callback** (#122). The
  OAuth issuer must be `https` and the SSRF guard refuses loopback, so nothing
  could drive the real `login::complete` against a local server — the wiring
  between its tested core and the network had no coverage at all, and all three
  forwarding steps survived mutation with a green suite. The
  authorization-server mix-up defence could be disarmed by editing one line in
  `complete`.

  A test CA *satisfies* the `https` rule rather than suspending it. No
  `danger_accept_invalid_certs`; one root is **added** under `#[cfg(test)]`,
  built-in roots stay, chains validate, hostnames match SANs. `test_pki()` is
  itself `#[cfg(test)]`, so removing the attribute fails to compile rather than
  silently trusting an extra root. `rcgen` is absent from the production
  dependency graph.

### Dependencies

- `base64` 0.22.1 → 0.23.1 (#124).

---

## 0.3.5 — 2026-09-17

Fifteen commits. No features, no schema change, no config change.

### Security

- **The SSRF guard could be bypassed by ambient proxy configuration** (#132).
  reqwest defaults `auto_sys_proxy: true` and no client in this repo called
  `.no_proxy()`. With `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` in the
  environment, requests went to a proxy — absolute-form `GET http://host/path`,
  or `CONNECT host:443` — for the *proxy* to resolve the hostname.

  Measured before the fix: vetted pinned server 0 requests, proxy received the
  request, result `Ok(200)`. It failed **open**, silently, on both schemes.

  Precisely what breaks: `resolve_and_check` still runs its own lookup and
  still rejects forbidden IPs — the check is not skipped. What a proxy destroys
  is the *binding* between the vetted address and the connection, because the
  proxy re-resolves the name on its own network. DNS rebinding, split-horizon
  DNS and anything reachable from the proxy all come back.

  `.no_proxy()` on all four production clients. The `AppState` one is
  load-bearing on its own — hyper-util's matcher has no localhost exemption, so
  an ambient proxy would have shipped `SIDECAR_INTERNAL_SECRET` to it on every
  sidecar call.

- `rustls` 0.23.45 for RUSTSEC-2026-0285.

- `fastify` 5.12.3 and the atproto client packages (#125), clearing four
  published high-severity advisories including an auth bypass. `npm audit`
  reported zero at every severity throughout, because those advisories live
  only in GitHub's repo-level database.

### Fixes

- **An equal-valued truncated observation must not downgrade the row** (#136).
  The upsert guard used a strict `<`, so a truncated observation whose value
  merely *equalled* the stored one still rewrote the row, flipping `truncated`
  from 0 to 1. A complete walk recording 2 000 followed by a budget-truncated
  walk that also counted 2 000 degraded `/about` from "2 000" to "at least
  2 000" with no change in actual adoption. `<=` is what the doc comment
  directly above already promised. Verified by reverting only the SQL and
  watching the new equal-case assertion fail, not by reading it.

### Test and CI integrity

No runtime behaviour change in this section, but the measurements are the point.

- **The sidecar's 71 tests gated nothing** (#134). Every other CI job runs its
  suite; the sidecar job went install → build → typecheck → lint → format →
  audit. An `npm test` failure could not fail a PR, and had not been able to
  for as long as the job existed. Those tests cover the parts with no other
  safety net: session-store encryption and the plaintext migrate-on-read path,
  the reaper's TTLs, `StoreError` op tagging, and `purgeDid`. The same change
  stops reading a green `npm audit` as an all-clear.

- **`login::start` had no test** (#135). Every guard in `complete` had one; this
  half had none, because it needs handle resolution, discovery and a PAR
  endpoint over the network. Five decisions were unfalsifiable and every one
  fails *silently* — the login breaks later, at the authorization server, for a
  reason nothing local explains. `start_with` injects the three boundaries, and
  every decision is made in `start_with` rather than in the caller's closures,
  because an argument assembled inside an adapter is invisible to a test.

- **Mutation-confirmed bad tests, and the scheduler seams behind them** (#127).
  Tests that passed while proving less than their names, each confirmed by a
  mutation that left the whole suite green. The blocker found by cold review:
  `spawn_starts_every_registered_loop` never called `spawn` — filtering
  `PendingSweep` out of the callback passed 697 lib + 13 bin tests and clippy
  while the pending-login sweeper never started and nonce rows grew unbounded.
  The fourth form of that file's recurring defect, added by the round that
  closed the third.

- **Three SSRF enforcement gaps** (#120). The guard's *decision*
  (`is_forbidden_ip`) was well covered; what carries that verdict to the socket
  was not. Per-hop revalidation, cross-origin credential stripping and
  multi-answer DNS each had a mutation that left 679 tests green. None was
  testable end to end because a local test server is on loopback, which the
  guard correctly refuses. The seam is a `#[cfg(test)]` host override — not a
  parameter, env var or feature flag, so the compiler removes it and there is
  no runtime bypass to reason about.

- **Two flaky tests fixed by measuring the right thing**, not by loosening
  thresholds:
  - the sweep-lock test counted refusals against attempts rather than elapsed
    wall-clock (#130). Under 4× CPU saturation the writer task simply did not
    run for 320 ms and the old wall-clock form counted that as a held lock —
    622 of 626 attempts had actually landed. A starved writer makes no
    attempts; a held lock refuses them.
  - the invite bot's mint-window test read the clock twice (#133). `now()` is
    whole seconds; `record_mint` stamped at one instant and `count_mints_since`
    computed its cutoff at a later one, so crossing a second boundary between
    them dropped rows written moments earlier. It failed CI on a base64 bump
    that cannot touch it — the bot is a separate workspace.

### Dependencies

- `reqwest` 0.13.5, `askama` 0.16.1 (#123); Swatinem/rust-cache (#99); the
  actions-minor-patch group (#126).

---

## 0.3.4 — 2026-09-13

- **Park unflushable read-state instead of retrying it forever** (#118, closes
  #117). A dirty `read_cursor` whose DID has no `oauth_session` was re-attempted
  every round forever — no cap, no backoff, no terminal state. That produced 20
  failures in 20 minutes in production and would have masked real failures for
  the whole soak window.

  Landed as a characterization test first, which **passed on the unfixed code**:
  it pins the defect's exact shape rather than the fix's, and the fix inverts
  its assertions. A second test established that sign-out can strand unflushed
  read-state — `revoke_everywhere` deletes the `oauth_session` unconditionally,
  with no flush first and no clearing of dirty flags that can no longer be acted
  on — which moved that path from hypothesis to reachable. Whether it is what
  happened in production remains unknown; the log buffer had rolled past the
  window.

---

## 0.3.3 — 2026-09-13

- **OAuth backend flipped to Rust** (#110). The in-process Rust atproto OAuth
  client takes over `/oauth/*` and every `com.atproto.repo.*` call; the Node
  sidecar is no longer started. Config, not code — both Caddy routings ship in
  the image and the entrypoint picks one, so this deploys the existing v0.3.2
  digest with new `[env]`. Every signed-in reader is logged out: nothing under
  `src/` reads `SIDECAR_DB`, so no token crosses the flip.

- **The `href` defence made structural rather than procedural** (#111).
  `EntryRow.link` was a `String` and the XSS defence was "remember to call
  `net::safe_link` before assigning it" — deleting that call left all 679 tests
  passing. The saved-record URL is attacker-controlled (any atproto client can
  write the record) and Askama escapes HTML metacharacters but not *schemes*,
  so `javascript:` survived escaping intact.

  Now a `SafeLink` newtype in its own module — its own module because a private
  field is private to the *module*, and `web.rs` is 9 000 lines. Two independent
  reviews falsified the first attempt, both finding the guard was legibility
  rather than structure. Four mutation classes are now blocked, two by the
  compiler (`E0061`, `E0423`) and two by a wiring test that renders the real row
  through the real handler from a hostile record.

- **OAuth refresh and revocation are counted** (#113). The soak criterion for
  the cutover was "a week with no refresh or revocation failures", and neither
  was observable — a refresh failure surfaced only as an error on whatever repo
  call happened to trigger it, and a revocation failure left exactly one
  `tracing::warn!`. "No failures this week" was a statement about nobody having
  looked. `oauth_refresh` is timed around `refresh_locked` specifically, not
  around `valid_session`, which runs on every repo call and would bury a rare
  failure under thousands of no-op successes.

- **Origin-secret rotation scripted across Cloudflare and Fly** (#109).
  Rotation moves two sides that must agree; while they disagree every non-
  `/health` request 403s, and because `/health` is exempt from the lock, Fly
  reports the machine healthy throughout and nothing alerts. Dry run is the
  default; preflight refuses to start unless the lock is already healthy.
  Failure states are distinguished — a Cloudflare failure leaves Fly untouched,
  a Fly failure after Cloudflare moved says so loudly, because that is the state
  where the site is already down. Used in production 2026-09-13.

---

## 0.3.2 — 2026-09-13

- **The origin-lock secret was logged in full, and the lock did not fail
  closed** (#107). `X-Origin-Auth` — the shared secret that *is* the origin lock
  — was written to every Caddy access-log line. Caddy redacts the standard
  credential headers by default, which is exactly why a custom name slipped
  through. Found while reading logs for an unrelated feed investigation.

  A site-level filter alone was not enough: a site `log` directive covers
  `http.log.access.*`, but errors during handling come from
  `http.log.error.*`. `caddy validate` passed identically before and after; only
  running it showed the difference.

  Adversarial review then found the lock **did not fail closed**, contrary to
  what both `deploy/Caddyfile` and `oauth-sidecar/src/client-ip.ts` asserted.
  With the secret unset the matcher compared against `""`, which an
  empty-valued header satisfies — measured: no header 403, junk 403, header
  sent empty **admitted**. Pre-existing, and in scope because the
  `cf-connecting-ip` trust model rests on that property and the redaction made
  the bypass log byte-identically to a legitimate request.

- The sweep-lock test measures shape rather than throughput (#106). CI went red
  with "only 4 writes landed during a 443 ms sweep" — an assertion that counted
  writes per unit time measures the runner as much as the lock. Now counts
  writes whose *completion* falls inside the sweep window: categorical, not a
  rate.

---

## 0.3.1 — 2026-09-13

- Stats page prose cut 394 → 225 words with every load-bearing fact kept (#104).
  The cut broke `stats_distinguishes_backoff_from_a_watermark_pause`, and the
  break was correct — that test had never verified its own name. `test_state`
  leaves `schedulers_enabled` false, so every render reported "off"; both
  assertions passed anyway because `contains("running")` matched inside "the
  poller is not running on this instance" and `contains("paused")` matched the
  static prose rather than the rendered row. Verified by mutation: deleting the
  `watermark_paused` arm now fails the test, which it did not before.

- README backend guidance and costs corrected after 0.3.0 shipped (#103).
