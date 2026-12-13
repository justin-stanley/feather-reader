//! SQLite persistence layer (via `sqlx`, runtime queries).
//!
//! FeatherReader keeps the source of truth for *what a user follows* and *their
//! read-position* in the user's own atproto PDS (as `community.lexicon.rss.*`
//! records). This module is the **local per-DID cache + debounce
//! buffer**: a single SQLite file that holds
//!
//! * `feeds` + `entries` — a shared cache of feed metadata and articles, keyed by
//!   feed URL / feed-native GUID and **shared across every DID** that follows the
//!   same feed (many users on one instance don't multiply fetch load), and
//! * `entry_state` + `read_cursor` — per-DID read/star state and the per-feed
//!   read cursor that the batched read-state flusher syncs up to the PDS.
//!
//! All queries here are **runtime** queries (`sqlx::query` / `sqlx::query_as`),
//! not the compile-time `query!` macros — so the crate builds with no
//! `DATABASE_URL` and no offline metadata. Schema creation is idempotent
//! (`CREATE TABLE IF NOT EXISTS`) and runs inside [`init`].
//!
//! Errors propagate as [`anyhow::Result`]; nothing in the non-test paths panics.

use crate::time::TimestampExt as _;
use anyhow::{Context, Result};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqlitePoolOptions};
use sqlx::{ConnectOptions, FromRow, Row};
use std::str::FromStr;

use crate::config::Config;

/// Typed failure modes for [`redeem_code`]. Distinct variants so the web layer
/// can map each to the right user-facing message / HTTP status without string
/// matching. Everything else (a real SQLite error) still propagates as
/// [`anyhow::Error`] out of the `Result`.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RedeemError {
    /// No invite code with that value exists.
    #[error("invite code not found")]
    NotFound,
    /// The code exists but is past its `expires_at` (or already flipped to
    /// `expired`).
    #[error("invite code expired")]
    Expired,
    /// The code has already been redeemed (or is otherwise not `active`).
    #[error("invite code already redeemed")]
    AlreadyRedeemed,
    /// The closed-beta seat cap ([`Config`]'s `FEATHERREADER_BETA_CAP`) is full.
    #[error("beta is at capacity")]
    CapacityFull,
}

/// The SQLite connection pool type the rest of the crate refers to as
/// [`Pool`]. A thin alias over `SqlitePool` so [`crate::AppState`] and the web
/// layer name one stable type; if the backend ever changes, this is the single
/// place to swap it.
pub type Pool = SqlitePool;

/// A cached syndication feed, shared across all DIDs that subscribe to its URL.
///
/// This mirrors the PDS-side `community.lexicon.rss.subscription.url`; the row is
/// created/updated by the poller, never owned by a single user.
#[derive(Debug, Clone, FromRow, PartialEq, Eq)]
pub struct Feed {
    pub id: i64,
    pub url: String,
    pub title: Option<String>,
    pub site_url: Option<String>,
    /// HTTP `ETag` from the last successful fetch, for conditional GET.
    pub etag: Option<String>,
    /// HTTP `Last-Modified` from the last successful fetch, for conditional GET.
    pub last_modified: Option<String>,
    /// When we last polled this feed (RFC3339), or `None` if never.
    pub last_polled: Option<String>,
    /// When this feed is next due to be polled (RFC3339), or `None`.
    pub next_poll: Option<String>,
    /// Count of consecutive poll FAILURES since the last success/304. Drives the
    /// exponential poll backoff (reset to 0 on any success or 304).
    #[sqlx(default)]
    pub consecutive_errors: i64,
    /// Whether the row holds a private URL: then `url` is the stand-in, and the
    /// URL itself is `url_enc` (see [`crate::private_feed`]).
    #[sqlx(default)]
    pub private: bool,
    #[sqlx(default)]
    pub url_enc: Option<String>,
    #[sqlx(default)]
    pub url_key: Option<String>,
}

impl Feed {
    /// **The URL to fetch.** `url` for a public row; the opened `url_enc` for
    /// a private one, checked against its key and its stand-in.
    ///
    /// The poller fetches from this and nothing else, so a stand-in is never
    /// fetched: a private row without keys, or whose fields disagree, is an
    /// error, as is a public row whose `url` is a stand-in.
    pub fn fetch_url(
        &self,
        keys: Option<&crate::private_feed::PrivateUrlKeys>,
    ) -> Result<std::borrow::Cow<'_, str>> {
        if !self.private {
            anyhow::ensure!(
                !crate::private_feed::is_stand_in(&self.url),
                "feed {} is public but its url is a stand-in",
                self.id
            );
            return Ok(std::borrow::Cow::Borrowed(&self.url));
        }
        let keys = keys
            .with_context(|| format!("feed {} is private and this instance has no key", self.id))?;
        let (Some(url_key), Some(url_enc)) = (&self.url_key, &self.url_enc) else {
            anyhow::bail!("feed {} is private but holds no sealed url", self.id);
        };
        anyhow::ensure!(
            self.url == crate::private_feed::stand_in(url_key),
            "feed {} is private but its url isn't its stand-in",
            self.id
        );
        Ok(std::borrow::Cow::Owned(keys.open(url_key, url_enc)?))
    }
}

/// A cached article/item belonging to a [`Feed`]. Shared cache (not per-DID).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub id: i64,
    pub feed_id: i64,
    /// Feed-native GUID/id, unique within a feed (used for dedup on re-fetch).
    pub guid: String,
    pub url: Option<String>,
    pub title: Option<String>,
    pub author: Option<String>,
    /// Publication time as reported by the feed (RFC3339), or `None`.
    pub published: Option<String>,
    /// Article body HTML, sanitized (ammonia) by ingest before it is stored.
    ///
    /// **Not trusted on the way out.** The column is plain `TEXT`, so nothing
    /// here can prove which writer produced a row. The reader re-cleans it at
    /// render with the same sanitizer, through
    /// [`crate::sanitized_html::SanitizedHtml`], and never emits this `String`
    /// unescaped (#151). Ingest sanitizing is still what keeps the stored
    /// value clean, and a clean value is what re-cleans byte-identically.
    ///
    /// **Which stored copy this is** (#336): `content_html` when the row has
    /// one; else a compressed `content_z` written as the only copy, decoded
    /// within `MAX_CONTENT_HTML_BYTES`; else none. See the `FromRow` impl.
    pub content_html: Option<String>,
    /// When FeatherReader first fetched/stored this entry (RFC3339).
    pub fetched_at: String,
}

/// By hand, for one reason: which of the two stored copies is the body (#336).
/// Every other column maps as the derive did.
///
/// **The plain copy, when there is one.** `content_z` is the body only where
/// `content_html` is NULL **and** its tag says it was written as the only copy
/// (`body_codec::StoredAs::Sole`, step 2's rows). Two cases this rules out, both
/// left by 0.5.0 after a rollback, which never touches `content_z` (found in
/// review, one after the other):
/// - it re-stored an edited body in `content_html`: the plain one is shown,
///   and the stale compressed copy is not even decoded;
/// - it cleared a body the publisher removed: the compressed copy, tagged as
///   written beside a plain one, is not the body, so there is none.
///
/// A compressed copy that won't decode is never shown as text.
impl<'r> sqlx::FromRow<'r, sqlx::sqlite::SqliteRow> for Entry {
    fn from_row(row: &'r sqlx::sqlite::SqliteRow) -> sqlx::Result<Self> {
        use crate::body_codec::StoredAs;
        let id: i64 = row.try_get("id")?;
        let plain: Option<String> = row.try_get("content_html")?;
        // Decompressed ONLY when there is no plain copy: the plain copy is the
        // body whenever it exists, so inflating up to 2 MiB to compare would be
        // blocking work on an async worker on every view, and a stale row would
        // log on every view too (found in review).
        let content_html = match plain {
            Some(plain) => Some(plain),
            None => {
                // Absent from a projection that never selected it: no body.
                let packed: Option<Vec<u8>> = row.try_get("content_z").ok().flatten();
                // A copy tagged as written beside a plain one is never the body
                // without it, so look at the tag before inflating: such a row
                // would otherwise decompress up to 2 MiB on an async worker on
                // every view, only to be discarded (found in review).
                let packed = match packed {
                    Some(z) if z.first() == Some(&crate::body_codec::TAG_DEFLATE) => {
                        tracing::warn!(
                            entry = id,
                            "a compressed body written beside a plain one has no plain one now \
                             (cleared by an older release after a rollback?); no body"
                        );
                        None
                    }
                    other => other,
                };
                match packed.as_deref().map(|z| {
                    (
                        z.len(),
                        crate::body_codec::decode_tagged(z, crate::feed::MAX_CONTENT_HTML_BYTES),
                    )
                }) {
                    None => None,
                    Some((_, Some((StoredAs::Sole, body)))) => Some(body),
                    Some((_, Some((StoredAs::BesidePlain, _)))) => {
                        tracing::warn!(
                            entry = id,
                            "a compressed body written beside a plain one has no plain one now \
                             (cleared by an older release after a rollback?); no body"
                        );
                        None
                    }
                    Some((bytes, None)) => {
                        tracing::warn!(
                            entry = id,
                            bytes,
                            "a stored compressed body would not decode"
                        );
                        None
                    }
                }
            }
        };
        Ok(Entry {
            id,
            feed_id: row.try_get("feed_id")?,
            guid: row.try_get("guid")?,
            url: row.try_get("url")?,
            title: row.try_get("title")?,
            author: row.try_get("author")?,
            published: row.try_get("published")?,
            content_html,
            fetched_at: row.try_get("fetched_at")?,
        })
    }
}

/// One row of a LIST view — deliberately **without** `content_html`.
///
/// The list queries used to be `SELECT e.*` into [`Entry`], which carries the
/// sanitized article body. The body is essentially the whole of a cached entry
/// (measured: 11.9 KB/entry), and no list surface has ever rendered it — the
/// reader's `EntryRow` reads id, title, feed title, date, read, starred and
/// link, and nothing else. So every article on every page load was read off
/// disk, allocated, and dropped unexamined. On a 512 MB box with 250 concurrent
/// requests permitted, one reader with a large backlog could ask for hundreds of
/// megabytes in a single handler, and the resulting OOM/restart looked like a
/// healthy machine that simply fell over.
///
/// `read` / `starred` come from the same `LEFT JOIN` that filters the view, so a
/// caller does not have to fetch the whole unread or starred set a second time
/// just to decorate the rows it is showing.
///
/// [`Entry`] is still the right type for the single-entry reader, which is the
/// one surface that genuinely needs the body.
#[derive(Debug, Clone, FromRow, PartialEq, Eq)]
pub struct EntryListRow {
    pub id: i64,
    pub feed_id: i64,
    /// Feed-native GUID — used to match a cached entry against a PDS saved record.
    pub guid: String,
    pub url: Option<String>,
    pub title: Option<String>,
    pub published: Option<String>,
    /// This DID's read bit. `false` when there is no `entry_state` row at all.
    pub read: bool,
    /// This DID's star bit. `false` when there is no `entry_state` row at all.
    pub starred: bool,
}

/// Which list [`list_entries`] (and its siblings) is producing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListView {
    /// No `entry_state` row for this DID, or one with `read = 0`.
    Unread,
    /// An `entry_state` row with `starred = 1`.
    Starred,
    /// Every subscribed entry, read or not.
    All,
}

impl ListView {
    /// The `WHERE` fragment that selects this view, given `s` as the per-DID
    /// `entry_state` LEFT JOIN alias.
    fn predicate(self) -> &'static str {
        match self {
            // An entry with no state row is unread — hence LEFT JOIN + COALESCE
            // rather than a join that would drop never-touched entries.
            ListView::Unread => "COALESCE(s.read, 0) = 0",
            ListView::Starred => "COALESCE(s.starred, 0) = 1",
            ListView::All => "1 = 1",
        }
    }
}

/// Per-`(did, entry)` read/star state — the fast in-session working copy that the
/// batched flusher later syncs to the PDS as a per-feed read cursor.
#[derive(Debug, Clone, FromRow, PartialEq, Eq)]
pub struct EntryState {
    pub did: String,
    pub entry_id: i64,
    pub read: bool,
    pub starred: bool,
    pub updated_at: String,
}

/// Per-`(did, feed_url)` read cursor — the local mirror of the PDS
/// `community.lexicon.rss.readState` record plus flush bookkeeping.
///
/// `read_ids` / `unread_ids` are stored as JSON arrays of entry ids (the two
/// bounded exception sets around the `read_through` high-water-mark); `dirty`
/// marks that local `entry_state` has changed since the last PDS flush.
#[derive(Debug, Clone, FromRow, PartialEq, Eq)]
pub struct ReadCursor {
    pub did: String,
    pub feed_url: String,
    /// High-water-mark (RFC3339): every entry seen/published `<=` this is read.
    pub read_through: Option<String>,
    /// JSON array of entry ids newer than `read_through` that are also read.
    pub read_ids: String,
    /// JSON array of entry ids older than `read_through` explicitly kept unread.
    pub unread_ids: String,
    /// Set when `entry_state` changed since the last flush (debounce trigger).
    pub dirty: bool,
    /// Whether this cursor's `readState` record has been CREATED in the PDS yet.
    /// The first flush of a feed must emit an `applyWrites#create` (an `#update`
    /// errors on a record that does not pre-exist, and applyWrites is atomic
    /// per-repo, so one not-yet-created cursor would drop the whole DID batch).
    /// Flipped to `true` on the flush that creates it.
    #[sqlx(default)]
    pub pds_created: bool,
    pub updated_at: String,
}

/// The `network_stat` key the relay adoption probe writes under.
///
/// Lives here, beside [`NetworkStat`], because **both** the writer (the
/// scheduler's probe, compiled into the binary) and the reader (`web::about`,
/// compiled into the library) name it — a literal in either place would be two
/// strings free to drift apart.
pub const ADOPTION_STAT_KEY: &str = "adoption.subscription";

/// One relay's observation of how many repos hold a collection
/// (`design/NETWORK-SPEC.md` §4.3). A projection: droppable, rebuildable from
/// the network, and never read by anything on the reading path.
#[derive(Debug, Clone, FromRow, PartialEq, Eq)]
pub struct NetworkStat {
    /// The metric key, e.g. [`ADOPTION_STAT_KEY`].
    pub key: String,
    /// The relay base URL the number came from.
    pub source: String,
    /// The observed count.
    pub value: i64,
    /// Set when the probe hit its page cap: the value is a floor, not a count.
    pub truncated: bool,
    /// When the observation was taken (RFC3339, UTC).
    pub observed_at: String,
}

/// The vetted URL a new `feeds` row needs, and why one was refused: defined in
/// [`crate::vetted`] so its field is private to a module nothing else lives in
/// (#260).
pub use crate::vetted::{FeedUrl, FeedUrlRefusal};

/// New-feed payload for [`upsert_feed`] (id is assigned by SQLite).
///
/// Not `Default` outside tests: there is no default [`FeedUrl`], so a
/// production `NewFeed` starts from [`NewFeed::new`].
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(Default))]
pub struct NewFeed {
    pub url: FeedUrl,
    pub title: Option<String>,
    pub site_url: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub last_polled: Option<String>,
    pub next_poll: Option<String>,
}

impl NewFeed {
    /// `url`, with every other column left alone (`None`: the upsert keeps the
    /// stored value). Fill the rest with struct-update syntax:
    /// `NewFeed { title, ..NewFeed::new(url) }`.
    pub fn new(url: FeedUrl) -> Self {
        NewFeed {
            url,
            title: None,
            site_url: None,
            etag: None,
            last_modified: None,
            last_polled: None,
            next_poll: None,
        }
    }
}

/// What a poll learned about a feed already in the table, for [`record_poll`].
/// `None` leaves the stored value alone, as in [`upsert_feed`].
///
/// **No URL (#260):** a poll re-stamps the row it polled, by id, so it never
/// needs a [`FeedUrl`]. An earlier draft let the poll paths turn a `Feed`'s URL
/// back into a `FeedUrl`, and review showed twice over that a `Feed` can't
/// vouch for its URL: its fields are `pub`, it is `Clone`, and `FromRow` builds
/// one from any `SELECT`.
#[derive(Debug, Clone, Default)]
pub struct PolledFeed {
    pub title: Option<String>,
    pub site_url: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub last_polled: Option<String>,
}

/// Write what a poll learned to feed `feed_id`. An `UPDATE` by id: it never
/// creates a row (only [`upsert_feed`], with a vetted [`FeedUrl`], does), and a
/// feed that is not in the table is an error, not a new row.
pub async fn record_poll(pool: &SqlitePool, feed_id: i64, polled: &PolledFeed) -> Result<()> {
    let done = sqlx::query(
        r#"
        UPDATE feeds SET
            title         = COALESCE(?2, title),
            site_url      = COALESCE(?3, site_url),
            etag          = COALESCE(?4, etag),
            last_modified = COALESCE(?5, last_modified),
            last_polled   = COALESCE(?6, last_polled)
        WHERE id = ?1
        "#,
    )
    .bind(feed_id)
    .bind(&polled.title)
    .bind(&polled.site_url)
    .bind(&polled.etag)
    .bind(&polled.last_modified)
    .bind(&polled.last_polled)
    .execute(pool)
    .await
    .with_context(|| format!("record_poll failed for feed {feed_id}"))?;
    anyhow::ensure!(
        done.rows_affected() == 1,
        "record_poll: feed {feed_id} is not in the table"
    );
    Ok(())
}

/// New-entry payload for [`insert_entries`] (id is assigned by SQLite,
/// `fetched_at` defaults to "now" when not supplied).
#[derive(Debug, Clone, Default)]
pub struct NewEntry {
    pub guid: String,
    pub url: Option<String>,
    pub title: Option<String>,
    pub author: Option<String>,
    pub published: Option<String>,
    /// Already-sanitized HTML. `insert_entries` stores it as given; the
    /// reader re-cleans it at render regardless (see [`Entry::content_html`]).
    pub content_html: Option<String>,
    /// Optional explicit fetch time (RFC3339); defaults to now if `None`.
    pub fetched_at: Option<String>,
    /// When the entry is already stored, keep its `content_html` rather than
    /// overwrite it with this one's. Set when this poll could not sanitize the
    /// body in time (#226): a body that exists must not be replaced by none. A
    /// new entry is inserted with `content_html` as given.
    pub keep_stored_content: bool,
    /// Whether `guid` is a stand-in FeatherReader derived because the item had
    /// no publisher id (`feed::entry_id`'s link+title hash, or
    /// `feed::stable_guid`). Stored as `entries.guid_synthesized`; a flush
    /// names such a row by its `url` (#287). `false` for a publisher id, for a
    /// `featherreader:long-guid:` stand-in (the publisher DID give an id), and
    /// for a standard.site document (its at:// URI is the id). `insert_entries`
    /// stores `2` instead of `1` when another synthesized item in the same
    /// batch shares the link (#287 review): that link names no single item.
    pub guid_synthesized: bool,
}

/// The SQLite schema. Idempotent — safe to run on every startup.
///
/// `feeds`/`entries` are the shared cache; `entry_state`/`read_cursor` are
/// per-DID. Indices cover the scheduler's due-feed query, the read/unread list
/// query, and the flusher's dirty-cursor scan.
const SCHEMA: &str = r#"
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS feeds (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    url                TEXT NOT NULL UNIQUE,
    title              TEXT,
    site_url           TEXT,
    etag               TEXT,
    last_modified      TEXT,
    last_polled        TEXT,
    next_poll          TEXT,
    consecutive_errors INTEGER NOT NULL DEFAULT 0,
    last_error_kind    TEXT,
    last_error         TEXT,
    -- What the poller does with this row; see `feed::FeedKind`. Written by the
    -- Rust side at insert so SQL never re-derives it from the URL.
    kind               TEXT NOT NULL DEFAULT 'rss',
    -- The latest fetch time in this instance's FIRST non-empty fetch of the
    -- feed: its starting backlog (#287 PR 3). A remote `readThrough` covers an
    -- entry fetched by then even if the record was written earlier, which is
    -- what lets a fresh database show reads compacted elsewhere; a back-dated
    -- post arriving in a later poll is never covered. Set once, never moved.
    first_fetched_at   TEXT
);
CREATE INDEX IF NOT EXISTS idx_feeds_next_poll ON feeds (next_poll);
-- NOTE: `idx_feeds_kind` is created in `apply_migrations`, AFTER `kind` is
-- ensured, for the same reason as the `intended_did` indexes below. 0.3.9 put
-- it here and crash-looped production on its first boot: on an existing volume
-- the CREATE TABLE above is a no-op, so the column does not exist yet.

CREATE TABLE IF NOT EXISTS entries (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    feed_id      INTEGER NOT NULL REFERENCES feeds (id) ON DELETE CASCADE,
    guid         TEXT NOT NULL,
    url          TEXT,
    title        TEXT,
    author       TEXT,
    published    TEXT,
    content_html TEXT,
    fetched_at   TEXT NOT NULL,
    -- 1 when `guid` is a stand-in FeatherReader made because the item had no
    -- publisher id (feed-rs's link+title hash, or `featherreader:synthetic:`),
    -- 0 when it is the publisher's id or a standard.site at:// URI, 2 when it
    -- is a stand-in AND another id-less item in the same fetch shares its
    -- link. Decides what a readState record calls the item (#287): 1 is named
    -- by its `url`, 2 is left out (local-only). Set by ingest; refreshed on
    -- every re-poll.
    guid_synthesized INTEGER NOT NULL DEFAULT 0,
    -- The body compressed (`body_codec`: a tag byte, then deflate). 0.5.1 wrote
    -- it beside `content_html` (tag 1); from 0.5.2 it is the only copy (tag 2)
    -- and `content_html` is NULL, with older rows converted by
    -- `compact_bodies_batch` (#336). While a row has `content_html`, that is
    -- the body; this is the body alone only when tagged as the only copy.
    content_z    BLOB,
    UNIQUE (feed_id, guid)
);
-- The list and prev/next queries order on `COALESCE(published, fetched_at)`
-- (#187). Measured on the real query shape (LEFT JOIN entry_state, EXISTS
-- sub_ref), this index serves them as well as it served bare `published`; a
-- `(feed_id, published, fetched_at)` replacement was tried and was ~3.8x
-- slower on the default prev/next query, which never chose it (review of #213).
CREATE INDEX IF NOT EXISTS idx_entries_feed_published ON entries (feed_id, published);

CREATE TABLE IF NOT EXISTS entry_state (
    did        TEXT NOT NULL,
    entry_id   INTEGER NOT NULL REFERENCES entries (id) ON DELETE CASCADE,
    read       INTEGER NOT NULL DEFAULT 0,
    starred    INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    -- When `read` was last set or asserted: by the reader marking the row
    -- (read or unread), or by an import, at the remote record's `updatedAt`.
    -- NOT touched by starring, which moves `updated_at`. NULL when no mark is
    -- known (a row that predates the column, or one only ever starred). Decides
    -- which side of a readState record an item id shared by several rows goes
    -- on: the side marked most recently (#287). Never indexed.
    read_marked_at TEXT,
    PRIMARY KEY (did, entry_id)
);
CREATE INDEX IF NOT EXISTS idx_entry_state_did_read ON entry_state (did, read);
-- The FK child key. `entry_id` is the TRAILING column of the primary key, so
-- without this index it is not the leading column of anything and SQLite must
-- FULL SCAN entry_state for EVERY row deleted from `entries` to service
-- ON DELETE CASCADE.
--
-- That is not theoretical. Measured on 600k entry_state rows: 500 deletes took
-- 10.3s and 2,000 took 38.3s, against a busy_timeout of 5s — so any retention
-- sweep removing more than roughly 260 entries made every concurrent writer
-- (star, mark-read, OAuth session write) fail with SQLITE_BUSY. With this index
-- the same 32,850-row delete goes from ~10 minutes to 0.7s.
--
-- It also fixes the per-feed trim, whose starred-sparing subquery scans
-- entry_state on every poll of every feed and scales with TOTAL rows across all
-- users rather than with the feed being trimmed (2ms -> 21ms at 1M rows).
CREATE INDEX IF NOT EXISTS idx_entry_state_entry_id ON entry_state (entry_id);

-- Per-DID subscription projection. The shared `feeds`/`entries` cache is
-- deduped by URL and NOT owned by any single DID; `sub_ref` records which
-- feeds a given DID actually subscribes to (mirrored from the caller's PDS
-- subscription set on every resolve/sync). Every entry/feed READ and every
-- read/star MUTATION is scoped through this table so one user can never read
-- or mutate another user's cached articles. Rows are refreshed by
-- `replace_sub_refs`.
CREATE TABLE IF NOT EXISTS sub_ref (
    did     TEXT NOT NULL,
    feed_id INTEGER NOT NULL REFERENCES feeds (id) ON DELETE CASCADE,
    PRIMARY KEY (did, feed_id)
);
CREATE INDEX IF NOT EXISTS idx_sub_ref_feed ON sub_ref (feed_id);

CREATE TABLE IF NOT EXISTS read_cursor (
    did          TEXT NOT NULL,
    feed_url     TEXT NOT NULL,
    read_through TEXT,
    read_ids     TEXT NOT NULL DEFAULT '[]',
    unread_ids   TEXT NOT NULL DEFAULT '[]',
    dirty        INTEGER NOT NULL DEFAULT 0,
    pds_created  INTEGER NOT NULL DEFAULT 0,
    updated_at   TEXT NOT NULL,
    -- What `read_through` is measured against: always 'published' (#287 PR 3).
    -- Its presence marks that the one-time 0.5.0 step in `apply_migrations`
    -- ran on this database; nothing reads the value.
    watermark_basis TEXT NOT NULL DEFAULT 'published',
    PRIMARY KEY (did, feed_url)
);
CREATE INDEX IF NOT EXISTS idx_read_cursor_dirty ON read_cursor (did, dirty);
-- The (did, feed_url) PRIMARY KEY can't serve a feed_url-only lookup (did is the
-- leading column). The retention path's orphan-cursor cleanup filters cursors by
-- feed_url alone, so give it an index.
CREATE INDEX IF NOT EXISTS idx_read_cursor_feed_url ON read_cursor (feed_url);

CREATE TABLE IF NOT EXISTS beta_access (
    did              TEXT PRIMARY KEY,
    handle           TEXT,
    granted_by       TEXT NOT NULL,
    granted_at       INTEGER NOT NULL,
    invite_code_used TEXT
);

CREATE TABLE IF NOT EXISTS invite_codes (
    code         TEXT PRIMARY KEY,
    creator_did  TEXT NOT NULL,
    status       TEXT NOT NULL,
    invitee_did  TEXT,
    -- The follower DID a bot-minted claim was minted FOR (recorded at mint time,
    -- distinct from `invitee_did` which is stamped at redeem). This is the
    -- server-side idempotency key: a second `POST /bot/claims` for a DID that
    -- already holds an outstanding active code returns the SAME code instead of
    -- minting a duplicate, so a bot-host state loss cannot re-mint per follower.
    intended_did TEXT,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    redeemed_at  INTEGER
);
CREATE INDEX IF NOT EXISTS idx_invite_codes_status ON invite_codes (status, expires_at);
-- NOTE: the `intended_did` indexes are created in `apply_migrations`, AFTER the
-- `intended_did` column is ensured. They MUST NOT live in this base SCHEMA batch:
-- on an existing pre-0.2.2 volume the `CREATE TABLE IF NOT EXISTS invite_codes`
-- above is a no-op (the table already exists without `intended_did`), so a
-- `CREATE INDEX ... (intended_did, ...)` here would fail with "no such column"
-- and crash-loop the boot before migrations ever run.

-- Network-observation counters (v0.2.8, design/NETWORK-SPEC.md §4.3). One row
-- per (metric, relay): the adoption probe records how many repos a given relay
-- has INDEXED as holding a collection. We store the COUNT, never the DID list —
-- persisting the DIDs would build a durable register of "accounts that use an
-- RSS reader" on our disk for a feature whose only output is an integer. This
-- table is a PROJECTION, not a source of truth: `DROP TABLE` it and the next
-- probe rebuilds it, and nothing in the reader path reads it. Bounded forever at
-- (metrics × relays) rows, so it never interacts with the DB-size watermark.
CREATE TABLE IF NOT EXISTS network_stat (
    key         TEXT NOT NULL,   -- e.g. 'adoption.subscription'
    source      TEXT NOT NULL,   -- the relay host the number came from
    value       INTEGER NOT NULL,
    truncated   INTEGER NOT NULL DEFAULT 0,
    observed_at TEXT NOT NULL,
    PRIMARY KEY (key, source)
);
-- Repo-operation timings, for comparing the two backends across a CUTOVER.
--
-- Persisted rather than held in memory because flipping the backend requires a
-- restart, and an in-memory table would lose the outgoing backend's numbers at
-- exactly the moment they became worth comparing against. These rows are the
-- only reason a "side by side" table can show two backends at once.
--
-- `repo_timing` is a bounded window of recent samples (pruned per backend+op);
-- `repo_timing_total` carries the all-time counts, which must survive that
-- pruning or a long-running backend would appear to have served fewer calls
-- than a fresh one.
CREATE TABLE IF NOT EXISTS repo_timing (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    backend  TEXT    NOT NULL,
    op       TEXT    NOT NULL,
    micros   INTEGER NOT NULL,
    ok       INTEGER NOT NULL,
    at       INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_repo_timing_key ON repo_timing(backend, op, id);

CREATE TABLE IF NOT EXISTS repo_timing_total (
    backend    TEXT    NOT NULL,
    op         TEXT    NOT NULL,
    ok_count   INTEGER NOT NULL DEFAULT 0,
    err_count  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (backend, op)
);

"#;

/// RFC3339 timestamp for "now" (UTC, seconds precision), used as the default for
/// `*_at` columns. Uses `chrono` to match the shape written by [`crate::feed`]
/// and [`crate::web`] (one timestamp format across the whole crate).
fn now_rfc3339() -> String {
    crate::time::now_rfc3339()
}

/// Open the per-DID SQLite cache described by [`Config`] (its `db_path`), run
/// schema creation, and return the pool.
///
/// This is the entrypoint `main` calls: it derives the sqlx SQLite URL from the
/// configured filesystem path and delegates to [`init_url`]. Kept separate from
/// [`init_url`] so tests can open an in-memory database directly.
pub async fn init(config: &Config) -> Result<Pool> {
    // sqlx wants a `sqlite://<path>` URL; build it from the configured path.
    let db_url = format!("sqlite://{}", config.db_path.display());
    init_url(&db_url).await
}

/// Open (creating if needed) the SQLite database at `db_url`, run schema
/// creation, and return a connection pool.
///
/// `db_url` is a sqlx SQLite URL, e.g. `sqlite://featherreader.db` or
/// `sqlite::memory:` for an ephemeral in-memory database. The file is created
/// if it does not exist; WAL journaling is enabled for on-disk databases and
/// foreign keys are enforced on every connection.
/// Ceiling the WAL is truncated back to at each checkpoint.
///
/// The WAL lives on the same volume as the database and counts against the same
/// 1 GB, but nothing bounded it: SQLite grows the WAL to fit the largest
/// transaction it has ever seen and never shrinks it again without this limit.
const WAL_SIZE_LIMIT_BYTES: i64 = 64 * 1024 * 1024;

pub async fn init_url(db_url: &str) -> Result<Pool> {
    // An in-memory DB must run on a SINGLE connection: each `:memory:` connection
    // is a *separate* database, and a multi-connection in-memory pool can also
    // deadlock a writer against an idle pooled connection's shared-cache table
    // read-lock (SQLITE_LOCKED, code 262 — which `busy_timeout` does NOT retry;
    // seen as a Linux-only flaky failure in redeem_code's UPDATE). On-disk uses
    // WAL + a 5-connection pool as normal.
    let is_memory = db_url.contains(":memory:");
    let mut opts = SqliteConnectOptions::from_str(db_url)
        .with_context(|| format!("invalid sqlite url: {db_url}"))?
        .create_if_missing(true)
        .foreign_keys(true);
    // WAL is a no-op / unsupported for :memory:, so only request it on-disk.
    if !is_memory {
        opts = opts.journal_mode(sqlx::sqlite::SqliteJournalMode::Wal);
        // **Incremental auto-vacuum, set at CREATION.**
        //
        // `auto_vacuum` was read by `reclaim` and never set anywhere, so every
        // database ran in SQLite's default NONE mode and `reclaim` always took
        // its full-`VACUUM` branch — daily, and again after every prune. A full
        // VACUUM needs free disk roughly equal to the live database because it
        // writes a whole new file, which is exactly what is scarce under the
        // disk pressure that triggers a sweep; on a ~700 MiB database on a 1 GB
        // volume it cannot complete at all.
        //
        // This pragma only takes effect on a database with no tables yet, so it
        // fixes NEW instances permanently and does nothing to existing ones —
        // deliberately. Changing it on a populated database requires running the
        // very full VACUUM that is unsafe here, so that is a separate,
        // operator-invoked step: see [`migrate_to_incremental_vacuum`].
        opts = opts.auto_vacuum(sqlx::sqlite::SqliteAutoVacuum::Incremental);
        // Truncate the WAL back down at checkpoints. Without a limit, a WAL
        // grown once by a single large transaction stays that size for the life
        // of the file — permanently occupying volume the watermark is trying to
        // protect. The batched retention deletes keep transactions small now, so
        // in practice the WAL should rarely approach this; the limit is what
        // makes that a guarantee rather than a hope.
        opts = opts.pragma("journal_size_limit", WAL_SIZE_LIMIT_BYTES.to_string());
    }
    // Under a concurrent write burst (the poller's insert_entries tx racing the
    // web layer's mark_read / redeem_code tx) SQLite would otherwise return
    // SQLITE_BUSY the instant a writer holds the lock. `busy_timeout` makes a
    // blocked connection WAIT (retry) for up to this long before erroring, so
    // short lock contention resolves transparently instead of surfacing a
    // spurious failure. Mirrors the OAuth sidecar's `stores.ts`
    // (`PRAGMA busy_timeout = 5000`). 5 s is comfortably above any single
    // FeatherReader transaction.
    opts = opts.busy_timeout(std::time::Duration::from_millis(5000));
    // Quiet sqlx's per-statement query logging.
    opts = opts.log_statements(tracing::log::LevelFilter::Debug);

    let pool = SqlitePoolOptions::new()
        // Keep at least one connection alive so an in-memory DB isn't dropped
        // (each `:memory:` connection is a *separate* database otherwise).
        .min_connections(1)
        .max_connections(if is_memory { 1 } else { 5 })
        .connect_with(opts)
        .await
        .with_context(|| format!("failed to open sqlite pool: {db_url}"))?;

    init_schema(&pool).await?;
    Ok(pool)
}

/// Run the idempotent schema creation. Split out so callers/tests can (re)apply
/// it against an already-open pool.
pub async fn init_schema(pool: &SqlitePool) -> Result<()> {
    // `execute` runs the multi-statement batch (sqlite allows this).
    sqlx::query(SCHEMA)
        .execute(pool)
        .await
        .context("failed to create schema")?;
    apply_migrations(pool).await?;
    // The Rust OAuth client's tables live in the same database. Created
    // UNCONDITIONALLY, not only when that backend is selected: the tables are
    // empty and harmless under the sidecar, whereas creating them lazily would
    // make the first request after a cutover flip fail with "no such table" --
    // at the one moment nobody wants to discover a migration was missed.
    crate::oauth::store::init_schema(pool)
        .await
        .context("failed to create the OAuth schema")?;
    Ok(())
}

/// Apply additive, idempotent migrations to bring an EXISTING database up to the
/// current [`SCHEMA`]. `CREATE TABLE IF NOT EXISTS` never alters a table that
/// already exists, so a column added to a shipped table must be back-filled here
/// (SQLite has no `ADD COLUMN IF NOT EXISTS`, so we probe `table_info` first).
async fn apply_migrations(pool: &SqlitePool) -> Result<()> {
    migrate_private_feeds(pool).await?;
    // feeds.consecutive_errors — drives the exponential poll backoff. Older DBs
    // predate the column; add it (defaulting to 0) if it is missing.
    ensure_column(
        pool,
        "PRAGMA table_info(feeds)",
        "consecutive_errors",
        "ALTER TABLE feeds ADD COLUMN consecutive_errors INTEGER NOT NULL DEFAULT 0",
    )
    .await?;
    // feeds.last_error_kind / feeds.last_error — WHY a feed is failing, not just
    // how often. `consecutive_errors` recorded a count and nothing else, which is
    // how a systematic defect across sixty feeds stayed indistinguishable from
    // sixty dead blogs until #159: every one of them was our own 304 handling,
    // and the table could not say so. Nullable, and NULL once a poll succeeds.
    ensure_column(
        pool,
        "PRAGMA table_info(feeds)",
        "last_error_kind",
        "ALTER TABLE feeds ADD COLUMN last_error_kind TEXT",
    )
    .await?;
    ensure_column(
        pool,
        "PRAGMA table_info(feeds)",
        "last_error",
        "ALTER TABLE feeds ADD COLUMN last_error TEXT",
    )
    .await?;

    // feeds.kind — what the poller does with a row. Older DBs predate it and
    // get `'rss'` from the DEFAULT, which is wrong for the at:// rows, so it is
    // back-filled below.
    ensure_column(
        pool,
        "PRAGMA table_info(feeds)",
        "kind",
        "ALTER TABLE feeds ADD COLUMN kind TEXT NOT NULL DEFAULT 'rss'",
    )
    .await?;
    // Here, not in the base SCHEMA batch: it names a column that only exists
    // after the line above. See the note beside `idx_feeds_next_poll`.
    sqlx::query("CREATE INDEX IF NOT EXISTS idx_feeds_kind ON feeds (kind)")
        .execute(pool)
        .await
        .context("creating idx_feeds_kind")?;

    // **Re-derived in Rust, every row, every start — not translated once.**
    //
    // `kind` is a pure function of `url`, so it is a cache, and a cache that is
    // only ever written forward goes stale the moment the function changes.
    // The first version of this was a one-directional SQL `UPDATE` carrying its
    // own copy of the rule as a string predicate: it agreed with
    // `FeedKind::of` on the day it was written, translated `rss` to
    // `publication` and never the reverse, and had no way to notice either
    // fact. Asking the Rust classifier about every row instead means the column
    // cannot disagree with the one function that defines it, and a future kind
    // — or a corrected rule — needs no migration of its own.
    //
    // Cheap by shape, not by assumption: it writes only rows that are actually
    // wrong, so the steady state is a single scan of a table that holds one row
    // per subscribed feed.
    let rows = sqlx::query("SELECT id, url, kind FROM feeds")
        .fetch_all(pool)
        .await
        .context("reading feeds to re-derive kind")?;
    let mut tx = pool.begin().await.context("begin kind re-derivation")?;
    let (mut to_pollable, mut to_unpollable, mut unreadable) = (0u64, 0u64, 0u64);
    for row in rows {
        // **A row we cannot read is skipped, not fatal.** This runs on the boot
        // path, so anything that returns `Err` here is the difference between a
        // wedged poller and a site that will not start. A `url` or `kind` that
        // is not decodable as text takes no opinion from us and keeps whatever
        // it has; every reader downstream already treats an unknown kind as
        // unpollable. Nothing sqlx writes produces such a row — it binds `&str`
        // as TEXT everywhere — so reaching this means the file was edited by
        // hand, which is exactly when refusing to boot is the least helpful
        // thing to do.
        let (Ok(id), Ok(url), Ok(kind)) = (
            row.try_get::<i64, _>("id"),
            row.try_get::<String, _>("url"),
            row.try_get::<String, _>("kind"),
        ) else {
            unreadable += 1;
            continue;
        };
        let want = crate::feed::FeedKind::of(&url);
        if kind == want.as_str() {
            continue;
        }
        sqlx::query("UPDATE feeds SET kind = ?1 WHERE id = ?2")
            .bind(want.as_str())
            .bind(id)
            .execute(&mut *tx)
            .await
            .with_context(|| format!("re-deriving kind for feed {id}"))?;
        if crate::feed::FeedKind::POLLABLE.contains(&want) {
            to_pollable += 1;
        } else {
            // **Declaring a row unpollable orphans its poll state, so clear
            // it.** A backoff horizon and an error count belong to a feed the
            // scheduler selects; on a row it will never select again they are
            // dead, and not inert. They are hidden from `/stats` and the cause
            // histogram, which filter on kind, so they rot unseen — and if a
            // later rule change makes the row pollable again it resumes at
            // `backoff_for(n)` on an `n` earned under a classification that no
            // longer applies, which for seven prior errors is a first retry ten
            // hours out instead of five minutes.
            //
            // Narrower than the step below, deliberately: that one clears only
            // rows we never polled, on the grounds that a real feed's history
            // still means something. This clears rows whose history can no
            // longer mean anything, because nothing will add to it or act on
            // it.
            sqlx::query(
                "UPDATE feeds SET consecutive_errors = 0, last_error_kind = NULL, \
                 last_error = NULL, next_poll = NULL WHERE id = ?1",
            )
            .bind(id)
            .execute(&mut *tx)
            .await
            .with_context(|| format!("clearing orphaned poll state for feed {id}"))?;
            to_unpollable += 1;
        }
    }
    tx.commit().await.context("commit kind re-derivation")?;
    // Quiet in the steady state, which is every boot where nothing changed.
    // Split by direction because the two mean opposite things to an operator:
    // one puts feeds back in the poller's queue, the other takes them out of
    // every figure `/stats` reports.
    if to_pollable > 0 || to_unpollable > 0 {
        tracing::info!(
            to_pollable,
            to_unpollable,
            "feeds.kind re-derived from the URL"
        );
    }
    if unreadable > 0 {
        tracing::warn!(
            unreadable,
            "feeds rows are not readable as text; their kind was left alone"
        );
    }

    // **Clear failure counts on rows we never actually polled.**
    //
    // `due_feeds` excludes them by kind (see `feed::FeedKind`) — but rows
    // subscribed before the scheme check already carry the errors OUR refusal
    // produced. Left alone they would count as failing forever, since no poll
    // that could clear them will ever be scheduled.
    //
    // A real feed's history is untouched: it still means something. The
    // recorded reason goes with the count: a row with no errors must carry no
    // reason, which is what `reset_feed_errors` promises and a test asserts.
    //
    // **Idempotent by predicate.** `last_polled` is set only by a successful
    // poll — `bump_feed_errors` never touches it — so `last_polled IS NULL`
    // selects exactly the rows whose every error came from our own refusal.
    // A row a wired standard.site reader has fetched once keeps its later
    // failures across restarts; a row that only ever failed under the refusal
    // is cleared at every boot, including after a rollback to a build that
    // polled it. A version stamp was the first design and left that rollback
    // case a permanent hole (re-accumulated errors hidden by the filters,
    // never cleared). Trade-off accepted: a publication that has never once
    // succeeded restarts its backoff at the floor on every boot.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE feeds SET consecutive_errors = 0, last_error_kind = NULL, last_error = NULL \
         WHERE kind NOT IN ({POLLABLE_KINDS_SQL}) AND last_polled IS NULL \
         AND consecutive_errors > 0"
    )))
    .execute(pool)
    .await
    .context("clearing error counts on unpollable at:// feeds")?;
    // read_cursor.pds_created — tracks whether a feed's readState record has been
    // created in the PDS, so the first flush emits a `create` (not a bare
    // `update`, which errors on a not-yet-existing record). Older DBs predate it.
    ensure_column(
        pool,
        "PRAGMA table_info(read_cursor)",
        "pds_created",
        "ALTER TABLE read_cursor ADD COLUMN pds_created INTEGER NOT NULL DEFAULT 0",
    )
    .await?;
    // invite_codes.intended_did — the follower DID a bot claim was minted for, the
    // server-side idempotency key for `POST /bot/claims`. Older DBs (before the
    // follow→invite bot) predate it; it is nullable (browser/admin-minted codes
    // leave it NULL).
    ensure_column(
        pool,
        "PRAGMA table_info(invite_codes)",
        "intended_did",
        "ALTER TABLE invite_codes ADD COLUMN intended_did TEXT",
    )
    .await?;
    // Indexes on `intended_did` are created HERE (not in the base SCHEMA batch)
    // because they reference a column that only exists after the migration above.
    // On an existing pre-0.2.2 DB the `invite_codes` CREATE TABLE is a no-op, so
    // an index on `intended_did` in SCHEMA would fail before this migration ran
    // (that was blocker B1). All are `IF NOT EXISTS`, so re-running is a no-op.
    //
    // Look up an outstanding active claim by the DID it was minted for (bot dedupe).
    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_invite_codes_intended \
         ON invite_codes (intended_did, status)",
    )
    .execute(pool)
    .await
    .context("creating idx_invite_codes_intended")?;
    // Enforce at MOST one outstanding active claim per intended DID. This makes
    // the bot's dedupe check-then-mint race-safe: two concurrent `POST /bot/claims`
    // for the same follower can no longer both insert an active code (the second
    // INSERT hits this unique constraint). Partial so it only constrains active
    // bot-minted rows — redeemed/expired rows and NULL-intended (admin/browser)
    // codes are unconstrained. (Blocker/should-fix S4.)
    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_invite_codes_intended_active \
         ON invite_codes (intended_did) \
         WHERE intended_did IS NOT NULL AND status = 'active'",
    )
    .execute(pool)
    .await
    .context("creating idx_invite_codes_intended_active")?;

    // **Re-date rows stored with a future date before ingest refused them**
    // (#188). An item dated 2999 that has since left its feed is never polled
    // again to be corrected, so it would stay first in the list and survive the
    // per-feed cap. Cleared, `fetched_at` dates it. The same bound ingest uses;
    // a no-op once there are none.
    let ceiling = (crate::time::now() + crate::time::days(crate::feed::MAX_FUTURE_PUBLISHED_DAYS))
        .rfc3339_secs();
    sqlx::query("UPDATE entries SET published = NULL WHERE published > ?1")
        .bind(&ceiling)
        .execute(pool)
        .await
        .context("clearing stored future publication dates")?;

    // entries.guid_synthesized — whether `guid` is FeatherReader's own stand-in
    // rather than the publisher's id (#287). Older rows take the DEFAULT, 0,
    // "the publisher's id": that is what every flush assumed before the column
    // existed, so nothing changes for them until their feed is polled again,
    // when `insert_entries` refreshes the flag from the parsed item. Rows that
    // have left their feed keep 0 and are written as their stored guid, which
    // every FeatherReader still matches. No back-fill here: the stored `url`
    // and `title` are the vetted, bounded forms, not what the hash was made
    // from, so a recomputation could only ever say "not sure".
    //
    // **The re-poll that sets the flag must happen.** A feed answering 304 is
    // never re-parsed, so its id-less items would keep flag 0 and keep being
    // written as feed-rs hashes. So, in the step that adds the column and only
    // then (once per database, never on a later boot), the stored validators
    // are cleared: the first poll after the upgrade is a full fetch for every
    // feed, which re-flags every row it still lists.
    //
    // **Both in one transaction.** Were they separate statements, a crash
    // between them would leave the column added and the clear skipped, and
    // every later boot would see the column and never clear: that database
    // would keep writing hashes for good. Rolled back together, the next boot
    // simply does both.
    // entry_state.read_marked_at — when `read` was last set (#287). Nullable
    // with no default: a row that predates the column has no known mark time,
    // and stays NULL; no back-fill, since `updated_at` also moves on a star and
    // would invent a time. NULL loses every comparison, so an id shared with a
    // row marked later is decided by that row; with nothing known, unread.
    ensure_column(
        pool,
        "PRAGMA table_info(entry_state)",
        "read_marked_at",
        "ALTER TABLE entry_state ADD COLUMN read_marked_at TEXT",
    )
    .await?;

    let present = sqlx::query("PRAGMA table_info(entries)")
        .fetch_all(pool)
        .await
        .context("PRAGMA table_info(entries) failed")?
        .iter()
        .any(|r| r.get::<String, _>("name") == "guid_synthesized");
    if !present {
        let mut tx = pool
            .begin()
            .await
            .context("begin the guid_synthesized migration")?;
        sqlx::query("ALTER TABLE entries ADD COLUMN guid_synthesized INTEGER NOT NULL DEFAULT 0")
            .execute(&mut *tx)
            .await
            .context("adding column guid_synthesized")?;
        sqlx::query("UPDATE feeds SET etag = NULL, last_modified = NULL")
            .execute(&mut *tx)
            .await
            .context("clearing HTTP validators so the first poll re-flags guid_synthesized")?;
        tx.commit()
            .await
            .context("commit the guid_synthesized migration")?;
    }

    // entries.content_z — the body compressed (#336), from 0.5.1. Added after
    // guid_synthesized so an upgraded table has the fresh column order. Rows
    // written before it stay NULL here and are read from `content_html`.
    ensure_column(
        pool,
        "PRAGMA table_info(entries)",
        "content_z",
        "ALTER TABLE entries ADD COLUMN content_z BLOB",
    )
    .await?;

    // read_cursor.watermark_basis — `read_through` is a PUBLISHED date from
    // 0.5.0 (#287 PR 3). Before, compaction measured it on
    // `COALESCE(published, fetched_at)`, so a stored watermark may be an
    // undated entry's FETCH time, close to "now", and undated reads folded
    // into it were dropped from `read_ids`. In the step that adds the column,
    // once per database and in one transaction (a crash between would leave
    // the marker without the repair, for good):
    //
    // 1. **Recompute** each watermark on the published basis, never above the
    //    old one: the latest published date at or below it that is also below
    //    the oldest UNREAD dated entry, which is the rule compaction applies.
    //    A fetch-time mark could sit above an unread entry fetched after it.
    // 2. **Restore** to `read_ids` every entry this DID has READ (from
    //    `entry_state`, what the reader actually read) that the new watermark
    //    does not cover: undated ones, which no watermark covers any more, and
    //    dated ones above it, which the old mark had absorbed. The cursor is
    //    dirtied so the next flush writes them to the PDS.
    let has_basis = sqlx::query("PRAGMA table_info(read_cursor)")
        .fetch_all(pool)
        .await
        .context("PRAGMA table_info(read_cursor) failed")?
        .iter()
        .any(|r| r.get::<String, _>("name") == "watermark_basis");
    if !has_basis {
        let mut tx = pool
            .begin()
            .await
            .context("begin the watermark_basis migration")?;
        sqlx::query(
            "ALTER TABLE read_cursor ADD COLUMN watermark_basis TEXT NOT NULL DEFAULT 'published'",
        )
        .execute(&mut *tx)
        .await
        .context("adding column watermark_basis")?;
        // 3. **`feeds.first_fetched_at`**, back-filled with the earliest fetch
        //    time still stored: the true first batch is unknown, and an
        //    existing instance's older entries are covered anyway by being
        //    fetched before any record it imports from now on.
        sqlx::query("ALTER TABLE feeds ADD COLUMN first_fetched_at TEXT")
            .execute(&mut *tx)
            .await
            .context("adding column first_fetched_at")?;
        sqlx::query(
            "UPDATE feeds SET first_fetched_at = \
                 (SELECT MIN(fetched_at) FROM entries WHERE feed_id = feeds.id)",
        )
        .execute(&mut *tx)
        .await
        .context("back-filling first_fetched_at")?;
        sqlx::query(
            r#"
            UPDATE read_cursor SET read_through = (
                SELECT MAX(e.published) FROM entries e JOIN feeds f ON f.id = e.feed_id
                WHERE f.url = read_cursor.feed_url
                  AND e.published IS NOT NULL AND e.published <= read_cursor.read_through
                  AND e.published < COALESCE((
                      SELECT MIN(u.published) FROM entries u
                      JOIN feeds uf ON uf.id = u.feed_id
                      LEFT JOIN entry_state us ON us.entry_id = u.id AND us.did = read_cursor.did
                      WHERE uf.url = read_cursor.feed_url
                        AND u.published IS NOT NULL AND COALESCE(us.read, 0) = 0
                  ), '9999')
            )
            WHERE read_through IS NOT NULL
            "#,
        )
        .execute(&mut *tx)
        .await
        .context("recomputing read_through on the published basis")?;
        sqlx::query(
            r#"
            UPDATE read_cursor SET
                read_ids = (
                    SELECT json_group_array(v) FROM (
                        SELECT v FROM (
                            SELECT j.value AS v FROM json_each(read_cursor.read_ids) j
                            UNION
                            SELECT CAST(e.id AS TEXT) FROM entries e
                            JOIN feeds f ON f.id = e.feed_id
                            JOIN entry_state s ON s.entry_id = e.id AND s.did = read_cursor.did
                            WHERE f.url = read_cursor.feed_url AND s.read = 1
                              AND (e.published IS NULL OR read_cursor.read_through IS NULL
                                   OR e.published > read_cursor.read_through)
                        )
                        ORDER BY CAST(v AS INTEGER)
                    )
                ),
                dirty = 1
            WHERE EXISTS (
                SELECT 1 FROM entries e
                JOIN feeds f ON f.id = e.feed_id
                JOIN entry_state s ON s.entry_id = e.id AND s.did = read_cursor.did
                WHERE f.url = read_cursor.feed_url AND s.read = 1
                  AND (e.published IS NULL OR read_cursor.read_through IS NULL
                       OR e.published > read_cursor.read_through)
                  AND CAST(e.id AS TEXT) NOT IN (SELECT value FROM json_each(read_cursor.read_ids))
            )
            "#,
        )
        .execute(&mut *tx)
        .await
        .context("restoring uncovered reads to read_ids")?;
        tx.commit()
            .await
            .context("commit the watermark_basis migration")?;
    }
    Ok(())
}

/// The private-feed columns (`design/SPACES-INTEGRATION.md` §3.5).
///
/// - `sub_ref.private`: whether THIS user's subscription is private. Per user,
///   because a flag on the shared `feeds` row would let one user's choice
///   decide where another user's read state goes.
/// - `feeds.private`, `url_enc`, `url_key`: a private row's sealed URL and
///   its HMAC; its `url` is the stand-in (see [`crate::private_feed`]).
///
/// All default to "public", so every existing row reads exactly as before.
/// The index names a new column, so it lives here and not in `SCHEMA` (the
/// 0.3.9 lesson).
async fn migrate_private_feeds(pool: &SqlitePool) -> Result<()> {
    ensure_column(
        pool,
        "PRAGMA table_info(sub_ref)",
        "private",
        "ALTER TABLE sub_ref ADD COLUMN private INTEGER NOT NULL DEFAULT 0",
    )
    .await?;
    ensure_column(
        pool,
        "PRAGMA table_info(feeds)",
        "private",
        "ALTER TABLE feeds ADD COLUMN private INTEGER NOT NULL DEFAULT 0",
    )
    .await?;
    ensure_column(
        pool,
        "PRAGMA table_info(feeds)",
        "url_enc",
        "ALTER TABLE feeds ADD COLUMN url_enc TEXT",
    )
    .await?;
    ensure_column(
        pool,
        "PRAGMA table_info(feeds)",
        "url_key",
        "ALTER TABLE feeds ADD COLUMN url_key TEXT",
    )
    .await?;
    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_feeds_url_key ON feeds (url_key) \
         WHERE url_key IS NOT NULL",
    )
    .execute(pool)
    .await
    .context("creating idx_feeds_url_key")?;
    Ok(())
}

/// Add a column via `alter_sql` iff `info_sql` (a `PRAGMA table_info(<table>)`)
/// does not already report `column`. All three SQL args are hard-coded internal
/// literals (never user input), so they are safe `&'static str`s — the table name
/// can't be a bind parameter in `PRAGMA`, which is why they're passed whole.
/// Returns whether it added the column.
async fn ensure_column(
    pool: &SqlitePool,
    info_sql: &'static str,
    column: &str,
    alter_sql: &'static str,
) -> Result<bool> {
    let rows = sqlx::query(info_sql)
        .fetch_all(pool)
        .await
        .with_context(|| format!("{info_sql} failed"))?;
    let present = rows.iter().any(|r| r.get::<String, _>("name") == column);
    if !present {
        sqlx::query(alter_sql)
            .execute(pool)
            .await
            .with_context(|| format!("adding column {column} via {alter_sql}"))?;
    }
    Ok(!present)
}

/// Insert a feed by URL, or update its metadata if the URL already exists.
/// Returns the feed's row id (existing or newly assigned).
///
/// EVERY updatable column is COALESCE'd, so `None` means "leave alone" for all
/// of them and a partial upsert cannot clobber a field it never mentioned.
///
/// `etag`/`last_modified` were the exception until now, and the exception was
/// silently disabling conditional GET for the entire instance. `set_next_poll`
/// in the scheduler supplies only `url` + `next_poll` after every single poll,
/// which wrote both validators back to NULL — so `304 Not Modified` was
/// unreachable and every feed was re-downloaded, re-parsed, re-sanitised and
/// re-inserted in full, hourly, forever. `feed::touch_polled` had discovered the
/// same trap earlier and worked around it in its own caller by re-reading the
/// row first; that local fix is what let the next caller walk into it.
///
/// A stale validator is not a hazard: if the origin no longer issues one it
/// ignores our `If-None-Match` and returns `200`, and if it still matches then
/// `304` was the correct answer anyway.
pub async fn upsert_feed(pool: &SqlitePool, feed: &NewFeed) -> Result<i64> {
    let row = sqlx::query(
        r#"
        INSERT INTO feeds (url, title, site_url, etag, last_modified, last_polled, next_poll, kind)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
        ON CONFLICT (url) DO UPDATE SET
            title         = COALESCE(excluded.title, feeds.title),
            site_url      = COALESCE(excluded.site_url, feeds.site_url),
            etag          = COALESCE(excluded.etag, feeds.etag),
            last_modified = COALESCE(excluded.last_modified, feeds.last_modified),
            last_polled   = COALESCE(excluded.last_polled, feeds.last_polled),
            next_poll     = COALESCE(excluded.next_poll, feeds.next_poll),
            -- Not COALESCE: `kind` is derived from the URL, and `excluded`
            -- always carries the current answer. Preserving the stored value
            -- would make a row's classification a function of when it was
            -- first subscribed rather than of what it is.
            kind          = excluded.kind
        RETURNING id
        "#,
    )
    .bind(feed.url.as_str())
    .bind(&feed.title)
    .bind(&feed.site_url)
    .bind(&feed.etag)
    .bind(&feed.last_modified)
    .bind(&feed.last_polled)
    .bind(&feed.next_poll)
    // Decided once, in Rust, and never re-derived from the URL by SQL.
    .bind(crate::feed::FeedKind::of(feed.url.as_str()).as_str())
    .fetch_one(pool)
    .await
    .with_context(|| format!("upsert_feed failed for {}", feed.url))?;

    Ok(row.get::<i64, _>("id"))
}

/// Fetch a feed by its URL, if present.
pub async fn get_feed_by_url(pool: &SqlitePool, url: &str) -> Result<Option<Feed>> {
    let feed = sqlx::query_as::<_, Feed>("SELECT * FROM feeds WHERE url = ?1")
        .bind(url)
        .fetch_optional(pool)
        .await
        .with_context(|| format!("get_feed_by_url failed for {url}"))?;
    Ok(feed)
}

/// The `kind` values the scheduler may select, as a SQL list.
///
/// Pinned against [`crate::feed::FeedKind::POLLABLE`] by
/// `the_sql_kind_list_matches_the_rust_one` — a literal here and a slice there
/// is exactly the drift the column was introduced to end, so the two are
/// asserted equal rather than trusted. Wiring the standard.site reader means
/// changing both, and that test is what makes forgetting one a failure.
pub(crate) const POLLABLE_KINDS_SQL: &str = "'rss', 'publication'";

/// The `kind` values the retention **window** applies to, as a SQL list.
///
/// Pinned against [`crate::feed::FeedKind::AGED`] by
/// `the_sql_aged_kind_list_matches_the_rust_one`, for the same reason
/// [`POLLABLE_KINDS_SQL`] is pinned against `POLLABLE`.
///
/// Why a publication is not in it: see `FeedKind::AGED`. Measured — a 14-day
/// window stored zero rows from every real publication tried, because their
/// newest documents were 109 to 241 days old.
pub(crate) const AGED_KINDS_SQL: &str = "'rss'";

/// How many rows the poller will never select — the capacity consumed by feeds
/// that cannot be fetched.
///
/// Rendered on `/admin/metrics` because the global ceiling counts these rows
/// (see [`count_feeds`]) while `/stats` does not, so without this the cap could
/// be reached with every public number saying otherwise.
pub async fn unpollable_feeds(pool: &SqlitePool) -> Result<i64> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT COUNT(*) FROM feeds WHERE kind NOT IN ({POLLABLE_KINDS_SQL})"
    )))
    .fetch_one(pool)
    .await
    .context("counting unpollable feeds")
}

/// How many rows the poller will never select. Test-only: the assertion the
/// at:// tests make, spelled once, against the predicate the code uses.
#[cfg(test)]
pub(crate) async fn count_unpollable_feeds(pool: &SqlitePool) -> Result<i64> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT COUNT(*) FROM feeds WHERE kind NOT IN ({POLLABLE_KINDS_SQL})"
    )))
    .fetch_one(pool)
    .await
    .context("counting unpollable feeds")
}

/// The scheduler's hot query: feeds whose `next_poll` is due (`<= as_of`, or
/// never polled), oldest-due first. `as_of` is an RFC3339 timestamp.
pub async fn due_feeds(pool: &SqlitePool, as_of: &str, limit: i64) -> Result<Vec<Feed>> {
    let sql = format!(
        r#"
        SELECT * FROM feeds
        WHERE (next_poll IS NULL OR next_poll <= ?1)
          -- Only POLLABLE kinds are due; an `unsupported` row is skipped, not
          -- failed. The why lives on `feed::FeedKind::POLLABLE`.
          AND kind IN ({POLLABLE_KINDS_SQL})
          -- Never a private row: only `due_feeds_of_kind` takes the flag.
          AND private = 0
        ORDER BY next_poll IS NOT NULL, next_poll ASC
        LIMIT ?2
        "#
    );
    let feeds = sqlx::query_as::<_, Feed>(sqlx::AssertSqlSafe(sql))
        .bind(as_of)
        .bind(limit)
        .fetch_all(pool)
        .await
        .context("due_feeds failed")?;
    Ok(feeds)
}

/// One failing feed, named, for the ADMIN view only.
///
/// The public `/stats` histogram is counts by cause and nothing else, by that
/// page's own stated promise. This is the other half: the coarse bucket
/// `fetch` covers DNS failure, timeout, SSRF refusal and — as #159 proved —
/// this reader's own bugs, so a count alone cannot separate "the publishers are
/// gone" from "we are broken". The detail can, and it lives behind the
/// `ALLOWED_DIDS` gate where per-feed data is already permitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailingFeed {
    pub url: String,
    pub consecutive_errors: i64,
    /// `None` for a row that predates the column — see the `unknown` bucket.
    pub kind: Option<String>,
    pub detail: Option<String>,
}

/// Every currently-failing feed with its recorded cause, worst first.
///
/// **Admin-gated callers only.** Bounded because this renders into one response
/// and a large instance should not be able to make that response unbounded.
pub async fn failing_feeds(pool: &SqlitePool, limit: i64) -> Result<Vec<FailingFeed>> {
    // The same exclusion as `poll_health`: a row the poller never selects
    // can never have its errors cleared, so listing it here would pin it to
    // the top of the operator's page for good.
    let sql = format!(
        r#"
        SELECT CASE WHEN private = 0 THEN url ELSE 'private feed #' || id END,
               consecutive_errors, last_error_kind,
               CASE WHEN private = 0 THEN last_error ELSE ?2 END
        FROM feeds
        WHERE consecutive_errors > 0 AND kind IN ({POLLABLE_KINDS_SQL})
        ORDER BY consecutive_errors DESC, url ASC
        LIMIT ?1
        "#
    );
    let rows: Vec<(String, i64, Option<String>, Option<String>)> =
        sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(limit)
            // A private row is named by id, with the fixed detail, whatever
            // its columns hold (§3.7).
            .bind(PRIVATE_ERROR_DETAIL)
            .fetch_all(pool)
            .await
            .context("listing failing feeds")?;
    Ok(rows
        .into_iter()
        .map(|(url, consecutive_errors, kind, detail)| FailingFeed {
            url,
            consecutive_errors,
            kind,
            detail,
        })
        .collect())
}

/// Cap on the stored `last_error` detail. Remote text on an unattended path.
const MAX_ERROR_DETAIL_CHARS: usize = 300;

/// The only `last_error` a private row ever stores (§3.5).
pub const PRIVATE_ERROR_DETAIL: &str = "fetch failed";

/// Record a poll FAILURE for a feed: bump its `consecutive_errors` by one and
/// return the NEW count. The count drives the exponential poll backoff, so a
/// persistently-failing feed spaces its retries out toward the ceiling instead of
/// hammering the 5-minute floor forever. Reset to 0 by [`reset_feed_errors`] on
/// any success/304.
pub async fn bump_feed_errors(
    pool: &SqlitePool,
    url: &str,
    kind: crate::feed::FailureKind,
    detail: &str,
) -> Result<i64> {
    // **A private row keeps only the kind.** The detail is an error chain, and
    // a fetch error's chain carries the request URL: for a private row, the
    // secret. Decided here, at the one writer, from the row itself, so no
    // caller can forget it.
    let row = sqlx::query(
        "UPDATE feeds SET consecutive_errors = consecutive_errors + 1, \
         last_error_kind = ?2, \
         last_error = CASE WHEN private = 0 THEN ?3 ELSE ?4 END \
         WHERE url = ?1 RETURNING consecutive_errors",
    )
    .bind(url)
    .bind(kind.as_str())
    // **Truncated.** This is a remote server's error text on an unattended path;
    // an upstream that returns a megabyte of prose should cost a bounded row,
    // not an unbounded one.
    .bind(
        detail
            .chars()
            .take(MAX_ERROR_DETAIL_CHARS)
            .collect::<String>(),
    )
    .bind(PRIVATE_ERROR_DETAIL)
    .fetch_optional(pool)
    .await
    .with_context(|| format!("bump_feed_errors failed for {url}"))?;
    // If the feed row somehow vanished, treat it as the first error.
    Ok(row
        .map(|r| r.get::<i64, _>("consecutive_errors"))
        .unwrap_or(1))
}

/// Schedule a feed's next poll `delay` from now.
///
/// Lived as a private fn in the scheduler until `web::add_subscription`
/// needed it too: a poll taken off the scheduler settled the error columns but
/// never rescheduled, so a re-subscribed working feed stayed parked on its stale
/// backoff horizon for up to 24h. One implementation, two callers.
///
/// **An `UPDATE`, never an insert (#260).** It was an upsert, so rescheduling a
/// URL with no row would have created one, past both of the checks a new row
/// needs ([`FeedUrl`]). Every caller reschedules a row it just read, so nothing
/// relied on the insert. Only `next_poll` is written.
pub async fn set_next_poll(pool: &SqlitePool, url: &str, delay: std::time::Duration) -> Result<()> {
    let next = crate::time::now()
        + jiff::SignedDuration::try_from(delay)
            .unwrap_or_else(|_| jiff::SignedDuration::from_hours(1));
    let next_poll = next.rfc3339_secs();
    sqlx::query("UPDATE feeds SET next_poll = ?1 WHERE url = ?2")
        .bind(next_poll)
        .bind(url)
        .execute(pool)
        .await
        .with_context(|| format!("set_next_poll failed for {url}"))?;
    Ok(())
}

/// [`due_feeds`] for one kind only. The RSS poller and the publication poller
/// each select their own, so neither can be held by the other's reads.
///
/// **`private_feeds` is the kill switch** (`FEATHERREADER_PRIVATE_FEEDS`):
/// off, no private row is due, so nothing fetches a private URL however the
/// rows got there.
pub async fn due_feeds_of_kind(
    pool: &SqlitePool,
    as_of: &str,
    kind: crate::feed::FeedKind,
    limit: i64,
    private_feeds: bool,
) -> Result<Vec<Feed>> {
    sqlx::query_as::<_, Feed>(
        "SELECT * FROM feeds WHERE (next_poll IS NULL OR next_poll <= ?1) AND kind = ?2 \
         AND (private = 0 OR ?4) \
         ORDER BY next_poll IS NOT NULL, next_poll ASC LIMIT ?3",
    )
    .bind(as_of)
    .bind(kind.as_str())
    .bind(limit)
    .bind(private_feeds)
    .fetch_all(pool)
    .await
    .context("due_feeds_of_kind failed")
}

/// Spread the first polls of never-polled `kind` rows across `spread`.
///
/// **Admitting a kind to the poller makes every row of it due at once.**
/// `due_feeds` sorts `next_poll IS NULL` ahead of every dated row, and rows that
/// were never pollable have no schedule, so the boot that admits them hands the
/// poller a block that outranks every regular feed — including an overdue one —
/// until it drains (`feed::FeedKind::POLLABLE` documents the measurement). This
/// gives each such row its own slot in `[now, now + spread)`, in id order, so
/// the block arrives as a trickle. Rows that have been polled, or already carry
/// a schedule, are untouched. Returns how many rows were scheduled.
pub async fn stagger_unscheduled(
    pool: &SqlitePool,
    kind: crate::feed::FeedKind,
    spread: std::time::Duration,
) -> Result<u64> {
    let ids: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM feeds WHERE kind = ?1 AND next_poll IS NULL AND last_polled IS NULL \
         ORDER BY id",
    )
    .bind(kind.as_str())
    .fetch_all(pool)
    .await
    .context("listing unscheduled feeds to stagger")?;
    if ids.is_empty() {
        return Ok(0);
    }
    let now = crate::time::now();
    let spread = jiff::SignedDuration::try_from(spread)
        .unwrap_or_else(|_| jiff::SignedDuration::from_hours(1));
    let n = ids.len() as i32;
    let mut tx = pool.begin().await.context("begin stagger")?;
    for (i, id) in ids.iter().enumerate() {
        // Evenly spaced, the first due now: slot i of n across the spread.
        let at = now + spread * i as i32 / n;
        let next_poll = at.rfc3339_secs();
        sqlx::query("UPDATE feeds SET next_poll = ?1 WHERE id = ?2 AND next_poll IS NULL")
            .bind(next_poll)
            .bind(id)
            .execute(&mut *tx)
            .await
            .context("staggering a feed's first poll")?;
    }
    tx.commit().await.context("commit stagger")?;
    Ok(ids.len() as u64)
}

/// Reset a feed's `consecutive_errors` to 0 after a successful poll (or a 304).
/// A no-op UPDATE if the row is missing.
pub async fn reset_feed_errors(pool: &SqlitePool, url: &str) -> Result<()> {
    // **Clears the reason too.** A stale `last_error` on a feed that is now
    // succeeding is worse than none: it is the aggregate below reporting a cause
    // that stopped applying, which is the failure this column exists to end.
    sqlx::query(
        "UPDATE feeds SET consecutive_errors = 0, last_error_kind = NULL, last_error = NULL \
         WHERE url = ?1",
    )
    .bind(url)
    .execute(pool)
    .await
    .with_context(|| format!("reset_feed_errors failed for {url}"))?;
    Ok(())
}

/// The feeds a `did` currently subscribes to, per its `sub_ref` projection.
/// Used by the PDS-unreachable fallback in `resolve_subscriptions` to render
/// the sidebar from the caller's OWN last-known subscriptions (fail closed)
/// rather than every cached feed.
pub async fn feeds_for_did(pool: &SqlitePool, did: &str) -> Result<Vec<Feed>> {
    let feeds = sqlx::query_as::<_, Feed>(
        r#"
        SELECT f.* FROM feeds f
        JOIN sub_ref sr ON sr.feed_id = f.id AND sr.did = ?1
        ORDER BY f.title IS NULL, f.title, f.url
        "#,
    )
    .bind(did)
    .fetch_all(pool)
    .await
    .with_context(|| format!("feeds_for_did failed for {did}"))?;
    Ok(feeds)
}

/// The feed ids a `did` currently subscribes to (its `sub_ref` rows).
///
/// **Not bounded by `max_subs_per_did`.** This comment used to claim it was, and
/// callers leaned on that: the cap is enforced on the ADD and OPML paths only,
/// never on read, and `sub_ref` is rebuilt from whatever the PDS returns — which
/// any client can write to, bounded only by the list-pages ceiling at 20,000
/// records. A claim in a comment is not a bound.
///
/// Callers must therefore not assume a small result. The one that cared — the
/// list views' scope filter — no longer does: it passes the whole set as a
/// single `json_each` bind rather than one SQL placeholder per feed.
pub async fn subscribed_feed_ids(pool: &SqlitePool, did: &str) -> Result<Vec<i64>> {
    let ids: Vec<i64> = sqlx::query_scalar("SELECT feed_id FROM sub_ref WHERE did = ?1")
        .bind(did)
        .fetch_all(pool)
        .await
        .with_context(|| format!("subscribed_feed_ids failed for {did}"))?;
    Ok(ids)
}

/// [`subscribed_feed_ids`] from one source only: `did`'s private or public
/// `sub_ref` rows. The shrink check compares within a source (§3.6).
pub async fn subscribed_feed_ids_of(
    pool: &SqlitePool,
    did: &str,
    private: bool,
) -> Result<Vec<i64>> {
    sqlx::query_scalar("SELECT feed_id FROM sub_ref WHERE did = ?1 AND private = ?2")
        .bind(did)
        .bind(private)
        .fetch_all(pool)
        .await
        .with_context(|| format!("subscribed_feed_ids_of failed for {did}"))
}

/// The number of feeds a `did` currently subscribes to (its `sub_ref` rows).
/// Backs the per-DID subscription cap enforced at the add/import paths.
pub async fn count_subscriptions_for_did(pool: &SqlitePool, did: &str) -> Result<i64> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sub_ref WHERE did = ?1")
        .bind(did)
        .fetch_one(pool)
        .await
        .with_context(|| format!("count_subscriptions_for_did failed for {did}"))?;
    Ok(n)
}

/// The number of distinct feeds in the shared cache. Backs the global feeds
/// ceiling checked before a brand-new feed is inserted.
pub async fn count_feeds(pool: &SqlitePool) -> Result<i64> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM feeds")
        .fetch_one(pool)
        .await
        .context("count_feeds failed")?;
    Ok(n)
}

/// The **used** size of the SQLite database, in bytes, computed as
/// `(page_count - freelist_count) * page_size`. Backs the DB-size watermark that
/// disables new polling.
///
/// Subtracting the freelist is what keeps the watermark from latching the poller
/// off: `page_count` counts pages the file has *allocated*, including ones freed
/// by a `DELETE` but not yet returned to the OS (SQLite keeps them on a freelist
/// for reuse and never shrinks the file without a VACUUM). Counting only the
/// live pages means a retention prune (which frees pages, see [`reclaim`]) is
/// actually reflected here, so the watermark can drop back below its threshold
/// and polling resumes. Cheap (three `PRAGMA` reads); works for file + `:memory:`.
///
/// **The WAL counts too.** This is the number the DB-size watermark compares
/// against a VOLUME size, and in WAL mode the `-wal` sidecar sits on that same
/// volume — so leaving it out understated exactly the quantity the watermark
/// exists to bound. It is added back below, best-effort: a WAL that cannot be
/// stat'd contributes zero rather than failing the check, since a watermark that
/// errors is worse than one that is slightly optimistic.
pub async fn db_size_bytes(pool: &SqlitePool) -> Result<i64> {
    let page_count: i64 = sqlx::query_scalar("PRAGMA page_count")
        .fetch_one(pool)
        .await
        .context("PRAGMA page_count failed")?;
    let freelist_count: i64 = sqlx::query_scalar("PRAGMA freelist_count")
        .fetch_one(pool)
        .await
        .context("PRAGMA freelist_count failed")?;
    let page_size: i64 = sqlx::query_scalar("PRAGMA page_size")
        .fetch_one(pool)
        .await
        .context("PRAGMA page_size failed")?;
    let used_pages = page_count.saturating_sub(freelist_count).max(0);
    Ok(used_pages
        .saturating_mul(page_size)
        .saturating_add(wal_bytes(pool).await))
}

/// Bytes the write-ahead log currently occupies on the database's volume, or 0
/// when there is no WAL (`:memory:`, non-WAL journal modes) or it cannot be
/// stat'd. Best-effort by design — see [`db_size_bytes`].
async fn wal_bytes(pool: &SqlitePool) -> i64 {
    let Some(path) = main_db_path(pool).await else {
        return 0;
    };
    std::fs::metadata(format!("{path}-wal"))
        .map(|m| i64::try_from(m.len()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// The main database's file path, or `None` for `:memory:`.
async fn main_db_path(pool: &SqlitePool) -> Option<String> {
    sqlx::query_scalar("SELECT file FROM pragma_database_list WHERE name = 'main' AND file <> ''")
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
}

/// What one [`compact_bodies_batch`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CompactBatch {
    /// Rows with a plain body that the batch looked at.
    pub scanned: usize,
    /// Of those, rows it converted to a compressed-only body.
    pub converted: usize,
    /// The highest id it looked at: where the next batch starts.
    pub last_id: i64,
}

/// Convert up to `limit` rows with `id > after_id` that still have a plain
/// body to a compressed-only one (#336 step 2).
///
/// **Re-derived from the plain copy, every time**, never by keeping an
/// existing `content_z`: a row 0.5.0 touched after a rollback can carry a
/// stale compressed copy beside a current plain one, so the plain copy is the
/// only trustworthy source. Compression runs on the blocking pool; the write is
/// one short transaction.
///
/// **Guarded against a concurrent write**: each row is converted only if its
/// `content_html` is still the value read here. A poll that re-stored the row
/// meanwhile has already written it compressed-only, and wins.
///
/// **A plain body over `feed::MAX_CONTENT_HTML_BYTES` (2 MiB) stays plain.**
/// The reader decodes a compressed body only up to that bound, so converting
/// one would destroy text that is still on disk today (the reader shows it as
/// too large to render). Only rows stored before the ingest bound (#205) can
/// be that big; they are left as they are (found in review).
pub async fn compact_bodies_batch(
    pool: &SqlitePool,
    after_id: i64,
    limit: i64,
) -> Result<CompactBatch> {
    let plan = plan_compaction(pool, after_id, limit).await?;
    let Some(&(last_id, _, _)) = plan.last() else {
        return Ok(CompactBatch {
            last_id: after_id,
            ..Default::default()
        });
    };
    let scanned = plan.len();
    let converted = apply_compaction(pool, &plan).await?;
    Ok(CompactBatch {
        scanned,
        converted,
        last_id,
    })
}

/// One row the sweep will convert: its id, the plain body it read, and that
/// body compressed as the only copy.
type CompactionRow = (i64, String, Vec<u8>);

/// The read half of [`compact_bodies_batch`]: the rows, and their bodies
/// compressed on the blocking pool. Split from the write half so a test can
/// change a row in between, as a concurrent poll would.
async fn plan_compaction(
    pool: &SqlitePool,
    after_id: i64,
    limit: i64,
) -> Result<Vec<CompactionRow>> {
    let rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT id, content_html FROM entries \
         WHERE content_html IS NOT NULL AND id > ?1 \
           AND length(CAST(content_html AS BLOB)) <= ?3 \
         ORDER BY id LIMIT ?2",
    )
    .bind(after_id)
    .bind(limit)
    .bind(crate::feed::MAX_CONTENT_HTML_BYTES as i64)
    .fetch_all(pool)
    .await
    .context("listing plain bodies to compress")?;
    tokio::task::spawn_blocking(move || {
        rows.into_iter()
            .map(|(id, body)| {
                let z = crate::body_codec::encode_sole(&body);
                (id, body, z)
            })
            .collect::<Vec<_>>()
    })
    .await
    .context("compressing plain bodies")
}

/// The write half of [`compact_bodies_batch`]: one short transaction, each
/// row converted only if its plain copy is still the one planned from.
async fn apply_compaction(pool: &SqlitePool, plan: &[CompactionRow]) -> Result<usize> {
    let mut tx = pool
        .begin()
        .await
        .context("begin compact_bodies_batch tx")?;
    let mut converted = 0;
    for (id, body, z) in plan {
        let done = sqlx::query(
            "UPDATE entries SET content_z = ?1, content_html = NULL \
             WHERE id = ?2 AND content_html = ?3",
        )
        .bind(z)
        .bind(id)
        .bind(body)
        .execute(&mut *tx)
        .await
        .with_context(|| format!("compressing the body of entry {id}"))?;
        converted += done.rows_affected() as usize;
    }
    tx.commit()
        .await
        .context("commit compact_bodies_batch tx")?;
    Ok(converted)
}

/// Whether any row has a plain body the sweep would convert (#336 step 2):
/// the sweep's "is there work this boot" check. Within the size bound, as in
/// [`compact_bodies_batch`], so over-size plain rows (left plain on purpose)
/// don't make every boot look like it has work.
///
/// Reading `content_html IS NOT NULL` needs only each row's record header, not
/// the compressed bodies, so on a converted database this costs one pass over
/// the headers.
pub async fn compressible_plain_bodies_exist(pool: &SqlitePool) -> Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM entries \
         WHERE content_html IS NOT NULL AND length(CAST(content_html AS BLOB)) <= ?1)",
    )
    .bind(crate::feed::MAX_CONTENT_HTML_BYTES as i64)
    .fetch_one(pool)
    .await
    .context("checking for plain bodies to compress")
}

/// Clear compressed copies written beside a plain one whose plain copy is gone
/// (#336 step 2), among the next `limit` rows with `id > after_id`: what 0.5.0
/// leaves after a rollback when a publisher removes a body, since it clears
/// `content_html` and never touches `content_z`. Such a copy is never the body
/// (`Entry`'s `FromRow`), so this only drops dead bytes.
///
/// **Batched by id window**, like [`compact_bodies_batch`]: telling a beside-copy
/// from a sole copy reads the tag byte, and SQLite loads the whole value to do
/// that, so one statement over the table would read nearly every compressed
/// body under the write lock (found in review). The window is picked from the
/// rowid alone. `scanned` is the rows in the window, `converted` the copies
/// cleared.
pub async fn clear_beside_copies_batch(
    pool: &SqlitePool,
    after_id: i64,
    limit: i64,
) -> Result<CompactBatch> {
    let (scanned, last_id): (i64, Option<i64>) = sqlx::query_as(
        "SELECT COUNT(*), MAX(id) FROM \
         (SELECT id FROM entries WHERE id > ?1 ORDER BY id LIMIT ?2)",
    )
    .bind(after_id)
    .bind(limit)
    .fetch_one(pool)
    .await
    .context("picking the next window of rows")?;
    let Some(last_id) = last_id else {
        return Ok(CompactBatch {
            last_id: after_id,
            ..Default::default()
        });
    };
    let done = sqlx::query(
        "UPDATE entries SET content_z = NULL \
         WHERE id > ?1 AND id <= ?2 \
           AND content_html IS NULL AND content_z IS NOT NULL \
           AND substr(content_z, 1, 1) = ?3",
    )
    .bind(after_id)
    .bind(last_id)
    .bind(vec![crate::body_codec::TAG_DEFLATE])
    .execute(pool)
    .await
    .context("clearing compressed copies whose plain copy is gone")?;
    Ok(CompactBatch {
        scanned: scanned as usize,
        converted: done.rows_affected() as usize,
        last_id,
    })
}

/// How many rows still have a plain body (#336 step 2): the sweep's progress.
pub async fn plain_bodies_remaining(pool: &SqlitePool) -> Result<i64> {
    sqlx::query_scalar("SELECT COUNT(*) FROM entries WHERE content_html IS NOT NULL")
        .fetch_one(pool)
        .await
        .context("counting plain bodies")
}

/// The body of the entry with `guid`, read the way the single-entry reader
/// reads it (`SELECT e.*` through `Entry`). For tests, which must not read the
/// `content_html` column directly now that it is usually NULL (#336).
#[cfg(test)]
pub(crate) async fn stored_body(pool: &SqlitePool, guid: &str) -> Result<Option<String>> {
    Ok(
        sqlx::query_as::<_, Entry>("SELECT e.* FROM entries e WHERE e.guid = ?1")
            .bind(guid)
            .fetch_one(pool)
            .await?
            .content_html,
    )
}

/// Freelist pages returned to the OS per `incremental_vacuum` step. At a 4 KiB
/// page that is ~8 MiB per batch — a short lock hold, and few enough steps that
/// a large reclaim is tens of statements rather than thousands.
const RECLAIM_BATCH_PAGES: i64 = 2_000;

/// Backstop on the reclaim loop. `freelist_count == 0` and the no-progress check
/// are the real terminators; at [`RECLAIM_BATCH_PAGES`] this is 2M pages (~8 GiB),
/// far past anything a 1 GB volume holds.
const RECLAIM_MAX_BATCHES: usize = 1_000;

/// Reclaim freed pages so the database file (and its used-page accounting) can
/// actually shrink after a retention/prune sweep DELETEs rows.
///
/// Without this, a `DELETE` moves pages onto the freelist but never shrinks the
/// file — so once the DB-size watermark trips and retention deletes rows,
/// `page_count` stays put and [`db_size_bytes`] (well, its raw `page_count`
/// form) would never fall back below the watermark, latching the poller off
/// forever. Call this AFTER a prune. It uses incremental vacuum when the database
/// is in `auto_vacuum = INCREMENTAL` mode (cheap, no full rewrite), and otherwise
/// falls back to a full `VACUUM`.
pub async fn reclaim(pool: &SqlitePool) -> Result<()> {
    match auto_vacuum_mode(pool).await? {
        AutoVacuum::Incremental => {
            // **Bounded, like the deletes that precede it.**
            //
            // With no page argument this reclaims the ENTIRE freelist in one
            // transaction — handing straight back the write-lock hold that
            // batching the retention deletes had just won, immediately after the
            // sweep that created the freelist in the first place. Same shape as
            // `delete_in_batches`: a bounded unit of work, then an explicit
            // hand-off so a waiting writer actually gets in.
            // **Both early exits are LOUD.** Failing to reclaim is the failure
            // this function exists to prevent: `db_size_bytes` stays high,
            // `poll_due_once` keeps polling paused, and `/stats` says "paused"
            // with nothing anywhere saying reclaim gave up. Exiting silently
            // makes that indistinguishable from a sweep that had nothing to do.
            let mut drained = true;
            for batch in 0..RECLAIM_MAX_BATCHES {
                let before: i64 = sqlx::query_scalar("PRAGMA freelist_count")
                    .fetch_one(pool)
                    .await
                    .context("PRAGMA freelist_count failed")?;
                if before == 0 {
                    break;
                }
                // A PRAGMA argument cannot be a bind parameter, and this one is
                // a `const i64` declared in this file — nothing external reaches
                // it.
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "PRAGMA incremental_vacuum({RECLAIM_BATCH_PAGES})"
                )))
                .execute(pool)
                .await
                .context("PRAGMA incremental_vacuum failed")?;
                let after: i64 = sqlx::query_scalar("PRAGMA freelist_count")
                    .fetch_one(pool)
                    .await
                    .context("PRAGMA freelist_count failed")?;
                // No progress: either nothing more can be freed, or a
                // concurrent retention delete pushed `after` back up. Both leave
                // pages allocated, which is what an operator needs to know.
                //
                // This comment previously also claimed "a long-lived WAL read
                // snapshot pins freelist pages". MEASURED AND FALSE: with a
                // reader holding a snapshot taken BEFORE the delete, the
                // freelist still drained 2000 → 0 and `page_count` halved. A
                // reader blocks the CHECKPOINT, not the incremental vacuum — so
                // that case exits this loop through the SUCCESS path and is
                // reported below, not here.
                if after >= before {
                    tracing::warn!(
                        freelist_pages = after,
                        batches_run = batch + 1,
                        "reclaim stopped making progress with pages still on the \
                         freelist; the file will not shrink and the DB-size watermark \
                         may stay engaged until the next sweep"
                    );
                    drained = false;
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                // `after > 0` matters: the final batch can drain the freelist
                // completely, in which case the loop reaches here having
                // SUCCEEDED and would otherwise log "with pages still on the
                // freelist" for an empty one — and suppress the success line.
                // This is the same guard `delete_in_batches` carries, and the
                // same defect it already had; reproduced here verbatim by
                // copying the loop's shape without its condition.
                if batch + 1 == RECLAIM_MAX_BATCHES && after > 0 {
                    tracing::warn!(
                        batches_run = batch + 1,
                        freelist_pages = after,
                        "reclaim hit its batch backstop with pages still on the \
                         freelist; the rest waits for the next sweep"
                    );
                    drained = false;
                }
            }
            if drained {
                tracing::debug!("reclaim: freelist drained");
            }
        }
        // SQLite already returns freed pages at every commit in this mode.
        // Nothing to do, and a VACUUM would be pure cost.
        AutoVacuum::Full => {}
        // **Deliberately a no-op, where this used to run a full VACUUM.**
        //
        // Nothing ever set `auto_vacuum`, so NONE was the mode every database
        // actually ran in — which made the full-VACUUM branch the one that
        // always executed, daily and after every prune. A full VACUUM writes a
        // complete second copy of the database, so it needs free disk roughly
        // equal to the live file; that is precisely what is missing under the
        // disk pressure that triggers a retention sweep. `poll_due_once` already
        // carries a comment explaining this danger and removed VACUUM from the
        // poll path — while leaving it in the retention path that runs under the
        // same pressure.
        //
        // Skipping it does NOT latch the DB-size watermark, which is the failure
        // this branch was written to prevent: `db_size_bytes` subtracts the
        // freelist, so a DELETE lowers the measured size with no VACUUM at all.
        // What is lost is the FILE shrinking, and the fix for that is to get the
        // database into INCREMENTAL mode — see `migrate_to_incremental_vacuum`,
        // which is operator-invoked precisely because it needs the one operation
        // that is unsafe to attempt automatically.
        AutoVacuum::None => {
            tracing::warn!(
                "auto_vacuum=NONE: skipping reclaim. Freed pages stay allocated and \
                 the file will not shrink. Run `featherreader --migrate-auto-vacuum` \
                 once, while the volume has headroom, to move this database to \
                 INCREMENTAL mode."
            );
        }
    }

    // Truncate the WAL as well. It lives on the same volume and is counted by
    // `db_size_bytes`, so reclaiming database pages while leaving a WAL grown by
    // the sweep that just ran would give back part of the space and hold the
    // rest. Worth doing even in the NONE branch above, where it is the only
    // space this function can return at all.
    //
    // **A blocked checkpoint is the real way the file stays big, so it warns.**
    //
    // Measured: with a reader holding an open snapshot, `incremental_vacuum`
    // still drains the freelist and `page_count` halves — but the main file
    // stayed at 16.4 MB until the reader released and the checkpoint could
    // truncate it to 8.2 MB. So a reader does not stop the reclaim; it stops the
    // SHRINK. That is the operator-visible outcome (`db_size_bytes` counts the
    // WAL, and the watermark is compared against a volume), and it used to be
    // reported at `debug!` — below any realistic filter — while the loop above
    // warned loudly about a mechanism that does not actually occur.
    //
    // Not an error: the next sweep checkpoints again once the reader is gone.
    match checkpoint_wal(pool).await {
        Ok(true) => {}
        Ok(false) => tracing::warn!(
            "the WAL could not be truncated after reclaim (busy: a concurrent reader \
             OR writer held it); the freed pages are gone but the file has not \
             shrunk yet, and the DB-size watermark may stay engaged until the next \
             sweep"
        ),
        Err(err) => tracing::warn!(%err, "wal checkpoint after reclaim failed"),
    }
    Ok(())
}

/// Run a truncating WAL checkpoint. `Ok(false)` means SQLite declined because a
/// reader held the WAL.
///
/// **The busy case is a ROW, not an error.** `PRAGMA wal_checkpoint` returns
/// `(busy, log_frames, checkpointed_frames)` and sets `busy = 1` when it could
/// not run — measured: `(1, 3, 3)` with one open read transaction versus
/// `(0, 0, 0)` without. So `if let Err(..)` never fires on the case it was
/// written for, and a caller that depends on the WAL actually being truncated
/// (the migration's size report does) would silently get the untruncated one.
async fn checkpoint_wal<'e, E>(conn: E) -> Result<bool>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let row: (i64, i64, i64) = sqlx::query_as("PRAGMA wal_checkpoint(TRUNCATE)")
        .fetch_one(conn)
        .await
        .context("PRAGMA wal_checkpoint(TRUNCATE) failed")?;
    Ok(row.0 == 0)
}

/// A database's `auto_vacuum` mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoVacuum {
    /// 0 — freed pages stay on the freelist; only a full `VACUUM` returns them.
    None,
    /// 1 — SQLite returns freed pages at every commit.
    Full,
    /// 2 — freed pages are returned on demand by `PRAGMA incremental_vacuum`.
    Incremental,
}

/// Read the database's `auto_vacuum` mode.
pub async fn auto_vacuum_mode(pool: &SqlitePool) -> Result<AutoVacuum> {
    let mode: i64 = sqlx::query_scalar("PRAGMA auto_vacuum")
        .fetch_one(pool)
        .await
        .context("PRAGMA auto_vacuum failed")?;
    Ok(match mode {
        1 => AutoVacuum::Full,
        2 => AutoVacuum::Incremental,
        _ => AutoVacuum::None,
    })
}

/// What [`migrate_to_incremental_vacuum`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VacuumMigration {
    /// Already in a mode that reclaims; nothing was run.
    NotNeeded(AutoVacuum),
    /// Refused: not enough free space on the volume to hold the rebuilt file.
    ///
    /// `file_bytes` is the on-disk size, reported alongside the live-page figure
    /// the requirement is computed from, because on exactly this population
    /// (`NONE` mode, large freelist) the two differ a lot and only one of them
    /// matches what `ls -l` says.
    RefusedNoHeadroom {
        needed: u64,
        available: u64,
        file_bytes: Option<u64>,
    },
    /// Ran the pragma + full VACUUM; the database is now INCREMENTAL.
    Migrated {
        bytes_before: i64,
        bytes_after: i64,
        file_before: Option<u64>,
        file_after: Option<u64>,
    },
}

/// Move a populated database from `auto_vacuum = NONE` to `INCREMENTAL`.
///
/// **Why this cannot happen at boot.** SQLite ignores `PRAGMA auto_vacuum` on a
/// database that already has tables unless it is followed by a full `VACUUM`,
/// which rebuilds the file. So the migration off the dangerous mode requires the
/// exact operation that is dangerous — a genuine chicken-and-egg, and the reason
/// this is an explicit operator step run when the volume has headroom rather
/// than something attempted lazily on a machine that is already under pressure.
///
/// Doing it automatically would also reintroduce the failure shape T2.1 just
/// removed: a boot-time VACUUM that cannot complete on a full volume, on a
/// supervisor that restarts the machine whenever a child exits, is a crash loop.
///
/// `available_bytes` is the caller's measurement of free space on the database's
/// volume (`None` where the platform cannot report it). The check is a refusal,
/// not a warning: starting a VACUUM that cannot finish wastes I/O on a box that
/// has none to spare. `VACUUM` itself is atomic — an interrupted one leaves the
/// original database intact — so the risk being managed here is wasted work and
/// a long write-lock hold, not corruption.
pub async fn migrate_to_incremental_vacuum(
    pool: &SqlitePool,
    available_bytes: Option<u64>,
) -> Result<VacuumMigration> {
    let mode = auto_vacuum_mode(pool).await?;
    if mode != AutoVacuum::None {
        return Ok(VacuumMigration::NotNeeded(mode));
    }

    // **The on-disk file, not the live-page count.** `db_size_bytes` subtracts
    // the freelist, and the population this migration exists for is precisely
    // `auto_vacuum = NONE` with a large freelist — so the live size can be far
    // smaller than the file, and an operator comparing the refusal message to
    // `ls -l` would not trust either number. The rebuild is sized by the LIVE
    // pages (that is what gets copied), but the report shows both.
    let bytes_before = db_size_bytes(pool).await?;
    let file_before = main_db_file_bytes(pool).await;
    // Resolved BEFORE a connection is acquired below. Asking the pool for
    // anything while holding one of its connections deadlocks a saturated pool —
    // and a single-connection pool is always saturated. The first version of the
    // temp-directory block did exactly that, and because `main_db_path` swallows
    // errors into `None` it did not even fail loudly: it stalled for the full
    // acquire timeout and then silently skipped setting the directory, which is
    // the one thing it exists to do.
    let temp_dir = main_db_path(pool).await.and_then(|p| {
        std::path::Path::new(&p)
            .parent()
            .map(std::path::Path::to_path_buf)
    });
    let needed = (bytes_before.max(0) as u64).saturating_mul(2);
    if let Some(available) = available_bytes {
        if available < needed {
            return Ok(VacuumMigration::RefusedNoHeadroom {
                needed,
                available,
                file_bytes: file_before,
            });
        }
    }

    // **One connection for both statements.**
    //
    // `PRAGMA auto_vacuum` on a populated database is connection-scoped INTENT
    // that only takes effect when the SAME connection runs the VACUUM. Issued
    // against the pool they can land on different connections, and the rebuild
    // then happens in NONE mode — caught by the `ensure!` below, so loud rather
    // than silent, but the operator has paid a whole-file rewrite for nothing on
    // a box chosen for being short of disk.
    let mut conn = pool
        .acquire()
        .await
        .context("acquiring a connection for the auto_vacuum migration")?;

    // **Put the temp copy on the DATABASE's volume.**
    //
    // A VACUUM rebuilds through a temporary database, and the headroom check
    // above measures the data volume. `temp_store = FILE` alone only chooses
    // file-over-memory; it does NOT choose which filesystem, so the temp copy
    // resolved via `SQLITE_TMPDIR`/`TMPDIR`/`/var/tmp`/`/tmp` — the container
    // rootfs. The check could pass on `/data` and the VACUUM still hit
    // `SQLITE_FULL`, or fill the rootfs out from under Caddy.
    //
    // `temp_store_directory` is the pragma that actually decides — measured:
    // setting it alone moves the file, setting `temp_store = FILE` alone does
    // not. It is deprecated but fully functional in the bundled SQLite (3.51.3,
    // built without `SQLITE_OMIT_DEPRECATED`), and there is no non-deprecated
    // equivalent reachable from a connection.
    //
    // `temp_store = FILE` is kept as belt-and-braces rather than because it is
    // needed: this build's compile-time default is already FILE, but a build
    // defaulting to MEMORY would silently ignore the directory entirely.
    //
    // Note it sets the PROCESS-GLOBAL `sqlite3_temp_directory`, not connection
    // state — visible on other connections and other pools. Harmless because
    // this function is only reachable from the one-shot `--migrate-auto-vacuum`
    // CLI path, which does nothing else.
    sqlx::query("PRAGMA temp_store = FILE")
        .execute(&mut *conn)
        .await
        .context("PRAGMA temp_store = FILE failed")?;
    if let Some(dir) = temp_dir.clone() {
        // The path comes from SQLite's own `database_list`, not from a caller.
        let quoted = dir.display().to_string().replace('\'', "''");
        if let Err(err) = sqlx::query(sqlx::AssertSqlSafe(format!(
            "PRAGMA temp_store_directory = '{quoted}'"
        )))
        .execute(&mut *conn)
        .await
        {
            // Not fatal: the VACUUM can still succeed if the default temp
            // location happens to have room. But the headroom check is then
            // measuring the wrong filesystem, so say so.
            tracing::warn!(
                %err, dir = %dir.display(),
                "could not point SQLite's temp storage at the database volume; the \
                 headroom check may not cover where the VACUUM actually writes"
            );
        }
    }

    // Order matters: the pragma records the INTENT, and the VACUUM is what
    // actually rewrites the file in the new mode. Reversed, the VACUUM would
    // rebuild in NONE mode and the pragma would then be ignored again.
    sqlx::query("PRAGMA auto_vacuum = INCREMENTAL")
        .execute(&mut *conn)
        .await
        .context("PRAGMA auto_vacuum = INCREMENTAL failed")?;
    sqlx::query("VACUUM")
        .execute(&mut *conn)
        .await
        .context("VACUUM failed during the auto_vacuum migration")?;

    // Fold the WAL back in BEFORE measuring. A VACUUM in WAL mode writes the
    // entire rebuilt database through the WAL, which keeps that high-water size
    // until a truncating checkpoint — and `db_size_bytes` now counts the WAL. So
    // the one number this command reports read as "the migration doubled my
    // database", which is the opposite of what it did.
    match checkpoint_wal(&mut *conn).await {
        Ok(true) => {}
        // Reported, because the size this function returns is computed straight
        // after and would otherwise read as "the migration doubled my database"
        // with nothing saying why.
        Ok(false) => tracing::warn!(
            "the WAL could not be truncated (a concurrent reader OR writer held it), \
             so the reported size below includes it"
        ),
        Err(err) => tracing::warn!(%err, "post-migration wal checkpoint failed"),
    }

    // Verified on the HELD connection, then released before anything that goes
    // back to the pool. The test pool is single-connection, and so is a
    // production pool that happens to be saturated — reaching for a second one
    // while still holding the first is a deadlock waiting for a busy moment.
    let after_raw: i64 = sqlx::query_scalar("PRAGMA auto_vacuum")
        .fetch_one(&mut *conn)
        .await
        .context("PRAGMA auto_vacuum failed after the migration")?;
    drop(conn);
    let after = match after_raw {
        1 => AutoVacuum::Full,
        2 => AutoVacuum::Incremental,
        _ => AutoVacuum::None,
    };
    anyhow::ensure!(
        after == AutoVacuum::Incremental,
        "the auto_vacuum migration ran but the database is still in {after:?} mode"
    );
    Ok(VacuumMigration::Migrated {
        bytes_before,
        bytes_after: db_size_bytes(pool).await?,
        file_before,
        file_after: main_db_file_bytes(pool).await,
    })
}

/// Size of the main database FILE on disk, or `None` for `:memory:` / an
/// unstattable path. Distinct from [`db_size_bytes`], which reports live pages.
async fn main_db_file_bytes(pool: &SqlitePool) -> Option<u64> {
    let path = main_db_path(pool).await?;
    std::fs::metadata(path).ok().map(|m| m.len())
}

/// Insert a batch of entries for `feed_id`, deduping on `(feed_id, guid)`, then
/// trim the feed to at most [`crate::config`]-configured `max_entries_per_feed`
/// rows (newest by published date) so one firehose feed can't fill the disk.
///
/// On a GUID collision the existing entry is updated in place (title/url/body
/// may have changed on re-fetch) rather than duplicated. Runs in one
/// transaction. Returns the number of rows processed.
///
/// `max_entries_per_feed <= 0` disables the per-feed trim.
pub async fn insert_entries(
    pool: &SqlitePool,
    feed_id: i64,
    entries: &[NewEntry],
    max_entries_per_feed: i64,
) -> Result<u64> {
    // Compressed BEFORE the transaction, so the write lock is never held while
    // deflating, and on the blocking pool, so an async worker isn't either
    // (#336; the second found in review): a body may be 2 MiB, and every poll
    // re-stores every body. One per entry, in the order the loop below binds
    // them. ~70 µs for a typical body.
    //
    // **The only copy, from 0.5.2** (#336 step 2): tagged as such, with no
    // plain `content_html` beside it. 0.5.1 reads these; 0.5.0 does not, so
    // 0.5.1 is the release to roll back to.
    let bodies: Vec<Option<String>> = entries.iter().map(|e| e.content_html.clone()).collect();
    let mut packed = tokio::task::spawn_blocking(move || {
        bodies
            .iter()
            .map(|b| b.as_deref().map(crate::body_codec::encode_sole))
            .collect::<Vec<_>>()
    })
    .await
    .context("compressing entry bodies")?
    .into_iter();
    let mut tx = pool.begin().await.context("begin insert_entries tx")?;
    let mut count: u64 = 0;
    // `entries` is ONE fetch of the feed (#287 review). Two id-less items that
    // share a link in the same fetch are different items (a status feed whose
    // every item links the homepage), so that link names neither: flag them `2`
    // and a readState record leaves them out. A title edit is different — the
    // old and new rows share a link across fetches, never within one — and
    // stays `1`, named by its link. Re-evaluated on every poll.
    // Counted as DISTINCT guids per link: a feed that repeats one id-less
    // entry (same link and title, so the same guid) is still one item, and
    // its link still names it (#287 review 5).
    let mut synthesized_links: std::collections::HashMap<&str, std::collections::HashSet<&str>> =
        std::collections::HashMap::new();
    for e in entries.iter().filter(|e| e.guid_synthesized) {
        if let Some(url) = e.url.as_deref() {
            synthesized_links
                .entry(url)
                .or_default()
                .insert(e.guid.as_str());
        }
    }
    for e in entries {
        let fetched_at = e.fetched_at.clone().unwrap_or_else(now_rfc3339);
        let flag: i64 = match (e.guid_synthesized, e.url.as_deref()) {
            (false, _) => 0,
            (true, Some(url)) if synthesized_links.get(url).is_some_and(|g| g.len() > 1) => 2,
            (true, _) => 1,
        };
        let res = sqlx::query(
            r#"
            INSERT INTO entries
                (feed_id, guid, url, title, author, published, content_html, fetched_at,
                 guid_synthesized, content_z)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?10, ?11)
            ON CONFLICT (feed_id, guid) DO UPDATE SET
                url          = excluded.url,
                title        = excluded.title,
                author       = excluded.author,
                published    = excluded.published,
                content_html = CASE WHEN ?9 THEN entries.content_html
                                    ELSE excluded.content_html END,
                -- Kept or replaced WITH content_html, never apart: the two are
                -- one body in two forms (#336).
                content_z    = CASE WHEN ?9 THEN entries.content_z
                                    ELSE excluded.content_z END,
                -- Refreshed on every poll: this is the back-fill for rows that
                -- predate the column (#287).
                guid_synthesized = excluded.guid_synthesized
            "#,
        )
        .bind(feed_id)
        .bind(&e.guid)
        .bind(&e.url)
        .bind(&e.title)
        .bind(&e.author)
        .bind(&e.published)
        // No plain copy: the body is `content_z` alone (?11).
        .bind(None::<String>)
        .bind(&fetched_at)
        .bind(e.keep_stored_content)
        .bind(flag)
        .bind(packed.next().flatten())
        .execute(&mut *tx)
        .await
        .with_context(|| format!("insert entry {} failed", e.guid))?;
        count += res.rows_affected();
    }

    // Entries-per-feed cap: keep only the newest `max_entries_per_feed` rows for
    // this feed, deleting the overflow in the same transaction. "Newest" is
    // COALESCE(published, fetched_at) so an UNDATED entry (NULL published) sorts
    // by when we fetched it (NOT NULL) rather than always sorting LAST and being
    // evicted first — otherwise a feed of undated items would trim its freshest
    // rows. This bounds a single firehose/misbehaving feed's storage footprint
    // independent of the global retention sweep. `<= 0` disables it.
    //
    // The bound is `2 * max_entries_per_feed`, not `max_entries_per_feed`: the
    // newest N by date, plus up to N starred. See the sparing subquery below.
    if max_entries_per_feed > 0 {
        sqlx::query(
            r#"
            DELETE FROM entries
            WHERE feed_id = ?1
              AND id NOT IN (
                  SELECT id FROM entries
                  WHERE feed_id = ?1
                  ORDER BY COALESCE(published, fetched_at) DESC, id DESC
                  LIMIT ?2
              )
              -- Starred entries survive the per-feed trim, exactly as they
              -- survive the retention sweep. This predicate was added to the
              -- sweep and NOT here, which left the documented guarantee
              -- ("starred entries are never evicted") false — and made this
              -- path, which runs on every poll of every feed rather than daily,
              -- the main producer of the very "starred but not cached" case the
              -- saved-record rendering exists to paper over.
              --
              -- The sparing is BOUNDED and SCOPED, and both matter:
              --
              -- Bounded, because the first version spared every starred row
              -- without limit, which did not weaken the cap so much as remove
              -- it — measured at cap=5 with 50 starred rows, 55 survived, 11x
              -- the cap. That is the same unbounded-sparing mistake the
              -- retention hard ceiling was added to fix, reintroduced in the
              -- other sweep. Worst case is now cap + cap.
              --
              -- Scoped, because `SELECT entry_id FROM entry_state WHERE
              -- starred = 1` reads EVERY starred row on the instance, for every
              -- poll of every feed — cost scaling with total users rather than
              -- with the feed being trimmed.
              AND id NOT IN (
                  SELECT e2.id FROM entries e2
                  WHERE e2.feed_id = ?1
                    AND EXISTS (
                        SELECT 1 FROM entry_state s
                        WHERE s.entry_id = e2.id AND s.starred = 1
                    )
                  ORDER BY COALESCE(e2.published, e2.fetched_at) DESC, e2.id DESC
                  LIMIT ?2
              )
            "#,
        )
        .bind(feed_id)
        .bind(max_entries_per_feed)
        .execute(&mut *tx)
        .await
        .with_context(|| format!("trimming feed {feed_id} to {max_entries_per_feed} entries"))?;
    }

    // Per-feed trim above may have DELETEd entries; their ids can linger in the
    // read_cursor exception sets (read_ids/unread_ids have no FK to entries), so
    // scrub the orphaned ids out of THIS feed's cursors in the same transaction.
    // Bounds id-set growth and keeps the flushed PDS record from referencing
    // entries that no longer exist. Scoped to the one feed for cheapness.
    if max_entries_per_feed > 0 {
        prune_orphan_cursor_ids_tx(&mut tx, Some(feed_id)).await?;
    }

    // The feed's starting backlog, once (see `feeds.first_fetched_at`): the
    // latest fetch time in its first non-empty batch, so the whole batch is in
    // it. A batch that inserted nothing leaves it unset for the next one.
    sqlx::query(
        "UPDATE feeds SET first_fetched_at = \
             (SELECT MAX(fetched_at) FROM entries WHERE feed_id = ?1) \
         WHERE id = ?1 AND first_fetched_at IS NULL",
    )
    .bind(feed_id)
    .execute(&mut *tx)
    .await
    .with_context(|| format!("recording feed {feed_id}'s first fetch"))?;

    tx.commit().await.context("commit insert_entries tx")?;
    Ok(count)
}

/// Make a feed due for polling on the next tick.
///
/// Used when a saved article is missing from the cache: if the reader still
/// subscribes to the feed, the poller may be able to bring the article back on
/// its own. Clearing `next_poll` is the whole mechanism — `due_feeds` treats
/// NULL as due — so this adds no synthetic rows and no special-case fetch path.
///
/// **Rate-limited by `not_polled_since`**, and that is not a nicety.
///
/// `due_feeds` treats a NULL `next_poll` as due immediately, so clearing it
/// unconditionally from a page handler meant every reload of the starred view
/// made those feeds due again — bypassing the poll interval entirely. That is
/// outbound amplification against third-party feed origins, and it lets one
/// reader's feeds monopolise a poll budget that is shared and already the
/// binding constraint on how many readers an instance can serve.
///
/// A feed polled within the window is left alone: if the article was not in the
/// feed a minute ago, another fetch now will not find it either. The nudge is
/// therefore worth at most one extra poll per feed per interval, which is the
/// cadence the poller already targets.
///
/// A no-op if the URL is not a known feed.
pub async fn mark_feed_due(
    pool: &SqlitePool,
    feed_url: &str,
    not_polled_since: &str,
) -> Result<()> {
    sqlx::query(
        "UPDATE feeds SET next_poll = NULL \
         WHERE url = ?1 AND (last_polled IS NULL OR last_polled < ?2)",
    )
    .bind(feed_url)
    .bind(not_polled_since)
    .execute(pool)
    .await
    .context("marking a feed due")?;
    Ok(())
}

/// Delete entries whose age exceeds the retention window — the shared cache's
/// **rolling window** — except those a reader has starred or not yet read. "Age" is `COALESCE(published, fetched_at)` so an UNDATED
/// entry falls back to when it was fetched (never NULL) rather than being treated
/// as infinitely old. `entry_state` cascades via its `ON DELETE CASCADE` FK.
///
/// After the delete, orphaned entry ids are scrubbed out of every affected feed's
/// `read_cursor` exception sets (which have no FK to `entries`) so the id-sets do
/// not grow without bound and the flushed PDS record never references a vanished
/// entry. The caller (the retention sweep) should follow a non-zero return with
/// [`reclaim`] so freed pages return to the OS.
///
/// The two knobs are **independent**. `days == 0` disables the rolling window and
/// nothing else; `hard_days == 0` disables the ceiling and nothing else. Only
/// when both are off is this a no-op. Returns the number of entry rows deleted.
pub async fn prune_old_entries(
    pool: &SqlitePool,
    days: i64,
    hard_days: i64,
    publication_days: i64,
) -> Result<u64> {
    let now = crate::time::now();
    // **A window too large to be a date disables that pass; it must not panic.**
    //
    // `chrono::Duration::days` and `DateTime - TimeDelta` both panic out of
    // range, and every knob here parses from a `u32` with no upper bound — so
    // `FEATHERREADER_RETENTION_DAYS=1000000000` (a plausible unit slip: seconds or
    // milliseconds typed into a days field) panicked this function. Measured:
    // anything past roughly 96 million days overflows, and `u32::MAX` does.
    //
    // The consequence was not a crash an operator would notice. This runs in a
    // spawned task, so tokio catches the panic and the retention sweeper simply
    // stops for the life of the process — silently, permanently, and taking the
    // release valve for `db_size_watermark_bytes` with it, which is the one thing
    // that stops polling for every reader.
    //
    // Disabled-not-panicking is also the answer `standard_site::ingest_floor`
    // already gives for the same input, and the two are supposed to mirror each
    // other — `Config::retention_for` exists to keep them agreeing. An
    // unrepresentable window meant "store everything" there and "panic" here.
    let at = |d: i64, knob: &str| -> Option<String> {
        let cutoff = crate::time::try_days(d).and_then(|w| now.checked_sub(w).ok());
        if cutoff.is_none() {
            tracing::warn!(
                days = d,
                knob,
                "retention window is too large to express as a date; treating it as \
                 disabled for this sweep rather than failing the sweeper"
            );
        }
        cutoff.map(|t| t.rfc3339_secs())
    };

    let cutoff = (days > 0).then(|| at(days, "retention_days")).flatten();
    // **The third window, for the kinds age does not bound.** See
    // [`AGED_KINDS_SQL`] and `FeedKind::AGED`: a publication's entries are
    // bounded by COUNT (the per-feed trim), because a 14-day window stored zero
    // rows from every real publication measured. This is the backstop that keeps
    // "not aged out" from meaning "immortal" — the per-feed trim only runs when a
    // poll stores something, so rows belonging to a feed nobody polls any more
    // have nothing else to reap them.
    let publication_cutoff = (publication_days > 0)
        .then(|| at(publication_days, "publication_retention_days"))
        .flatten();
    // The ceiling only means anything if it is STRICTLY OLDER than the window.
    // At `0 < hard_days <= days` the two cutoffs coincide, and since the hard
    // delete spares nothing, it would delete exactly the rows the soft delete
    // exists to spare — turning the whole starred/unread exception into a no-op.
    // With no window at all (`days <= 0`) there is nothing to be inside of, so a
    // positive ceiling stands on its own.
    //
    // This used to be `hard_days.max(days)`, which clamps the wrong way: it made
    // `0` — the value an operator reaches for to turn a ceiling OFF, and the
    // documented "disabled" value for `RETENTION_DAYS` one line above it in the
    // same table — the single most destructive setting available, silently
    // purging starred and unread entries at the soft window. Measured: with
    // `days=14`, `hard=0` deleted a 30-day starred entry and a 30-day unread one.
    //
    // `<= 0` now means disabled, consistently with `days`. A contradictory
    // positive value is refused rather than reinterpreted downward.
    //
    // The ceiling is deliberately NOT gated on the window being enabled. It used
    // to be — this function returned on `days <= 0` before the ceiling was even
    // computed — which made `RETENTION_DAYS=0` mean "no window AND no ceiling":
    // the one configuration with no bound on the shared cache whatsoever. That
    // became load-bearing when the per-feed trim started sparing starred entries.
    // Before, the trim was a backstop for them; now nothing was. "I don't want a
    // rolling window" and "I don't want any ceiling at all" are different
    // statements, and are now configured separately.
    let hard_cutoff = if hard_days > 0 && (days <= 0 || hard_days > days) {
        at(hard_days, "retention_hard_days")
    } else {
        if hard_days > 0 {
            tracing::warn!(
                hard_days,
                days,
                "retention hard ceiling is not older than the retention window; \
                 ignoring it — set it above the window or to 0 to disable"
            );
        }
        None
    };

    if cutoff.is_none() && hard_cutoff.is_none() && publication_cutoff.is_none() {
        return Ok(0);
    }

    // **The hard ceiling — the bound that sparing would otherwise remove.**
    //
    // Sparing `read = 0` is not a small exception: "mark unread" is a one-click
    // UI control, and `entries` is SHARED across every reader on the instance.
    // Without a ceiling, one person can pin unbounded rows, and the pins are
    // permanent.
    //
    // That matters beyond disk. `poll_due_once` stops ALL polling once the
    // database crosses `db_size_watermark_bytes`, and the retention DELETE is
    // the documented release valve. Pinned rows can hold the valve shut
    // forever, so the failure mode is: one reader pins enough content, the DB
    // latches above the watermark, and polling stops for EVERY reader with no
    // self-healing path. The window used to be an unconditional bound; sparing
    // removed it, and this restores it.
    //
    // Starred entries go too at this age, and that is now safe: a saved record
    // whose entry is gone renders from the PDS record as a link card, so the
    // reader keeps the article's identity even when the cache does not keep its
    // text.
    let hard_deleted = match &hard_cutoff {
        Some(cutoff) => {
            delete_in_batches(
                pool,
                // Scoped to the kinds the window applies to. A publication's
                // entries answer to `publication_cutoff` below instead, which is
                // generous where this is tight — an archive read is not a cache
                // of the last few days.
                &format!(
                    "SELECT id FROM entries WHERE COALESCE(published, fetched_at) < ?1 \
                     AND feed_id IN (SELECT id FROM feeds WHERE kind IN ({AGED_KINDS_SQL}))"
                ),
                cutoff,
                "hard ceiling",
            )
            .await?
        }
        None => 0,
    };
    // **Entries a reader has DELIBERATELY marked are kept, whatever their age.**
    //
    // Precisely: an entry is spared when some DID has an `entry_state` row for
    // it with `starred = 1` or `read = 0`. An entry nobody has ever touched has
    // no `entry_state` row at all and is NOT spared, even though every read path
    // treats "no row" as unread.
    //
    // That asymmetry is deliberate and load-bearing. Sparing every never-touched
    // entry would spare essentially the whole table — almost no entry is ever
    // interacted with — which would make the window a no-op and leave the hard
    // ceiling as the only bound. The window is for evicting cache nobody claimed;
    // the exception is for the things a reader acted on.
    //
    // This comment used to read "starred and unread entries are kept", which is
    // the reading that would motivate exactly that change.
    //
    // The window is a cache eviction policy, not a data-retention policy. The
    // PDS is the source of truth for what a reader CHOSE — subscriptions,
    // folders, stars, read-state — but the entry CONTENT was never there. It
    // exists here and at the origin feed, and a feed typically serves only its
    // last few dozen items, so a pruned article is usually unrecoverable.
    //
    // Deleting indiscriminately therefore lost two things a reader would notice:
    // a starred article vanished from the starred view entirely (the view joins
    // `entries`, and `entry_state` cascades on the delete, so the star went with
    // it), and anything still unread disappeared before it was ever read. Both
    // are the opposite of a cache.
    //
    // This is what the documentation has always described; the query did not
    // implement it.
    let soft_deleted = match &cutoff {
        Some(cutoff) => {
            delete_in_batches(
                pool,
                // **`NOT EXISTS`, not `id NOT IN (…)`.**
                //
                // The list form materialises the ENTIRE pinned set on every
                // batch, and that set scales with total users rather than with
                // the feed being swept; this probes `idx_entry_state_entry_id`
                // per candidate row instead. Measured on 1M entries with 600k
                // `entry_state` rows of which 10% are pinned: **64.8 s as a list,
                // 43.6 s as a correlated exists — 1.49x, for no disk and no write
                // amplification.**
                //
                // **An earlier version of this comment claimed 2.4x, and that a
                // partial index on the pinned predicate "changed the time by
                // nothing at all". Both were artifacts of a bad fixture.** It
                // made every `entry_state` row match `starred = 1 OR read = 0` —
                // no "read and not starred" rows at all, which is the commonest
                // state a reader leaves behind. That inflated the list form's
                // cost (the materialised set was the whole table) and made a
                // PARTIAL index on that predicate cover 100% of rows, so it could
                // not be selective and duly did nothing.
                //
                // On a realistic distribution the review's proposed index is NOT
                // useless: it takes the list form from 64.8 s to 44.0 s, most of
                // the way to the rewrite. The rewrite is still the better change
                // because it costs no disk and no insert throughput — but it wins
                // by less than claimed, against an alternative that was dismissed
                // on a measurement of the wrong thing.
                //
                // Indexes are still declined, now on honest numbers: the pinned
                // index buys 12% (43.6 → 38.5 s) for 6.9 MiB, the age index 22%
                // (→ 33.9 s) for 27.9 MiB, both with write amplification on a
                // poller that inserts constantly, against a daily sweep that is
                // already batched and interruptible. See
                // `store::tests::r6_measure_retention_sweep`.
                //
                // Also strictly safer. `NOT IN` against a subquery containing a
                // NULL evaluates to NULL for every row, which would silently
                // delete nothing. `entry_state.entry_id` is `NOT NULL` today, so
                // the two are equivalent — but the equivalence depends on a
                // column constraint somewhere else, and `NOT EXISTS` does not.
                // `sparing_honours_every_did_not_just_one` pins the multi-DID
                // case, which is the only one where the forms could diverge.
                &format!(
                    "SELECT e.id FROM entries e \
                     WHERE COALESCE(e.published, e.fetched_at) < ?1 \
                       AND e.feed_id IN \
                           (SELECT id FROM feeds WHERE kind IN ({AGED_KINDS_SQL})) \
                       AND NOT EXISTS ( \
                           SELECT 1 FROM entry_state s \
                           WHERE s.entry_id = e.id \
                             AND (s.starred = 1 OR s.read = 0) \
                       )"
                ),
                cutoff,
                "window",
            )
            .await?
        }
        None => 0,
    };
    // **The archive ceiling, for every kind the window does not cover.**
    //
    // `kind NOT IN` rather than `kind = 'publication'` deliberately: a kind added
    // later and left out of `FeedKind::AGED` inherits a bound here rather than
    // inheriting immortality. Spares nothing, for the reason the hard ceiling
    // spares nothing — a saved record whose entry is gone still renders from the
    // PDS record as a link card, so the reader keeps the article's identity.
    let publication_deleted = match &publication_cutoff {
        Some(cutoff) => {
            delete_in_batches(
                pool,
                &format!(
                    "SELECT id FROM entries WHERE COALESCE(published, fetched_at) < ?1 \
                     AND feed_id IN (SELECT id FROM feeds WHERE kind NOT IN ({AGED_KINDS_SQL}))"
                ),
                cutoff,
                "archive ceiling",
            )
            .await?
        }
        None => 0,
    };
    let deleted = soft_deleted + hard_deleted + publication_deleted;

    // Only touch cursors when rows actually went away — and OUTSIDE the deletes.
    //
    // This used to run inside the one transaction that wrapped both deletes,
    // which made the whole sweep a single write-lock hold: load every
    // `read_cursor` row, then issue a fresh per-cursor `SELECT … JOIN … WHERE
    // f.url = ?` returning up to `max_entries_per_feed` ids, all before the
    // commit. SQLite is single-writer and `busy_timeout` is 5 s, so for that
    // whole span every mark-read, every login write and every cursor flush
    // failed.
    //
    // Correctness survives the move because the scrub is idempotent — it
    // computes each cursor's surviving ids from what is in `entries` NOW, and
    // rewrites only cursors that actually change. If the process dies between
    // the deletes and the scrub, the next sweep finishes the job, and in the
    // meantime a stale id in an exception set is inert: the flusher sends it,
    // and it names an entry nobody can reach.
    if deleted > 0 {
        if let Err(err) = prune_orphan_cursor_ids(pool, None).await {
            // The deletes already committed and are the point of this call.
            // A failed scrub leaves stale ids to be cleaned up next sweep.
            tracing::warn!(%err, "retention sweep: cursor id scrub failed after the deletes");
        }
    }

    Ok(deleted)
}

/// Rows deleted per statement by [`delete_in_batches`].
///
/// Small enough that one batch — including its `entry_state` FK cascade — is a
/// short lock hold, large enough that a big sweep is tens of statements rather
/// than thousands.
const PRUNE_BATCH: i64 = 1_000;

/// Backstop against a delete loop that never drains. `rows_affected == 0` is the
/// real terminator; this only bounds the damage if a future predicate change
/// makes that untrue. At [`PRUNE_BATCH`] this is 10M rows, far past anything a
/// 1 GB volume holds.
const PRUNE_MAX_BATCHES: usize = 10_000;

/// How long [`delete_in_batches`] stands down between batches, so a writer
/// waiting on the SQLite write lock actually gets it rather than losing the race
/// to the loop's next statement.
///
/// Named because it is the one thing that makes batching a fix rather than
/// bookkeeping, and because `a_writer_gets_through_while_the_sweep_runs` derives
/// its "was this sweep long enough to measure" floor from it. A sweep that is
/// genuinely batched cannot finish faster than one hand-off per batch; that is a
/// structural lower bound, not a number calibrated against a particular machine.
const PRUNE_BATCH_HANDOFF: std::time::Duration = std::time::Duration::from_millis(10);

/// Delete every entry matched by `select_ids` (a `SELECT id FROM entries …`
/// bound to one `?1` cutoff), in bounded batches, **one implicit transaction per
/// batch**.
///
/// The retention sweep used to be a single `DELETE` inside one explicit
/// transaction. On a populated instance that is one unbroken write-lock hold
/// covering tens of thousands of row deletes plus their `entry_state` cascades —
/// measured at ~10 minutes before `idx_entry_state_entry_id` existed, and still
/// a single indivisible span after it. Everything else that writes (mark-read,
/// login, cursor flush) has a 5 s `busy_timeout` and simply fails for the
/// duration.
///
/// Batching does not make the total work smaller; it makes it INTERRUPTIBLE. A
/// writer waiting on the lock gets in between batches instead of timing out, and
/// the short sleep below guarantees that window actually exists rather than
/// leaving it to chance against a tight loop.
///
/// A partial sweep is safe: each batch commits on its own, and the predicate is
/// a fixed cutoff, so a crash mid-sweep leaves fewer rows deleted and the next
/// run finishes the job.
async fn delete_in_batches(
    pool: &SqlitePool,
    select_ids: &str,
    cutoff: &str,
    label: &str,
) -> Result<u64> {
    let sql = format!("DELETE FROM entries WHERE id IN ({select_ids} LIMIT {PRUNE_BATCH})");
    let mut total: u64 = 0;
    for batch in 0..PRUNE_MAX_BATCHES {
        let n = sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
            .bind(cutoff)
            .execute(pool)
            .await
            .with_context(|| format!("prune_old_entries {label} (cutoff {cutoff})"))?
            .rows_affected();
        total += n;
        if n == 0 {
            return Ok(total);
        }
        // Hand the write lock over, so the loop cannot re-acquire it the instant
        // it commits and leave a waiting writer to fight for the gap between two
        // statements. At `PRUNE_BATCH` rows per batch this adds one
        // `PRUNE_BATCH_HANDOFF` per 1,000 deleted rows to a sweep that runs once
        // a day.
        //
        // This comment has twice carried a number it could not support. It first
        // said a writer "still starves" without the hand-off; that was replaced
        // with "roughly 3x writer throughput", quoting one sample from each of
        // two runs. Repeated, the two distributions overlap heavily (medians
        // ~1.4 writes/ms with the sleep against ~1.0 without, and several
        // sleep-less runs beat the median with it), so 3x is not a figure this
        // comment can assert.
        //
        // What is defensible without a benchmark: removing it lets the loop
        // re-acquire immediately, so a waiting writer is left racing the gap
        // between two statements instead of being handed a window. Writers do
        // still get through either way. `a_writer_gets_through_while_the_sweep_runs`
        // catches the removal about three runs in five — see the note there; the
        // rest of the time the loop still looks batched, because it is.
        tokio::time::sleep(PRUNE_BATCH_HANDOFF).await;
        // Only warn if the backstop actually cut the sweep short. A final batch
        // that happened to drain the last rows would otherwise log "the rest
        // waits for the next run" with nothing left — and an operator who reads
        // that during an incident would go looking for a backlog that is not
        // there. `n < PRUNE_BATCH` means this batch found fewer rows than it
        // asked for, so there are none behind it.
        // Still a 1-in-`PRUNE_BATCH` false positive when the final batch drains
        // exactly a full batch with nothing behind it — distinguishing that
        // needs another COUNT per sweep, which is not worth paying to make a
        // backstop message that has never fired slightly more precise.
        if batch + 1 == PRUNE_MAX_BATCHES && n == PRUNE_BATCH as u64 {
            tracing::warn!(
                label,
                total,
                "retention sweep hit its batch backstop; the rest waits for the next run"
            );
        }
    }
    Ok(total)
}

/// Scrub entry ids that no longer exist out of `read_cursor.read_ids` /
/// `unread_ids`. `read_cursor` is keyed by `(did, feed_url)` and its id-sets have
/// NO foreign key to `entries`, so a prune/trim that deletes entries would
/// otherwise leave dangling ids that (a) grow the sets without bound and (b) get
/// flushed to the PDS as references to vanished entries.
///
/// When `feed_id` is `Some`, only that feed's cursors are examined (the cheap
/// path used right after a per-feed trim); `None` scans every cursor (the
/// retention sweep, which can delete across many feeds at once). A cursor whose
/// sets actually change is rewritten and marked `dirty` so the flusher resyncs
/// it; unchanged cursors are left untouched (no spurious dirtying / PDS writes).
/// Returns the number of cursor rows modified.
///
/// This is the TRANSACTIONAL variant, used by the per-feed trim inside
/// `insert_entries`: it is scoped to one feed, examines that feed's cursors
/// only, and genuinely wants to land atomically with the trim that created the
/// orphans. The retention sweep uses [`prune_orphan_cursor_ids`] instead —
/// global scope inside one transaction is what made the sweep a multi-minute
/// write-lock hold.
async fn prune_orphan_cursor_ids_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    feed_id: Option<i64>,
) -> Result<u64> {
    // The set of live entry ids we prune against. Scope to the feed's URL when a
    // feed_id is given so we filter only that feed's cursors against that feed's
    // entries; otherwise consider all cursors / all entries.
    let feed_url = match feed_id {
        Some(fid) => match feed_url_for_id_tx(tx, fid).await? {
            Some(u) => Some(u),
            None => return Ok(0), // feed vanished mid-tx; nothing to prune
        },
        None => None,
    };

    // Load the (did, feed_url, read_ids, unread_ids) of the candidate cursors.
    let cursors: Vec<(String, String, String, String)> = match &feed_url {
        Some(url) => sqlx::query(
            "SELECT did, feed_url, read_ids, unread_ids FROM read_cursor WHERE feed_url = ?1",
        )
        .bind(url)
        .fetch_all(&mut **tx)
        .await
        .context("prune_orphan_cursor_ids: load feed cursors")?,
        None => sqlx::query("SELECT did, feed_url, read_ids, unread_ids FROM read_cursor")
            .fetch_all(&mut **tx)
            .await
            .context("prune_orphan_cursor_ids: load all cursors")?,
    }
    .into_iter()
    .map(|r| {
        (
            r.get::<String, _>("did"),
            r.get::<String, _>("feed_url"),
            r.get::<String, _>("read_ids"),
            r.get::<String, _>("unread_ids"),
        )
    })
    .collect();

    if cursors.is_empty() {
        return Ok(0);
    }

    let now = now_rfc3339();
    let mut changed: u64 = 0;
    for (did, curl, read_ids, unread_ids) in cursors {
        // The live entry ids for THIS cursor's feed (join by URL — the cursor key).
        let live: std::collections::HashSet<i64> = sqlx::query_scalar::<_, i64>(
            "SELECT e.id FROM entries e JOIN feeds f ON f.id = e.feed_id WHERE f.url = ?1",
        )
        .bind(&curl)
        .fetch_all(&mut **tx)
        .await
        .with_context(|| format!("prune_orphan_cursor_ids: live ids for {curl}"))?
        .into_iter()
        .collect();

        let new_read = filter_id_set_to_live(&read_ids, &live);
        let new_unread = filter_id_set_to_live(&unread_ids, &live);
        if new_read == read_ids && new_unread == unread_ids {
            continue; // nothing orphaned — leave the cursor (and its dirty flag) alone
        }
        sqlx::query(
            "UPDATE read_cursor SET read_ids = ?3, unread_ids = ?4, dirty = 1, updated_at = ?5 \
             WHERE did = ?1 AND feed_url = ?2",
        )
        .bind(&did)
        .bind(&curl)
        .bind(&new_read)
        .bind(&new_unread)
        .bind(&now)
        .execute(&mut **tx)
        .await
        .with_context(|| format!("prune_orphan_cursor_ids: rewrite cursor {did}/{curl}"))?;
        changed += 1;
    }
    Ok(changed)
}

/// [`prune_orphan_cursor_ids_tx`] over the pool — **no enclosing transaction**.
///
/// Same result, different locking. Each statement commits on its own, so the
/// single write lock is taken for one cursor rewrite at a time and released
/// between them, and the reads in between block nothing at all in WAL mode.
/// That matters because this is the global pass: the retention sweep's version
/// loads EVERY `read_cursor` row and then issues one live-ids query per cursor,
/// and holding all of that inside a transaction is what made a daily sweep look
/// like an outage to every writer on the instance.
///
/// **Each cursor's read-modify-write is one short transaction**, and that is not
/// optional. The first version of this loaded every cursor into a snapshot, then
/// walked them issuing an unguarded `UPDATE` per cursor from that snapshot. A
/// `mark_read` landing during the walk — seconds, on a global pass — had its new
/// id silently overwritten by the stale set, and the rewrite set `dirty = 1`, so
/// the flusher then pushed the truncated set to the PDS as authoritative. Local
/// `entry_state` still said read, so the loss was invisible here and visible
/// only in every OTHER atproto client. The transactional predecessor did not
/// have that bug: it held the write lock across the whole pass, so a concurrent
/// `mark_read` blocked and applied on top.
///
/// So the lock is not eliminated, it is SCOPED: one cursor's live-ids query plus
/// its update, rather than every cursor's. That keeps what T2.2 was for (a daily
/// sweep must not look like an outage) without trading it for lost writes.
///
/// Re-running is still safe — surviving ids are recomputed from the current
/// contents of `entries` — so dying partway just means the next sweep finishes.
///
/// `feed_id = Some(..)` scopes to one feed; `None` scans every cursor. Returns
/// the number of cursor rows modified.
async fn prune_orphan_cursor_ids(pool: &SqlitePool, feed_id: Option<i64>) -> Result<u64> {
    let feed_url = match feed_id {
        Some(fid) => match sqlx::query_scalar::<_, String>("SELECT url FROM feeds WHERE id = ?1")
            .bind(fid)
            .fetch_optional(pool)
            .await
            .context("prune_orphan_cursor_ids: feed url")?
        {
            Some(u) => Some(u),
            None => return Ok(0),
        },
        None => None,
    };

    // Only the KEYS come from this snapshot. The id-sets are deliberately not
    // read here — they are re-read inside each cursor's own transaction below,
    // because anything read out here is stale by the time it is written back.
    let keys: Vec<(String, String)> = match &feed_url {
        Some(url) => sqlx::query_as("SELECT did, feed_url FROM read_cursor WHERE feed_url = ?1")
            .bind(url)
            .fetch_all(pool)
            .await
            .context("prune_orphan_cursor_ids: load feed cursors")?,
        None => sqlx::query_as("SELECT did, feed_url FROM read_cursor")
            .fetch_all(pool)
            .await
            .context("prune_orphan_cursor_ids: load all cursors")?,
    };

    let mut changed: u64 = 0;
    for (did, curl) in keys {
        // A cursor that vanished between the key snapshot and now is simply
        // skipped; a cursor that APPEARED is missed until the next sweep. Both
        // are fine — the scrub is housekeeping, not a correctness barrier.
        match scrub_one_cursor(pool, &did, &curl).await {
            Ok(true) => changed += 1,
            Ok(false) => {}
            // One bad cursor must not abandon the rest of the pass.
            Err(err) => tracing::warn!(%err, %did, feed = %curl, "cursor id scrub failed"),
        }
    }
    Ok(changed)
}

/// Scrub one cursor's id-sets inside its own transaction. Returns whether the
/// row changed.
///
/// The read of the id-sets, the live-ids query and the write all happen under
/// one transaction, so a `mark_read` that lands mid-sweep either goes first (and
/// is included) or waits (and applies on top). Reading the sets outside and
/// writing them back later is the lost-update shape this function exists to
/// avoid — see [`prune_orphan_cursor_ids`].
async fn scrub_one_cursor(pool: &SqlitePool, did: &str, feed_url: &str) -> Result<bool> {
    let mut tx = pool.begin().await.context("begin scrub_one_cursor tx")?;

    let (_, read_ids, unread_ids) = cursor_sets(&mut tx, did, feed_url).await?;
    // An empty exception set has nothing to orphan, and skipping it avoids the
    // live-ids query entirely — the dominant cost of this pass, and the common
    // case for a cursor sitting at its high-water mark.
    if is_empty_id_set(&read_ids) && is_empty_id_set(&unread_ids) {
        return Ok(false);
    }

    let live: std::collections::HashSet<i64> = sqlx::query_scalar::<_, i64>(
        "SELECT e.id FROM entries e JOIN feeds f ON f.id = e.feed_id WHERE f.url = ?1",
    )
    .bind(feed_url)
    .fetch_all(&mut *tx)
    .await
    .with_context(|| format!("prune_orphan_cursor_ids: live ids for {feed_url}"))?
    .into_iter()
    .collect();

    let new_read = filter_id_set_to_live(&read_ids, &live);
    let new_unread = filter_id_set_to_live(&unread_ids, &live);
    if new_read == read_ids && new_unread == unread_ids {
        return Ok(false); // nothing orphaned — leave the cursor (and its dirty flag) alone
    }
    sqlx::query(
        "UPDATE read_cursor SET read_ids = ?3, unread_ids = ?4, dirty = 1, updated_at = ?5 \
         WHERE did = ?1 AND feed_url = ?2",
    )
    .bind(did)
    .bind(feed_url)
    .bind(&new_read)
    .bind(&new_unread)
    .bind(now_rfc3339())
    .execute(&mut *tx)
    .await
    .with_context(|| format!("prune_orphan_cursor_ids: rewrite cursor {did}/{feed_url}"))?;
    tx.commit().await.context("commit scrub_one_cursor tx")?;
    Ok(true)
}

/// Whether a stored id-set is *textually* empty — `[]` or blank.
///
/// Deliberately NOT a parse: this is a fast pre-filter, and
/// [`filter_id_set_to_live`] remains the authority on what a set contains. An
/// unparseable value returns `false` here, so it goes through the full path and
/// gets canonicalised to `[]` rather than being skipped — the pre-filter fails
/// toward doing the work, which is the safe direction.
fn is_empty_id_set(raw: &str) -> bool {
    let t = raw.trim();
    t.is_empty() || t == "[]"
}

/// Filter a JSON id-array string down to only ids present in `live`, returning
/// the canonical JSON-array-of-strings form (matching [`json_id_set_toggle`]). A
/// malformed input yields `[]`.
fn filter_id_set_to_live(raw: &str, live: &std::collections::HashSet<i64>) -> String {
    let ids: Vec<i64> = serde_json::from_str::<Vec<serde_json::Value>>(raw)
        .ok()
        .map(|vals| {
            vals.into_iter()
                .filter_map(|v| match v {
                    serde_json::Value::Number(n) => n.as_i64(),
                    serde_json::Value::String(s) => s.parse::<i64>().ok(),
                    _ => None,
                })
                .filter(|id| live.contains(id))
                .collect()
        })
        .unwrap_or_default();
    let as_strings: Vec<String> = ids.iter().map(|i| i.to_string()).collect();
    serde_json::to_string(&as_strings).unwrap_or_else(|_| "[]".to_string())
}

/// Replace `did`'s PUBLIC subscription projection (`sub_ref` rows with
/// `private = 0`) with exactly `feed_ids`, in one transaction.
///
/// Called from the web layer's subscription-resolve/sync path so `sub_ref`
/// always mirrors the caller's *current* PDS subscription set. This is the
/// authority every scoped read/mutation checks against — a feed the caller no
/// longer subscribes to drops out of their read surface immediately.
///
/// **Per source** (§3.6): the public listing replaces only the public rows, so
/// a space that couldn't be read leaves the private ones as they were. See
/// [`replace_private_sub_refs`].
pub async fn replace_sub_refs(pool: &SqlitePool, did: &str, feed_ids: &[i64]) -> Result<()> {
    replace_sub_refs_of(pool, did, false, feed_ids).await
}

/// [`replace_sub_refs`] for the private source: `did`'s `private = 1` rows,
/// from the space listing.
pub async fn replace_private_sub_refs(
    pool: &SqlitePool,
    did: &str,
    feed_ids: &[i64],
) -> Result<()> {
    replace_sub_refs_of(pool, did, true, feed_ids).await
}

async fn replace_sub_refs_of(
    pool: &SqlitePool,
    did: &str,
    private: bool,
    feed_ids: &[i64],
) -> Result<()> {
    let mut tx = pool.begin().await.context("begin replace_sub_refs tx")?;
    sqlx::query("DELETE FROM sub_ref WHERE did = ?1 AND private = ?2")
        .bind(did)
        .bind(private)
        .execute(&mut *tx)
        .await
        .with_context(|| format!("clear sub_ref for {did}"))?;
    for &feed_id in feed_ids {
        sqlx::query("INSERT OR IGNORE INTO sub_ref (did, feed_id, private) VALUES (?1, ?2, ?3)")
            .bind(did)
            .bind(feed_id)
            .bind(private)
            .execute(&mut *tx)
            .await
            .with_context(|| format!("insert sub_ref {did}/{feed_id}"))?;
    }
    tx.commit().await.context("commit replace_sub_refs tx")?;
    Ok(())
}

/// Add one private `sub_ref` for `did`: a private subscribe the space has
/// just accepted, so it reads at once rather than after the next sync.
/// Returns whether it was new.
pub async fn add_private_sub_ref(pool: &SqlitePool, did: &str, feed_id: i64) -> Result<bool> {
    let done =
        sqlx::query("INSERT OR IGNORE INTO sub_ref (did, feed_id, private) VALUES (?1, ?2, 1)")
            .bind(did)
            .bind(feed_id)
            .execute(pool)
            .await
            .with_context(|| format!("insert private sub_ref {did}/{feed_id}"))?;
    Ok(done.rows_affected() == 1)
}

/// Whether `did` already subscribes to `feed_id` privately.
pub async fn holds_private_sub_ref(pool: &SqlitePool, did: &str, feed_id: i64) -> Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM sub_ref WHERE did = ?1 AND feed_id = ?2 AND private = 1)",
    )
    .bind(did)
    .bind(feed_id)
    .fetch_one(pool)
    .await
    .context("checking for a private sub_ref")
}

/// Whether `did` currently subscribes to the feed `feed_id` owns
/// (i.e. a `sub_ref` row exists). The authorization primitive behind every
/// per-DID scoped read/mutation.
pub async fn did_subscribes_to_entry(pool: &SqlitePool, did: &str, entry_id: i64) -> Result<bool> {
    let found: Option<i64> = sqlx::query_scalar(
        r#"
        SELECT 1
        FROM entries e
        JOIN sub_ref sr ON sr.feed_id = e.feed_id AND sr.did = ?1
        WHERE e.id = ?2
        "#,
    )
    .bind(did)
    .bind(entry_id)
    .fetch_optional(pool)
    .await
    .with_context(|| format!("did_subscribes_to_entry failed for {did}/{entry_id}"))?;
    Ok(found.is_some())
}

/// The exact `(sql, bind_count)` `list_entries` runs, for a view and scope.
///
/// **One path, so a test cannot assert on something the query is free to
/// ignore.** A named `LIST_PROJECTION` constant was not enough: the test read
/// the constant while `list_entries` passed `list_query_sql` whatever it liked,
/// so swapping in an inline literal containing `e.content_html` still shipped
/// green. The test now calls this.
fn list_entries_sql(view: ListView, feed_ids: Option<&[i64]>) -> (String, usize) {
    list_query_sql(Projection::EntryList, view, feed_ids)
}

/// Which columns a list query may select.
///
/// **A closed type, not a `&str`.** A named constant was not enough and neither
/// was a helper function: both left `list_query_sql` taking an arbitrary string,
/// so a call site could pass an inline literal containing `e.content_html` and
/// ship green — twice over, which is how this ended up as an enum. The article
/// body is up to 20 KB per row and the list renders 50 at a time, so reading it
/// is the difference between a bounded response and a megabyte per page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Projection {
    /// The list view. Deliberately omits `content_html`.
    EntryList,
    Count,
    Ids,
    FeedCounts,
    StarredUrls,
}

impl Projection {
    const fn columns(self) -> &'static str {
        match self {
            Projection::EntryList => {
                "e.id, e.feed_id, e.guid, e.url, e.title, e.published, \
                 COALESCE(s.read, 0) AS read, COALESCE(s.starred, 0) AS starred"
            }
            Projection::Count => "COUNT(*)",
            Projection::Ids => "e.id",
            Projection::FeedCounts => "e.feed_id, COUNT(*)",
            Projection::StarredUrls => "e.url, e.guid",
        }
    }
}

/// The shared body of every list query: the per-DID `entry_state` LEFT JOIN, the
/// `sub_ref` authorization predicate, the view predicate and the optional
/// feed-id restriction. `projection` is spliced in as the `SELECT` list.
///
/// Returns the SQL plus the number of feed-id placeholders emitted, so the
/// caller knows where its own `LIMIT`/`OFFSET` placeholders start. `?1` is
/// always the DID; feed ids are `?2..`.
///
/// **Why the callers may assert this is SQL-safe.** Only three things vary, and
/// none is caller data: `projection` and [`ListView::predicate`] are `&'static
/// str` written in this file, and the feed-id restriction contributes only a
/// COUNT — the ids themselves are bound, never formatted in. Every runtime value
/// (the DID, the ids, the limit, the offset) reaches SQLite as a bind parameter.
fn list_query_sql(
    projection: Projection,
    view: ListView,
    feed_ids: Option<&[i64]>,
) -> (String, usize) {
    let cols = projection.columns();
    let scoped = feed_ids.is_some();
    let mut sql = format!(
        "SELECT {cols} \
         FROM entries e \
         LEFT JOIN entry_state s ON s.entry_id = e.id AND s.did = ?1 \
         WHERE {} \
           AND EXISTS ( \
               SELECT 1 FROM sub_ref sr \
               WHERE sr.did = ?1 AND sr.feed_id = e.feed_id \
           )",
        view.predicate()
    );
    if scoped {
        // **ONE bind parameter for any scope size.**
        //
        // This used to emit one placeholder per feed id, so the SQL string and
        // the bind list both grew with the reader's subscription count — which
        // is PDS-supplied and bounded only by the 20,000-record list ceiling.
        //
        // That was reachable-broken, not merely ugly: `SQLITE_LIMIT_VARIABLE_NUMBER`
        // is 32766 on the bundled build, and the ids were bound TWICE per render
        // (the count query and the page query), so the effective ceiling was
        // ~16,383 feeds — below the list ceiling. Past it, `prepare` fails with
        // "too many SQL variables" and the reader's page 500s. Measured: 20,000
        // ids through `json_each` is a 108 KB bind that runs in 9.9 ms; 32,767
        // placeholders does not prepare at all.
        // The first attempt at bounding it truncated the subscription list
        // instead, which traded a query-shape problem for an access problem:
        // `sync_sub_refs` writes `sub_ref` from that list, so dropped feeds
        // became unreadable AND unmutatable. `json_each` removes the need to
        // choose — the whole set rides in as one JSON text bind.
        sql.push_str(" AND e.feed_id IN (SELECT value FROM json_each(?2))");
    }
    (sql, usize::from(scoped))
}

/// Bind the DID and the optional feed-id restriction, in the order
/// [`list_query_sql`] emits them — `?1` the DID, `?2` the scope JSON when there
/// is one.
fn bind_list_scope<'q, O>(
    q: sqlx::query::QueryAs<'q, sqlx::Sqlite, O, sqlx::sqlite::SqliteArguments>,
    did: &'q str,
    feed_ids: Option<&[i64]>,
) -> sqlx::query::QueryAs<'q, sqlx::Sqlite, O, sqlx::sqlite::SqliteArguments> {
    let q = q.bind(did);
    match feed_ids {
        // Serialising i64s cannot fail; the fallback is an empty array, which
        // matches nothing — the fail-closed direction for a scope filter.
        Some(ids) => q.bind(serde_json::to_string(ids).unwrap_or_else(|_| "[]".to_string())),
        None => q,
    }
}

/// One page of a list view, newest-published first, scoped to `did`'s
/// subscriptions (`sub_ref`) and optionally narrowed to `feed_ids`.
///
/// **`limit` is a required parameter, not a convenience.** This function
/// replaced three `SELECT e.*` queries that had no `LIMIT` at all and pulled the
/// article body they never used; leaving an unbounded variant next to the
/// bounded one would just be the same trap with a longer name. If a caller wants
/// "everything", it has to say how much everything is allowed to be. See
/// [`EntryListRow`] for what the projection deliberately omits and why.
///
/// `feed_ids = Some(&[])` means "no feeds in scope" and returns empty without
/// touching the database — distinct from `None`, which means "every feed this
/// DID subscribes to".
pub async fn list_entries(
    pool: &SqlitePool,
    did: &str,
    view: ListView,
    feed_ids: Option<&[i64]>,
    limit: i64,
    offset: i64,
) -> Result<Vec<EntryListRow>> {
    if feed_ids.is_some_and(<[i64]>::is_empty) || limit <= 0 {
        return Ok(Vec::new());
    }
    let (mut sql, n) = list_entries_sql(view, feed_ids);
    sql.push_str(&format!(
        " ORDER BY COALESCE(e.published, e.fetched_at) DESC, e.id DESC LIMIT ?{} OFFSET ?{}",
        n + 2,
        n + 3
    ));
    let q = sqlx::query_as::<_, EntryListRow>(sqlx::AssertSqlSafe(sql));
    let rows = bind_list_scope(q, did, feed_ids)
        .bind(limit)
        .bind(offset.max(0))
        .fetch_all(pool)
        .await
        .with_context(|| format!("list_entries({view:?}) failed for {did}"))?;
    Ok(rows)
}

/// How many entries the same scope + view would return, unpaged. Used for the
/// "N entries" heading and to decide whether a next-page link is warranted —
/// both of which used to read `entries.len()` off a fully materialized list.
pub async fn count_entries_for_view(
    pool: &SqlitePool,
    did: &str,
    view: ListView,
    feed_ids: Option<&[i64]>,
) -> Result<i64> {
    if feed_ids.is_some_and(<[i64]>::is_empty) {
        return Ok(0);
    }
    let (sql, _) = list_query_sql(Projection::Count, view, feed_ids);
    // `query_as` over a 1-tuple keeps one binding helper for both shapes.
    let q = sqlx::query_as::<_, (i64,)>(sqlx::AssertSqlSafe(sql));
    let (n,) = bind_list_scope(q, did, feed_ids)
        .fetch_one(pool)
        .await
        .with_context(|| format!("count_entries_for_view({view:?}) failed for {did}"))?;
    Ok(n)
}

/// The ordered entry ids for a scope + view — the same ordering [`list_entries`]
/// renders, used for the reader's prev/next links.
///
/// Ids only: this one genuinely spans the whole list rather than a page (prev/next
/// needs the reader's position in it), so it is the one query where row COUNT can
/// still be large. An id is 8 bytes against the 11.9 KB row this used to fetch,
/// and `limit` bounds it regardless. Past the limit, prev/next simply stops
/// finding neighbours — the article still opens.
pub async fn list_entry_ids(
    pool: &SqlitePool,
    did: &str,
    view: ListView,
    feed_ids: Option<&[i64]>,
    limit: i64,
) -> Result<Vec<i64>> {
    if feed_ids.is_some_and(<[i64]>::is_empty) || limit <= 0 {
        return Ok(Vec::new());
    }
    let (mut sql, n) = list_query_sql(Projection::Ids, view, feed_ids);
    sql.push_str(&format!(
        " ORDER BY COALESCE(e.published, e.fetched_at) DESC, e.id DESC LIMIT ?{}",
        n + 2
    ));
    let q = sqlx::query_as::<_, (i64,)>(sqlx::AssertSqlSafe(sql));
    let rows = bind_list_scope(q, did, feed_ids)
        .bind(limit)
        .fetch_all(pool)
        .await
        .with_context(|| format!("list_entry_ids({view:?}) failed for {did}"))?;
    Ok(rows.into_iter().map(|(id,)| id).collect())
}

/// Unread counts per `feed_id` for a DID — the sidebar's per-feed badges.
///
/// Counted in SQL. The sidebar used to fetch every unread entry (bodies and all)
/// and count them in Rust, on every page with chrome, which is the single most
/// frequent instance of the projection problem [`EntryListRow`] describes.
pub async fn unread_counts_by_feed(
    pool: &SqlitePool,
    did: &str,
) -> Result<std::collections::HashMap<i64, i64>> {
    let (sql, _) = list_query_sql(Projection::FeedCounts, ListView::Unread, None);
    let rows =
        sqlx::query_as::<_, (i64, i64)>(sqlx::AssertSqlSafe(format!("{sql} GROUP BY e.feed_id")))
            .bind(did)
            .fetch_all(pool)
            .await
            .with_context(|| format!("unread_counts_by_feed failed for {did}"))?;
    Ok(rows.into_iter().collect())
}

/// The `(url, guid)` identity pairs of every cached starred entry for a DID.
///
/// The starred view matches PDS saved records against these to decide which
/// records the cache can render itself. It must span the whole starred set, not
/// the visible page: a record that looks uncached gets an un-save button that
/// deletes the PDS RECORD rather than un-starring the entry, so narrowing this
/// set changes what a click destroys. Identity strings only — no bodies.
///
/// **Truncation is reported, not absorbed.** The `limit` is a memory backstop,
/// but hitting it violates the invariant above — and the first version had no
/// way to say so and no `ORDER BY`, so it silently returned an ARBITRARY subset
/// and every starred article outside it rendered with a record-destroying
/// button. `Truncated` lets the caller fail closed instead, and the ordering
/// makes the subset at least deterministic across renders rather than
/// whatever the query planner felt like returning.
pub enum StarredIdentities {
    /// The complete set for this DID.
    All(Vec<(Option<String>, String)>),
    /// `limit` was reached, so this is a partial set and MUST NOT be used to
    /// decide that a record is uncached.
    Truncated,
}

pub async fn starred_identities(
    pool: &SqlitePool,
    did: &str,
    limit: i64,
) -> Result<StarredIdentities> {
    let (mut sql, n) = list_query_sql(Projection::StarredUrls, ListView::Starred, None);
    // One past the limit, so reaching it is distinguishable from landing on it
    // exactly. Ordered by id so the rows are stable; `url`/`guid` are not
    // guaranteed unique or non-NULL, and the id is both.
    //
    // The placeholder index comes from `list_query_sql` rather than being
    // hardcoded: it was `?2` only because this call passes `None` for the scope,
    // which is the kind of coupling that breaks silently when the shared builder
    // changes shape — as it just did.
    sql.push_str(&format!(" ORDER BY e.id LIMIT ?{}", n + 2));
    let rows = sqlx::query_as::<_, (Option<String>, String)>(sqlx::AssertSqlSafe(sql))
        .bind(did)
        .bind(limit.saturating_add(1))
        .fetch_all(pool)
        .await
        .with_context(|| format!("starred_identities failed for {did}"))?;
    if rows.len() as i64 > limit {
        return Ok(StarredIdentities::Truncated);
    }
    Ok(StarredIdentities::All(rows))
}

/// Mark a single entry read/unread for a DID, upserting the per-DID state row
/// and stamping `updated_at`. Preserves any existing `starred` bit. Also
/// projects the change into the per-`(did, feed_url)` [`ReadCursor`] and marks
/// it `dirty` so the batched flusher pushes it to the PDS (see
/// `project_entry_into_cursor`).
///
/// AUTHORIZED per-DID: the upsert only touches an entry the caller subscribes
/// to (`sub_ref`). Returns `true` if a row was written, `false` if `did` does
/// not subscribe to the entry's feed (the web layer maps that to a 404 —
/// a non-subscriber can never mutate another user's state).
pub async fn mark_read(pool: &SqlitePool, did: &str, entry_id: i64, read: bool) -> Result<bool> {
    let now = now_rfc3339();
    let mut tx = pool.begin().await.context("begin mark_read tx")?;
    let res = sqlx::query(
        r#"
        INSERT INTO entry_state (did, entry_id, read, starred, updated_at, read_marked_at)
        SELECT ?1, e.id, ?3, 0, ?4, ?4
        FROM entries e
        WHERE e.id = ?2
          AND EXISTS (
              SELECT 1 FROM sub_ref sr
              WHERE sr.did = ?1 AND sr.feed_id = e.feed_id
          )
        ON CONFLICT (did, entry_id) DO UPDATE SET
            read           = excluded.read,
            updated_at     = excluded.updated_at,
            read_marked_at = excluded.read_marked_at
        "#,
    )
    .bind(did)
    .bind(entry_id)
    .bind(read)
    .bind(&now)
    .execute(&mut *tx)
    .await
    .with_context(|| format!("mark_read failed for {did}/{entry_id}"))?;

    if res.rows_affected() == 0 {
        // Not authorized (no `sub_ref`) — nothing written, no cursor to dirty.
        tx.rollback().await.ok();
        return Ok(false);
    }

    // Project the read/unread into this feed's read cursor (dirty=1) so the
    // flusher syncs it to the PDS. Same tx as the state write so a crash can't
    // leave the two out of step.
    project_entry_into_cursor(&mut tx, did, entry_id, read, &now).await?;

    tx.commit().await.context("commit mark_read tx")?;
    Ok(true)
}

/// Star/unstar a single entry for a DID (upsert, preserving `read`).
///
/// AUTHORIZED per-DID like [`mark_read`]: only touches an entry the caller
/// subscribes to. Returns `true` if a row was written, `false` if `did` does
/// not subscribe (→ 404 at the web layer).
pub async fn mark_starred(
    pool: &SqlitePool,
    did: &str,
    entry_id: i64,
    starred: bool,
) -> Result<bool> {
    let res = sqlx::query(
        r#"
        INSERT INTO entry_state (did, entry_id, read, starred, updated_at)
        SELECT ?1, e.id, 0, ?3, ?4
        FROM entries e
        WHERE e.id = ?2
          AND EXISTS (
              SELECT 1 FROM sub_ref sr
              WHERE sr.did = ?1 AND sr.feed_id = e.feed_id
          )
        ON CONFLICT (did, entry_id) DO UPDATE SET
            starred    = excluded.starred,
            updated_at = excluded.updated_at
        "#,
    )
    .bind(did)
    .bind(entry_id)
    .bind(starred)
    .bind(now_rfc3339())
    .execute(pool)
    .await
    .with_context(|| format!("mark_starred failed for {did}/{entry_id}"))?;
    Ok(res.rows_affected() > 0)
}

/// Fold ids already covered by a high-water-mark into `read_through`, so the
/// exception set stops growing. Returns the new `read_through` when it advanced.
///
/// **What was wrong.** `read_through` was never COMPUTED — `project_entry_into_cursor`
/// only carried an existing value through, and it starts NULL, so in practice it
/// was always NULL. That left `read_ids` as the sole mechanism, growing one id
/// per article read, bounded only by `max_entries_per_feed` (2000) — while the
/// flusher caps the record at `ReadState::MAX_IDS` (1000) keeping the TAIL, with
/// no log line. Past 1000 read articles in one feed, the oldest read-state
/// silently stopped syncing, and those articles came back UNREAD in any other
/// atproto reader. The `cap` helper's own comment assumed "the exception sets
/// are expected to stay well under the cap in normal use"; against a 2000-entry
/// per-feed ceiling that does not hold.
///
/// **The rule.** `read_through` means "every entry at or before this time is
/// read". So it may advance only to a point with no unread entry at or before
/// it. That point is computed here as the newest entry timestamp STRICTLY OLDER
/// than the oldest unread entry — strictly, because entries can share a
/// timestamp, and a watermark equal to an unread entry's time would assert that
/// entry is read.
///
/// Once the watermark moves, every `read_ids` entry at or before it is
/// redundant and is dropped — that is the compaction. `unread_ids` is kept
/// whole (#287): the written record carries the later of this mark and the
/// remote record's, so an exception above this mark may be load-bearing there,
/// and it is removed only when the reader reads the entry
/// (`project_entry_into_cursor`) or the entry is swept
/// (`prune_orphan_cursor_ids_tx`).
///
/// Timestamps compare lexicographically because every writer normalises to UTC
/// `...Z` at seconds precision (`feed::fmt_time`, `now_rfc3339`) — the same
/// assumption `poll_health` and the retention window already make.
pub async fn compact_cursor(
    pool: &SqlitePool,
    did: &str,
    feed_url: &str,
) -> Result<Option<String>> {
    let mut tx = pool.begin().await.context("begin compact_cursor tx")?;
    let (read_through, read_ids, unread_ids) = cursor_sets(&mut tx, did, feed_url).await?;

    // **The watermark is a PUBLISHED date (#287 PR 3).** It is compared, here
    // and on every instance that reads the record, against an entry's
    // published date only: that is the one date every reader of the feed
    // computes alike. `fetched_at` is when THIS instance first saw an entry, so
    // a watermark built on it covered different entries on different
    // instances. An undated entry is never covered: its read stays an id.
    //
    // The oldest DATED entry on this feed that `did` has NOT read. `NULL` =
    // nothing dated unread, in which case the watermark can cover every dated
    // entry.
    let oldest_unread: Option<String> = sqlx::query_scalar(
        r#"
        SELECT MIN(e.published)
        FROM entries e
        JOIN feeds f ON f.id = e.feed_id
        LEFT JOIN entry_state s ON s.entry_id = e.id AND s.did = ?1
        WHERE f.url = ?2 AND e.published IS NOT NULL AND COALESCE(s.read, 0) = 0
        "#,
    )
    .bind(did)
    .bind(feed_url)
    .fetch_one(&mut *tx)
    .await
    .with_context(|| format!("compact_cursor: oldest unread for {did}/{feed_url}"))?;

    let watermark: Option<String> = match &oldest_unread {
        Some(oldest) => sqlx::query_scalar(
            r#"
            SELECT MAX(e.published)
            FROM entries e JOIN feeds f ON f.id = e.feed_id
            WHERE f.url = ?1 AND e.published IS NOT NULL AND e.published < ?2
            "#,
        )
        .bind(feed_url)
        .bind(oldest)
        .fetch_one(&mut *tx)
        .await
        .with_context(|| format!("compact_cursor: watermark for {did}/{feed_url}"))?,
        None => sqlx::query_scalar(
            r#"
            SELECT MAX(e.published)
            FROM entries e JOIN feeds f ON f.id = e.feed_id
            WHERE f.url = ?1 AND e.published IS NOT NULL
            "#,
        )
        .bind(feed_url)
        .fetch_one(&mut *tx)
        .await
        .with_context(|| format!("compact_cursor: watermark for {did}/{feed_url}"))?,
    };

    // Nothing to cover, or the watermark is already at least this far along.
    // Never move it BACKWARDS: that would re-assert articles as unread.
    let Some(watermark) = watermark else {
        return Ok(None);
    };
    if read_through
        .as_deref()
        .is_some_and(|rt| rt >= &watermark[..])
    {
        return Ok(None);
    }

    let keep_above = ids_published_after(&mut tx, feed_url, &read_ids, &watermark).await?;
    // `unread_ids` is kept WHOLE (#287). It used to be filtered to ids at or
    // below the local mark, but the written record carries the later of the
    // local and the remote `readThrough`: an exception above the local mark
    // and below the remote one is what keeps that entry unread everywhere,
    // and it was being dropped before the write.

    // **The row's own `updated_at`, not now** (review of #286). It is the
    // record's `updatedAt`, which settles read/unread conflicts between
    // instances, and compaction changes how reads are written down, not what
    // was read. The flusher re-reads the row after compacting, so its
    // dirty-clear snapshot still matches; a mark-read meanwhile stamps now.
    let updated_at: String =
        sqlx::query_scalar("SELECT updated_at FROM read_cursor WHERE did = ?1 AND feed_url = ?2")
            .bind(did)
            .bind(feed_url)
            .fetch_one(&mut *tx)
            .await
            .with_context(|| format!("compact_cursor: updated_at for {did}/{feed_url}"))?;
    write_cursor_sets(
        &mut tx,
        did,
        feed_url,
        Some(&watermark),
        &keep_above,
        &unread_ids,
        &updated_at,
    )
    .await?;
    tx.commit().await.context("commit compact_cursor tx")?;
    Ok(Some(watermark))
}

/// The subset of `ids` whose entries sort strictly AFTER `watermark` on the
/// compaction basis, as the canonical JSON array-of-strings the cursor stores.
async fn ids_published_after(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    feed_url: &str,
    ids: &str,
    watermark: &str,
) -> Result<String> {
    let live: std::collections::HashSet<i64> = sqlx::query_scalar::<_, i64>(
        // Undated entries are never covered by the watermark, so their reads
        // are always kept as ids (#287 PR 3).
        "SELECT e.id FROM entries e JOIN feeds f ON f.id = e.feed_id \
         WHERE f.url = ?1 AND (e.published IS NULL OR e.published > ?2)",
    )
    .bind(feed_url)
    .bind(watermark)
    .fetch_all(&mut **tx)
    .await
    .context("compact_cursor: ids after the watermark")?
    .into_iter()
    .collect();
    Ok(filter_id_set_to_live(ids, &live))
}

/// Clear `did`'s star on any cached entry matching `url` or `guid`, **ignoring
/// the subscription projection**. Returns the number of `entry_state` rows
/// changed.
///
/// This closes a desync between the two places a star lives. The starred view
/// matches PDS saved records against cached entries through `sub_ref`, so an
/// entry that is cached AND starred in a feed the reader has since UNSUBSCRIBED
/// from does not match: it renders as an uncached row whose button is
/// `POST /saved/{rkey}/delete`. That deletes the PDS record and used to leave
/// `entry_state.starred = 1` behind — invisible, because the starred list is
/// `sub_ref`-scoped too, until the reader resubscribes and the star reappears
/// with no record backing it.
///
/// **Why omitting `sub_ref` is safe here, when it is the per-DID isolation hook
/// everywhere else.** Every row this can touch is keyed by `did` and this writes
/// only `starred = 0`. The worst a caller can do with it is clear one of their
/// OWN stars — which is what they just asked for. The predicate that matters for
/// isolation is the `did` in the `WHERE`, and it is not optional.
///
/// Matching on `url` OR `guid` mirrors how the view decides a record is already
/// cached, so the removal path and the render path agree on what "the same
/// article" means.
pub async fn clear_star_by_identity(
    pool: &SqlitePool,
    did: &str,
    url: Option<&str>,
    guid: Option<&str>,
) -> Result<u64> {
    // Neither identifier present: nothing to match on. Running the statement
    // would compare NULL to NULL and match nothing, but returning early says so.
    if url.is_none_or(str::is_empty) && guid.is_none_or(str::is_empty) {
        return Ok(0);
    }
    let res = sqlx::query(
        r#"
        UPDATE entry_state
        SET starred = 0, updated_at = ?4
        WHERE did = ?1
          AND starred = 1
          AND entry_id IN (
              SELECT id FROM entries
              WHERE (?2 IS NOT NULL AND url = ?2)
                 OR (?3 IS NOT NULL AND guid = ?3)
                 -- An item id names a row FeatherReader made the stand-in for
                 -- by its link (#290, the item-id rule in docs/lexicon.md).
                 OR (?3 IS NOT NULL AND guid_synthesized = 1 AND url = ?3)
          )
        "#,
    )
    .bind(did)
    .bind(url.filter(|u| !u.is_empty()))
    .bind(guid.filter(|g| !g.is_empty()))
    .bind(now_rfc3339())
    .execute(pool)
    .await
    .with_context(|| format!("clear_star_by_identity failed for {did}"))?;
    Ok(res.rows_affected())
}

/// Mark every entry of a feed read (or unread) for a DID in one statement —
/// backs the "mark-all-read (per feed)" action. Also projects the change into
/// the feed's per-DID [`ReadCursor`] (dirty=1) so the batched flusher syncs the
/// new read-state to the PDS.
pub async fn mark_feed_read(pool: &SqlitePool, did: &str, feed_id: i64, read: bool) -> Result<u64> {
    let now = now_rfc3339();
    let mut tx = pool.begin().await.context("begin mark_feed_read tx")?;
    let res = sqlx::query(
        r#"
        INSERT INTO entry_state (did, entry_id, read, starred, updated_at, read_marked_at)
        SELECT ?1, e.id, ?2, 0, ?3, ?3 FROM entries e
        WHERE e.feed_id = ?4
          AND EXISTS (
              SELECT 1 FROM sub_ref sr
              WHERE sr.did = ?1 AND sr.feed_id = e.feed_id
          )
        ON CONFLICT (did, entry_id) DO UPDATE SET
            read           = excluded.read,
            updated_at     = excluded.updated_at,
            read_marked_at = excluded.read_marked_at
        "#,
    )
    .bind(did)
    .bind(read)
    .bind(&now)
    .bind(feed_id)
    .execute(&mut *tx)
    .await
    .with_context(|| format!("mark_feed_read failed for {did}/feed {feed_id}"))?;

    if res.rows_affected() > 0 {
        // Project every affected entry into this feed's read cursor. `feed_id`
        // maps to exactly one feed URL, so this is a single per-feed cursor —
        // batched, not per-article. Only runs when the caller was authorized
        // (some rows changed), so an unsubscribed feed leaves no cursor behind.
        project_feed_into_cursor(&mut tx, did, feed_id, read, &now).await?;
    }

    tx.commit().await.context("commit mark_feed_read tx")?;
    Ok(res.rows_affected())
}

// ---------------------------------------------------------------------------
// Read-cursor projection (wires the local read/unread mutation into the
// PDS-bound `read_cursor`, so the batched flusher actually pushes read-state)
// ---------------------------------------------------------------------------

/// Add or remove an entry id from a JSON id-array string, returning the new JSON.
/// Membership is set-like (no duplicates) and order-stable (append on add). A
/// malformed input is treated as empty so a cosmetic parse issue never blocks a
/// projection.
fn json_id_set_toggle(raw: &str, id: i64, present: bool) -> String {
    let mut ids: Vec<i64> = serde_json::from_str::<Vec<serde_json::Value>>(raw)
        .ok()
        .map(|vals| {
            vals.into_iter()
                .filter_map(|v| match v {
                    serde_json::Value::Number(n) => n.as_i64(),
                    serde_json::Value::String(s) => s.parse::<i64>().ok(),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    if present {
        if !ids.contains(&id) {
            ids.push(id);
        }
    } else {
        ids.retain(|&x| x != id);
    }
    // Serialize as a JSON array of strings (the shape the flusher / lexicon
    // expect — `community.lexicon.rss.readState.readIds` is a string array).
    let as_strings: Vec<String> = ids.iter().map(|i| i.to_string()).collect();
    serde_json::to_string(&as_strings).unwrap_or_else(|_| "[]".to_string())
}

/// The feed URL owning `feed_id`, if the row exists (cursors are keyed by URL,
/// not feed id — they mirror the PDS-side `readState.feedUrl`).
async fn feed_url_for_id_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    feed_id: i64,
) -> Result<Option<String>> {
    let url: Option<String> = sqlx::query_scalar("SELECT url FROM feeds WHERE id = ?1")
        .bind(feed_id)
        .fetch_optional(&mut **tx)
        .await
        .with_context(|| format!("feed_url_for_id_tx failed for feed {feed_id}"))?;
    Ok(url)
}

/// Fetch the (read_through, read_ids, unread_ids) of an existing cursor, or the
/// empty defaults if there is none yet.
async fn cursor_sets(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    did: &str,
    feed_url: &str,
) -> Result<(Option<String>, String, String)> {
    let row = sqlx::query(
        "SELECT read_through, read_ids, unread_ids FROM read_cursor \
         WHERE did = ?1 AND feed_url = ?2",
    )
    .bind(did)
    .bind(feed_url)
    .fetch_optional(&mut **tx)
    .await
    .with_context(|| format!("cursor_sets failed for {did}/{feed_url}"))?;
    Ok(match row {
        Some(r) => (
            r.get::<Option<String>, _>("read_through"),
            r.get::<String, _>("read_ids"),
            r.get::<String, _>("unread_ids"),
        ),
        None => (None, "[]".to_string(), "[]".to_string()),
    })
}

/// Upsert the cursor row for `(did, feed_url)` with the given exception sets,
/// stamping `updated_at` and marking it `dirty` so `dirty_cursors` returns it.
async fn write_cursor_sets(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    did: &str,
    feed_url: &str,
    read_through: Option<&str>,
    read_ids: &str,
    unread_ids: &str,
    now: &str,
) -> Result<()> {
    sqlx::query(
        r#"
        INSERT INTO read_cursor
            (did, feed_url, read_through, read_ids, unread_ids, dirty, updated_at)
        VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6)
        ON CONFLICT (did, feed_url) DO UPDATE SET
            read_through = excluded.read_through,
            read_ids     = excluded.read_ids,
            unread_ids   = excluded.unread_ids,
            dirty        = 1,
            updated_at   = excluded.updated_at
        "#,
    )
    .bind(did)
    .bind(feed_url)
    .bind(read_through)
    .bind(read_ids)
    .bind(unread_ids)
    .bind(now)
    .execute(&mut **tx)
    .await
    .with_context(|| format!("write_cursor_sets failed for {did}/{feed_url}"))?;
    Ok(())
}

/// Project a single entry's read/unread flip into its feed's read cursor.
///
/// The cursor mirrors `community.lexicon.rss.readState`: a `read_through`
/// high-water-mark plus two bounded exception sets. A per-article flip is
/// recorded in those sets (`read_ids` when read, `unread_ids` when unread), the
/// opposite set is cleared of the id, and the cursor is stamped + marked dirty.
/// This keeps the write batched by touching only the ONE per-feed cursor. (Note:
/// there is no compaction step yet that folds covered ids back into
/// `read_through`; the exception sets are expected to stay well under the cap.)
async fn project_entry_into_cursor(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    did: &str,
    entry_id: i64,
    read: bool,
    now: &str,
) -> Result<()> {
    // The entry's feed id → feed URL (the cursor key).
    let feed_id: Option<i64> = sqlx::query_scalar("SELECT feed_id FROM entries WHERE id = ?1")
        .bind(entry_id)
        .fetch_optional(&mut **tx)
        .await
        .with_context(|| format!("project_entry_into_cursor: feed_id for entry {entry_id}"))?;
    let feed_id = match feed_id {
        Some(f) => f,
        None => return Ok(()), // entry vanished mid-tx; nothing to project
    };
    let feed_url = match feed_url_for_id_tx(tx, feed_id).await? {
        Some(u) => u,
        None => return Ok(()),
    };

    let (read_through, read_ids, unread_ids) = cursor_sets(tx, did, &feed_url).await?;
    // read=true: id joins read_ids, leaves unread_ids. read=false: the inverse.
    let read_ids = json_id_set_toggle(&read_ids, entry_id, read);
    let unread_ids = json_id_set_toggle(&unread_ids, entry_id, !read);
    write_cursor_sets(
        tx,
        did,
        &feed_url,
        read_through.as_deref(),
        &read_ids,
        &unread_ids,
        now,
    )
    .await
}

/// Project a mark-all-feed-read/unread into that feed's single read cursor.
///
/// Every entry the caller subscribes to on `feed_id` is folded into the cursor
/// in one write: on mark-all-READ each id joins `read_ids` (and leaves
/// `unread_ids`); on mark-all-UNREAD the inverse. Still ONE per-feed cursor row
/// (batched), stamped + dirtied for the flusher.
async fn project_feed_into_cursor(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    did: &str,
    feed_id: i64,
    read: bool,
    now: &str,
) -> Result<()> {
    let feed_url = match feed_url_for_id_tx(tx, feed_id).await? {
        Some(u) => u,
        None => return Ok(()),
    };

    // The entry ids on this feed the caller is authorized for (subscribes to).
    let ids: Vec<i64> = sqlx::query_scalar(
        r#"
        SELECT e.id FROM entries e
        WHERE e.feed_id = ?2
          AND EXISTS (
              SELECT 1 FROM sub_ref sr
              WHERE sr.did = ?1 AND sr.feed_id = e.feed_id
          )
        "#,
    )
    .bind(did)
    .bind(feed_id)
    .fetch_all(&mut **tx)
    .await
    .with_context(|| format!("project_feed_into_cursor: entry ids for {did}/feed {feed_id}"))?;

    let (read_through, mut read_ids, mut unread_ids) = cursor_sets(tx, did, &feed_url).await?;
    for id in ids {
        read_ids = json_id_set_toggle(&read_ids, id, read);
        unread_ids = json_id_set_toggle(&unread_ids, id, !read);
    }
    write_cursor_sets(
        tx,
        did,
        &feed_url,
        read_through.as_deref(),
        &read_ids,
        &unread_ids,
        now,
    )
    .await
}

/// Test-only unbounded convenience wrappers over [`list_entries`].
///
/// Production code passes an explicit `limit`, because that is the whole point
/// of the change these replaced. Fixtures hold a handful of rows and asserting
/// on "the whole list" is what the tests actually mean, so they get a helper
/// with a stated ceiling instead of each spelling one out — and the ceiling is
/// high enough that a test hitting it is a broken fixture, not a truncation.
#[cfg(test)]
mod test_helpers {
    use super::*;

    /// Far above any fixture; a test that reaches it has a bug of its own.
    const FIXTURE_MAX: i64 = 10_000;

    pub(crate) async fn entries_for_feed(
        pool: &SqlitePool,
        did: &str,
        feed_id: i64,
    ) -> Result<Vec<EntryListRow>> {
        list_entries(pool, did, ListView::All, Some(&[feed_id]), FIXTURE_MAX, 0).await
    }

    pub(crate) async fn get_unread_for_did(
        pool: &SqlitePool,
        did: &str,
    ) -> Result<Vec<EntryListRow>> {
        list_entries(pool, did, ListView::Unread, None, FIXTURE_MAX, 0).await
    }

    pub(crate) async fn get_starred_for_did(
        pool: &SqlitePool,
        did: &str,
    ) -> Result<Vec<EntryListRow>> {
        list_entries(pool, did, ListView::Starred, None, FIXTURE_MAX, 0).await
    }
}

#[cfg(test)]
pub(crate) use test_helpers::{entries_for_feed, get_starred_for_did, get_unread_for_did};

/// Insert or update a per-`(did, feed_url)` read cursor, stamping `updated_at`.
/// The write path for local mark-read updates (and the seam a login-time PDS
/// merge would use, once that is wired).
pub async fn upsert_cursor(pool: &SqlitePool, cursor: &ReadCursor) -> Result<()> {
    sqlx::query(
        r#"
        INSERT INTO read_cursor
            (did, feed_url, read_through, read_ids, unread_ids, dirty, updated_at)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
        ON CONFLICT (did, feed_url) DO UPDATE SET
            read_through = excluded.read_through,
            read_ids     = excluded.read_ids,
            unread_ids   = excluded.unread_ids,
            dirty        = excluded.dirty,
            updated_at   = excluded.updated_at
        "#,
    )
    .bind(&cursor.did)
    .bind(&cursor.feed_url)
    .bind(&cursor.read_through)
    .bind(&cursor.read_ids)
    .bind(&cursor.unread_ids)
    .bind(cursor.dirty)
    .bind(&cursor.updated_at)
    .execute(pool)
    .await
    .with_context(|| {
        format!(
            "upsert_cursor failed for {}/{}",
            cursor.did, cursor.feed_url
        )
    })?;
    Ok(())
}

/// Fetch a single read cursor, if present.
pub async fn get_cursor(
    pool: &SqlitePool,
    did: &str,
    feed_url: &str,
) -> Result<Option<ReadCursor>> {
    let cursor = sqlx::query_as::<_, ReadCursor>(
        "SELECT * FROM read_cursor WHERE did = ?1 AND feed_url = ?2",
    )
    .bind(did)
    .bind(feed_url)
    .fetch_optional(pool)
    .await
    .context("get_cursor failed")?;
    Ok(cursor)
}

/// The flusher's hot query: every cursor with `dirty = 1` for a DID — the ones
/// whose read-state changed since the last batched PDS flush.
/// How many DIDs hold read-state that cannot currently be flushed: dirty
/// cursors with no OAuth session to send them with.
///
/// **The visible form of the parked state (#117).** The flusher deliberately
/// stops warning about these every round, and quiet-and-invisible would be a
/// worse bug than the noisy loop it replaces — so the count is surfaced on
/// `/admin/metrics`. A non-zero number is not itself an alarm: it is the normal
/// state of anyone signed out with unsynced reads. A number that only ever
/// grows is the thing to look at.
///
/// Rust-backend shaped: it asks about `oauth_session`, which is the Rust
/// backend's store. On the sidecar backend it over-reports, since those
/// sessions live in the sidecar's own database. Prod runs `rust` and the
/// sidecar is removed by #18.
pub async fn parked_readstate_dids(pool: &SqlitePool) -> Result<i64> {
    let row: (i64,) = sqlx::query_as(
        r#"
        SELECT COUNT(DISTINCT rc.did)
          FROM read_cursor rc
         WHERE rc.dirty = 1
           AND NOT EXISTS (SELECT 1 FROM oauth_session s WHERE s.sub = rc.did)
        "#,
    )
    .fetch_one(pool)
    .await
    .context("counting parked read-state DIDs")?;
    Ok(row.0)
}

pub async fn dirty_cursors(pool: &SqlitePool, did: &str) -> Result<Vec<ReadCursor>> {
    let cursors =
        sqlx::query_as::<_, ReadCursor>("SELECT * FROM read_cursor WHERE did = ?1 AND dirty = 1")
            .bind(did)
            .fetch_all(pool)
            .await
            .with_context(|| format!("dirty_cursors failed for {did}"))?;
    Ok(cursors)
}

// ---------------------------------------------------------------------------
// Network observations (the adoption probe's projection)
// ---------------------------------------------------------------------------

/// Record one relay's observation, keyed by `(key, source)` so each relay's
/// number is kept separately (non-archival relays legitimately disagree).
///
/// An upsert: the table is bounded forever at (metrics × relays) rows — two
/// today — so this can never grow the DB. It must stay an upsert and never
/// become a per-DID insert.
///
/// **A truncated observation never lowers a stored count.** A truncated walk
/// saw only part of the network, so a smaller number is evidence about the
/// *walk*, not about adoption. Without the guard, one slow run that managed a
/// single 500-repo page would overwrite a complete 2 000 and drag the published
/// "at least N" down — and because `latest_network_stat` takes the max across
/// sources, two relays behind the same operator degrade together, so `/about`
/// would sit at the lower figure until a full walk succeeded again. A COMPLETE
/// observation always wins, even when smaller (repos genuinely can disappear);
/// a truncated one may only ever raise the floor — and an EQUAL count raises
/// nothing, so it is rejected too. That is why the guard reads `<=` and not
/// `<`: the strict form let a truncated walk that merely matched the stored
/// number rewrite the row and flip `truncated` on, degrading "2 000" to "at
/// least 2 000" with no change in adoption.
pub async fn record_network_stat(pool: &SqlitePool, stat: &NetworkStat) -> Result<()> {
    sqlx::query(
        r#"
        INSERT INTO network_stat (key, source, value, truncated, observed_at)
        VALUES (?1, ?2, ?3, ?4, ?5)
        ON CONFLICT (key, source) DO UPDATE SET
            value       = excluded.value,
            truncated   = excluded.truncated,
            observed_at = excluded.observed_at
        WHERE NOT (excluded.truncated = 1 AND excluded.value <= network_stat.value)
        "#,
    )
    .bind(&stat.key)
    .bind(&stat.source)
    .bind(stat.value)
    .bind(stat.truncated)
    .bind(&stat.observed_at)
    .execute(pool)
    .await
    .with_context(|| {
        format!(
            "record_network_stat failed for {}/{}",
            stat.key, stat.source
        )
    })?;
    Ok(())
}

/// The highest observation for `key` across every relay — the number to surface
/// (`design/NETWORK-SPEC.md` §4.1: relays disagree; show the max). `None` when no
/// probe has ever succeeded.
pub async fn latest_network_stat(pool: &SqlitePool, key: &str) -> Result<Option<NetworkStat>> {
    let stat = sqlx::query_as::<_, NetworkStat>(
        "SELECT key, source, value, truncated, observed_at FROM network_stat \
         WHERE key = ?1 ORDER BY value DESC, observed_at DESC LIMIT 1",
    )
    .bind(key)
    .fetch_optional(pool)
    .await
    .with_context(|| format!("latest_network_stat failed for {key}"))?;
    Ok(stat)
}

/// Mark a cursor's PDS `readState` record as CREATED after the flush that first
/// created it, so subsequent flushes emit an `update` instead of another
/// `create`. Idempotent; a no-op if the row is gone.
pub async fn mark_cursor_pds_created(pool: &SqlitePool, did: &str, feed_url: &str) -> Result<()> {
    sqlx::query("UPDATE read_cursor SET pds_created = 1 WHERE did = ?1 AND feed_url = ?2")
        .bind(did)
        .bind(feed_url)
        .execute(pool)
        .await
        .with_context(|| format!("mark_cursor_pds_created failed for {did}/{feed_url}"))?;
    Ok(())
}

/// Set a cursor's `pds_created` flag to what the PDS was just observed to hold.
///
/// [`mark_cursor_pds_created`] only ever sets it, because a successful create is
/// the only event the flusher used to learn from. The read-state reconcile
/// (#241) learns from a listing, and a listing can say the record is GONE —
/// deleted by another client or a repo reset — so it needs the other direction
/// too, or every later flush sends `#update` to a key that does not exist.
pub async fn set_cursor_pds_created(
    pool: &SqlitePool,
    did: &str,
    feed_url: &str,
    created: bool,
) -> Result<()> {
    sqlx::query("UPDATE read_cursor SET pds_created = ?3 WHERE did = ?1 AND feed_url = ?2")
        .bind(did)
        .bind(feed_url)
        .bind(created)
        .execute(pool)
        .await
        .with_context(|| format!("set_cursor_pds_created failed for {did}/{feed_url}"))?;
    Ok(())
}

/// Clear the `dirty` flag on a cursor after a successful PDS flush — but ONLY if
/// the row still carries the exact `flushed_updated_at` snapshot we flushed.
///
/// The flusher reads a cursor, sends it to the PDS (a network round-trip), then
/// clears `dirty`. A concurrent [`upsert_cursor`] (a fresh mark-read) can land
/// DURING that in-flight write, bumping `updated_at` and re-setting `dirty = 1`
/// for reads that were NOT in the flushed snapshot. An unconditional
/// `SET dirty = 0` would silently drop those reads. Guarding on the snapshot's
/// `updated_at` makes this a compare-and-swap: if `updated_at` changed under us,
/// zero rows update, the row stays dirty, and it re-flushes next round.
pub async fn clear_cursor_dirty(
    pool: &SqlitePool,
    did: &str,
    feed_url: &str,
    flushed_updated_at: &str,
) -> Result<()> {
    sqlx::query(
        "UPDATE read_cursor SET dirty = 0 \
         WHERE did = ?1 AND feed_url = ?2 AND updated_at = ?3",
    )
    .bind(did)
    .bind(feed_url)
    .bind(flushed_updated_at)
    .execute(pool)
    .await
    .context("clear_cursor_dirty failed")?;
    Ok(())
}

/// Every cursor of `did` that is NOT dirty — the ones a flush round does not
/// write, but whose PDS record another client may have moved on (#246).
pub async fn clean_cursors(pool: &SqlitePool, did: &str) -> Result<Vec<ReadCursor>> {
    sqlx::query_as::<_, ReadCursor>("SELECT * FROM read_cursor WHERE did = ?1 AND dirty = 0")
        .bind(did)
        .fetch_all(pool)
        .await
        .with_context(|| format!("clean_cursors failed for {did}"))
}

// ---------------------------------------------------------------------------
// Read-state ids at the PDS boundary (#246)
// ---------------------------------------------------------------------------
//
// Locally, `read_ids` / `unread_ids` hold `entries.id` row ids, and ~every read
// query joins on them. A row id means nothing on another instance — or on a
// fresh database of this one — so the `readState` record carries entry GUIDs
// instead, and these two helpers translate at the boundary. Both are ONE
// query over a `json_each` of the whole set, not one per id.

/// The item ids of `ids` among `feed_url`'s entries, by the rule in
/// `docs/lexicon.md`: the stored `guid` for a row whose guid is the
/// publisher's id (or a standard.site URI, or a `long-guid` stand-in), and the
/// `url` for a row whose guid FeatherReader synthesized (#287). An id with no
/// entry (swept, or never on this feed) is absent from the map, and so is a
/// synthesized row with no `url` — an item with neither an id nor a link has
/// no portable name, and is covered only by `readThrough`.
///
/// Each item id comes with when `did` last marked that row read or unread
/// (`entry_state.read_marked_at`, which a star does not move; `None` when no
/// mark time is known). Several
/// rows can share one link, and the flush needs the stamps to decide which
/// side of the record an id shared by a read and an unread row belongs on.
pub async fn guids_for_entry_ids(
    pool: &SqlitePool,
    did: &str,
    feed_url: &str,
    ids: &[i64],
) -> Result<std::collections::HashMap<i64, ItemRef>> {
    if ids.is_empty() {
        return Ok(std::collections::HashMap::new());
    }
    let json = serde_json::to_string(ids).context("encoding entry ids")?;
    let rows: Vec<(i64, String, Option<String>)> = sqlx::query_as(
        r#"
        SELECT e.id,
               CASE WHEN e.guid_synthesized = 1 THEN e.url ELSE e.guid END,
               s.read_marked_at
        FROM json_each(?2) j
        JOIN entries e ON e.id = j.value
        JOIN feeds f ON f.id = e.feed_id
        LEFT JOIN entry_state s ON s.entry_id = e.id AND s.did = ?3
        WHERE f.url = ?1
          -- 2 = a link shared within one fetch: no item id, so local-only.
          AND (e.guid_synthesized = 0 OR (e.guid_synthesized = 1 AND e.url IS NOT NULL))
        "#,
    )
    .bind(feed_url)
    .bind(json)
    .bind(did)
    .fetch_all(pool)
    .await
    .with_context(|| format!("guids_for_entry_ids failed for {feed_url}"))?;
    Ok(rows
        .into_iter()
        .map(|(row, id, marked_at)| (row, ItemRef { id, marked_at }))
        .collect())
}

/// An item id and when the reader last marked the row it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemRef {
    pub id: String,
    /// The row's `entry_state.read_marked_at`, when it has one.
    pub marked_at: Option<String>,
}

/// A local entry a remote GUID resolved to: its row id, and `did`'s
/// `entry_state` for it as it was when resolved.
///
/// The state is also the snapshot [`import_remote_read_state`] re-checks: a
/// decision made from it is applied only while it still holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuidEntry {
    pub id: i64,
    /// Whether `did` has it read here.
    pub read: bool,
    /// Its `entry_state.updated_at`; `None` when it has no `entry_state` row.
    pub updated_at: Option<String>,
}

/// Resolve incoming item ids against `feed_url`'s entries, with `did`'s read
/// state for each row. Keyed by the INCOMING id. An id matches a row whose
/// `guid` equals it — the publisher's id, a standard.site URI, a `long-guid`
/// stand-in, or the feed-rs hash a build before #287 wrote for a link-only
/// item — or, for a row whose guid FeatherReader synthesized, whose `url`
/// equals it. Several rows can share a `url` (a title edit on an id-less item
/// makes a second row), so each id maps to every row it names. An id with no
/// row is absent from the map; the caller decides what that means.
///
/// The ids go in as a JSON array of STRINGS, so an all-digit id compares as
/// text and can never be mistaken for a row id. `url` is compared exactly, as
/// stored: no normalisation on either side (docs/lexicon.md).
pub async fn entries_for_guids(
    pool: &SqlitePool,
    did: &str,
    feed_url: &str,
    guids: &[String],
) -> Result<std::collections::HashMap<String, Vec<GuidEntry>>> {
    if guids.is_empty() {
        return Ok(std::collections::HashMap::new());
    }
    let json = serde_json::to_string(guids).context("encoding guids")?;
    let rows: Vec<(String, i64, i64, Option<String>)> = sqlx::query_as(
        r#"
        SELECT j.value AS item_id, e.id, COALESCE(s.read, 0) AS read, s.updated_at
        FROM json_each(?3) j
        JOIN entries e ON e.guid = j.value
        JOIN feeds f ON f.id = e.feed_id
        LEFT JOIN entry_state s ON s.entry_id = e.id AND s.did = ?1
        WHERE f.url = ?2
        UNION
        SELECT j.value, e.id, COALESCE(s.read, 0), s.updated_at
        FROM json_each(?3) j
        JOIN feeds f ON f.url = ?2
        JOIN entries e ON e.feed_id = f.id AND e.guid_synthesized = 1 AND e.url = j.value
        LEFT JOIN entry_state s ON s.entry_id = e.id AND s.did = ?1
        ORDER BY 2
        "#,
    )
    .bind(did)
    .bind(feed_url)
    .bind(json)
    .fetch_all(pool)
    .await
    .with_context(|| format!("entries_for_guids failed for {did}/{feed_url}"))?;
    let mut out: std::collections::HashMap<String, Vec<GuidEntry>> =
        std::collections::HashMap::new();
    for (item_id, id, read, updated_at) in rows {
        out.entry(item_id).or_default().push(GuidEntry {
            id,
            read: read == 1,
            updated_at,
        });
    }
    Ok(out)
}

/// `did`'s UNREAD dated entries on `feed_url` published at or before
/// `read_through`, each with its `read_marked_at` (when it was last marked
/// read or unread here; `None` if never). What a remote record's
/// `readThrough` covers (#287 PR 3): it is compared against the published date
/// only, so an undated entry is never among them; and only an entry the
/// writer can have seen — fetched here at or before `known_at` (the record's
/// `updatedAt`), or in this instance's first fetch of the feed
/// (`feeds.first_fetched_at`, its starting backlog, which is what lets a fresh
/// database import). A back-dated post that arrives in a LATER poll is never
/// covered. Both bounds are in the stored form, second-precision UTC.
pub async fn unread_entries_published_through(
    pool: &SqlitePool,
    did: &str,
    feed_url: &str,
    read_through: &str,
    known_at: &str,
) -> Result<Vec<(GuidEntry, Option<String>)>> {
    let rows: Vec<(i64, i64, Option<String>, Option<String>)> = sqlx::query_as(
        r#"
        SELECT e.id, COALESCE(s.read, 0), s.updated_at, s.read_marked_at
        FROM entries e
        JOIN feeds f ON f.id = e.feed_id
        LEFT JOIN entry_state s ON s.entry_id = e.id AND s.did = ?1
        WHERE f.url = ?2
          AND e.published IS NOT NULL AND e.published <= ?3
          AND (e.fetched_at <= ?4 OR e.fetched_at <= f.first_fetched_at)
          AND COALESCE(s.read, 0) = 0
        ORDER BY e.id
        "#,
    )
    .bind(did)
    .bind(feed_url)
    .bind(read_through)
    .bind(known_at)
    .fetch_all(pool)
    .await
    .with_context(|| format!("unread_entries_published_through failed for {did}/{feed_url}"))?;
    Ok(rows
        .into_iter()
        .map(|(id, read, updated_at, marked)| {
            (
                GuidEntry {
                    id,
                    read: read == 1,
                    updated_at,
                },
                marked,
            )
        })
        .collect())
}

/// Apply read / unread state learned from the PDS to `did`'s entries on
/// `feed_url`, and project it into the cursor — WITHOUT changing the cursor's
/// `dirty` flag. Returns how many entries were written.
///
/// **`entry_state` is what is written**, because it is what every local view
/// reads; `read_cursor` is a projection of it, kept in step here exactly as
/// [`mark_read`] keeps it. Writing cursor ids alone would show nothing read.
///
/// **Why the flag is preserved.** An import is not a local change: what it
/// brings in is already on the PDS. Dirtying a clean cursor would make the
/// next round write the same reads straight back — a write per import, for
/// nothing. A dirty cursor stays dirty, and is written this round anyway.
///
/// **Each imported row's `read_marked_at` is `remote_updated_at`** (in UTC),
/// not the import time: the mark is the other instance's, made then. Without
/// it the import would look like the newest mark and beat a genuinely later
/// local one when an item id shared by several rows is placed on a side.
///
/// **`updated_at` becomes the later of the cursor's own and `remote_updated_at`
/// — never the import time.** `updated_at` is when the cursor's CONTENT last
/// changed: it is written as the record's `updatedAt`, and the merge compares
/// it against other records to settle read/unread conflicts. Stamping "now"
/// made an import look newer than state it had not seen: an older read,
/// imported after another instance's newer unread, then beat that unread, and
/// that instance's record no longer looked newer than this cursor, so it was
/// never imported here either. A local mark-read still stamps "now", because
/// that change IS made now.
///
/// It is also the row version the flusher's conditional dirty-clear compares
/// ([`clear_cursor_dirty`]). That still holds: the flusher re-reads the row
/// after an import, so its snapshot is the imported row whatever the stamp,
/// and a mark-read during the PDS write stamps "now", which differs from it.
/// (Two writes in the same second share a stamp; that was already so.) A later
/// round does not re-import the same record: it is no longer newer than the
/// cursor.
///
/// **Each entry is written only if its `entry_state` is still what the
/// caller decided from** — the [`GuidEntry`] it passes, from
/// [`entries_for_guids`]. The decision and this write are separate
/// transactions, and the flush's PDS round trips sit between them; a reader
/// marking the entry in that window made a change newer than the remote
/// record, which must not be overwritten by it. That entry is skipped, and the
/// next round decides again from the new state.
///
/// The snapshot is the pair (`read`, `updated_at`), with no row matching only
/// no row. `updated_at` alone is second-precision, so a flip within the same
/// second as the snapshot's write would match it; `read` catches the flip.
/// What the pair can miss is a write that leaves `read` as it was in the same
/// second as the row's previous one (unread, then explicitly unread, within
/// one second) — accepted as that narrow.
///
/// Authorized like [`mark_read`]: only entries of a feed `did` subscribes to
/// (`sub_ref`) are touched. A cursor row that no longer exists is left alone.
pub async fn import_remote_read_state(
    pool: &SqlitePool,
    did: &str,
    feed_url: &str,
    read: &[GuidEntry],
    unread: &[GuidEntry],
    remote_updated_at: &str,
) -> Result<usize> {
    if read.is_empty() && unread.is_empty() {
        return Ok(0);
    }
    let now = now_rfc3339();
    let mut tx = pool
        .begin()
        .await
        .context("begin import_remote_read_state tx")?;
    let row: Option<(bool, String)> = sqlx::query_as(
        "SELECT dirty, updated_at FROM read_cursor WHERE did = ?1 AND feed_url = ?2",
    )
    .bind(did)
    .bind(feed_url)
    .fetch_optional(&mut *tx)
    .await
    .with_context(|| format!("import_remote_read_state: cursor for {did}/{feed_url}"))?;
    let Some((dirty, updated_at)) = row else {
        return Ok(0);
    };
    let stamp = later_timestamp(&updated_at, remote_updated_at);
    // The read/unread mark is the remote record's own time, in UTC, so it
    // compares with local marks as instants. An unparseable one is no known
    // time (NULL), never "now".
    let remote_marked_at = crate::time::parse_rfc3339(remote_updated_at).map(utc_timestamp);

    let (read_through, mut read_ids, mut unread_ids) = cursor_sets(&mut tx, did, feed_url).await?;
    let mut written = 0;
    for (entries, value) in [(read, true), (unread, false)] {
        if entries.is_empty() {
            continue;
        }
        let snapshot: Vec<serde_json::Value> = entries
            .iter()
            .map(|e| serde_json::json!({ "id": e.id, "read": e.read, "at": e.updated_at }))
            .collect();
        let json = serde_json::to_string(&snapshot).context("encoding entry snapshots")?;
        // `IS`, not `=`: no row on both sides (NULL, NULL) is a match.
        let authorized: Vec<i64> = sqlx::query_scalar(
            r#"
            INSERT INTO entry_state (did, entry_id, read, starred, updated_at, read_marked_at)
            SELECT ?1, e.id, ?3, 0, ?4, ?6
            FROM json_each(?5) j
            JOIN entries e ON e.id = json_extract(j.value, '$.id')
            JOIN feeds f ON f.id = e.feed_id
            LEFT JOIN entry_state s ON s.did = ?1 AND s.entry_id = e.id
            WHERE f.url = ?2
              AND EXISTS (
                  SELECT 1 FROM sub_ref sr
                  WHERE sr.did = ?1 AND sr.feed_id = e.feed_id
              )
              AND COALESCE(s.read, 0) = json_extract(j.value, '$.read')
              AND s.updated_at IS json_extract(j.value, '$.at')
            ON CONFLICT (did, entry_id) DO UPDATE SET
                read           = excluded.read,
                updated_at     = excluded.updated_at,
                read_marked_at = excluded.read_marked_at
            RETURNING entry_id
            "#,
        )
        .bind(did)
        .bind(feed_url)
        .bind(value)
        .bind(&now)
        .bind(json)
        .bind(remote_marked_at.as_deref())
        .fetch_all(&mut *tx)
        .await
        .with_context(|| format!("import_remote_read_state failed for {did}/{feed_url}"))?;
        for id in &authorized {
            read_ids = json_id_set_toggle(&read_ids, *id, value);
            unread_ids = json_id_set_toggle(&unread_ids, *id, !value);
        }
        written += authorized.len();
    }
    if written > 0 {
        write_cursor_sets(
            &mut tx,
            did,
            feed_url,
            read_through.as_deref(),
            &read_ids,
            &unread_ids,
            &stamp,
        )
        .await?;
        sqlx::query("UPDATE read_cursor SET dirty = ?3 WHERE did = ?1 AND feed_url = ?2")
            .bind(did)
            .bind(feed_url)
            .bind(dirty)
            .execute(&mut *tx)
            .await
            .with_context(|| format!("import_remote_read_state: dirty for {did}/{feed_url}"))?;
    }
    tx.commit()
        .await
        .context("commit import_remote_read_state tx")?;
    Ok(written)
}

/// The later of two RFC 3339 instants, compared as instants. `local` is kept
/// as written when it is not earlier; `remote` — from any client, with any
/// offset or precision — is normalised to UTC `...Z` when it wins. An
/// unparseable `remote` never wins.
pub(crate) fn later_timestamp(local: &str, remote: &str) -> String {
    let parse = |s: &str| crate::time::parse_rfc3339(s);
    match (parse(local), parse(remote)) {
        (Some(l), Some(r)) if r > l => utc_timestamp(r),
        (None, Some(r)) => utc_timestamp(r),
        _ => local.to_string(),
    }
}

fn utc_timestamp(t: crate::time::Timestamp) -> String {
    t.rfc3339_auto()
}

/// Create a CLEAN cursor for `did` on `feed_url`, stamped `updated_at`, if
/// `did` subscribes to the feed and has no cursor for it yet. Returns whether
/// one was created.
///
/// For a feed whose `readState` record is on the PDS but which has never been
/// read on this database — every feed but the ones read here, on a fresh one
/// (#246). The record exists, so `pds_created` is set; nothing local changed,
/// so it is not dirty; and `updated_at` is the record's, so the import that
/// follows is not mistaken for something newer than the record.
///
/// `updated_at` must be RFC 3339; an unparseable one creates nothing.
pub async fn create_clean_cursor(
    pool: &SqlitePool,
    did: &str,
    feed_url: &str,
    updated_at: &str,
) -> Result<bool> {
    let Some(at) = crate::time::parse_rfc3339(updated_at) else {
        return Ok(false);
    };
    let res = sqlx::query(
        r#"
        INSERT INTO read_cursor
            (did, feed_url, read_through, read_ids, unread_ids, dirty, pds_created, updated_at)
        SELECT ?1, f.url, NULL, '[]', '[]', 0, 1, ?3
        FROM feeds f
        WHERE f.url = ?2
          AND EXISTS (
              SELECT 1 FROM sub_ref sr
              WHERE sr.did = ?1 AND sr.feed_id = f.id
          )
        ON CONFLICT (did, feed_url) DO NOTHING
        "#,
    )
    .bind(did)
    .bind(feed_url)
    .bind(utc_timestamp(at))
    .execute(pool)
    .await
    .with_context(|| format!("create_clean_cursor failed for {did}/{feed_url}"))?;
    Ok(res.rows_affected() > 0)
}

// ---------------------------------------------------------------------------
// Closed-beta invite gate (beta_access + invite_codes)
// ---------------------------------------------------------------------------
//
// Ported in SHAPE from a prior Go beta-gate (RedeemCode / CreateInviteCode /
// code_gen) but deliberately trimmed for FeatherReader's before-public
// experiment: NO viral invite-budget tree, NO generation cap, NO waitlist /
// invite-request table, and SQLite instead of Mongo. A code is minted by an
// existing member (or admin), and redeeming it grants a seat while seats remain
// under the configured cap.

/// Unix-epoch seconds for "now" — the integer time base for the beta tables.
pub(crate) fn now_unix() -> i64 {
    crate::time::now().as_second()
}

/// The invite-code alphabet: uppercase letters + digits with the
/// visually-ambiguous glyphs removed (`I`, `O`, `0`, `1`) so a code read aloud
/// or copied by hand is unambiguous.
const CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// Human-facing prefix so a FeatherReader invite code is recognisable at a
/// glance.
const CODE_PREFIX: &str = "FEATHER-";

/// Number of random characters after the prefix.
const CODE_BODY_LEN: usize = 8;

/// Generate a random, unguessable invite code of the form `FEATHER-XXXXXXXX`.
///
/// Draws from the OS CSPRNG (`getrandom`) and maps each byte onto
/// `CODE_ALPHABET` via rejection sampling so the alphabet distribution is
/// uniform (no modulo bias). Infallible in practice; a `getrandom` failure
/// (no entropy source) propagates as an error rather than a weak code.
pub fn generate_invite_code() -> Result<String> {
    let n = CODE_ALPHABET.len() as u16; // 31
                                        // Largest multiple of `n` that fits in a byte; bytes at or above it are
                                        // rejected so every accepted byte maps uniformly onto the alphabet.
    let limit = 256 / n * n; // 256 - (256 % n)
    let mut out = String::with_capacity(CODE_PREFIX.len() + CODE_BODY_LEN);
    out.push_str(CODE_PREFIX);
    let mut got = 0;
    let mut buf = [0u8; 1];
    while got < CODE_BODY_LEN {
        getrandom::fill(&mut buf).context("getrandom failed while minting invite code")?;
        let b = buf[0] as u16;
        if b < limit {
            out.push(CODE_ALPHABET[(b % n) as usize] as char);
            got += 1;
        }
    }
    Ok(out)
}

/// Whether a DID currently holds a beta seat.
pub async fn has_beta_access(pool: &SqlitePool, did: &str) -> Result<bool> {
    let row = sqlx::query("SELECT 1 FROM beta_access WHERE did = ?1")
        .bind(did)
        .fetch_optional(pool)
        .await
        .with_context(|| format!("has_beta_access failed for {did}"))?;
    Ok(row.is_some())
}

/// Count the beta seats currently granted — the numerator checked against the
/// configured cap on redeem.
pub async fn count_beta_access(pool: &SqlitePool) -> Result<i64> {
    let row = sqlx::query("SELECT COUNT(*) AS n FROM beta_access")
        .fetch_one(pool)
        .await
        .context("count_beta_access failed")?;
    Ok(row.get::<i64, _>("n"))
}

/// Count `active`, unexpired invite codes — the outstanding-but-unredeemed seats
/// a bot has already promised. Added to [`count_beta_access`] this is the "seats
/// committed" figure the bot mint path (`POST /bot/claims`) checks against the
/// cap, so it doesn't over-promise more claims than seats remain (the redeem-time
/// cap in [`redeem_code`] is the hard backstop; this avoids telling a follower
/// "you're in" for a seat that will be full by the time they claim it).
pub async fn count_active_codes(pool: &SqlitePool) -> Result<i64> {
    let now = now_unix();
    let row = sqlx::query(
        "SELECT COUNT(*) AS n FROM invite_codes WHERE status = 'active' AND expires_at >= ?1",
    )
    .bind(now)
    .fetch_one(pool)
    .await
    .context("count_active_codes failed")?;
    Ok(row.get::<i64, _>("n"))
}

/// Grant a beta seat directly (admin / seed path — no code consumed). Idempotent
/// on `did` (re-granting updates the row rather than erroring).
pub async fn grant_access(
    pool: &SqlitePool,
    did: &str,
    handle: Option<&str>,
    granted_by: &str,
    invite_code_used: Option<&str>,
) -> Result<()> {
    sqlx::query(
        r#"
        INSERT INTO beta_access (did, handle, granted_by, granted_at, invite_code_used)
        VALUES (?1, ?2, ?3, ?4, ?5)
        ON CONFLICT (did) DO UPDATE SET
            handle           = COALESCE(excluded.handle, beta_access.handle),
            granted_by       = excluded.granted_by,
            invite_code_used = COALESCE(excluded.invite_code_used, beta_access.invite_code_used)
        "#,
    )
    .bind(did)
    .bind(handle)
    .bind(granted_by)
    .bind(now_unix())
    .bind(invite_code_used)
    .execute(pool)
    .await
    .with_context(|| format!("grant_access failed for {did}"))?;
    Ok(())
}

/// Mint a new `active` invite code owned by `creator_did`, expiring `ttl_secs`
/// from now. Returns the generated code string. The browser/admin path leaves the
/// bot idempotency key (`intended_did`) NULL; see [`mint_code_for_did`] for the
/// bot path that records the target follower.
pub async fn mint_code(pool: &SqlitePool, creator_did: &str, ttl_secs: i64) -> Result<String> {
    mint_code_inner(pool, creator_did, ttl_secs, None).await
}

/// Like [`mint_code`] but records the follower `intended_did` the code is minted
/// FOR, so a later `POST /bot/claims` for the same DID can return the SAME code
/// (see [`find_active_code_for_did`]) rather than minting a duplicate. This is the
/// app-side idempotency backstop that survives a bot-host state loss.
pub async fn mint_code_for_did(
    pool: &SqlitePool,
    creator_did: &str,
    ttl_secs: i64,
    intended_did: &str,
) -> Result<String> {
    mint_code_inner(pool, creator_did, ttl_secs, Some(intended_did)).await
}

async fn mint_code_inner(
    pool: &SqlitePool,
    creator_did: &str,
    ttl_secs: i64,
    intended_did: Option<&str>,
) -> Result<String> {
    let code = generate_invite_code()?;
    let now = now_unix();
    let expires_at = now.saturating_add(ttl_secs.max(0));
    sqlx::query(
        r#"
        INSERT INTO invite_codes
            (code, creator_did, status, invitee_did, intended_did, created_at, expires_at, redeemed_at)
        VALUES (?1, ?2, 'active', NULL, ?3, ?4, ?5, NULL)
        "#,
    )
    .bind(&code)
    .bind(creator_did)
    .bind(intended_did)
    .bind(now)
    .bind(expires_at)
    .execute(pool)
    .await
    .with_context(|| format!("mint_code failed for creator {creator_did}"))?;
    Ok(code)
}

/// Does this error chain represent the partial-unique-index conflict raised when
/// a SECOND active claim is minted for a DID that already has one
/// (`idx_invite_codes_intended_active`)? The web layer uses this to recover from a
/// lost mint race (S4): on a conflict it re-reads the winner's code instead of
/// 500-ing. Matches on the sqlx `Database` error's UNIQUE-constraint code (SQLite
/// 2067 / primary 19) AND the offending COLUMN in the message
/// (`invite_codes.intended_did` — SQLite names the column(s), not the index), so an
/// unrelated constraint violation (e.g. the `code` PRIMARY KEY) is NOT swallowed.
pub fn is_intended_active_conflict(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(sqlx::Error::Database(db)) = cause.downcast_ref::<sqlx::Error>() {
            let msg = db.message();
            // SQLite reports UNIQUE violations with (primary) code 19 /
            // (extended) 2067; the message names the offending column(s), e.g.
            // "UNIQUE constraint failed: invite_codes.intended_did".
            let is_unique = db.code().as_deref() == Some("2067")
                || db.code().as_deref() == Some("19")
                || msg.contains("UNIQUE constraint failed");
            // Scope to the intended_did index specifically. Only that index and the
            // `code` PRIMARY KEY can raise a UNIQUE error here; the partial unique
            // index is the only one over `intended_did`, so the column reference
            // uniquely identifies it.
            if is_unique && msg.contains("invite_codes.intended_did") {
                return true;
            }
        }
    }
    false
}

/// The `code` of an outstanding (`active`, unexpired) invite minted FOR the
/// follower `intended_did`, if one exists — the app-side idempotency lookup for
/// `POST /bot/claims`. `Some(code)` means "return this existing code, do NOT mint
/// a second"; `None` means "no live code for this DID — mint one".
///
/// S3 — this lookup ONLY returns `active`, UNEXPIRED codes; once a code passes
/// `expires_at` (or `expire_old_codes` flips it to `expired`) this returns `None`,
/// so the next `POST /bot/claims` MINTS A FRESH code for the DID. There is no
/// in-place "refresh" of an expired code (the partial-unique index only constrains
/// `active` rows, so a fresh mint after expiry is allowed). The bot then re-posts:
/// its record rkey is deterministic per DID, so the existing skeet is UPDATED in
/// place with the new claim URL (see the bot's `reconcile_stale_record`, S1) rather
/// than a second skeet being posted. NOTE: a bot-`delivered` follower whose link
/// expired UNCLAIMED is only re-minted if the bot re-processes that DID (a re-seen
/// follow, a `waitlisted` retry, or a bot-store reset); manual recovery is to clear
/// the bot's `handled` row for that DID so the next cycle re-mints + re-posts.
/// If several live codes somehow exist (a race), the soonest-expiring is returned.
pub async fn find_active_code_for_did(
    pool: &SqlitePool,
    intended_did: &str,
) -> Result<Option<String>> {
    let now = now_unix();
    let row = sqlx::query(
        "SELECT code FROM invite_codes
         WHERE intended_did = ?1 AND status = 'active' AND expires_at >= ?2
         ORDER BY expires_at ASC
         LIMIT 1",
    )
    .bind(intended_did)
    .bind(now)
    .fetch_optional(pool)
    .await
    .with_context(|| format!("find_active_code_for_did failed for {intended_did}"))?;
    Ok(row.map(|r| r.get::<String, _>("code")))
}

/// Atomically redeem an invite code for `did`, granting a beta seat.
///
/// Runs entirely in one transaction so the capacity check and the seat grant
/// cannot race (two redeems can't both slip past a `cap - 1` count). Steps:
/// 1. verify the code exists, is `active`, and is not past `expires_at`;
/// 2. verify the current seat count is `< cap`;
/// 3. flip the code `active`→`redeemed` (stamping `invitee_did` + `redeemed_at`);
/// 4. insert the `beta_access` row.
///
/// On a policy failure returns the matching [`RedeemError`] (the tx rolls back);
/// a real SQLite error propagates as the outer [`anyhow::Error`].
pub async fn redeem_code(
    pool: &SqlitePool,
    code: &str,
    did: &str,
    handle: Option<&str>,
    cap: i64,
) -> Result<std::result::Result<(), RedeemError>> {
    let now = now_unix();
    let mut tx = pool.begin().await.context("begin redeem_code tx")?;

    // Take the write lock at the START of the transaction. sqlx issues a plain
    // deferred BEGIN, so without this the capacity SELECT below runs under a read
    // snapshot: two concurrent redeems could both pass the gate, and the loser's
    // later UPDATE would fail with SQLITE_BUSY_SNAPSHOT (which busy_timeout does
    // NOT retry) — an opaque error instead of a clean CapacityFull. A leading
    // no-op write against the target row acquires the RESERVED lock immediately
    // (SQLite locks on any write statement, even one matching zero rows), so the
    // second redeem blocks on the first, then reads the post-commit seat count
    // and returns CapacityFull. (The cap already held via snapshot isolation;
    // this upgrades the failure mode from a hard error to the right one.)
    sqlx::query("UPDATE invite_codes SET status = status WHERE code = ?1")
        .bind(code)
        .execute(&mut *tx)
        .await
        .context("redeem_code: acquire write lock")?;

    // 1. Look the code up.
    let row =
        sqlx::query("SELECT status, expires_at, intended_did FROM invite_codes WHERE code = ?1")
            .bind(code)
            .fetch_optional(&mut *tx)
            .await
            .context("redeem_code: lookup")?;
    let row = match row {
        Some(r) => r,
        None => return Ok(Err(RedeemError::NotFound)),
    };
    let status: String = row.get("status");
    let expires_at: i64 = row.get("expires_at");
    let intended_did: Option<String> = row.get("intended_did");

    // DID-binding gate (blocker B2). A bot-minted claim link is posted PUBLICLY
    // with a non-confidential token, so anyone who sees a follower's reply could
    // redeem it with a throwaway account — defeating the follow-gate, the daily
    // sybil budget, and the rate limit. When the code was minted FOR a specific
    // follower (`intended_did IS NOT NULL`), only that DID may redeem it; anyone
    // else gets a `NotFound` (indistinguishable from a bad code — no oracle).
    // Codes with a NULL `intended_did` (admin/browser-minted) stay open, as
    // before — those are meant to be sharable.
    if let Some(bound) = intended_did.as_deref() {
        if bound != did {
            return Ok(Err(RedeemError::NotFound));
        }
    }

    // Status gate: only an `active` code is redeemable. Anything already
    // redeemed/revoked is "already redeemed" from the redeemer's view; an
    // `expired` status (or a past expiry) is "expired".
    if status == "expired" || now > expires_at {
        return Ok(Err(RedeemError::Expired));
    }
    if status != "active" {
        return Ok(Err(RedeemError::AlreadyRedeemed));
    }

    // 2. Capacity gate (inside the tx so it can't race a concurrent redeem).
    let count: i64 = sqlx::query("SELECT COUNT(*) AS n FROM beta_access")
        .fetch_one(&mut *tx)
        .await
        .context("redeem_code: count")?
        .get("n");
    if count >= cap {
        return Ok(Err(RedeemError::CapacityFull));
    }

    // 3. Flip the code active→redeemed. The `status = 'active'` guard in the
    // WHERE makes this a compare-and-swap: if a concurrent tx already flipped it
    // (despite the read above), zero rows change and we treat it as redeemed.
    let flipped = sqlx::query(
        r#"
        UPDATE invite_codes
        SET status = 'redeemed', invitee_did = ?2, redeemed_at = ?3
        WHERE code = ?1 AND status = 'active'
        "#,
    )
    .bind(code)
    .bind(did)
    .bind(now)
    .execute(&mut *tx)
    .await
    .context("redeem_code: flip")?;
    if flipped.rows_affected() == 0 {
        return Ok(Err(RedeemError::AlreadyRedeemed));
    }

    // 4. Grant the seat.
    sqlx::query(
        r#"
        INSERT INTO beta_access (did, handle, granted_by, granted_at, invite_code_used)
        VALUES (?1, ?2, ?3, ?4, ?5)
        ON CONFLICT (did) DO UPDATE SET
            handle           = COALESCE(excluded.handle, beta_access.handle),
            invite_code_used = excluded.invite_code_used
        "#,
    )
    .bind(did)
    .bind(handle)
    // granted_by is the code's creator; look it up in-tx to keep provenance.
    .bind(
        sqlx::query("SELECT creator_did FROM invite_codes WHERE code = ?1")
            .bind(code)
            .fetch_one(&mut *tx)
            .await
            .context("redeem_code: creator lookup")?
            .get::<String, _>("creator_did"),
    )
    .bind(now)
    .bind(code)
    .execute(&mut *tx)
    .await
    .context("redeem_code: grant")?;

    tx.commit().await.context("commit redeem_code tx")?;
    Ok(Ok(()))
}

/// Sweep: flip every `active` code whose `expires_at` is in the past to
/// `expired`. Returns the number of codes expired. Called periodically by the
/// scheduler.
pub async fn expire_old_codes(pool: &SqlitePool) -> Result<u64> {
    let now = now_unix();
    let res = sqlx::query(
        "UPDATE invite_codes SET status = 'expired' WHERE status = 'active' AND expires_at < ?1",
    )
    .bind(now)
    .execute(pool)
    .await
    .context("expire_old_codes failed")?;
    Ok(res.rows_affected())
}

/// Seed the admin-bootstrap DIDs: for each, insert a `beta_access` row
/// (`granted_by = 'admin'`) if one does not already exist. Idempotent — an
/// existing seat is left untouched. Returns how many new seats were created.
pub async fn ensure_seed(pool: &SqlitePool, dids: &[String]) -> Result<u64> {
    let mut tx = pool.begin().await.context("begin ensure_seed tx")?;
    let now = now_unix();
    let mut created = 0u64;
    for did in dids {
        let res = sqlx::query(
            r#"
            INSERT INTO beta_access (did, handle, granted_by, granted_at, invite_code_used)
            VALUES (?1, NULL, 'admin', ?2, NULL)
            ON CONFLICT (did) DO NOTHING
            "#,
        )
        .bind(did)
        .bind(now)
        .execute(&mut *tx)
        .await
        .with_context(|| format!("ensure_seed insert failed for {did}"))?;
        created += res.rows_affected();
    }
    tx.commit().await.context("commit ensure_seed tx")?;
    Ok(created)
}

/// The row counts purged by [`purge_did_data`], for a confirmable success
/// message and for assertions in tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PurgeCounts {
    /// `entry_state` rows removed (per-DID read/star flags).
    pub entry_state: u64,
    /// `read_cursor` rows removed (per-DID per-feed read cursors).
    pub read_cursor: u64,
    /// `sub_ref` rows removed (the DID's subscription projection).
    pub sub_ref: u64,
    /// `beta_access` rows removed (the DID's closed-beta seat: 0 or 1).
    pub beta_access: u64,
    /// `invite_codes` rows removed (codes this DID *created*).
    pub invite_codes: u64,
    /// `oauth_state` rows removed (the DID's in-flight logins: sealed PKCE
    /// verifier and DPoP key, #259).
    pub oauth_state: u64,
    /// `invite_codes` rows *scrubbed* (the code this DID *redeemed* to join —
    /// its `invitee_did` back-reference cleared to NULL, row kept).
    pub invitee_scrubbed: u64,
    /// `beta_access` rows *scrubbed* (seats this DID *granted* to others — the
    /// `granted_by` back-reference redacted to a sentinel, row kept).
    pub granted_by_scrubbed: u64,
}

impl PurgeCounts {
    /// Total rows removed across every per-DID table. (Scrub counts are tracked
    /// separately — those rows belong to *other* DIDs and are redacted, not
    /// deleted — so they are excluded from the delete total.)
    pub fn total(&self) -> u64 {
        self.entry_state
            + self.read_cursor
            + self.sub_ref
            + self.beta_access
            + self.invite_codes
            + self.oauth_state
    }
}

/// Sentinel written into `beta_access.granted_by` when the granting DID deletes
/// its data: the column is `NOT NULL`, so we redact rather than NULL it. Keeps
/// the grantee's seat valid while removing the departed DID's back-reference.
pub const REDACTED_DID: &str = "__redacted__";

/// How many feeds `did` subscribes to privately.
pub async fn count_private_feeds(pool: &SqlitePool, did: &str) -> Result<i64> {
    sqlx::query_scalar("SELECT count(*) FROM sub_ref WHERE did = ?1 AND private = 1")
        .bind(did)
        .fetch_one(pool)
        .await
        .context("counting private feeds")
}

/// **Forget `did`'s private feeds locally** (the last step of turning them
/// off, §3.2): their read and entry state, the private `sub_ref` rows, and
/// those of THEIR private `feeds` rows no one else follows (whose entries go
/// with them). Public subscriptions, and private rows another reader still
/// follows, are untouched. One transaction. Returns how many subscriptions
/// were removed.
///
/// The sweep is limited to the rows `did` just left: a private row with no
/// `sub_ref` at all may be another reader's subscribe in progress.
pub async fn forget_private_feeds(pool: &SqlitePool, did: &str) -> Result<u64> {
    let mut tx = pool
        .begin()
        .await
        .context("begin forget_private_feeds tx")?;
    let left: Vec<i64> =
        sqlx::query_scalar("SELECT feed_id FROM sub_ref WHERE did = ?1 AND private = 1")
            .bind(did)
            .fetch_all(&mut *tx)
            .await
            .context("listing private subscriptions")?;
    sqlx::query(
        "DELETE FROM entry_state WHERE did = ?1 AND entry_id IN \
         (SELECT e.id FROM entries e JOIN sub_ref s ON s.feed_id = e.feed_id \
          WHERE s.did = ?1 AND s.private = 1)",
    )
    .bind(did)
    .execute(&mut *tx)
    .await
    .context("forgetting private entry state")?;
    sqlx::query(
        "DELETE FROM read_cursor WHERE did = ?1 AND feed_url IN \
         (SELECT f.url FROM feeds f JOIN sub_ref s ON s.feed_id = f.id \
          WHERE s.did = ?1 AND s.private = 1)",
    )
    .bind(did)
    .execute(&mut *tx)
    .await
    .context("forgetting private read cursors")?;
    let removed = sqlx::query("DELETE FROM sub_ref WHERE did = ?1 AND private = 1")
        .bind(did)
        .execute(&mut *tx)
        .await
        .context("forgetting private subscriptions")?
        .rows_affected();
    for feed_id in left {
        sqlx::query(
            "DELETE FROM feeds WHERE id = ?1 AND private = 1 \
             AND NOT EXISTS (SELECT 1 FROM sub_ref WHERE sub_ref.feed_id = feeds.id)",
        )
        .bind(feed_id)
        .execute(&mut *tx)
        .await
        .context("dropping a private feed row no one follows")?;
    }
    tx.commit().await.context("commit forget_private_feeds")?;
    Ok(removed)
}

/// Delete **all** local rows owned by `did` in a single transaction: the
/// per-DID read/star state (`entry_state`), per-feed read cursors
/// (`read_cursor`), the subscription projection (`sub_ref`), the closed-beta
/// seat (`beta_access`), any invite codes this DID *created*
/// (`invite_codes`), and its in-flight logins (`oauth_state`, #259). The
/// shared `feeds`/`entries` cache is intentionally left intact — it is deduped
/// and not owned by any single DID.
///
/// This is the local half of "delete my data": the caller pairs it with a
/// sidecar `POST /internal/revoke` so the OAuth tokens + sidecar session rows
/// are dropped too. Idempotent — deleting a DID with no rows returns all-zero
/// counts.
pub async fn purge_did_data(pool: &SqlitePool, did: &str) -> Result<PurgeCounts> {
    let mut tx = pool.begin().await.context("begin purge_did_data tx")?;

    let entry_state = sqlx::query("DELETE FROM entry_state WHERE did = ?1")
        .bind(did)
        .execute(&mut *tx)
        .await
        .with_context(|| format!("purge entry_state for {did}"))?
        .rows_affected();

    let read_cursor = sqlx::query("DELETE FROM read_cursor WHERE did = ?1")
        .bind(did)
        .execute(&mut *tx)
        .await
        .with_context(|| format!("purge read_cursor for {did}"))?
        .rows_affected();

    let sub_ref = sqlx::query("DELETE FROM sub_ref WHERE did = ?1")
        .bind(did)
        .execute(&mut *tx)
        .await
        .with_context(|| format!("purge sub_ref for {did}"))?
        .rows_affected();

    let beta_access = sqlx::query("DELETE FROM beta_access WHERE did = ?1")
        .bind(did)
        .execute(&mut *tx)
        .await
        .with_context(|| format!("purge beta_access for {did}"))?
        .rows_affected();

    let invite_codes = sqlx::query("DELETE FROM invite_codes WHERE creator_did = ?1")
        .bind(did)
        .execute(&mut *tx)
        .await
        .with_context(|| format!("purge invite_codes for {did}"))?
        .rows_affected();

    // In-flight logins started for this DID: a sealed PKCE verifier and DPoP key
    // each (#259). Otherwise they outlive the account until the expiry sweep. A
    // login still in progress in another browser fails at its callback and has
    // to start again. `oauth_session` is not touched here: the caller's revoke
    // path deletes it, and must, since it revokes the tokens at the PDS first.
    let oauth_state = sqlx::query("DELETE FROM oauth_state WHERE did = ?1")
        .bind(did)
        .execute(&mut *tx)
        .await
        .with_context(|| format!("purge oauth_state for {did}"))?
        .rows_affected();

    // Scrub the DID's back-references from rows that belong to OTHER DIDs so no
    // per-DID residue survives the delete:
    //   * the invite code this DID *redeemed* to join lives on the inviter's
    //     row (`invitee_did`) — NULL it out (column is nullable).
    //   * seats this DID *granted* to others carry `granted_by = <this did>` —
    //     redact to a sentinel (column is NOT NULL) so the grantee keeps access
    //     without retaining the departed DID.
    let invitee_scrubbed =
        sqlx::query("UPDATE invite_codes SET invitee_did = NULL WHERE invitee_did = ?1")
            .bind(did)
            .execute(&mut *tx)
            .await
            .with_context(|| format!("scrub invitee_did for {did}"))?
            .rows_affected();

    // A departing DID may also be the TARGET of an outstanding bot claim
    // (`intended_did`, minted for them before they joined/left) — NULL it so no
    // per-DID residue survives. We ALSO expire the orphaned code in the same tx:
    // once `intended_did` is NULLed, an `active` row would otherwise keep counting
    // against the daily mint cap for its full 14-day TTL (and a re-follow would
    // double-count it), so `expired` it now. `redeemed`/already-`expired` rows are
    // untouched (the WHERE only matches `active`). (Cheap nit — purge orphan.)
    sqlx::query(
        "UPDATE invite_codes \
         SET intended_did = NULL, \
             status = CASE WHEN status = 'active' THEN 'expired' ELSE status END \
         WHERE intended_did = ?1",
    )
    .bind(did)
    .execute(&mut *tx)
    .await
    .with_context(|| format!("scrub intended_did for {did}"))?;

    let granted_by_scrubbed =
        sqlx::query("UPDATE beta_access SET granted_by = ?2 WHERE granted_by = ?1")
            .bind(did)
            .bind(REDACTED_DID)
            .execute(&mut *tx)
            .await
            .with_context(|| format!("scrub granted_by for {did}"))?
            .rows_affected();

    tx.commit().await.context("commit purge_did_data tx")?;

    Ok(PurgeCounts {
        entry_state,
        read_cursor,
        sub_ref,
        beta_access,
        invite_codes,
        oauth_state,
        invitee_scrubbed,
        granted_by_scrubbed,
    })
}

/// Aggregate poll health, for the public stats page.
///
/// **Deliberately aggregate-only.** No user counts, no error rates, no per-feed
/// detail: this is published to anyone, and a reader does not need to know how
/// many people use an instance or which feeds are failing. What it does answer
/// is the only question the page exists for — is the poller keeping up?
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PollHealth {
    /// Distinct feeds the poller is responsible for.
    pub feeds_tracked: i64,
    /// How many were polled within the last hour.
    pub polled_last_hour: i64,
    /// Feeds whose `next_poll` has passed — the backlog. A healthy instance
    /// clears this every tick; a growing number is the signal that the poller
    /// cannot keep up with the feed count.
    pub overdue: i64,
    /// Seconds since the most recent poll of any feed. `None` before the first.
    pub last_poll_secs_ago: Option<i64>,
    /// Seconds since the LEAST recently polled feed was polled — the worst
    /// staleness any reader is currently seeing.
    ///
    /// `None` when any feed has NEVER been polled, because that is a worse
    /// staleness than any finite age and reporting the finite one would make
    /// the page read healthiest exactly when it is least healthy.
    pub oldest_poll_secs_ago: Option<i64>,
    /// How many feeds have never been polled at all.
    pub never_polled: i64,
    /// Feeds currently in error backoff (`consecutive_errors > 0`).
    ///
    /// One of the two states that stop feeds updating, and previously visible
    /// nowhere: `consecutive_errors` was written by `bump_feed_errors` and read
    /// by nothing outside the backoff calculation — no page, no endpoint. Worse,
    /// a feed in backoff is NOT counted in `overdue`, because backoff is applied
    /// by pushing `next_poll` forward. So the one number a reader might have
    /// checked moved the wrong way: a feed failing every fetch made `overdue`
    /// look BETTER.
    pub in_backoff: i64,
    /// Of those, how many have reached `BADLY_BROKEN_ERRORS` consecutive
    /// failures — retried 2h40m apart rather than every 5 minutes.
    ///
    /// Not "will not recover on their own": the backoff ceiling is 24h at ten
    /// errors, and any of these recovers on its next successful poll. See
    /// `BADLY_BROKEN_ERRORS`.
    pub badly_broken: i64,
    /// Failing feeds grouped by **cause**, descending, as
    /// `(kind, count)` — `fetch`, `status`, `body`, `parse`.
    ///
    /// **Counts, never identities.** `/stats` is public and states that it
    /// reports machines rather than people: no per-feed detail, never which feed
    /// and never whose. A cause histogram keeps that promise and still answers
    /// the question `badly_broken` could not — whether sixty feeds are failing
    /// for sixty reasons or for one. Had this existed, #159 would have read
    /// `fetch: 60` on a page anyone could load, instead of costing a production
    /// investigation.
    pub failure_kinds: Vec<(String, i64)>,
}

/// `consecutive_errors` at or above which a feed counts as `badly_broken`.
///
/// Chosen to mean "this is not a transient blip": `feed::backoff_for` climbs
/// exponentially, so by this many consecutive failures a feed is being retried
/// **2h40m apart** — `backoff_for(6)`.
///
/// **Not "at or near the ceiling", and not "effectively dead".** `BACKOFF_MAX`
/// is 24h and is first reached at *ten* errors, so a feed at this threshold is
/// still retried around nine times a day and recovers on its own the moment the
/// cause clears. Three doc comments claimed otherwise, and the claim was
/// load-bearing in the wrong direction.
///
/// **It says nothing about whose fault the failure is, and used to claim it
/// did.** This comment and the matching `/stats` copy read "almost certainly
/// gone rather than flaky" until 2026-09-20, when #159 found that 60-odd feeds
/// sat here because `guarded_get` was reading every `304 Not Modified` as a
/// malformed redirect. The publishers were live; the reader was broken. That
/// assertion is what stopped anyone looking, which is why `last_error_kind`
/// now exists — the row can answer the question the count never could.
const BADLY_BROKEN_ERRORS: i64 = 6;

/// Compute [`PollHealth`] as of `now` (RFC3339, seconds precision — the same
/// format the scheduler writes, so the comparisons are lexicographic).
pub async fn poll_health(pool: &SqlitePool, now: &str, hour_ago: &str) -> Result<PollHealth> {
    // **Only what the poller sees.** `due_feeds` skips `at://` rows, so nothing
    // ever advances their `next_poll` or sets `last_polled`; counted here they
    // read as overdue and never-polled forever and force "oldest poll" to
    // `never` — unsupported shown as broken, on a public page, permanently.
    // The same predicate as the scheduler's, so the two cannot disagree.
    let aggregate = format!(
        r#"
        SELECT
            COUNT(*),
            COALESCE(SUM(CASE WHEN last_polled IS NOT NULL AND last_polled >= ?2 THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN next_poll IS NULL OR next_poll <= ?1 THEN 1 ELSE 0 END), 0),
            MAX(last_polled),
            -- NULL-AWARE. `MIN` skips NULLs, so an instance where most feeds
            -- had NEVER been polled reported the freshest of the few that had —
            -- the figure read healthiest in the most degraded state, which is
            -- the opposite of what a health page is for. A never-polled feed IS
            -- the worst staleness, so it wins outright.
            CASE WHEN SUM(CASE WHEN last_polled IS NULL THEN 1 ELSE 0 END) > 0
                 THEN NULL ELSE MIN(last_polled) END,
            SUM(CASE WHEN last_polled IS NULL THEN 1 ELSE 0 END),
            COALESCE(SUM(CASE WHEN consecutive_errors > 0 THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN consecutive_errors >= ?3 THEN 1 ELSE 0 END), 0)
        FROM feeds
        WHERE kind IN ({POLLABLE_KINDS_SQL})
        "#
    );
    #[allow(clippy::type_complexity)]
    let row: (i64, i64, i64, Option<String>, Option<String>, i64, i64, i64) =
        sqlx::query_as(sqlx::AssertSqlSafe(aggregate))
            .bind(now)
            .bind(hour_ago)
            .bind(BADLY_BROKEN_ERRORS)
            .fetch_one(pool)
            .await
            .context("computing poll health")?;

    // A second, tiny query rather than a join: the histogram groups rows the
    // aggregate above collapses, and one statement doing both would make the
    // counts above harder to read than the extra round trip is worth.
    //
    // **Every failing feed lands in a bucket, so this sums to `in_backoff`.**
    //
    // A row that predates the column is failing with no recorded cause, and it
    // must not be attributed to some other feed's reason — but it must not
    // vanish either. Filtering them out made the breakdown silently disagree
    // with the `Failing` figure beside it: on a migrated database that is EVERY
    // currently-failing feed, so the page would have read "70 failing" next to
    // "3 fetch" with 67 unexplained and no indication a remainder existed.
    //
    // `unknown` is a deliberate bucket rather than an omission. It cannot
    // collide with a real kind — `FailureKind::as_str` never returns it, and
    // `FailureKind::parse("unknown")` is `None`.
    let histogram = format!(
        r#"
        -- **`failure_kind`, not `kind`.** Aliasing this `kind` collided with
        -- the `feeds.kind` column added for the poller: SQLite resolved
        -- `GROUP BY kind` to the table column, so every failing feed collapsed
        -- into ONE bucket labelled from an arbitrary row — a public page
        -- reporting "10 fetch" for ten unrelated causes. Caught by
        -- `an_unrecognised_failure_kind_folds_into_unknown`.
        SELECT COALESCE(last_error_kind, 'unknown') AS failure_kind, COUNT(*) AS n
        FROM feeds
        WHERE consecutive_errors > 0 AND kind IN ({POLLABLE_KINDS_SQL})
        GROUP BY failure_kind
        ORDER BY n DESC, failure_kind ASC
        "#
    );
    let kinds: Vec<(String, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(histogram))
        .fetch_all(pool)
        .await
        .context("computing the failure-cause histogram")?;

    // **Close the vocabulary where it is READ.** `FailureKind::parse` promised
    // that a kind from a newer build would not be attributed to a cause this
    // one recognises — but nothing called it, so the raw column reached the
    // public template and an unrecognised string rendered as its own bucket.
    // Fold anything `parse` rejects into `unknown`, then re-aggregate and
    // re-order, so the histogram only ever shows the four kinds this build
    // knows plus the one honest bucket for what it does not.
    let mut folded: std::collections::BTreeMap<String, i64> = std::collections::BTreeMap::new();
    for (kind, n) in kinds {
        let key = if kind == "unknown" || crate::feed::FailureKind::parse(&kind).is_some() {
            kind
        } else {
            "unknown".to_string()
        };
        *folded.entry(key).or_insert(0) += n;
    }
    let mut kinds: Vec<(String, i64)> = folded.into_iter().collect();
    kinds.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    Ok(PollHealth {
        feeds_tracked: row.0,
        polled_last_hour: row.1,
        overdue: row.2,
        last_poll_secs_ago: secs_between(row.3.as_deref(), now),
        oldest_poll_secs_ago: secs_between(row.4.as_deref(), now),
        never_polled: row.5,
        in_backoff: row.6,
        badly_broken: row.7,
        failure_kinds: kinds,
    })
}

/// Whole seconds from `then` to `now`, or `None` if `then` is absent or
/// unparseable. Never negative: a clock skew that puts a poll in the future
/// reads as "just now" rather than as a negative age.
fn secs_between(then: Option<&str>, now: &str) -> Option<i64> {
    let then = crate::time::parse_rfc3339(then?)?;
    let now = crate::time::parse_rfc3339(now)?;
    Some((now - then).as_secs().max(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUB_A: &str = "at://did:plc:ohutz6x5acjmpuulp3x7wxxc/site.standard.publication/3laa";

    /// Step 2 of the 0.4.0 plan: a stored publication is pollable.
    #[tokio::test]
    async fn a_due_publication_is_handed_to_the_poller() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        upsert_feed(
            &pool,
            &NewFeed {
                url: PUB_A.into(),
                ..Default::default()
            },
        )
        .await?;
        let due = due_feeds(&pool, "2999-01-01T00:00:00Z", 50).await?;
        assert!(
            due.iter().any(|f| f.url == PUB_A),
            "a publication row is not handed to the poller"
        );
        Ok(())
    }

    #[tokio::test]
    async fn admitting_publications_staggers_their_first_poll() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        for i in 0..19 {
            let url =
                format!("at://did:plc:ohutz6x5acjmpuulp3x7wxxc/site.standard.publication/3l{i:02}");
            upsert_feed(
                &pool,
                &NewFeed {
                    url: url.into(),
                    ..Default::default()
                },
            )
            .await?;
        }
        // Already polled, and an RSS row: neither is touched.
        upsert_feed(
            &pool,
            &NewFeed {
                url: "https://rss.example/feed.xml".into(),
                ..Default::default()
            },
        )
        .await?;
        let n = stagger_unscheduled(
            &pool,
            crate::feed::FeedKind::Publication,
            std::time::Duration::from_secs(3600),
        )
        .await?;
        assert_eq!(n, 19, "not every unscheduled publication was scheduled");
        let slots: Vec<String> = sqlx::query_scalar(
            "SELECT next_poll FROM feeds WHERE kind = 'publication' ORDER BY next_poll",
        )
        .fetch_all(&pool)
        .await?;
        let distinct: std::collections::BTreeSet<_> = slots.iter().collect();
        assert_eq!(distinct.len(), 19, "publications share slots: {slots:?}");
        let rss: Option<String> = sqlx::query_scalar(
            "SELECT next_poll FROM feeds WHERE url = 'https://rss.example/feed.xml'",
        )
        .fetch_one(&pool)
        .await?;
        assert_eq!(rss, None, "an RSS row was rescheduled");
        let again = stagger_unscheduled(
            &pool,
            crate::feed::FeedKind::Publication,
            std::time::Duration::from_secs(3600),
        )
        .await?;
        assert_eq!(
            again, 0,
            "a second boot re-staggered rows that already had a slot"
        );
        Ok(())
    }

    /// The point of the stagger: an overdue RSS feed is not starved by a block
    /// of newly admitted rows.
    #[tokio::test]
    async fn admitted_rows_do_not_outrank_an_overdue_rss_feed() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        for i in 0..5 {
            let url =
                format!("at://did:plc:ohutz6x5acjmpuulp3x7wxxc/site.standard.publication/3l{i:02}");
            upsert_feed(
                &pool,
                &NewFeed {
                    url: url.into(),
                    ..Default::default()
                },
            )
            .await?;
        }
        upsert_feed(
            &pool,
            &NewFeed {
                url: "https://overdue.example/feed.xml".into(),
                next_poll: Some("2000-01-01T00:00:00Z".into()),
                ..Default::default()
            },
        )
        .await?;
        stagger_unscheduled(
            &pool,
            crate::feed::FeedKind::Publication,
            std::time::Duration::from_secs(3600),
        )
        .await?;
        let now = crate::time::now_rfc3339();
        let first = due_feeds(&pool, &now, 1).await?;
        assert_eq!(first[0].url, "https://overdue.example/feed.xml");
        Ok(())
    }

    /// **A re-poll refreshes `published`; it never refreshes `fetched_at`.**
    ///
    /// The asymmetry is the whole reason a date must be stable. `published`
    /// comes back from the publisher on every poll, so a value the mapper
    /// recomputes — "now", say — is rewritten every hour and the row can never
    /// age. `fetched_at` is written once, at first insert, so an entry stored
    /// with no date is effectively dated when we first saw it, and that date
    /// does hold still. Both the per-feed cap and the retention sweep order on
    /// `COALESCE(published, fetched_at)`, so which of the two a row lands in
    /// decides whether it can ever be evicted or swept.
    #[tokio::test]
    async fn a_repoll_refreshes_published_but_never_fetched_at() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://example.com/f.xml".to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        let seen = |at: &str| {
            vec![NewEntry {
                guid: "g".to_string(),
                published: Some(at.to_string()),
                fetched_at: Some(at.to_string()),
                ..Default::default()
            }]
        };
        insert_entries(&pool, feed_id, &seen("2026-01-01T00:00:00Z"), 0).await?;
        insert_entries(&pool, feed_id, &seen("2026-09-20T00:00:00Z"), 0).await?;

        let (published, fetched_at): (Option<String>, String) =
            sqlx::query_as("SELECT published, fetched_at FROM entries WHERE guid = 'g'")
                .fetch_one(&pool)
                .await?;
        assert_eq!(
            published.as_deref(),
            Some("2026-09-20T00:00:00Z"),
            "the second poll's date did not replace the first"
        );
        assert_eq!(
            fetched_at, "2026-01-01T00:00:00Z",
            "fetched_at moved, so an undated entry would never age either"
        );
        Ok(())
    }

    /// A partial upsert must not erase the conditional-GET validators.
    ///
    /// `set_next_poll` supplies only `url` + `next_poll` and runs after EVERY
    /// poll of EVERY feed. While `upsert_feed` assigned etag/last_modified
    /// unconditionally, that call wrote both back to NULL, so `If-None-Match`
    /// was never sent, `304` was unreachable, and every feed was re-downloaded
    /// and re-parsed in full on every cycle. Nothing failed; it was invisible.
    #[tokio::test]
    async fn validators_survive_a_partial_upsert() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let url = "https://example.com/feed.xml";

        upsert_feed(
            &pool,
            &NewFeed {
                url: url.to_string().into(),
                etag: Some("\"abc123\"".to_string()),
                last_modified: Some("Wed, 01 Jan 2026 00:00:00 GMT".to_string()),
                ..Default::default()
            },
        )
        .await?;

        // Exactly what `scheduler::set_next_poll` sends.
        upsert_feed(
            &pool,
            &NewFeed {
                url: url.to_string().into(),
                next_poll: Some("2026-07-12T00:00:00Z".to_string()),
                ..Default::default()
            },
        )
        .await?;

        let feed = get_feed_by_url(&pool, url).await?.expect("feed");
        assert_eq!(
            feed.etag.as_deref(),
            Some("\"abc123\""),
            "a partial upsert erased the ETag, disabling conditional GET"
        );
        assert_eq!(
            feed.last_modified.as_deref(),
            Some("Wed, 01 Jan 2026 00:00:00 GMT"),
            "a partial upsert erased Last-Modified"
        );
        assert_eq!(feed.next_poll.as_deref(), Some("2026-07-12T00:00:00Z"));
        Ok(())
    }

    /// A hard ceiling that is not strictly older than the window is IGNORED.
    ///
    /// `hard_days.max(days)` made `0` — the obvious "off" value, and the
    /// documented disable value for `RETENTION_DAYS` — collapse the ceiling onto
    /// the soft window, where the delete spares nothing. The starred and unread
    /// rows the window exists to protect were purged at `retention_days`.
    #[tokio::test]
    async fn a_ceiling_inside_the_window_is_ignored_not_applied() -> Result<()> {
        for hard in [0_i64, 1, 7, 14] {
            let pool = init_url("sqlite::memory:").await?;
            let feed_id = upsert_feed(
                &pool,
                &NewFeed {
                    url: "https://example.com/f.xml".to_string().into(),
                    ..Default::default()
                },
            )
            .await?;
            let old = (crate::time::now() - crate::time::days(30)).rfc3339_secs();
            insert_entries(
                &pool,
                feed_id,
                &[
                    NewEntry {
                        guid: "starred-30d".to_string(),
                        published: Some(old.clone()),
                        ..Default::default()
                    },
                    NewEntry {
                        guid: "unread-30d".to_string(),
                        published: Some(old.clone()),
                        ..Default::default()
                    },
                ],
                0,
            )
            .await?;
            // Both need an explicit `entry_state` row: sparing keys off a
            // DELIBERATE mark, and an entry with no row at all is unclaimed
            // cache that the window is supposed to evict.
            sqlx::query(
                "INSERT INTO entry_state (did, entry_id, read, starred, updated_at)
                 SELECT 'did:plc:x', id, 1, 1, '2026-01-01T00:00:00Z'
                 FROM entries WHERE guid = 'starred-30d'",
            )
            .execute(&pool)
            .await?;
            sqlx::query(
                "INSERT INTO entry_state (did, entry_id, read, starred, updated_at)
                 SELECT 'did:plc:x', id, 0, 0, '2026-01-01T00:00:00Z'
                 FROM entries WHERE guid = 'unread-30d'",
            )
            .execute(&pool)
            .await?;

            prune_old_entries(&pool, 14, hard, 0).await?;

            let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM entries")
                .fetch_one(&pool)
                .await?;
            assert_eq!(
                left, 2,
                "hard_days={hard} destroyed starred/unread rows at the soft window"
            );
        }
        Ok(())
    }

    /// Turning the rolling window off must NOT also turn the ceiling off.
    ///
    /// `prune_old_entries` used to return on `days <= 0` before the ceiling was
    /// even computed, so `RETENTION_DAYS=0` — advertised as "disables eviction" —
    /// meant no window AND no ceiling. That is the one configuration with no
    /// bound on the shared cache at all, and it stopped being survivable when the
    /// per-feed trim started sparing starred entries: nothing was left to catch
    /// them. The two knobs are independent now.
    #[tokio::test]
    async fn a_disabled_window_does_not_disable_the_ceiling() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://example.com/f.xml".to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        let age = |d: i64| (crate::time::now() - crate::time::days(d)).rfc3339_secs();
        insert_entries(
            &pool,
            feed_id,
            &[
                NewEntry {
                    guid: "starred-400d".to_string(),
                    published: Some(age(400)),
                    ..Default::default()
                },
                NewEntry {
                    guid: "starred-30d".to_string(),
                    published: Some(age(30)),
                    ..Default::default()
                },
            ],
            0,
        )
        .await?;
        // Star both, so only the ceiling can remove either one — the soft
        // window's exception would spare them both even if it did run.
        sqlx::query(
            "INSERT INTO entry_state (did, entry_id, read, starred, updated_at)
             SELECT 'did:plc:x', id, 1, 1, '2026-01-01T00:00:00Z' FROM entries",
        )
        .execute(&pool)
        .await?;

        // No rolling window; a 180-day ceiling.
        let deleted = prune_old_entries(&pool, 0, 180, 0).await?;

        assert_eq!(
            deleted, 1,
            "retention_days=0 skipped the hard ceiling, leaving the cache unbounded"
        );
        let left: Vec<String> = sqlx::query_scalar("SELECT guid FROM entries ORDER BY guid")
            .fetch_all(&pool)
            .await?;
        assert_eq!(
            left,
            vec!["starred-30d".to_string()],
            "the ceiling removed the wrong rows with the window disabled"
        );
        Ok(())
    }

    /// With BOTH knobs off, nothing is deleted — that is the documented
    /// "no eviction at all" configuration, and it must stay a true no-op rather
    /// than falling through to one of the two deletes with a degenerate cutoff.
    #[tokio::test]
    async fn both_knobs_off_deletes_nothing() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://example.com/f.xml".to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        insert_entries(
            &pool,
            feed_id,
            &[NewEntry {
                guid: "ancient".to_string(),
                published: Some((crate::time::now() - crate::time::days(9999)).rfc3339_secs()),
                ..Default::default()
            }],
            0,
        )
        .await?;

        assert_eq!(prune_old_entries(&pool, 0, 0, 0).await?, 0);
        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM entries")
            .fetch_one(&pool)
            .await?;
        assert_eq!(left, 1);
        Ok(())
    }

    /// Starred sparing must not remove the per-feed cap.
    ///
    /// The first version spared every starred row without limit: at cap=5 with
    /// 50 starred entries, 55 survived — 11x the cap, i.e. no cap at all.
    #[tokio::test]
    async fn per_feed_trim_stays_bounded_when_everything_is_starred() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://example.com/f.xml".to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        let entries: Vec<NewEntry> = (0..100)
            .map(|i| NewEntry {
                guid: format!("g-{i}"),
                published: Some(format!("2026-01-{:02}T00:00:00Z", (i % 28) + 1)),
                ..Default::default()
            })
            .collect();
        insert_entries(&pool, feed_id, &entries, 0).await?;
        sqlx::query(
            "INSERT INTO entry_state (did, entry_id, read, starred, updated_at)
             SELECT 'did:plc:x', id, 0, 1, '2026-01-01T00:00:00Z'
             FROM entries LIMIT 50",
        )
        .execute(&pool)
        .await?;

        // Re-run the trim with cap = 5.
        insert_entries(&pool, feed_id, &[], 5).await?;

        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM entries")
            .fetch_one(&pool)
            .await?;
        assert!(
            left <= 10,
            "per-feed trim kept {left} rows for a cap of 5; sparing removed the bound"
        );
        Ok(())
    }

    /// Init an in-memory SQLite, insert a feed + entries, read them back.
    #[tokio::test]
    async fn init_insert_readback() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;

        // Insert a feed.
        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://example.com/feed.xml".to_string().into(),
                title: Some("Example".to_string()),
                site_url: Some("https://example.com".to_string()),
                next_poll: Some("2026-07-12T00:00:00Z".to_string()),
                ..Default::default()
            },
        )
        .await?;
        assert!(feed_id > 0);

        // Read the feed back by URL.
        let feed = get_feed_by_url(&pool, "https://example.com/feed.xml")
            .await?
            .expect("feed should exist");
        assert_eq!(feed.id, feed_id);
        assert_eq!(feed.title.as_deref(), Some("Example"));
        assert_eq!(feed.site_url.as_deref(), Some("https://example.com"));

        // Upsert on the same URL updates rather than duplicating.
        let feed_id2 = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://example.com/feed.xml".to_string().into(),
                title: Some("Example (renamed)".to_string()),
                ..Default::default()
            },
        )
        .await?;
        assert_eq!(feed_id, feed_id2, "same URL must reuse the same row");

        // Insert two entries.
        let n = insert_entries(
            &pool,
            feed_id,
            &[
                NewEntry {
                    guid: "guid-1".to_string(),
                    url: Some("https://example.com/a".to_string()),
                    title: Some("First".to_string()),
                    published: Some("2026-07-10T08:00:00Z".to_string()),
                    content_html: Some("<p>hello</p>".to_string()),
                    ..Default::default()
                },
                NewEntry {
                    guid: "guid-2".to_string(),
                    url: Some("https://example.com/b".to_string()),
                    title: Some("Second".to_string()),
                    published: Some("2026-07-11T08:00:00Z".to_string()),
                    ..Default::default()
                },
            ],
            0, // per-feed trim disabled for this test
        )
        .await?;
        assert_eq!(n, 2);

        // The reader must subscribe to the feed for the scoped reads to return
        // its entries (per-DID isolation projection).
        let did = "did:plc:abc123";
        replace_sub_refs(&pool, did, &[feed_id]).await?;

        // Read entries back (newest-published first).
        let entries = entries_for_feed(&pool, did, feed_id).await?;
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].guid, "guid-2");
        assert_eq!(entries[1].guid, "guid-1");
        // The body is stored, but it is NOT in the list projection — that is the
        // point of `EntryListRow`. Read it the way the single-entry reader does.
        let body = stored_body(&pool, "guid-1").await?;
        assert_eq!(body.as_deref(), Some("<p>hello</p>"));

        // Re-inserting the same GUID dedups (updates in place, no new row).
        let n2 = insert_entries(
            &pool,
            feed_id,
            &[NewEntry {
                guid: "guid-1".to_string(),
                title: Some("First (edited)".to_string()),
                ..Default::default()
            }],
            0,
        )
        .await?;
        assert_eq!(n2, 1);
        assert_eq!(entries_for_feed(&pool, did, feed_id).await?.len(), 2);

        // --- per-DID read state ---
        let e1 = entries.iter().find(|e| e.guid == "guid-1").unwrap().id;

        // Both entries start unread.
        assert_eq!(get_unread_for_did(&pool, did).await?.len(), 2);

        // Mark one read; unread count drops to 1.
        mark_read(&pool, did, e1, true).await?;
        let unread = get_unread_for_did(&pool, did).await?;
        assert_eq!(unread.len(), 1);
        assert_eq!(unread[0].guid, "guid-2");

        // Star it; it shows in the starred list.
        mark_starred(&pool, did, e1, true).await?;
        let starred = get_starred_for_did(&pool, did).await?;
        assert_eq!(starred.len(), 1);
        assert_eq!(starred[0].id, e1);

        // Mark-all-read clears the remaining unread.
        mark_feed_read(&pool, did, feed_id, true).await?;
        assert_eq!(get_unread_for_did(&pool, did).await?.len(), 0);

        // --- read cursor (batched-sync bookkeeping) ---
        let cursor = ReadCursor {
            did: did.to_string(),
            feed_url: "https://example.com/feed.xml".to_string(),
            read_through: Some("2026-07-11T08:00:00Z".to_string()),
            read_ids: "[]".to_string(),
            unread_ids: "[]".to_string(),
            dirty: true,
            pds_created: false,
            updated_at: now_rfc3339(),
        };
        upsert_cursor(&pool, &cursor).await?;

        let fetched = get_cursor(&pool, did, "https://example.com/feed.xml")
            .await?
            .expect("cursor should exist");
        assert_eq!(
            fetched.read_through.as_deref(),
            Some("2026-07-11T08:00:00Z")
        );
        assert!(fetched.dirty);

        // The flusher sees exactly one dirty cursor.
        let dirty = dirty_cursors(&pool, did).await?;
        assert_eq!(dirty.len(), 1);
        let flushed_at = dirty[0].updated_at.clone();

        // After a flush, clearing dirty (with the flushed snapshot's updated_at)
        // removes it from the flusher's view.
        clear_cursor_dirty(&pool, did, "https://example.com/feed.xml", &flushed_at).await?;
        assert_eq!(dirty_cursors(&pool, did).await?.len(), 0);

        Ok(())
    }

    // -----------------------------------------------------------------------
    // The bounded, body-free list projection.
    //
    // The three queries these replaced were `SELECT e.*` with no `LIMIT`. Both
    // halves of that are load-bearing on a 512 MB box: the projection dragged
    // an ~11.9 KB article body per row that no list surface reads, and the
    // missing bound let one reader's backlog decide how much a handler
    // allocates.
    // -----------------------------------------------------------------------

    /// Seed `count` entries in one feed, each with a large body, subscribed by
    /// `did`. Returns the feed id.
    async fn seed_big_entries(pool: &SqlitePool, did: &str, count: usize) -> Result<i64> {
        let feed_id = upsert_feed(
            pool,
            &NewFeed {
                url: "https://example.com/big.xml".to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        let body = "x".repeat(20_000);
        let entries: Vec<NewEntry> = (0..count)
            .map(|i| NewEntry {
                guid: format!("guid-{i:04}"),
                url: Some(format!("https://example.com/a/{i}")),
                title: Some(format!("Article {i}")),
                // Descending guid order matches descending published order, so
                // assertions can name the rows they expect.
                published: Some(format!("2026-01-{:02}T00:00:00Z", (i % 28) + 1)),
                content_html: Some(body.clone()),
                ..Default::default()
            })
            .collect();
        insert_entries(pool, feed_id, &entries, 0).await?;
        replace_sub_refs(pool, did, &[feed_id]).await?;
        Ok(feed_id)
    }

    /// Review of #213: the ceiling only stops NEW future dates. A row stored
    /// with one before it, whose item has since left its feed, is never polled
    /// again to be corrected — so it stayed first in the list and survived the
    /// per-feed cap forever. Startup re-dates it.
    #[tokio::test]
    async fn a_stored_future_date_is_cleared_at_startup() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://clock.example/f.xml".into(),
                ..Default::default()
            },
        )
        .await?;
        let tomorrow = (crate::time::now() + crate::time::days(1)).rfc3339_secs();
        for (guid, published) in [
            ("bogus", "2999-01-01T00:00:00Z"),
            ("soon", tomorrow.as_str()),
        ] {
            sqlx::query(
                "INSERT INTO entries (feed_id, guid, published, fetched_at) \
                 VALUES (?1, ?2, ?3, '2026-07-11T00:00:00Z')",
            )
            .bind(feed_id)
            .bind(guid)
            .bind(published)
            .execute(&pool)
            .await?;
        }
        apply_migrations(&pool).await?;
        let dated: Vec<(String, Option<String>)> =
            sqlx::query_as("SELECT guid, published FROM entries ORDER BY guid")
                .fetch_all(&pool)
                .await?;
        assert_eq!(
            dated[0],
            ("bogus".to_string(), None),
            "a 2999 date survived startup"
        );
        assert_eq!(
            dated[1].1.as_deref(),
            Some(tomorrow.as_str()),
            "a near-future date was cleared"
        );
        Ok(())
    }

    /// **The cap, the reading list and prev/next must agree about what an undated
    /// entry's date IS.** They did not, and the disagreement had a direction.
    ///
    /// The per-feed keep-set and both retention sweeps order on
    /// `COALESCE(published, fetched_at)` — correctly, because a feed of undated
    /// items would otherwise trim its own freshest rows. The reading list
    /// ordered on bare `e.published DESC`, and in SQLite `NULL` sorts LAST under
    /// `DESC`. So one undated entry was simultaneously the NEWEST row in the
    /// feed as far as eviction was concerned, and the OLDEST row in every list
    /// view — parked below years of read articles where no reader would see it,
    /// while the cap declined to drop it to make room for something they would.
    ///
    /// `site.standard.document` makes `publishedAt` optional, so publication
    /// feeds reach this far more readily than RSS ever did.
    ///
    /// Both directions here: the undated row must come first, AND the two dated
    /// rows must stay in their own order, or "order by nothing" would pass.
    ///
    /// **On the index worry, measured on the query the app actually sends.**
    /// #187 flagged that a `COALESCE` in `ORDER BY` cannot use
    /// `idx_entries_feed_published` for ordering. The real list and prev/next
    /// queries (LEFT JOIN `entry_state`, EXISTS `sub_ref`) did not use it for
    /// ordering before this change either, and timing them at 40 feeds x 1,000
    /// entries showed the new ordering costs nothing on the existing index. A
    /// `(feed_id, published, fetched_at)` index meant to keep them covering was
    /// never chosen on the default prev/next query and made it ~3.8x slower,
    /// so it was not kept (review of #213).
    #[tokio::test]
    async fn an_undated_entry_leads_the_reading_list_as_it_leads_the_cap() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let did = "did:plc:undated";
        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://undated.example/f.xml".to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        insert_entries(
            &pool,
            feed_id,
            &[
                NewEntry {
                    guid: "dated-old".to_string(),
                    title: Some("Old".to_string()),
                    published: Some("2024-01-01T00:00:00Z".to_string()),
                    ..Default::default()
                },
                NewEntry {
                    guid: "dated-new".to_string(),
                    title: Some("Newer".to_string()),
                    published: Some("2025-01-01T00:00:00Z".to_string()),
                    ..Default::default()
                },
                // No `published` at all — dated by `fetched_at`, which is now,
                // so it is the freshest row in the feed.
                NewEntry {
                    guid: "undated".to_string(),
                    title: Some("Undated".to_string()),
                    ..Default::default()
                },
            ],
            0,
        )
        .await?;
        replace_sub_refs(&pool, did, &[feed_id]).await?;

        let rows = list_entries(&pool, did, ListView::All, None, 100, 0).await?;
        let order: Vec<&str> = rows.iter().map(|r| r.guid.as_str()).collect();
        assert_eq!(
            order,
            vec!["undated", "dated-new", "dated-old"],
            "the list disagrees with the cap about an undated entry's date",
        );

        // `list_entry_ids` is the sequence PREV/NEXT walks — its only non-test
        // caller is `web::neighbors_in_scope`. Ordered differently from the
        // list, "next entry" would take the reader somewhere that is not the
        // next row on screen. (`mark_read` and `mark_all_read` are id-based and
        // never use this ordering; an earlier version of this comment said they
        // did, naming a failure that cannot happen and omitting the one that
        // can.)
        let ids = list_entry_ids(&pool, did, ListView::All, None, 100).await?;
        let by_guid: std::collections::HashMap<i64, &str> =
            rows.iter().map(|r| (r.id, r.guid.as_str())).collect();
        let id_order: Vec<&str> = ids.iter().filter_map(|i| by_guid.get(i).copied()).collect();
        assert_eq!(
            id_order,
            vec!["undated", "dated-new", "dated-old"],
            "the id projection orders differently from the list it projects",
        );
        Ok(())
    }

    /// `limit` is honoured, and `offset` walks the same ordering without gaps or
    /// repeats. Against the unbounded originals the first assertion returned all
    /// 250 rows.
    #[tokio::test]
    async fn list_entries_is_bounded_and_pages_without_overlap() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let did = "did:plc:pager";
        seed_big_entries(&pool, did, 250).await?;

        let page1 = list_entries(&pool, did, ListView::All, None, 100, 0).await?;
        assert_eq!(page1.len(), 100, "limit was not applied");
        let page2 = list_entries(&pool, did, ListView::All, None, 100, 100).await?;
        let page3 = list_entries(&pool, did, ListView::All, None, 100, 200).await?;
        assert_eq!(page3.len(), 50, "the last page should be the remainder");

        let walked: Vec<i64> = page1
            .iter()
            .chain(&page2)
            .chain(&page3)
            .map(|e| e.id)
            .collect();
        let unique: std::collections::HashSet<i64> = walked.iter().copied().collect();
        assert_eq!(unique.len(), 250, "paging repeated or skipped rows");

        // And the walk is the same order an unpaged read would produce.
        let whole = list_entries(&pool, did, ListView::All, None, 1_000, 0).await?;
        assert_eq!(
            walked,
            whole.iter().map(|e| e.id).collect::<Vec<_>>(),
            "paging changed the ordering"
        );

        // **The tie-break is pinned, not left to the engine.** The seed gives
        // 250 rows only 28 distinct dates, so the order is mostly ties; with
        // the `id DESC` tie-break deleted, SQLite happened to return ties in a
        // stable order and both assertions above still held. The expected
        // order is computed from the seed pattern here — newest date first,
        // then newest id — and must match exactly.
        let mut expected: Vec<(i64, i64)> = whole
            .iter()
            .map(|e| {
                let day: i64 = e.published.as_deref().unwrap()[8..10].parse().unwrap();
                (day, e.id)
            })
            .collect();
        expected.sort_by(|a, b| b.cmp(a));
        assert_eq!(
            walked,
            expected.iter().map(|(_, id)| *id).collect::<Vec<_>>(),
            "ties are not broken by newest id"
        );

        assert_eq!(
            count_entries_for_view(&pool, did, ListView::All, None).await?,
            250,
            "the unpaged count must survive paging"
        );
        Ok(())
    }

    /// The list projection must not read `content_html`.
    ///
    /// A type-level fact — `EntryListRow` has no body field — so the test proves
    /// it the only way that survives a refactor: by asking SQLite what the query
    /// it runs actually names. `SELECT e.*` would list every column.
    #[tokio::test]
    async fn the_list_projection_does_not_name_the_body_column() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let did = "did:plc:projection";
        seed_big_entries(&pool, did, 3).await?;

        // **The projection the query actually runs**, not a copy re-typed here.
        // The earlier version passed its own literal to `list_query_sql` and
        // asserted on that, so adding `e.content_html` to `list_entries` left
        // this green.
        let (sql, _) = list_entries_sql(ListView::All, None);
        assert!(
            !sql.contains("content_html") && !sql.contains("content_z") && !sql.contains("e.*"),
            "the list query reads the article body: {sql}"
        );

        // And the rows really do come back without it, which is what bounds the
        // per-request allocation.
        let rows = list_entries(&pool, did, ListView::All, None, 10, 0).await?;
        assert_eq!(rows.len(), 3);
        let widest = rows
            .iter()
            .map(|r| {
                r.guid.len()
                    + r.url.as_deref().map_or(0, str::len)
                    + r.title.as_deref().map_or(0, str::len)
            })
            .max()
            .unwrap_or(0);
        assert!(
            widest < 1_000,
            "a list row carries {widest} bytes of text; the 20,000-byte body leaked in"
        );
        Ok(())
    }

    /// **A large scope must not become a large SQL statement.**
    ///
    /// The scope filter used to emit one placeholder per feed id, so the SQL
    /// string and the bind list both grew with a reader's subscription count —
    /// which comes from the PDS and is bounded only by a 20,000-record list
    /// ceiling. The first attempt at fixing that truncated the subscription
    /// list, which silently removed the reader's access to the dropped feeds
    /// (`sub_ref` is written from the same list). `json_each` takes the whole
    /// set as ONE bind, so neither trade-off is needed.
    #[tokio::test]
    async fn a_large_scope_is_one_bind_and_still_filters() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let did = "did:plc:widescope";

        // 300 feeds, one entry each; the scope names 200 of them.
        let mut all_ids = Vec::new();
        for i in 0..300 {
            let feed_id = upsert_feed(
                &pool,
                &NewFeed {
                    url: format!("https://wide{i}.example/f.xml").into(),
                    ..Default::default()
                },
            )
            .await?;
            insert_entries(
                &pool,
                feed_id,
                &[NewEntry {
                    guid: format!("w-{i}"),
                    ..Default::default()
                }],
                0,
            )
            .await?;
            all_ids.push(feed_id);
        }
        replace_sub_refs(&pool, did, &all_ids).await?;

        let scope: Vec<i64> = all_ids.iter().copied().take(200).collect();
        let rows = list_entries(&pool, did, ListView::All, Some(&scope), 1_000, 0).await?;
        assert_eq!(rows.len(), 200, "the scope filter did not narrow correctly");
        let in_scope: std::collections::HashSet<i64> = scope.iter().copied().collect();
        assert!(
            rows.iter().all(|r| in_scope.contains(&r.feed_id)),
            "a feed outside the scope came back"
        );
        assert_eq!(
            count_entries_for_view(&pool, did, ListView::All, Some(&scope)).await?,
            200
        );

        // The statement itself carries no per-id placeholders — that is the
        // property, and it is what stops the SQL growing with the reader.
        let (sql, n) = list_query_sql(Projection::Ids, ListView::All, Some(&scope));
        assert_eq!(n, 1, "the scope must contribute exactly one placeholder");
        assert!(
            sql.contains("json_each(?2)") && !sql.contains("?3"),
            "the scope is still expanded into per-id placeholders: {sql}"
        );
        Ok(())
    }

    /// Scope is applied INSIDE the query, so a page is a page of rows the reader
    /// will see. Filtering after the `LIMIT` (what the handler used to do) made
    /// pages arbitrarily short for any narrowed scope.
    #[tokio::test]
    async fn a_feed_scope_narrows_the_query_not_the_page() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let did = "did:plc:scope";
        let wanted = seed_big_entries(&pool, did, 10).await?;

        let other = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://other.example/f.xml".to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        let noise: Vec<NewEntry> = (0..40)
            .map(|i| NewEntry {
                guid: format!("noise-{i}"),
                // Newer than everything in `wanted`, so an unscoped query would
                // fill the whole page with these.
                published: Some("2027-01-01T00:00:00Z".to_string()),
                ..Default::default()
            })
            .collect();
        insert_entries(&pool, other, &noise, 0).await?;
        replace_sub_refs(&pool, did, &[wanted, other]).await?;

        let scoped = list_entries(&pool, did, ListView::All, Some(&[wanted]), 10, 0).await?;
        assert_eq!(
            scoped.len(),
            10,
            "the scoped page came back short — the filter ran after the LIMIT"
        );
        assert!(scoped.iter().all(|e| e.feed_id == wanted));

        // An EMPTY scope means "no feeds in scope", not "every feed".
        assert!(list_entries(&pool, did, ListView::All, Some(&[]), 10, 0)
            .await?
            .is_empty());
        assert_eq!(
            count_entries_for_view(&pool, did, ListView::All, Some(&[])).await?,
            0
        );
        Ok(())
    }

    /// The per-row `read` / `starred` bits come off the row's own join, matching
    /// what the separate full-set queries used to compute — including the
    /// "no `entry_state` row means unread" rule the views depend on.
    #[tokio::test]
    async fn list_rows_carry_their_own_read_and_star_bits() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let did = "did:plc:bits";
        seed_big_entries(&pool, did, 3).await?;
        let ids: Vec<i64> = list_entries(&pool, did, ListView::All, None, 10, 0)
            .await?
            .iter()
            .map(|e| e.id)
            .collect();

        mark_read(&pool, did, ids[0], true).await?;
        mark_starred(&pool, did, ids[1], true).await?;

        let all = list_entries(&pool, did, ListView::All, None, 10, 0).await?;
        let by_id = |id: i64| all.iter().find(|e| e.id == id).expect("row present");
        assert!(by_id(ids[0]).read && !by_id(ids[0]).starred);
        assert!(!by_id(ids[1]).read && by_id(ids[1]).starred);
        // Never touched: no state row at all, which must read as unread.
        assert!(!by_id(ids[2]).read && !by_id(ids[2]).starred);

        // And the view predicates agree with the bits.
        let unread = list_entries(&pool, did, ListView::Unread, None, 10, 0).await?;
        assert_eq!(unread.len(), 2);
        assert!(unread.iter().all(|e| !e.read));
        let starred = list_entries(&pool, did, ListView::Starred, None, 10, 0).await?;
        assert_eq!(starred.len(), 1);
        assert_eq!(starred[0].id, ids[1]);
        Ok(())
    }

    /// The sidebar's per-feed unread badges, counted in SQL rather than by
    /// materializing every unread entry and filtering in Rust.
    #[tokio::test]
    async fn unread_counts_are_per_feed_and_exclude_read_rows() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let did = "did:plc:counts";
        let a = seed_big_entries(&pool, did, 5).await?;
        let b = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://b.example/f.xml".to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        insert_entries(
            &pool,
            b,
            &[
                NewEntry {
                    guid: "b-1".to_string(),
                    ..Default::default()
                },
                NewEntry {
                    guid: "b-2".to_string(),
                    ..Default::default()
                },
            ],
            0,
        )
        .await?;
        replace_sub_refs(&pool, did, &[a, b]).await?;

        let first_a = list_entries(&pool, did, ListView::All, Some(&[a]), 1, 0).await?[0].id;
        mark_read(&pool, did, first_a, true).await?;

        let counts = unread_counts_by_feed(&pool, did).await?;
        assert_eq!(counts.get(&a).copied(), Some(4));
        assert_eq!(counts.get(&b).copied(), Some(2));

        // A feed the DID does not subscribe to contributes nothing.
        replace_sub_refs(&pool, did, &[b]).await?;
        let counts = unread_counts_by_feed(&pool, did).await?;
        assert_eq!(counts.get(&a), None);
        assert_eq!(counts.get(&b).copied(), Some(2));
        Ok(())
    }

    /// **Read-state compaction: the water-mark must absorb the id set.**
    ///
    /// `read_through` was never computed, so `read_ids` was the only mechanism
    /// and grew one id per article read against a 2000-entry per-feed ceiling —
    /// while the flusher truncates the record at 1000, keeping the tail. Past
    /// 1000 read articles in a feed, the oldest read-state stopped syncing and
    /// those articles came back UNREAD in every other atproto reader.
    #[tokio::test]
    async fn compaction_folds_read_ids_into_the_water_mark() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let did = "did:plc:compact";
        let feed_url = "https://compact.example/f.xml";
        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: feed_url.to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        // 40 entries, oldest first by published date.
        let entries: Vec<NewEntry> = (0..40)
            .map(|i| NewEntry {
                guid: format!("c-{i:03}"),
                published: Some(format!("2026-01-{:02}T00:00:00Z", i + 1)),
                ..Default::default()
            })
            .collect();
        insert_entries(&pool, feed_id, &entries, 0).await?;
        replace_sub_refs(&pool, did, &[feed_id]).await?;

        let all = list_entries(&pool, did, ListView::All, None, 100, 0).await?;
        // Oldest first, so the read prefix is contiguous from the start.
        let mut oldest_first = all.clone();
        oldest_first.reverse();
        for row in oldest_first.iter().take(30) {
            mark_read(&pool, did, row.id, true).await?;
        }

        let before = get_cursor(&pool, did, feed_url).await?.expect("cursor");
        assert!(before.read_through.is_none(), "read_through starts unset");
        let before_ids: Vec<String> = serde_json::from_str(&before.read_ids)?;
        assert_eq!(before_ids.len(), 30, "every read is its own exception");

        let watermark = compact_cursor(&pool, did, feed_url)
            .await?
            .expect("the water-mark must advance");

        let after = get_cursor(&pool, did, feed_url).await?.expect("cursor");
        assert_eq!(after.read_through.as_deref(), Some(watermark.as_str()));
        let after_ids: Vec<String> = serde_json::from_str(&after.read_ids)?;
        assert!(
            after_ids.is_empty(),
            "a contiguous read prefix must fold entirely into the water-mark, left {after_ids:?}"
        );
        // The 30th entry is read and the 31st is not, so the mark sits on the
        // 30th — STRICTLY below the oldest unread, never equal to it.
        assert_eq!(watermark, "2026-01-30T00:00:00Z");
        assert!(after.dirty, "a rewritten cursor must be re-flushed");
        Ok(())
    }

    /// **Compaction is not a change to what was read** (review of #286). The
    /// cursor's `updated_at` is the record's `updatedAt`, which settles
    /// read/unread conflicts between instances; stamping it "now" made a
    /// compacting flush look newer than its content, so its older reads could
    /// beat another instance's newer explicit unread.
    #[tokio::test]
    async fn compaction_keeps_the_cursors_updated_at() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let did = "did:plc:compactstamp";
        let feed_url = "https://compactstamp.example/f.xml";
        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: feed_url.to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        let entries: Vec<NewEntry> = (0..10)
            .map(|i| NewEntry {
                guid: format!("s-{i:03}"),
                published: Some(format!("2026-01-{:02}T00:00:00Z", i + 1)),
                ..Default::default()
            })
            .collect();
        insert_entries(&pool, feed_id, &entries, 0).await?;
        replace_sub_refs(&pool, did, &[feed_id]).await?;
        let mut oldest_first = list_entries(&pool, did, ListView::All, None, 100, 0).await?;
        oldest_first.reverse();
        for row in oldest_first.iter().take(5) {
            mark_read(&pool, did, row.id, true).await?;
        }
        let stamp = "2026-02-01T00:00:00Z";
        sqlx::query("UPDATE read_cursor SET updated_at = ?3 WHERE did = ?1 AND feed_url = ?2")
            .bind(did)
            .bind(feed_url)
            .bind(stamp)
            .execute(&pool)
            .await?;

        compact_cursor(&pool, did, feed_url)
            .await?
            .expect("the water-mark must advance");

        let after = get_cursor(&pool, did, feed_url).await?.expect("cursor");
        assert_eq!(
            after.updated_at, stamp,
            "compaction stamped the cursor as if its reads had changed"
        );
        Ok(())
    }

    // ---- #287: item ids -------------------------------------------------

    async fn feed_for_item_ids(pool: &SqlitePool, url: &str) -> Result<i64> {
        upsert_feed(
            pool,
            &NewFeed {
                url: url.to_string().into(),
                ..Default::default()
            },
        )
        .await
    }

    async fn row_id(pool: &SqlitePool, feed_id: i64, guid: &str) -> Result<i64> {
        Ok(
            sqlx::query_scalar("SELECT id FROM entries WHERE feed_id = ?1 AND guid = ?2")
                .bind(feed_id)
                .bind(guid)
                .fetch_one(pool)
                .await?,
        )
    }

    #[tokio::test]
    async fn insert_entries_stores_and_refreshes_guid_synthesized() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let feed_id = feed_for_item_ids(&pool, "https://flag.example/f.xml").await?;
        let row = |flag: bool| NewEntry {
            guid: "h".into(),
            url: Some("https://flag.example/1".into()),
            guid_synthesized: flag,
            ..Default::default()
        };
        let read = || async {
            sqlx::query_scalar::<_, i64>("SELECT guid_synthesized FROM entries WHERE guid = 'h'")
                .fetch_one(&pool)
                .await
        };
        insert_entries(&pool, feed_id, &[row(false)], 0).await?;
        assert_eq!(read().await?, 0);
        insert_entries(&pool, feed_id, &[row(true)], 0).await?;
        assert_eq!(read().await?, 1, "the upsert did not refresh the flag");
        insert_entries(&pool, feed_id, &[row(false)], 0).await?;
        assert_eq!(read().await?, 0, "the parsed item decides, both ways");
        Ok(())
    }

    // ---- #336: the body is written twice, and read compressed first --------

    /// The body as the single-entry read sees it: `SELECT e.*` through
    /// `Entry`'s `FromRow`, as `web::get_entry_by_id` does.
    async fn body_of(pool: &SqlitePool, guid: &str) -> Result<Option<String>> {
        Ok(
            sqlx::query_as::<_, Entry>("SELECT e.* FROM entries e WHERE e.guid = ?1")
                .bind(guid)
                .fetch_one(pool)
                .await?
                .content_html,
        )
    }

    async fn columns_of(
        pool: &SqlitePool,
        guid: &str,
    ) -> Result<(Option<String>, Option<Vec<u8>>)> {
        Ok(
            sqlx::query_as("SELECT content_html, content_z FROM entries WHERE guid = ?1")
                .bind(guid)
                .fetch_one(pool)
                .await?,
        )
    }

    /// **A body is written compressed, as the only copy** (#336 step 2): no
    /// plain `content_html`, and a `content_z` tagged as the only copy, which
    /// decodes to the body. 0.5.1 reads these rows, which is what makes it the
    /// release to roll back to.
    #[tokio::test]
    async fn a_body_is_written_compressed_as_the_only_copy() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let feed_id = feed_for_item_ids(&pool, "https://z.example/f.xml").await?;
        let body = "<p>Ünïcödé body, long enough to compress. </p>".repeat(50);
        insert_entries(
            &pool,
            feed_id,
            &[NewEntry {
                guid: "z1".into(),
                content_html: Some(body.clone()),
                ..Default::default()
            }],
            0,
        )
        .await?;
        let (plain, packed) = columns_of(&pool, "z1").await?;
        assert_eq!(plain, None, "a plain copy was written");
        let packed = packed.expect("no compressed copy was written");
        assert!(
            packed.len() < body.len(),
            "the compressed copy is not smaller"
        );
        assert_eq!(
            crate::body_codec::decode_tagged(&packed, crate::feed::MAX_CONTENT_HTML_BYTES),
            Some((crate::body_codec::StoredAs::Sole, body.clone())),
            "not tagged as the only copy, or not the body"
        );
        assert_eq!(body_of(&pool, "z1").await?.as_deref(), Some(body.as_str()));

        // No body, no compressed copy.
        insert_entries(
            &pool,
            feed_id,
            &[NewEntry {
                guid: "z0".into(),
                ..Default::default()
            }],
            0,
        )
        .await?;
        assert_eq!(columns_of(&pool, "z0").await?, (None, None));
        assert_eq!(body_of(&pool, "z0").await?, None);
        Ok(())
    }

    /// **Which copy is the body** (#336): the plain one whenever it exists; a
    /// compressed one alone only if it was written as the only copy; and never
    /// a compressed copy that won't decode.
    #[tokio::test]
    async fn the_read_uses_the_plain_copy_as_authority_while_both_are_written() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let feed_id = feed_for_item_ids(&pool, "https://zr.example/f.xml").await?;
        insert_entries(
            &pool,
            feed_id,
            &[NewEntry {
                guid: "r".into(),
                content_html: Some("<p>A</p>".into()),
                ..Default::default()
            }],
            0,
        )
        .await?;
        let set = |sql: &'static str| {
            let pool = pool.clone();
            async move { sqlx::query(sql).execute(&pool).await }
        };
        assert_eq!(body_of(&pool, "r").await?.as_deref(), Some("<p>A</p>"));
        // From here, a row as 0.5.1 wrote it: a plain copy, and a compressed one
        // tagged as written beside it.
        sqlx::query(
            "UPDATE entries SET content_html = '<p>A</p>', content_z = ?1 WHERE guid = 'r'",
        )
        .bind(crate::body_codec::encode("<p>A</p>"))
        .execute(&pool)
        .await?;
        assert_eq!(body_of(&pool, "r").await?.as_deref(), Some("<p>A</p>"));

        // **Rollback, case 1** (found in review): 0.5.0 re-stores an edited
        // body in the plain copy only. After upgrading again: B, not stale A.
        set("UPDATE entries SET content_html = '<p>B</p>' WHERE guid = 'r'").await?;
        assert_eq!(
            body_of(&pool, "r").await?.as_deref(),
            Some("<p>B</p>"),
            "a stale compressed copy hid the plain one"
        );

        // **Rollback, case 2** (found in the next review): 0.5.0 clears a body
        // the publisher removed. The compressed copy left behind was written
        // beside a plain one, so it is not the body: there is none.
        set("UPDATE entries SET content_html = NULL WHERE guid = 'r'").await?;
        assert_eq!(
            body_of(&pool, "r").await?,
            None,
            "a body the publisher removed came back from its stale compressed copy"
        );

        // Step 2's rows: no plain copy and a compressed one written as the only
        // copy. That one is the body.
        sqlx::query("UPDATE entries SET content_z = ?1 WHERE guid = 'r'")
            .bind(crate::body_codec::encode_sole("<p>S</p>"))
            .execute(&pool)
            .await?;
        assert_eq!(
            body_of(&pool, "r").await?.as_deref(),
            Some("<p>S</p>"),
            "a row with only a compressed copy, written as such, was not decoded"
        );

        // A compressed copy that won't decode is no body, never garbage...
        set("UPDATE entries SET content_z = x'02ff0013' WHERE guid = 'r'").await?;
        assert_eq!(body_of(&pool, "r").await?, None);
        // ...and beside a plain copy, the plain copy is used.
        set("UPDATE entries SET content_html = '<p>C</p>' WHERE guid = 'r'").await?;
        assert_eq!(body_of(&pool, "r").await?.as_deref(), Some("<p>C</p>"));

        // A row written before 0.5.1: no compressed copy at all.
        set("UPDATE entries SET content_z = NULL WHERE guid = 'r'").await?;
        assert_eq!(body_of(&pool, "r").await?.as_deref(), Some("<p>C</p>"));
        Ok(())
    }

    /// **Keep-stored keeps the stored body as it is** (#336), whichever form
    /// the row is in (a plain row the sweep hasn't reached, or a compressed
    /// one), and a later poll replaces it with a compressed-only body.
    #[tokio::test]
    async fn keep_stored_keeps_the_stored_body_in_either_form() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let feed_id = feed_for_item_ids(&pool, "https://zk.example/f.xml").await?;
        let row = |body: Option<&str>, keep: bool| NewEntry {
            guid: "k".into(),
            content_html: body.map(str::to_owned),
            keep_stored_content: keep,
            ..Default::default()
        };
        insert_entries(&pool, feed_id, &[row(Some("<p>first</p>"), false)], 0).await?;
        let first = columns_of(&pool, "k").await?;
        insert_entries(&pool, feed_id, &[row(None, true)], 0).await?;
        assert_eq!(
            columns_of(&pool, "k").await?,
            first,
            "keep-stored changed a column"
        );

        // A row the sweep hasn't reached: plain, with a compressed copy beside.
        sqlx::query(
            "UPDATE entries SET content_html = '<p>old</p>', content_z = ?1 WHERE guid = 'k'",
        )
        .bind(crate::body_codec::encode("<p>old</p>"))
        .execute(&pool)
        .await?;
        let plain_row = columns_of(&pool, "k").await?;
        insert_entries(&pool, feed_id, &[row(None, true)], 0).await?;
        assert_eq!(
            columns_of(&pool, "k").await?,
            plain_row,
            "keep-stored changed a plain row"
        );

        insert_entries(&pool, feed_id, &[row(Some("<p>second</p>"), false)], 0).await?;
        let (plain, packed) = columns_of(&pool, "k").await?;
        assert_eq!(plain, None, "a re-stored body kept a plain copy");
        assert_eq!(
            crate::body_codec::decode_tagged(&packed.expect("packed"), 1 << 20),
            Some((crate::body_codec::StoredAs::Sole, "<p>second</p>".into())),
        );
        Ok(())
    }

    /// **A poll that re-stores a row mid-sweep wins** (#336 step 2): the sweep
    /// converts a row only if its plain copy is still the one it read. Without
    /// the guard, the sweep's older body would overwrite the poll's newer one.
    #[tokio::test]
    async fn a_row_re_stored_during_the_sweep_keeps_the_newer_body() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let feed_id = feed_for_item_ids(&pool, "https://zc.example/f.xml").await?;
        sqlx::query(
            "INSERT INTO entries (feed_id, guid, fetched_at, content_html) \
             VALUES (?1, 'c', '2026-10-20T00:00:00Z', '<p>old</p>')",
        )
        .bind(feed_id)
        .execute(&pool)
        .await?;
        let plan = plan_compaction(&pool, 0, 10).await?;
        assert_eq!(plan.len(), 1);
        // A poll re-stores the item between the sweep's read and its write.
        insert_entries(
            &pool,
            feed_id,
            &[NewEntry {
                guid: "c".into(),
                content_html: Some("<p>new</p>".into()),
                ..Default::default()
            }],
            0,
        )
        .await?;
        assert_eq!(
            apply_compaction(&pool, &plan).await?,
            0,
            "the sweep wrote anyway"
        );
        assert_eq!(
            stored_body(&pool, "c").await?.as_deref(),
            Some("<p>new</p>")
        );
        Ok(())
    }

    // ---- #287 review: a link shared within one fetch is no item id --------

    async fn flag_of(pool: &SqlitePool, guid: &str) -> Result<i64> {
        Ok(
            sqlx::query_scalar("SELECT guid_synthesized FROM entries WHERE guid = ?1")
                .bind(guid)
                .fetch_one(pool)
                .await?,
        )
    }

    fn synth(guid: &str, url: Option<&str>) -> NewEntry {
        NewEntry {
            guid: guid.into(),
            url: url.map(str::to_string),
            guid_synthesized: true,
            ..Default::default()
        }
    }

    /// **Two id-less items sharing a link in ONE fetch are different items**
    /// (a status feed whose every item links the homepage), so the link names
    /// neither: both rows are flagged `2`. A publisher-id item with the same
    /// link does not count, and does not change. The flag is per fetch: the
    /// next fetch carrying the item alone flags it `1` again.
    #[tokio::test]
    async fn insert_entries_flags_a_link_shared_within_one_fetch() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let feed_id = feed_for_item_ids(&pool, "https://shared.example/f.xml").await?;
        let home = Some("https://shared.example/");
        let pub_row = NewEntry {
            guid: "pub".into(),
            url: home.map(str::to_string),
            ..Default::default()
        };
        insert_entries(
            &pool,
            feed_id,
            &[
                synth("s1", home),
                synth("s2", home),
                synth("s3", Some("https://shared.example/3")),
                synth("featherreader:synthetic:n1", None),
                synth("featherreader:synthetic:n2", None),
                pub_row,
            ],
            0,
        )
        .await?;
        assert_eq!(
            flag_of(&pool, "s1").await?,
            2,
            "s1 shares its link in this fetch"
        );
        assert_eq!(
            flag_of(&pool, "s2").await?,
            2,
            "s2 shares its link in this fetch"
        );
        assert_eq!(
            flag_of(&pool, "s3").await?,
            1,
            "a unique link is an item id"
        );
        assert_eq!(
            flag_of(&pool, "featherreader:synthetic:n1").await?,
            1,
            "no link is not a shared link"
        );
        assert_eq!(
            flag_of(&pool, "pub").await?,
            0,
            "a publisher id is untouched"
        );

        insert_entries(&pool, feed_id, &[synth("s1", home)], 0).await?;
        assert_eq!(
            flag_of(&pool, "s1").await?,
            1,
            "a later fetch carrying the item alone makes its link an id again"
        );
        Ok(())
    }

    /// **#287 review 5: one item listed twice in a fetch is still ONE item.**
    /// A feed that repeats an id-less entry (same link and title, so the same
    /// feed-rs guid) yields one row; its link names exactly that item, so it
    /// keeps `1`. Only DISTINCT items sharing a link make it ambiguous.
    #[tokio::test]
    async fn an_item_repeated_within_one_fetch_keeps_its_link_id() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let feed_id = feed_for_item_ids(&pool, "https://dup.example/f.xml").await?;
        let link = Some("https://dup.example/post");
        insert_entries(
            &pool,
            feed_id,
            &[synth("same", link), synth("same", link)],
            0,
        )
        .await?;
        assert_eq!(
            flag_of(&pool, "same").await?,
            1,
            "a repeated item lost its link id"
        );
        Ok(())
    }

    /// The writer leaves a row whose link is ambiguous out of the record: it
    /// is local-only, never named by a link that also names another item.
    #[tokio::test]
    async fn guids_for_entry_ids_leaves_an_ambiguous_link_out() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let feed_url = "https://amb.example/f.xml";
        let feed_id = feed_for_item_ids(&pool, feed_url).await?;
        let home = Some("https://amb.example/");
        insert_entries(&pool, feed_id, &[synth("h1", home), synth("h2", home)], 0).await?;
        let (r1, r2) = (
            row_id(&pool, feed_id, "h1").await?,
            row_id(&pool, feed_id, "h2").await?,
        );
        let got = guids_for_entry_ids(&pool, "did:plc:r", feed_url, &[r1, r2]).await?;
        assert!(got.is_empty(), "an ambiguous link named a row: {got:?}");
        Ok(())
    }

    /// The reader never applies an incoming link to rows whose link is
    /// ambiguous here, even if another instance saw that link alone.
    #[tokio::test]
    async fn entries_for_guids_does_not_match_an_ambiguous_link() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let feed_url = "https://amb.example/f.xml";
        let feed_id = feed_for_item_ids(&pool, feed_url).await?;
        let home = Some("https://amb.example/");
        insert_entries(&pool, feed_id, &[synth("h1", home), synth("h2", home)], 0).await?;
        let got = entries_for_guids(
            &pool,
            "did:plc:r",
            feed_url,
            &["https://amb.example/".to_string()],
        )
        .await?;
        assert!(got.is_empty(), "an ambiguous link matched rows: {got:?}");
        Ok(())
    }

    /// A: publisher id; B: hash, link; C: synthetic, no link; D: at:// URI;
    /// E: publisher id sharing B's link; F: second hash sharing B's link.
    ///
    /// F is B after a title edit, so it arrives in a LATER fetch: two id-less
    /// items sharing a link within ONE fetch are different items, and that
    /// link is no item id (`guid_synthesized = 2`, see the tests below).
    async fn item_id_rows(pool: &SqlitePool) -> Result<(i64, [i64; 6])> {
        let feed_url = "https://ids.example/f.xml";
        let feed_id = feed_for_item_ids(pool, feed_url).await?;
        let rows = [
            ("pub-1", Some("https://x/1"), false),
            ("hash", Some("https://x/2"), true),
            ("featherreader:synthetic:abc", None, true),
            (
                "at://did:plc:a/site.standard.document/3k",
                Some("https://x/4"),
                false,
            ),
            ("pub-2", Some("https://x/2"), false),
            ("hash-f", Some("https://x/2"), true),
        ];
        let entries: Vec<NewEntry> = rows
            .iter()
            .map(|(g, u, f)| NewEntry {
                guid: (*g).into(),
                url: u.map(str::to_string),
                guid_synthesized: *f,
                ..Default::default()
            })
            .collect();
        insert_entries(pool, feed_id, &entries[..5], 0).await?;
        insert_entries(pool, feed_id, &entries[5..], 0).await?;
        let mut ids = [0; 6];
        for (i, (g, _, _)) in rows.iter().enumerate() {
            ids[i] = row_id(pool, feed_id, g).await?;
        }
        Ok((feed_id, ids))
    }

    #[tokio::test]
    async fn guids_for_entry_ids_names_a_synthesized_row_by_its_link() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let (_, [a, b, c, d, ..]) = item_id_rows(&pool).await?;
        let got = guids_for_entry_ids(
            &pool,
            "did:plc:r",
            "https://ids.example/f.xml",
            &[a, b, c, d],
        )
        .await?
        .into_iter()
        .map(|(k, v)| (k, v.id))
        .collect::<std::collections::HashMap<i64, String>>();
        let want: std::collections::HashMap<i64, String> = [
            (a, "pub-1".to_string()),
            (b, "https://x/2".to_string()),
            (d, "at://did:plc:a/site.standard.document/3k".to_string()),
        ]
        .into_iter()
        .collect();
        assert_eq!(got, want);
        Ok(())
    }

    #[tokio::test]
    async fn entries_for_guids_matches_a_guid_or_a_synthesized_rows_link() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let (_, [a, b, _c, _d, _e, f]) = item_id_rows(&pool).await?;
        let ids = |m: &std::collections::HashMap<String, Vec<GuidEntry>>, k: &str| -> Vec<i64> {
            m.get(k)
                .map(|v| v.iter().map(|e| e.id).collect())
                .unwrap_or_default()
        };
        let q: Vec<String> = ["pub-1", "hash", "https://x/2", "nope"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let got = entries_for_guids(&pool, "did:plc:r", "https://ids.example/f.xml", &q).await?;
        assert_eq!(ids(&got, "pub-1"), vec![a]);
        assert_eq!(ids(&got, "hash"), vec![b]);
        assert_eq!(
            ids(&got, "https://x/2"),
            vec![b, f],
            "the link names the synthesized rows only, ascending; the publisher-id row sharing it is not matched"
        );
        assert!(!got.contains_key("nope"));
        let q: Vec<String> = ["https://x/2/", "HTTPS://x/2"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let got = entries_for_guids(&pool, "did:plc:r", "https://ids.example/f.xml", &q).await?;
        assert!(got.is_empty(), "matching is exact: {got:?}");
        Ok(())
    }

    // ---- #287: when a row was last marked read or unread ----------------

    async fn read_marked_at(pool: &SqlitePool, did: &str, id: i64) -> Result<Option<String>> {
        Ok(sqlx::query_scalar(
            "SELECT read_marked_at FROM entry_state WHERE did = ?1 AND entry_id = ?2",
        )
        .bind(did)
        .bind(id)
        .fetch_optional(pool)
        .await?
        .flatten())
    }

    async fn set_state_stamps(pool: &SqlitePool, did: &str, id: i64, at: &str) -> Result<()> {
        sqlx::query(
            "UPDATE entry_state SET read_marked_at = ?3, updated_at = ?3 \
             WHERE did = ?1 AND entry_id = ?2",
        )
        .bind(did)
        .bind(id)
        .bind(at)
        .execute(pool)
        .await?;
        Ok(())
    }

    /// A fresh database has the column.
    #[tokio::test]
    async fn a_fresh_database_has_read_marked_at() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pragma_table_info('entry_state') WHERE name = 'read_marked_at'",
        )
        .fetch_one(&pool)
        .await?;
        assert_eq!(n, 1);
        Ok(())
    }

    /// **Starring a row is not a read/unread mark**: it bumps `updated_at`,
    /// and must leave the time of the last read/unread mark alone, or an old
    /// row starred today would look like the newest mark.
    #[tokio::test]
    async fn starring_never_changes_read_marked_at() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let did = "did:plc:rm";
        let (feed_id, [a, b, ..]) = item_id_rows(&pool).await?;
        replace_sub_refs(&pool, did, &[feed_id]).await?;
        mark_read(&pool, did, a, true).await?;
        set_state_stamps(&pool, did, a, "2026-03-01T00:00:00Z").await?;
        mark_starred(&pool, did, a, true).await?;
        mark_starred(&pool, did, a, false).await?;
        assert_eq!(
            read_marked_at(&pool, did, a).await?.as_deref(),
            Some("2026-03-01T00:00:00Z")
        );
        // A row that was only ever starred has no read mark.
        mark_starred(&pool, did, b, true).await?;
        assert_eq!(read_marked_at(&pool, did, b).await?, None);
        Ok(())
    }

    /// Every writer of `entry_state.read` stamps `read_marked_at`.
    #[tokio::test]
    async fn every_read_writer_stamps_read_marked_at() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let did = "did:plc:rw";
        let (feed_id, [a, b, ..]) = item_id_rows(&pool).await?;
        replace_sub_refs(&pool, did, &[feed_id]).await?;
        let recent = |s: Option<String>| -> bool {
            let t = crate::time::parse_rfc3339(&s.expect("stamped")).unwrap();
            (crate::time::now() - t).as_secs().abs() < 60
        };
        // mark_read, both values.
        mark_read(&pool, did, a, true).await?;
        assert!(recent(read_marked_at(&pool, did, a).await?));
        set_state_stamps(&pool, did, a, "2000-01-01T00:00:00Z").await?;
        mark_read(&pool, did, a, false).await?;
        assert!(recent(read_marked_at(&pool, did, a).await?));
        // mark_feed_read, both values, on a row that already has an old mark.
        set_state_stamps(&pool, did, a, "2000-01-01T00:00:00Z").await?;
        mark_feed_read(&pool, did, feed_id, true).await?;
        assert!(recent(read_marked_at(&pool, did, a).await?));
        assert!(recent(read_marked_at(&pool, did, b).await?));
        set_state_stamps(&pool, did, b, "2000-01-01T00:00:00Z").await?;
        mark_feed_read(&pool, did, feed_id, false).await?;
        assert!(recent(read_marked_at(&pool, did, b).await?));
        Ok(())
    }

    /// An import stamps the REMOTE record's `updatedAt` (in UTC), not now.
    #[tokio::test]
    async fn an_import_stamps_the_remote_updated_at() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let did = "did:plc:imp";
        let feed_url = "https://ids.example/f.xml";
        let (feed_id, [a, b, ..]) = item_id_rows(&pool).await?;
        replace_sub_refs(&pool, did, &[feed_id]).await?;
        mark_read(&pool, did, a, true).await?; // creates the cursor
        let entry = |id| GuidEntry {
            id,
            read: false,
            updated_at: None,
        };
        let n = import_remote_read_state(
            &pool,
            did,
            feed_url,
            &[entry(b)],
            &[],
            "2026-02-03T04:05:06+02:00",
        )
        .await?;
        assert_eq!(n, 1);
        assert_eq!(
            read_marked_at(&pool, did, b).await?.as_deref(),
            Some("2026-02-03T02:05:06Z")
        );
        // And an unread import likewise.
        let snap = GuidEntry {
            id: b,
            read: true,
            updated_at: sqlx::query_scalar(
                "SELECT updated_at FROM entry_state WHERE did = ?1 AND entry_id = ?2",
            )
            .bind(did)
            .bind(b)
            .fetch_one(&pool)
            .await?,
        };
        import_remote_read_state(&pool, did, feed_url, &[], &[snap], "2026-02-04T00:00:00Z")
            .await?;
        assert_eq!(
            read_marked_at(&pool, did, b).await?.as_deref(),
            Some("2026-02-04T00:00:00Z")
        );
        Ok(())
    }

    /// **The reviewer's scenario.** b1 read at T1, b2 unread at T2, then b1
    /// starred at T3: the item id is unread, because the last read/unread mark
    /// was b2's.
    #[tokio::test]
    async fn starring_an_old_read_row_does_not_make_it_the_newest_mark() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let did = "did:plc:rev";
        let feed_url = "https://ids.example/f.xml";
        let (feed_id, [_a, b, _c, _d, _e, f]) = item_id_rows(&pool).await?;
        replace_sub_refs(&pool, did, &[feed_id]).await?;
        // b and f share the link https://x/2.
        mark_read(&pool, did, b, true).await?;
        mark_read(&pool, did, f, true).await?;
        mark_read(&pool, did, f, false).await?;
        set_state_stamps(&pool, did, b, "2026-03-01T00:00:00Z").await?;
        set_state_stamps(&pool, did, f, "2026-03-02T00:00:00Z").await?;
        mark_starred(&pool, did, b, true).await?; // T3: bumps updated_at only
        let got = guids_for_entry_ids(&pool, did, feed_url, &[b, f]).await?;
        assert_eq!(
            got[&b].marked_at.as_deref(),
            Some("2026-03-01T00:00:00Z"),
            "marked_at must be the read mark, not the star"
        );
        assert_eq!(got[&f].marked_at.as_deref(), Some("2026-03-02T00:00:00Z"));
        Ok(())
    }

    /// **Compaction keeps every explicit unread** (#287): the written record
    /// carries the later of the local and the remote mark, so an exception
    /// above the local mark may be load-bearing.
    #[tokio::test]
    async fn compaction_keeps_explicit_unread_exceptions() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let did = "did:plc:keepunread";
        let feed_url = "https://keepunread.example/f.xml";
        let feed_id = feed_for_item_ids(&pool, feed_url).await?;
        let entries: Vec<NewEntry> = (0..10)
            .map(|i| NewEntry {
                guid: format!("u-{i:02}"),
                published: Some(format!("2026-01-{:02}T00:00:00Z", i + 1)),
                ..Default::default()
            })
            .collect();
        insert_entries(&pool, feed_id, &entries, 0).await?;
        replace_sub_refs(&pool, did, &[feed_id]).await?;
        let mut ids = Vec::new();
        for i in 0..10 {
            ids.push(row_id(&pool, feed_id, &format!("u-{i:02}")).await?);
        }
        for id in &ids {
            mark_read(&pool, did, *id, true).await?;
        }
        let seventh = ids[6];
        mark_read(&pool, did, seventh, false).await?;

        let mark = compact_cursor(&pool, did, feed_url).await?;
        assert_eq!(mark.as_deref(), Some("2026-01-06T00:00:00Z"));
        let after = get_cursor(&pool, did, feed_url).await?.expect("cursor");
        let read: std::collections::HashSet<String> = serde_json::from_str(&after.read_ids)?;
        assert_eq!(
            read,
            [ids[7], ids[8], ids[9]]
                .iter()
                .map(|i| i.to_string())
                .collect(),
            "reads above the hole stay"
        );
        let unread: Vec<String> = serde_json::from_str(&after.unread_ids)?;
        assert_eq!(
            unread,
            vec![seventh.to_string()],
            "the explicit unread was dropped"
        );
        Ok(())
    }

    /// The water-mark may never cover an unread entry, and may never move
    /// backwards. Both would re-assert articles as read that are not.
    #[tokio::test]
    async fn compaction_stops_below_the_oldest_unread_entry() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let did = "did:plc:gap";
        let feed_url = "https://gap.example/f.xml";
        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: feed_url.to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        let entries: Vec<NewEntry> = (0..10)
            .map(|i| NewEntry {
                guid: format!("g-{i:02}"),
                published: Some(format!("2026-02-{:02}T00:00:00Z", i + 1)),
                ..Default::default()
            })
            .collect();
        insert_entries(&pool, feed_id, &entries, 0).await?;
        replace_sub_refs(&pool, did, &[feed_id]).await?;

        let mut oldest_first = list_entries(&pool, did, ListView::All, None, 100, 0).await?;
        oldest_first.reverse();
        // Read everything EXCEPT the third-oldest: a hole at 2026-02-03.
        for (i, row) in oldest_first.iter().enumerate() {
            if i != 2 {
                mark_read(&pool, did, row.id, true).await?;
            }
        }

        let watermark = compact_cursor(&pool, did, feed_url)
            .await?
            .expect("advances");
        assert_eq!(
            watermark, "2026-02-02T00:00:00Z",
            "the water-mark jumped the unread hole"
        );
        let after = get_cursor(&pool, did, feed_url).await?.expect("cursor");
        let kept: Vec<String> = serde_json::from_str(&after.read_ids)?;
        assert_eq!(
            kept.len(),
            7,
            "the 7 reads ABOVE the hole must stay as explicit exceptions"
        );
        // The unread hole is above the water-mark, so it needs no unread
        // exception — everything above the mark is unread by default.
        let unread: Vec<String> = serde_json::from_str(&after.unread_ids)?;
        assert!(
            unread.is_empty(),
            "redundant unread exceptions survived: {unread:?}"
        );

        // Idempotent, and never backwards: re-running changes nothing.
        assert_eq!(
            compact_cursor(&pool, did, feed_url).await?,
            None,
            "a second compaction moved a water-mark that was already correct"
        );
        Ok(())
    }

    /// Nothing read yet, or nothing in the feed: compaction must be a no-op
    /// rather than inventing a water-mark that asserts the backlog is read.
    #[tokio::test]
    async fn compaction_never_invents_a_water_mark() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let did = "did:plc:none";
        let feed_url = "https://none.example/f.xml";
        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: feed_url.to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        replace_sub_refs(&pool, did, &[feed_id]).await?;

        // Empty feed: no entries at all.
        assert_eq!(compact_cursor(&pool, did, feed_url).await?, None);

        insert_entries(
            &pool,
            feed_id,
            &[
                NewEntry {
                    guid: "n-1".to_string(),
                    published: Some("2026-03-01T00:00:00Z".to_string()),
                    ..Default::default()
                },
                NewEntry {
                    guid: "n-2".to_string(),
                    published: Some("2026-03-02T00:00:00Z".to_string()),
                    ..Default::default()
                },
            ],
            0,
        )
        .await?;

        // Nothing read: the OLDEST entry is unread, so there is no timestamp
        // strictly below it and the mark cannot move at all.
        assert_eq!(
            compact_cursor(&pool, did, feed_url).await?,
            None,
            "a water-mark appeared with nothing read — that asserts the backlog is read"
        );
        Ok(())
    }

    /// **The unsave desync: clearing a star must work for an UNSUBSCRIBED feed.**
    ///
    /// That is the whole case. Every other starred path is `sub_ref`-scoped, so
    /// an entry that is cached AND starred in a feed the reader has since
    /// unsubscribed from is invisible to all of them — including the starred
    /// list itself. Its PDS record therefore renders as "not cached", and the
    /// button on that row deletes the record. If clearing the local star were
    /// `sub_ref`-scoped too, it would silently do nothing, and the star would
    /// reappear with no record behind it the moment the reader resubscribed.
    #[tokio::test]
    async fn a_star_can_be_cleared_after_unsubscribing_from_its_feed() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let did = "did:plc:unsub";
        let feed_id = seed_big_entries(&pool, did, 3).await?;
        let rows = list_entries(&pool, did, ListView::All, None, 10, 0).await?;
        let target = rows[0].clone();
        mark_starred(&pool, did, target.id, true).await?;
        assert_eq!(get_starred_for_did(&pool, did).await?.len(), 1);

        // Unsubscribe. The entry stays cached and stays starred, but every
        // sub_ref-scoped read now skips it.
        replace_sub_refs(&pool, did, &[]).await?;
        assert!(
            get_starred_for_did(&pool, did).await?.is_empty(),
            "fixture precondition: the star must be invisible to the scoped read"
        );
        assert!(
            matches!(
                starred_identities(&pool, did, 1_000).await?,
                StarredIdentities::All(ref v) if v.is_empty()
            ),
            "fixture precondition: the identity lookup must miss it too"
        );
        let still_starred: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM entry_state WHERE did = ?1 AND starred = 1")
                .bind(did)
                .fetch_one(&pool)
                .await?;
        assert_eq!(
            still_starred, 1,
            "the star is still there, just unreachable"
        );

        // The removal path must reach it anyway.
        let cleared =
            clear_star_by_identity(&pool, did, target.url.as_deref(), Some(&target.guid)).await?;
        assert_eq!(cleared, 1, "the star survived the unsave");
        let after: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM entry_state WHERE did = ?1 AND starred = 1")
                .bind(did)
                .fetch_one(&pool)
                .await?;
        assert_eq!(after, 0);

        // Resubscribing must NOT bring it back.
        replace_sub_refs(&pool, did, &[feed_id]).await?;
        assert!(
            get_starred_for_did(&pool, did).await?.is_empty(),
            "the star came back after resubscribing — the desync is still there"
        );
        Ok(())
    }

    /// It clears only the CALLER's star, and only for the matching article.
    ///
    /// Omitting `sub_ref` is safe precisely because `did` is not optional; this
    /// pins that, and that a non-matching identity is a no-op rather than a
    /// wildcard.
    #[tokio::test]
    async fn clearing_a_star_touches_only_that_did_and_that_article() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let mine = "did:plc:mine";
        let theirs = "did:plc:theirs";
        let feed_id = seed_big_entries(&pool, mine, 3).await?;
        replace_sub_refs(&pool, theirs, &[feed_id]).await?;
        let rows = list_entries(&pool, mine, ListView::All, None, 10, 0).await?;

        for r in &rows {
            mark_starred(&pool, mine, r.id, true).await?;
            mark_starred(&pool, theirs, r.id, true).await?;
        }

        let target = &rows[1];
        assert_eq!(
            clear_star_by_identity(&pool, mine, target.url.as_deref(), Some(&target.guid)).await?,
            1
        );

        let count = |did: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>(
                    "SELECT COUNT(*) FROM entry_state WHERE did = ?1 AND starred = 1",
                )
                .bind(did)
                .fetch_one(&pool)
                .await
                .unwrap()
            }
        };
        assert_eq!(count(mine).await, 2, "it cleared more than the one article");
        assert_eq!(count(theirs).await, 3, "it cleared another DID's stars");

        // An identity that matches nothing is a no-op, not a wildcard.
        assert_eq!(
            clear_star_by_identity(&pool, mine, Some("https://nope.example/x"), Some("nope"))
                .await?,
            0
        );
        assert_eq!(count(mine).await, 2);
        // **Clearing an already-cleared star is a no-op**, reported as one:
        // `web::unsave` branches on `Ok(0)` vs `Ok(n)` to decide whether a
        // local star was actually cleared. This used to be untested — every
        // article here was starred first — so `starred = 1` in the WHERE clause
        // could be widened to `IN (0, 1)` with the suite green, rewriting
        // `updated_at` on rows that changed nothing and logging clears that
        // never happened.
        let before: String = sqlx::query_scalar(
            "SELECT updated_at FROM entry_state WHERE did = ?1 AND entry_id = ?2",
        )
        .bind(mine)
        .bind(target.id)
        .fetch_one(&pool)
        .await?;
        assert_eq!(
            clear_star_by_identity(&pool, mine, target.url.as_deref(), Some(&target.guid)).await?,
            0,
            "a second clear reported rows it did not change"
        );
        let after: String = sqlx::query_scalar(
            "SELECT updated_at FROM entry_state WHERE did = ?1 AND entry_id = ?2",
        )
        .bind(mine)
        .bind(target.id)
        .fetch_one(&pool)
        .await?;
        assert_eq!(before, after, "a no-op clear rewrote updated_at");

        // And neither identifier present does nothing at all.
        assert_eq!(clear_star_by_identity(&pool, mine, None, None).await?, 0);
        assert_eq!(
            clear_star_by_identity(&pool, mine, Some(""), Some("")).await?,
            0
        );
        assert_eq!(count(mine).await, 2);
        Ok(())
    }

    /// `starred_identities` must span the WHOLE starred set, not a page.
    ///
    /// The starred view matches PDS saved records against it; a cached article
    /// missing from the set renders as "not cached", and that row's button
    /// deletes the PDS RECORD instead of un-starring the entry. Narrowing this
    /// set changes what a click destroys.
    #[tokio::test]
    async fn starred_identities_span_the_whole_set() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let did = "did:plc:ident";
        seed_big_entries(&pool, did, 150).await?;
        for row in list_entries(&pool, did, ListView::All, None, 1_000, 0).await? {
            mark_starred(&pool, did, row.id, true).await?;
        }

        let identities = match starred_identities(&pool, did, 20_000).await? {
            StarredIdentities::All(v) => v,
            StarredIdentities::Truncated => panic!("150 rows must not read as truncated"),
        };
        assert_eq!(
            identities.len(),
            150,
            "the identity set was truncated to a page"
        );
        assert!(identities
            .iter()
            .all(|(url, guid)| url.is_some() && !guid.is_empty()));

        // **Hitting the cap must be REPORTED, not absorbed.** It used to return
        // an arbitrary subset with no way to tell, and every starred article
        // outside that subset then rendered an un-save button that deletes the
        // PDS record rather than un-starring the entry.
        assert!(
            matches!(
                starred_identities(&pool, did, 10).await?,
                StarredIdentities::Truncated
            ),
            "a truncated identity set reported itself as complete"
        );
        // Landing EXACTLY on the cap is complete, not truncated — the query asks
        // for one extra row precisely so the two are distinguishable.
        assert!(
            matches!(
                starred_identities(&pool, did, 150).await?,
                StarredIdentities::All(ref v) if v.len() == 150
            ),
            "a set exactly at the cap was misreported as truncated"
        );
        Ok(())
    }

    /// Prev/next ids are bounded too, and keep the list's ordering.
    #[tokio::test]
    async fn entry_ids_are_ordered_and_capped() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let did = "did:plc:ids";
        seed_big_entries(&pool, did, 60).await?;

        let capped = list_entry_ids(&pool, did, ListView::All, None, 25).await?;
        assert_eq!(capped.len(), 25);

        let rows = list_entries(&pool, did, ListView::All, None, 25, 0).await?;
        assert_eq!(
            capped,
            rows.iter().map(|e| e.id).collect::<Vec<_>>(),
            "the id list and the row list disagree on ordering"
        );
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Read-state PDS sync wiring: marking read/unread must project into the
    // per-feed `read_cursor` and mark it dirty so the batched flusher pushes it.
    // Before this wiring `mark_read` touched only `entry_state`; nothing dirtied
    // a cursor, so the flusher never synced read-state to the PDS.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn mark_read_dirties_the_feed_cursor() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let feed_url = "https://example.com/feed.xml";
        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: feed_url.to_string().into(),
                title: Some("Example".to_string()),
                ..Default::default()
            },
        )
        .await?;
        insert_entries(
            &pool,
            feed_id,
            &[
                NewEntry {
                    guid: "g1".to_string(),
                    published: Some("2026-07-10T00:00:00Z".to_string()),
                    ..Default::default()
                },
                NewEntry {
                    guid: "g2".to_string(),
                    published: Some("2026-07-11T00:00:00Z".to_string()),
                    ..Default::default()
                },
            ],
            0,
        )
        .await?;
        let did = "did:plc:reader";
        replace_sub_refs(&pool, did, &[feed_id]).await?;

        // No cursor exists yet.
        assert!(get_cursor(&pool, did, feed_url).await?.is_none());
        assert_eq!(dirty_cursors(&pool, did).await?.len(), 0);

        // Mark one entry read → the feed's read_cursor row now exists, dirty=1,
        // and dirty_cursors returns it (the exact assertion the fix requires).
        let e1 = entries_for_feed(&pool, did, feed_id).await?[0].id;
        assert!(mark_read(&pool, did, e1, true).await?);

        let cursor = get_cursor(&pool, did, feed_url)
            .await?
            .expect("mark_read must create the feed's read_cursor");
        assert!(cursor.dirty, "cursor must be dirty after mark_read");
        assert!(
            cursor.read_ids.contains(&e1.to_string()),
            "the read entry id must be in read_ids: {}",
            cursor.read_ids
        );
        let dirty = dirty_cursors(&pool, did).await?;
        assert_eq!(dirty.len(), 1, "flusher must see the newly dirty cursor");
        assert_eq!(dirty[0].feed_url, feed_url);

        // Marking it unread again moves the id to unread_ids and keeps it dirty.
        assert!(mark_read(&pool, did, e1, false).await?);
        let cursor = get_cursor(&pool, did, feed_url).await?.unwrap();
        assert!(cursor.dirty);
        assert!(
            cursor.unread_ids.contains(&e1.to_string()),
            "unread id must be in unread_ids: {}",
            cursor.unread_ids
        );
        assert!(
            !cursor.read_ids.contains(&e1.to_string()),
            "id must have left read_ids: {}",
            cursor.read_ids
        );

        // mark_feed_read dirties the one per-feed cursor too (batched, not
        // per-article).
        assert!(mark_feed_read(&pool, did, feed_id, true).await? > 0);
        let cursor = get_cursor(&pool, did, feed_url).await?.unwrap();
        assert!(cursor.dirty);
        assert_eq!(dirty_cursors(&pool, did).await?.len(), 1);

        // A non-subscriber's mark_read is a no-op and dirties NO cursor.
        let outsider = "did:plc:outsider";
        assert!(!mark_read(&pool, outsider, e1, true).await?);
        assert_eq!(dirty_cursors(&pool, outsider).await?.len(), 0);

        // The conditional clear only clears when updated_at matches the snapshot.
        let snap = dirty_cursors(&pool, did).await?[0].clone();
        // A stale updated_at must NOT clear (models a concurrent re-dirty).
        clear_cursor_dirty(&pool, did, feed_url, "1999-01-01T00:00:00Z").await?;
        assert_eq!(
            dirty_cursors(&pool, did).await?.len(),
            1,
            "stale-snapshot clear must be a no-op"
        );
        // The matching updated_at clears it.
        clear_cursor_dirty(&pool, did, feed_url, &snap.updated_at).await?;
        assert_eq!(dirty_cursors(&pool, did).await?.len(), 0);

        Ok(())
    }

    #[test]
    fn json_id_set_toggle_is_set_like() {
        // Add is idempotent, remove drops, output is a JSON string array.
        let s = json_id_set_toggle("[]", 5, true);
        assert_eq!(s, r#"["5"]"#);
        assert_eq!(json_id_set_toggle(&s, 5, true), r#"["5"]"#); // no dup
        let s = json_id_set_toggle(&s, 7, true);
        assert_eq!(s, r#"["5","7"]"#);
        let s = json_id_set_toggle(&s, 5, false);
        assert_eq!(s, r#"["7"]"#);
        // Tolerates numeric-array input and malformed input.
        assert_eq!(json_id_set_toggle("[1,2]", 3, true), r#"["1","2","3"]"#);
        assert_eq!(json_id_set_toggle("garbage", 1, true), r#"["1"]"#);
    }

    // -----------------------------------------------------------------------
    // Per-DID isolation: the shared cache is one row per URL, but the READ
    // SURFACE (entries/unread/starred) and the read/star MUTATIONS are scoped
    // to the caller's own subscriptions (`sub_ref`). User A must never see or
    // mutate user B's entries.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn per_did_isolation_scopes_reads_and_mutations() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;

        // Two feeds in the SHARED cache; A subscribes to feed_a, B to feed_b.
        let feed_a = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://a.example/feed.xml".to_string().into(),
                title: Some("A".to_string()),
                ..Default::default()
            },
        )
        .await?;
        let feed_b = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://b.example/feed.xml".to_string().into(),
                title: Some("B".to_string()),
                ..Default::default()
            },
        )
        .await?;

        insert_entries(
            &pool,
            feed_a,
            &[NewEntry {
                guid: "a-1".to_string(),
                url: Some("https://a.example/1".to_string()),
                title: Some("A one".to_string()),
                published: Some("2026-07-10T00:00:00Z".to_string()),
                content_html: Some("<p>secret A body</p>".to_string()),
                ..Default::default()
            }],
            0,
        )
        .await?;
        insert_entries(
            &pool,
            feed_b,
            &[NewEntry {
                guid: "b-1".to_string(),
                url: Some("https://b.example/1".to_string()),
                title: Some("B one".to_string()),
                published: Some("2026-07-11T00:00:00Z".to_string()),
                content_html: Some("<p>secret B body</p>".to_string()),
                ..Default::default()
            }],
            0,
        )
        .await?;

        let did_a = "did:plc:aaaa";
        let did_b = "did:plc:bbbb";
        replace_sub_refs(&pool, did_a, &[feed_a]).await?;
        replace_sub_refs(&pool, did_b, &[feed_b]).await?;

        // The id of B's only entry (the one A must not be able to touch).
        let b_entry_id = entries_for_feed(&pool, did_b, feed_b).await?[0].id;

        // --- entries_for_feed is scoped: A sees A's feed, not B's ------------
        assert_eq!(entries_for_feed(&pool, did_a, feed_a).await?.len(), 1);
        assert!(
            entries_for_feed(&pool, did_a, feed_b).await?.is_empty(),
            "A must not read entries of a feed it does not subscribe to"
        );

        // --- unread list is scoped -------------------------------------------
        let unread_a = get_unread_for_did(&pool, did_a).await?;
        assert_eq!(unread_a.len(), 1);
        assert_eq!(unread_a[0].guid, "a-1");
        let unread_b = get_unread_for_did(&pool, did_b).await?;
        assert_eq!(unread_b.len(), 1);
        assert_eq!(unread_b[0].guid, "b-1");

        // --- did_subscribes_to_entry authorizes correctly --------------------
        assert!(did_subscribes_to_entry(&pool, did_b, b_entry_id).await?);
        assert!(
            !did_subscribes_to_entry(&pool, did_a, b_entry_id).await?,
            "A does not subscribe to B's feed"
        );

        // --- mark_read is authorized: A CANNOT mark B's entry ----------------
        assert!(
            !mark_read(&pool, did_a, b_entry_id, true).await?,
            "non-subscriber mark_read must be a no-op (→ 404), never a mutation"
        );
        // B's unread list is untouched by A's attempt.
        assert_eq!(get_unread_for_did(&pool, did_b).await?.len(), 1);
        // A subscriber CAN mark it.
        assert!(mark_read(&pool, did_b, b_entry_id, true).await?);
        assert_eq!(get_unread_for_did(&pool, did_b).await?.len(), 0);

        // --- toggle_star is authorized the same way --------------------------
        assert!(
            !mark_starred(&pool, did_a, b_entry_id, true).await?,
            "non-subscriber mark_starred must be a no-op (→ 404)"
        );
        assert!(
            get_starred_for_did(&pool, did_a).await?.is_empty(),
            "A's starred list stays empty after the rejected attempt"
        );
        assert!(mark_starred(&pool, did_b, b_entry_id, true).await?);
        assert_eq!(get_starred_for_did(&pool, did_b).await?.len(), 1);
        // B's star never leaks into A's starred list.
        assert!(get_starred_for_did(&pool, did_a).await?.is_empty());

        // --- feeds_for_did is scoped to the DID's OWN sub_ref ----------------
        // This is the PDS-unreachable fallback's projection: it must NEVER
        // widen a DID's surface to feeds it does not subscribe to. A sees only
        // feed_a; B (still subscribed to feed_b here) sees only feed_b.
        let a_feeds = feeds_for_did(&pool, did_a).await?;
        assert_eq!(a_feeds.len(), 1);
        assert_eq!(a_feeds[0].id, feed_a);
        let b_feeds = feeds_for_did(&pool, did_b).await?;
        assert_eq!(b_feeds.len(), 1);
        assert_eq!(b_feeds[0].id, feed_b);

        // --- resync drops a feed from the surface when the sub goes away ------
        replace_sub_refs(&pool, did_b, &[]).await?;
        assert!(get_unread_for_did(&pool, did_b).await?.is_empty());
        assert!(get_starred_for_did(&pool, did_b).await?.is_empty());
        assert!(entries_for_feed(&pool, did_b, feed_b).await?.is_empty());
        // And the fallback projection is empty too — fail CLOSED, not open.
        assert!(feeds_for_did(&pool, did_b).await?.is_empty());

        Ok(())
    }

    // -----------------------------------------------------------------------
    // PDS-outage authorization (fail CLOSED). REGRESSION GUARD for the past
    // FAIL-OPEN bug (fixed in 2e53e0e): `resolve_subscriptions`' PDS/sidecar-
    // unreachable fallback used to synthesize a DID's `sub_ref` from EVERY
    // cached feed (`due_feeds(.., i64::MAX)`), granting cross-tenant read +
    // mutate during any outage. The fix serves the DID's OWN last-known
    // `sub_ref` via `feeds_for_did(did)` and NEVER widens it.
    //
    // This test replays that fixed fallback at the store layer — the seam the
    // web handler drives when `list_subscriptions_sorted(did) -> Err`. The
    // key adversarial shape is an ORPHAN cached feed (in the shared cache but
    // subscribed by NO ONE): the old fail-open code would have folded it into
    // the caller's surface. If the fail-open is reintroduced, `feeds_for_did`
    // would include that orphan and every assertion below flips — so this is a
    // real guard, not a tautology.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn pds_outage_fallback_fails_closed_not_open() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;

        let did_a = "did:plc:aaaa";

        // feed_a: A's own subscription (its last-known `sub_ref`; the fallback
        // may serve this stale but must not widen past it).
        let feed_a = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://a.example/feed.xml".to_string().into(),
                title: Some("A".to_string()),
                ..Default::default()
            },
        )
        .await?;
        // feed_orphan: present in the SHARED cache but subscribed by NO DID.
        // This is exactly what the fail-open path would have leaked to A.
        let feed_orphan = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://orphan.example/feed.xml".to_string().into(),
                title: Some("Orphan".to_string()),
                ..Default::default()
            },
        )
        .await?;

        insert_entries(
            &pool,
            feed_a,
            &[NewEntry {
                guid: "a-1".to_string(),
                url: Some("https://a.example/1".to_string()),
                title: Some("A one".to_string()),
                published: Some("2026-07-10T00:00:00Z".to_string()),
                content_html: Some("<p>A body</p>".to_string()),
                ..Default::default()
            }],
            0,
        )
        .await?;
        insert_entries(
            &pool,
            feed_orphan,
            &[NewEntry {
                guid: "orphan-1".to_string(),
                url: Some("https://orphan.example/1".to_string()),
                title: Some("Orphan one".to_string()),
                published: Some("2026-07-11T00:00:00Z".to_string()),
                content_html: Some("<p>secret orphan body</p>".to_string()),
                ..Default::default()
            }],
            0,
        )
        .await?;

        // A's last-known subscription set is feed_a ONLY. No `sub_ref` row ever
        // points any DID at feed_orphan.
        replace_sub_refs(&pool, did_a, &[feed_a]).await?;

        // Grab the orphan entry id via a transient sub so we can address it,
        // then drop the sub — nobody subscribes to feed_orphan afterwards.
        replace_sub_refs(&pool, "did:plc:seed", &[feed_orphan]).await?;
        let orphan_entry_id = entries_for_feed(&pool, "did:plc:seed", feed_orphan).await?[0].id;
        replace_sub_refs(&pool, "did:plc:seed", &[]).await?;

        // --- Replay the FIXED fallback projection ----------------------------
        // This is what `resolve_subscriptions` serves on the Err (outage) path:
        // the caller's OWN feeds, never widened. It must contain feed_a and
        // NEVER the orphan. (The old fail-open synthesized from every cached
        // feed → this vec would have held feed_orphan too.)
        let fallback = feeds_for_did(&pool, did_a).await?;
        let fallback_ids: Vec<i64> = fallback.iter().map(|f| f.id).collect();
        assert_eq!(
            fallback_ids,
            vec![feed_a],
            "outage fallback must serve ONLY A's own last-known sub_ref, \
             never widen to the orphan cached feed"
        );
        assert!(
            !fallback_ids.contains(&feed_orphan),
            "FAIL-OPEN regression: outage fallback leaked an unsubscribed \
             cached feed into A's surface"
        );

        // --- With that projection in place, EVERY scoped read denies A -------
        assert!(
            !did_subscribes_to_entry(&pool, did_a, orphan_entry_id).await?,
            "A must not be authorized for an orphan feed's entry during an outage"
        );
        assert!(
            entries_for_feed(&pool, did_a, feed_orphan)
                .await?
                .is_empty(),
            "entries_for_feed must not expose the orphan feed to A during an outage"
        );
        // Neither the unread nor the starred list may surface the orphan entry.
        let unread_guids: Vec<String> = get_unread_for_did(&pool, did_a)
            .await?
            .into_iter()
            .map(|e| e.guid)
            .collect();
        assert!(
            !unread_guids.iter().any(|g| g == "orphan-1"),
            "orphan entry leaked into A's unread list during an outage"
        );
        assert!(
            get_starred_for_did(&pool, did_a).await?.is_empty(),
            "A has no starred entries; the orphan must not appear"
        );

        // --- And EVERY scoped mutation is a no-op (→ 404 at the web layer) ---
        assert!(
            !mark_read(&pool, did_a, orphan_entry_id, true).await?,
            "A must not mark an orphan feed's entry read during an outage"
        );
        assert!(
            !mark_starred(&pool, did_a, orphan_entry_id, true).await?,
            "A must not star an orphan feed's entry during an outage"
        );
        assert_eq!(
            mark_feed_read(&pool, did_a, feed_orphan, true).await?,
            0,
            "A must not mark-all-read the orphan feed during an outage"
        );

        // Nothing was written for A against the orphan entry.
        let es_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM entry_state WHERE did = ?1 AND entry_id = ?2")
                .bind(did_a)
                .bind(orphan_entry_id)
                .fetch_one(&pool)
                .await?;
        assert_eq!(es_count, 0, "no cross-tenant mutation during the outage");

        Ok(())
    }

    // -----------------------------------------------------------------------
    // Closed-beta invite gate
    // -----------------------------------------------------------------------

    #[test]
    fn code_gen_shape_and_alphabet() {
        for _ in 0..200 {
            let code = generate_invite_code().unwrap();
            assert!(code.starts_with("FEATHER-"), "bad prefix: {code}");
            let body = &code["FEATHER-".len()..];
            assert_eq!(body.len(), CODE_BODY_LEN, "bad body length: {code}");
            // Every body char must be from the ambiguity-free alphabet — in
            // particular NEVER I/O/0/1.
            for c in body.chars() {
                assert!(
                    CODE_ALPHABET.contains(&(c as u8)),
                    "char {c:?} not in alphabet ({code})"
                );
                assert!(
                    !matches!(c, 'I' | 'O' | '0' | '1'),
                    "ambiguous char {c:?} leaked into {code}"
                );
            }
        }
        // Two codes in a row must differ (unguessable / random).
        assert_ne!(
            generate_invite_code().unwrap(),
            generate_invite_code().unwrap()
        );
    }

    #[tokio::test]
    async fn busy_timeout_is_applied() -> Result<()> {
        // Opening an on-disk DB and reading back the PRAGMA proves the pool
        // carries busy_timeout = 5000 ms.
        let dir = std::env::temp_dir().join(format!("fr-busy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).ok();
        let path = dir.join("busy.db");
        let url = format!("sqlite://{}", path.display());
        let pool = init_url(&url).await?;
        let row = sqlx::query("PRAGMA busy_timeout").fetch_one(&pool).await?;
        let timeout: i64 = row.get(0);
        assert_eq!(timeout, 5000, "busy_timeout should be 5000 ms");
        pool.close().await;
        std::fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[tokio::test]
    async fn redeem_valid_grants_seat() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let code = mint_code(&pool, "did:plc:creator", 3600).await?;
        assert!(!has_beta_access(&pool, "did:plc:new").await?);

        let out = redeem_code(&pool, &code, "did:plc:new", Some("new.bsky"), 100).await?;
        assert_eq!(out, Ok(()));
        assert!(has_beta_access(&pool, "did:plc:new").await?);
        assert_eq!(count_beta_access(&pool).await?, 1);

        // The code is now spent — a second redeem is AlreadyRedeemed.
        let again = redeem_code(&pool, &code, "did:plc:other", None, 100).await?;
        assert_eq!(again, Err(RedeemError::AlreadyRedeemed));
        Ok(())
    }

    #[tokio::test]
    async fn redeem_not_found() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let out = redeem_code(&pool, "FEATHER-NOPENOPE", "did:plc:x", None, 100).await?;
        assert_eq!(out, Err(RedeemError::NotFound));
        Ok(())
    }

    /// Insert an already-expired `active` code directly (mint_code clamps a
    /// negative ttl to 0, so the past-expiry case is set up by hand).
    async fn insert_expired_code(pool: &SqlitePool, code: &str, creator: &str) -> Result<()> {
        let now = now_unix();
        sqlx::query(
            r#"INSERT INTO invite_codes
               (code, creator_did, status, invitee_did, created_at, expires_at, redeemed_at)
               VALUES (?1, ?2, 'active', NULL, ?3, ?4, NULL)"#,
        )
        .bind(code)
        .bind(creator)
        .bind(now - 100)
        .bind(now - 10) // expires_at in the past
        .execute(pool)
        .await?;
        Ok(())
    }

    #[tokio::test]
    async fn redeem_expired() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        insert_expired_code(&pool, "FEATHER-EXPIRED0", "did:plc:creator").await?;
        let out = redeem_code(&pool, "FEATHER-EXPIRED0", "did:plc:new", None, 100).await?;
        assert_eq!(out, Err(RedeemError::Expired));
        // No seat granted.
        assert_eq!(count_beta_access(&pool).await?, 0);
        Ok(())
    }

    #[tokio::test]
    async fn redeem_capacity_full() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        // Cap of 1, one seat already taken by an admin seed.
        ensure_seed(&pool, &["did:plc:admin".to_string()]).await?;
        assert_eq!(count_beta_access(&pool).await?, 1);

        let code = mint_code(&pool, "did:plc:admin", 3600).await?;
        let out = redeem_code(&pool, &code, "did:plc:new", None, 1).await?;
        assert_eq!(out, Err(RedeemError::CapacityFull));
        // Seat NOT granted and the code NOT consumed (tx rolled back).
        assert!(!has_beta_access(&pool, "did:plc:new").await?);
        // Raising the cap lets the same code redeem.
        let ok = redeem_code(&pool, &code, "did:plc:new", None, 2).await?;
        assert_eq!(ok, Ok(()));
        Ok(())
    }

    #[tokio::test]
    async fn count_active_codes_excludes_expired_and_redeemed() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        assert_eq!(count_active_codes(&pool).await?, 0);

        // Two live codes.
        let a = mint_code(&pool, "did:plc:bot", 3600).await?;
        let _b = mint_code(&pool, "did:plc:bot", 3600).await?;
        assert_eq!(count_active_codes(&pool).await?, 2);

        // An expired code doesn't count.
        insert_expired_code(&pool, "FEATHER-EXPIRED0", "did:plc:bot").await?;
        assert_eq!(count_active_codes(&pool).await?, 2);

        // Redeeming one drops the active count.
        let out = redeem_code(&pool, &a, "did:plc:new", None, 100).await?;
        assert_eq!(out, Ok(()));
        assert_eq!(count_active_codes(&pool).await?, 1);
        Ok(())
    }

    #[tokio::test]
    async fn expire_and_seed() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        // An already-expired code is swept to `expired`.
        insert_expired_code(&pool, "FEATHER-EXPIRED1", "did:plc:creator").await?;
        let live = mint_code(&pool, "did:plc:creator", 3600).await?;
        let n = expire_old_codes(&pool).await?;
        assert_eq!(n, 1, "exactly the past-expiry code should flip");
        // The live code still redeems.
        assert_eq!(
            redeem_code(&pool, &live, "did:plc:new", None, 100).await?,
            Ok(())
        );

        // ensure_seed is idempotent.
        let created = ensure_seed(
            &pool,
            &["did:plc:seed1".to_string(), "did:plc:seed2".to_string()],
        )
        .await?;
        assert_eq!(created, 2);
        let created2 = ensure_seed(&pool, &["did:plc:seed1".to_string()]).await?;
        assert_eq!(created2, 0, "re-seeding an existing DID is a no-op");
        assert!(has_beta_access(&pool, "did:plc:seed1").await?);
        Ok(())
    }

    /// **The sweep spares a REDEEMED code that is past its TTL.** The
    /// existing sweep test seeds one active past-expiry code and one live
    /// one, so the `status = 'active'` guard never excludes anything — with
    /// it deleted the suite stayed green. Without it the hourly sweep rewrites
    /// redeemed codes to `expired`, destroying the redemption the invite audit
    /// trail depends on and inflating the logged sweep count.
    #[tokio::test]
    async fn the_expiry_sweep_spares_redeemed_codes() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let code = mint_code(&pool, "did:plc:creator", 3600).await?;
        assert!(redeem_code(&pool, &code, "did:plc:new", None, 100)
            .await?
            .is_ok());
        // Time passes: the redeemed code is now past its TTL.
        sqlx::query("UPDATE invite_codes SET expires_at = ?1 WHERE code = ?2")
            .bind(now_unix() - 10)
            .bind(&code)
            .execute(&pool)
            .await?;
        insert_expired_code(&pool, "FEATHER-EXPIRED2", "did:plc:creator").await?;

        let n = expire_old_codes(&pool).await?;
        assert_eq!(n, 1, "the sweep counted the redeemed code");
        let status: String = sqlx::query_scalar("SELECT status FROM invite_codes WHERE code = ?1")
            .bind(&code)
            .fetch_one(&pool)
            .await?;
        assert_eq!(status, "redeemed", "the sweep rewrote a redemption");
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Hardening caps: per-DID sub count, global feed count, per-feed entry trim.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn count_helpers_track_feeds_and_subs() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        assert_eq!(count_feeds(&pool).await?, 0);

        let mut ids = Vec::new();
        for i in 0..3 {
            let id = upsert_feed(
                &pool,
                &NewFeed {
                    url: format!("https://f{i}.example/feed.xml").into(),
                    ..Default::default()
                },
            )
            .await?;
            ids.push(id);
        }
        assert_eq!(count_feeds(&pool).await?, 3);

        let did = "did:plc:capcheck";
        assert_eq!(count_subscriptions_for_did(&pool, did).await?, 0);
        replace_sub_refs(&pool, did, &ids).await?;
        assert_eq!(count_subscriptions_for_did(&pool, did).await?, 3);
        Ok(())
    }

    #[tokio::test]
    async fn insert_entries_trims_over_cap_keeping_newest() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://firehose.example/feed.xml".to_string().into(),
                ..Default::default()
            },
        )
        .await?;

        // Insert 5 entries with ascending published dates, cap retained to 2.
        let batch: Vec<NewEntry> = (0..5)
            .map(|i| NewEntry {
                guid: format!("g-{i}"),
                title: Some(format!("E{i}")),
                published: Some(format!("2026-07-0{}T00:00:00Z", i + 1)),
                ..Default::default()
            })
            .collect();
        insert_entries(&pool, feed_id, &batch, 2).await?;

        let did = "did:plc:trim";
        replace_sub_refs(&pool, did, &[feed_id]).await?;
        let kept = entries_for_feed(&pool, did, feed_id).await?;
        assert_eq!(
            kept.len(),
            2,
            "over-cap feed trimmed to the newest 2 entries"
        );
        // Newest first: g-4 (2026-07-05), g-3 (2026-07-04).
        assert_eq!(kept[0].guid, "g-4");
        assert_eq!(kept[1].guid, "g-3");
        Ok(())
    }

    /// Regression: an UNDATED entry (NULL `published`) that was fetched most
    /// recently must NOT be evicted in favour of an older *dated* entry. The
    /// trim orders by `COALESCE(published, fetched_at) DESC`; under the old
    /// `ORDER BY published DESC` a NULL-published row sorts LAST and is dropped
    /// first even when it is the freshest thing in the feed.
    #[tokio::test]
    async fn insert_entries_trims_keeps_fresh_undated_over_stale_dated() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://undated.example/feed.xml".to_string().into(),
                ..Default::default()
            },
        )
        .await?;

        // Two OLD dated entries (fetched long ago), plus one UNDATED entry
        // fetched most recently. Cap = 2, so exactly one row must be evicted.
        let batch = vec![
            NewEntry {
                guid: "old-dated-1".to_string(),
                title: Some("Old A".to_string()),
                published: Some("2026-07-01T00:00:00Z".to_string()),
                fetched_at: Some("2026-07-01T00:00:00Z".to_string()),
                ..Default::default()
            },
            NewEntry {
                guid: "old-dated-2".to_string(),
                title: Some("Old B".to_string()),
                published: Some("2026-07-02T00:00:00Z".to_string()),
                fetched_at: Some("2026-07-02T00:00:00Z".to_string()),
                ..Default::default()
            },
            NewEntry {
                guid: "fresh-undated".to_string(),
                title: Some("Fresh undated".to_string()),
                published: None,
                fetched_at: Some("2026-07-11T00:00:00Z".to_string()),
                ..Default::default()
            },
        ];
        insert_entries(&pool, feed_id, &batch, 2).await?;

        let did = "did:plc:undated";
        replace_sub_refs(&pool, did, &[feed_id]).await?;
        let kept = entries_for_feed(&pool, did, feed_id).await?;
        assert_eq!(kept.len(), 2, "over-cap feed trimmed to 2 entries");
        let guids: Vec<&str> = kept.iter().map(|e| e.guid.as_str()).collect();
        assert!(
            guids.contains(&"fresh-undated"),
            "the freshly-fetched undated entry must survive the trim, kept: {guids:?}"
        );
        assert!(
            guids.contains(&"old-dated-2"),
            "the newer dated entry survives; the OLDEST dated entry is the one evicted, kept: {guids:?}"
        );
        assert!(
            !guids.contains(&"old-dated-1"),
            "the oldest dated entry is the one that should be evicted, kept: {guids:?}"
        );
        Ok(())
    }

    /// **It must actually GROW — the name used to be a lie.**
    ///
    /// The earlier body was three lines asserting only `before > 0`. There was
    /// no second measurement, so `db_size_bytes` returning a constant `1` passed.
    /// That matters because this number is the poller's disk watermark: a size
    /// that never moves means the pause never trips and the volume fills
    /// instead.
    #[tokio::test]
    async fn db_size_is_positive_and_grows() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let before = db_size_bytes(&pool).await?;
        assert!(before > 0, "a schema-initialised DB has a non-zero size");

        // Enough rows that the file must gain pages, not just fill slack.
        seed_big_entries(&pool, "did:plc:growth", 400).await?;

        let after = db_size_bytes(&pool).await?;
        assert!(
            after > before,
            "the database grew by {} bytes after 400 seeded entries; the size is \
             not tracking the data, so the disk watermark can never trip",
            after.saturating_sub(before),
        );
        Ok(())
    }

    /// `purge_did_data` removes every per-DID row the caller owns (read/star
    /// state, cursors, sub_ref projection, beta seat, created invite codes) —
    /// and touches no other DID's rows nor the shared feeds/entries cache.
    #[tokio::test]
    async fn purge_did_data_removes_only_the_callers_rows() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;

        // A shared feed + entry both DIDs can subscribe to.
        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://example.com/feed.xml".to_string().into(),
                title: Some("Example".to_string()),
                ..Default::default()
            },
        )
        .await?;
        insert_entries(
            &pool,
            feed_id,
            &[NewEntry {
                guid: "g-1".to_string(),
                url: Some("https://example.com/a".to_string()),
                title: Some("First".to_string()),
                published: Some("2026-07-10T08:00:00Z".to_string()),
                ..Default::default()
            }],
            0,
        )
        .await?;
        let entry_id: i64 = sqlx::query_scalar("SELECT id FROM entries WHERE guid = 'g-1'")
            .fetch_one(&pool)
            .await?;

        let victim = "did:plc:victim";
        let bystander = "did:plc:bystander";

        // Seed BOTH DIDs with a full spread of per-DID rows.
        for did in [victim, bystander] {
            replace_sub_refs(&pool, did, &[feed_id]).await?;
            assert!(mark_read(&pool, did, entry_id, true).await?);
            assert!(mark_starred(&pool, did, entry_id, true).await?);
            upsert_cursor(
                &pool,
                &ReadCursor {
                    did: did.to_string(),
                    feed_url: "https://example.com/feed.xml".to_string(),
                    read_through: Some("2026-07-10T08:00:00Z".to_string()),
                    read_ids: "[]".to_string(),
                    unread_ids: "[]".to_string(),
                    dirty: false,
                    pds_created: false,
                    updated_at: now_rfc3339(),
                },
            )
            .await?;
            grant_access(&pool, did, Some("h.example"), "admin", None).await?;
            mint_code(&pool, did, 3600).await?;
            // An in-flight login (#259). The purge never unseals the secrets, so
            // placeholders stand in for the ciphertext.
            sqlx::query(
                "INSERT INTO oauth_state (state, browser_binding_hash, pkce_verifier, \
                 dpop_key_jwk, issuer, pds_url, did, auth_method, redirect_uri, \
                 requested_scope, request_uri, expires_at) \
                 VALUES (?1, 'b', 'sealed', 'sealed', 'https://pds.example', \
                 'https://pds.example', ?2, 'private_key_jwt', \
                 'https://reader.example/oauth/callback', 'atproto', 'urn:r', 4102444800)",
            )
            .bind(format!("state-{did}"))
            .bind(did)
            .execute(&pool)
            .await?;
        }

        // Purge only the victim.
        let counts = purge_did_data(&pool, victim).await?;
        assert_eq!(
            counts.entry_state, 1,
            "one entry_state row (read+star merge)"
        );
        assert_eq!(counts.read_cursor, 1);
        assert_eq!(counts.sub_ref, 1);
        assert_eq!(counts.beta_access, 1);
        assert_eq!(counts.invite_codes, 1);
        assert_eq!(counts.oauth_state, 1);
        assert_eq!(counts.total(), 6);

        // The victim has zero rows left in every per-DID table.
        let es: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM entry_state WHERE did = ?1")
            .bind(victim)
            .fetch_one(&pool)
            .await?;
        assert_eq!(es, 0, "victim still had entry_state rows");
        let rc: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM read_cursor WHERE did = ?1")
            .bind(victim)
            .fetch_one(&pool)
            .await?;
        assert_eq!(rc, 0, "victim still had read_cursor rows");
        let sr: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sub_ref WHERE did = ?1")
            .bind(victim)
            .fetch_one(&pool)
            .await?;
        assert_eq!(sr, 0, "victim still had sub_ref rows");
        assert!(
            !has_beta_access(&pool, victim).await?,
            "victim still had a beta seat"
        );
        let victim_codes: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM invite_codes WHERE creator_did = ?1")
                .bind(victim)
                .fetch_one(&pool)
                .await?;
        assert_eq!(victim_codes, 0);
        let os: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM oauth_state WHERE did = ?1")
            .bind(victim)
            .fetch_one(&pool)
            .await?;
        assert_eq!(os, 0, "victim still had an in-flight login (#259)");

        // The bystander is untouched.
        assert!(has_beta_access(&pool, bystander).await?);
        let bystander_subs = count_subscriptions_for_did(&pool, bystander).await?;
        assert_eq!(bystander_subs, 1, "bystander's sub_ref survived");
        let bystander_codes: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM invite_codes WHERE creator_did = ?1")
                .bind(bystander)
                .fetch_one(&pool)
                .await?;
        assert_eq!(bystander_codes, 1);
        let bystander_logins: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM oauth_state WHERE did = ?1")
                .bind(bystander)
                .fetch_one(&pool)
                .await?;
        assert_eq!(bystander_logins, 1, "bystander's in-flight login survived");

        // The shared cache is intact.
        assert_eq!(count_feeds(&pool).await?, 1);

        // Idempotent: purging again removes nothing.
        let again = purge_did_data(&pool, victim).await?;
        assert_eq!(again.total(), 0);

        Ok(())
    }

    /// A departing DID leaves back-references on rows that belong to OTHER DIDs:
    ///   * the invite code it *redeemed* to join (inviter's row: `invitee_did`);
    ///   * seats it *granted* to others (`beta_access.granted_by`).
    /// `purge_did_data` must scrub both so no per-DID residue survives, while
    /// leaving those other DIDs' rows otherwise intact (their access is kept).
    #[tokio::test]
    async fn purge_did_data_scrubs_cross_did_back_references() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;

        let inviter = "did:plc:inviter";
        let leaver = "did:plc:leaver";
        let friend = "did:plc:friend";

        // inviter mints a code; leaver redeems it to join (stamps invitee_did).
        let inviter_code = mint_code(&pool, inviter, 3600).await?;
        grant_access(&pool, inviter, None, "admin", None).await?;
        assert_eq!(
            redeem_code(&pool, &inviter_code, leaver, Some("leaver.bsky"), 100).await?,
            Ok(())
        );

        // leaver mints a code; friend redeems it (stamps friend's granted_by).
        let leaver_code = mint_code(&pool, leaver, 3600).await?;
        assert_eq!(
            redeem_code(&pool, &leaver_code, friend, Some("friend.bsky"), 100).await?,
            Ok(())
        );

        // Precondition: the leaver DID is present in both back-reference columns.
        let invitee_before: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM invite_codes WHERE invitee_did = ?1")
                .bind(leaver)
                .fetch_one(&pool)
                .await?;
        assert_eq!(
            invitee_before, 1,
            "leaver should be an invitee before purge"
        );
        let granted_before: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM beta_access WHERE granted_by = ?1")
                .bind(leaver)
                .fetch_one(&pool)
                .await?;
        assert_eq!(granted_before, 1, "leaver should be a granter before purge");

        // Purge the leaver.
        let counts = purge_did_data(&pool, leaver).await?;
        assert_eq!(
            counts.invitee_scrubbed, 1,
            "the redeemed code's invitee_did"
        );
        assert_eq!(counts.granted_by_scrubbed, 1, "the seat leaver granted");

        // No residue: the leaver DID appears in NEITHER back-reference column.
        let invitee_after: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM invite_codes WHERE invitee_did = ?1")
                .bind(leaver)
                .fetch_one(&pool)
                .await?;
        assert_eq!(invitee_after, 0, "leaver survived in invitee_did");
        let granted_after: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM beta_access WHERE granted_by = ?1")
                .bind(leaver)
                .fetch_one(&pool)
                .await?;
        assert_eq!(granted_after, 0, "leaver survived in granted_by");

        // The other DIDs' rows are kept: the friend still has a seat (redacted
        // granter), and the inviter's code row still exists (invitee NULLed).
        assert!(
            has_beta_access(&pool, friend).await?,
            "friend's seat must survive the leaver's scrub"
        );
        let friend_granted_by: String =
            sqlx::query_scalar("SELECT granted_by FROM beta_access WHERE did = ?1")
                .bind(friend)
                .fetch_one(&pool)
                .await?;
        assert_eq!(friend_granted_by, REDACTED_DID);
        let inviter_code_rows: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM invite_codes WHERE creator_did = ?1")
                .bind(inviter)
                .fetch_one(&pool)
                .await?;
        assert_eq!(inviter_code_rows, 1, "inviter's code row must survive");

        Ok(())
    }

    // -- F2: consecutive-error count drives the poll backoff -----------------

    /// **Rows that failed only because we could not poll them are cleared.**
    ///
    /// Excluding `at://` from `due_feeds` stops NEW failures; it does nothing
    /// about the ones already recorded. This instance carries 19 such rows at
    /// 35+ consecutive errors each — accumulated entirely by our own refusal to
    /// fetch a scheme we had not implemented. Left alone they keep counting
    /// toward `in_backoff` and `badly_broken`, so a public page would report
    /// unsupported feeds as broken publishers forever, with no poll that could
    /// ever clear them since they are no longer selected.
    ///
    /// Safe to re-run because of WHAT it clears, not because the count cannot
    /// grow: only rows never polled successfully (`last_polled IS NULL`) — see
    /// `the_at_uri_error_clearing_spares_a_row_that_has_been_polled`.
    #[tokio::test]
    async fn the_migration_clears_error_counts_on_unpollable_at_uri_rows() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        for url in [
            "https://real.example/feed.xml",
            "at://did:plc:ohutz6x5acjmpuulp3x7wxxc/app.bsky.feed.post/3lab",
        ] {
            upsert_feed(
                &pool,
                &NewFeed {
                    url: url.to_string().into(),
                    ..Default::default()
                },
            )
            .await?;
            sqlx::query(
                "UPDATE feeds SET consecutive_errors = 35, last_error_kind = 'fetch', \
                 last_error = 'unsupported scheme' WHERE url = ?1",
            )
            .bind(url)
            .execute(&pool)
            .await?;
        }

        apply_migrations(&pool).await?;

        let (at_errors, at_kind, at_detail): (i64, Option<String>, Option<String>) =
            sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "SELECT consecutive_errors, last_error_kind, last_error FROM feeds \
                 WHERE kind = '{}'",
                crate::feed::FeedKind::Unsupported.as_str()
            )))
            .fetch_one(&pool)
            .await?;
        assert_eq!(at_errors, 0, "an unpollable row kept its failure count");
        // A row with no errors carries no reason — the invariant
        // `reset_feed_errors` upholds, and the migration must too.
        assert_eq!(at_kind, None, "an unpollable row kept its failure kind");
        assert_eq!(at_detail, None, "an unpollable row kept its failure detail");

        // A real feed's failure history is NOT touched — it is still meaningful.
        let http_errors: i64 = sqlx::query_scalar(
            "SELECT consecutive_errors FROM feeds WHERE url = 'https://real.example/feed.xml'",
        )
        .fetch_one(&pool)
        .await?;
        assert_eq!(http_errors, 35, "a real feed's history was discarded");
        Ok(())
    }

    /// **An `at://` feed is never selected for polling.**
    ///
    /// (Since 0.4.0 these are rows of kind `unsupported`: an at-URI that is not a
    /// well-formed publication, which no reader can fetch.) Selecting them does not
    /// leave the feature dormant — it manufactures a permanent failure per row,
    /// which since the cause histogram is *published* as an unreachable
    /// publisher. This instance already carries 19 such rows, subscribed before
    /// the scheme was refused.
    ///
    /// They are skipped rather than failed: unsupported is not broken, and the
    /// difference is the whole point of recording a cause at all.
    #[tokio::test]
    async fn an_at_uri_feed_is_never_due_for_polling() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        for url in [
            "https://example.com/feed.xml",
            "at://did:plc:ohutz6x5acjmpuulp3x7wxxc/app.bsky.feed.post/3lab",
            "at://alice.example.com/site.standard.publication/3lab",
        ] {
            upsert_feed(
                &pool,
                &NewFeed {
                    url: url.to_string().into(),
                    ..Default::default()
                },
            )
            .await?;
        }
        // All three have a NULL next_poll, which sorts FIRST — so if at:// were
        // selectable at all it would be selected before the http feed.
        let due = due_feeds(&pool, "2026-09-20T00:00:00Z", 50).await?;
        let urls: Vec<&str> = due.iter().map(|f| f.url.as_str()).collect();
        assert_eq!(
            urls,
            ["https://example.com/feed.xml"],
            "an at:// feed was handed to the poller"
        );
        Ok(())
    }

    #[tokio::test]
    async fn feed_error_count_bumps_and_resets() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let url = "https://broken.example/feed.xml";
        upsert_feed(
            &pool,
            &NewFeed {
                url: url.to_string().into(),
                ..Default::default()
            },
        )
        .await?;

        // A fresh feed starts at 0 errors.
        let feed = get_feed_by_url(&pool, url).await?.expect("feed exists");
        assert_eq!(feed.consecutive_errors, 0);

        // N consecutive failures grow the count 1,2,3, and — fed through
        // `backoff_for` — the backoff grows with it (never latched at the floor).
        let mut last = std::time::Duration::ZERO;
        for expected in 1..=3 {
            let count = bump_feed_errors(
                &pool,
                url,
                crate::feed::FailureKind::Fetch,
                "connection refused",
            )
            .await?;
            assert_eq!(count, expected, "bump returns the new count");
            let backoff = crate::feed::backoff_for(count as u32);
            assert!(
                backoff >= last,
                "backoff must not shrink as errors accumulate"
            );
            last = backoff;
        }
        // Growth actually happened (2 errors backs off longer than 1).
        assert!(crate::feed::backoff_for(2) > crate::feed::backoff_for(1));
        assert_eq!(
            get_feed_by_url(&pool, url)
                .await?
                .unwrap()
                .consecutive_errors,
            3
        );

        // A success resets the streak to 0 (back to the normal cadence).
        reset_feed_errors(&pool, url).await?;
        assert_eq!(
            get_feed_by_url(&pool, url)
                .await?
                .unwrap()
                .consecutive_errors,
            0
        );
        Ok(())
    }

    /// **A recovered feed keeps no reason for having failed.**
    ///
    /// Added because a mutation found this untested: deleting the
    /// `last_error_kind = NULL, last_error = NULL` half of `reset_feed_errors`
    /// left the entire suite green. The histogram filters on
    /// `consecutive_errors > 0`, so a stale row would not inflate the public
    /// count — but anything reading the row directly would be handed a cause
    /// that stopped applying, which is the exact failure this column was added
    /// to end. A guarantee nothing checks is a comment.
    #[tokio::test]
    async fn a_successful_poll_clears_the_recorded_failure_reason() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let url = "https://recovers.example/feed.xml";
        upsert_feed(
            &pool,
            &NewFeed {
                url: url.to_string().into(),
                ..Default::default()
            },
        )
        .await?;

        bump_feed_errors(&pool, url, crate::feed::FailureKind::Fetch, "SENTINEL_WHY").await?;
        let failing: (Option<String>, Option<String>) =
            sqlx::query_as("SELECT last_error_kind, last_error FROM feeds WHERE url = ?1")
                .bind(url)
                .fetch_one(&pool)
                .await?;
        assert_eq!(
            failing.0.as_deref(),
            Some("fetch"),
            "the kind was not stored"
        );
        assert_eq!(
            failing.1.as_deref(),
            Some("SENTINEL_WHY"),
            "the detail was not stored"
        );

        reset_feed_errors(&pool, url).await?;
        let recovered: (Option<String>, Option<String>) =
            sqlx::query_as("SELECT last_error_kind, last_error FROM feeds WHERE url = ?1")
                .bind(url)
                .fetch_one(&pool)
                .await?;
        assert_eq!(
            recovered.0, None,
            "a healthy feed still names a failure kind"
        );
        assert_eq!(
            recovered.1, None,
            "a healthy feed still carries error detail"
        );
        Ok(())
    }

    /// **The closed vocabulary is closed where it is READ, not only written.**
    ///
    /// `FailureKind::parse` promises that a kind string from a newer build is
    /// not "silently attributed to a cause this one recognises" — and the
    /// histogram's comment leaned on it. But review found `parse` had zero
    /// production callers: `poll_health` handed the raw column to the public
    /// template, so an unrecognised string got its own bucket, rendered
    /// verbatim. The protection existed only as a doc comment.
    ///
    /// A row written by a future build must land in `unknown`.
    #[tokio::test]
    async fn an_unrecognised_failure_kind_folds_into_unknown() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        for (url, kind) in [
            ("https://a.example/f.xml", Some("fetch")),
            ("https://b.example/f.xml", Some("quota")), // a newer build's kind
            ("https://c.example/f.xml", None),          // a legacy row
        ] {
            upsert_feed(
                &pool,
                &NewFeed {
                    url: url.to_string().into(),
                    ..Default::default()
                },
            )
            .await?;
            sqlx::query(
                "UPDATE feeds SET consecutive_errors = 1, last_error_kind = ?2 WHERE url = ?1",
            )
            .bind(url)
            .bind(kind)
            .execute(&pool)
            .await?;
        }
        let now = crate::time::now();
        let health = poll_health(
            &pool,
            &now.rfc3339_secs(),
            &(now - jiff::SignedDuration::from_hours(1)).rfc3339_secs(),
        )
        .await?;
        let mut kinds = health.failure_kinds.clone();
        kinds.sort();
        assert_eq!(
            kinds,
            vec![("fetch".to_string(), 1), ("unknown".to_string(), 2)],
            "an unrecognised kind reached the public histogram as its own bucket: {:?}",
            health.failure_kinds
        );
        Ok(())
    }

    /// **The migration is exercised against a table that predates the columns.**
    ///
    /// Every other test here builds a fresh database, where `CREATE TABLE`
    /// already contains `last_error_kind` / `last_error` — so `ensure_column`,
    /// the code path that actually runs against the production volume, was
    /// never executed by any of them. A bad `ALTER` would have been found at
    /// boot, on the one machine, by crash-looping: `apply_migrations` runs
    /// inside `init`, and the entrypoint takes the container down when a child
    /// dies.
    ///
    /// Builds the OLD table shape by hand, puts a failing row in it, migrates,
    /// and asserts both that the columns arrive and that the pre-existing row
    /// survives with NULLs rather than being rewritten or dropped.
    #[tokio::test]
    async fn the_last_error_columns_migrate_onto_a_table_that_predates_them() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;

        // Drop the current shape and rebuild the pre-migration one.
        sqlx::query("DROP TABLE feeds").execute(&pool).await?;
        sqlx::query(
            "CREATE TABLE feeds (
                id                 INTEGER PRIMARY KEY AUTOINCREMENT,
                url                TEXT NOT NULL UNIQUE,
                title              TEXT,
                site_url           TEXT,
                etag               TEXT,
                last_modified      TEXT,
                last_polled        TEXT,
                next_poll          TEXT,
                consecutive_errors INTEGER NOT NULL DEFAULT 0
            )",
        )
        .execute(&pool)
        .await?;
        sqlx::query("INSERT INTO feeds (url, consecutive_errors) VALUES (?1, 7)")
            .bind("https://legacy.example/feed.xml")
            .execute(&pool)
            .await?;

        apply_migrations(&pool).await?;

        // The columns exist...
        let cols: Vec<String> = sqlx::query("PRAGMA table_info(feeds)")
            .fetch_all(&pool)
            .await?
            .iter()
            .map(|r| r.get::<String, _>("name"))
            .collect();
        assert!(cols.iter().any(|c| c == "last_error_kind"), "{cols:?}");
        assert!(cols.iter().any(|c| c == "last_error"), "{cols:?}");

        // ...and the pre-existing row is intact, with no invented cause.
        let row: (i64, Option<String>, Option<String>) = sqlx::query_as(
            "SELECT consecutive_errors, last_error_kind, last_error FROM feeds WHERE url = ?1",
        )
        .bind("https://legacy.example/feed.xml")
        .fetch_one(&pool)
        .await?;
        assert_eq!(row.0, 7, "the migration disturbed an existing error count");
        assert_eq!(row.1, None, "a legacy row was given a cause it never had");
        assert_eq!(row.2, None);

        // And it is idempotent — `init` runs this on every boot.
        apply_migrations(&pool).await?;
        Ok(())
    }

    /// The stored detail is bounded — it is a remote server's text on an
    /// unattended path.
    #[tokio::test]
    async fn the_stored_error_detail_is_truncated() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let url = "https://verbose.example/feed.xml";
        upsert_feed(
            &pool,
            &NewFeed {
                url: url.to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        bump_feed_errors(
            &pool,
            url,
            crate::feed::FailureKind::Body,
            &"x".repeat(10_000),
        )
        .await?;
        let stored: (Option<String>,) =
            sqlx::query_as("SELECT last_error FROM feeds WHERE url = ?1")
                .bind(url)
                .fetch_one(&pool)
                .await?;
        assert_eq!(stored.0.unwrap().chars().count(), MAX_ERROR_DETAIL_CHARS);
        Ok(())
    }

    // -- F3: db_size_bytes ignores freed pages and drops after reclaim -------

    /// A new on-disk database must be created in INCREMENTAL mode.
    ///
    /// This is the whole fix for new instances: `auto_vacuum` was read by
    /// `reclaim` and set nowhere, so every database ran in NONE and `reclaim`
    /// always took its full-`VACUUM` branch — the one that cannot complete on a
    /// volume under the pressure that triggered the sweep. The pragma only binds
    /// on a database with no tables yet, so "at creation" is the load-bearing
    /// part, not "somewhere in init".
    #[tokio::test]
    async fn a_new_database_is_created_in_incremental_vacuum_mode() -> Result<()> {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("fr-autovac-{}.db", std::process::id()));
        for p in [
            path.display().to_string(),
            format!("{}-wal", path.display()),
            format!("{}-shm", path.display()),
        ] {
            std::fs::remove_file(&p).ok();
        }
        let pool = init_url(&format!("sqlite://{}", path.display())).await?;

        assert_eq!(
            auto_vacuum_mode(&pool).await?,
            AutoVacuum::Incremental,
            "a fresh database is still in the mode where reclaim needs a full VACUUM"
        );
        // And the WAL is bounded rather than growing to its high-water mark
        // forever.
        let limit: i64 = sqlx::query_scalar("PRAGMA journal_size_limit")
            .fetch_one(&pool)
            .await?;
        assert_eq!(
            limit, WAL_SIZE_LIMIT_BYTES,
            "journal_size_limit not applied"
        );

        // Being INCREMENTAL, the migration is a no-op — which is what makes the
        // flag safe for an operator to run without checking first.
        assert_eq!(
            migrate_to_incremental_vacuum(&pool, None).await?,
            VacuumMigration::NotNeeded(AutoVacuum::Incremental)
        );

        pool.close().await;
        for p in [
            path.display().to_string(),
            format!("{}-wal", path.display()),
            format!("{}-shm", path.display()),
        ] {
            std::fs::remove_file(&p).ok();
        }
        Ok(())
    }

    /// The migration refuses itself when the volume cannot hold the rebuild.
    ///
    /// A full `VACUUM` writes a complete second copy, so attempting one without
    /// headroom burns I/O on a box that has none and finishes nothing. Refusing
    /// is the entire reason this is an operator step rather than something
    /// `reclaim` does on its own.
    #[tokio::test]
    async fn the_vacuum_migration_refuses_without_headroom() -> Result<()> {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("fr-autovac-none-{}.db", std::process::id()));
        for p in [
            path.display().to_string(),
            format!("{}-wal", path.display()),
            format!("{}-shm", path.display()),
        ] {
            std::fs::remove_file(&p).ok();
        }
        // Build a database the way one that predates this change looks: create
        // the file in NONE mode explicitly, then populate it.
        let url = format!("sqlite://{}", path.display());
        let opts = SqliteConnectOptions::from_str(&url)?
            .create_if_missing(true)
            .foreign_keys(true)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
            .auto_vacuum(sqlx::sqlite::SqliteAutoVacuum::None);
        let pool = SqlitePoolOptions::new()
            .min_connections(1)
            .max_connections(1)
            .connect_with(opts)
            .await?;
        init_schema(&pool).await?;
        assert_eq!(auto_vacuum_mode(&pool).await?, AutoVacuum::None);

        // Zero free space: refused, and the mode is untouched.
        let refused = migrate_to_incremental_vacuum(&pool, Some(0)).await?;
        assert!(
            matches!(refused, VacuumMigration::RefusedNoHeadroom { .. }),
            "expected a refusal, got {refused:?}"
        );
        assert_eq!(
            auto_vacuum_mode(&pool).await?,
            AutoVacuum::None,
            "a refused migration must not have changed the mode"
        );

        // With headroom it runs, and the database ends up INCREMENTAL — which is
        // what makes `reclaim` cheap from then on.
        let done = migrate_to_incremental_vacuum(&pool, Some(u64::MAX)).await?;
        let VacuumMigration::Migrated {
            bytes_after,
            file_after,
            ..
        } = done
        else {
            panic!("expected a migration, got {done:?}");
        };
        assert_eq!(auto_vacuum_mode(&pool).await?, AutoVacuum::Incremental);
        // The reported size must not include the WAL the VACUUM just filled. In
        // WAL mode a VACUUM writes the whole rebuilt database through the WAL,
        // so without the truncating checkpoint this reads as roughly double —
        // "the migration doubled my database", from the one line the command
        // prints.
        let file_after = file_after.expect("an on-disk database has a file size") as i64;
        assert!(
            bytes_after <= file_after * 2,
            "bytes_after ({bytes_after}) is inflated by an untruncated WAL against a \
             {file_after}-byte file"
        );

        pool.close().await;
        for p in [
            path.display().to_string(),
            format!("{}-wal", path.display()),
            format!("{}-shm", path.display()),
        ] {
            std::fs::remove_file(&p).ok();
        }
        Ok(())
    }

    /// **R6 benchmark: what the retention sweep actually costs, and what fixes it.**
    ///
    /// `#[ignore]` — builds a ~1M-row database once per shape per scale (ten
    /// times), so it is a measurement tool rather than a test. Run with:
    ///
    /// ```text
    /// cargo test --lib -- --ignored --nocapture r6_measure_retention_sweep
    /// ```
    ///
    /// It exists because R6 was "every delete batch re-scans `entry_state`" and
    /// the honest answer was "measure before changing an index". Kept so the next
    /// candidate index can be tried against the same fixture rather than a new
    /// one. Findings are recorded in `design/REVIEW-ROUND-2.md`.
    #[tokio::test]
    #[ignore]
    async fn r6_measure_retention_sweep() -> Result<()> {
        const FEEDS: i64 = 500;
        const PER_FEED: i64 = 2_000; // matches `max_entries_per_feed`
        const PINNED: i64 = 50_000; // entry_state rows a reader has touched

        /// Build the fixture, apply `extra_indexes`, then plan and time a sweep.
        async fn run(
            label: &str,
            extra_indexes: &[&str],
            pinned: i64,
            old_list_form: bool,
        ) -> Result<()> {
            let dir = std::env::temp_dir();
            let path = dir.join(format!("fr-r6-{}-{label}.db", std::process::id()));
            // RAII, because every `?` between here and the end used to leak a
            // 1M-row fixture plus its -wal/-shm into the temp dir — six per run.
            struct Fixture(std::path::PathBuf);
            impl Fixture {
                fn wipe(&self) {
                    for p in [
                        self.0.display().to_string(),
                        format!("{}-wal", self.0.display()),
                        format!("{}-shm", self.0.display()),
                    ] {
                        std::fs::remove_file(&p).ok();
                    }
                }
            }
            impl Drop for Fixture {
                fn drop(&mut self) {
                    self.wipe();
                }
            }
            let fixture = Fixture(path.clone());
            fixture.wipe();
            let pool = init_url(&format!("sqlite://{}", path.display())).await?;

            // Bulk-build with SQL: a million round trips would measure the
            // fixture, not the sweep. Recursive CTE because `generate_series` is
            // not compiled into the bundled SQLite.
            sqlx::query(
                "WITH RECURSIVE n(value) AS ( \
                     SELECT 1 UNION ALL SELECT value + 1 FROM n WHERE value < ?1 \
                 ) \
                 INSERT INTO feeds (url) \
                 SELECT 'https://f' || value || '.example/x.xml' FROM n",
            )
            .bind(FEEDS)
            .execute(&pool)
            .await
            .context("seeding feeds")?;

            // Half the entries older than the window, half inside it.
            sqlx::query(
                "WITH RECURSIVE n(value) AS ( \
                     SELECT 1 UNION ALL SELECT value + 1 FROM n WHERE value < ?1 \
                 ) \
                 INSERT INTO entries (feed_id, guid, title, published, fetched_at) \
                 SELECT f.id, \
                        'g' || f.id || '-' || s.value, \
                        'Entry ' || s.value, \
                        CASE WHEN s.value % 2 = 0 THEN '2020-01-01T00:00:00Z' \
                             ELSE '2099-01-01T00:00:00Z' END, \
                        '2026-01-01T00:00:00Z' \
                 FROM feeds f, n s",
            )
            .bind(PER_FEED)
            .execute(&pool)
            .await?;

            // **A REALISTIC pin distribution, which the first version did not
            // have.** It made every row `read=0,starred=0` or `read=1,starred=1`,
            // so 100% of `entry_state` matched `starred = 1 OR read = 0` — there
            // were no "read and not starred" rows at all, which is the commonest
            // state a reader leaves behind. That mattered: a PARTIAL index on the
            // pinned predicate then covers the whole table and cannot be
            // selective, so measuring one against that fixture measures nothing.
            //
            // 90% read-and-unstarred (evictable), 10% pinned, split between
            // starred and unread.
            sqlx::query(
                "INSERT INTO entry_state (did, entry_id, read, starred, updated_at) \
                 SELECT 'did:plc:reader', id, \
                        CASE WHEN id % 10 <> 0 THEN 1 \
                             WHEN id % 20 = 0 THEN 1 ELSE 0 END, \
                        CASE WHEN id % 10 <> 0 THEN 0 \
                             WHEN id % 20 = 0 THEN 1 ELSE 0 END, \
                        '2026-01-01T00:00:00Z' \
                 FROM entries LIMIT ?1",
            )
            .bind(pinned)
            .execute(&pool)
            .await?;

            // Space is the other half of the trade: this is a 1 GB volume with a
            // 768 MiB watermark, so an index that buys time and costs disk can be
            // a net loss.
            let pages_before: i64 = sqlx::query_scalar("PRAGMA page_count")
                .fetch_one(&pool)
                .await?;
            let page_size: i64 = sqlx::query_scalar("PRAGMA page_size")
                .fetch_one(&pool)
                .await?;
            for idx in extra_indexes {
                sqlx::query(sqlx::AssertSqlSafe((*idx).to_string()))
                    .execute(&pool)
                    .await
                    .with_context(|| format!("creating {idx}"))?;
            }
            let pages_after: i64 = sqlx::query_scalar("PRAGMA page_count")
                .fetch_one(&pool)
                .await?;
            let index_bytes = (pages_after - pages_before) * page_size;

            // What the index costs on the WRITE path — the poller inserts
            // constantly, the sweep runs once a day.
            let t_ins = std::time::Instant::now();
            sqlx::query(
                "WITH RECURSIVE n(value) AS ( \
                     SELECT 1 UNION ALL SELECT value + 1 FROM n WHERE value < 10000 \
                 ) \
                 INSERT INTO entries (feed_id, guid, published, fetched_at) \
                 SELECT 1, 'ins-' || value, '2099-06-01T00:00:00Z', '2026-01-01T00:00:00Z' \
                 FROM n",
            )
            .execute(&pool)
            .await?;
            let insert_10k = t_ins.elapsed();

            // Give the planner statistics, as a long-lived instance would have.
            sqlx::query("ANALYZE").execute(&pool).await?;

            // The plan must describe the query this run actually TIMES. It used
            // to be hardcoded to the `NOT IN` form regardless, so four of six
            // runs printed a plan for a different query than the one measured —
            // in the artifact kept precisely to be the evidence.
            let planned = if old_list_form {
                "EXPLAIN QUERY PLAN SELECT id FROM entries \
                 WHERE COALESCE(published, fetched_at) < '2026-06-01T00:00:00Z' \
                   AND id NOT IN (SELECT entry_id FROM entry_state \
                                  WHERE starred = 1 OR read = 0) \
                 LIMIT 1000"
            } else {
                "EXPLAIN QUERY PLAN SELECT e.id FROM entries e \
                 WHERE COALESCE(e.published, e.fetched_at) < '2026-06-01T00:00:00Z' \
                   AND NOT EXISTS (SELECT 1 FROM entry_state s \
                                   WHERE s.entry_id = e.id \
                                     AND (s.starred = 1 OR s.read = 0)) \
                 LIMIT 1000"
            };
            let plan: Vec<String> = sqlx::query(sqlx::AssertSqlSafe(planned))
                .fetch_all(&pool)
                .await?
                .into_iter()
                .map(|r| r.get::<String, _>("detail"))
                .collect();

            // ONE variant per fixture — running both against the same database
            // measured the second against an already-emptied table, which
            // reported a 0-row "win" the first time this was written.
            let cutoff = (crate::time::now() - crate::time::days(30)).rfc3339_secs();
            let t = std::time::Instant::now();
            let deleted = if old_list_form {
                // The shape `prune_old_entries` used to have: the pinned set as
                // an `IN` list, re-materialised on every batch.
                let mut n = 0u64;
                loop {
                    let got = sqlx::query(
                        "DELETE FROM entries WHERE id IN ( \
                             SELECT id FROM entries \
                             WHERE COALESCE(published, fetched_at) < ?1 \
                               AND id NOT IN ( \
                                   SELECT entry_id FROM entry_state \
                                   WHERE starred = 1 OR read = 0 \
                               ) \
                             LIMIT 1000)",
                    )
                    .bind(&cutoff)
                    .execute(&pool)
                    .await?
                    .rows_affected();
                    n += got;
                    if got == 0 {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                n
            } else {
                // NOTE the arms are not identical work: this one goes through the
                // real `prune_old_entries`, which also runs the hard-ceiling pass
                // and the cursor scrub. The bias therefore runs AGAINST the
                // shipped form, so a win measured here is a lower bound — but the
                // two numbers are not a like-for-like microbenchmark.
                prune_old_entries(&pool, 30, 3650, 0).await?
            };
            let elapsed = t.elapsed();

            // State the fixture's shape, so a future reader cannot mistake a
            // degenerate distribution for a representative one again.
            let matching: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM entry_state WHERE starred = 1 OR read = 0",
            )
            .fetch_one(&pool)
            .await?;
            println!("\n=== {label}  (entry_state = {pinned}, pinned = {matching}) ===");
            println!(
                "  index cost: {:.1} MiB on disk, 10k inserts in {insert_10k:?}",
                index_bytes as f64 / 1024.0 / 1024.0
            );
            for l in &plan {
                println!("  plan: {l}");
            }
            println!(
                "  deleted {deleted} in {elapsed:?}  ({:?}/batch)",
                elapsed / (deleted as u32 / PRUNE_BATCH as u32).max(1)
            );

            pool.close().await;
            drop(fixture);
            Ok(())
        }

        // R6's own hypothesis was that the per-batch `entry_state` scan is the
        // cost. Both scales are measured because that scan grows with TOTAL
        // users, not with the feed being swept — 50k is one active reader,
        // 600k is the figure the schema comment cites as realistic.
        const AGE_IDX: &str =
            "CREATE INDEX idx_entries_age ON entries(COALESCE(published, fetched_at))";
        // The index R6 actually asked for. Its row is the one the rejection
        // turns on — "changes the plan, changes the time by nothing" — and an
        // earlier version of this benchmark dropped it, leaving that claim
        // resting on prose while the artifact kept to prove it could not.
        const PINNED_IDX: &str = "CREATE INDEX idx_es_pinned ON entry_state(entry_id) \
                                  WHERE starred = 1 OR read = 0";
        for pinned in [PINNED, 600_000] {
            // `false` = the shipped `prune_old_entries`, whatever shape it
            // currently uses; `true` = the raw `NOT IN` list form it replaced,
            // kept so the regression stays measurable rather than remembered.
            run("as shipped (NOT EXISTS)", &[], pinned, false).await?;
            run("old NOT IN list form", &[], pinned, true).await?;
            run("old NOT IN + pinned index", &[PINNED_IDX], pinned, true).await?;
            // The row that was never measured: the pinned index against the
            // query that SHIPPED, rather than against the one being deleted.
            // Rejecting it on the strength of the latter was the error.
            run("as shipped + pinned index", &[PINNED_IDX], pinned, false).await?;
            run("as shipped + age index", &[AGE_IDX], pinned, false).await?;
        }
        Ok(())
    }

    /// **The migration must not ask the pool for anything while holding a
    /// connection.** A single-connection pool is always saturated, so any such
    /// call stalls for the full acquire timeout.
    ///
    /// This has now been introduced twice — once by acquiring a connection for
    /// the pragma pair, and once by resolving the temp directory inside that
    /// block. The second was worse than a stall: `main_db_path` swallows errors
    /// into `None`, so it waited 30 s and then silently skipped the pragma it
    /// existed to set. A wall-clock assertion is crude, but it is the only thing
    /// that distinguishes "works" from "works after a 30-second timeout".
    #[tokio::test]
    async fn the_vacuum_migration_never_waits_on_its_own_pool() -> Result<()> {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("fr-nodeadlock-{}.db", std::process::id()));
        for p in [
            path.display().to_string(),
            format!("{}-wal", path.display()),
            format!("{}-shm", path.display()),
        ] {
            std::fs::remove_file(&p).ok();
        }
        let url = format!("sqlite://{}", path.display());
        let opts = SqliteConnectOptions::from_str(&url)?
            .create_if_missing(true)
            .foreign_keys(true)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
            .auto_vacuum(sqlx::sqlite::SqliteAutoVacuum::None);
        // ONE connection: any pool call made while the migration holds it will
        // block until the acquire timeout rather than deadlocking forever.
        let pool = SqlitePoolOptions::new()
            .min_connections(1)
            .max_connections(1)
            .connect_with(opts)
            .await?;
        init_schema(&pool).await?;

        let t0 = std::time::Instant::now();
        let outcome = migrate_to_incremental_vacuum(&pool, Some(u64::MAX)).await?;
        let elapsed = t0.elapsed();

        assert!(
            matches!(outcome, VacuumMigration::Migrated { .. }),
            "expected a migration, got {outcome:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "the migration took {elapsed:?} on an empty database — it is waiting on \
             its own pool while holding a connection"
        );

        pool.close().await;
        for p in [
            path.display().to_string(),
            format!("{}-wal", path.display()),
            format!("{}-shm", path.display()),
        ] {
            std::fs::remove_file(&p).ok();
        }
        Ok(())
    }

    /// `reclaim` must NOT run a full VACUUM in NONE mode — the branch that used
    /// to be the only one that ever executed, and the one that cannot finish on
    /// a volume under the pressure that triggers a sweep.
    ///
    /// Observable without timing a VACUUM: a full VACUUM returns freed pages to
    /// the OS, so `page_count` falls. Skipping it leaves the allocation in
    /// place — while `db_size_bytes`, which subtracts the freelist, still drops.
    /// That pairing is the actual claim: the watermark does not latch even
    /// though the file does not shrink.
    #[tokio::test]
    async fn reclaim_does_not_full_vacuum_in_none_mode() -> Result<()> {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("fr-noneclaim-{}.db", std::process::id()));
        for p in [
            path.display().to_string(),
            format!("{}-wal", path.display()),
            format!("{}-shm", path.display()),
        ] {
            std::fs::remove_file(&p).ok();
        }
        let url = format!("sqlite://{}", path.display());
        let opts = SqliteConnectOptions::from_str(&url)?
            .create_if_missing(true)
            .foreign_keys(true)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
            .auto_vacuum(sqlx::sqlite::SqliteAutoVacuum::None);
        let pool = SqlitePoolOptions::new()
            .min_connections(1)
            .max_connections(1)
            .connect_with(opts)
            .await?;
        init_schema(&pool).await?;

        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://none.example/f.xml".to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        let entries: Vec<NewEntry> = (0..1500)
            .map(|i| NewEntry {
                guid: format!("n-{i}"),
                content_html: Some("x".repeat(800)),
                ..Default::default()
            })
            .collect();
        insert_entries(&pool, feed_id, &entries, 0).await?;
        // Fold the WAL in so the "full" baseline is file pages, not WAL churn.
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&pool)
            .await?;
        let used_full = db_size_bytes(&pool).await?;

        sqlx::query("DELETE FROM entries").execute(&pool).await?;
        let pages_before: i64 = sqlx::query_scalar("PRAGMA page_count")
            .fetch_one(&pool)
            .await?;

        reclaim(&pool).await?;

        let pages_after: i64 = sqlx::query_scalar("PRAGMA page_count")
            .fetch_one(&pool)
            .await?;
        assert_eq!(
            pages_after, pages_before,
            "reclaim shrank the file in NONE mode, so it ran the full VACUUM this \
             branch exists to avoid"
        );
        // …and the watermark still falls, which is what makes skipping safe.
        // `db_size_bytes` subtracts the freelist, so the delete alone lowers it
        // even though the file kept every page it had allocated.
        let used_after = db_size_bytes(&pool).await?;
        assert!(
            used_after < used_full,
            "used size did not fall after the delete ({used_after} !< {used_full}); \
             without a VACUUM the DB-size watermark would latch the poller off"
        );

        pool.close().await;
        for p in [
            path.display().to_string(),
            format!("{}-wal", path.display()),
            format!("{}-shm", path.display()),
        ] {
            std::fs::remove_file(&p).ok();
        }
        Ok(())
    }

    #[tokio::test]
    async fn db_size_drops_after_prune_and_reclaim() -> Result<()> {
        // On-disk DB so VACUUM has a file to shrink (in-memory has no freelist to
        // speak of the same way). Temp path, cleaned up at the end.
        let dir = std::env::temp_dir();
        let path = dir.join(format!("fr-reclaim-{}.db", std::process::id()));
        let url = format!("sqlite://{}", path.display());
        let pool = init_url(&url).await?;

        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://bulk.example/feed.xml".to_string().into(),
                ..Default::default()
            },
        )
        .await?;

        // Insert a large batch so the file allocates real pages. The bodies are
        // pseudo-random: stored compressed (#336), a run of one letter takes
        // almost no space, and the delete below would then free too few pages
        // to see.
        let noise = |seed: u64| {
            let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            (0..400)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    char::from(b'a' + (x % 26) as u8)
                })
                .collect::<String>()
        };
        let entries: Vec<NewEntry> = (0..2000)
            .map(|i| NewEntry {
                guid: format!("guid-{i}"),
                title: Some(format!("Entry number {i} with some padding text")),
                content_html: Some("<p>".to_string() + &noise(i) + "</p>"),
                published: Some("2026-01-01T00:00:00Z".to_string()),
                ..Default::default()
            })
            .collect();
        insert_entries(&pool, feed_id, &entries, 0).await?;
        let full = db_size_bytes(&pool).await?;
        assert!(full > 0);

        // Prune: delete every entry (the retention sweep's effect). This frees
        // pages onto the freelist but does NOT shrink the file yet.
        sqlx::query("DELETE FROM entries WHERE feed_id = ?1")
            .bind(feed_id)
            .execute(&pool)
            .await?;

        // Because db_size_bytes subtracts freelist pages, the USED size already
        // reflects the delete even before the file shrinks.
        let after_delete = db_size_bytes(&pool).await?;
        assert!(
            after_delete < full,
            "used size must drop once rows are deleted (freed pages excluded): \
             {after_delete} !< {full}"
        );

        // Reclaim returns the freed pages to the OS; used size stays low (and the
        // file itself shrinks). The key property F3 needs: the watermark can now
        // fall back below its threshold instead of latching polling off.
        reclaim(&pool).await?;
        let after_reclaim = db_size_bytes(&pool).await?;
        assert!(
            after_reclaim <= after_delete,
            "reclaim must not grow used size: {after_reclaim} !<= {after_delete}"
        );
        assert!(
            after_reclaim < full,
            "after prune+reclaim the DB is smaller than when full: \
             {after_reclaim} !< {full}"
        );

        drop(pool);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
        Ok(())
    }

    // -- F4 support: pds_created flag round-trips + flips ---------------------

    #[tokio::test]
    async fn cursor_pds_created_defaults_false_and_flips() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let did = "did:plc:f4";
        let feed_url = "https://example.com/feed.xml";
        upsert_cursor(
            &pool,
            &ReadCursor {
                did: did.to_string(),
                feed_url: feed_url.to_string(),
                read_through: None,
                read_ids: r#"["1"]"#.to_string(),
                unread_ids: "[]".to_string(),
                dirty: true,
                pds_created: false,
                updated_at: now_rfc3339(),
            },
        )
        .await?;

        // A brand-new cursor's PDS record does NOT yet exist.
        let c = get_cursor(&pool, did, feed_url).await?.unwrap();
        assert!(!c.pds_created, "first flush must emit a create, not update");

        // Two bystanders: the same DID on another feed, another DID on the same
        // feed. **The UPDATE must be scoped to exactly one row.** With its WHERE
        // clause deleted this test still passed — it seeded one cursor, so
        // "every row" and "this row" were the same row. Unscoped, every DID's
        // every cursor is flagged as created, their readState records are never
        // created, and every later flush emits `update` against nothing.
        for (d, f) in [
            (did, "https://other.example/feed.xml"),
            ("did:plc:other", feed_url),
        ] {
            upsert_cursor(
                &pool,
                &ReadCursor {
                    did: d.to_string(),
                    feed_url: f.to_string(),
                    read_through: None,
                    read_ids: "[]".to_string(),
                    unread_ids: "[]".to_string(),
                    dirty: false,
                    pds_created: false,
                    updated_at: now_rfc3339(),
                },
            )
            .await?;
        }

        // After the create-flush lands, the flag flips so future flushes update.
        mark_cursor_pds_created(&pool, did, feed_url).await?;
        let c = get_cursor(&pool, did, feed_url).await?.unwrap();
        assert!(c.pds_created);
        for (d, f) in [
            (did, "https://other.example/feed.xml"),
            ("did:plc:other", feed_url),
        ] {
            let bystander = get_cursor(&pool, d, f).await?.unwrap();
            assert!(
                !bystander.pds_created,
                "marking ({did}, {feed_url}) also flagged ({d}, {f})"
            );
        }
        Ok(())
    }

    // -- STORAGE HYGIENE: retention prune + orphan-id scrub -------------------

    /// Count entries currently in the cache.
    async fn count_entries(pool: &SqlitePool) -> Result<i64> {
        Ok(sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM entries")
            .fetch_one(pool)
            .await?)
    }

    /// **The rolling window and the hard ceiling do not touch a publication, and
    /// this is the test that says the feature works at all.**
    ///
    /// Measured on 2026-09-27 against three real publications: the newest
    /// document Standard.site offered was 131 days old, Annotated's 109, minus
    /// listens' 241. Under the 14-day window every one of them stored **zero**
    /// rows — a successful poll and an empty feed. So age is not the policy here;
    /// COUNT is (`max_entries_per_feed`), and the ceiling below is only the
    /// not-immortal backstop.
    ///
    /// Both directions in one test on purpose: the RSS twin must still be
    /// deleted, or "nothing is ever swept" would pass.
    #[tokio::test]
    async fn the_window_and_the_ceiling_spare_a_publication_but_not_an_rss_entry() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let rss = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://aged.example/feed.xml".to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        let publication = upsert_feed(
            &pool,
            &NewFeed {
                url: "at://did:plc:ohutz6x5acjmpuulp3x7wxxc/site.standard.publication/3lab".into(),
                ..Default::default()
            },
        )
        .await?;
        // The kind column is what the sweep filters on, so assert the fixture
        // really produced two different kinds rather than trusting `FeedKind::of`.
        let kinds: Vec<String> = sqlx::query_scalar("SELECT kind FROM feeds ORDER BY id")
            .fetch_all(&pool)
            .await?;
        assert_eq!(kinds, vec!["rss".to_string(), "publication".to_string()]);

        // A year old, and READ by somebody — so the window's own sparing rule
        // ("starred or unread survives") cannot be what keeps either row.
        let ancient = (crate::time::now() - crate::time::days(365)).rfc3339_secs();
        for feed_id in [rss, publication] {
            insert_entries(
                &pool,
                feed_id,
                &[NewEntry {
                    guid: format!("ancient-{feed_id}"),
                    published: Some(ancient.clone()),
                    fetched_at: Some(ancient.clone()),
                    ..Default::default()
                }],
                0,
            )
            .await?;
        }
        replace_sub_refs(&pool, "did:plc:reader", &[rss, publication]).await?;
        for id in sqlx::query_scalar::<_, i64>("SELECT id FROM entries ORDER BY id")
            .fetch_all(&pool)
            .await?
        {
            mark_read(&pool, "did:plc:reader", id, true).await?;
        }
        assert_eq!(count_entries(&pool).await?, 2);

        // **The shipped configuration, all three knobs at their defaults.** An
        // earlier version of this test passed `0` for the archive ceiling, so the
        // combination under test was not the one any instance runs; at 3650 the
        // publication's year-old document is inside the ceiling and must still
        // survive.
        let deleted = prune_old_entries(&pool, 14, 180, 3_650).await?;
        assert_eq!(deleted, 1, "exactly one of the two should have gone");
        let surviving: Vec<i64> = sqlx::query_scalar("SELECT feed_id FROM entries")
            .fetch_all(&pool)
            .await?;
        assert_eq!(
            surviving,
            vec![publication],
            "the publication's year-old document was swept — under the 14-day \
             window that is every document a real publication has, so the feed a \
             reader subscribed to would be permanently empty",
        );
        Ok(())
    }

    /// **"Not aged out" must not mean "immortal".**
    ///
    /// The per-feed trim is what bounds a publication, and it only runs when a
    /// poll stores something — so entries of a feed nobody polls any more have
    /// nothing else to reap them. This ceiling is that backstop, and it spares
    /// nothing, for the same reason the hard ceiling spares nothing: a saved
    /// record whose entry is gone still renders from the PDS record as a link.
    #[tokio::test]
    async fn the_archive_ceiling_reaps_a_publication_entry_past_it() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        // An RSS twin, to pin that this pass is SCOPED. Verified needed: dropping
        // the `kind NOT IN` clause from it left all 909 tests passing, and that
        // mutation quietly re-enables age-based eviction for RSS on an instance
        // whose operator set both RSS knobs to zero.
        let rss = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://not-swept.example/feed.xml".to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        let publication = upsert_feed(
            &pool,
            &NewFeed {
                url: "at://did:plc:ohutz6x5acjmpuulp3x7wxxc/site.standard.publication/3lab".into(),
                ..Default::default()
            },
        )
        .await?;
        let ancient = (crate::time::now() - crate::time::days(400)).rfc3339_secs();
        let recent = now_rfc3339();
        insert_entries(
            &pool,
            publication,
            &[
                NewEntry {
                    guid: "past-the-ceiling".into(),
                    published: Some(ancient.clone()),
                    fetched_at: Some(ancient),
                    ..Default::default()
                },
                NewEntry {
                    guid: "inside-the-ceiling".into(),
                    published: Some(recent.clone()),
                    fetched_at: Some(recent),
                    ..Default::default()
                },
            ],
            0,
        )
        .await?;
        let long_ago = (crate::time::now() - crate::time::days(400)).rfc3339_secs();
        insert_entries(
            &pool,
            rss,
            &[NewEntry {
                guid: "rss-past-the-archive-ceiling".into(),
                published: Some(long_ago.clone()),
                fetched_at: Some(long_ago),
                ..Default::default()
            }],
            0,
        )
        .await?;

        // STARRED, so this also pins that the ceiling spares nothing.
        replace_sub_refs(&pool, "did:plc:reader", &[rss, publication]).await?;
        for id in sqlx::query_scalar::<_, i64>("SELECT id FROM entries ORDER BY id")
            .fetch_all(&pool)
            .await?
        {
            mark_starred(&pool, "did:plc:reader", id, true).await?;
        }

        // Rolling window and hard ceiling off: the archive ceiling is the only
        // thing that can delete here.
        let deleted = prune_old_entries(&pool, 0, 0, 365).await?;
        assert_eq!(
            deleted, 1,
            "the entry past the archive ceiling was not reaped"
        );
        let mut guids: Vec<String> = sqlx::query_scalar("SELECT guid FROM entries")
            .fetch_all(&pool)
            .await?;
        guids.sort();
        assert_eq!(
            guids,
            vec![
                "inside-the-ceiling".to_string(),
                "rss-past-the-archive-ceiling".to_string(),
            ],
            "the archive ceiling must reap the publication's over-age entry and \
             ONLY that — an RSS entry on an instance with both RSS knobs at zero \
             is one the operator chose to keep",
        );

        // And zero disables it, consistently with the other two knobs.
        assert_eq!(
            prune_old_entries(&pool, 0, 0, 0).await?,
            0,
            "publication_retention_days = 0 still deleted something",
        );
        Ok(())
    }

    /// **A retention window too large to be a date must disable that pass, not
    /// kill the sweeper.**
    ///
    /// Every knob parses from a `u32` with no upper bound, and `Duration::days` /
    /// `DateTime - TimeDelta` both panic out of range — measured, anything past
    /// roughly 96 million days, and `u32::MAX` is. A unit slip (seconds or
    /// milliseconds typed into a days field) reaches it.
    ///
    /// The old failure was quiet: this runs in a spawned task, so tokio catches
    /// the panic and the sweeper stops for the life of the process, taking the
    /// release valve for `db_size_watermark_bytes` with it — the one thing that
    /// stops polling for every reader on the instance.
    ///
    /// `standard_site::ingest_floor` already answers the same input with "no
    /// floor", and `Config::retention_for` exists to keep the two agreeing, so
    /// this is also the end of a disagreement: unrepresentable meant "store
    /// everything" on one side and "panic" on the other.
    #[tokio::test]
    async fn an_unrepresentable_retention_window_disables_the_pass_it_belongs_to() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://absurd.example/feed.xml".to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        let ancient = (crate::time::now() - crate::time::days(1_000)).rfc3339_secs();
        insert_entries(
            &pool,
            feed_id,
            &[NewEntry {
                guid: "ancient".into(),
                published: Some(ancient.clone()),
                fetched_at: Some(ancient),
                ..Default::default()
            }],
            0,
        )
        .await?;

        // Each knob in turn, since each computes its own cutoff.
        let absurd = u32::MAX as i64;
        assert_eq!(
            prune_old_entries(&pool, absurd, 0, 0).await?,
            0,
            "an absurd rolling window deleted something",
        );
        assert_eq!(
            prune_old_entries(&pool, 0, absurd, 0).await?,
            0,
            "an absurd hard ceiling deleted something",
        );
        assert_eq!(
            prune_old_entries(&pool, 0, 0, absurd).await?,
            0,
            "an absurd archive ceiling deleted something",
        );
        assert_eq!(
            count_entries(&pool).await?,
            1,
            "the entry went away under a window that cannot even be expressed",
        );

        // And the sweep still works for the same knobs at a sane value — a
        // function that returned early on every input would satisfy the above.
        assert_eq!(
            prune_old_entries(&pool, 30, 0, 0).await?,
            1,
            "a 30-day window did not delete a 1000-day-old entry",
        );
        Ok(())
    }

    /// The SQL list and the Rust slice are asserted equal, for the same reason
    /// [`POLLABLE_KINDS_SQL`] is: a literal here and a slice there is the drift
    /// the `kind` column was introduced to end.
    #[test]
    fn the_sql_aged_kind_list_matches_the_rust_one() {
        let expected = crate::feed::FeedKind::AGED
            .iter()
            .map(|k| format!("'{}'", k.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        assert_eq!(AGED_KINDS_SQL, expected);
    }

    #[tokio::test]
    async fn prune_old_entries_deletes_only_old_and_cascades_entry_state() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://ret.example/feed.xml".to_string().into(),
                ..Default::default()
            },
        )
        .await?;

        let recent = now_rfc3339();
        let ancient = (crate::time::now() - crate::time::days(365)).rfc3339_secs();

        // One fresh (published now), one ancient (published a year ago), and one
        // UNDATED-but-freshly-fetched (published NULL, fetched_at now) — the last
        // must survive because COALESCE falls back to fetched_at, not to "old".
        insert_entries(
            &pool,
            feed_id,
            &[
                NewEntry {
                    guid: "fresh".into(),
                    published: Some(recent.clone()),
                    fetched_at: Some(recent.clone()),
                    ..Default::default()
                },
                NewEntry {
                    guid: "ancient".into(),
                    published: Some(ancient.clone()),
                    fetched_at: Some(ancient.clone()),
                    ..Default::default()
                },
                NewEntry {
                    guid: "undated-fresh".into(),
                    published: None,
                    fetched_at: Some(recent.clone()),
                    ..Default::default()
                },
            ],
            0,
        )
        .await?;
        assert_eq!(count_entries(&pool).await?, 3);
        // Subscribe so mark_read is authorized to write an entry_state row.
        replace_sub_refs(&pool, "did:plc:reader", &[feed_id]).await?;

        // Give the ancient entry an entry_state row so we can prove the FK cascade.
        let ancient_id: i64 = sqlx::query_scalar("SELECT id FROM entries WHERE guid = 'ancient'")
            .fetch_one(&pool)
            .await?;
        let wrote = mark_read(&pool, "did:plc:reader", ancient_id, true).await?;
        assert!(wrote, "mark_read must write with a sub_ref in place");
        let state_before: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM entry_state WHERE entry_id = ?1")
                .bind(ancient_id)
                .fetch_one(&pool)
                .await?;
        assert_eq!(state_before, 1);

        // Prune at a 90-day window: only the ancient entry is old.
        let deleted = prune_old_entries(&pool, 90, 3650, 0).await?;
        assert_eq!(deleted, 1, "only the year-old entry should be pruned");
        assert_eq!(
            count_entries(&pool).await?,
            2,
            "fresh + undated-fresh survive"
        );

        // The surviving guids are exactly the two fresh ones.
        let surviving: Vec<String> = sqlx::query_scalar("SELECT guid FROM entries ORDER BY guid")
            .fetch_all(&pool)
            .await?;
        assert_eq!(surviving, vec!["fresh", "undated-fresh"]);

        // entry_state for the deleted entry cascaded away via the FK.
        let state_after: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM entry_state WHERE entry_id = ?1")
                .bind(ancient_id)
                .fetch_one(&pool)
                .await?;
        assert_eq!(state_after, 0, "entry_state must cascade on entry delete");

        // days == 0 disables the rolling WINDOW. The 3650-day ceiling still runs
        // (see `a_disabled_window_does_not_disable_the_ceiling`); it deletes
        // nothing here because both survivors are fresh.
        assert_eq!(prune_old_entries(&pool, 0, 3650, 0).await?, 0);
        assert_eq!(count_entries(&pool).await?, 2);
        Ok(())
    }

    #[tokio::test]
    async fn prune_removes_orphan_ids_from_read_cursor() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let did = "did:plc:reader";
        let feed_url = "https://orphan.example/feed.xml";
        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: feed_url.to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        // Caller subscribes so mark-read is authorized to project into the cursor.
        replace_sub_refs(&pool, did, &[feed_id]).await?;

        let ancient = (crate::time::now() - crate::time::days(365)).rfc3339_secs();
        let recent = now_rfc3339();
        insert_entries(
            &pool,
            feed_id,
            &[
                NewEntry {
                    guid: "old".into(),
                    published: Some(ancient.clone()),
                    fetched_at: Some(ancient.clone()),
                    ..Default::default()
                },
                NewEntry {
                    guid: "new".into(),
                    published: Some(recent.clone()),
                    fetched_at: Some(recent.clone()),
                    ..Default::default()
                },
            ],
            0,
        )
        .await?;
        let old_id: i64 = sqlx::query_scalar("SELECT id FROM entries WHERE guid = 'old'")
            .fetch_one(&pool)
            .await?;
        let new_id: i64 = sqlx::query_scalar("SELECT id FROM entries WHERE guid = 'new'")
            .fetch_one(&pool)
            .await?;

        // Mark BOTH read — the cursor's read_ids now references both entry ids.
        mark_read(&pool, did, old_id, true).await?;
        mark_read(&pool, did, new_id, true).await?;
        let before = get_cursor(&pool, did, feed_url).await?.unwrap();
        let ids_before: Vec<String> = serde_json::from_str(&before.read_ids)?;
        assert!(ids_before.contains(&old_id.to_string()));
        assert!(ids_before.contains(&new_id.to_string()));

        // Prune the old entry — its id must be scrubbed from the cursor's id-set.
        let deleted = prune_old_entries(&pool, 90, 3650, 0).await?;
        assert_eq!(deleted, 1);
        let after = get_cursor(&pool, did, feed_url).await?.unwrap();
        let ids_after: Vec<String> = serde_json::from_str(&after.read_ids)?;
        assert_eq!(
            ids_after,
            vec![new_id.to_string()],
            "orphaned (deleted) entry id must be removed; live id kept"
        );
        // The scrub re-dirties the cursor so the flusher resyncs the PDS record.
        assert!(
            after.dirty,
            "cursor must be marked dirty after orphan scrub"
        );
        Ok(())
    }

    #[tokio::test]
    async fn insert_entries_trim_scrubs_orphan_cursor_ids() -> Result<()> {
        // The per-feed max_entries trim path must ALSO scrub orphaned cursor ids.
        let pool = init_url("sqlite::memory:").await?;
        let did = "did:plc:reader";
        let feed_url = "https://trim.example/feed.xml";
        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: feed_url.to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        replace_sub_refs(&pool, did, &[feed_id]).await?;

        // Two entries, cap of 2 for now (no trim yet).
        insert_entries(
            &pool,
            feed_id,
            &[
                NewEntry {
                    guid: "a".into(),
                    published: Some("2026-01-01T00:00:00Z".into()),
                    ..Default::default()
                },
                NewEntry {
                    guid: "b".into(),
                    published: Some("2026-01-02T00:00:00Z".into()),
                    ..Default::default()
                },
            ],
            2,
        )
        .await?;
        let a_id: i64 = sqlx::query_scalar("SELECT id FROM entries WHERE guid = 'a'")
            .fetch_one(&pool)
            .await?;
        mark_read(&pool, did, a_id, true).await?;

        // Insert a newer entry with cap=1 → the oldest ('a') is trimmed away.
        insert_entries(
            &pool,
            feed_id,
            &[NewEntry {
                guid: "c".into(),
                published: Some("2026-01-03T00:00:00Z".into()),
                ..Default::default()
            }],
            1,
        )
        .await?;
        // 'a' is gone.
        let a_still: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM entries WHERE guid = 'a'")
            .fetch_one(&pool)
            .await?;
        assert_eq!(a_still, 0, "oldest entry trimmed by the per-feed cap");

        // The cursor no longer references the trimmed id.
        let cursor = get_cursor(&pool, did, feed_url).await?.unwrap();
        let ids: Vec<String> = serde_json::from_str(&cursor.read_ids)?;
        assert!(
            !ids.contains(&a_id.to_string()),
            "trimmed entry id must be scrubbed from the cursor"
        );
        Ok(())
    }

    /// A sweep spanning several batches must still delete everything.
    ///
    /// The batching exists to make the write-lock hold interruptible, not to
    /// make the sweep partial — so the obvious way to get it wrong is an
    /// off-by-one that leaves a batch behind, or a loop that exits on the first
    /// short batch instead of the first empty one.
    #[tokio::test]
    async fn a_sweep_larger_than_one_batch_still_drains() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://bulk.example/f.xml".to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        let old = (crate::time::now() - crate::time::days(400)).rfc3339_secs();
        // Deliberately not a multiple of PRUNE_BATCH, so the final batch is
        // short and the loop has to keep going to the empty one.
        let count = (PRUNE_BATCH * 2 + 137) as usize;
        let entries: Vec<NewEntry> = (0..count)
            .map(|i| NewEntry {
                guid: format!("bulk-{i}"),
                published: Some(old.clone()),
                ..Default::default()
            })
            .collect();
        insert_entries(&pool, feed_id, &entries, 0).await?;
        assert_eq!(count_entries(&pool).await? as usize, count);

        let deleted = prune_old_entries(&pool, 30, 180, 0).await?;
        assert_eq!(deleted as usize, count, "the sweep left rows behind");
        assert_eq!(count_entries(&pool).await?, 0);
        Ok(())
    }

    /// What a sweep driven by a lock test actually did.
    ///
    /// `Contended` is NOT a failure. `SQLITE_BUSY` on the pruner is an outcome
    /// production expects and handles — `scheduler.rs` logs it and the next tick
    /// retries — so a test that treats it as a regression is stricter than the
    /// system it guards, and fails for a reason its own assertions are not
    /// about. See #146.
    enum SweepOutcome {
        Completed(u64),
        Contended,
    }

    /// True for the `SQLITE_BUSY` FAMILY anywhere in the chain.
    ///
    /// Matched on the DRIVER CODE, not on the message text: "database is
    /// locked" is a string another error could plausibly carry, and this
    /// decides whether a test failure is suppressed.
    ///
    /// **Masked to the primary code.** sqlx-sqlite's `code()` returns
    /// `sqlite3_extended_errcode` verbatim, so comparing it to `"5"` matches
    /// only bare `SQLITE_BUSY` and treats the WAL variants as hard failures:
    /// `BUSY_RECOVERY` (261), `BUSY_SNAPSHOT` (517), `BUSY_TIMEOUT` (773).
    /// This database runs in WAL mode and `store.rs` already documents hitting
    /// `SQLITE_BUSY_SNAPSHOT`, so that gap is not hypothetical — the narrowing
    /// would have rejected the very class this tolerance exists for.
    ///
    /// `& 0xFF` is how SQLite defines the relationship: the low byte of an
    /// extended code IS the primary code.
    fn is_sqlite_busy(err: &anyhow::Error) -> bool {
        err.chain().any(|e| {
            e.downcast_ref::<sqlx::Error>().is_some_and(|e| match e {
                sqlx::Error::Database(db) => db
                    .code()
                    .and_then(|c| c.parse::<i32>().ok())
                    .is_some_and(is_busy_code),
                _ => false,
            })
        })
    }

    /// The classification, split out so the WAL variants are TESTABLE.
    ///
    /// A `BUSY_SNAPSHOT` cannot be produced on demand in a test, so without
    /// this the claim that 261/517/773 are tolerated would be a comment and
    /// nothing else. The wiring — that `is_sqlite_busy` consults this at all —
    /// is pinned separately by `a_busy_sweep_is_reported_as_contended_not_as_a_failure`,
    /// which drives a real `SQLITE_BUSY` end to end.
    fn is_busy_code(code: i32) -> bool {
        code & 0xFF == 5
    }

    /// **The whole `SQLITE_BUSY` family, and nothing else.**
    #[test]
    fn busy_codes_cover_the_wal_variants() {
        for code in [
            5,   // SQLITE_BUSY
            261, // SQLITE_BUSY_RECOVERY
            517, // SQLITE_BUSY_SNAPSHOT
            773, // SQLITE_BUSY_TIMEOUT
        ] {
            assert!(
                is_busy_code(code),
                "{code} is in the BUSY family but would be treated as a hard failure"
            );
        }
        for code in [
            0,   // SQLITE_OK
            1,   // SQLITE_ERROR
            6,   // SQLITE_LOCKED — adjacent, and deliberately NOT tolerated
            262, // SQLITE_LOCKED_SHAREDCACHE
            11,  // SQLITE_CORRUPT
        ] {
            assert!(
                !is_busy_code(code),
                "{code} is not contention, but would be swallowed as though it were"
            );
        }
    }

    /// Run the batched delete, separating "the write lock was contended" from
    /// "the loop misbehaved". Only the second is this test's subject.
    async fn sweep_tolerating_busy(
        pool: &SqlitePool,
        select_ids: &str,
        cutoff: &str,
        label: &str,
    ) -> Result<SweepOutcome> {
        match delete_in_batches(pool, select_ids, cutoff, label).await {
            Ok(n) => Ok(SweepOutcome::Completed(n)),
            // Contended, not broken. Narrowed to SQLITE_BUSY on purpose: every
            // other error still fails the caller, so this is not a blanket
            // `let _ =` that would delete the test while keeping its name.
            Err(err) if is_sqlite_busy(&err) => Ok(SweepOutcome::Contended),
            Err(err) => Err(err),
        }
    }

    /// **A sweep that loses the write lock is inconclusive, not a failure.**
    ///
    /// CI hit this on `main` at `d05a716`: the sweeper took `SQLITE_BUSY` and
    /// the test reported a regression, on a tree whose only changes were two
    /// version strings and a changelog.
    ///
    /// Forced deterministically rather than waiting for a contended runner — it
    /// did not reproduce in 48 local runs — by holding a write transaction open
    /// and giving the sweep a `busy_timeout` short enough to give up at once.
    #[tokio::test]
    async fn a_busy_sweep_is_reported_as_contended_not_as_a_failure() -> Result<()> {
        struct TempDb(std::path::PathBuf);
        impl Drop for TempDb {
            fn drop(&mut self) {
                for suffix in ["", "-wal", "-shm"] {
                    std::fs::remove_file(format!("{}{suffix}", self.0.display())).ok();
                }
            }
        }
        let path = std::env::temp_dir().join(format!("fr-busysweep-{}.db", std::process::id()));
        drop(TempDb(path.clone()));
        let _tmp = TempDb(path.clone());
        let url = format!("sqlite://{}", path.display());
        let pool = init_url(&url).await?;

        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://busy.example/f.xml".to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        let old = (crate::time::now() - crate::time::days(400)).rfc3339_secs();
        let entries: Vec<NewEntry> = (0..4)
            .map(|i| NewEntry {
                guid: format!("busy-{i}"),
                url: Some(format!("https://busy.example/{i}")),
                title: Some(format!("e{i}")),
                published: Some(old.clone()),
                ..Default::default()
            })
            .collect();
        insert_entries(&pool, feed_id, &entries, 1_000).await?;

        // A sweep pool that gives up on a contended write immediately.
        let sweep_pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                url.parse::<sqlx::sqlite::SqliteConnectOptions>()?
                    .busy_timeout(std::time::Duration::from_millis(2)),
            )
            .await?;

        // Hold the write lock for the duration of the sweep below.
        let mut blocker = pool.acquire().await?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *blocker)
            .await?;

        let cutoff = (crate::time::now() - crate::time::days(180)).rfc3339_secs();
        let outcome = sweep_tolerating_busy(
            &sweep_pool,
            "SELECT id FROM entries WHERE COALESCE(published, fetched_at) < ?1",
            &cutoff,
            "busy-sweep-test",
        )
        .await;

        sqlx::query("ROLLBACK").execute(&mut *blocker).await.ok();

        match outcome {
            Ok(SweepOutcome::Contended) => Ok(()),
            Ok(SweepOutcome::Completed(n)) => panic!(
                "the sweep completed ({n} rows) while the write lock was held — \
                 the fixture is not actually contending, so this test proves nothing"
            ),
            Err(err) => panic!(
                "a contended sweep was reported as a failure rather than as \
                 inconclusive; production logs this and retries on the next \
                 tick (scheduler.rs): {err:#}"
            ),
        }
    }

    /// **A sweep error that is NOT `SQLITE_BUSY` must still fail.**
    ///
    /// `sweep_tolerating_busy` claims to narrow its tolerance to contention.
    /// Without this, that claim is unenforced: widening the arm to `Err(_) =>
    /// Contended` swallows every sweep error — a malformed query, a missing
    /// table, a corrupt file — and the whole suite stays green. Measured, not
    /// assumed: that mutation passed 733 tests before this test existed.
    #[tokio::test]
    async fn a_non_busy_sweep_error_still_fails() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        // A table that does not exist: SQLITE_ERROR (1), not SQLITE_BUSY (5).
        let outcome = sweep_tolerating_busy(
            &pool,
            "SELECT id FROM no_such_table WHERE created < ?1",
            "2026-01-01T00:00:00Z",
            "bad-query-test",
        )
        .await;

        match outcome {
            Err(err) => {
                assert!(
                    !is_sqlite_busy(&err),
                    "fixture drifted: this must be a non-BUSY error, got {err:#}"
                );
                Ok(())
            }
            Ok(SweepOutcome::Contended) => panic!(
                "a malformed sweep was reported as lock contention — the \
                 tolerance is a blanket error swallow, not a narrowing"
            ),
            Ok(SweepOutcome::Completed(n)) => {
                panic!("a sweep over a missing table reported {n} rows deleted")
            }
        }
    }

    /// **An UNCONTENDED sweep must report `Completed`.**
    ///
    /// This exists to stop the `Contended` arm above becoming a way to never
    /// run the hand-off assertions. Make `sweep_tolerating_busy` return
    /// `Contended` unconditionally and the sweep-lock test still passes — it
    /// just silently stops testing anything. This one fails instead.
    ///
    /// That is the difference between tolerating a real contention loss and
    /// deleting a test while keeping its name.
    #[tokio::test]
    async fn a_sweep_with_no_contention_completes() -> Result<()> {
        struct TempDb(std::path::PathBuf);
        impl Drop for TempDb {
            fn drop(&mut self) {
                for suffix in ["", "-wal", "-shm"] {
                    std::fs::remove_file(format!("{}{suffix}", self.0.display())).ok();
                }
            }
        }
        let path = std::env::temp_dir().join(format!("fr-calmsweep-{}.db", std::process::id()));
        drop(TempDb(path.clone()));
        let _tmp = TempDb(path.clone());
        let pool = init_url(&format!("sqlite://{}", path.display())).await?;

        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://calm.example/f.xml".to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        let old = (crate::time::now() - crate::time::days(400)).rfc3339_secs();
        let entries: Vec<NewEntry> = (0..3)
            .map(|i| NewEntry {
                guid: format!("calm-{i}"),
                published: Some(old.clone()),
                ..Default::default()
            })
            .collect();
        insert_entries(&pool, feed_id, &entries, 1_000).await?;

        let cutoff = (crate::time::now() - crate::time::days(180)).rfc3339_secs();
        match sweep_tolerating_busy(
            &pool,
            "SELECT id FROM entries WHERE COALESCE(published, fetched_at) < ?1",
            &cutoff,
            "calm-sweep-test",
        )
        .await?
        {
            SweepOutcome::Completed(n) => {
                assert_eq!(n, 3, "the uncontended sweep did not delete the fixture");
                Ok(())
            }
            SweepOutcome::Contended => panic!(
                "nothing was holding the write lock, yet the sweep reported \
                 contention — every test that skips on `Contended` is now \
                 skipping unconditionally"
            ),
        }
    }

    /// **The sweep must not lock other writers out for its duration.**
    ///
    /// The whole sweep used to be one transaction — both deletes plus a global
    /// cursor scrub that loads every `read_cursor` row and then issues a
    /// per-cursor live-ids query. SQLite is single-writer with a 5 s
    /// `busy_timeout`, so every mark-read, login write and cursor flush failed
    /// for that whole span.
    ///
    /// On-disk (WAL) because the in-memory pool is deliberately
    /// single-connection, which would make a concurrency test meaningless.
    ///
    /// **The writer runs on its own pool with a short `busy_timeout`, and the
    /// runtime is multi-thread.** Both are load-bearing — a 5 s `busy_timeout`
    /// on a shared runtime is what made this test flake on CI. See the comment
    /// on the writer pool and the `attempts` assertion.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_writer_gets_through_while_the_sweep_runs() -> Result<()> {
        // **Cleanup on EVERY exit, including a panicking assertion.**
        //
        // The three `remove_file` calls used to sit after the assertions, so any
        // failure leaked the database and its `-wal`/`-shm` — 2.7–12.8 MB a time,
        // and this test is deliberately the one most likely to fail. Worse, setup
        // removed only the `.db`, so a recycled PID paired a fresh database with a
        // stale WAL. A guard drops on the unwind path too and takes all three.
        struct TempDb(std::path::PathBuf);
        impl Drop for TempDb {
            fn drop(&mut self) {
                for suffix in ["", "-wal", "-shm"] {
                    std::fs::remove_file(format!("{}{suffix}", self.0.display())).ok();
                }
            }
        }
        let dir = std::env::temp_dir();
        let path = dir.join(format!("fr-sweeplock-{}.db", std::process::id()));
        // Drops the previous run's leftovers, WAL and all, before opening.
        drop(TempDb(path.clone()));
        let _tmp = TempDb(path.clone());
        let url = format!("sqlite://{}", path.display());
        let pool = init_url(&url).await?;

        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://lock.example/f.xml".to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        // **The fixture is DERIVED from the batch count, not described by it.**
        //
        // Every assertion below reasons about "ten hand-off windows". That was
        // prose — a `const BATCHES: u32 = 10` sitting next to a `PRUNE_BATCH *
        // 10` fixture with nothing tying them together. Editing the fixture
        // alone to `PRUNE_BATCH * 4` left the floor still demanding ten
        // hand-offs' worth of time from a four-batch loop, and correct code was
        // accused of not handing the lock over at all (1 run in 6). Now the
        // compiler carries the coupling.
        const BATCHES: i64 = 10;
        // **The 50% ceiling below is only safe because BATCHES is large.**
        //
        // `max_refused_run / attempts` is bounded by roughly `1 / BATCHES` only
        // because the fixture opens that many hand-off windows. Shrink it and
        // correct code walks into the ceiling: measured with production code
        // untouched and the per-batch hold grown 10x, `BATCHES = 4` gives ratios
        // of 0.21–0.35 and `BATCHES = 2` gives 0.45–0.56, **failing 3 runs in
        // 5**. The comment above invites editing this fixture; this stops that
        // edit from silently turning the assertion against the code it guards.
        const _: () = assert!(
            BATCHES >= 5,
            "the 50% ceiling assumes ~1/BATCHES; below 5 batches correct code              false-fails",
        );
        let old = (crate::time::now() - crate::time::days(400)).rfc3339_secs();
        let entries: Vec<NewEntry> = (0..(PRUNE_BATCH * BATCHES) as usize)
            .map(|i| NewEntry {
                guid: format!("lock-{i}"),
                published: Some(old.clone()),
                ..Default::default()
            })
            .collect();
        insert_entries(&pool, feed_id, &entries, 0).await?;

        // **The writer gets its OWN pool, with a SHORT `busy_timeout`.**
        //
        // This is the fix for the CI flake described on the `attempts` assertion
        // below, and it is two separate changes.
        //
        // *Its own pool*, so the only thing that can block a write is SQLite's
        // write lock — the thing under test. Sharing the 5-connection pool with
        // the sweep meant a write could also stall waiting to ACQUIRE a pooled
        // connection the sweep was holding, which is a confounder that looks
        // identical from the outside.
        //
        // *A short `busy_timeout`*, so a contended write FAILS FAST and the loop
        // takes another shot. At the production 5 s, SQLite's busy handler backs
        // off internally — 1, 2, 5, 10, 25, 50, 100 ms and up — all inside a
        // single `execute()`. The writer therefore gets ONE attempt per blocked
        // write, and once the ladder reaches 100 ms it sleeps straight past the
        // `PRUNE_BATCH_HANDOFF` windows `delete_in_batches` opens. Failing fast
        // turns one low-probability attempt into hundreds of independent ones:
        // measured 54 attempts at 5 ms, 517 at 2 ms, over the same sweep.
        const WRITER_BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(2);
        let writer_pool = SqlitePoolOptions::new()
            .min_connections(1)
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::from_str(&url)?
                    .foreign_keys(true)
                    .busy_timeout(WRITER_BUSY_TIMEOUT)
                    .log_statements(tracing::log::LevelFilter::Debug),
            )
            .await?;

        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer_done = std::sync::Arc::clone(&done);
        let writer = tokio::spawn(async move {
            // `(when the attempt STARTED, whether it landed)`.
            //
            // The ORDER is what the assertions read, not the timestamps: they
            // count consecutive failures. The instants serve only to select the
            // attempts made inside the measured window — the writer is spawned
            // before `t0`, so a plain counter would fold in attempts that can
            // never appear in `during`.
            //
            // (An earlier version of this comment, left behind by the switch away
            // from elapsed time, said completions were recorded and that "the
            // timestamps are the load-bearing part". Neither is true now.)
            let mut outcomes: Vec<(std::time::Instant, bool)> = Vec::new();
            // Kept for the failure message: if the writes are failing for a
            // reason that is NOT lock contention, nothing lands and the test
            // fails — this is what says why. Timestamped so the test can drop it
            // when it describes an attempt OUTSIDE the measured window; the
            // writer starts before `t0`, so the very first error is usually from
            // an attempt the assertions never look at.
            let mut first_err: Option<(std::time::Instant, String)> = None;
            while !writer_done.load(std::sync::atomic::Ordering::Relaxed) {
                let started = std::time::Instant::now();
                match grant_access(
                    &writer_pool,
                    &format!("did:plc:writer{}", outcomes.len()),
                    None,
                    "sweep-test",
                    None,
                )
                .await
                {
                    Ok(()) => outcomes.push((started, true)),
                    // Expected: the sweep holds the write lock right now.
                    // Retrying is the entire point, so this is counted, not
                    // fatal. A `?` here would abort the writer on the first
                    // contended write and destroy the measurement.
                    Err(err) => {
                        outcomes.push((started, false));
                        if first_err.is_none() {
                            first_err = Some((started, format!("{err:#}")));
                        }
                    }
                }
                tokio::task::yield_now().await;
            }
            writer_pool.close().await;
            (outcomes, first_err)
        });

        // **Drive `delete_in_batches` directly, not `prune_old_entries`.**
        //
        // The subject is the batched delete loop and whether it hands the write
        // lock over between batches. `prune_old_entries` wraps it in work that
        // is not that — two delete passes plus `prune_orphan_cursor_ids` — so
        // timing the whole call measures a window in which the lock was never
        // meant to be held throughout, and writes landing outside the loop
        // count as though the loop had handed the lock over.
        //
        // A correction to what this comment first claimed. It said the cursor
        // scrub was a tail that "grows with the number of rows deleted", and
        // that this explained a `42 of 358` measurement. **That is false, and
        // measured to be false**: this fixture creates no `read_cursor` rows at
        // all, so the scrub does one `SELECT` over an empty table and loops zero
        // times — 0.16–2 ms, 0.03–0.5% of the window, at any fixture size. It
        // cannot explain anything. Narrowing the window is still right, for the
        // reason above; the mechanism originally given for it was not real.
        //
        // The consequence worth stating: because the fixture has no cursors, the
        // old form never covered the scrub's locking either — it only appeared
        // to. Nothing here regressed. `prune_orphan_cursor_ids` holding the lock
        // across a whole pass is a real production invariant (see its own doc)
        // and remains untested; that needs a test with actual cursors, not this
        // one.
        let hard_cutoff = (crate::time::now() - crate::time::days(180)).rfc3339_secs();
        let t0 = std::time::Instant::now();
        let outcome = sweep_tolerating_busy(
            &pool,
            "SELECT id FROM entries WHERE COALESCE(published, fetched_at) < ?1",
            &hard_cutoff,
            "sweep-lock-test",
        )
        .await?;
        let sweep = t0.elapsed();

        // **Teardown happens on BOTH paths, before the outcome is inspected.**
        //
        // The contended arm below used to carry its own copy of these two lines.
        // A probe proved that arm is never reached by the suite — a `panic!` in
        // it failed nothing — so it was five lines of unexercised teardown that
        // would run for the first time on a contended CI runner, which is
        // exactly when it has to work. Hoisting leaves the arm with nothing that
        // can be wrong.
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        let (outcomes, first_err) = writer.await?;

        let deleted = match outcome {
            SweepOutcome::Completed(n) => n,
            // **Inconclusive, not a regression.** The sweeper lost the write
            // lock, which says nothing about whether it hands the lock over
            // between batches — the property below. Production logs this and
            // retries on the next tick (`scheduler.rs`), so a test that failed
            // here would be stricter than the system it guards. Observed on CI
            // at `d05a716`, on a tree with no `.rs` change at all.
            //
            // `a_sweep_with_no_contention_completes` is what stops this arm
            // becoming a way to never run the assertions.
            SweepOutcome::Contended => {
                eprintln!(
                    "sweep-lock test INCONCLUSIVE: the sweeper took SQLITE_BUSY; \
                     the hand-off assertions did not run"
                );
                return Ok(());
            }
        };
        let sweep_end = t0 + sweep;
        // Attempts actually made inside the measured window, in order.
        let inside: Vec<bool> = outcomes
            .iter()
            .filter(|(t, _)| *t >= t0 && *t < sweep_end)
            .map(|(_, ok)| *ok)
            .collect();
        let attempts = inside.len();
        let during = inside.iter().filter(|ok| **ok).count();
        // **The longest unbroken run of REFUSED attempts.**
        //
        // Counted in attempts, not elapsed time — see the note on the assertion
        // for why that distinction is the whole point.
        let max_refused_run = {
            let (mut worst, mut run) = (0usize, 0usize);
            for ok in &inside {
                run = if *ok { 0 } else { run + 1 };
                worst = worst.max(run);
            }
            worst
        };
        let why = first_err
            .filter(|(t, _)| *t >= t0 && *t < sweep_end)
            .map(|(_, e)| format!(" (first in-window write error: {e})"))
            .unwrap_or_default();

        assert_eq!(deleted as usize, entries.len());
        // **The sweep has to BE batched before anything downstream means
        // anything, and this floor is derived, not calibrated.**
        //
        // The fixture is `PRUNE_BATCH * 10` rows, all older than the hard
        // ceiling, so the hard-ceiling delete drains them in ten full batches
        // and stands down `PRUNE_BATCH_HANDOFF` after each. A genuinely batched
        // sweep therefore cannot finish in under `10 * PRUNE_BATCH_HANDOFF` on
        // any machine, however fast its disk — the sleeps are a floor the
        // hardware cannot undercut, and the deletes themselves only add to it.
        //
        // A loop that has LOST its batching is faster, not slower: measured at
        // 56 ms with the `LIMIT` dropped, against 305 ms batched. That is why
        // this fires before the two assertions below — without it, removing the
        // batching starves the writer of attempts and gets reported as "invalid
        // measurement", blaming the test for the defect it just detected.
        //
        // **Partial coverage, measured rather than asserted.** Two mutations
        // that keep the loop looking roughly batched are caught only sometimes:
        //
        //   `LIMIT` dropped (no batching at all)   3-4 runs in 5-6, MOSTLY by
        //                                          the refusal assertion below,
        //                                          not by this floor
        //   `PRUNE_BATCH_HANDOFF` sleep removed    1 run in 5-6, by this floor
        //
        // (An earlier version attributed both to this floor. Re-measured: of
        // four catches of the `LIMIT` mutation in six runs, three panicked at
        // the refusal assertion and one here.)
        //
        // Both were caught more often — 5/5 and 3/5 — by the wall-clock form
        // this replaced. That is a real coverage loss and it was taken on
        // purpose: the wall-clock form FALSE-FAILED correct code, which is a
        // worse defect than missing a deliberate deletion of a commented line.
        // See the note on the assertion below for the measurement.
        //
        // Nothing here is tuned to make those two reliable. Doing so means
        // thresholding a rate, which is what this test has now been wrong about
        // three separate times.
        let handoff_floor = PRUNE_BATCH_HANDOFF * BATCHES as u32;
        assert!(
            sweep > handoff_floor,
            "the delete loop finished in {sweep:?}, under the {handoff_floor:?} that \
             {BATCHES} batches of `PRUNE_BATCH_HANDOFF` alone would take — it is not \
             handing the write lock over between batches at all"
        );
        // **Assert a RATIO OF TWO DURATIONS THAT SCALE TOGETHER.**
        //
        // Three thresholds have now failed here, each for the same reason: they
        // compared something machine-scaled against something fixed.
        //
        //   `worst * 3 < sweep`  — broke when the sweep got FASTER (the
        //                          `NOT EXISTS` rewrite, 1.49x) and tightened a
        //                          threshold calibrated against the slow version.
        //   `wrote >= 10`        — a raw count is writes-per-unit-time, so it
        //                          measured the runner. Flaked on CI at 4 writes.
        //   `during * 2 >=`      — a success FRACTION, which I claimed was
        //   `attempts`             scale-free. It is not, and this is the
        //                          important one, because the argument sounds
        //                          right. Successes come from the FIXED
        //                          `BATCHES * PRUNE_BATCH_HANDOFF` of open
        //                          window divided by write latency; failures
        //                          come from the machine-scaled lock hold
        //                          divided by the FIXED `WRITER_BUSY_TIMEOUT`.
        //                          Slow the machine by k and the fraction decays
        //                          as roughly 1/(1 + k²c) — quadratically,
        //                          toward failure. Measured with production code
        //                          fully correct and only the per-batch hold
        //                          grown 10x: **188/949 (19.8%) and 383/1028
        //                          (37.3%), two false failures in three runs**,
        //                          at loop durations of 3.4 s. CPU saturation
        //                          cannot find this — it slows writer and
        //                          sweeper together, which is the wrong axis.
        //
        //   `max_gap * 2 <`     — the longest WALL-CLOCK stretch with no write
        //   `sweep`               landing, against the loop's duration. Both
        //                         sides scale with the machine, which fixed the
        //                         fraction's problem and introduced a new one:
        //                         a gap opens when the writer is DESCHEDULED
        //                         just as surely as when the lock is held.
        //                         Observed under 4x CPU saturation, full suite:
        //                         `went 319.95ms of 609.83ms` — while **622 of
        //                         626 attempts landed**. The lock was fine; the
        //                         writer task simply did not run for 320 ms.
        //
        // So count REFUSALS, not time. The longest unbroken run of `SQLITE_BUSY`
        // against the number of attempts made:
        //
        //   handed over : the lock is free for `PRUNE_BATCH_HANDOFF` after every
        //                 batch, so the longest refused run is bounded by about
        //                 one batch's worth of attempts.
        //   held across : every attempt in the window is refused — 100%.
        //
        // **The ~10% this comment used to quote for the handed-over case is not
        // what the shipped configuration produces.** Measured here: 0.001–0.05,
        // and in roughly a quarter of runs the writer is refused ZERO times
        // (`max_refused_run == 0`, every attempt landing), so the assertion is
        // vacuously true and certifies the hand-off by never observing one. That
        // is a weak test, not a wrong one — but it is worth knowing that the
        // enormous margin comes from the writer rarely colliding at all, not
        // from a measured 10%. 10% is what appears only once the per-batch hold
        // dominates the hand-off (`PRUNE_BATCH` x10 gives 0.115–0.143).
        //
        // This is immune to descheduling in a way no wall-clock measure can be:
        // a starved writer makes no attempts, so it contributes to neither side
        // of the ratio. Machine speed still cancels, because both sides are
        // counts of the same attempts. Re-checked against the failure above:
        // 622 of 626 landing means a refused run of at most 4, nowhere near the
        // 313 it would take to trip.
        //
        // **Detection is near all-or-nothing, and that is a known limit rather
        // than an oversight.** Holding one transaction across only the FIRST
        // HALF of the batches — production code otherwise correct — is not
        // caught at all:
        //
        //   batches held in one tx (of 10)   runs failing
        //   5                                0 of 6   (ratios 0.05-0.27)
        //   7                                2 of 6
        //   9                                5 of 5
        //   10                               22 of 22
        //
        // The ratio systematically UNDERSTATES the wall-clock fraction the lock
        // was held, because a refused attempt costs ~2 ms and leaves the sweeper
        // running uncontended, while a successful write actively blocks it and
        // stretches the loop. So attempts pile up during free time. The
        // "10% vs 100%" framing above describes the endpoints, not the curve.
        //
        // Closing that would mean measuring the wall-clock SPAN of a refusal run
        // rather than its length — which is most of the way back to `max_gap`,
        // the form that false-failed correct code on a descheduled writer. Given
        // this assertion has now been wrong four times in a row, and the current
        // one has zero false failures across 134 runs in six environments while
        // catching the real defect 22/22, a fifth redesign to catch a
        // half-transaction — a mutation no plausible edit produces — is not a
        // trade worth making. Stated here so the next reader knows the gap is
        // chosen, not missed.
        //
        // Measured, with the apparatus verified before each run:
        //
        //   correct, 1x / 10x per-batch hold   passes
        //   one tx across batches, 1x          CAUGHT — refused 128 of 129
        //   one tx across batches, 10x         CAUGHT — refused 1841 of 1843
        //   `LIMIT` dropped                    caught 3 runs in 5 (by the floor)
        //   hand-off sleep removed             caught 1 run  in 5 (by the floor)
        //
        // The last two were 5/5 and 3/5 under the wall-clock form. Losing that
        // is the price of not false-failing correct code, and it is the right
        // way round: the named defect is now caught by two orders of magnitude,
        // and the mutations that got weaker are deliberate deletions of lines
        // that carry their own explanation.
        assert!(
            attempts >= 20,
            "the writer only got {attempts} attempts inside a {sweep:?} delete loop \
             — too few for the ratio below to mean anything. That is USUALLY an \
             invalid measurement rather than a held lock, but note that a loop \
             holding the lock throughout is itself one cause of a starved writer, \
             so check {during} (landed) before concluding the test is at \
             fault{why}"
        );
        assert!(
            max_refused_run * 2 < attempts,
            "the delete loop refused {max_refused_run} consecutive write attempts out \
             of {attempts} ({during} landed) — a loop that hands the write lock over \
             between batches refuses at most about one batch's worth in a row; one \
             that holds the lock across them refuses nearly every attempt it sees{why}"
        );

        pool.close().await;
        // `_tmp` removes the database, WAL and shm as it drops — on this path
        // and on the unwind from any assertion above.
        Ok(())
    }

    /// **The sparing predicate must quantify over ALL DIDs, not just one.**
    ///
    /// `entry_state`'s primary key is `(did, entry_id)`, so several readers can
    /// hold rows on the same shared entry. The window spares an entry when ANY of
    /// them has starred it or left it unread — one person's star protects the
    /// cached copy everyone reads.
    ///
    /// This is the ONLY case where `id NOT IN (…)` and the correlated
    /// `NOT EXISTS` that replaced it could diverge, and it had no test. Every
    /// other retention test writes one `entry_state` row per entry under a single
    /// DID, where the two forms are trivially identical — so the claim that the
    /// suite made the equivalence executable was false when it was written. It is
    /// true now.
    #[tokio::test]
    async fn sparing_honours_every_did_not_just_one() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://shared.example/f.xml".to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        let old = (crate::time::now() - crate::time::days(400)).rfc3339_secs();
        let guids = [
            "nobody-touched",      // no state row at all -> evicted
            "both-read-unstarred", // two DIDs, both read+unstarred -> evicted
            "one-starred",         // A read+unstarred, B starred -> SPARED by B
            "one-unread",          // A read+unstarred, B unread   -> SPARED by B
        ];
        let entries: Vec<NewEntry> = guids
            .iter()
            .map(|g| NewEntry {
                guid: (*g).to_string(),
                published: Some(old.clone()),
                ..Default::default()
            })
            .collect();
        insert_entries(&pool, feed_id, &entries, 0).await?;

        let id_of = |g: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>("SELECT id FROM entries WHERE guid = ?1")
                    .bind(g)
                    .fetch_one(&pool)
                    .await
                    .unwrap()
            }
        };
        // (did, entry, read, starred)
        let rows: [(&str, &'static str, i64, i64); 6] = [
            ("did:plc:a", "both-read-unstarred", 1, 0),
            ("did:plc:b", "both-read-unstarred", 1, 0),
            ("did:plc:a", "one-starred", 1, 0),
            ("did:plc:b", "one-starred", 1, 1),
            ("did:plc:a", "one-unread", 1, 0),
            ("did:plc:b", "one-unread", 0, 0),
        ];
        for (did, guid, read, starred) in rows {
            let id = id_of(guid).await;
            sqlx::query(
                "INSERT INTO entry_state (did, entry_id, read, starred, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, '2026-01-01T00:00:00Z')",
            )
            .bind(did)
            .bind(id)
            .bind(read)
            .bind(starred)
            .execute(&pool)
            .await?;
        }

        // Window only — no ceiling, so nothing is swept for age alone.
        let deleted = prune_old_entries(&pool, 30, 0, 0).await?;
        assert_eq!(
            deleted, 2,
            "expected the untouched and the all-read entries to go"
        );

        let left: Vec<String> = sqlx::query_scalar("SELECT guid FROM entries ORDER BY guid")
            .fetch_all(&pool)
            .await?;
        assert_eq!(
            left,
            vec!["one-starred".to_string(), "one-unread".to_string()],
            "a second reader's star or unread mark must spare the SHARED entry"
        );
        Ok(())
    }

    /// **A mark-read landing during the scrub must not be overwritten.**
    ///
    /// Moving the scrub out of the sweep's transaction removed a multi-minute
    /// write-lock hold and introduced a lost update in its place: the id-sets
    /// were read into a snapshot up front and written back unguarded, so a
    /// `mark_read` arriving mid-pass had its id silently dropped — and the
    /// rewrite set `dirty = 1`, so the flusher pushed the truncated set to the
    /// PDS as authoritative. Local `entry_state` still said read, so the loss was
    /// invisible here and visible only in every other atproto client.
    ///
    /// **⚠️ THIS TEST DOES NOT PROVE THAT, AND THE NAME NO LONGER CLAIMS IT.**
    ///
    /// The mark-read below lands BEFORE the scrub is called, not during it — so
    /// a snapshot-then-write implementation taking its snapshot at the top of
    /// `prune_orphan_cursor_ids` would see it too, and pass. The discriminator
    /// does not discriminate; what is actually pinned is the ordinary outcome:
    /// orphaned ids go, live ids stay.
    ///
    /// What the lost-update shape is really prevented by is a TYPE fact, not
    /// this test: `scrub_one_cursor(pool, did, feed_url)` is handed no id-sets,
    /// so it cannot write back anything but what it read itself, and
    /// re-introducing the bug means changing its signature.
    ///
    /// Proving it by test needs a real interleave — hold the write lock on a
    /// second connection, let the scrub block on it, commit a `mark_read`, then
    /// release — which needs a file-backed database and, without a hook inside
    /// the pass, a sleep to be sure the key snapshot has already run. A sleep is
    /// how this suite gets flaky in CI, and a flaky test is worse than an honest
    /// one, so it is left undone and written down instead.
    #[tokio::test]
    async fn the_cursor_scrub_drops_orphans_and_keeps_live_ids() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let did = "did:plc:race";
        let feed_url = "https://race.example/f.xml";
        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: feed_url.to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        insert_entries(
            &pool,
            feed_id,
            &[
                NewEntry {
                    guid: "live".to_string(),
                    ..Default::default()
                },
                NewEntry {
                    guid: "doomed".to_string(),
                    ..Default::default()
                },
            ],
            0,
        )
        .await?;
        replace_sub_refs(&pool, did, &[feed_id]).await?;
        let live_id: i64 = sqlx::query_scalar("SELECT id FROM entries WHERE guid = 'live'")
            .fetch_one(&pool)
            .await?;
        let doomed_id: i64 = sqlx::query_scalar("SELECT id FROM entries WHERE guid = 'doomed'")
            .fetch_one(&pool)
            .await?;

        // A cursor holding only the id that is about to be deleted.
        upsert_cursor(
            &pool,
            &ReadCursor {
                did: did.to_string(),
                feed_url: feed_url.to_string(),
                read_through: None,
                read_ids: format!("[\"{doomed_id}\"]"),
                unread_ids: "[]".to_string(),
                dirty: false,
                pds_created: false,
                updated_at: now_rfc3339(),
            },
        )
        .await?;
        sqlx::query("DELETE FROM entries WHERE guid = 'doomed'")
            .execute(&pool)
            .await?;

        // A reader marks the surviving entry read. NOTE this lands before the
        // scrub, not during it — see the caveat on this test. It is here because
        // the live id must survive the pass, not because it catches the race.
        mark_read(&pool, did, live_id, true).await?;

        assert_eq!(prune_orphan_cursor_ids(&pool, None).await?, 1);

        let cursor = get_cursor(&pool, did, feed_url).await?.expect("cursor");
        let ids: Vec<String> = serde_json::from_str(&cursor.read_ids)?;
        assert_eq!(
            ids,
            vec![live_id.to_string()],
            "the scrub dropped a live id"
        );
        assert!(
            !ids.contains(&doomed_id.to_string()),
            "the orphaned id survived the scrub"
        );
        Ok(())
    }

    /// The cursor scrub still happens — it just no longer rides inside the
    /// delete transaction. Moving it out is only safe because it is idempotent;
    /// this pins that it still runs at all, which is the thing a "move it out"
    /// refactor can silently drop.
    #[tokio::test]
    async fn the_sweep_still_scrubs_orphaned_cursor_ids() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let did = "did:plc:scrub";
        let feed_url = "https://scrub.example/f.xml";
        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: feed_url.to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        let old = (crate::time::now() - crate::time::days(400)).rfc3339_secs();
        insert_entries(
            &pool,
            feed_id,
            &[NewEntry {
                guid: "doomed".to_string(),
                published: Some(old),
                ..Default::default()
            }],
            0,
        )
        .await?;
        let doomed = entries_for_feed(&pool, did, feed_id).await;
        // `entries_for_feed` is sub_ref-scoped; read the id directly instead.
        drop(doomed);
        let doomed_id: i64 = sqlx::query_scalar("SELECT id FROM entries WHERE guid = 'doomed'")
            .fetch_one(&pool)
            .await?;

        upsert_cursor(
            &pool,
            &ReadCursor {
                did: did.to_string(),
                feed_url: feed_url.to_string(),
                read_through: None,
                read_ids: format!("[\"{doomed_id}\"]"),
                unread_ids: "[]".to_string(),
                dirty: false,
                pds_created: false,
                updated_at: now_rfc3339(),
            },
        )
        .await?;

        assert_eq!(prune_old_entries(&pool, 30, 180, 0).await?, 1);

        let cursor = get_cursor(&pool, did, feed_url).await?.expect("cursor");
        let ids: Vec<String> = serde_json::from_str(&cursor.read_ids)?;
        assert!(
            ids.is_empty(),
            "the deleted entry's id survived in the cursor: {ids:?}"
        );
        assert!(cursor.dirty, "a rewritten cursor must be re-flushed");
        Ok(())
    }

    #[tokio::test]
    async fn prune_and_reclaim_drops_db_size() -> Result<()> {
        // On-disk DB so VACUUM has a file to shrink.
        let dir = std::env::temp_dir();
        let path = dir.join(format!("fr-prune-{}.db", std::process::id()));
        let url = format!("sqlite://{}", path.display());
        let pool = init_url(&url).await?;

        let feed_id = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://bulk.example/feed.xml".to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        let ancient = (crate::time::now() - crate::time::days(365)).rfc3339_secs();
        let entries: Vec<NewEntry> = (0..2000)
            .map(|i| NewEntry {
                guid: format!("guid-{i}"),
                content_html: Some("<p>".to_string() + &"x".repeat(400) + "</p>"),
                published: Some(ancient.clone()),
                fetched_at: Some(ancient.clone()),
                ..Default::default()
            })
            .collect();
        insert_entries(&pool, feed_id, &entries, 0).await?;
        let full = db_size_bytes(&pool).await?;
        assert!(full > 0);

        // A retention sweep prunes every (year-old) entry, then reclaim shrinks.
        let deleted = prune_old_entries(&pool, 90, 3650, 0).await?;
        assert_eq!(deleted, 2000);
        reclaim(&pool).await?;
        let after = db_size_bytes(&pool).await?;
        assert!(
            after < full,
            "prune + reclaim must shrink db_size_bytes: {after} !< {full}"
        );

        drop(pool);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
        Ok(())
    }

    // ---- B1: an existing PRE-0.2.2 invite_codes table (no intended_did) must
    // migrate cleanly, not crash-loop boot. ----------------------------------

    #[tokio::test]
    async fn migrates_pre_intended_did_invite_codes_table() -> Result<()> {
        // Build an on-disk DB whose `invite_codes` table has the OLD 0.2.1 shape
        // (NO `intended_did` column, and therefore no `intended_did` index), then
        // run init_schema/migrations against it — this is exactly the existing-prod
        // volume that blocker B1 crash-looped (the SCHEMA's `CREATE INDEX ...
        // (intended_did, ...)` fired before the ALTER TABLE added the column).
        let dir = std::env::temp_dir();
        let path = dir.join(format!("fr-b1-{}.db", std::process::id()));
        let url = format!("sqlite://{}", path.display());

        // Open a raw pool WITHOUT init_schema and hand-build the old table shape.
        let opts = SqliteConnectOptions::from_str(&url)?
            .create_if_missing(true)
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .min_connections(1)
            .max_connections(1)
            .connect_with(opts)
            .await?;
        sqlx::query(
            r#"CREATE TABLE invite_codes (
                code         TEXT PRIMARY KEY,
                creator_did  TEXT NOT NULL,
                status       TEXT NOT NULL,
                invitee_did  TEXT,
                created_at   INTEGER NOT NULL,
                expires_at   INTEGER NOT NULL,
                redeemed_at  INTEGER
            );"#,
        )
        .execute(&pool)
        .await?;
        // Seed a legacy active code so the migration runs against real data.
        sqlx::query(
            "INSERT INTO invite_codes (code, creator_did, status, created_at, expires_at) \
             VALUES ('FEATHER-LEGACY00', 'did:plc:old', 'active', 1, 9999999999)",
        )
        .execute(&pool)
        .await?;

        // The column is genuinely absent to start with (pre-condition of B1).
        let cols: Vec<String> = sqlx::query("PRAGMA table_info(invite_codes)")
            .fetch_all(&pool)
            .await?
            .iter()
            .map(|r| r.get::<String, _>("name"))
            .collect();
        assert!(
            !cols.iter().any(|c| c == "intended_did"),
            "pre-condition: legacy table must lack intended_did"
        );

        // THE FIX: init_schema must succeed (not error with "no such column").
        init_schema(&pool)
            .await
            .expect("init_schema on a pre-0.2.2 invite_codes table must not crash");

        // Post-condition: the column now exists, both indexes were created, and the
        // legacy row is intact.
        let cols: Vec<String> = sqlx::query("PRAGMA table_info(invite_codes)")
            .fetch_all(&pool)
            .await?
            .iter()
            .map(|r| r.get::<String, _>("name"))
            .collect();
        assert!(cols.iter().any(|c| c == "intended_did"));
        let idx: Vec<String> = sqlx::query(
            "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='invite_codes'",
        )
        .fetch_all(&pool)
        .await?
        .iter()
        .map(|r| r.get::<String, _>("name"))
        .collect();
        assert!(idx.iter().any(|n| n == "idx_invite_codes_intended"));
        assert!(idx.iter().any(|n| n == "idx_invite_codes_intended_active"));

        // Idempotent: running it again is a no-op, not an error.
        init_schema(&pool)
            .await
            .expect("re-running init_schema must be idempotent");

        // **The OAuth tables must exist too.** They live in this database, and
        // creating them only when the Rust backend is selected would make the
        // first request after a cutover flip fail with "no such table" -- at the
        // one moment nobody wants to find out a migration was missed. They are
        // empty and harmless while the sidecar is serving.
        let tables: Vec<String> =
            sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'table'")
                .fetch_all(&pool)
                .await
                .unwrap();
        for table in ["oauth_state", "oauth_session", "oauth_nonce"] {
            assert!(
                tables.iter().any(|t| t == table),
                "{table} is missing, so the rust backend would fail on its first request: {tables:?}"
            );
        }

        // The legacy code still redeems (NULL intended_did → open, as before).
        let out = redeem_code(&pool, "FEATHER-LEGACY00", "did:plc:new", None, 100).await?;
        assert_eq!(out, Ok(()));

        drop(pool);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
        Ok(())
    }

    // ---- 0.3.9: the schema a RELEASED binary left behind must upgrade. ------
    //
    // B1 above hand-built the old shape of ONE table, so it could only catch the
    // mistake it was written for. 0.3.9 made the same mistake on `feeds` — an
    // index in the base SCHEMA on `kind`, a column only `apply_migrations` adds
    // — and crash-looped production on its first boot, while every test here
    // passed, because every other test starts from an empty file. These start
    // from the schema a released binary actually created (dumped, not
    // transcribed), so they cover every table at once: v0.3.8, the release
    // before the bug, and v0.2.0, the oldest and furthest-migrated shape.

    /// A fresh in-memory pool on ONE connection that never expires. The bug
    /// class is DDL order, which does not depend on a file, and a file named by
    /// pid leaks on a failed run and then fails the next run whose pid matches,
    /// at the fixture's first CREATE TABLE, before it tests anything.
    async fn upgrade_test_pool() -> Result<SqlitePool> {
        let opts = SqliteConnectOptions::from_str("sqlite::memory:")?.foreign_keys(true);
        Ok(SqlitePoolOptions::new()
            .min_connections(1)
            .max_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect_with(opts)
            .await?)
    }

    /// Every table's columns (with type, NOT NULL, default and pk) and every
    /// index (with uniqueness, partiality and its columns in order), as one
    /// comparable set. Column ORDER is left out on purpose: `ALTER TABLE ADD
    /// COLUMN` appends, so a migrated table legitimately orders differently
    /// from a fresh one.
    async fn schema_shape(pool: &SqlitePool) -> Result<std::collections::BTreeSet<String>> {
        let mut shape = std::collections::BTreeSet::new();
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
        )
        .fetch_all(pool)
        .await?;
        for t in tables {
            for r in sqlx::query(
                r#"SELECT name, type, "notnull", dflt_value, pk FROM pragma_table_info(?)"#,
            )
            .bind(&t)
            .fetch_all(pool)
            .await?
            {
                shape.insert(format!(
                    "column {t}.{} {} notnull={} default={:?} pk={}",
                    r.get::<String, _>("name"),
                    r.get::<String, _>("type"),
                    r.get::<i64, _>("notnull"),
                    r.get::<Option<String>, _>("dflt_value"),
                    r.get::<i64, _>("pk"),
                ));
            }
            for r in sqlx::query(r#"SELECT name, "unique", partial FROM pragma_index_list(?)"#)
                .bind(&t)
                .fetch_all(pool)
                .await?
            {
                let name: String = r.get("name");
                let cols: Vec<String> =
                    sqlx::query_scalar("SELECT name FROM pragma_index_info(?) ORDER BY seqno")
                        .bind(&name)
                        .fetch_all(pool)
                        .await?;
                shape.insert(format!(
                    "index {t}.{name} unique={} partial={} ({})",
                    r.get::<i64, _>("unique"),
                    r.get::<i64, _>("partial"),
                    cols.join(", "),
                ));
            }
        }
        Ok(shape)
    }

    /// Load `fixture`, seed rows the way an old binary inserted them, run the
    /// current `init_schema`, and require the result to be indistinguishable
    /// in shape from a fresh database, with `kind` back-filled correctly.
    ///
    /// `predates_287` says whether the release is older than 0.4.9, which added
    /// `entries.guid_synthesized` and `entry_state.read_marked_at`. The fixture
    /// must agree, so a mislabelled fixture cannot pass by skipping the check.
    async fn assert_upgrades_from(
        version: &str,
        fixture: &'static str,
        predates_287: bool,
    ) -> Result<()> {
        let pool = upgrade_test_pool().await?;
        sqlx::raw_sql(fixture).execute(&pool).await?;

        let has_column = |pool: SqlitePool, table: &'static str, column: &'static str| async move {
            Ok::<_, anyhow::Error>(
                sqlx::query_scalar::<_, i64>(
                    "SELECT count(*) FROM pragma_table_info(?1) WHERE name = ?2",
                )
                .bind(table)
                .bind(column)
                .fetch_one(&pool)
                .await?
                    == 1,
            )
        };
        assert_eq!(
            has_column(pool.clone(), "entries", "guid_synthesized").await?,
            !predates_287,
            "pre-condition: a {version} entries table has guid_synthesized iff it is 0.4.9 or later"
        );
        assert_eq!(
            has_column(pool.clone(), "entry_state", "read_marked_at").await?,
            !predates_287,
            "pre-condition: a {version} entry_state table has read_marked_at iff it is 0.4.9 or later"
        );

        // One row of each kind, inserted without `kind`: the way a release before
        // 0.3.9 stored them, and a test that `init_schema` derives it either way.
        let publication = "at://did:plc:ohutz6x5acjmpuulp3x7wxxc/site.standard.publication/3lab";
        for u in ["https://example.com/feed.xml", publication] {
            sqlx::query("INSERT INTO feeds (url) VALUES (?)")
                .bind(u)
                .execute(&pool)
                .await?;
        }

        sqlx::query(
            "INSERT INTO entries (feed_id, guid, url, fetched_at) \
             VALUES (1, '5813b43a0512aaef2750311bf4d978a', 'https://n.example/post', '2026-01-01T00:00:00Z')",
        )
        .execute(&pool)
        .await?;

        sqlx::query(
            "INSERT INTO entry_state (did, entry_id, read, starred, updated_at) \
             VALUES ('did:plc:u', 1, 1, 0, '2026-01-01T00:00:00Z')",
        )
        .execute(&pool)
        .await?;

        init_schema(&pool)
            .await
            .unwrap_or_else(|e| panic!("init_schema must upgrade a {version} database: {e:#}"));

        // Existing marks have no known read/unread time: NULL, no back-fill.
        let marks: Vec<(i64, Option<String>)> =
            sqlx::query_as("SELECT read, read_marked_at FROM entry_state")
                .fetch_all(&pool)
                .await?;
        assert_eq!(
            marks,
            vec![(1, None)],
            "{version}: an existing mark has no known time"
        );

        let flagged: Vec<(String, i64)> =
            sqlx::query_as("SELECT guid, guid_synthesized FROM entries ORDER BY id")
                .fetch_all(&pool)
                .await?;
        assert_eq!(
            flagged,
            vec![("5813b43a0512aaef2750311bf4d978a".to_string(), 0)],
            "{version}: a row that predates the column reads as the publisher's id"
        );
        // The upsert is the back-fill: a re-poll of the same item sets the flag.
        insert_entries(
            &pool,
            1,
            &[NewEntry {
                guid: "5813b43a0512aaef2750311bf4d978a".into(),
                url: Some("https://n.example/post".into()),
                guid_synthesized: true,
                ..Default::default()
            }],
            0,
        )
        .await?;
        let after: i64 = sqlx::query_scalar("SELECT guid_synthesized FROM entries WHERE id = 1")
            .fetch_one(&pool)
            .await?;
        assert_eq!(
            after, 1,
            "{version}: a re-poll did not refresh guid_synthesized"
        );

        let kinds: Vec<(String, String)> =
            sqlx::query_as("SELECT url, kind FROM feeds ORDER BY id")
                .fetch_all(&pool)
                .await?;
        assert_eq!(
            kinds,
            vec![
                (
                    "https://example.com/feed.xml".to_string(),
                    "rss".to_string()
                ),
                (publication.to_string(), "publication".to_string()),
            ],
            "{version}: existing rows are back-filled from their URL"
        );
        // What it indexes, not only its name: an `idx_feeds_kind` on the wrong
        // column passed a name check. (The shape comparison below also covers
        // this; this one names the bug that shipped.)
        let indexed: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM pragma_index_info('idx_feeds_kind') ORDER BY seqno",
        )
        .fetch_all(&pool)
        .await?;
        assert_eq!(
            indexed,
            vec!["kind".to_string()],
            "{version}: idx_feeds_kind exists, on feeds(kind), after the column"
        );

        // The general check: anything a fresh database has that the upgraded
        // one lacks, or the reverse, is a migration gap.
        let fresh = upgrade_test_pool().await?;
        init_schema(&fresh).await?;
        let (want, got) = (schema_shape(&fresh).await?, schema_shape(&pool).await?);
        assert!(
            want == got,
            "{version}: upgraded schema differs from a fresh one\n  missing: {:#?}\n  extra: {:#?}",
            want.difference(&got).collect::<Vec<_>>(),
            got.difference(&want).collect::<Vec<_>>(),
        );

        // And a second boot over the upgraded database is a no-op, not an error.
        init_schema(&pool)
            .await
            .unwrap_or_else(|e| panic!("{version}: re-running init_schema failed: {e:#}"));
        Ok(())
    }

    #[tokio::test]
    async fn a_v0_3_8_database_upgrades_to_the_current_schema() -> Result<()> {
        assert_upgrades_from(
            "v0.3.8",
            include_str!("../tests/fixtures/schema-v0.3.8.sql"),
            true,
        )
        .await
    }

    #[tokio::test]
    async fn a_v0_4_8_database_upgrades_to_the_current_schema() -> Result<()> {
        assert_upgrades_from(
            "v0.4.8",
            include_str!("../tests/fixtures/schema-v0.4.8.sql"),
            true,
        )
        .await
    }

    /// 0.4.10 is what 0.5.0 upgrades from (#311): the last release with the
    /// sidecar. Its schema has both #287 columns, which 0.4.9 added.
    #[tokio::test]
    async fn a_v0_4_10_database_upgrades_to_the_current_schema() -> Result<()> {
        assert_upgrades_from(
            "v0.4.10",
            include_str!("../tests/fixtures/schema-v0.4.10.sql"),
            false,
        )
        .await
    }

    /// **0.5.2 is what production runs**, and what the private-feed columns
    /// are added to. Dumped from the tagged binary.
    #[tokio::test]
    async fn a_v0_5_2_database_upgrades_to_the_current_schema() -> Result<()> {
        assert_upgrades_from(
            "v0.5.2",
            include_str!("../tests/fixtures/schema-v0.5.2.sql"),
            false,
        )
        .await
    }

    /// The private-feed columns arrive on a 0.5.2 database with every existing
    /// row public: nothing that worked before reads differently after.
    #[tokio::test]
    async fn a_v0_5_2_database_gains_the_private_columns_all_public() -> Result<()> {
        let pool = upgrade_test_pool().await?;
        sqlx::raw_sql(include_str!("../tests/fixtures/schema-v0.5.2.sql"))
            .execute(&pool)
            .await?;
        sqlx::query("INSERT INTO feeds (url, kind) VALUES ('https://example.com/feed.xml', 'rss')")
            .execute(&pool)
            .await?;
        sqlx::query("INSERT INTO sub_ref (did, feed_id) VALUES ('did:plc:u', 1)")
            .execute(&pool)
            .await?;

        init_schema(&pool).await?;

        let feed: (i64, Option<String>, Option<String>) =
            sqlx::query_as("SELECT private, url_enc, url_key FROM feeds WHERE id = 1")
                .fetch_one(&pool)
                .await?;
        assert_eq!(feed, (0, None, None));
        let sub: i64 = sqlx::query_scalar("SELECT private FROM sub_ref WHERE feed_id = 1")
            .fetch_one(&pool)
            .await?;
        assert_eq!(sub, 0);
        let row = get_feed_by_url(&pool, "https://example.com/feed.xml")
            .await?
            .expect("the row");
        assert!(!row.private);
        assert_eq!(row.fetch_url(None)?, "https://example.com/feed.xml");

        // The url_key index allows many public rows (NULL keys) and refuses a
        // second row with the same key.
        sqlx::query("INSERT INTO feeds (url) VALUES ('https://example.com/b.xml')")
            .execute(&pool)
            .await?;
        sqlx::query("INSERT INTO feeds (url, private, url_key) VALUES ('private:a', 1, 'k')")
            .execute(&pool)
            .await?;
        assert!(
            sqlx::query("INSERT INTO feeds (url, private, url_key) VALUES ('private:b', 1, 'k')")
                .execute(&pool)
                .await
                .is_err(),
            "two rows with one url_key"
        );
        Ok(())
    }

    /// 0.5.0 is what 0.5.1 upgrades from (#336): it has `watermark_basis` and
    /// `first_fetched_at`, and no `content_z`, which this release adds.
    #[tokio::test]
    async fn a_v0_5_0_database_upgrades_to_the_current_schema() -> Result<()> {
        assert_upgrades_from(
            "v0.5.0",
            include_str!("../tests/fixtures/schema-v0.5.0.sql"),
            false,
        )
        .await
    }

    /// **The 0.5.0 step repairs what a fetch-time watermark left (#287 PR 3)**,
    /// once, on a database 0.4.10 made: a watermark that is an undated entry's
    /// fetch time is clamped to the latest published date below it, the
    /// undated read it had absorbed goes back into `read_ids` (dirtying the
    /// cursor), and the feed's first fetch is back-filled. A second boot
    /// changes nothing.
    #[tokio::test]
    async fn the_upgrade_repairs_a_fetch_time_watermark() -> Result<()> {
        let pool = upgrade_test_pool().await?;
        sqlx::raw_sql(include_str!("../tests/fixtures/schema-v0.4.10.sql"))
            .execute(&pool)
            .await?;
        sqlx::query("INSERT INTO feeds (id, url) VALUES (1, 'https://w.example/f.xml')")
            .execute(&pool)
            .await?;
        sqlx::query(
            "INSERT INTO entries (id, feed_id, guid, url, published, fetched_at) VALUES \
             (10, 1, 'g-dated', 'https://w.example/a', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'), \
             (11, 1, 'g-undated', 'https://w.example/b', NULL, '2026-01-15T00:00:00Z'), \
             (12, 1, 'g-later', 'https://w.example/c', '2026-01-10T00:00:00Z', '2026-01-20T00:00:00Z'), \
             (13, 1, 'g-mid', 'https://w.example/d', '2026-01-12T00:00:00Z', '2026-01-12T00:00:00Z')",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO entry_state (did, entry_id, read, starred, updated_at) VALUES \
             ('did:plc:u', 10, 1, 0, '2026-01-15T00:00:00Z'), ('did:plc:u', 11, 1, 0, '2026-01-15T00:00:00Z'), \
             ('did:plc:u', 13, 1, 0, '2026-01-15T00:00:00Z')",
        )
        .execute(&pool)
        .await?;
        // What 0.4.x compaction left: the watermark is g-undated's FETCH time,
        // and the reads of g-undated and g-mid were folded into it rather than
        // kept as ids. g-later, published under it but fetched after, is
        // unread.
        sqlx::query(
            "INSERT INTO read_cursor (did, feed_url, read_through, read_ids, unread_ids, dirty, updated_at) \
             VALUES ('did:plc:u', 'https://w.example/f.xml', '2026-01-15T00:00:00Z', '[]', '[]', 0, '2026-01-15T00:00:00Z')",
        )
        .execute(&pool)
        .await?;

        init_schema(&pool).await?;

        let row: (Option<String>, String, bool) = sqlx::query_as(
            "SELECT read_through, read_ids, dirty FROM read_cursor WHERE did = 'did:plc:u'",
        )
        .fetch_one(&pool)
        .await?;
        assert_eq!(
            row.0.as_deref(),
            Some("2026-01-01T00:00:00Z"),
            "the watermark must be the last published date below the oldest unread \
             (g-later), never covering it"
        );
        assert_eq!(
            row.1, r#"["11","13"]"#,
            "the reads the new watermark does not cover were not restored as ids"
        );
        assert!(
            row.2,
            "the cursor was not dirtied, so the restore never reaches the PDS"
        );
        let first: Option<String> =
            sqlx::query_scalar("SELECT first_fetched_at FROM feeds WHERE id = 1")
                .fetch_one(&pool)
                .await?;
        assert_eq!(first.as_deref(), Some("2026-01-01T00:00:00Z"));

        // Once: a later boot leaves a cursor the reader has since changed alone.
        sqlx::query("UPDATE read_cursor SET read_ids = '[]', dirty = 0")
            .execute(&pool)
            .await?;
        init_schema(&pool).await?;
        let again: (String, bool) =
            sqlx::query_as("SELECT read_ids, dirty FROM read_cursor WHERE did = 'did:plc:u'")
                .fetch_one(&pool)
                .await?;
        assert_eq!(again, ("[]".to_string(), false), "the step ran again");
        Ok(())
    }

    async fn validators(pool: &SqlitePool) -> Result<Vec<(Option<String>, Option<String>)>> {
        Ok(
            sqlx::query_as("SELECT etag, last_modified FROM feeds ORDER BY id")
                .fetch_all(pool)
                .await?,
        )
    }

    /// **The upgrade forces one full fetch per feed.** A feed answering 304 is
    /// never re-parsed, so `guid_synthesized` would stay 0 on its id-less
    /// items and they would keep being written as feed-rs hashes (#287).
    #[tokio::test]
    async fn the_upgrade_clears_http_validators_once() -> Result<()> {
        let pool = upgrade_test_pool().await?;
        sqlx::raw_sql(include_str!("../tests/fixtures/schema-v0.4.8.sql"))
            .execute(&pool)
            .await?;
        sqlx::query(
            "INSERT INTO feeds (url, etag, last_modified) \
             VALUES ('https://quiet.example/f.xml', '\"abc\"', 'Wed, 01 Jan 2026 00:00:00 GMT')",
        )
        .execute(&pool)
        .await?;

        init_schema(&pool).await?;
        assert_eq!(
            validators(&pool).await?,
            vec![(None, None)],
            "the first boot after the upgrade left a validator in place"
        );

        // Once: a validator stored after the upgrade survives later boots.
        sqlx::query(
            "UPDATE feeds SET etag = '\"new\"', last_modified = 'Thu, 02 Jan 2026 00:00:00 GMT'",
        )
        .execute(&pool)
        .await?;
        init_schema(&pool).await?;
        assert_eq!(
            validators(&pool).await?,
            vec![(
                Some("\"new\"".to_string()),
                Some("Thu, 02 Jan 2026 00:00:00 GMT".to_string())
            )],
            "a later boot cleared the validators again"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_fresh_database_keeps_its_http_validators() -> Result<()> {
        let pool = upgrade_test_pool().await?;
        init_schema(&pool).await?;
        sqlx::query("INSERT INTO feeds (url, etag) VALUES ('https://f.example/f.xml', '\"e\"')")
            .execute(&pool)
            .await?;
        init_schema(&pool).await?;
        assert_eq!(
            validators(&pool).await?,
            vec![(Some("\"e\"".to_string()), None)]
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_v0_2_0_database_upgrades_to_the_current_schema() -> Result<()> {
        assert_upgrades_from(
            "v0.2.0",
            include_str!("../tests/fixtures/schema-v0.2.0.sql"),
            true,
        )
        .await
    }

    // ---- B2: a code minted FOR a specific DID is redeemable ONLY by that DID. --

    #[tokio::test]
    async fn redeem_enforces_intended_did_binding() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        // Mint a claim FOR did:plc:A (the follower the bot posted the link to).
        let code = mint_code_for_did(&pool, "did:bot:fr", 3600, "did:plc:A").await?;

        // A DIFFERENT DID (a throwaway that stole the public link) is refused as if
        // the code didn't exist — no seat granted, code still active.
        let stolen = redeem_code(&pool, &code, "did:plc:B", Some("thief.bsky"), 100).await?;
        assert_eq!(stolen, Err(RedeemError::NotFound));
        assert!(!has_beta_access(&pool, "did:plc:B").await?);
        assert_eq!(count_active_codes(&pool).await?, 1, "code must stay active");

        // The INTENDED DID redeems successfully.
        let ok = redeem_code(&pool, &code, "did:plc:A", Some("alice.bsky"), 100).await?;
        assert_eq!(ok, Ok(()));
        assert!(has_beta_access(&pool, "did:plc:A").await?);

        // A NULL-intended (admin/browser) code stays open to anyone (unchanged).
        let open = mint_code(&pool, "did:plc:admin", 3600).await?;
        let anyone = redeem_code(&pool, &open, "did:plc:C", None, 100).await?;
        assert_eq!(anyone, Ok(()));
        assert!(has_beta_access(&pool, "did:plc:C").await?);
        Ok(())
    }

    // ---- S4: at most one ACTIVE code per intended DID; a concurrent second mint
    // hits the partial-unique index, and is_intended_active_conflict recognises it.

    #[tokio::test]
    async fn intended_active_partial_unique_index_blocks_double_mint() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        // First mint for the DID succeeds.
        mint_code_for_did(&pool, "did:bot:fr", 3600, "did:plc:dup").await?;
        // A SECOND active mint for the SAME DID violates the partial unique index.
        let err = mint_code_for_did(&pool, "did:bot:fr", 3600, "did:plc:dup")
            .await
            .expect_err("second active mint for the same DID must fail the unique index");
        assert!(
            is_intended_active_conflict(&err),
            "the conflict must be recognised so the web layer can recover: {err:?}"
        );
        // Still exactly one active code for the DID.
        assert!(find_active_code_for_did(&pool, "did:plc:dup")
            .await?
            .is_some());

        // Once the first code is redeemed (no longer active), a fresh mint for the
        // DID is allowed again (partial index only constrains active rows).
        let existing = find_active_code_for_did(&pool, "did:plc:dup")
            .await?
            .unwrap();
        redeem_code(&pool, &existing, "did:plc:dup", None, 100).await??;
        mint_code_for_did(&pool, "did:bot:fr", 3600, "did:plc:dup")
            .await
            .expect("a new mint is allowed after the prior one is redeemed");

        // And the conflict helper does NOT fire on an unrelated error (a PRIMARY KEY
        // clash on `code`, i.e. a different constraint).
        sqlx::query(
            "INSERT INTO invite_codes (code, creator_did, status, created_at, expires_at) \
             VALUES ('FEATHER-DUPEKEY0', 'did:x', 'active', 1, 9999999999)",
        )
        .execute(&pool)
        .await?;
        let pk_err = sqlx::query(
            "INSERT INTO invite_codes (code, creator_did, status, created_at, expires_at) \
             VALUES ('FEATHER-DUPEKEY0', 'did:x', 'active', 1, 9999999999)",
        )
        .execute(&pool)
        .await
        .expect_err("duplicate PRIMARY KEY must error");
        let as_anyhow = anyhow::Error::new(pk_err);
        assert!(
            !is_intended_active_conflict(&as_anyhow),
            "a non-intended-index conflict must NOT be mistaken for the recover-able one"
        );
        Ok(())
    }

    #[tokio::test]
    async fn purge_expires_orphaned_active_intended_code() -> Result<()> {
        // Cheap nit: purging a DID that is the TARGET of an active claim must both
        // NULL intended_did AND expire the (now orphaned) active code, so it stops
        // counting against the mint cap for its full TTL.
        let pool = init_url("sqlite::memory:").await?;
        let code = mint_code_for_did(&pool, "did:bot:fr", 3600, "did:plc:leaver").await?;
        assert_eq!(count_active_codes(&pool).await?, 1);

        purge_did_data(&pool, "did:plc:leaver").await?;

        // The code is no longer active (expired), so it no longer counts.
        assert_eq!(
            count_active_codes(&pool).await?,
            0,
            "orphaned code must be expired by purge, not left active"
        );
        // And intended_did was scrubbed.
        let intended: Option<String> =
            sqlx::query("SELECT intended_did FROM invite_codes WHERE code = ?1")
                .bind(&code)
                .fetch_one(&pool)
                .await?
                .get("intended_did");
        assert!(intended.is_none(), "intended_did must be NULLed");
        Ok(())
    }

    /// A `(key, source)` observation upserts in place: two writes for the same
    /// relay leave ONE row, carrying the newer value.
    #[tokio::test]
    async fn network_stat_upserts_per_source() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let mut stat = NetworkStat {
            key: ADOPTION_STAT_KEY.to_string(),
            source: "https://relay1.us-west.bsky.network".to_string(),
            value: 1,
            truncated: false,
            observed_at: "2026-08-12T00:00:00Z".to_string(),
        };
        record_network_stat(&pool, &stat).await?;
        stat.value = 4;
        stat.observed_at = "2026-08-13T00:00:00Z".to_string();
        record_network_stat(&pool, &stat).await?;

        let rows: i64 = sqlx::query("SELECT COUNT(*) AS n FROM network_stat")
            .fetch_one(&pool)
            .await?
            .get("n");
        assert_eq!(rows, 1, "the same relay must update, not duplicate");
        let latest = latest_network_stat(&pool, ADOPTION_STAT_KEY)
            .await?
            .expect("a stat");
        assert_eq!(latest.value, 4);
        assert_eq!(latest.observed_at, "2026-08-13T00:00:00Z");
        Ok(())
    }

    /// **Regression (v0.2.9 review).** Once a slow walk can return a PARTIAL
    /// count, a plain upsert lets it overwrite a complete, larger one — moving
    /// the published "at least N" DOWN because a relay was slow, not because
    /// adoption fell. A truncated observation may only ever raise the floor.
    #[tokio::test]
    async fn a_truncated_observation_never_lowers_a_stored_count() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let mut stat = NetworkStat {
            key: ADOPTION_STAT_KEY.to_string(),
            source: "https://relay1.us-west.bsky.network".to_string(),
            value: 2000,
            truncated: false,
            observed_at: "2026-08-13T00:00:00Z".to_string(),
        };
        record_network_stat(&pool, &stat).await?;

        // A budget-truncated walk that only got one page in.
        stat.value = 500;
        stat.truncated = true;
        stat.observed_at = "2026-08-14T00:00:00Z".to_string();
        record_network_stat(&pool, &stat).await?;

        let kept = latest_network_stat(&pool, ADOPTION_STAT_KEY)
            .await?
            .expect("a stat");
        assert_eq!(kept.value, 2000, "a partial walk must not lower the count");
        assert!(!kept.truncated, "and must not mark the kept row truncated");
        assert_eq!(kept.observed_at, "2026-08-13T00:00:00Z");

        // A truncated observation that RAISES the floor is still accepted...
        stat.value = 3000;
        record_network_stat(&pool, &stat).await?;
        assert_eq!(
            latest_network_stat(&pool, ADOPTION_STAT_KEY)
                .await?
                .expect("a stat")
                .value,
            3000
        );

        // ...and a COMPLETE observation wins even when it is smaller, because
        // repos genuinely can go away and a full walk is authoritative.
        stat.value = 42;
        stat.truncated = false;
        record_network_stat(&pool, &stat).await?;
        assert_eq!(
            latest_network_stat(&pool, ADOPTION_STAT_KEY)
                .await?
                .expect("a stat")
                .value,
            42,
            "a complete walk is authoritative even when it shrinks"
        );

        // An EQUAL-valued truncated observation must not downgrade the row
        // either: it proves nothing the stored complete count did not already
        // prove, but flipping `truncated` would silently degrade /about from
        // "42" to "at least 42" with no change in actual adoption. The strict
        // `<` in the guard let exactly this through — the equal case is the one
        // the two assertions above cannot reach, because both move the value.
        stat.truncated = true;
        stat.observed_at = "2026-08-15T00:00:00Z".to_string();
        record_network_stat(&pool, &stat).await?;
        let kept = latest_network_stat(&pool, ADOPTION_STAT_KEY)
            .await?
            .expect("a stat");
        assert_eq!(kept.value, 42);
        assert!(
            !kept.truncated,
            "an equal truncated observation must not mark the kept row truncated"
        );
        assert_eq!(
            kept.observed_at, "2026-08-14T00:00:00Z",
            "the rejected observation must not have rewritten the row at all"
        );
        Ok(())
    }

    /// Relays disagree by design (non-archival indexes); the max is surfaced.
    #[tokio::test]
    async fn latest_network_stat_picks_the_max_across_sources() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        for (source, value, truncated) in [
            ("https://relay1.us-west.bsky.network", 2i64, false),
            ("https://relay1.us-east.bsky.network", 40i64, true),
        ] {
            record_network_stat(
                &pool,
                &NetworkStat {
                    key: ADOPTION_STAT_KEY.to_string(),
                    source: source.to_string(),
                    value,
                    truncated,
                    observed_at: "2026-08-13T00:00:00Z".to_string(),
                },
            )
            .await?;
        }
        let latest = latest_network_stat(&pool, ADOPTION_STAT_KEY)
            .await?
            .expect("a stat");
        assert_eq!(latest.value, 40);
        assert_eq!(latest.source, "https://relay1.us-east.bsky.network");
        // `truncated` round-trips as a bool.
        assert!(latest.truncated);
        Ok(())
    }

    #[tokio::test]
    async fn latest_network_stat_is_none_on_an_empty_table() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        assert!(latest_network_stat(&pool, ADOPTION_STAT_KEY)
            .await?
            .is_none());
        Ok(())
    }

    /// **The lookup is keyed.** Every existing network-stat test writes only
    /// `ADOPTION_STAT_KEY`, so the `WHERE key = ?1` never discriminated; with
    /// it widened to `OR 1=1` the suite stayed green. The public `/stats`
    /// page asks for the adoption count, and unkeyed it would render the
    /// largest value of ANY stat as the network size.
    #[tokio::test]
    async fn latest_network_stat_ignores_other_keys() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        for (key, source, value) in [
            (ADOPTION_STAT_KEY, "https://relay1.example", 40),
            ("some.other.metric", "https://relay1.example", 9_999),
        ] {
            record_network_stat(
                &pool,
                &NetworkStat {
                    key: key.to_string(),
                    source: source.to_string(),
                    value,
                    truncated: false,
                    observed_at: now_rfc3339(),
                },
            )
            .await?;
        }
        let latest = latest_network_stat(&pool, ADOPTION_STAT_KEY)
            .await?
            .expect("the adoption stat was recorded");
        assert_eq!(
            latest.value, 40,
            "another key's value was returned as the adoption count"
        );
        Ok(())
    }

    // ── poll health (the public stats page) ─────────────────────────────────

    /// Seed a feed row **through the real writer**, so its `kind` is whatever
    /// production would store.
    ///
    /// This used to be a raw `INSERT`, which took the `kind` column's
    /// `DEFAULT 'rss'`. That is correct for an http(s) URL and silently wrong
    /// for an `at://` one — the helper claimed to seed a row the poller skips
    /// while seeding one it selects.
    async fn feed_polled(
        pool: &SqlitePool,
        url: &str,
        last_polled: Option<&str>,
        next_poll: Option<&str>,
    ) {
        upsert_feed(
            pool,
            &NewFeed {
                url: url.to_string().into(),
                last_polled: last_polled.map(str::to_string),
                next_poll: next_poll.map(str::to_string),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    }

    /// The numbers on the public page must describe the poller's actual state.
    #[tokio::test]
    async fn poll_health_counts_tracked_recent_and_overdue() -> anyhow::Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let now = "2026-01-01T12:00:00Z";
        let hour_ago = "2026-01-01T11:00:00Z";

        // Polled 10 minutes ago, due in 50 minutes: healthy.
        feed_polled(
            &pool,
            "https://a.example/f",
            Some("2026-01-01T11:50:00Z"),
            Some("2026-01-01T12:50:00Z"),
        )
        .await;
        // Polled 3 hours ago and overdue: the backlog case.
        feed_polled(
            &pool,
            "https://b.example/f",
            Some("2026-01-01T09:00:00Z"),
            Some("2026-01-01T10:00:00Z"),
        )
        .await;
        // Never polled: counts as overdue (next_poll IS NULL), and must not
        // corrupt the "oldest poll" figure with a NULL.
        feed_polled(&pool, "https://c.example/f", None, None).await;

        let h = poll_health(&pool, now, hour_ago).await?;
        assert_eq!(h.feeds_tracked, 3);
        assert_eq!(
            h.polled_last_hour, 1,
            "only the 11:50 poll is within the hour"
        );
        assert_eq!(h.overdue, 2, "the stale feed and the never-polled one");
        assert_eq!(
            h.last_poll_secs_ago,
            Some(600),
            "most recent poll was 10 minutes ago"
        );
        // **A never-polled feed IS the worst staleness.**
        //
        // This originally asserted `Some(10_800)` — the oldest FINITE age — and
        // in doing so pinned a defect: `MIN` skips NULLs, so the page reported
        // "3h ago" while a quarter of the feeds had never been fetched at all.
        // The figure read healthiest in the most degraded state, which is the
        // opposite of what a health page is for.
        assert_eq!(
            h.oldest_poll_secs_ago, None,
            "a never-polled feed must outrank any finite age"
        );
        assert_eq!(h.never_polled, 1);

        // With every feed polled, the finite worst case is reported again.
        sqlx::query("UPDATE feeds SET last_polled = ?1 WHERE last_polled IS NULL")
            .bind("2026-01-01T09:00:00Z")
            .execute(&pool)
            .await?;
        let h = poll_health(&pool, now, hour_ago).await?;
        assert_eq!(h.never_polled, 0);
        assert_eq!(h.oldest_poll_secs_ago, Some(10_800));
        Ok(())
    }

    /// **`/stats` measures the poller, so it counts only what the poller sees.**
    ///
    /// `due_feeds` skips `at://` rows; nothing ever advances their `next_poll`
    /// or sets `last_polled`. Counted, they read as overdue and never-polled
    /// forever, and force "oldest poll" to `never` — the same "unsupported
    /// shown as broken" the exclusion exists to end, moved to different rows on
    /// a public page. The same predicate decides both queries so they cannot
    /// drift.
    #[tokio::test]
    async fn poll_health_ignores_unpollable_at_uri_rows() -> anyhow::Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let now = "2026-01-01T12:00:00Z";
        let hour_ago = "2026-01-01T11:00:00Z";
        feed_polled(
            &pool,
            "https://a.example/f",
            Some("2026-01-01T11:50:00Z"),
            Some("2026-01-01T12:50:00Z"),
        )
        .await;
        // Never polled, never due: the shape every at:// row has.
        feed_polled(
            &pool,
            "at://did:plc:ohutz6x5acjmpuulp3x7wxxc/app.bsky.feed.post/3lab",
            None,
            None,
        )
        .await;

        let h = poll_health(&pool, now, hour_ago).await?;
        assert_eq!(
            h.feeds_tracked, 1,
            "an unpollable row was counted as tracked"
        );
        assert_eq!(h.overdue, 0, "an unpollable row was counted as overdue");
        assert_eq!(
            h.never_polled, 0,
            "an unpollable row was counted as never polled"
        );
        assert_eq!(
            h.oldest_poll_secs_ago,
            Some(600),
            "an unpollable row forced the oldest poll to `never`"
        );
        assert_eq!(h.polled_last_hour, 1);
        Ok(())
    }

    /// **The admin's failing-feeds list is the poller's too.** `failing_feeds`
    /// feeds `/admin/metrics`; it was not given the exclusion both `/stats`
    /// queries got. An `at://` row that carries errors — from a rollback to a
    /// build that polled them, say — would then sit at the top of the one page
    /// an operator uses to diagnose "unsupported shown as broken", with no
    /// poll ever coming to clear it and the one-shot migration already spent.
    #[tokio::test]
    async fn failing_feeds_ignores_unpollable_at_uri_rows() -> anyhow::Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        for url in [
            "https://broken.example/feed.xml",
            "at://did:plc:ohutz6x5acjmpuulp3x7wxxc/app.bsky.feed.post/3lab",
        ] {
            upsert_feed(
                &pool,
                &NewFeed {
                    url: url.to_string().into(),
                    ..Default::default()
                },
            )
            .await?;
            bump_feed_errors(&pool, url, crate::feed::FailureKind::Fetch, "down").await?;
        }
        let failing = failing_feeds(&pool, 10).await?;
        let urls: Vec<&str> = failing.iter().map(|f| f.url.as_str()).collect();
        assert_eq!(
            urls,
            vec!["https://broken.example/feed.xml"],
            "an unpollable row was listed as a failing feed"
        );
        Ok(())
    }

    /// **The clearing is idempotent by predicate, not by stamp.** It touches
    /// only rows that have never been polled successfully: `bump_feed_errors`
    /// never sets `last_polled`, both success paths do. So a row a wired
    /// reader has fetched once keeps its later failures across restarts, and
    /// a row that only ever failed under our own refusal is cleared at every
    /// boot — including after a rollback to a build that polled it. No
    /// version stamp, nothing for a test to rewind.
    #[tokio::test]
    async fn the_at_uri_error_clearing_spares_a_row_that_has_been_polled() -> anyhow::Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let polled = "at://did:plc:ohutz6x5acjmpuulp3x7wxxc/app.bsky.feed.post/polled";
        let never = "at://did:plc:ohutz6x5acjmpuulp3x7wxxc/app.bsky.feed.post/never";
        for url in [polled, never] {
            upsert_feed(
                &pool,
                &NewFeed {
                    url: url.to_string().into(),
                    ..Default::default()
                },
            )
            .await?;
            bump_feed_errors(&pool, url, crate::feed::FailureKind::Fetch, "down").await?;
        }
        // A wired reader fetched this one once, then it started failing.
        sqlx::query("UPDATE feeds SET last_polled = '2026-01-01T00:00:00Z' WHERE url = ?1")
            .bind(polled)
            .execute(&pool)
            .await?;

        for boot in 1..=2 {
            apply_migrations(&pool).await?;
            let mut errors = std::collections::HashMap::new();
            for url in [polled, never] {
                let n: i64 =
                    sqlx::query_scalar("SELECT consecutive_errors FROM feeds WHERE url = ?1")
                        .bind(url)
                        .fetch_one(&pool)
                        .await?;
                errors.insert(url, n);
            }
            assert_eq!(
                errors[polled], 1,
                "boot {boot} wiped a polled row's failure"
            );
            assert_eq!(
                errors[never], 0,
                "boot {boot} left a never-polled row failing"
            );
        }
        Ok(())
    }

    /// **The SQL kind list and the Rust one are the same list.** A literal in
    /// SQL and a slice in Rust is the drift the column exists to end; wiring
    /// the standard.site reader changes both, and this is what makes
    /// forgetting one a failure rather than a silently dormant feature.
    #[test]
    fn the_sql_kind_list_matches_the_rust_one() {
        let expected = crate::feed::FeedKind::POLLABLE
            .iter()
            .map(|k| format!("'{}'", k.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        assert_eq!(POLLABLE_KINDS_SQL, expected);
    }

    /// **A feed's kind is recorded at insert, not re-derived from its URL.**
    ///
    /// "Can the poller fetch this?" was a substring predicate spliced into
    /// four statements, and a review found a fifth reader that had drifted
    /// from it. A column the writers set cannot drift: the Rust side decides
    /// once, SQL reads a value.
    #[tokio::test]
    async fn a_feed_row_records_its_kind_at_insert() -> anyhow::Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        for (url, want) in [
            ("https://real.example/feed.xml", crate::feed::FeedKind::Rss),
            ("http://real.example/feed.xml", crate::feed::FeedKind::Rss),
            (
                "at://did:plc:ohutz6x5acjmpuulp3x7wxxc/site.standard.publication/3lab",
                crate::feed::FeedKind::Publication,
            ),
        ] {
            upsert_feed(
                &pool,
                &NewFeed {
                    url: url.to_string().into(),
                    ..Default::default()
                },
            )
            .await?;
            let got: String = sqlx::query_scalar("SELECT kind FROM feeds WHERE url = ?1")
                .bind(url)
                .fetch_one(&pool)
                .await?;
            assert_eq!(got, want.as_str(), "wrong kind recorded for {url}");
        }
        Ok(())
    }

    /// **A row written before the column existed is back-filled from its URL.**
    /// That back-fill is the LAST use of the string predicate; every reader
    /// keys on `kind` afterwards.
    #[tokio::test]
    async fn the_migration_backfills_kind_from_the_url() -> anyhow::Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        // A table that predates the column, with both shapes in it.
        sqlx::query("DROP TABLE feeds").execute(&pool).await?;
        sqlx::query(
            "CREATE TABLE feeds (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 url TEXT NOT NULL UNIQUE,
                 title TEXT, site_url TEXT, etag TEXT, last_modified TEXT,
                 last_polled TEXT, next_poll TEXT,
                 consecutive_errors INTEGER NOT NULL DEFAULT 0,
                 last_error_kind TEXT, last_error TEXT
             )",
        )
        .execute(&pool)
        .await?;
        for url in [
            "https://real.example/feed.xml",
            "at://did:plc:ohutz6x5acjmpuulp3x7wxxc/site.standard.publication/3lab",
            "At://did:plc:ohutz6x5acjmpuulp3x7wxxc/site.standard.publication/3lac",
        ] {
            sqlx::query("INSERT INTO feeds (url) VALUES (?1)")
                .bind(url)
                .execute(&pool)
                .await?;
        }

        apply_migrations(&pool).await?;

        let kinds: Vec<(String, String)> =
            sqlx::query_as("SELECT url, kind FROM feeds ORDER BY url")
                .fetch_all(&pool)
                .await?;
        let by_url: std::collections::HashMap<_, _> = kinds.into_iter().collect();
        assert_eq!(by_url["https://real.example/feed.xml"], "rss");
        assert_eq!(
            by_url["at://did:plc:ohutz6x5acjmpuulp3x7wxxc/site.standard.publication/3lab"],
            "publication"
        );
        // Recognised as an at-URI (not `rss`), like every other guard does —
        // and, since 0.4.0 polls publications, classed `unsupported`: storage
        // refuses this spelling (#183), so polling it would fail every tick.
        assert_eq!(
            by_url["At://did:plc:ohutz6x5acjmpuulp3x7wxxc/site.standard.publication/3lac"],
            "unsupported",
            "the back-fill must recognise a non-canonical spelling, and not poll it"
        );
        Ok(())
    }

    /// **`feeds.kind` is derived from the URL, so it has to be re-derivable.**
    ///
    /// The back-fill translated one direction only — a row the Rust side would
    /// call `rss` was never touched — which is correct for a one-time migration
    /// and wrong for a column that has to survive the rule changing. A kind that
    /// disagrees with its own URL is currently permanent: nothing re-reads it.
    #[tokio::test]
    async fn the_back_fill_corrects_a_kind_that_disagrees_with_the_url() -> anyhow::Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let at = "at://did:plc:ohutz6x5acjmpuulp3x7wxxc/site.standard.publication/3lab";
        for (url, wrong) in [
            ("https://real.example/feed.xml", "publication"),
            (at, "rss"),
        ] {
            sqlx::query("INSERT INTO feeds (url, kind) VALUES (?1, ?2)")
                .bind(url)
                .bind(wrong)
                .execute(&pool)
                .await?;
        }

        apply_migrations(&pool).await?;

        let by_url: std::collections::HashMap<String, String> =
            sqlx::query_as("SELECT url, kind FROM feeds")
                .fetch_all(&pool)
                .await?
                .into_iter()
                .collect();
        assert_eq!(
            by_url["https://real.example/feed.xml"], "rss",
            "an http feed marked as a publication stayed one, and nothing polls it"
        );
        assert_eq!(by_url[at], "publication", "the at:// direction regressed");
        Ok(())
    }

    /// **Taking a row out of the poller orphans its poll state, so clear it.**
    ///
    /// `last_polled` is set here on purpose: the migration's other cleanup step
    /// only clears rows we never polled, so a row that HAS been polled proves
    /// this reset is the one doing the work. An error count left on a row the
    /// scheduler will never select again is hidden from `/stats`, which filters
    /// on kind — and if a later rule change readmits the row, it resumes at a
    /// backoff earned under a classification that no longer applies.
    #[tokio::test]
    async fn a_row_taken_out_of_the_poller_loses_the_poll_state_it_cannot_use() -> anyhow::Result<()>
    {
        let pool = init_url("sqlite::memory:").await?;
        let at = "at://did:plc:ohutz6x5acjmpuulp3x7wxxc/app.bsky.feed.post/3lab";
        sqlx::query(
            "INSERT INTO feeds (url, kind, consecutive_errors, last_error_kind, last_error, \
             next_poll, last_polled) \
             VALUES (?1, 'rss', 7, 'fetch', 'connection refused', ?2, ?3)",
        )
        .bind(at)
        .bind("2026-09-10T00:00:00Z")
        .bind("2026-09-01T00:00:00Z")
        .execute(&pool)
        .await?;

        apply_migrations(&pool).await?;

        let (kind, errors, error_kind, error, next_poll): (
            String,
            i64,
            Option<String>,
            Option<String>,
            Option<String>,
        ) = sqlx::query_as(
            "SELECT kind, consecutive_errors, last_error_kind, last_error, next_poll \
             FROM feeds WHERE url = ?1",
        )
        .bind(at)
        .fetch_one(&pool)
        .await?;
        assert_eq!(kind, "unsupported", "the row was not reclassified at all");
        assert_eq!(
            (errors, error_kind, error, next_poll),
            (0, None, None, None),
            "a row the scheduler will never select again kept its backoff and failure history"
        );
        Ok(())
    }

    /// **A row we cannot read must not stop the process from starting.**
    ///
    /// This runs on the boot path. Refusing to start is a strictly worse
    /// outcome than declining to have an opinion about one row, and it is a
    /// failure mode the SQL predicate this replaced did not have: it evaluated
    /// a non-text `url` happily and returned false.
    #[tokio::test]
    async fn an_unreadable_feeds_row_does_not_stop_the_boot() -> anyhow::Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        sqlx::query("INSERT INTO feeds (url, kind) VALUES (X'ff41', 'rss')")
            .execute(&pool)
            .await?;
        sqlx::query("INSERT INTO feeds (url, kind) VALUES (?1, 'publication')")
            .bind("https://real.example/feed.xml")
            .execute(&pool)
            .await?;

        apply_migrations(&pool).await?;

        let corrected: String = sqlx::query_scalar("SELECT kind FROM feeds WHERE url = ?1")
            .bind("https://real.example/feed.xml")
            .fetch_one(&pool)
            .await?;
        assert_eq!(
            corrected, "rss",
            "one unreadable row aborted the pass before the readable ones were corrected"
        );
        let untouched: String =
            sqlx::query_scalar("SELECT kind FROM feeds WHERE typeof(url) = 'blob'")
                .fetch_one(&pool)
                .await?;
        assert_eq!(
            untouched, "rss",
            "a row we declined to classify was classified anyway"
        );
        Ok(())
    }

    /// Re-subscribing must re-derive the kind, not preserve whatever is there.
    ///
    /// `upsert_feed` binds `FeedKind::of` on the way in, but its conflict clause
    /// never carried `kind`, so the value a row was first written with is the
    /// value it keeps. Harmless while the rule is fixed; the rule is about to
    /// change.
    #[tokio::test]
    async fn a_re_upsert_re_derives_the_kind() -> anyhow::Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let url = "https://real.example/feed.xml";
        let feed = NewFeed {
            url: url.to_string().into(),
            ..Default::default()
        };
        upsert_feed(&pool, &feed).await?;
        sqlx::query("UPDATE feeds SET kind = 'publication' WHERE url = ?1")
            .bind(url)
            .execute(&pool)
            .await?;

        upsert_feed(&pool, &feed).await?;

        let kind: String = sqlx::query_scalar("SELECT kind FROM feeds WHERE url = ?1")
            .bind(url)
            .fetch_one(&pool)
            .await?;
        assert_eq!(
            kind, "rss",
            "a second subscription to the same URL kept the stale classification"
        );
        Ok(())
    }

    /// **The readers key on `kind`, not on the URL.** A row whose kind says
    /// publication is unpollable even if its URL looks ordinary — which is
    /// what makes the column, rather than the string, the source of truth.
    #[tokio::test]
    async fn the_poller_and_the_pages_key_on_kind() -> anyhow::Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        upsert_feed(
            &pool,
            &NewFeed {
                url: "https://looks-ordinary.example/feed.xml".to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        // Force the kind independently of the URL: only the column should matter.
        // `unsupported` because it is the kind no poller reads (publications
        // are pollable since 0.4.0).
        sqlx::query("UPDATE feeds SET kind = 'unsupported' WHERE url LIKE 'https://looks%'")
            .execute(&pool)
            .await?;

        let due = due_feeds(&pool, "2026-01-01T12:00:00Z", 10).await?;
        assert!(due.is_empty(), "due_feeds read the URL, not the kind");
        assert_eq!(
            unpollable_feeds(&pool).await?,
            1,
            "unpollable_feeds read the URL"
        );

        let h = poll_health(&pool, "2026-01-01T12:00:00Z", "2026-01-01T11:00:00Z").await?;
        assert_eq!(h.feeds_tracked, 0, "poll_health read the URL, not the kind");
        Ok(())
    }

    /// **SQL and Rust agree on what an at-URI is — case-insensitively.**
    ///
    /// This test used to pin the opposite, and pinned a bug. It asserted that a
    /// mixed-case `At://` row IS handed to the poller, reasoning that the Rust
    /// guards use a case-sensitive `strip_prefix` so "every other check treats
    /// it as a plain URL". They do not: URL schemes are case-insensitive, so
    /// `Url::parse` folds `At://` to scheme `at`, which `net::check_scheme`
    /// refuses — and the DID form does not parse at all. Such a row can only
    /// fail, every tick, forever, and be published in the `fetch` bucket as an
    /// unreachable publisher. That is the exact conflation the exclusion exists
    /// to end.
    ///
    /// Recognition is case-insensitive on both sides now. Storing one is still
    /// refused: `feeds.url` is UNIQUE, so two spellings of one publication are
    /// two rows — the same rule the canonical-handle check applies.
    #[tokio::test]
    async fn a_mixed_case_at_uri_is_unpollable_on_both_sides() -> anyhow::Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let odd = "At://did:plc:ohutz6x5acjmpuulp3x7wxxc/site.standard.publication/3lab";
        assert!(
            !crate::feed::is_storable_feed_url(odd, true),
            "a non-canonical spelling must not be storable"
        );
        upsert_feed(
            &pool,
            &NewFeed {
                url: odd.to_string().into(),
                ..Default::default()
            },
        )
        .await?;
        let due = due_feeds(&pool, "2026-01-01T12:00:00Z", 10).await?;
        assert!(
            due.is_empty(),
            "a row nothing can fetch was handed to the poller: {:?}",
            due.iter().map(|f| &f.url).collect::<Vec<_>>()
        );

        // And the boot-time clearing reaches it, so a legacy row that already
        // accrued errors stops counting as a broken publisher.
        bump_feed_errors(&pool, odd, crate::feed::FailureKind::Fetch, "refused").await?;
        apply_migrations(&pool).await?;
        let n: i64 = sqlx::query_scalar("SELECT consecutive_errors FROM feeds WHERE url = ?1")
            .bind(odd)
            .fetch_one(&pool)
            .await?;
        assert_eq!(n, 0, "the clearing skipped a mixed-case at-URI row");
        Ok(())
    }

    /// **The global feeds ceiling counts every row, including unpollable ones
    /// — deliberately, and visibly.**
    ///
    /// `count_feeds` is a fifth reader of "is this an at-URI" that does NOT use
    /// the unpollable kinds, and that is the right call: the ceiling bounds
    /// STORAGE on a small box, and an unpollable row occupies a row. What was
    /// wrong is that the capacity it consumed appeared on no surface — `/stats`
    /// measures the poller and excludes them, so an operator could be at the
    /// cap while every page said otherwise. `unpollable_feeds` is what
    /// `/admin/metrics` renders to close that gap.
    #[tokio::test]
    async fn the_ceiling_counts_unpollable_rows_and_they_are_countable() -> anyhow::Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        for url in [
            "https://real.example/feed.xml",
            "at://did:plc:ohutz6x5acjmpuulp3x7wxxc/app.bsky.feed.post/3lab",
            "At://did:plc:ohutz6x5acjmpuulp3x7wxxc/site.standard.publication/3lac",
        ] {
            upsert_feed(
                &pool,
                &NewFeed {
                    url: url.to_string().into(),
                    ..Default::default()
                },
            )
            .await?;
        }
        assert_eq!(
            count_feeds(&pool).await?,
            3,
            "the ceiling must bound storage, so every row counts"
        );
        assert_eq!(
            unpollable_feeds(&pool).await?,
            2,
            "both at-URI spellings are unpollable and must be countable"
        );
        Ok(())
    }

    /// A fresh instance has no polls yet. The page must say so rather than
    /// rendering a zero that reads as "polled just now".
    #[tokio::test]
    async fn poll_health_on_an_empty_instance_reports_no_polls() -> anyhow::Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let h = poll_health(&pool, "2026-01-01T12:00:00Z", "2026-01-01T11:00:00Z").await?;
        assert_eq!(h.feeds_tracked, 0);
        assert_eq!(h.last_poll_secs_ago, None);
        assert_eq!(h.oldest_poll_secs_ago, None);
        Ok(())
    }

    /// A poll timestamped in the future — clock skew, or a restored backup —
    /// reads as "just now", never as a negative age.
    #[tokio::test]
    async fn a_future_poll_timestamp_does_not_go_negative() -> anyhow::Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        feed_polled(
            &pool,
            "https://a.example/f",
            Some("2026-01-01T13:00:00Z"),
            None,
        )
        .await;
        let h = poll_health(&pool, "2026-01-01T12:00:00Z", "2026-01-01T11:00:00Z").await?;
        assert_eq!(h.last_poll_secs_ago, Some(0));
        Ok(())
    }

    // ── retention is a CACHE policy, not a data-retention policy ────────────

    async fn aged_entry(pool: &SqlitePool, url: &str, days_old: i64) -> i64 {
        let when = (crate::time::now() - crate::time::days(days_old)).rfc3339_secs();
        sqlx::query("INSERT INTO feeds (url) VALUES (?1) ON CONFLICT(url) DO NOTHING")
            .bind("https://f.example/feed")
            .execute(pool)
            .await
            .unwrap();
        let feed_id: i64 = sqlx::query_scalar("SELECT id FROM feeds WHERE url = ?1")
            .bind("https://f.example/feed")
            .fetch_one(pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO entries (feed_id, guid, url, title, published, fetched_at) VALUES (?1,?2,?3,'t',?4,?4)")
            .bind(feed_id).bind(url).bind(url).bind(&when)
            .execute(pool).await.unwrap();
        sqlx::query_scalar("SELECT id FROM entries WHERE guid = ?1")
            .bind(url)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn mark(pool: &SqlitePool, entry_id: i64, read: i64, starred: i64) {
        sqlx::query("INSERT INTO entry_state (did, entry_id, read, starred, updated_at) VALUES ('did:plc:x',?1,?2,?3,'2026-01-01T00:00:00Z')")
            .bind(entry_id).bind(read).bind(starred)
            .execute(pool).await.unwrap();
    }

    /// **A STARRED article is never evicted, however old.**
    ///
    /// The starred view joins `entries`, and `entry_state` cascades on delete,
    /// so pruning a starred entry removed it from the starred list entirely —
    /// and the content is not recoverable, because a feed serves only its last
    /// few dozen items. The PDS keeps the saved RECORD; it has never held the
    /// article.
    #[tokio::test]
    async fn retention_keeps_starred_and_unread_entries() -> anyhow::Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let old_read = aged_entry(&pool, "old-read", 30).await;
        let old_starred = aged_entry(&pool, "old-starred", 30).await;
        let old_unread = aged_entry(&pool, "old-unread", 30).await;
        let recent_read = aged_entry(&pool, "recent-read", 1).await;
        mark(&pool, old_read, 1, 0).await;
        mark(&pool, old_starred, 1, 1).await; // read AND starred
        mark(&pool, old_unread, 0, 0).await;
        mark(&pool, recent_read, 1, 0).await;

        let deleted = prune_old_entries(&pool, 14, 3650, 0).await?;
        assert_eq!(deleted, 1, "only the old, read, unstarred entry should go");

        let left: Vec<String> = sqlx::query_scalar("SELECT guid FROM entries ORDER BY guid")
            .fetch_all(&pool)
            .await?;
        assert_eq!(left, vec!["old-starred", "old-unread", "recent-read"]);
        Ok(())
    }

    /// An entry nobody has interacted with at all — no `entry_state` row — is
    /// still evicted once it ages out. Otherwise the cache never shrinks, since
    /// most entries are never opened.
    #[tokio::test]
    async fn retention_evicts_entries_with_no_reader_state() -> anyhow::Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        aged_entry(&pool, "untouched-old", 30).await;
        aged_entry(&pool, "untouched-new", 1).await;
        assert_eq!(prune_old_entries(&pool, 14, 3650, 0).await?, 1);
        Ok(())
    }

    /// **A recently-polled feed is NOT made due again.**
    ///
    /// `due_feeds` treats NULL as due immediately, so an unbounded nudge from a
    /// page handler turned every reload of the starred view into another poll of
    /// those feeds — outbound amplification against third-party origins, and one
    /// reader monopolising a poll budget that is shared and already the binding
    /// constraint on user count.
    #[tokio::test]
    async fn a_recently_polled_feed_is_not_nudged_again() -> anyhow::Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let recent = "2026-01-01T11:59:00Z";
        let stale_before = "2026-01-01T11:00:00Z"; // one hour before "now"

        sqlx::query("INSERT INTO feeds (url, last_polled, next_poll) VALUES (?1, ?2, ?3)")
            .bind("https://fresh.example/f")
            .bind(recent)
            .bind("2026-01-01T12:59:00Z")
            .execute(&pool)
            .await?;
        // Polled long ago: this one SHOULD be nudged.
        sqlx::query("INSERT INTO feeds (url, last_polled, next_poll) VALUES (?1, ?2, ?3)")
            .bind("https://stale.example/f")
            .bind("2026-01-01T06:00:00Z")
            .bind("2026-01-01T07:00:00Z")
            .execute(&pool)
            .await?;

        mark_feed_due(&pool, "https://fresh.example/f", stale_before).await?;
        mark_feed_due(&pool, "https://stale.example/f", stale_before).await?;

        let fresh: Option<String> =
            sqlx::query_scalar("SELECT next_poll FROM feeds WHERE url = 'https://fresh.example/f'")
                .fetch_one(&pool)
                .await?;
        let stale: Option<String> =
            sqlx::query_scalar("SELECT next_poll FROM feeds WHERE url = 'https://stale.example/f'")
                .fetch_one(&pool)
                .await?;

        assert!(
            fresh.is_some(),
            "a feed polled a minute ago was made due again — a reload loop is an \
             amplification vector"
        );
        assert!(stale.is_none(), "a long-unpolled feed should be nudged");
        Ok(())
    }

    /// A feed that has never been polled is always nudgeable — there is no
    /// recent fetch to argue it would be wasted.
    #[tokio::test]
    async fn a_never_polled_feed_is_nudged() -> anyhow::Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        sqlx::query("INSERT INTO feeds (url, last_polled, next_poll) VALUES (?1, NULL, ?2)")
            .bind("https://new.example/f")
            .bind("2026-01-01T12:59:00Z")
            .execute(&pool)
            .await?;
        mark_feed_due(&pool, "https://new.example/f", "2026-01-01T11:00:00Z").await?;
        let next: Option<String> =
            sqlx::query_scalar("SELECT next_poll FROM feeds WHERE url = 'https://new.example/f'")
                .fetch_one(&pool)
                .await?;
        assert!(next.is_none());
        Ok(())
    }

    /// **The hard ceiling is the bound that sparing would otherwise remove.**
    ///
    /// "Mark unread" is a one-click control and `entries` is shared across every
    /// reader, so an unbounded `read = 0` exception lets one person pin rows
    /// permanently — and since the poller stops entirely above
    /// `db_size_watermark_bytes` with this DELETE as its only release valve,
    /// those pins could stop polling for everyone.
    #[tokio::test]
    async fn the_hard_ceiling_evicts_even_starred_and_unread() -> anyhow::Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let ancient_starred = aged_entry(&pool, "ancient-starred", 400).await;
        let ancient_unread = aged_entry(&pool, "ancient-unread", 400).await;
        let recent_starred = aged_entry(&pool, "recent-starred", 30).await;
        mark(&pool, ancient_starred, 1, 1).await;
        mark(&pool, ancient_unread, 0, 0).await;
        mark(&pool, recent_starred, 1, 1).await;

        // 14-day soft window, 180-day hard ceiling.
        prune_old_entries(&pool, 14, 180, 0).await?;

        let left: Vec<String> = sqlx::query_scalar("SELECT guid FROM entries ORDER BY guid")
            .fetch_all(&pool)
            .await?;
        assert_eq!(
            left,
            vec!["recent-starred"],
            "past the ceiling nothing is pinned — otherwise one reader can stall the poller \
             for every reader"
        );
        Ok(())
    }

    /// The per-feed trim spares starred entries too. It was fixed in the
    /// retention sweep and NOT here, which left the documented guarantee false —
    /// and this path runs on every poll of every feed rather than daily.
    #[tokio::test]
    async fn the_per_feed_trim_spares_starred_entries() -> anyhow::Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        let old_starred = aged_entry(&pool, "old-starred", 5).await;
        mark(&pool, old_starred, 1, 1).await;
        for i in 0..5 {
            aged_entry(&pool, &format!("filler-{i}"), 1).await;
        }
        let feed_id: i64 = sqlx::query_scalar("SELECT id FROM feeds LIMIT 1")
            .fetch_one(&pool)
            .await?;

        // Trim hard enough that the older starred entry would be cut. The trim
        // runs inside `insert_entries`, so drive it the way production does.
        insert_entries(&pool, feed_id, &[], 2).await?;

        let left: Vec<String> =
            sqlx::query_scalar("SELECT guid FROM entries WHERE guid = 'old-starred'")
                .fetch_all(&pool)
                .await?;
        assert_eq!(
            left,
            vec!["old-starred"],
            "the per-feed trim evicted a starred entry"
        );
        Ok(())
    }

    /// **When more entries are starred than the cap, the NEWEST starred ones
    /// are spared.** The sparing subquery orders by date and takes `cap`; the
    /// existing tests seed one starred row (fewer than the cap, so the order
    /// never chooses) or assert only a count. With `DESC` flipped to `ASC` the
    /// suite stayed green — and in production the trim would spare the OLDEST
    /// starred articles and evict the newest, on every poll of every feed.
    #[tokio::test]
    async fn the_trim_spares_the_newest_starred_entries_when_over_cap() -> anyhow::Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        // Five starred entries, one per day, cap of two: only the two newest
        // may survive.
        let mut ids = Vec::new();
        for days_old in 1..=5 {
            let id = aged_entry(&pool, &format!("starred-{days_old}"), days_old).await;
            mark(&pool, id, 1, 1).await;
            ids.push((days_old, id));
        }
        let feed_id: i64 = sqlx::query_scalar("SELECT feed_id FROM entries WHERE id = ?1")
            .bind(ids[0].1)
            .fetch_one(&pool)
            .await?;
        insert_entries(&pool, feed_id, &[], 2).await?;

        let mut survivors: Vec<String> = sqlx::query_scalar("SELECT guid FROM entries")
            .fetch_all(&pool)
            .await?;
        survivors.sort();
        assert_eq!(
            survivors,
            vec!["starred-1".to_string(), "starred-2".to_string()],
            "the trim spared the wrong starred entries"
        );
        Ok(())
    }

    /// **Rescheduling never creates a row (#260).** `set_next_poll` was an
    /// upsert, so a URL with no row got one, unvetted; now it only updates.
    #[tokio::test]
    async fn set_next_poll_updates_and_never_inserts() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        set_next_poll(
            &pool,
            "https://nobody.example/feed.xml",
            std::time::Duration::from_secs(60),
        )
        .await?;
        assert_eq!(count_feeds(&pool).await?, 0, "rescheduling created a row");

        upsert_feed(
            &pool,
            &NewFeed {
                url: "https://some.example/feed.xml".into(),
                ..Default::default()
            },
        )
        .await?;
        set_next_poll(
            &pool,
            "https://some.example/feed.xml",
            std::time::Duration::from_secs(60),
        )
        .await?;
        let row = get_feed_by_url(&pool, "https://some.example/feed.xml")
            .await?
            .expect("row");
        assert!(
            row.next_poll.is_some(),
            "the existing row was not rescheduled"
        );
        assert_eq!(count_feeds(&pool).await?, 1);
        Ok(())
    }

    /// **A poll re-stamps its row by id and never creates one (#260).** The
    /// poll paths used to upsert by URL, which needed a URL a `Feed` cannot
    /// vouch for; `record_poll` writes by id, keeps unset columns, and refuses
    /// a feed that is not there.
    #[tokio::test]
    async fn record_poll_updates_by_id_and_never_inserts() -> Result<()> {
        let pool = init_url("sqlite::memory:").await?;
        assert!(
            record_poll(&pool, 42, &PolledFeed::default())
                .await
                .is_err(),
            "a missing feed was not an error"
        );
        assert_eq!(count_feeds(&pool).await?, 0, "record_poll created a row");

        let id = upsert_feed(
            &pool,
            &NewFeed {
                url: "https://poll.example/feed.xml".into(),
                title: Some("Before".into()),
                etag: Some("\"v1\"".into()),
                ..Default::default()
            },
        )
        .await?;
        record_poll(
            &pool,
            id,
            &PolledFeed {
                title: Some("After".into()),
                last_polled: Some("2026-10-18T00:00:00Z".into()),
                ..Default::default()
            },
        )
        .await?;
        let row = get_feed_by_url(&pool, "https://poll.example/feed.xml")
            .await?
            .expect("row");
        assert_eq!(row.title.as_deref(), Some("After"));
        assert_eq!(
            row.etag.as_deref(),
            Some("\"v1\""),
            "an unset column was cleared"
        );
        assert_eq!(row.last_polled.as_deref(), Some("2026-10-18T00:00:00Z"));
        assert_eq!(count_feeds(&pool).await?, 1);
        Ok(())
    }
}
