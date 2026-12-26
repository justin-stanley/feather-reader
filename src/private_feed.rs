//! How a private feed's URL is kept in the shared cache
//! (`design/SPACES-INTEGRATION.md` §3.5).
//!
//! A private row's `feeds.url` is a stand-in, `private:<url_key>`, so anything
//! that reads `feeds.url` (a query, a log line, a page) sees the stand-in and
//! never the secret. The real URL is kept beside it:
//!
//! * `url_key` is an HMAC-SHA256 of the URL. Two users following the same
//!   private URL share a row through it, and it never matches a public row: a
//!   public row's `url` is an http(s) URL, never a stand-in.
//! * `url_enc` is the URL, AES-256-GCM sealed with `url_key` as AAD, so a
//!   ciphertext copied onto another row doesn't open.
//!
//! **Both keys are derived for this purpose only**, from the configured
//! `FEATHERREADER_OAUTH_ENCRYPTION_KEY`, each under its own label. Without a
//! configured key there are no private rows at all: the dev codec's plaintext
//! passthrough would store the secret in the clear.
//!
//! v1 has no rotation: a new key changes every `url_key`, so rotating needs a
//! re-key job, to be written when rotation is first needed.

use anyhow::{bail, ensure, Context as _, Result};
use ring::{digest, hmac};
use sqlx::SqlitePool;

use crate::oauth::crypto::Aead;

/// What every stand-in `feeds.url` starts with.
pub const STAND_IN_PREFIX: &str = "private:";

/// Labels for the two derived keys. Part of the on-disk contract: changing one
/// orphans every private row.
const ENC_LABEL: &[u8] = b"featherreader-private-feed-url:enc:v1:";
const MAC_LABEL: &[u8] = b"featherreader-private-feed-url:mac:v1:";

/// The hex length of a `url_key` (HMAC-SHA256).
const URL_KEY_HEX_LEN: usize = 64;

/// The two keys a private row is written and read with.
pub struct PrivateUrlKeys {
    aead: Aead,
    mac: hmac::Key,
}

/// A private URL as it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedUrl {
    pub url_key: String,
    /// `private:<url_key>`, the row's `feeds.url`.
    pub stand_in: String,
    pub url_enc: String,
}

impl PrivateUrlKeys {
    /// Derive both keys from the configured encryption key.
    pub fn new(raw_key: &str) -> Result<Self> {
        let base = crate::oauth::crypto::derive_key(raw_key);
        let sub = |label: &[u8]| {
            let mut ctx = digest::Context::new(&digest::SHA256);
            ctx.update(label);
            ctx.update(&base);
            ctx.finish()
        };
        // `Aead::new` takes the raw configured value; 64 hex characters are
        // used as the key itself, so this is the derived key and nothing else.
        let aead = Aead::new(&hex(sub(ENC_LABEL).as_ref()))?;
        let mac = hmac::Key::new(hmac::HMAC_SHA256, sub(MAC_LABEL).as_ref());
        Ok(Self { aead, mac })
    }

    /// The keys, if the instance has an encryption key. `None` means this
    /// instance can neither write nor read a private row.
    pub fn from_config(config: &crate::config::Config) -> Option<Self> {
        config
            .oauth
            .encryption_key
            .as_deref()
            .and_then(|raw| Self::new(raw).ok())
    }

    /// The HMAC of `url`, hex.
    pub fn url_key(&self, url: &str) -> String {
        hex(hmac::sign(&self.mac, url.as_bytes()).as_ref())
    }

    /// Seal `url` for a private row.
    pub fn seal(&self, url: &str) -> SealedUrl {
        let url_key = self.url_key(url);
        SealedUrl {
            stand_in: stand_in(&url_key),
            url_enc: self.aead.encrypt_bound(url, &aad(&url_key)),
            url_key,
        }
    }

    /// Open a private row's URL, and check it is the URL its key names.
    pub fn open(&self, url_key: &str, url_enc: &str) -> Result<String> {
        let url = self
            .aead
            .decrypt_bound(url_enc, &aad(url_key))
            .context("opening a private feed URL")?;
        ensure!(
            hmac::verify(&self.mac, url.as_bytes(), &unhex(url_key)?).is_ok(),
            "a private feed URL doesn't match its key"
        );
        Ok(url)
    }
}

/// The stand-in `feeds.url` for a `url_key`.
pub fn stand_in(url_key: &str) -> String {
    format!("{STAND_IN_PREFIX}{url_key}")
}

/// Whether `url` is a stand-in: the prefix and a full lowercase-hex key.
pub fn is_stand_in(url: &str) -> bool {
    url.strip_prefix(STAND_IN_PREFIX).is_some_and(|k| {
        k.len() == URL_KEY_HEX_LEN && k.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// The AAD binding a ciphertext to its row: length-prefixed, as the OAuth
/// store's AADs are, so no two field lists encode alike.
fn aad(url_key: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for part in ["feeds", "url_enc", url_key] {
        out.extend_from_slice(&(part.len() as u64).to_be_bytes());
        out.extend_from_slice(part.as_bytes());
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>> {
    ensure!(s.len().is_multiple_of(2), "odd-length hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).context("not hex"))
        .collect()
}

/// Insert (or find) the private row for `url`, returning its id.
///
/// **Only among private rows.** The lookup is by stand-in, which no public row
/// can have, so a private subscription never lands on a public row with the
/// same URL, and a public one never lands on this.
///
/// `url` must be an http(s) feed URL that could be stored publicly but for its
/// privacy: an at-URI is never private (a publication is public by
/// definition), and the SSRF and scheme rules are the public ones.
///
/// The stored `kind` is `rss`, decided here from the real URL. Nothing
/// classifies a stand-in.
pub async fn upsert_private_feed(
    pool: &SqlitePool,
    keys: &PrivateUrlKeys,
    url: &str,
) -> Result<i64> {
    if !crate::feed::is_storable_feed_url(url, false)
        || crate::feed::FeedKind::of(url) != crate::feed::FeedKind::Rss
    {
        bail!("not a feed URL that can be stored privately");
    }
    let sealed = keys.seal(url);
    // `DO NOTHING` keeps the first row's ciphertext: the nonce makes each seal
    // different, and the stored one opens as well as a new one would.
    sqlx::query(
        "INSERT INTO feeds (url, private, url_enc, url_key, kind) \
         VALUES (?1, 1, ?2, ?3, 'rss') ON CONFLICT (url) DO NOTHING",
    )
    .bind(&sealed.stand_in)
    .bind(&sealed.url_enc)
    .bind(&sealed.url_key)
    .execute(pool)
    .await
    .context("inserting a private feed row")?;
    sqlx::query_scalar("SELECT id FROM feeds WHERE url = ?1 AND private = 1 AND url_key = ?2")
        .bind(&sealed.stand_in)
        .bind(&sealed.url_key)
        .fetch_optional(pool)
        .await?
        .context("a row holds this stand-in but isn't the private row for it")
}

/// The private row for `url`, if there is one. Only among private rows, as
/// [`upsert_private_feed`] looks.
pub async fn find_private_feed(
    pool: &SqlitePool,
    keys: &PrivateUrlKeys,
    url: &str,
) -> Result<Option<crate::store::Feed>> {
    let url_key = keys.url_key(url);
    sqlx::query_as::<_, crate::store::Feed>(
        "SELECT * FROM feeds WHERE url = ?1 AND private = 1 AND url_key = ?2",
    )
    .bind(stand_in(&url_key))
    .bind(&url_key)
    .fetch_optional(pool)
    .await
    .context("looking up a private feed row")
}

/// The private row for `url`, made if it isn't there: [`upsert_private_feed`]
/// for a sync that runs on every page load. A row already there costs one
/// read, with no seal or write; a row only exists once its URL passed the
/// checks there.
pub async fn private_feed_row(
    pool: &SqlitePool,
    keys: &PrivateUrlKeys,
    url: &str,
) -> Result<crate::store::Feed> {
    if let Some(feed) = find_private_feed(pool, keys, url).await? {
        return Ok(feed);
    }
    let id = upsert_private_feed(pool, keys, url).await?;
    sqlx::query_as::<_, crate::store::Feed>("SELECT * FROM feeds WHERE id = ?1")
        .bind(id)
        .fetch_one(pool)
        .await
        .context("reading a private feed row back")
}

/// What a private write needs (§3.4): the flag on, the keys configured, and a
/// grant that covers subscriptions. Without it a private feed is refused as it
/// always was, and a private feed's read state and stars stay local.
pub struct PrivateWrites {
    pub grant: crate::oauth::scope::SpaceGrant,
    pub keys: PrivateUrlKeys,
    pub space: crate::oauth::space::SpaceRef,
}

impl PrivateWrites {
    /// `did`'s, or `None` if any part is missing.
    pub async fn of(state: &crate::AppState, did: &str) -> Option<Self> {
        let runtime = state
            .oauth
            .as_deref()
            .filter(|_| state.config.private_feeds)?;
        let keys = PrivateUrlKeys::from_config(&state.config)?;
        let session = crate::oauth::store::get_session(&state.db, &runtime.codec, did)
            .await
            .ok()
            .flatten()?;
        let grant = crate::oauth::scope::SpaceGrant::parse(&session.granted_scope, did)
            .filter(|g| g.covers(crate::lexicon::nsid::SUBSCRIPTION))?;
        let space = crate::oauth::space::SpaceRef::personal(did).ok()?;
        Some(Self { grant, keys, space })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const URL: &str = "https://private.example/feed.xml?token=s3cr3t-0123456789";

    fn keys() -> PrivateUrlKeys {
        PrivateUrlKeys::new(KEY).unwrap()
    }

    #[test]
    fn the_stand_in_is_the_prefix_and_the_key() {
        let sealed = keys().seal(URL);
        assert_eq!(sealed.stand_in, format!("private:{}", sealed.url_key));
        assert!(is_stand_in(&sealed.stand_in));
        assert!(!sealed.stand_in.contains("s3cr3t"));
        assert!(!sealed.url_enc.contains("s3cr3t"));
        // Deterministic per URL and key, so rows dedupe; different per URL.
        assert_eq!(keys().url_key(URL), sealed.url_key);
        assert_ne!(
            keys().url_key("https://private.example/other.xml"),
            sealed.url_key
        );
        for not in [
            "private:",
            "private:abc",
            "https://x.example/",
            &sealed.url_key,
        ] {
            assert!(!is_stand_in(not), "{not}");
        }
        assert!(!is_stand_in(&sealed.stand_in.to_uppercase()));
    }

    /// **The ciphertext opens only under its own row's key.**
    #[test]
    fn url_enc_opens_only_under_the_right_aad() {
        let k = keys();
        let a = k.seal(URL);
        let b = k.seal("https://private.example/b.xml?token=another-secret-value");
        assert_eq!(k.open(&a.url_key, &a.url_enc).unwrap(), URL);
        // Swapped onto another row: the AAD names the other key.
        assert!(k.open(&b.url_key, &a.url_enc).is_err());
        // Tampered.
        let mut t = a.url_enc.clone();
        t.pop();
        assert!(k.open(&a.url_key, &t).is_err());
        // Another instance's key.
        let other = PrivateUrlKeys::new("another passphrase entirely").unwrap();
        assert!(other.open(&a.url_key, &a.url_enc).is_err());
    }

    async fn pool() -> SqlitePool {
        let pool = crate::store::init_url("sqlite::memory:").await.unwrap();
        crate::store::init_schema(&pool).await.unwrap();
        pool
    }

    async fn feed(pool: &SqlitePool, id: i64) -> crate::store::Feed {
        sqlx::query_as("SELECT * FROM feeds WHERE id = ?1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn public_row(pool: &SqlitePool, url: &str) -> i64 {
        crate::store::upsert_feed(
            pool,
            &crate::store::NewFeed::new(crate::store::FeedUrl::from(url)),
        )
        .await
        .unwrap()
    }

    /// **The stand-in is in `url`; the secret is nowhere in the row's plain
    /// columns.**
    #[tokio::test]
    async fn a_private_row_holds_the_stand_in() {
        let pool = pool().await;
        let id = upsert_private_feed(&pool, &keys(), URL).await.unwrap();
        let row = feed(&pool, id).await;
        assert!(row.private);
        assert!(is_stand_in(&row.url), "{}", row.url);
        assert_eq!(row.url, stand_in(row.url_key.as_deref().unwrap()));
        let plain: String = sqlx::query_scalar(
            "SELECT url || coalesce(url_key, '') || coalesce(title, '') FROM feeds WHERE id = ?1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(!plain.contains("s3cr3t"));
        assert!(!row.url_enc.as_deref().unwrap().contains("s3cr3t"));
        let kind: String = sqlx::query_scalar("SELECT kind FROM feeds WHERE id = ?1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(kind, "rss");
        // Nothing finds it by the real URL.
        assert_eq!(
            crate::store::get_feed_by_url(&pool, URL).await.unwrap(),
            None
        );
    }

    /// **Private rows dedupe by key, and never onto a public row.**
    #[tokio::test]
    async fn private_rows_dedupe_by_key_and_never_onto_a_public_row() {
        let pool = pool().await;
        let public_url = "https://example.com/feed.xml";
        let public = public_row(&pool, public_url).await;
        let a = upsert_private_feed(&pool, &keys(), URL).await.unwrap();
        let again = upsert_private_feed(&pool, &keys(), URL).await.unwrap();
        assert_eq!(a, again, "the same private URL is one row");
        let same_as_public = upsert_private_feed(&pool, &keys(), public_url)
            .await
            .unwrap();
        assert_ne!(
            same_as_public, public,
            "a private add never lands on a public row"
        );
        assert!(feed(&pool, same_as_public).await.private);
        assert!(!feed(&pool, public).await.private);
        assert_eq!(public_row(&pool, public_url).await, public);
        let other = upsert_private_feed(&pool, &keys(), "https://private.example/two.xml")
            .await
            .unwrap();
        assert_ne!(other, a);
    }

    #[tokio::test]
    async fn only_http_feed_urls_can_be_stored_privately() {
        let pool = pool().await;
        for bad in [
            "at://did:plc:ohutz6x5acjmpuulp3x7wxxc/site.standard.publication/3lab",
            "ftp://example.com/feed.xml",
            "not a url",
        ] {
            assert!(
                upsert_private_feed(&pool, &keys(), bad).await.is_err(),
                "{bad}"
            );
        }
    }

    /// **`fetch_url` opens a private row, and a stand-in is never a URL to
    /// fetch.**
    #[tokio::test]
    async fn fetch_url_opens_private_rows_and_refuses_stand_ins() {
        let pool = pool().await;
        let k = keys();
        let id = upsert_private_feed(&pool, &k, URL).await.unwrap();
        let row = feed(&pool, id).await;
        assert_eq!(row.fetch_url(Some(&k)).unwrap(), URL);
        assert!(row.fetch_url(None).is_err(), "no keys, no URL");

        let public = feed(
            &pool,
            public_row(&pool, "https://example.com/feed.xml").await,
        )
        .await;
        assert_eq!(
            public.fetch_url(None).unwrap(),
            "https://example.com/feed.xml"
        );

        // A public row whose url is a stand-in: never returned as a URL.
        let mut forged = public.clone();
        forged.url = row.url.clone();
        assert!(forged.fetch_url(Some(&k)).is_err());
        // A private row whose ciphertext is another row's.
        let other = feed(
            &pool,
            upsert_private_feed(
                &pool,
                &k,
                "https://private.example/two.xml?key=abcdef123456",
            )
            .await
            .unwrap(),
        )
        .await;
        let mut swapped = row.clone();
        swapped.url_enc = other.url_enc.clone();
        assert!(swapped.fetch_url(Some(&k)).is_err());
        // A private row whose url isn't its own stand-in.
        let mut renamed = row.clone();
        renamed.url = other.url.clone();
        assert!(renamed.fetch_url(Some(&k)).is_err());
    }

    /// **The flag is the kill switch:** off, no private row is due.
    #[tokio::test]
    async fn with_the_flag_off_private_rows_are_not_due() {
        let pool = pool().await;
        let private = upsert_private_feed(&pool, &keys(), URL).await.unwrap();
        let public = public_row(&pool, "https://example.com/feed.xml").await;
        let due = |on: bool| {
            let pool = pool.clone();
            async move {
                crate::store::due_feeds_of_kind(
                    &pool,
                    "2999-01-01T00:00:00Z",
                    crate::feed::FeedKind::Rss,
                    50,
                    on,
                )
                .await
                .unwrap()
                .into_iter()
                .map(|f| f.id)
                .collect::<Vec<_>>()
            }
        };
        assert_eq!(due(false).await, vec![public]);
        let mut on = due(true).await;
        on.sort();
        let mut both = vec![public, private];
        both.sort();
        assert_eq!(on, both);
        let all = crate::store::due_feeds(&pool, "2999-01-01T00:00:00Z", 50)
            .await
            .unwrap();
        assert!(all.iter().all(|f| !f.private));
    }

    /// **A private row's `last_error` has no URL**, and the admin list names
    /// it by id.
    #[tokio::test]
    async fn a_private_rows_error_is_stored_without_its_detail() {
        let pool = pool().await;
        let id = upsert_private_feed(&pool, &keys(), URL).await.unwrap();
        let row = feed(&pool, id).await;
        let detail = format!("error sending request for url ({URL})");
        crate::store::bump_feed_errors(&pool, &row.url, crate::feed::FailureKind::Fetch, &detail)
            .await
            .unwrap();
        public_row(&pool, "https://example.com/feed.xml").await;
        crate::store::bump_feed_errors(
            &pool,
            "https://example.com/feed.xml",
            crate::feed::FailureKind::Status,
            "status 500",
        )
        .await
        .unwrap();

        let stored: (Option<String>, Option<String>) =
            sqlx::query_as("SELECT last_error_kind, last_error FROM feeds WHERE id = ?1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            stored.1.as_deref(),
            Some(crate::store::PRIVATE_ERROR_DETAIL)
        );
        assert!(stored.0.is_some(), "the kind is kept");

        let failing = crate::store::failing_feeds(&pool, 10).await.unwrap();
        let shown = format!("{failing:?}");
        assert!(!shown.contains("s3cr3t"), "{shown}");
        assert!(
            !shown.contains(&row.url),
            "the admin list shows the stand-in: {shown}"
        );
        assert!(failing
            .iter()
            .any(|f| f.url == format!("private feed #{id}")));
        assert!(failing
            .iter()
            .any(|f| f.url == "https://example.com/feed.xml"
                && f.detail.as_deref() == Some("status 500")));
    }

    /// **`PublicFeedRef` can't be had for a feed the reader holds privately.**
    /// The compile-time half is the doctest on the type.
    #[tokio::test]
    async fn a_public_feed_ref_is_refused_for_private_feeds() {
        use crate::vetted::PublicFeedRef;
        let pool = pool().await;
        let did = "did:plc:u";
        let public_url = "https://example.com/feed.xml";
        let public = public_row(&pool, public_url).await;
        let private = upsert_private_feed(&pool, &keys(), URL).await.unwrap();
        let held_privately = public_row(&pool, "https://example.com/held.xml").await;
        for (feed_id, is_private) in [(public, 0), (private, 1), (held_privately, 1)] {
            sqlx::query("INSERT INTO sub_ref (did, feed_id, private) VALUES (?1, ?2, ?3)")
                .bind(did)
                .bind(feed_id)
                .bind(is_private)
                .execute(&pool)
                .await
                .unwrap();
        }
        let of = |url: String| {
            let pool = pool.clone();
            async move { PublicFeedRef::of(&pool, did, &url).await.unwrap() }
        };
        assert_eq!(of(public_url.into()).await.unwrap().url(), public_url);
        assert_eq!(
            of(feed(&pool, private).await.url).await,
            None,
            "a private row"
        );
        assert_eq!(
            of("https://example.com/held.xml".into()).await,
            None,
            "a private sub_ref"
        );
        assert_eq!(of(stand_in(&"0".repeat(64))).await, None, "any stand-in");
        // Another reader's private subscription is theirs; for this reader the
        // same public row is public.
        assert!(
            PublicFeedRef::of(&pool, "did:plc:other", "https://example.com/held.xml")
                .await
                .unwrap()
                .is_some()
        );
        // No sub_ref at all (unsubscribed, cursor still dirty): public, as
        // before private feeds existed.
        assert!(of("https://example.com/never-subscribed.xml".into())
            .await
            .is_some());

        for (id, public) in [
            (public, true),
            (private, false),
            (held_privately, false),
            (9999, false),
        ] {
            assert_eq!(
                PublicFeedRef::of_feed_id(&pool, did, id)
                    .await
                    .unwrap()
                    .is_some(),
                public,
                "feed {id}"
            );
        }

        // The read-state wrapper only takes a record for the vouched-for feed.
        let feed = of(public_url.into()).await.unwrap();
        let ok = crate::lexicon::ReadState::new(public_url, None, "2026-01-01T00:00:00Z");
        assert!(crate::vetted::PublicReadState::new(&feed, ok).is_ok());
        let other = crate::lexicon::ReadState::new(URL, None, "2026-01-01T00:00:00Z");
        assert!(crate::vetted::PublicReadState::new(&feed, other).is_err());
    }

    /// **Turning private feeds off forgets only this reader's private rows.**
    /// A private row another reader still follows stays, with their state; the
    /// last reader to leave takes it, and its entries, with them. Public
    /// subscriptions are untouched.
    #[tokio::test]
    async fn forgetting_private_feeds_is_per_reader() {
        let pool = pool().await;
        let (a, b) = ("did:plc:a", "did:plc:b");
        let shared = upsert_private_feed(&pool, &keys(), URL).await.unwrap();
        let public = public_row(&pool, "https://example.com/feed.xml").await;
        let stand_in = feed(&pool, shared).await.url;
        for (did, feed_id, private) in [(a, shared, 1), (b, shared, 1), (a, public, 0)] {
            sqlx::query("INSERT INTO sub_ref (did, feed_id, private) VALUES (?1, ?2, ?3)")
                .bind(did)
                .bind(feed_id)
                .bind(private)
                .execute(&pool)
                .await
                .unwrap();
        }
        sqlx::query(
            "INSERT INTO entries (feed_id, guid, url, fetched_at) \
             VALUES (?1, 'g1', 'https://private.example/1', '2026-01-01T00:00:00Z')",
        )
        .bind(shared)
        .execute(&pool)
        .await
        .unwrap();
        for did in [a, b] {
            sqlx::query(
                "INSERT INTO entry_state (did, entry_id, read, starred, updated_at) \
                 VALUES (?1, 1, 1, 0, '2026-01-01T00:00:00Z')",
            )
            .bind(did)
            .execute(&pool)
            .await
            .unwrap();
            crate::store::mark_read(&pool, did, 1, true).await.unwrap();
        }
        let count = |sql: &'static str, did: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>(sql)
                    .bind(did)
                    .fetch_one(&pool)
                    .await
                    .unwrap()
            }
        };

        assert_eq!(
            crate::store::forget_private_feeds(&pool, a).await.unwrap(),
            1
        );
        assert_eq!(
            crate::store::count_private_feeds(&pool, a).await.unwrap(),
            0
        );
        assert_eq!(
            count("SELECT count(*) FROM entry_state WHERE did = ?1", a).await,
            0
        );
        assert_eq!(
            count("SELECT count(*) FROM read_cursor WHERE did = ?1", a).await,
            0
        );
        // b still follows it: the row, its entry and b's state stay.
        assert_eq!(
            count("SELECT count(*) FROM entry_state WHERE did = ?1", b).await,
            1
        );
        assert_eq!(
            crate::store::get_feed_by_url(&pool, &stand_in)
                .await
                .unwrap()
                .map(|f| f.id),
            Some(shared)
        );
        // a's public subscription is untouched.
        assert_eq!(
            count(
                "SELECT count(*) FROM sub_ref WHERE did = ?1 AND private = 0",
                a
            )
            .await,
            1
        );

        assert_eq!(
            crate::store::forget_private_feeds(&pool, b).await.unwrap(),
            1
        );
        assert_eq!(
            crate::store::get_feed_by_url(&pool, &stand_in)
                .await
                .unwrap(),
            None
        );
        let entries: i64 = sqlx::query_scalar("SELECT count(*) FROM entries")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(entries, 0, "the last reader's leaving takes the entries");
        assert!(
            crate::store::get_feed_by_url(&pool, "https://example.com/feed.xml")
                .await
                .unwrap()
                .is_some()
        );
    }

    /// **Each source replaces only its own rows** (§3.6): the public listing
    /// can't drop a private subscription, nor the space a public one.
    #[tokio::test]
    async fn each_source_replaces_only_its_own_sub_refs() {
        use crate::store::{replace_private_sub_refs, replace_sub_refs, subscribed_feed_ids_of};
        let pool = pool().await;
        let did = "did:plc:u";
        let public = public_row(&pool, "https://example.com/feed.xml").await;
        let private = upsert_private_feed(&pool, &keys(), URL).await.unwrap();
        replace_sub_refs(&pool, did, &[public]).await.unwrap();
        replace_private_sub_refs(&pool, did, &[private])
            .await
            .unwrap();
        assert_eq!(
            subscribed_feed_ids_of(&pool, did, false).await.unwrap(),
            vec![public]
        );
        assert_eq!(
            subscribed_feed_ids_of(&pool, did, true).await.unwrap(),
            vec![private]
        );

        replace_sub_refs(&pool, did, &[]).await.unwrap();
        assert_eq!(
            subscribed_feed_ids_of(&pool, did, true).await.unwrap(),
            vec![private]
        );
        replace_sub_refs(&pool, did, &[public]).await.unwrap();
        replace_private_sub_refs(&pool, did, &[]).await.unwrap();
        assert_eq!(
            subscribed_feed_ids_of(&pool, did, false).await.unwrap(),
            vec![public]
        );
        assert!(subscribed_feed_ids_of(&pool, did, true)
            .await
            .unwrap()
            .is_empty());
    }

    /// The derived keys are not the session codec's key: a private URL doesn't
    /// open with the codec every session is sealed with.
    #[test]
    fn the_keys_are_not_the_session_key() {
        let a = keys().seal(URL);
        let session_codec = Aead::new(KEY).unwrap();
        assert!(session_codec
            .decrypt_bound(&a.url_enc, &aad(&a.url_key))
            .is_err());
        let sealed_by_codec = session_codec.encrypt_bound(URL, &aad(&a.url_key));
        assert!(keys().open(&a.url_key, &sealed_by_codec).is_err());
    }
}
