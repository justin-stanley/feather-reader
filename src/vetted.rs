//! Record types that cannot exist unvetted.
//!
//! **This is its own module because of the private field.** A private field is
//! private to the MODULE, and `repo.rs` is where every record write is
//! assembled — so a type declared there could be constructed beside its own
//! constructor, and the guarantee would be a convention again. `safe_link.rs`
//! exists for exactly this reason, after a review demonstrated five separate
//! ways to rebuild the hole it was meant to close.
//!
//! The guarantee here is narrow and worth stating precisely: **holding one of
//! these means the vet ran**. It does not mean the value is safe to render, and
//! it says nothing about records read back from the PDS — that is the read-side
//! guard on `lexicon::Subscription::site_url`.

use anyhow::{bail, Result};
use serde::Serialize;

use crate::lexicon::{Folder, ReadState, Saved, Subscription};

/// What a record-write primitive will accept.
///
/// **The bound that makes vetting unskippable.** The write primitives were
/// generic over `T: Serialize`, and `lexicon::Subscription` derives
/// `Serialize` — so `create_record(nsid::SUBSCRIPTION, &raw_subscription)`
/// compiled and wrote an unvetted record. On `oauth::xrpc::Repo` those
/// primitives are `pub` (an example drives them), so that was reachable from
/// any handler in this crate.
///
/// The obvious fix — dropping `Serialize` from `Subscription` — is the one
/// `repo.rs` recorded as blocked: [`VettedSubscription`] is
/// `#[serde(transparent)]` over it, so removing the derive forces a
/// hand-written impl, and a record-shape slip there would silently migrate
/// every reader's repo. A marker trait gets the same guarantee and cannot
/// drift, because the wire format keeps coming from one derive.
///
/// **Sealed**: implementing it requires `sealed::Sealed`, which is private to
/// this module, so the list below is the whole list — nothing elsewhere in the
/// crate can add itself. `Subscription` and [`Saved`] are deliberately absent;
/// their vetted wrappers are here instead.
///
/// A vetted record is accepted:
///
/// ```
/// use feather_reader::lexicon::Subscription;
/// use feather_reader::vetted::{VettedSubscription, WritableRecord};
/// fn writes<T: WritableRecord>(_record: &T) {}
///
/// let sub = Subscription::new("https://example.com/feed.xml", "2026-01-01T00:00:00.000Z");
/// writes(&VettedSubscription::new(&sub));
/// ```
///
/// A raw one does not compile:
///
/// ```compile_fail
/// use feather_reader::lexicon::Subscription;
/// use feather_reader::vetted::WritableRecord;
/// fn writes<T: WritableRecord>(_record: &T) {}
///
/// let sub = Subscription::new("https://example.com/feed.xml", "2026-01-01T00:00:00.000Z");
/// writes(&sub);
/// ```
pub trait WritableRecord: Serialize + sealed::Sealed {}

mod sealed {
    /// Private to this module, so [`super::WritableRecord`] can only be
    /// implemented here.
    pub trait Sealed {}
}

macro_rules! writable {
    ($($t:ty),+ $(,)?) => {$(
        impl sealed::Sealed for $t {}
        impl WritableRecord for $t {}
    )+};
}

// The vetted wrappers, plus the two lexicon records that carry nothing to vet:
// `Folder` is a name and a sort position, `ReadState` a feed URL the reader
// already holds and two id lists. Neither has a field rendered as an href,
// which is what `vet` exists to check.
writable!(
    VettedSubscription,
    VettedSaved,
    Folder,
    ReadState,
    SpikeRecord
);

/// What the private-feeds space writers accept (§3.4), and only they.
///
/// **A separate sealed trait, not [`WritableRecord`]**, so a private record
/// can't be handed to a public writer: none of these implement that trait, and
/// the space writers take nothing else.
///
/// ```compile_fail,E0277
/// use feather_reader::vetted::{PrivateSubscription, WritableRecord};
/// fn writes_publicly<T: WritableRecord>(_record: &T) {}
///
/// fn leak(sub: &PrivateSubscription) {
///     writes_publicly(sub);
/// }
/// ```
pub trait SpaceRecord: Serialize + sealed::Sealed {}

impl sealed::Sealed for PrivateSubscription {}
impl SpaceRecord for PrivateSubscription {}

/// A [`Subscription`] for the reader's private-feeds space: the one
/// subscription the space writers take.
///
/// Built only under a grant that covers subscriptions, with `siteUrl`
/// scheme-checked as for a public one. Its URL is the secret, so it has no
/// `Debug`.
///
/// ```compile_fail,E0423
/// use feather_reader::lexicon::Subscription;
/// use feather_reader::vetted::PrivateSubscription;
///
/// let sub = Subscription::new("https://example.com/feed.xml?token=x", "2026-01-01T00:00:00Z");
/// let private = PrivateSubscription(sub);
/// ```
#[derive(Serialize, Clone)]
#[serde(transparent)]
pub struct PrivateSubscription(Subscription);

impl PrivateSubscription {
    /// `sub`, for the space `grant` lets this reader write subscriptions to.
    pub fn new(grant: &crate::oauth::scope::SpaceGrant, sub: &Subscription) -> Result<Self> {
        if !grant.covers(crate::lexicon::nsid::SUBSCRIPTION) {
            bail!("the space grant doesn't cover subscriptions");
        }
        let mut out = sub.clone();
        out.site_url = out.site_url.as_deref().and_then(crate::net::safe_link);
        Ok(Self(out))
    }

    pub fn record(&self) -> &Subscription {
        &self.0
    }
}

impl sealed::Sealed for PrivateReadState {}
impl SpaceRecord for PrivateReadState {}

/// A [`ReadState`] for the reader's private-feeds space: the one read state
/// the space writers take.
///
/// Built only under a grant that covers read state, and never for a stand-in
/// (`private:<url_key>`), which no other reader could match to its feed. Its
/// `feedUrl` is the secret, so it has no `Debug`.
///
/// ```compile_fail,E0423
/// use feather_reader::lexicon::ReadState;
/// use feather_reader::vetted::PrivateReadState;
///
/// let record = ReadState::new("https://example.com/feed.xml?token=x", None, "2026-01-01T00:00:00Z");
/// let private = PrivateReadState(record);
/// ```
#[derive(Serialize, Clone)]
#[serde(transparent)]
pub struct PrivateReadState(ReadState);

impl PrivateReadState {
    /// `record`, for the space `grant` lets this reader write read state to.
    pub fn new(grant: &crate::oauth::scope::SpaceGrant, record: ReadState) -> Result<Self> {
        if !grant.covers(crate::lexicon::nsid::READ_STATE) {
            bail!("the space grant doesn't cover read state");
        }
        if crate::private_feed::is_stand_in(&record.feed_url) {
            bail!("a read-state record names a stand-in, not its feed");
        }
        Ok(Self(record))
    }

    pub fn record(&self) -> &ReadState {
        &self.0
    }
}

impl sealed::Sealed for PrivateSaved {}
impl SpaceRecord for PrivateSaved {}

/// A [`Saved`] for the reader's private-feeds space: the one saved record the
/// space writers take.
///
/// Built only under a grant that covers saved entries, with `url` an http(s)
/// link as for a public one, and `feedUrl` the feed's real URL, never a
/// stand-in. Both can carry a private feed's secret, so it has no `Debug`.
///
/// ```compile_fail,E0423
/// use feather_reader::lexicon::Saved;
/// use feather_reader::vetted::PrivateSaved;
///
/// let saved = Saved::new("https://example.com/post", "2026-01-01T00:00:00Z");
/// let private = PrivateSaved(saved);
/// ```
#[derive(Serialize, Clone)]
#[serde(transparent)]
pub struct PrivateSaved(Saved);

impl PrivateSaved {
    /// `saved`, for the space `grant` lets this reader write saved entries to.
    pub fn new(grant: &crate::oauth::scope::SpaceGrant, saved: &Saved) -> Result<Self> {
        if !grant.covers(crate::lexicon::nsid::SAVED) {
            bail!("the space grant doesn't cover saved entries");
        }
        if saved
            .feed_url
            .as_deref()
            .is_some_and(crate::private_feed::is_stand_in)
        {
            bail!("a saved record names a stand-in, not its feed");
        }
        let Some(url) = crate::net::safe_link(&saved.url) else {
            bail!("refusing a saved record whose url is not http(s)");
        };
        let mut out = saved.clone();
        out.url = url;
        Ok(Self(out))
    }

    pub fn record(&self) -> &Saved {
        &self.0
    }
}

/// Arbitrary JSON for `examples/oauth_spike.rs`, which round-trips a record
/// through a scratch collection to prove the OAuth write path works.
///
/// **Not for the reader itself.** It exists because that example is a separate
/// crate target driving the `pub` primitives, and the alternative was leaving
/// them generic over every `Serialize` — which is the hole this trait closes.
/// Anything the reader actually stores has a lexicon type and a vetted wrapper.
#[doc(hidden)]
#[derive(Serialize, Clone, Debug)]
#[serde(transparent)]
pub struct SpikeRecord(pub serde_json::Value);

/// A [`Subscription`] whose `siteUrl` has been scheme-checked.
///
/// `#[serde(transparent)]` so the bytes on the wire are byte-identical to
/// serializing the inner record. This type changes what the compiler permits,
/// not what the PDS receives — a record-shape change here would be a silent
/// migration of every reader's repo.
#[derive(Serialize, Clone, Debug)]
#[serde(transparent)]
pub struct VettedSubscription(Subscription);

impl VettedSubscription {
    /// Scheme-check `siteUrl` and hand back a record the writers will accept.
    ///
    /// A rejected URL becomes `None` rather than dropping the subscription: the
    /// feed is what the reader asked for, the site link is decoration. That is
    /// the same call the previous free-function `vet` made, and the reasoning is
    /// unchanged — what changes is that skipping it no longer type-checks.
    pub fn new(sub: &Subscription) -> Self {
        let mut out = sub.clone();
        out.site_url = out.site_url.as_deref().and_then(crate::net::safe_link);
        Self(out)
    }

    /// Vet a batch — the OPML-import path.
    pub fn all(subs: &[Subscription]) -> Vec<Self> {
        subs.iter().map(Self::new).collect()
    }
}

/// A [`Saved`] record whose `url` has been scheme-checked.
///
/// **Fallible, unlike [`VettedSubscription`], because `url` is required.** The
/// subscription's `siteUrl` is an `Option`, so a rejected value has an obvious
/// resting place. A saved record exists to point at something, so there is no
/// honest way to publish one whose URL we refused — an empty string would be a
/// malformed record, and dropping the field would not deserialize.
///
/// Refusing is already a handled outcome at the only call site: the star
/// handler logs a failed PDS write and keeps the local star, so the reader
/// still sees the entry starred in this reader while nothing hostile is
/// published under their authorship.
#[derive(Serialize, Clone, Debug)]
#[serde(transparent)]
pub struct VettedSaved(Saved);

impl VettedSaved {
    pub fn new(saved: &Saved) -> Result<Self> {
        let Some(url) = crate::net::safe_link(&saved.url) else {
            bail!(
                "refusing to publish a saved record whose url is not http(s); \
                 the entry stays starred locally"
            )
        };
        let mut out = saved.clone();
        out.url = url;
        Ok(Self(out))
    }
}

/// A feed URL that may be written to the shared `feeds` table (#260).
///
/// **Why a type:** the URL of every new row comes from outside — a URL the
/// reader typed and autodiscovery resolved, an OPML `xmlUrl`, a subscription
/// record any atproto client can write — and two checks must pass before it is
/// stored: [`crate::feed::is_storable_feed_url`] (an http(s) URL, or an at-URI
/// when standard.site is on) and [`crate::feed::classify_feed_privacy`] (no
/// secret in it; a private feed URL is never stored). Those checks were
/// enforced by convention at each caller, and convention drifted: this
/// project's review found guards like these missed in turn at the paths that
/// had to remember them (design/REVIEW-BACKLOG.md, "The structural theme").
/// With the field private — to this module, not to `store.rs`, where every
/// row is written — an unvetted URL reaching [`crate::store::upsert_feed`] is
/// a compile error.
///
/// **One way in: [`FeedUrl::vetted`]**, which runs both checks. A poll, which
/// re-stamps a row already in the table, needs no `FeedUrl` at all: it writes
/// by id ([`crate::store::record_poll`]). An earlier draft had a second
/// constructor taking a `store::Feed`'s URL as already vetted; review showed
/// a `Feed` can't vouch for that (its fields are `pub`, it is `Clone`, and
/// `FromRow` builds one from any `SELECT`), so it is gone.
///
/// A vetted URL is accepted:
///
/// ```
/// use feather_reader::store::{FeedUrl, NewFeed};
///
/// let url = FeedUrl::vetted("https://example.com/feed.xml", false).unwrap();
/// let _row = NewFeed::new(url);
/// ```
///
/// A raw string is not, by conversion:
///
/// ```compile_fail,E0277
/// use feather_reader::store::{FeedUrl, NewFeed};
///
/// let url: FeedUrl = "https://example.com/feed.xml".into();
/// let _row = NewFeed::new(url);
/// ```
///
/// nor by construction:
///
/// ```compile_fail,E0423
/// use feather_reader::store::{FeedUrl, NewFeed};
///
/// let url = FeedUrl("https://example.com/feed.xml".to_string());
/// let _row = NewFeed::new(url);
/// ```

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedUrl(String);

/// Why [`FeedUrl::vetted`] refused a URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedUrlRefusal {
    /// Not an http(s) URL, or an at-URI with standard.site off.
    NotStorable,
    /// The URL carries a secret; the reason, for the log and the skip report.
    Private(String),
}

impl FeedUrl {
    /// `url`, if it may be stored: storable, then not private. `allow_at_uri`
    /// is `config.standard_site`.
    pub fn vetted(url: &str, allow_at_uri: bool) -> Result<Self, FeedUrlRefusal> {
        if !crate::feed::is_storable_feed_url(url, allow_at_uri) {
            return Err(FeedUrlRefusal::NotStorable);
        }
        if let crate::feed::FeedPrivacy::Private(reason) = crate::feed::classify_feed_privacy(url) {
            return Err(FeedUrlRefusal::Private(reason));
        }
        Ok(FeedUrl(url.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for FeedUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Tests write fixture URLs directly: test builds only, so production code
/// cannot use it.
#[cfg(test)]
impl From<&str> for FeedUrl {
    fn from(url: &str) -> Self {
        FeedUrl(url.to_owned())
    }
}

#[cfg(test)]
impl From<String> for FeedUrl {
    fn from(url: String) -> Self {
        FeedUrl(url)
    }
}

#[cfg(test)]
impl From<&String> for FeedUrl {
    fn from(url: &String) -> Self {
        FeedUrl(url.clone())
    }
}

/// An empty URL, for test fixtures' `..Default::default()`. Test builds only:
/// in production a `NewFeed` is built from a [`FeedUrl`] with
/// [`crate::store::NewFeed::new`].
#[cfg(test)]
impl Default for FeedUrl {
    fn default() -> Self {
        FeedUrl(String::new())
    }
}

/// **A feed whose state may go into one reader's PUBLIC records**
/// (`design/SPACES-INTEGRATION.md` §3.4).
///
/// Read state and saved entries follow where the reader's subscription lives,
/// and a private subscription's state must never reach the public repo, even
/// by a branching mistake. So the public writers ([`crate::repo::Repo::flush_read_states`],
/// [`crate::repo::Repo::add_saved`]) take this, and the one way to get one is
/// [`PublicFeedRef::of`], which asks the database.
///
/// It refuses a stand-in URL, a private `feeds` row, and a feed this reader
/// subscribes to privately (`sub_ref.private`). A feed with no `sub_ref` for
/// the reader (unsubscribed, cursor still dirty) is public, as it was before
/// private rows existed: nothing about it is private.
///
/// ```compile_fail,E0423
/// use feather_reader::vetted::PublicFeedRef;
///
/// let feed = PublicFeedRef("https://example.com/feed.xml".to_string());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicFeedRef(String);

impl PublicFeedRef {
    /// `feed_url` as a public feed for `did`, or `None` if `did` holds it
    /// privately or the row is private.
    pub async fn of(pool: &sqlx::SqlitePool, did: &str, feed_url: &str) -> Result<Option<Self>> {
        if crate::private_feed::is_stand_in(feed_url) {
            return Ok(None);
        }
        let held_privately: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM feeds f \
             LEFT JOIN sub_ref s ON s.feed_id = f.id AND s.did = ?1 \
             WHERE f.url = ?2 AND (f.private = 1 OR s.private = 1))",
        )
        .bind(did)
        .bind(feed_url)
        .fetch_one(pool)
        .await?;
        Ok((!held_privately).then(|| Self(feed_url.to_owned())))
    }

    /// [`Self::of`] by `feeds.id`; `None` for no such row too.
    pub async fn of_feed_id(
        pool: &sqlx::SqlitePool,
        did: &str,
        feed_id: i64,
    ) -> Result<Option<Self>> {
        let url: Option<String> = sqlx::query_scalar("SELECT url FROM feeds WHERE id = ?1")
            .bind(feed_id)
            .fetch_optional(pool)
            .await?;
        match url {
            Some(url) => Self::of(pool, did, &url).await,
            None => Ok(None),
        }
    }

    pub fn url(&self) -> &str {
        &self.0
    }
}

/// A [`ReadState`] for a [`PublicFeedRef`]: the only read state the public
/// flusher writes.
///
/// ```compile_fail,E0423
/// use feather_reader::lexicon::ReadState;
/// use feather_reader::vetted::PublicReadState;
///
/// let record = ReadState::new("https://example.com/feed.xml", None, "2026-01-01T00:00:00Z");
/// let public = PublicReadState(record);
/// ```
#[derive(Debug, Clone)]
pub struct PublicReadState(ReadState);

impl PublicReadState {
    /// `record`, if it is for `feed`.
    pub fn new(feed: &PublicFeedRef, record: ReadState) -> Result<Self> {
        if record.feed_url != feed.url() {
            bail!("a read-state record for another feed than the one vouched for");
        }
        Ok(Self(record))
    }

    pub fn record(&self) -> &ReadState {
        &self.0
    }
}

impl std::ops::Deref for PublicReadState {
    type Target = ReadState;

    fn deref(&self) -> &ReadState {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **A private subscription needs a grant that covers subscriptions**,
    /// and is vetted as a public one is.
    #[test]
    fn a_private_subscription_needs_a_grant_covering_subscriptions() {
        use crate::oauth::scope::SpaceGrant;
        let did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";
        let folders_only = SpaceGrant::parse(
            "atproto space:community.lexicon.rss.library?collection=community.lexicon.rss.folder",
            did,
        )
        .expect("a grant");
        let mut sub = Subscription::new(
            "https://p.example/feed.xml?token=secret",
            "2026-01-01T00:00:00Z",
        );
        sub.site_url = Some("javascript:alert(1)".into());
        assert!(PrivateSubscription::new(&folders_only, &sub).is_err());

        let full = SpaceGrant::parse(
            &format!(
                "{} {}",
                crate::oauth::scope::BASE_SCOPE,
                crate::oauth::scope::PRIVATE_FEEDS_SCOPE
            ),
            did,
        )
        .expect("a grant");
        let private = PrivateSubscription::new(&full, &sub).expect("covered");
        let rendered = serde_json::to_value(&private).unwrap();
        assert_eq!(rendered["url"], "https://p.example/feed.xml?token=secret");
        assert!(rendered.get("siteUrl").is_none(), "{rendered}");
    }

    #[test]
    fn a_hostile_site_url_becomes_none_and_the_rest_survives() {
        let mut sub = Subscription::new("https://example.com/feed.xml", "2026-01-01T00:00:00.000Z");
        sub.site_url = Some("javascript:alert(1)".into());
        sub.title = Some("Kept".into());

        let vetted = VettedSubscription::new(&sub);
        let rendered = serde_json::to_value(&vetted).unwrap();
        assert!(
            rendered.get("siteUrl").is_none(),
            "a rejected siteUrl must be omitted, not emptied: {rendered}"
        );
        assert_eq!(rendered["title"], "Kept", "the rest of the record was lost");
        assert_eq!(rendered["url"], "https://example.com/feed.xml");
    }

    #[test]
    fn a_clean_record_serializes_byte_identically_to_the_inner_one() {
        // The newtype changes what compiles, not what the PDS receives.
        let mut sub = Subscription::new("https://example.com/feed.xml", "2026-01-01T00:00:00.000Z");
        sub.site_url = Some("https://example.com/blog".into());
        assert_eq!(
            serde_json::to_string(&VettedSubscription::new(&sub)).unwrap(),
            serde_json::to_string(&sub).unwrap(),
            "the wrapper changed the wire format — that would silently migrate \
             every reader's repo"
        );
    }

    /// Ported from `repo::tests::vet_rejects_by_scheme_and_keeps_everything_else`
    /// when the free function became this type. The cases are the reasoning, so
    /// they move with it rather than being dropped.
    #[test]
    fn whitespace_is_normalised_and_absent_stays_absent() {
        let mut padded =
            Subscription::new("https://example.com/feed.xml", "2026-01-01T00:00:00.000Z");
        padded.site_url = Some("  https://example.com/blog  ".into());
        let rendered = serde_json::to_value(VettedSubscription::new(&padded)).unwrap();
        assert_eq!(
            rendered["siteUrl"], "https://example.com/blog",
            "whitespace should normalise rather than reject, as it does for entry links"
        );

        // Absent stays absent — no empty string is invented.
        let bare = Subscription::new("https://example.com/feed.xml", "2026-01-01T00:00:00.000Z");
        let rendered = serde_json::to_value(VettedSubscription::new(&bare)).unwrap();
        assert!(rendered.get("siteUrl").is_none());
    }

    /// Ported from `repo::tests::vet_all_cleans_one_bad_record_without_touching_the_rest`.
    #[test]
    fn one_bad_record_in_a_batch_is_cleaned_not_dropped() {
        let mk = |site: &str| {
            let mut s =
                Subscription::new("https://example.com/feed.xml", "2026-01-01T00:00:00.000Z");
            s.site_url = Some(site.into());
            s
        };
        let vetted =
            VettedSubscription::all(&[mk("https://a.example/"), mk("javascript:alert(1)")]);
        assert_eq!(vetted.len(), 2, "the batch lost a record");
        let first = serde_json::to_value(&vetted[0]).unwrap();
        let second = serde_json::to_value(&vetted[1]).unwrap();
        assert_eq!(first["siteUrl"], "https://a.example/");
        assert!(
            second.get("siteUrl").is_none(),
            "one bad record in a batch must be cleaned, not the whole batch dropped"
        );
    }

    #[test]
    fn a_saved_record_with_a_hostile_url_cannot_be_built() {
        for hostile in [
            "javascript:alert(1)",
            "data:text/html;base64,PHNjcmlwdD4=",
            "vbscript:msgbox(1)",
            "not a url",
        ] {
            let saved = Saved::new(hostile, "2026-01-01T00:00:00.000Z");
            assert!(
                VettedSaved::new(&saved).is_err(),
                "{hostile:?} produced a publishable saved record"
            );
        }
    }

    #[test]
    fn a_legitimate_saved_record_survives_and_is_normalised() {
        let saved = Saved::new("  https://example.com/post  ", "2026-01-01T00:00:00.000Z");
        let vetted = VettedSaved::new(&saved).expect("a plain https url is publishable");
        let rendered = serde_json::to_value(&vetted).unwrap();
        assert_eq!(rendered["url"], "https://example.com/post");
    }

    // -- FeedUrl (#260) ------------------------------------------------------

    /// Both checks run, and each refusal says which.
    #[test]
    fn a_feed_url_is_vetted_for_storability_then_privacy() {
        use super::{FeedUrl, FeedUrlRefusal};
        assert_eq!(
            FeedUrl::vetted("https://example.com/feed.xml", false)
                .unwrap()
                .as_str(),
            "https://example.com/feed.xml"
        );
        for raw in ["javascript:alert(1)", "file:///etc/passwd", "not a url", ""] {
            assert_eq!(
                FeedUrl::vetted(raw, true),
                Err(FeedUrlRefusal::NotStorable),
                "{raw}"
            );
        }
        for raw in [
            "https://author.substack.com/feed/private/deadbeefcafe1234",
            "https://www.patreon.com/rss/author?auth=Zm9vYmFyc2VjcmV0dG9rZW4",
        ] {
            assert!(
                matches!(FeedUrl::vetted(raw, true), Err(FeedUrlRefusal::Private(_))),
                "{raw}"
            );
        }
    }

    /// An at-URI is storable only with standard.site on, as
    /// `is_storable_feed_url` says.
    #[test]
    fn an_at_uri_feed_url_follows_the_standard_site_flag() {
        use super::{FeedUrl, FeedUrlRefusal};
        let at = "at://did:plc:ohutz6x5acjmpuulp3x7wxxc/site.standard.publication/3lab";
        assert_eq!(FeedUrl::vetted(at, true).unwrap().as_str(), at);
        assert_eq!(FeedUrl::vetted(at, false), Err(FeedUrlRefusal::NotStorable));
    }
}
