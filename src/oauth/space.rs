//! The personal space private feeds live in: its addresses, its records, and
//! how to read a space call's failure (`design/SPACES-INTEGRATION.md` §3.3).
//!
//! The calls themselves are on [`super::xrpc::Repo`]. Everything here is what
//! the spike observed on bsky.social on 2026-12-12:
//!
//! * A space is `at:space/<did>/<type>/<skey>`, and the personal one is created
//!   with `skey=self` and the `com.atproto.personalspace.policy` policy.
//! * A record in it is `at:space/<did>/<type>/<skey>/<repo>/<collection>/<rkey>`.
//!   **It is not an `at://` URI and is never accepted where one is expected:**
//!   anything that takes one goes through [`crate::atproto::strip_at_prefix`],
//!   which refuses this scheme.
//! * A space `listRecords` lists `{rkey, collection, cid, value}`, with no `uri`,
//!   unlike the public one; hence [`SpaceRecord`] rather than
//!   [`crate::atproto::RecordEntry`].
//! * Without a space grant, every space call is 403 `ScopeMissingError`.

use anyhow::{bail, Result};
use serde_json::Value;

use super::scope::SPACE_TYPE;

/// The scheme-and-separator every space address starts with.
pub const SPACE_URI_PREFIX: &str = "at:space/";

/// The personal space's key.
pub const PERSONAL_SKEY: &str = "self";

/// The policy a personal space is created with.
pub const PERSONAL_POLICY: &str = "com.atproto.personalspace.policy";

/// A space: whose, of which type, under which key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceRef {
    did: String,
    space_type: String,
    skey: String,
}

impl SpaceRef {
    /// `did`'s private-feeds space.
    pub fn personal(did: &str) -> Result<Self> {
        if !is_did(did) {
            bail!("not a DID: {did:?}");
        }
        Ok(Self {
            did: did.to_string(),
            space_type: SPACE_TYPE.to_string(),
            skey: PERSONAL_SKEY.to_string(),
        })
    }

    /// Parse `at:space/<did>/<type>/<skey>`, exactly: no trailing segments.
    pub fn parse(uri: &str) -> Option<Self> {
        let mut parts = uri.strip_prefix(SPACE_URI_PREFIX)?.split('/');
        let space = Self::from_parts(parts.next()?, parts.next()?, parts.next()?)?;
        parts.next().is_none().then_some(space)
    }

    fn from_parts(did: &str, space_type: &str, skey: &str) -> Option<Self> {
        (is_did(did) && is_nsid(space_type) && crate::atproto::is_valid_rkey(skey)).then(|| Self {
            did: did.to_string(),
            space_type: space_type.to_string(),
            skey: skey.to_string(),
        })
    }

    /// The account that owns the space.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// The space type.
    pub fn space_type(&self) -> &str {
        &self.space_type
    }

    /// The space key.
    pub fn skey(&self) -> &str {
        &self.skey
    }

    /// The `at:space/…` address, as every space call takes it.
    pub fn uri(&self) -> String {
        format!(
            "{SPACE_URI_PREFIX}{}/{}/{}",
            self.did, self.space_type, self.skey
        )
    }
}

/// One record's address in a space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceRecordRef {
    pub space: SpaceRef,
    pub repo: String,
    pub collection: String,
    pub rkey: String,
}

impl SpaceRecordRef {
    /// Parse `at:space/<did>/<type>/<skey>/<repo>/<collection>/<rkey>`.
    pub fn parse(uri: &str) -> Option<Self> {
        let mut parts = uri.strip_prefix(SPACE_URI_PREFIX)?.split('/');
        let space = SpaceRef::from_parts(parts.next()?, parts.next()?, parts.next()?)?;
        let (repo, collection, rkey) = (parts.next()?, parts.next()?, parts.next()?);
        let well_formed = parts.next().is_none()
            && is_did(repo)
            && is_nsid(collection)
            && crate::atproto::is_valid_rkey(rkey);
        well_formed.then(|| Self {
            space,
            repo: repo.to_string(),
            collection: collection.to_string(),
            rkey: rkey.to_string(),
        })
    }
}

/// A record as a space listing or read returns it.
#[derive(Debug, Clone, PartialEq)]
pub struct SpaceRecord {
    pub rkey: String,
    pub cid: Option<String>,
    /// The raw record body, with its `$type`.
    pub value: Value,
}

impl SpaceRecord {
    /// Deserialize `value` into a typed lexicon record.
    pub fn parse<T: serde::de::DeserializeOwned>(&self) -> Result<T> {
        use anyhow::Context as _;
        serde_json::from_value(self.value.clone())
            .with_context(|| format!("deserializing space record {}", self.rkey))
    }
}

/// What a space write returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceWrite {
    pub uri: SpaceRecordRef,
    pub cid: String,
}

/// What `createSpace` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpaceCreated {
    Created,
    /// `SpaceAlreadyExists`: a re-run of the opt-in, or another device's. The
    /// space is there, which is what was asked for.
    AlreadyExisted,
}

/// Whether this account's PDS supports spaces, as `listSpaces` tells (§3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Support {
    /// The endpoint is there. Either it refused a base session with 403
    /// `ScopeMissingError` (it exists and wants the grant: the opt-in is
    /// offered), or it answered a granted session with a parsed listing.
    Supported,
    /// Any other answer, or none. A PDS without spaces was never observed, so
    /// no other answer is trusted to mean either "yes" or "no", and the opt-in
    /// isn't offered.
    Unknown,
}

impl Support {
    /// Classify the outcome of `listSpaces`, with or without a space grant.
    ///
    /// `Ok` means a parsed `spaces` listing came back, which only a PDS with
    /// the endpoint produces; a granted session gets one (spike round b), so
    /// it must read as supported, not unknown.
    pub fn from_list_spaces<T>(outcome: &Result<T>) -> Self {
        match outcome {
            Ok(_) => Support::Supported,
            Err(err) if needs_reauthorization(err) => Support::Supported,
            Err(_) => Support::Unknown,
        }
    }
}

/// The XRPC rejection in an error's chain, if the PDS answered at all.
pub(crate) fn rejection(err: &anyhow::Error) -> Option<(u16, &str)> {
    err.chain().find_map(|cause| match cause.downcast_ref() {
        Some(crate::atproto::AtProtoError::Xrpc { status, error, .. }) => {
            Some((status.as_u16(), error.as_str()))
        }
        _ => None,
    })
}

/// **The grant doesn't cover this call: sign in again with the space scope.**
///
/// 403 `ScopeMissingError` is what every space call answers without a grant
/// (spike P3), and what one would answer after a refresh that dropped it (P10).
/// It is not an outage, so it must not be retried or read as one.
pub fn needs_reauthorization(err: &anyhow::Error) -> bool {
    rejection(err) == Some((403, "ScopeMissingError"))
}

/// Whether a failed `getRecord` means "no such record".
pub(crate) fn is_record_not_found(err: &anyhow::Error) -> bool {
    matches!(rejection(err), Some((400 | 404, "RecordNotFound")))
}

/// A DID as atproto spells one: `did:<method>:<id>`, ASCII, no `/`.
fn is_did(s: &str) -> bool {
    let mut parts = s.splitn(3, ':');
    let (Some("did"), Some(method), Some(id)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    s.len() <= 2048
        && !method.is_empty()
        && method.chars().all(|c| c.is_ascii_lowercase())
        && !id.is_empty()
        && !id.ends_with(':')
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '%' | '-'))
}

/// An NSID: at least three dot-separated ASCII segments, no `/`.
fn is_nsid(s: &str) -> bool {
    let segments: Vec<&str> = s.split('.').collect();
    s.len() <= 317
        && segments.len() >= 3
        && segments.iter().all(|seg| {
            !seg.is_empty()
                && seg.len() <= 63
                && seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DID: &str = "did:plc:vxwgn77hp5ikvbiggm5es3rv";

    /// The record URI bsky.social returned for round b's createRecord.
    fn round_b_record_uri() -> String {
        format!(
            "at:space/{DID}/community.lexicon.rss.library/self/{DID}/\
             community.lexicon.rss.subscription/3n4im544nyy2z"
        )
    }

    #[test]
    fn the_personal_space_is_the_one_round_b_created() {
        let space = SpaceRef::personal(DID).unwrap();
        assert_eq!(
            space.uri(),
            format!("at:space/{DID}/community.lexicon.rss.library/self")
        );
        assert_eq!(SpaceRef::parse(&space.uri()), Some(space));
        assert!(SpaceRef::personal("alice.example.com").is_err());
    }

    #[test]
    fn round_b_record_uri_parses() {
        let r = SpaceRecordRef::parse(&round_b_record_uri()).expect("round b's uri");
        assert_eq!(r.space, SpaceRef::personal(DID).unwrap());
        assert_eq!(r.repo, DID);
        assert_eq!(r.collection, crate::lexicon::nsid::SUBSCRIPTION);
        assert_eq!(r.rkey, "3n4im544nyy2z");
    }

    #[test]
    fn malformed_space_addresses_are_refused() {
        let space = format!("at:space/{DID}/community.lexicon.rss.library/self");
        for bad in [
            String::new(),
            "at:space/".into(),
            format!("at://{DID}/community.lexicon.rss.library/self"),
            format!("AT:SPACE/{DID}/community.lexicon.rss.library/self"),
            format!("at:space/{DID}/community.lexicon.rss.library"),
            format!("at:space/{DID}/community.lexicon.rss.library/self/"),
            format!("at:space/{DID}/community.lexicon.rss.library/self/extra"),
            "at:space/notadid/community.lexicon.rss.library/self".into(),
            format!("at:space/{DID}/notannsid/self"),
            format!("at:space/{DID}/community.lexicon.rss.library/.."),
        ] {
            assert_eq!(SpaceRef::parse(&bad), None, "{bad:?}");
        }
        for bad in [
            space.clone(),
            format!("{space}/{DID}/community.lexicon.rss.subscription"),
            format!("{space}/{DID}/community.lexicon.rss.subscription/"),
            format!("{space}/{DID}/community.lexicon.rss.subscription/a/b"),
            format!("{space}/notadid/community.lexicon.rss.subscription/abc"),
            format!("{space}/{DID}/subscription/abc"),
            format!("{space}/{DID}/community.lexicon.rss.subscription/a b"),
            round_b_record_uri().replace("at:space/", "at://"),
        ] {
            assert_eq!(SpaceRecordRef::parse(&bad), None, "{bad:?}");
        }
    }

    /// **A space address is not an at-URI.** Everything that accepts one —
    /// feed kinds, the at:// paste, the log redaction — decides through
    /// `strip_at_prefix`, so that refusing this scheme refuses it everywhere.
    #[test]
    fn a_space_address_is_never_an_at_uri() {
        for uri in [SpaceRef::personal(DID).unwrap().uri(), round_b_record_uri()] {
            assert_eq!(crate::atproto::strip_at_prefix(&uri), None, "{uri}");
            assert!(
                !crate::feed::LoggedUrl::is_loggable(&uri),
                "a space address must log as the marker: {uri}"
            );
        }
    }

    fn xrpc(status: u16, error: &str) -> anyhow::Error {
        anyhow::Error::new(crate::atproto::AtProtoError::Xrpc {
            status: reqwest::StatusCode::from_u16(status).unwrap(),
            error: error.into(),
            message: None,
        })
        .context("com.atproto.space.listSpaces failed")
    }

    #[test]
    fn scope_missing_means_reauthorize_and_nothing_else_does() {
        assert!(needs_reauthorization(&xrpc(403, "ScopeMissingError")));
        assert!(!needs_reauthorization(&xrpc(401, "ScopeMissingError")));
        assert!(!needs_reauthorization(&xrpc(403, "Forbidden")));
        assert!(!needs_reauthorization(&xrpc(500, "InternalServerError")));
        assert!(!needs_reauthorization(&anyhow::anyhow!(
            "403 ScopeMissingError, in words only"
        )));
    }

    /// Only the two observed answers read as supported: the refusal a base
    /// session gets, and the listing a granted one gets. A 404, another
    /// refusal, an auth failure or a transport error are all "unknown".
    #[test]
    fn only_a_listing_or_a_403_scope_missing_reads_as_supported() {
        let probe = |r: Result<()>| Support::from_list_spaces(&r);
        assert_eq!(
            probe(Err(xrpc(403, "ScopeMissingError"))),
            Support::Supported
        );
        assert_eq!(probe(Ok(())), Support::Supported);
        assert_eq!(probe(Err(xrpc(404, "XRPCNotSupported"))), Support::Unknown);
        assert_eq!(probe(Err(xrpc(400, "InvalidRequest"))), Support::Unknown);
        assert_eq!(probe(Err(xrpc(401, "AuthMissing"))), Support::Unknown);
        assert_eq!(probe(Err(xrpc(403, "Forbidden"))), Support::Unknown);
        assert_eq!(
            probe(Err(anyhow::anyhow!("connection refused"))),
            Support::Unknown
        );
    }

    #[test]
    fn record_not_found_is_recognised() {
        assert!(is_record_not_found(&xrpc(400, "RecordNotFound")));
        assert!(!is_record_not_found(&xrpc(400, "InvalidRequest")));
        assert!(!is_record_not_found(&xrpc(403, "ScopeMissingError")));
    }
}
