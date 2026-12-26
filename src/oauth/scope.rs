//! The OAuth scopes the reader asks for, and the space grant it got back.
//!
//! Two requests exist (`design/SPACES-INTEGRATION.md` §3.1):
//!
//! * [`ScopeRequest::Base`] is today's sign-in, [`BASE_SCOPE`]: identity plus
//!   `transition:generic` for the public `com.atproto.repo.*` writes.
//! * [`ScopeRequest::PrivateFeeds`] adds [`PRIVATE_FEEDS_SCOPE`], the personal
//!   space private feeds live in. It is only ever *requested* when the user
//!   opts in, and only *listed* in the client metadata while
//!   `FEATHERREADER_PRIVATE_FEEDS` is on.
//!
//! **What was granted is not what was asked for.** On bsky.social the PDS drops
//! every `action=` parameter and adds `authority=<did>` (spike round b, P2). So
//! the grant is parsed from the granted scope, by [`SpaceGrant::parse`], on
//! every use rather than once: a refresh that drops the space token drops the
//! grant with it.

use crate::lexicon::nsid;

/// Today's sign-in scope. The default of `FEATHERREADER_OAUTH_SCOPE`.
pub const BASE_SCOPE: &str = "atproto transition:generic";

/// The space type private feeds live in. One constant: changing it after users
/// opt in means a re-consent for each of them.
pub const SPACE_TYPE: &str = "community.lexicon.rss.library";

/// The space scope, exactly as spike round b requested it and bsky.social
/// granted it (2026-12-12).
///
/// Everything is explicit on purpose. The bare `space:<type>` was refused
/// (round c), and round b is the only shape proven against a real PDS, so this
/// string is not to be tidied: the `action=` values are dropped by the PDS, but
/// they are what the consent screen was shown.
pub const PRIVATE_FEEDS_SCOPE: &str = "space:community.lexicon.rss.library\
?manage=create&manage=delete\
&action=read&action=create&action=update&action=delete\
&collection=community.lexicon.rss.subscription&collection=community.lexicon.rss.folder\
&collection=community.lexicon.rss.saved&collection=community.lexicon.rss.readState";

/// Which scope a pushed authorization request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeRequest {
    /// A plain sign-in.
    Base,
    /// The opt-in to private feeds: the base scope plus the space.
    PrivateFeeds,
    /// **Drop the space grant.** The base scope, and unlike [`Self::Base`] it
    /// never keeps a grant the account holds: the step after turning private
    /// feeds off, which a plain sign-in can't do (it keeps the grant so that
    /// signing in again doesn't revoke private feeds).
    BaseOnly,
}

/// What a granted scope allows in the private-feeds space.
///
/// Only [`SpaceGrant::parse`] builds one, so holding a `SpaceGrant` means the
/// granted scope named this reader's space type for this account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceGrant {
    collections: Vec<String>,
    manage: Vec<String>,
}

impl SpaceGrant {
    /// Find the private-feeds space in a granted scope string, for `did`.
    ///
    /// - The token must be `space:` + [`SPACE_TYPE`], with or without a query.
    /// - `collection=` and `manage=` are read. `action=` (which the PDS strips)
    ///   and any parameter this doesn't know (round b's messages show `skey=`)
    ///   are ignored, so a PDS adding one doesn't silently revoke the feature.
    /// - `authority=` must be absent or equal to `did`. A grant over someone
    ///   else's space is not this account's private library.
    ///
    /// `None` means no usable grant: no token, another type, or another
    /// authority.
    pub fn parse(granted: &str, did: &str) -> Option<Self> {
        // **Every usable token counts, merged.** A PDS may split one grant
        // across several tokens of the type; reading only the first would
        // drop what the others allow. A token naming another authority adds
        // nothing, and doesn't void the rest.
        let mut grant: Option<SpaceGrant> = None;
        for token in granted.split_whitespace() {
            if let Some(found) = Self::parse_token(token, did) {
                let merged = grant.get_or_insert_with(|| SpaceGrant {
                    collections: Vec::new(),
                    manage: Vec::new(),
                });
                merged.collections.extend(found.collections);
                merged.manage.extend(found.manage);
            }
        }
        grant
    }

    /// One `space:` token, if it names [`SPACE_TYPE`] for `did`.
    fn parse_token(token: &str, did: &str) -> Option<Self> {
        let rest = token.strip_prefix("space:")?;
        let (space_type, query) = rest.split_once('?').unwrap_or((rest, ""));
        if space_type != SPACE_TYPE {
            return None;
        }
        let mut grant = SpaceGrant {
            collections: Vec::new(),
            manage: Vec::new(),
        };
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            match &*key {
                "authority" if value != did => return None,
                "collection" => grant.collections.push(value.into_owned()),
                "manage" => grant.manage.push(value.into_owned()),
                _ => {}
            }
        }
        Some(grant)
    }

    /// Whether records of `collection` may be written in the space.
    pub fn covers(&self, collection: &str) -> bool {
        self.collections.iter().any(|c| c == collection)
    }

    /// Whether the space itself may be created (opt-in).
    pub fn may_create_space(&self) -> bool {
        self.manage.iter().any(|m| m == "create")
    }

    /// Whether the space itself may be deleted (opt-out).
    pub fn may_delete_space(&self) -> bool {
        self.manage.iter().any(|m| m == "delete")
    }

    /// Whether every collection a private feed writes is covered: its
    /// subscription, read state and saved entries.
    ///
    /// **Not folders**, deliberately. v1 writes no folder into the space (a
    /// private subscription may sit in an existing public folder, §1), so a
    /// grant without `folder` is complete for v1. The request asks for it so a
    /// later "private folder" needs no new consent; whatever writes the first
    /// one must check `covers(nsid::FOLDER)` itself.
    pub fn covers_private_feeds(&self) -> bool {
        [nsid::SUBSCRIPTION, nsid::READ_STATE, nsid::SAVED]
            .iter()
            .all(|c| self.covers(c))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DID: &str = "did:plc:vxwgn77hp5ikvbiggm5es3rv";

    /// What bsky.social granted for round b's request (spike P2): every
    /// `action=` dropped, `authority=` added, the collections reordered.
    fn round_b_granted() -> String {
        format!(
            "atproto transition:generic space:community.lexicon.rss.library\
             ?authority={DID}\
             &collection=community.lexicon.rss.folder&collection=community.lexicon.rss.readState\
             &collection=community.lexicon.rss.saved&collection=community.lexicon.rss.subscription\
             &manage=create&manage=delete"
        )
    }

    /// The scope is one token (whitespace would split it into several scopes),
    /// names the space type, and asks for every collection the reader writes.
    #[test]
    fn private_feeds_scope_is_one_complete_token() {
        assert!(!PRIVATE_FEEDS_SCOPE.contains(char::is_whitespace));
        assert!(PRIVATE_FEEDS_SCOPE.starts_with(&format!("space:{SPACE_TYPE}?")));
        for nsid in [
            nsid::SUBSCRIPTION,
            nsid::FOLDER,
            nsid::SAVED,
            nsid::READ_STATE,
        ] {
            assert!(
                PRIVATE_FEEDS_SCOPE.contains(&format!("collection={nsid}")),
                "missing {nsid}"
            );
        }
        assert!(PRIVATE_FEEDS_SCOPE.contains("manage=create&manage=delete"));
    }

    #[test]
    fn round_b_granted_scope_parses_to_a_full_grant() {
        let grant = SpaceGrant::parse(&round_b_granted(), DID).expect("round b's grant");
        assert!(grant.covers_private_feeds());
        assert!(grant.covers(nsid::FOLDER));
        assert!(grant.may_create_space());
        assert!(grant.may_delete_space());
        assert!(!grant.covers("app.bsky.feed.post"));
    }

    /// The request string parses too: no `authority=`, `action=` present.
    #[test]
    fn the_requested_scope_parses_without_authority() {
        let grant = SpaceGrant::parse(&format!("{BASE_SCOPE} {PRIVATE_FEEDS_SCOPE}"), DID)
            .expect("the request shape");
        assert!(grant.covers_private_feeds());
        assert!(grant.may_create_space());
    }

    /// A parameter the PDS adds later (`skey=` appears in round b's messages)
    /// is ignored rather than voiding the grant.
    #[test]
    fn unknown_parameters_are_ignored() {
        let granted =
            round_b_granted().replace("&manage=create", "&skey=self&future=1&manage=create");
        let grant = SpaceGrant::parse(&granted, DID).expect("still a grant");
        assert!(grant.covers_private_feeds());
        assert!(grant.may_create_space());
    }

    /// A refresh answers with whatever scope the server now grants. Without
    /// the space token there is no grant (P10).
    #[test]
    fn a_scope_without_the_space_token_is_no_grant() {
        assert_eq!(SpaceGrant::parse(BASE_SCOPE, DID), None);
        assert_eq!(SpaceGrant::parse("", DID), None);
        assert_eq!(SpaceGrant::parse("atproto", DID), None);
    }

    #[test]
    fn a_foreign_authority_is_no_grant() {
        let granted = round_b_granted().replace(DID, "did:plc:someoneelse");
        assert_eq!(SpaceGrant::parse(&granted, DID), None);
    }

    /// Any `authority=` that isn't this account voids the token, even next to
    /// one that is.
    #[test]
    fn a_second_foreign_authority_is_no_grant() {
        let granted = round_b_granted().replace(
            &format!("authority={DID}"),
            &format!("authority={DID}&authority=did:plc:someoneelse"),
        );
        assert_eq!(SpaceGrant::parse(&granted, DID), None);
    }

    /// A grant split across tokens is merged: each adds what it allows.
    #[test]
    fn tokens_of_the_type_are_merged() {
        let granted = [
            BASE_SCOPE.to_string(),
            format!(
                "space:{SPACE_TYPE}?authority={DID}&collection={}",
                nsid::SUBSCRIPTION
            ),
            format!(
                "space:{SPACE_TYPE}?collection={}&collection={}&manage=create",
                nsid::SAVED,
                nsid::READ_STATE
            ),
        ]
        .join(" ");
        let grant = SpaceGrant::parse(&granted, DID).expect("a grant");
        assert!(grant.covers_private_feeds());
        assert!(grant.may_create_space());
    }

    /// A token for someone else's space adds nothing, and doesn't void this
    /// account's own token.
    #[test]
    fn a_foreign_token_beside_ours_is_ignored() {
        let ours = round_b_granted();
        let foreign = format!(
            "space:{SPACE_TYPE}?authority=did:plc:someoneelse&collection=app.bsky.feed.post"
        );
        for granted in [format!("{ours} {foreign}"), format!("{foreign} {ours}")] {
            let grant = SpaceGrant::parse(&granted, DID).expect("our grant survives");
            assert!(grant.covers_private_feeds());
            assert!(!grant.covers("app.bsky.feed.post"));
        }
    }

    /// Another space type, or a type that merely starts with ours, is not ours.
    #[test]
    fn another_space_type_is_no_grant() {
        for other in [
            "space:community.lexicon.rss.other?collection=community.lexicon.rss.saved",
            "space:community.lexicon.rss.library2?collection=community.lexicon.rss.saved",
            "space:community.lexicon.rss.librar?collection=community.lexicon.rss.saved",
            "repo:community.lexicon.rss.library?collection=community.lexicon.rss.saved",
        ] {
            assert_eq!(
                SpaceGrant::parse(&format!("{BASE_SCOPE} {other}"), DID),
                None,
                "{other}"
            );
        }
    }

    /// The bare token (round c's request) is a grant with no collections: it
    /// names the space but covers nothing a private feed writes.
    #[test]
    fn the_bare_token_covers_nothing() {
        let grant = SpaceGrant::parse(&format!("{BASE_SCOPE} space:{SPACE_TYPE}"), DID)
            .expect("the token is there");
        assert!(!grant.covers_private_feeds());
        assert!(!grant.may_create_space());
    }

    /// A collection granted under `action=`-free percent-encoding still counts:
    /// the query is form-decoded, not matched as text.
    #[test]
    fn percent_encoded_values_are_decoded() {
        let granted = round_b_granted().replace(
            "collection=community.lexicon.rss.saved",
            "collection=community%2Elexicon%2Erss%2Esaved",
        );
        let grant = SpaceGrant::parse(&granted, DID).expect("a grant");
        assert!(grant.covers(nsid::SAVED));
    }
}
