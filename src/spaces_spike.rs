//! `featherreader --spaces-spike <did>`: one-off probes of atproto **spaces**
//! (permissioned data, public beta 2026-12-01) against a live PDS.
//!
//! **Spike code. Not for `main`.** It exists to answer, against a live PDS, the
//! questions the spaces documentation leaves open before FeatherReader's
//! private-feed design is frozen:
//!
//! | Probe | Question |
//! |---|---|
//! | P2 | Which scope did the PDS grant, against the one requested? |
//! | P3 | Does a session without a `space:` scope reach any space method, and how is it refused? |
//! | P4 | Do space calls work through the existing DPoP transport (proof, `ath`, nonce)? |
//! | P5 | Which `createSpace` body is accepted for a personal space? |
//! | P6 | Is an unpublished space type (`community.lexicon.rss.library`) accepted? |
//! | P7 | Do create, get, list and put work for a `subscription` record in the space? |
//! | P8 | Does the grant cover a collection the space type does not declare? |
//! | P9 | Is the record invisible to every unauthenticated read? |
//! | P10 | Does the grant survive a refresh? (Run again after the printed expiry.) |
//! | P11 | Does the authorization server advertise spaces, and how does `listSpaces` answer? |
//! | P12 | Do `deleteRecord` and, with `--cleanup`, `deleteSpace` clean up? |
//!
//! P1 (the published client metadata carries a `space:` scope) is answered by
//! the sign-in itself: if the operator could sign in with the wider
//! `FEATHERREADER_OAUTH_SCOPE`, the PDS accepted the metadata.
//!
//! **What it writes.** One test subscription (a fake private-feed URL, never
//! fetched) into a personal space in the signed-in account's repo, plus one
//! record in an undeclared collection if the PDS allows it. Every record it
//! creates it deletes again. The space itself stays unless `--cleanup` is
//! passed, so the four scope rounds can run against it in turn.
//!
//! **Deliberately bypasses the vetting layer** ([`crate::vetted`]): the record
//! carries a URL that the public writers refuse by design, because a private
//! feed URL is exactly what spaces are for. Nothing outside this module can
//! reach these writes.
//!
//! **Captures.** Every request and response goes to `<out>/NN-name.json`:
//! method, NSID, URL, request body, status and response body. The access token
//! and the DPoP proof travel only in headers, which are never captured.
//!
//! **Run it while nobody is using the account in a browser.** The running app
//! and this process share the session row; a refresh in both at once is caught
//! by the store's compare-and-swap, but the loser's call fails.
//!
//! # Running it
//!
//! In Docker on a laptop, with the kit in `spike/` (see `spike/README.md`):
//! it builds the image, runs the app as atproto's loopback dev client (no
//! published metadata, no tunnel), and drives the rounds below. By hand:
//!
//! ```text
//! docker exec fr-spike /app/featherreader --spaces-spike did:plc:… [--cleanup]
//! ```
//!
//! # The rounds
//!
//! Each round: start the app with that round's `FEATHERREADER_OAUTH_SCOPE`
//! (`spike/rounds/*.env`), sign in with the test account, run the command,
//! sign out. Every round keeps `transition:generic` so the app itself still
//! works while signed in. The dev client's `client_id` carries the scope, so
//! the PDS sees each round as a different client and no grant carries over.
//!
//! | Round | Scope | Consent | Command |
//! |---|---|---|---|
//! | A | `atproto transition:generic` | as asked | `--spaces-spike <did>` |
//! | B | A + [`ROUND_B_SPACE_SCOPE`] | as asked | `--spaces-spike <did>` |
//! | C | A + `space:community.lexicon.rss.library` | as asked | `--spaces-spike <did>` |
//! | D | as B | spaces box unticked | `--spaces-spike <did>` |
//! | cleanup | as B | as asked | `--spaces-spike <did> --cleanup` |
//!
//! B runs before C because C's bare scope has no `manage=create`: C tests the
//! defaults against the space B left. The cleanup round deletes it.

/// Round B's space scope: everything explicit, so no answer depends on the
/// PDS resolving the unpublished space type's declared collections.
pub const ROUND_B_SPACE_SCOPE: &str = "space:community.lexicon.rss.library\
?manage=create&manage=delete\
&action=read&action=create&action=update&action=delete\
&collection=community.lexicon.rss.subscription&collection=community.lexicon.rss.folder\
&collection=community.lexicon.rss.saved&collection=community.lexicon.rss.readState";

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context as _, Result};
use serde_json::{json, Value};

use crate::oauth;
use crate::oauth::request::{DpopBody, DpopRequest, Retry};
use crate::AppState;

/// The flag that selects this mode.
pub const FLAG: &str = "--spaces-spike";
const SPACE_TYPE_FLAG: &str = "--space-type";
const OUT_FLAG: &str = "--out";
const CLEANUP_FLAG: &str = "--cleanup";

/// The space type the plan proposes: in the records' own namespace, and
/// unpublished. P6 is whether a PDS accepts that.
pub const DEFAULT_SPACE_TYPE: &str = "community.lexicon.rss.library";
/// `literal:self` in the proposed declaration: one space per account.
const SKEY: &str = "self";
const SUBSCRIPTION: &str = crate::lexicon::nsid::SUBSCRIPTION;
/// A collection the proposed space type does not declare (P8).
const UNDECLARED: &str = "community.lexicon.rss.spikeUndeclared";
/// The personal-space policy, per proposal 0016. Its `$type` as the union
/// discriminator is inferred from the lexicons, not quoted from an example;
/// P5 is partly the test of it.
const PERSONAL_POLICY: &str = "com.atproto.personalspace.policy";

/// A captured response body larger than this is stored truncated, unparsed.
/// Error documents and single records are a few hundred bytes.
const CAPTURE_LIMIT: usize = 64 * 1024;
/// Pages of the anonymous public `listRecords` walk in P9.
const MAX_PUBLIC_PAGES: usize = 10;

/// What the operator asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub did: String,
    pub space_type: String,
    pub out: Option<PathBuf>,
    pub cleanup: bool,
}

/// `None` when the flag is absent. Skips `argv[0]`, like the other maintenance
/// flags: a binary installed at a path containing the flag must not run this.
pub fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Option<Result<Options>> {
    let args: Vec<String> = args.into_iter().skip(1).collect();
    let at = args.iter().position(|a| a == FLAG)?;
    Some(parse_rest(&args, at))
}

fn parse_rest(args: &[String], at: usize) -> Result<Options> {
    let did = args
        .get(at + 1)
        .filter(|d| !d.starts_with("--"))
        .context("usage: --spaces-spike <did> [--space-type <nsid>] [--out <dir>] [--cleanup]")?;
    if !is_did(did) {
        bail!("{did:?} is not a DID");
    }
    let value_of = |flag: &str| -> Result<Option<String>> {
        match args.iter().position(|a| a == flag) {
            None => Ok(None),
            Some(i) => args
                .get(i + 1)
                .filter(|v| !v.starts_with("--"))
                .cloned()
                .map(Some)
                .with_context(|| format!("{flag} needs a value")),
        }
    };
    let space_type = value_of(SPACE_TYPE_FLAG)?.unwrap_or_else(|| DEFAULT_SPACE_TYPE.into());
    if !is_nsid(&space_type) {
        bail!("{space_type:?} is not an NSID");
    }
    Ok(Options {
        did: did.clone(),
        space_type,
        out: value_of(OUT_FLAG)?.map(PathBuf::from),
        cleanup: args.iter().any(|a| a == CLEANUP_FLAG),
    })
}

/// `did:<method>:<id>`, characters from the DID syntax only. Enough to keep
/// the value out of trouble in a URL; the PDS is the authority on the rest.
fn is_did(s: &str) -> bool {
    let mut parts = s.splitn(3, ':');
    let (Some("did"), Some(method), Some(id)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    !method.is_empty()
        && method.bytes().all(|b| b.is_ascii_lowercase())
        && !id.is_empty()
        && s.len() <= 2048
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:%-".contains(&b))
}

/// Three or more `.`-separated segments of ASCII letters, digits and hyphens.
fn is_nsid(s: &str) -> bool {
    let segments: Vec<&str> = s.split('.').collect();
    s.len() <= 317
        && segments.len() >= 3
        && segments.iter().all(|seg| {
            !seg.is_empty()
                && seg.len() <= 63
                && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// One probe's result, as printed and captured.
#[derive(Debug, Clone)]
struct Outcome {
    probe: &'static str,
    name: String,
    /// What a pass would look like, for the operator reading the table.
    expect: &'static str,
    status: Option<u16>,
    /// The XRPC `error` field, or the transport error.
    error: Option<String>,
    body: Value,
    note: String,
}

impl Outcome {
    fn ok(&self) -> bool {
        self.status.is_some_and(|s| (200..300).contains(&s))
    }
    fn error_is(&self, kind: &str) -> bool {
        self.error.as_deref() == Some(kind)
    }
}

struct Spike<'a> {
    state: &'a AppState,
    session: oauth::store::OAuthSession,
    key: oauth::keys::SigningKey,
    out: PathBuf,
    seq: usize,
    results: Vec<Outcome>,
    /// Authenticated calls made, answered 2xx, and refused with a DPoP error (P4).
    authed_calls: usize,
    authed_ok: usize,
    dpop_errors: usize,
}

/// Run the probes. The exit code: 0 when every probe ran (a refusal from the
/// PDS is a result, not a failure), 2 when the spike could not start.
pub async fn run(state: &AppState, opts: &Options) -> i32 {
    match run_inner(state, opts).await {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("spaces-spike: could not run: {err:#}");
            2
        }
    }
}

async fn run_inner(state: &AppState, opts: &Options) -> Result<()> {
    let (session, key) = state
        .repo()
        .rust_parts(&opts.did)
        .await
        .with_context(|| format!("loading the session for {}", opts.did))?;

    let out = match &opts.out {
        Some(dir) => dir.clone(),
        None => default_out_dir(&state.config.db_path),
    };
    std::fs::create_dir_all(&out).with_context(|| format!("creating {}", out.display()))?;

    let mut spike = Spike {
        state,
        session,
        key,
        out,
        seq: 0,
        results: Vec::new(),
        authed_calls: 0,
        authed_ok: 0,
        dpop_errors: 0,
    };
    spike.probes(opts).await;
    spike.report(opts)
}

fn default_out_dir(db_path: &Path) -> PathBuf {
    let base = db_path.parent().unwrap_or_else(|| Path::new("."));
    base.join("spaces-spike")
        .join(crate::time::now().as_second().to_string())
}

impl Spike<'_> {
    async fn probes(&mut self, opts: &Options) {
        let did = self.session.sub.clone();
        let space_type = opts.space_type.as_str();

        // P2: the grant, before any call.
        let requested = self.state.config.oauth.scope.clone();
        let granted = self.session.granted_scope.clone();
        let space_grants: Vec<&str> = granted
            .split_whitespace()
            .filter(|s| s.starts_with("space:"))
            .collect();
        self.record(Outcome {
            probe: "P2",
            name: "granted scope".into(),
            expect: "the space: scope requested, unless consent declined it",
            status: None,
            error: None,
            body: json!({ "requested": requested, "granted": granted }),
            note: if space_grants.is_empty() {
                "no space: scope granted".into()
            } else {
                format!("space grants: {}", space_grants.join(" "))
            },
        });

        // P11: what the authorization server says about itself.
        let issuer = self.session.issuer.trim_end_matches('/').to_string();
        let o = self
            .anon_get(
                "P11",
                "AS metadata",
                "spaces not advertised (as of bsky.social on 2026-12-01)",
                &format!("{issuer}/.well-known/oauth-authorization-server"),
            )
            .await;
        let scopes = o
            .body
            .get("scopes_supported")
            .cloned()
            .unwrap_or(Value::Null);
        self.annotate(format!("scopes_supported: {scopes}"));

        // P3 / P11: the cheapest authenticated space call.
        self.get(
            "P3",
            "listSpaces",
            "200 with a space: grant; the refusal's shape without one",
            "com.atproto.space.listSpaces",
            &[("spaceType", space_type), ("spaceDid", &did)],
        )
        .await;

        // P5 / P6: the personal space.
        let mut space = format!("at:space/{did}/{space_type}/{SKEY}");
        let created = self
            .post(
                "P5",
                "createSpace (skey=self)",
                "200, or SpaceAlreadyExists on a re-run",
                "com.atproto.space.createSpace",
                json!({
                    "spaceType": space_type,
                    "skey": SKEY,
                    "policy": { "$type": PERSONAL_POLICY },
                }),
            )
            .await;
        if let Some(s) = created.body.get("space").and_then(Value::as_str) {
            space = s.to_string();
        }
        let have_space = created.ok() || created.error_is("SpaceAlreadyExists");
        if !have_space && created.status.is_some() {
            // The second body shape: let the PDS choose the key. Tells "skey is
            // wrong for a literal:self type" from "the type is refused".
            let retry = self
                .post(
                    "P5",
                    "createSpace (no skey)",
                    "only run when the first shape was refused",
                    "com.atproto.space.createSpace",
                    json!({ "spaceType": space_type, "policy": { "$type": PERSONAL_POLICY } }),
                )
                .await;
            if let Some(s) = retry.body.get("space").and_then(Value::as_str) {
                space = s.to_string();
            }
        }
        self.annotate_p6(space_type);

        // P7: the record lifecycle, in the space.
        let record = json!({
            "$type": SUBSCRIPTION,
            "url": "https://feeds.invalid/spaces-spike/private.xml?token=SPIKE-NOT-A-SECRET",
            "title": "spaces spike",
            "createdAt": crate::time::now_rfc3339(),
        });
        let made = self
            .post(
                "P7",
                "createRecord (subscription)",
                "200 with an at:space uri",
                "com.atproto.space.createRecord",
                json!({ "space": space, "repo": did, "collection": SUBSCRIPTION, "record": record }),
            )
            .await;
        let rkey = made
            .body
            .get("uri")
            .and_then(Value::as_str)
            .and_then(|u| u.rsplit('/').next())
            .map(str::to_string);

        if let Some(rkey) = rkey.as_deref() {
            self.get(
                "P7",
                "getRecord (own repo)",
                "200 with the record",
                "com.atproto.space.getRecord",
                &[
                    ("space", &space),
                    ("repo", &did),
                    ("collection", SUBSCRIPTION),
                    ("rkey", rkey),
                ],
            )
            .await;
            self.get(
                "P7",
                "listRecords (own repo)",
                "200 listing the record",
                "com.atproto.space.listRecords",
                &[
                    ("space", &space),
                    ("repo", &did),
                    ("collection", SUBSCRIPTION),
                    ("limit", "50"),
                ],
            )
            .await;
            let mut updated = record.clone();
            updated["title"] = json!("spaces spike (put)");
            self.post(
                "P7",
                "putRecord",
                "200",
                "com.atproto.space.putRecord",
                json!({
                    "space": space, "repo": did, "collection": SUBSCRIPTION,
                    "rkey": rkey, "record": updated,
                }),
            )
            .await;

            // P9: nothing about it is public.
            let pds = self.session.aud.trim_end_matches('/').to_string();
            self.anon_get(
                "P9",
                "public repo.getRecord",
                "RecordNotFound",
                &xrpc_url(
                    &pds,
                    "com.atproto.repo.getRecord",
                    &[("repo", &did), ("collection", SUBSCRIPTION), ("rkey", rkey)],
                ),
            )
            .await;
            self.public_listing_excludes(&pds, &did, rkey).await;
            self.anon_get(
                "P9",
                "sync.getRecord",
                "not 200",
                &xrpc_url(
                    &pds,
                    "com.atproto.sync.getRecord",
                    &[("did", &did), ("collection", SUBSCRIPTION), ("rkey", rkey)],
                ),
            )
            .await;
            self.anon_get(
                "P9",
                "space.getRecord, no auth",
                "401",
                &xrpc_url(
                    &pds,
                    "com.atproto.space.getRecord",
                    &[
                        ("space", &space),
                        ("repo", &did),
                        ("collection", SUBSCRIPTION),
                        ("rkey", rkey),
                    ],
                ),
            )
            .await;
        } else {
            self.skip("P7", "get, list, put", "createRecord returned no uri");
            self.skip("P9", "public reads", "no record to look for");
        }

        // P8: a collection the type does not declare.
        let undeclared = self
            .post(
                "P8",
                "createRecord (undeclared collection)",
                "refused if the grant is limited to the type's collections",
                "com.atproto.space.createRecord",
                json!({
                    "space": space, "repo": did, "collection": UNDECLARED,
                    "record": { "$type": UNDECLARED, "createdAt": crate::time::now_rfc3339() },
                    "validate": false,
                }),
            )
            .await;
        if let Some(k) = undeclared
            .body
            .get("uri")
            .and_then(Value::as_str)
            .and_then(|u| u.rsplit('/').next())
            .map(str::to_string)
        {
            self.post(
                "P12",
                "deleteRecord (undeclared)",
                "200",
                "com.atproto.space.deleteRecord",
                json!({ "space": space, "repo": did, "collection": UNDECLARED, "rkey": k }),
            )
            .await;
        }

        // P12: clean up.
        if let Some(rkey) = rkey.as_deref() {
            self.post(
                "P12",
                "deleteRecord",
                "200",
                "com.atproto.space.deleteRecord",
                json!({ "space": space, "repo": did, "collection": SUBSCRIPTION, "rkey": rkey }),
            )
            .await;
            self.get(
                "P12",
                "getRecord after delete",
                "RecordNotFound",
                "com.atproto.space.getRecord",
                &[
                    ("space", &space),
                    ("repo", &did),
                    ("collection", SUBSCRIPTION),
                    ("rkey", rkey),
                ],
            )
            .await;
        }
        if opts.cleanup {
            self.post(
                "P12",
                "deleteSpace",
                "200",
                "com.atproto.space.deleteSpace",
                json!({ "space": space }),
            )
            .await;
            self.get(
                "P12",
                "listSpaces after deleteSpace",
                "the space is gone",
                "com.atproto.space.listSpaces",
                &[("spaceType", space_type), ("spaceDid", &did)],
            )
            .await;
        }

        // P4 and P10 summarise what already ran.
        let summary = format!(
            "{} of {} authenticated calls answered 2xx; DPoP errors: {}",
            self.authed_ok, self.authed_calls, self.dpop_errors
        );
        self.record(Outcome {
            probe: "P4",
            name: "DPoP transport".into(),
            expect: "no DPoP or nonce errors",
            status: None,
            error: None,
            body: Value::Null,
            note: summary,
        });
        let expiry = self
            .session
            .expires_at
            .map(|t| t.to_string())
            .unwrap_or_else(|| "unknown".into());
        self.record(Outcome {
            probe: "P10",
            name: "grant across refresh".into(),
            expect: "the same granted scope after the access token's expiry",
            status: None,
            error: None,
            body: json!({ "expires_at": self.session.expires_at, "granted": self.session.granted_scope }),
            note: format!("run again after unix {expiry} and compare P2"),
        });
    }

    /// P6 has no call of its own: it is read off P5.
    fn annotate_p6(&mut self, space_type: &str) {
        let p5: Vec<&Outcome> = self.results.iter().filter(|o| o.probe == "P5").collect();
        let accepted = p5
            .iter()
            .any(|o| o.ok() || o.error_is("SpaceAlreadyExists"));
        let errors: Vec<String> = p5.iter().filter_map(|o| o.error.clone()).collect();
        let note = if accepted {
            format!("{space_type} accepted")
        } else if p5.iter().all(|o| o.status.is_none()) {
            "no answer from the PDS".into()
        } else {
            format!("{space_type} refused: {}", errors.join(", "))
        };
        self.record(Outcome {
            probe: "P6",
            name: "unpublished space type".into(),
            expect: "accepted, or a refusal naming the type",
            status: None,
            error: None,
            body: Value::Null,
            note,
        });
    }

    /// P9's listing check: the record's key appears on no page of the public
    /// `listRecords` for the collection.
    async fn public_listing_excludes(&mut self, pds: &str, did: &str, rkey: &str) {
        let mut cursor: Option<String> = None;
        let mut seen = 0usize;
        let mut found = false;
        let mut pages = 0usize;
        while pages < MAX_PUBLIC_PAGES {
            pages += 1;
            let mut params = vec![
                ("repo", did),
                ("collection", SUBSCRIPTION),
                ("limit", "100"),
            ];
            if let Some(c) = cursor.as_deref() {
                params.push(("cursor", c));
            }
            let url = xrpc_url(pds, "com.atproto.repo.listRecords", &params);
            let (status, body, error) = self.fetch_anon(&url).await;
            let records = body.get("records").and_then(Value::as_array);
            seen += records.map_or(0, Vec::len);
            found |= records.is_some_and(|rs| {
                rs.iter().any(|r| {
                    r.get("uri")
                        .and_then(Value::as_str)
                        .is_some_and(|u| u.ends_with(&format!("/{rkey}")))
                })
            });
            if pages == 1 {
                self.capture(
                    "public listRecords (page 1)",
                    "GET",
                    &url,
                    &Value::Null,
                    status,
                    &body,
                );
            }
            cursor = body
                .get("cursor")
                .and_then(Value::as_str)
                .map(str::to_string);
            if error.is_some() || cursor.is_none() || found {
                break;
            }
        }
        self.record(Outcome {
            probe: "P9",
            name: "public repo.listRecords".into(),
            expect: "the space record's rkey absent",
            status: None,
            error: None,
            body: Value::Null,
            note: format!(
                "rkey {} in {seen} public records over {pages} page(s){}",
                if found { "FOUND" } else { "absent" },
                if cursor.is_some() && !found {
                    " (walk stopped at the page cap)"
                } else {
                    ""
                }
            ),
        });
    }

    async fn get(
        &mut self,
        probe: &'static str,
        name: &str,
        expect: &'static str,
        nsid: &str,
        params: &[(&str, &str)],
    ) -> Outcome {
        let url = xrpc_url(&self.session.aud, nsid, params);
        self.authed(
            probe,
            name,
            expect,
            "GET",
            &url,
            DpopBody::Query,
            Value::Null,
        )
        .await
    }

    async fn post(
        &mut self,
        probe: &'static str,
        name: &str,
        expect: &'static str,
        nsid: &str,
        body: Value,
    ) -> Outcome {
        let url = xrpc_url(&self.session.aud, nsid, &[]);
        let bytes = serde_json::to_vec(&body).unwrap_or_default();
        self.authed(
            probe,
            name,
            expect,
            "POST",
            &url,
            DpopBody::Json(bytes),
            body,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn authed(
        &mut self,
        probe: &'static str,
        name: &str,
        expect: &'static str,
        method: &str,
        url: &str,
        body: DpopBody<'_>,
        request: Value,
    ) -> Outcome {
        let sent = oauth::request::send_with_dpop(
            &self.state.http,
            &self.state.db,
            &DpopRequest {
                endpoint: oauth::dpop::Endpoint::ResourceServer,
                url,
                key: &self.key,
                access_token: Some(&self.session.access_token),
                body,
                // Retried once on a nonce challenge, as the app's own repo
                // calls are. A duplicate createRecord would show in P7's list.
                retry: Retry::Allowed,
            },
        )
        .await;
        let outcome = match sent {
            Ok(o) => {
                let body = capture_body(&o.body);
                Outcome {
                    probe,
                    name: name.into(),
                    expect,
                    status: Some(o.status),
                    error: xrpc_error(&body, o.status),
                    body,
                    note: String::new(),
                }
            }
            Err(err) => Outcome {
                probe,
                name: name.into(),
                expect,
                status: None,
                error: Some(format!("transport: {err:#}")),
                body: Value::Null,
                note: String::new(),
            },
        };
        self.authed_calls += 1;
        if outcome.ok() {
            self.authed_ok += 1;
        }
        let dpop = |s: &str| s.to_ascii_lowercase().contains("dpop");
        if outcome.error.as_deref().is_some_and(dpop)
            || outcome
                .body
                .get("message")
                .and_then(Value::as_str)
                .is_some_and(dpop)
        {
            self.dpop_errors += 1;
        }
        self.capture(name, method, url, &request, outcome.status, &outcome.body);
        self.record(outcome.clone());
        outcome
    }

    async fn anon_get(
        &mut self,
        probe: &'static str,
        name: &str,
        expect: &'static str,
        url: &str,
    ) -> Outcome {
        let (status, body, transport) = self.fetch_anon(url).await;
        let outcome = Outcome {
            probe,
            name: name.into(),
            expect,
            status,
            error: transport.or_else(|| status.and_then(|s| xrpc_error(&body, s))),
            body,
            note: String::new(),
        };
        self.capture(
            name,
            "GET",
            url,
            &Value::Null,
            outcome.status,
            &outcome.body,
        );
        self.record(outcome.clone());
        outcome
    }

    /// An unauthenticated GET through the SSRF guard, as the app's own anonymous
    /// reads of publishers' PDSes are made.
    async fn fetch_anon(&self, url: &str) -> (Option<u16>, Value, Option<String>) {
        let resp = match crate::net::guarded_get_no_privacy(&self.state.http, url, &[]).await {
            Ok(r) => r,
            Err(err) => return (None, Value::Null, Some(format!("transport: {err:#}"))),
        };
        let status = resp.status().as_u16();
        match crate::net::read_capped(resp).await {
            Ok(bytes) => (Some(status), capture_body(&bytes), None),
            Err(err) => (Some(status), Value::Null, Some(format!("body: {err:#}"))),
        }
    }

    fn annotate(&mut self, note: String) {
        if let Some(last) = self.results.last_mut() {
            last.note = note;
        }
    }

    fn skip(&mut self, probe: &'static str, name: &str, why: &str) {
        self.record(Outcome {
            probe,
            name: name.into(),
            expect: "",
            status: None,
            error: None,
            body: Value::Null,
            note: format!("skipped: {why}"),
        });
    }

    fn record(&mut self, o: Outcome) {
        self.results.push(o);
    }

    /// Write one exchange to `<out>/NN-name.json`. Best-effort: a capture that
    /// cannot be written is reported, and the probes carry on.
    fn capture(
        &mut self,
        name: &str,
        method: &str,
        url: &str,
        request: &Value,
        status: Option<u16>,
        response: &Value,
    ) {
        self.seq += 1;
        let slug: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        let path = self
            .out
            .join(format!("{:02}-{}.json", self.seq, slug.trim_matches('-')));
        let doc = json!({
            "method": method,
            "url": url,
            "request": request,
            "status": status,
            "response": response,
        });
        let text = serde_json::to_string_pretty(&doc).unwrap_or_default();
        if let Err(err) = std::fs::write(&path, text) {
            eprintln!("spaces-spike: could not write {}: {err}", path.display());
        }
    }

    fn report(&self, opts: &Options) -> Result<()> {
        let mut table = String::new();
        let _ = writeln!(
            table,
            "| Probe | Check | Status | Error | Expected | Note |\n|---|---|---|---|---|---|"
        );
        for o in &self.results {
            let _ = writeln!(
                table,
                "| {} | {} | {} | {} | {} | {} |",
                o.probe,
                cell(&o.name),
                o.status.map_or("-".into(), |s| s.to_string()),
                cell(o.error.as_deref().unwrap_or("-")),
                cell(o.expect),
                cell(&o.note),
            );
        }
        let header = format!(
            "# spaces spike\n\n- did: {}\n- pds: {}\n- space type: {}\n- requested scope: {}\n- granted scope: {}\n- cleanup: {}\n\n",
            self.session.sub,
            self.session.aud,
            opts.space_type,
            self.state.config.oauth.scope,
            self.session.granted_scope,
            opts.cleanup,
        );
        let path = self.out.join("results.md");
        std::fs::write(&path, format!("{header}{table}"))
            .with_context(|| format!("writing {}", path.display()))?;
        println!("{header}{table}");
        println!(
            "spaces-spike: done probes={} captures={}",
            self.results.len(),
            self.out.display()
        );
        Ok(())
    }
}

/// `{pds}/xrpc/{nsid}?…`, with every parameter percent-encoded.
fn xrpc_url(pds: &str, nsid: &str, params: &[(&str, &str)]) -> String {
    let base = format!("{}/xrpc/{nsid}", pds.trim_end_matches('/'));
    match url::Url::parse(&base) {
        Ok(mut u) => {
            if !params.is_empty() {
                u.query_pairs_mut().extend_pairs(params);
            }
            u.into()
        }
        Err(_) => base,
    }
}

/// The response as JSON when it is small enough to parse, else its start as text.
fn capture_body(bytes: &[u8]) -> Value {
    if bytes.is_empty() {
        return Value::Null;
    }
    if bytes.len() <= CAPTURE_LIMIT {
        if let Ok(v) = serde_json::from_slice(bytes) {
            return v;
        }
    }
    let end = bytes.len().min(CAPTURE_LIMIT);
    json!({
        "unparsed": String::from_utf8_lossy(&bytes[..end]),
        "bytes": bytes.len(),
    })
}

/// The XRPC error, as `Kind` or `Kind: message`, for a non-2xx answer.
fn xrpc_error(body: &Value, status: u16) -> Option<String> {
    if (200..300).contains(&status) {
        return None;
    }
    let kind = body
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("Unknown");
    Some(kind.to_string())
}

/// A table cell: no pipes or newlines, and bounded.
fn cell(s: &str) -> String {
    let flat: String = s
        .chars()
        .map(|c| {
            if c == '|' || c == '\n' || c == '\r' {
                ' '
            } else {
                c
            }
        })
        .collect();
    if flat.chars().count() > 120 {
        let cut: String = flat.chars().take(117).collect();
        format!("{cut}...")
    } else {
        flat
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn absent_flag_is_none() {
        assert!(parse_args(args(&["/app/featherreader"])).is_none());
        assert!(parse_args(args(&["/app/featherreader", "--revoke-all-sessions"])).is_none());
    }

    #[test]
    fn the_flag_is_an_argument_not_the_program_path() {
        assert!(parse_args(args(&["--spaces-spike"])).is_none());
    }

    #[test]
    fn defaults() {
        let o = parse_args(args(&["bin", "--spaces-spike", "did:plc:abc123"]))
            .unwrap()
            .unwrap();
        assert_eq!(
            o,
            Options {
                did: "did:plc:abc123".into(),
                space_type: DEFAULT_SPACE_TYPE.into(),
                out: None,
                cleanup: false,
            }
        );
    }

    #[test]
    fn every_option() {
        let o = parse_args(args(&[
            "bin",
            "--spaces-spike",
            "did:web:example.com",
            "--space-type",
            "com.example.reader.library",
            "--out",
            "/tmp/x",
            "--cleanup",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(o.space_type, "com.example.reader.library");
        assert_eq!(o.out, Some(PathBuf::from("/tmp/x")));
        assert!(o.cleanup);
    }

    #[test]
    fn a_missing_or_bad_did_is_refused() {
        assert!(parse_args(args(&["bin", "--spaces-spike"]))
            .unwrap()
            .is_err());
        assert!(parse_args(args(&["bin", "--spaces-spike", "--cleanup"]))
            .unwrap()
            .is_err());
        for bad in [
            "alice.bsky.social",
            "did:plc:",
            "did::x",
            "did:plc:a/b",
            "did:plc:a?b",
        ] {
            assert!(
                parse_args(args(&["bin", "--spaces-spike", bad]))
                    .unwrap()
                    .is_err(),
                "accepted {bad:?}"
            );
        }
    }

    #[test]
    fn a_bad_space_type_is_refused() {
        for bad in ["library", "a.b", "a..b.c", "a.b/c.d"] {
            assert!(
                parse_args(args(&[
                    "bin",
                    "--spaces-spike",
                    "did:plc:a",
                    "--space-type",
                    bad
                ]))
                .unwrap()
                .is_err(),
                "accepted {bad:?}"
            );
        }
        assert!(parse_args(args(&[
            "bin",
            "--spaces-spike",
            "did:plc:a",
            "--space-type"
        ]))
        .unwrap()
        .is_err());
    }

    #[test]
    fn urls_encode_every_parameter() {
        let u = xrpc_url(
            "https://pds.example/",
            "com.atproto.space.getRecord",
            &[
                ("space", "at:space/did:plc:a/x.y.z/self"),
                ("rkey", "a&b=c"),
            ],
        );
        assert_eq!(
            u,
            "https://pds.example/xrpc/com.atproto.space.getRecord?\
             space=at%3Aspace%2Fdid%3Aplc%3Aa%2Fx.y.z%2Fself&rkey=a%26b%3Dc"
        );
        assert_eq!(
            xrpc_url("https://pds.example", "com.atproto.space.createSpace", &[]),
            "https://pds.example/xrpc/com.atproto.space.createSpace"
        );
    }

    #[test]
    fn errors_are_read_only_from_non_success() {
        let body = json!({ "error": "SpaceNotFound", "message": "no" });
        assert_eq!(xrpc_error(&body, 400).as_deref(), Some("SpaceNotFound"));
        assert_eq!(xrpc_error(&body, 200), None);
        assert_eq!(xrpc_error(&Value::Null, 502).as_deref(), Some("Unknown"));
    }

    #[test]
    fn large_bodies_are_captured_truncated() {
        let big = vec![b'x'; CAPTURE_LIMIT + 10];
        let v = capture_body(&big);
        assert_eq!(v["bytes"], json!(CAPTURE_LIMIT + 10));
        assert_eq!(v["unparsed"].as_str().unwrap().len(), CAPTURE_LIMIT);
        assert_eq!(capture_body(b"{\"a\":1}"), json!({ "a": 1 }));
        assert_eq!(capture_body(b""), Value::Null);
    }

    #[test]
    fn cells_cannot_break_the_table() {
        assert_eq!(cell("a|b\nc"), "a b c");
        assert_eq!(cell(&"x".repeat(200)).chars().count(), 120);
    }
}

/// The whole probe sequence against a fake spaces-capable PDS: what is sent,
/// what is captured, and that no credential reaches the captures.
#[cfg(test)]
mod e2e {
    use super::*;
    use axum::http::StatusCode;
    use axum::response::IntoResponse as _;
    use std::sync::{Arc, Mutex};

    const DID: &str = "did:plc:spikee2e";
    const TOKEN: &str = "at-e2e-token-must-not-be-captured";

    #[derive(Clone, Debug)]
    struct Seen {
        nsid: String,
        body: Value,
        dpop: bool,
        authorization: Option<String>,
    }

    /// A fake PDS and authorization server on one loopback listener under a test
    /// hostname. Space records live in memory: one subscription at most, the
    /// undeclared collection refused, an unauthenticated space read refused.
    async fn spawn_spaces_pds() -> (String, Arc<Mutex<Vec<Seen>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let host = format!("pds-{}.spike.test", addr.port());
        crate::net::test_host_override(&host, addr);
        let base = format!("http://{host}:{}", addr.port());
        let seen: Arc<Mutex<Vec<Seen>>> = Default::default();
        let record: Arc<Mutex<Option<Value>>> = Default::default();
        let (sink, base2) = (seen.clone(), base.clone());
        let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
            let (sink, record, base) = (sink.clone(), record.clone(), base2.clone());
            async move {
                let (parts, body) = req.into_parts();
                let raw = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                let path = parts.uri.path().to_string();
                if path == "/.well-known/oauth-authorization-server" {
                    let doc = json!({ "issuer": base, "scopes_supported": ["atproto"] });
                    return (StatusCode::OK, axum::Json(doc)).into_response();
                }
                let nsid = path.strip_prefix("/xrpc/").unwrap().to_string();
                let body: Value = if raw.is_empty() {
                    Value::Null
                } else {
                    serde_json::from_slice(&raw).unwrap()
                };
                let header = |n: &str| {
                    parts
                        .headers
                        .get(n)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string)
                };
                let authorization = header("authorization");
                sink.lock().unwrap().push(Seen {
                    nsid: nsid.clone(),
                    body: body.clone(),
                    dpop: header("dpop").is_some(),
                    authorization: authorization.clone(),
                });
                let space = format!("at:space/{DID}/{DEFAULT_SPACE_TYPE}/self");
                let err = |s: u16, e: &str| (s, json!({ "error": e, "message": e }));
                let (status, reply) = match (nsid.as_str(), authorization.is_some()) {
                    (n, false) if n.starts_with("com.atproto.space.") => err(401, "AuthMissing"),
                    ("com.atproto.space.listSpaces", _) => (200, json!({ "spaces": [] })),
                    ("com.atproto.space.createSpace", _) => (200, json!({ "space": space })),
                    ("com.atproto.space.createRecord", _) => {
                        if body["collection"] == json!(UNDECLARED) {
                            err(400, "InvalidRequest")
                        } else {
                            *record.lock().unwrap() = Some(body["record"].clone());
                            let uri = format!("{space}/{DID}/{SUBSCRIPTION}/3spike");
                            (200, json!({ "uri": uri, "cid": "bafy" }))
                        }
                    }
                    ("com.atproto.space.putRecord", _) => {
                        *record.lock().unwrap() = Some(body["record"].clone());
                        (200, json!({ "uri": "x", "cid": "bafy2" }))
                    }
                    ("com.atproto.space.getRecord", _) => match record.lock().unwrap().clone() {
                        Some(v) => (200, json!({ "uri": "x", "cid": "bafy", "value": v })),
                        None => err(400, "RecordNotFound"),
                    },
                    ("com.atproto.space.listRecords", _) => {
                        let rs: Vec<Value> = record
                            .lock()
                            .unwrap()
                            .iter()
                            .map(|v| json!({ "collection": SUBSCRIPTION, "rkey": "3spike", "cid": "bafy", "value": v }))
                            .collect();
                        (200, json!({ "records": rs }))
                    }
                    ("com.atproto.space.deleteRecord", _) => {
                        *record.lock().unwrap() = None;
                        (200, json!({}))
                    }
                    ("com.atproto.space.deleteSpace", _) => (200, json!({})),
                    ("com.atproto.repo.getRecord", _) => err(400, "RecordNotFound"),
                    ("com.atproto.repo.listRecords", _) => (200, json!({ "records": [] })),
                    ("com.atproto.sync.getRecord", _) => err(404, "RecordNotFound"),
                    (other, _) => panic!("unexpected call to {other}"),
                };
                (StatusCode::from_u16(status).unwrap(), axum::Json(reply)).into_response()
            }
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (base, seen)
    }

    async fn state_on(pds: &str, tag: &str) -> AppState {
        let db = crate::store::init_url("sqlite::memory:").await.unwrap();
        let config = crate::config::Config {
            cookie_secret: "test-cookie-secret-000".into(),
            oauth: crate::config::OauthConfig {
                key_path: std::env::temp_dir().join(format!(
                    "fr-spike-oauth-key-{}-{tag}.json",
                    std::process::id()
                )),
                encryption_key: Some("a".repeat(43)),
                scope: "atproto transition:generic space:community.lexicon.rss.library".into(),
                ..crate::config::OauthConfig::default()
            },
            ..crate::config::Config::default()
        };
        let state = AppState::new(config, db).unwrap();
        let runtime = state.oauth.as_deref().unwrap();
        crate::oauth::store::put_session(
            &state.db,
            &runtime.codec,
            &crate::oauth::store::OAuthSession {
                sub: DID.into(),
                issuer: pds.into(),
                aud: pds.into(),
                dpop_key_jwk: crate::oauth::keys::SigningKey::generate("session-dpop")
                    .to_jwk_json()
                    .unwrap(),
                access_token: TOKEN.into(),
                refresh_token: "rt-e2e".into(),
                token_type: "DPoP".into(),
                granted_scope: "atproto transition:generic space:community.lexicon.rss.library"
                    .into(),
                expires_at: Some(crate::store::now_unix() + 3600),
            },
        )
        .await
        .unwrap();
        state
    }

    fn out_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fr-spike-out-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn options(out: &Path, cleanup: bool) -> Options {
        Options {
            did: DID.into(),
            space_type: DEFAULT_SPACE_TYPE.into(),
            out: Some(out.to_path_buf()),
            cleanup,
        }
    }

    #[tokio::test]
    async fn the_probe_sequence_runs_end_to_end() {
        let (pds, seen) = spawn_spaces_pds().await;
        let state = state_on(&pds, "run").await;
        let out = out_dir("run");

        assert_eq!(run(&state, &options(&out, true)).await, 0);

        let seen = seen.lock().unwrap().clone();
        let nsids: Vec<&str> = seen.iter().map(|s| s.nsid.as_str()).collect();
        assert_eq!(
            nsids,
            [
                "com.atproto.space.listSpaces",
                "com.atproto.space.createSpace",
                "com.atproto.space.createRecord",
                "com.atproto.space.getRecord",
                "com.atproto.space.listRecords",
                "com.atproto.space.putRecord",
                "com.atproto.repo.getRecord",
                "com.atproto.repo.listRecords",
                "com.atproto.sync.getRecord",
                "com.atproto.space.getRecord",
                "com.atproto.space.createRecord",
                "com.atproto.space.deleteRecord",
                "com.atproto.space.getRecord",
                "com.atproto.space.deleteSpace",
                "com.atproto.space.listSpaces",
            ],
        );

        // Authenticated calls carry the token as DPoP, with a proof; the four
        // public reads carry nothing.
        let public = [6, 7, 8, 9];
        for (i, s) in seen.iter().enumerate() {
            if public.contains(&i) {
                assert!(
                    s.authorization.is_none() && !s.dpop,
                    "call {i} was authenticated"
                );
            } else {
                assert_eq!(s.authorization.as_deref(), Some(&*format!("DPoP {TOKEN}")));
                assert!(s.dpop, "call {i} ({}) had no DPoP proof", s.nsid);
            }
        }

        // The bodies the plan depends on.
        assert_eq!(
            seen[1].body,
            json!({
                "spaceType": DEFAULT_SPACE_TYPE,
                "skey": "self",
                "policy": { "$type": PERSONAL_POLICY },
            })
        );
        assert_eq!(seen[2].body["collection"], json!(SUBSCRIPTION));
        assert_eq!(seen[2].body["repo"], json!(DID));
        assert_eq!(seen[5].body["rkey"], json!("3spike"));
        assert_eq!(
            seen[13].body,
            json!({ "space": format!("at:space/{DID}/{DEFAULT_SPACE_TYPE}/self") })
        );

        // The report, and every capture, without the token.
        let results = std::fs::read_to_string(out.join("results.md")).unwrap();
        assert!(results.contains("| P6 | unpublished space type |"));
        assert!(
            results.contains("rkey absent in 0 public records"),
            "{results}"
        );
        // 11 authenticated calls; the undeclared-collection write and the read
        // after delete are refused by the fake, as they should be by a PDS.
        assert!(
            results.contains("9 of 11 authenticated calls answered 2xx; DPoP errors: 0"),
            "{results}"
        );
        assert!(
            results
                .contains("| P8 | createRecord (undeclared collection) | 400 | InvalidRequest |"),
            "{results}"
        );
        assert!(
            results.contains("| P12 | getRecord after delete | 400 | RecordNotFound |"),
            "{results}"
        );
        assert!(
            results.contains("| P9 | space.getRecord, no auth | 401 | AuthMissing |"),
            "{results}"
        );
        assert!(results.contains("| P11 | AS metadata | 200 |"), "{results}");
        let mut files = 0;
        for entry in std::fs::read_dir(&out).unwrap() {
            let text = std::fs::read_to_string(entry.unwrap().path()).unwrap();
            assert!(!text.contains(TOKEN), "a capture holds the access token");
            assert!(
                !text.contains("rt-e2e"),
                "a capture holds the refresh token"
            );
            files += 1;
        }
        assert_eq!(
            files, 17,
            "15 PDS calls, the authorization-server metadata, and results.md"
        );
        let _ = std::fs::remove_dir_all(&out);
    }

    #[tokio::test]
    async fn without_cleanup_the_space_is_kept() {
        let (pds, seen) = spawn_spaces_pds().await;
        let state = state_on(&pds, "keep").await;
        let out = out_dir("keep");
        assert_eq!(run(&state, &options(&out, false)).await, 0);
        assert!(!seen
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.nsid == "com.atproto.space.deleteSpace"));
        let _ = std::fs::remove_dir_all(&out);
    }
}

#[cfg(test)]
mod scope_tests {
    use super::*;

    /// Round B's scope is one token (no whitespace, which would split it into
    /// several scopes), names the default space type, and asks for every
    /// collection the reader writes.
    #[test]
    fn round_b_scope_is_one_complete_token() {
        assert!(!ROUND_B_SPACE_SCOPE.contains(char::is_whitespace));
        assert!(ROUND_B_SPACE_SCOPE.starts_with(&format!("space:{DEFAULT_SPACE_TYPE}?")));
        for nsid in [
            crate::lexicon::nsid::SUBSCRIPTION,
            crate::lexicon::nsid::FOLDER,
            crate::lexicon::nsid::SAVED,
            crate::lexicon::nsid::READ_STATE,
        ] {
            assert!(
                ROUND_B_SPACE_SCOPE.contains(&format!("collection={nsid}")),
                "missing {nsid}"
            );
        }
        assert!(!ROUND_B_SPACE_SCOPE.contains(UNDECLARED));
    }

    /// `spike/rounds/*.env` are what the laptop kit passes to Docker. They must
    /// say what the module documents: one line, no quotes (Docker's env-file
    /// takes the value literally, so quotes would become part of the scope).
    #[test]
    fn the_round_files_match_the_documented_scopes() {
        let base = "atproto transition:generic";
        let rounds = [
            (include_str!("../spike/rounds/a.env"), base.to_string()),
            (
                include_str!("../spike/rounds/b.env"),
                format!("{base} {ROUND_B_SPACE_SCOPE}"),
            ),
            (
                include_str!("../spike/rounds/c.env"),
                format!("{base} space:{DEFAULT_SPACE_TYPE}"),
            ),
        ];
        for (file, scope) in rounds {
            assert_eq!(file, format!("FEATHERREADER_OAUTH_SCOPE={scope}\n"));
        }
    }
}
