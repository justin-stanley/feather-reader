//! `com.atproto.space.*` calls, on the same DPoP-bound [`Repo`] as the public
//! repo calls. The shapes are the spike's captures (round b, 2026-12-12); see
//! [`crate::oauth::space`] for the addresses and the error classification.
//!
//! **Two things the public client does that these deliberately don't (v1):**
//! there is no `applyWrites` and no `swapRecord`, because the spike tested
//! neither in a space (§3.3). Writes go one record at a time with
//! `createRecord`/`putRecord`, and a put overwrites.
//!
//! **Every call is on the session's own space.** A [`SpaceRef`] for another DID
//! is refused before anything is sent: nothing here should ever read or write a
//! space this account doesn't own.

use anyhow::{bail, Context as _, Result};
use serde_json::{json, Value};

use super::{DpopBody, Repo, MAX_LIST_PAGES, MAX_LIST_RECORDS};
use crate::atproto::{
    AtProtoError, ByteBudget, ListingTooLarge, MalformedRecords, UnreadableListing,
};
use crate::oauth::scope::SPACE_TYPE;
use crate::oauth::space::{
    is_record_not_found, rejection, SpaceCreated, SpaceRecord, SpaceRecordRef, SpaceRef,
    SpaceWrite, Support, PERSONAL_POLICY, PERSONAL_SKEY,
};

/// Page size asked of a space `listRecords`, as for the public walk.
const SPACE_PAGE_LIMIT: u32 = 100;

impl Repo<'_> {
    /// Whether this PDS supports spaces, with or without a space grant. See
    /// [`Support`]: a listing, or a base session's 403 `ScopeMissingError`, is
    /// "supported". Never an error for what the PDS answered.
    pub async fn space_support(&self) -> Result<Support> {
        Ok(Support::from_list_spaces(&self.space_list().await))
    }

    /// The account's own spaces of the private-feeds type.
    ///
    /// **Filtered here, not trusted to the PDS's filter**: a listing that
    /// ignored `spaceType`/`spaceDid`, or named spaces this account is only a
    /// member of, must not read as this account's private library. An entry
    /// that doesn't parse is another app's or another shape's, and is skipped
    /// rather than failing the whole listing; only a missing `spaces` field
    /// fails it.
    pub async fn space_list(&self) -> Result<Vec<SpaceRef>> {
        let nsid = "com.atproto.space.listSpaces";
        let value = self
            .space_get(
                nsid,
                &[("spaceType", SPACE_TYPE), ("spaceDid", &self.session.sub)],
            )
            .await?;
        let entries = value
            .get("spaces")
            .and_then(Value::as_array)
            .with_context(|| format!("{nsid} returned no spaces field"))?;
        Ok(entries
            .iter()
            .filter_map(|entry| entry.get("space").and_then(Value::as_str))
            .filter_map(SpaceRef::parse)
            .filter(|space| space.did() == self.session.sub && space.space_type() == SPACE_TYPE)
            .collect())
    }

    /// Create the personal space. `SpaceAlreadyExists` is success: the space is
    /// there, which is what was asked for.
    pub async fn space_create(&self) -> Result<(SpaceRef, SpaceCreated)> {
        let nsid = "com.atproto.space.createSpace";
        let space = SpaceRef::personal(&self.session.sub)?;
        let body = json!({
            "spaceType": SPACE_TYPE,
            "skey": PERSONAL_SKEY,
            "policy": { "$type": PERSONAL_POLICY },
        });
        match self.space_post(nsid, &body).await {
            // A 200 means the PDS committed. An answer naming another space is
            // refused; one naming none is the personal space, as asked:
            // failing it would report an opt-in as failed that succeeded.
            Ok(value) => match value.get("space").and_then(Value::as_str) {
                Some(answered) if SpaceRef::parse(answered).as_ref() != Some(&space) => {
                    bail!("{nsid} created a space other than the personal one: {answered:?}")
                }
                _ => Ok((space, SpaceCreated::Created)),
            },
            Err(err) if matches!(rejection(&err), Some((400 | 409, "SpaceAlreadyExists"))) => {
                Ok((space, SpaceCreated::AlreadyExisted))
            }
            Err(err) => Err(err),
        }
    }

    /// Delete a space and everything in it.
    pub async fn space_delete(&self, space: &SpaceRef) -> Result<()> {
        self.own(space)?;
        self.space_post(
            "com.atproto.space.deleteSpace",
            &json!({ "space": space.uri() }),
        )
        .await?;
        Ok(())
    }

    /// Create a record, letting the PDS assign the key.
    pub async fn space_create_record<T: crate::vetted::SpaceRecord>(
        &self,
        space: &SpaceRef,
        collection: &str,
        record: &T,
    ) -> Result<SpaceWrite> {
        self.own(space)?;
        let nsid = "com.atproto.space.createRecord";
        let body = json!({
            "space": space.uri(),
            "repo": self.session.sub,
            "collection": collection,
            "record": record,
        });
        let value = self.space_post(nsid, &body).await?;
        self.written(nsid, &value, space, collection, None)
    }

    /// Create or replace a record at a known key. No `swapRecord` (§3.3): a
    /// concurrent edit from another client is overwritten.
    pub async fn space_put_record<T: crate::vetted::SpaceRecord>(
        &self,
        space: &SpaceRef,
        collection: &str,
        rkey: &str,
        record: &T,
    ) -> Result<SpaceWrite> {
        self.own(space)?;
        let nsid = "com.atproto.space.putRecord";
        let body = json!({
            "space": space.uri(),
            "repo": self.session.sub,
            "collection": collection,
            "rkey": rkey,
            "record": record,
        });
        let value = self.space_post(nsid, &body).await?;
        self.written(nsid, &value, space, collection, Some(rkey))
    }

    /// One record, or `None` if the space doesn't hold it.
    pub async fn space_get_record(
        &self,
        space: &SpaceRef,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<SpaceRecord>> {
        self.own(space)?;
        let nsid = "com.atproto.space.getRecord";
        let uri = space.uri();
        let params = [
            ("space", uri.as_str()),
            ("repo", self.session.sub.as_str()),
            ("collection", collection),
            ("rkey", rkey),
        ];
        let value = match self.space_get(nsid, &params).await {
            Ok(value) => value,
            Err(err) if is_record_not_found(&err) => return Ok(None),
            Err(err) => return Err(err),
        };
        // bsky.social sends `uri` (round b); a `uri` naming another record is
        // refused, and one that's absent is the record asked for, as a space
        // listing's entries are without one.
        let expected = SpaceRecordRef {
            space: space.clone(),
            repo: self.session.sub.clone(),
            collection: collection.to_string(),
            rkey: rkey.to_string(),
        };
        if let Some(answered) = value.get("uri") {
            let answered = answered.as_str().and_then(SpaceRecordRef::parse);
            if answered.as_ref() != Some(&expected) {
                bail!("{nsid} answered for a different record");
            }
        }
        match value.get("value") {
            Some(record) if record.is_object() => Ok(Some(SpaceRecord {
                rkey: rkey.to_string(),
                cid: value.get("cid").and_then(Value::as_str).map(str::to_owned),
                value: record.clone(),
            })),
            _ => bail!("{nsid} returned no record value"),
        }
    }

    /// Delete one record.
    pub async fn space_delete_record(
        &self,
        space: &SpaceRef,
        collection: &str,
        rkey: &str,
    ) -> Result<()> {
        self.own(space)?;
        let body = json!({
            "space": space.uri(),
            "repo": self.session.sub,
            "collection": collection,
            "rkey": rkey,
        });
        self.space_post("com.atproto.space.deleteRecord", &body)
            .await?;
        Ok(())
    }

    /// Every record of `collection` in the space, following the cursor.
    ///
    /// **The public walk's bounds and refusals, because its result will reach
    /// the same place** (`replace_sub_refs`, PR 5), where a short list is a
    /// dropped subscription: `MAX_LIST_PAGES`, `MAX_LIST_RECORDS` and the byte
    /// budget are refusals, not truncations; a repeated cursor is refused; and
    /// one malformed record refuses the listing.
    ///
    /// The spike saw one page and no cursor. Pagination in a space is a §5
    /// staging check; this follows `cursor` the way the public walk does.
    pub async fn space_list_records(
        &self,
        space: &SpaceRef,
        collection: &str,
    ) -> Result<Vec<SpaceRecord>> {
        self.own(space)?;
        let nsid = "com.atproto.space.listRecords";
        let uri = space.uri();
        let limit = SPACE_PAGE_LIMIT.to_string();
        let mut budget = ByteBudget::new(crate::atproto::MAX_LIST_BYTES);
        let mut out: Vec<SpaceRecord> = Vec::new();
        let mut cursor: Option<String> = None;

        for _ in 0..MAX_LIST_PAGES {
            let mut params = vec![
                ("space", uri.as_str()),
                ("repo", self.session.sub.as_str()),
                ("collection", collection),
                ("limit", limit.as_str()),
            ];
            if let Some(c) = cursor.as_deref() {
                params.push(("cursor", c));
            }
            let url = self.space_query_url(nsid, &params)?;
            let outcome = self
                .send_raw(&url, DpopBody::Query, nsid)
                .await
                .map_err(|err| without_server_text(err, nsid))?;
            if outcome.body.is_empty() {
                return Err(UnreadableListing::NoRecords.into());
            }
            if !budget.charge(outcome.body.len()) {
                return Err(ListingTooLarge::Bytes {
                    collection: collection.to_string(),
                    max_bytes: budget.max(),
                    held: out.len(),
                    charged: budget.used(),
                }
                .into());
            }
            crate::atproto::refuse_a_structure_explosion(
                &outcome.body,
                "the space listRecords body",
            )?;
            let page: Value = serde_json::from_slice(&outcome.body)
                .with_context(|| format!("parsing {nsid} response"))?;
            crate::atproto::reject_error_envelope(&page)
                .map_err(|err| without_server_text(err, nsid))?;
            let records = page
                .get("records")
                .and_then(Value::as_array)
                .ok_or(UnreadableListing::NoRecords)?;
            let parsed: Vec<SpaceRecord> = records
                .iter()
                .filter_map(|r| listed_record(r, collection))
                .collect();
            if parsed.len() != records.len() {
                return Err(anyhow::Error::new(MalformedRecords {
                    collection: collection.to_string(),
                    count: records.len() - parsed.len(),
                }));
            }
            if out.len() + parsed.len() > MAX_LIST_RECORDS {
                return Err(ListingTooLarge::Records {
                    collection: collection.to_string(),
                    max: MAX_LIST_RECORDS,
                    held: out.len(),
                    offered: parsed.len(),
                }
                .into());
            }
            let got = parsed.len();
            out.extend(parsed);
            let next = page
                .get("cursor")
                .and_then(Value::as_str)
                .map(str::to_owned);
            // **An empty page with a NEW cursor is followed**, unlike on the
            // public walk: pagination in a space is unproven (§5), and stopping
            // there would hand a short list to the sync. A repeated cursor on
            // an empty page is the end; on a non-empty one it's refused, as on
            // the public walk. The page cap bounds either way.
            match next {
                Some(next) if Some(&next) == cursor.as_ref() && got > 0 => {
                    return Err(UnreadableListing::RepeatedCursor {
                        collection: collection.to_string(),
                        held: out.len(),
                    }
                    .into());
                }
                Some(next) if Some(&next) != cursor.as_ref() => cursor = Some(next),
                _ => return Ok(out),
            }
        }
        Err(ListingTooLarge::Pages {
            collection: collection.to_string(),
            pages: MAX_LIST_PAGES,
            held: out.len(),
        }
        .into())
    }

    /// Refuse any space but this account's personal private-feeds space,
    /// before anything is sent. **The key too**, not only the DID and type:
    /// another client may keep a space of the same type under another key,
    /// and FeatherReader touches only what it created.
    fn own(&self, space: &SpaceRef) -> Result<()> {
        if SpaceRef::personal(&self.session.sub).ok().as_ref() != Some(space) {
            bail!("refusing a space call outside this account's private-feeds space");
        }
        Ok(())
    }

    fn space_query_url(&self, nsid: &str, params: &[(&str, &str)]) -> Result<String> {
        let mut url =
            url::Url::parse(&self.url(nsid)).with_context(|| format!("building the {nsid} URL"))?;
        url.query_pairs_mut().extend_pairs(params);
        Ok(url.into())
    }

    async fn space_get(&self, nsid: &str, params: &[(&str, &str)]) -> Result<Value> {
        let url = self.space_query_url(nsid, params)?;
        let value = self
            .send(&url, DpopBody::Query, nsid)
            .await
            .map_err(|err| without_server_text(err, nsid))?;
        crate::atproto::reject_error_envelope(&value)
            .map_err(|err| without_server_text(err, nsid))?;
        Ok(value)
    }

    async fn space_post(&self, nsid: &str, body: &Value) -> Result<Value> {
        let value = self
            .send(
                &self.url(nsid),
                DpopBody::Json(serde_json::to_vec(body)?),
                nsid,
            )
            .await
            .map_err(|err| without_server_text(err, nsid))?;
        crate::atproto::reject_error_envelope(&value)
            .map_err(|err| without_server_text(err, nsid))?;
        Ok(value)
    }

    /// Read a write's `{uri, cid}`, refusing one for a record other than the
    /// one written.
    fn written(
        &self,
        nsid: &str,
        value: &Value,
        space: &SpaceRef,
        collection: &str,
        rkey: Option<&str>,
    ) -> Result<SpaceWrite> {
        let uri = value
            .get("uri")
            .and_then(Value::as_str)
            .and_then(SpaceRecordRef::parse)
            .with_context(|| format!("{nsid} returned no usable uri"))?;
        let same = uri.space == *space
            && uri.repo == self.session.sub
            && uri.collection == collection
            && rkey.is_none_or(|k| k == uri.rkey);
        if !same {
            bail!("{nsid} answered for a different record");
        }
        let cid = value
            .get("cid")
            .and_then(Value::as_str)
            .with_context(|| format!("{nsid} returned no cid"))?
            .to_string();
        Ok(SpaceWrite { uri, cid })
    }
}

/// **A server's refusal, without the server's words.** Everything in a space
/// is private, and a refusal's message can quote the record it refused, URL
/// and token included. Callers log these errors, so the message is dropped
/// here, once, rather than at each log line. What callers act on is kept: the
/// status and the error's name, the latter only if it is a name (a server can
/// put a sentence there too). An error that isn't a refusal passes unchanged.
fn without_server_text(err: anyhow::Error, nsid: &str) -> anyhow::Error {
    let name = |error: &str| {
        let is_name = !error.is_empty()
            && error.len() <= 64
            && error.bytes().all(|b| b.is_ascii_alphanumeric());
        if is_name { error } else { "Unknown" }.to_string()
    };
    if let Some((status, error)) = rejection(&err) {
        let error = name(error);
        let text = format!("{nsid} failed: status {status} ({error})");
        return anyhow::Error::new(AtProtoError::Xrpc {
            // It was a status when `rejection` read it.
            status: reqwest::StatusCode::from_u16(status)
                .unwrap_or(reqwest::StatusCode::BAD_GATEWAY),
            error,
            message: None,
        })
        .context(text);
    }
    let envelope = err.chain().find_map(|cause| match cause.downcast_ref() {
        Some(UnreadableListing::ErrorEnvelope { error, .. }) => Some(name(error)),
        _ => None,
    });
    match envelope {
        Some(error) => UnreadableListing::ErrorEnvelope {
            error,
            message: None,
        }
        .into(),
        None => err,
    }
}

/// One entry of a space listing, or `None` if it's malformed: no valid `rkey`,
/// a `collection` other than the one listed, or a `value` that isn't a record.
fn listed_record(entry: &Value, collection: &str) -> Option<SpaceRecord> {
    let rkey = entry.get("rkey")?.as_str()?;
    if !crate::atproto::is_valid_rkey(rkey) {
        return None;
    }
    if entry
        .get("collection")
        .is_some_and(|c| c.as_str() != Some(collection))
    {
        return None;
    }
    let value = entry.get("value").filter(|v| v.is_object())?;
    let cid = match entry.get("cid") {
        None | Some(Value::Null) => None,
        Some(Value::String(c)) => Some(c.clone()),
        Some(_) => return None,
    };
    Some(SpaceRecord {
        rkey: rkey.to_string(),
        cid,
        value: value.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth::keys::SigningKey;
    use crate::oauth::space::needs_reauthorization;
    use crate::oauth::store::OAuthSession;
    use axum::response::IntoResponse as _;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    const DID: &str = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";
    const SUB: &str = crate::lexicon::nsid::SUBSCRIPTION;

    /// One request as the fake saw it.
    #[derive(Clone, Debug)]
    struct Seen {
        nsid: String,
        query: BTreeMap<String, String>,
        body: Value,
    }

    /// A scripted `listRecords` answer for one cursor: status and body.
    type Listing = Box<dyn Fn(Option<&str>) -> (u16, Value) + Send>;

    /// A spaces PDS holding one account's personal space in memory, answering
    /// with the shapes bsky.social returned in round b.
    #[derive(Default)]
    struct Fake {
        space: bool,
        records: BTreeMap<(String, String), Value>,
        next_rkey: u32,
        /// Answer every space call 403 `ScopeMissingError`, as without a grant.
        scope_missing: bool,
        /// Answer every space call as a PDS without the endpoint would.
        no_endpoint: bool,
        /// Replaces the stateful `listRecords`.
        listing: Option<Listing>,
        /// Answer writes with this `uri` instead of the record's own.
        wrong_uri: Option<String>,
        /// More `listSpaces` entries, after the personal space's.
        extra_spaces: Vec<Value>,
        /// Leave `space` out of createSpace's answer and `uri` out of
        /// getRecord's: shapes a PDS may use that the spike didn't see.
        bare_answers: bool,
        /// Answer every record write with this status and body.
        refuse_writes: Option<(u16, Value)>,
        seen: Vec<Seen>,
    }

    fn space_uri() -> String {
        format!("at:space/{DID}/{SPACE_TYPE}/self")
    }

    fn record_uri(collection: &str, rkey: &str) -> String {
        format!("{}/{DID}/{collection}/{rkey}", space_uri())
    }

    impl Fake {
        fn answer(
            &mut self,
            nsid: &str,
            q: &BTreeMap<String, String>,
            body: &Value,
        ) -> (u16, Value) {
            let err = |s: u16, e: &str| (s, json!({ "error": e, "message": e }));
            if self.scope_missing {
                return err(403, "ScopeMissingError");
            }
            if self.no_endpoint {
                return err(404, "XRPCNotSupported");
            }
            let text = |v: &Value| v.as_str().unwrap().to_string();
            match nsid {
                "com.atproto.space.listSpaces" => {
                    let mut spaces: Vec<Value> = self
                        .space
                        .then(|| json!({ "space": space_uri(), "repoRev": "r", "spaceRev": "s" }))
                        .into_iter()
                        .collect();
                    spaces.extend(self.extra_spaces.iter().cloned());
                    (200, json!({ "spaces": spaces }))
                }
                "com.atproto.space.createSpace" if self.space => err(400, "SpaceAlreadyExists"),
                "com.atproto.space.createSpace" => {
                    self.space = true;
                    if self.bare_answers {
                        (200, json!({}))
                    } else {
                        (200, json!({ "space": space_uri() }))
                    }
                }
                "com.atproto.space.deleteSpace" => {
                    self.space = false;
                    self.records.clear();
                    // bsky.social answered 200 with an empty body.
                    (200, Value::Null)
                }
                "com.atproto.space.createRecord" | "com.atproto.space.putRecord" => {
                    if let Some(refusal) = &self.refuse_writes {
                        return refusal.clone();
                    }
                    let rkey = match body.get("rkey") {
                        Some(k) => text(k),
                        None => {
                            self.next_rkey += 1;
                            format!("3n4im{:08}", self.next_rkey)
                        }
                    };
                    let collection = text(&body["collection"]);
                    let uri = self
                        .wrong_uri
                        .clone()
                        .unwrap_or_else(|| record_uri(&collection, &rkey));
                    self.records
                        .insert((collection, rkey), body["record"].clone());
                    (
                        200,
                        json!({ "uri": uri, "cid": "bafyrei", "validationStatus": "unknown" }),
                    )
                }
                "com.atproto.space.getRecord" => {
                    let (c, k) = (q["collection"].clone(), q["rkey"].clone());
                    match self.records.get(&(c.clone(), k.clone())) {
                        Some(v) if self.bare_answers => {
                            (200, json!({ "cid": "bafyrei", "value": v }))
                        }
                        Some(v) => (
                            200,
                            json!({ "uri": record_uri(&c, &k), "cid": "bafyrei", "value": v }),
                        ),
                        None => err(400, "RecordNotFound"),
                    }
                }
                "com.atproto.space.deleteRecord" => {
                    self.records
                        .remove(&(text(&body["collection"]), text(&body["rkey"])));
                    (200, json!({}))
                }
                "com.atproto.space.listRecords" => {
                    if let Some(listing) = &self.listing {
                        return listing(q.get("cursor").map(String::as_str));
                    }
                    let records: Vec<Value> = self
                        .records
                        .iter()
                        .filter(|((c, _), _)| *c == q["collection"])
                        .map(|((c, k), v)| {
                            json!({ "collection": c, "rkey": k, "cid": "bafyrei", "value": v })
                        })
                        .collect();
                    (200, json!({ "records": records }))
                }
                other => panic!("unexpected call to {other}"),
            }
        }
    }

    /// Serve `fake` on loopback under a test hostname; returns the PDS origin.
    async fn spawn(fake: Fake) -> (String, Arc<Mutex<Fake>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let host = format!("spaces-{}.xrpc.test", addr.port());
        crate::net::test_host_override(&host, addr);
        let fake = Arc::new(Mutex::new(fake));
        let shared = fake.clone();
        let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
            let fake = shared.clone();
            async move {
                let (parts, body) = req.into_parts();
                let raw = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                let nsid = parts.uri.path().strip_prefix("/xrpc/").unwrap().to_string();
                let query: BTreeMap<String, String> =
                    url::form_urlencoded::parse(parts.uri.query().unwrap_or("").as_bytes())
                        .into_owned()
                        .collect();
                let body: Value = if raw.is_empty() {
                    Value::Null
                } else {
                    serde_json::from_slice(&raw).unwrap()
                };
                let (status, reply) = {
                    let mut fake = fake.lock().unwrap();
                    fake.seen.push(Seen {
                        nsid: nsid.clone(),
                        query: query.clone(),
                        body: body.clone(),
                    });
                    fake.answer(&nsid, &query, &body)
                };
                let status = axum::http::StatusCode::from_u16(status).unwrap();
                if reply.is_null() {
                    status.into_response()
                } else {
                    (status, axum::Json(reply)).into_response()
                }
            }
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{host}:{}", addr.port()), fake)
    }

    struct Harness {
        http: reqwest::Client,
        pool: sqlx::SqlitePool,
        session: OAuthSession,
        key: SigningKey,
        fake: Arc<Mutex<Fake>>,
    }

    impl Harness {
        async fn new(fake: Fake) -> Self {
            let (aud, fake) = spawn(fake).await;
            let pool = crate::store::init_url("sqlite::memory:").await.unwrap();
            crate::store::init_schema(&pool).await.unwrap();
            Self {
                http: reqwest::Client::new(),
                pool,
                session: OAuthSession {
                    sub: DID.into(),
                    issuer: aud.clone(),
                    aud,
                    dpop_key_jwk: "{}".into(),
                    access_token: "tok".into(),
                    refresh_token: "ref".into(),
                    token_type: "DPoP".into(),
                    granted_scope: "atproto".into(),
                    expires_at: None,
                },
                key: SigningKey::generate("k"),
                fake,
            }
        }

        fn repo(&self) -> Repo<'_> {
            Repo {
                http: &self.http,
                pool: &self.pool,
                session: &self.session,
                key: &self.key,
            }
        }

        fn seen(&self) -> Vec<Seen> {
            self.fake.lock().unwrap().seen.clone()
        }
    }

    fn space() -> SpaceRef {
        SpaceRef::personal(DID).unwrap()
    }

    fn subscription(url: &str) -> crate::vetted::PrivateSubscription {
        let grant = crate::oauth::scope::SpaceGrant::parse(
            &format!(
                "{} {}",
                crate::oauth::scope::BASE_SCOPE,
                crate::oauth::scope::PRIVATE_FEEDS_SCOPE
            ),
            DID,
        )
        .expect("the requested scope parses as a grant");
        crate::vetted::PrivateSubscription::new(
            &grant,
            &crate::lexicon::Subscription::new(url.to_string(), "2026-12-12T19:07:46Z"),
        )
        .unwrap()
    }

    /// **A refused write's error never quotes the record.** The server chooses
    /// the message, and one that names the value it refused would put a private
    /// feed's URL in every log line that prints the error. The status and the
    /// error's name stay: they are what callers act on.
    #[tokio::test]
    async fn a_refused_write_does_not_carry_the_servers_text() {
        let secret = "https://private.example/feed?token=s3cr3t-value";
        let quoting = format!("Invalid record: url {secret:?} was refused");
        for (status, name, kept) in [
            (400, "InvalidRequest", "InvalidRequest"),
            // The message can arrive under `error` instead.
            (400, quoting.as_str(), "Unknown"),
            // A 2xx carrying an error envelope.
            (200, "InvalidRequest", "InvalidRequest"),
        ] {
            let h = Harness::new(Fake {
                refuse_writes: Some((status, json!({ "error": name, "message": quoting }))),
                ..Fake::default()
            })
            .await;
            let repo = h.repo();
            let created = repo
                .space_create_record(&space(), SUB, &subscription(secret))
                .await
                .expect_err("create");
            let put = repo
                .space_put_record(&space(), SUB, "3kabc", &subscription(secret))
                .await
                .expect_err("put");
            for err in [created, put] {
                for text in [format!("{err}"), format!("{err:#}"), format!("{err:?}")] {
                    assert!(!text.contains("s3cr3t"), "{status} {name}: {text}");
                }
                assert!(format!("{err:#}").contains(kept), "{err:#}");
                if status != 200 {
                    assert_eq!(rejection(&err), Some((status, kept)));
                }
            }
        }
    }

    /// **Every call, against the shapes round b captured.** The bodies and
    /// queries are asserted as bsky.social accepted them.
    #[tokio::test]
    async fn the_record_lifecycle_in_the_personal_space() {
        let h = Harness::new(Fake::default()).await;
        let repo = h.repo();
        let space = space();
        let secret = "https://private.example/feed?token=s3cr3t-value";
        let other = "https://private.example/feed?token=other-value";

        assert_eq!(repo.space_list().await.unwrap(), vec![]);
        assert_eq!(
            repo.space_create().await.unwrap(),
            (space.clone(), SpaceCreated::Created)
        );
        assert_eq!(repo.space_list().await.unwrap(), vec![space.clone()]);

        let made = repo
            .space_create_record(&space, SUB, &subscription(secret))
            .await
            .unwrap();
        assert_eq!(made.uri.space, space);
        assert_eq!(made.uri.collection, SUB);
        let rkey = made.uri.rkey.clone();

        let got = repo
            .space_get_record(&space, SUB, &rkey)
            .await
            .unwrap()
            .expect("the record");
        assert_eq!(got.rkey, rkey);
        assert_eq!(got.value["url"], secret);

        let put = repo
            .space_put_record(&space, SUB, &rkey, &subscription(other))
            .await
            .unwrap();
        assert_eq!(put.uri.rkey, rkey);

        let listed = repo.space_list_records(&space, SUB).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].rkey, rkey);
        assert_eq!(listed[0].value["url"], other);

        repo.space_delete_record(&space, SUB, &rkey).await.unwrap();
        assert_eq!(
            repo.space_get_record(&space, SUB, &rkey).await.unwrap(),
            None
        );
        repo.space_delete(&space).await.unwrap();
        assert_eq!(repo.space_list().await.unwrap(), vec![]);

        let seen = h.seen();
        let find = |nsid: &str| seen.iter().find(|s| s.nsid == nsid).unwrap().clone();
        let q = find("com.atproto.space.listSpaces").query;
        assert_eq!(q["spaceType"], SPACE_TYPE);
        assert_eq!(q["spaceDid"], DID);
        assert_eq!(
            find("com.atproto.space.createSpace").body,
            json!({
                "spaceType": "community.lexicon.rss.library",
                "skey": "self",
                "policy": { "$type": "com.atproto.personalspace.policy" },
            })
        );
        let created = find("com.atproto.space.createRecord").body;
        assert_eq!(created["space"], space_uri());
        assert_eq!(created["repo"], DID);
        assert_eq!(created["collection"], SUB);
        assert!(created.get("rkey").is_none());
        let put = find("com.atproto.space.putRecord").body;
        assert_eq!(put["rkey"], rkey.as_str());
        assert!(
            put.get("swapRecord").is_none(),
            "no swapRecord in a space in v1"
        );
        for nsid in [
            "com.atproto.space.getRecord",
            "com.atproto.space.listRecords",
        ] {
            let q = find(nsid).query;
            assert_eq!(q["space"], space_uri(), "{nsid}");
            assert_eq!(q["repo"], DID, "{nsid}");
            assert_eq!(q["collection"], SUB, "{nsid}");
        }
        assert_eq!(
            find("com.atproto.space.deleteRecord").body,
            json!({ "space": space_uri(), "repo": DID, "collection": SUB, "rkey": rkey })
        );
        assert_eq!(
            find("com.atproto.space.deleteSpace").body,
            json!({ "space": space_uri() })
        );
        assert!(
            seen.iter()
                .all(|s| s.nsid.starts_with("com.atproto.space.")),
            "a space call reached the public repo: {seen:?}"
        );
    }

    /// A re-run of the opt-in, or another device's, finds the space there.
    #[tokio::test]
    async fn space_already_exists_counts_as_success() {
        let h = Harness::new(Fake {
            space: true,
            ..Fake::default()
        })
        .await;
        assert_eq!(
            h.repo().space_create().await.unwrap(),
            (space(), SpaceCreated::AlreadyExisted)
        );
    }

    /// Without the grant every space call is 403 `ScopeMissingError` (P3): it
    /// reads as "sign in again", and on `listSpaces` with a base session as
    /// "supported".
    #[tokio::test]
    async fn scope_missing_maps_to_reauthorize() {
        let h = Harness::new(Fake {
            scope_missing: true,
            ..Fake::default()
        })
        .await;
        let repo = h.repo();
        assert_eq!(repo.space_support().await.unwrap(), Support::Supported);
        let err = repo.space_create().await.unwrap_err();
        assert!(needs_reauthorization(&err), "{err:#}");
        let err = repo.space_list_records(&space(), SUB).await.unwrap_err();
        assert!(needs_reauthorization(&err), "{err:#}");
    }

    /// **An account that already opted in reads as supported.** With the
    /// grant, `listSpaces` answers 200 with a listing (round b); reading that
    /// as "unknown" would hide private feeds from the users who have them.
    #[tokio::test]
    async fn a_granted_session_reads_as_supported() {
        let h = Harness::new(Fake::default()).await;
        assert_eq!(h.repo().space_support().await.unwrap(), Support::Supported);
    }

    /// A PDS without the endpoint is not "supported", whatever it answers.
    #[tokio::test]
    async fn no_endpoint_reads_as_unknown() {
        let h = Harness::new(Fake {
            no_endpoint: true,
            ..Fake::default()
        })
        .await;
        assert_eq!(h.repo().space_support().await.unwrap(), Support::Unknown);
    }

    /// **A space other than this account's is refused before anything is
    /// sent.**
    #[tokio::test]
    async fn a_foreign_space_is_refused_without_a_request() {
        let h = Harness::new(Fake::default()).await;
        let repo = h.repo();
        let foreign = SpaceRef::parse(&format!(
            "at:space/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/{SPACE_TYPE}/self"
        ))
        .unwrap();
        let other_type =
            SpaceRef::parse(&format!("at:space/{DID}/community.lexicon.rss.other/self")).unwrap();
        // Same account, same type, another key: another client's space.
        let other_key = SpaceRef::parse(&format!("at:space/{DID}/{SPACE_TYPE}/other")).unwrap();
        for space in [foreign, other_type, other_key] {
            assert!(repo.space_list_records(&space, SUB).await.is_err());
            assert!(repo.space_get_record(&space, SUB, "abc").await.is_err());
            assert!(repo.space_delete_record(&space, SUB, "abc").await.is_err());
            assert!(repo
                .space_put_record(&space, SUB, "abc", &subscription("https://a.example/f"))
                .await
                .is_err());
            assert!(repo
                .space_create_record(&space, SUB, &subscription("https://a.example/f"))
                .await
                .is_err());
            assert!(repo.space_delete(&space).await.is_err());
        }
        assert!(h.seen().is_empty(), "sent {:?}", h.seen());
    }

    /// A write answered with another record's address is refused: what was
    /// written can't be told from what the PDS says it wrote.
    #[tokio::test]
    async fn a_write_answered_for_another_record_is_refused() {
        for wrong in [
            format!("at://{DID}/{SUB}/abc"),
            format!("at:space/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/{SPACE_TYPE}/self/{DID}/{SUB}/abc"),
            record_uri(crate::lexicon::nsid::SAVED, "abc"),
            record_uri(SUB, "not-the-key"),
        ] {
            let h = Harness::new(Fake {
                wrong_uri: Some(wrong.clone()),
                ..Fake::default()
            })
            .await;
            let r = h
                .repo()
                .space_put_record(&space(), SUB, "abc", &subscription("https://a.example/f"))
                .await;
            assert!(r.is_err(), "accepted {wrong}");
        }
    }

    fn page(rkeys: std::ops::Range<usize>, cursor: Option<&str>) -> Value {
        let records: Vec<Value> = rkeys
            .map(|i| {
                json!({
                    "collection": SUB,
                    "rkey": format!("k{i:05}"),
                    "cid": "bafyrei",
                    "value": { "$type": SUB },
                })
            })
            .collect();
        match cursor {
            Some(c) => json!({ "records": records, "cursor": c }),
            None => json!({ "records": records }),
        }
    }

    async fn listing(
        answer: impl Fn(Option<&str>) -> (u16, Value) + Send + 'static,
    ) -> Result<Vec<SpaceRecord>> {
        let h = Harness::new(Fake {
            listing: Some(Box::new(answer)),
            ..Fake::default()
        })
        .await;
        h.repo().space_list_records(&space(), SUB).await
    }

    #[tokio::test]
    async fn the_listing_follows_the_cursor() {
        let got = listing(|cursor| match cursor {
            None => (200, page(0..100, Some("c1"))),
            Some("c1") => (200, page(100..200, Some("c2"))),
            Some("c2") => (200, page(200..250, None)),
            other => panic!("unexpected cursor {other:?}"),
        })
        .await
        .unwrap();
        assert_eq!(got.len(), 250);
        assert_eq!(got[249].rkey, "k00249");
    }

    /// A repeated cursor on an empty page ends the walk.
    #[tokio::test]
    async fn a_repeated_cursor_on_an_empty_page_ends_the_listing() {
        let got = listing(|cursor| match cursor {
            None => (200, page(0..3, Some("c1"))),
            _ => (200, page(0..0, Some("c2"))),
        })
        .await
        .unwrap();
        assert_eq!(got.len(), 3);
    }

    /// **An empty page with a new cursor is followed**: the records after it
    /// are part of the listing, and dropping them would drop subscriptions.
    #[tokio::test]
    async fn an_empty_page_with_a_new_cursor_is_followed() {
        let got = listing(|cursor| match cursor {
            None => (200, page(0..2, Some("c1"))),
            Some("c1") => (200, page(0..0, Some("c2"))),
            Some("c2") => (200, page(2..4, None)),
            other => panic!("unexpected cursor {other:?}"),
        })
        .await
        .unwrap();
        assert_eq!(got.len(), 4);
    }

    /// **Only this account's private-feeds space is listed**, whatever the
    /// PDS's filter let through, and an entry that doesn't parse is skipped,
    /// not fatal.
    #[tokio::test]
    async fn the_space_listing_keeps_only_this_accounts_space() {
        let h = Harness::new(Fake {
            space: true,
            extra_spaces: vec![
                json!({ "space": format!("at:space/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/{SPACE_TYPE}/self") }),
                json!({ "space": format!("at:space/{DID}/app.other.thing/self") }),
                json!({ "space": "at:space/not a space" }),
                json!({ "notASpace": 1 }),
            ],
            ..Fake::default()
        })
        .await;
        let repo = h.repo();
        assert_eq!(repo.space_list().await.unwrap(), vec![space()]);
        assert_eq!(repo.space_support().await.unwrap(), Support::Supported);
    }

    /// A PDS that commits but answers without `space`, or reads back without
    /// `uri`, is still understood: the call succeeded.
    #[tokio::test]
    async fn bare_answers_are_still_successes() {
        let h = Harness::new(Fake {
            bare_answers: true,
            ..Fake::default()
        })
        .await;
        let repo = h.repo();
        assert_eq!(
            repo.space_create().await.unwrap(),
            (space(), SpaceCreated::Created)
        );
        repo.space_put_record(&space(), SUB, "abc", &subscription("https://a.example/f"))
            .await
            .unwrap();
        let got = repo
            .space_get_record(&space(), SUB, "abc")
            .await
            .unwrap()
            .expect("the record");
        assert_eq!(got.value["url"], "https://a.example/f");
    }

    #[tokio::test]
    async fn a_repeated_cursor_is_refused() {
        let err = listing(|_| (200, page(0..2, Some("same"))))
            .await
            .unwrap_err();
        assert!(
            matches!(
                err.downcast_ref(),
                Some(UnreadableListing::RepeatedCursor { .. })
            ),
            "{err:#}"
        );
    }

    /// **Running out of pages is a refusal, not a short list.**
    #[tokio::test]
    async fn running_out_of_pages_is_refused() {
        let err = listing(|cursor| {
            let n: usize = cursor.map_or(0, |c| c.parse().unwrap());
            (200, page(n..n + 1, Some(&(n + 1).to_string())))
        })
        .await
        .unwrap_err();
        assert!(
            matches!(err.downcast_ref(), Some(ListingTooLarge::Pages { .. })),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn too_many_records_are_refused() {
        let err = listing(|_| (200, page(0..MAX_LIST_RECORDS + 1, None)))
            .await
            .unwrap_err();
        assert!(
            matches!(err.downcast_ref(), Some(ListingTooLarge::Records { .. })),
            "{err:#}"
        );
    }

    /// **One malformed record refuses the listing.** Skipping it would drop a
    /// private subscription once the listing reaches `replace_sub_refs`.
    #[tokio::test]
    async fn a_malformed_record_refuses_the_listing() {
        for bad in [
            json!({ "collection": SUB, "cid": "b", "value": {} }),
            json!({ "collection": SUB, "rkey": "a/b", "value": {} }),
            json!({ "collection": SUB, "rkey": "k", "value": "not a record" }),
            json!({ "collection": SUB, "rkey": "k" }),
            json!({ "collection": crate::lexicon::nsid::SAVED, "rkey": "k", "value": {} }),
            json!({ "collection": SUB, "rkey": "k", "cid": 7, "value": {} }),
        ] {
            let body = json!({ "records": [page(0..1, None)["records"][0].clone(), bad.clone()] });
            let err = listing(move |_| (200, body.clone())).await.unwrap_err();
            assert!(
                err.downcast_ref::<MalformedRecords>().is_some(),
                "{bad}: {err:#}"
            );
        }
    }

    /// A 2xx that isn't a listing is not an empty one.
    #[tokio::test]
    async fn a_2xx_without_records_is_refused() {
        for body in [
            json!({}),
            json!({ "error": "InternalServerError", "message": "x" }),
            json!({ "records": "nope" }),
        ] {
            let b = body.clone();
            assert!(listing(move |_| (200, b.clone())).await.is_err(), "{body}");
        }
    }
}
