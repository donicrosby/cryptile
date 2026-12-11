// Copyright 2026 Doni Crosby
// SPDX-License-Identifier: Apache-2.0
//! Provider ops with 4.5 refresh semantics: on AuthExpired, refresh once
//! via the session's refresh token and retry once. No loops, one hint.
//!
//! Errors stay typed (`ProviderError`) all the way to main so exit codes
//! are derived from the error kind, not stringified soup.

use cryptile_core::provider::Provider;
use cryptile_core::{
    ExposeSecret, Namespace, Ref, Secret, SecretMeta, SecretString, Session, PRIMARY_FIELD_CHAIN,
};

const HINT: &str = "session expired and refresh failed; run `cryptile login` to re-establish";

fn refresh_hint() -> cryptile_core::ProviderError {
    cryptile_core::ProviderError::Auth(HINT.to_string())
}

/// After one refresh + retry still hit AuthExpired: surface the hint,
/// otherwise pass the typed error through unchanged.
fn map_retry(e: cryptile_core::ProviderError) -> cryptile_core::ProviderError {
    if matches!(e, cryptile_core::ProviderError::AuthExpired) {
        refresh_hint()
    } else {
        e
    }
}

/// Refresh margin: if the access token dies inside this window, rotate it
/// before issuing backend requests instead of eating a 401 round-trip.
const REFRESH_MARGIN_SECS: u64 = 300;

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Proactive half of token lifecycle: if the backend reports an expiry
/// within the margin, rotate once up front. Failure here is non-fatal —
/// the reactive AuthExpired path in each op stays the single authority
/// for surfacing auth errors and the re-login remediation hint.
async fn ensure_fresh(provider: &dyn Provider, session: &Session) -> Session {
    let stale = provider
        .session_expiry(session)
        .is_some_and(|exp| now_unix().saturating_add(REFRESH_MARGIN_SECS) >= exp);
    if !stale {
        return session.clone();
    }
    match provider.refresh_session(session).await {
        Ok(fresh) => fresh,
        Err(_) => session.clone(),
    }
}

/// `cryptile export --namespace N`: all values in a namespace. Returns the
/// (possibly rotated) session alongside the secrets.
pub async fn export(
    provider: &dyn Provider,
    session: Session,
    namespace: &str,
) -> Result<(Session, Vec<Secret>), cryptile_core::ProviderError> {
    async fn export_once(
        p: &dyn Provider,
        s: Session,
        namespace: &str,
    ) -> Result<(Session, Vec<Secret>), cryptile_core::ProviderError> {
        let names = p.list_namespaces(&s).await?;
        let target = names
            .into_iter()
            .find(|n| n.name.eq_ignore_ascii_case(namespace))
            .ok_or_else(|| {
                cryptile_core::ProviderError::NotFound(format!("namespace {namespace}"))
            })?;
        let secrets = p.get_namespace_secrets(&s, &target).await?;
        Ok((s, secrets))
    }
    let (session, secrets) =
        match export_once(provider, ensure_fresh(provider, &session).await, namespace).await {
            Ok(v) => v,
            Err(cryptile_core::ProviderError::AuthExpired) => {
                let fresh = provider
                    .refresh_session(&session)
                    .await
                    .map_err(|_| refresh_hint())?;
                export_once(provider, fresh, namespace)
                    .await
                    .map_err(map_retry)?
            }
            Err(e) => return Err(e),
        };
    Ok((session, secrets))
}

async fn get_once(
    p: &dyn Provider,
    s: Session,
    r: &Ref,
) -> Result<(Session, Secret), cryptile_core::ProviderError> {
    let secret = p.get_secret(&s, r).await?;
    Ok((s, secret))
}

async fn list_ns_once(
    p: &dyn Provider,
    s: Session,
) -> Result<(Session, Vec<Namespace>), cryptile_core::ProviderError> {
    let ns = p.list_namespaces(&s).await?;
    Ok((s, ns))
}

async fn list_items_once(
    p: &dyn Provider,
    s: Session,
    ns: &str,
) -> Result<(Session, Vec<SecretMeta>), cryptile_core::ProviderError> {
    let list = p.list_namespaces(&s).await?;
    let target = list
        .iter()
        .find(|n| n.name.eq_ignore_ascii_case(ns))
        .cloned()
        .ok_or_else(|| cryptile_core::ProviderError::NotFound(format!("namespace {ns}")))?;
    let metas = p.list_secrets(&s, &target).await?;
    Ok((s, metas))
}

/// Field selection shared by `get` and `get_many`: an explicit `#field` is
/// honoured as written; a fragment-less ref walks [`PRIMARY_FIELD_CHAIN`].
fn select_field<'a>(
    secret: &'a Secret,
    r: &Ref,
) -> Result<&'a SecretString, cryptile_core::ProviderError> {
    let field = if r.field_explicit {
        secret.field(&r.field)
    } else {
        // Fragment-less ref: the field bag's shape is the item type —
        // walk the shared chain instead of assuming a password.
        secret.primary_value()
    };
    field.ok_or_else(|| {
        let wanted = if r.field_explicit {
            r.field.clone()
        } else {
            format!("any of [{}]", PRIMARY_FIELD_CHAIN.join(", "))
        };
        cryptile_core::ProviderError::NotFound(format!(
            "field '{}' not present on {}",
            wanted, r.locus
        ))
    })
}

/// `cryptile get <ref>`: one field value. Returns the (possibly rotated)
/// session alongside so the caller can re-seal it.
pub async fn get(
    provider: &dyn Provider,
    session: Session,
    r: &Ref,
) -> Result<(Session, String), cryptile_core::ProviderError> {
    let (session, secret) =
        match get_once(provider, ensure_fresh(provider, &session).await, r).await {
            Ok(v) => v,
            Err(cryptile_core::ProviderError::AuthExpired) => {
                let fresh = provider
                    .refresh_session(&session)
                    .await
                    .map_err(|_| refresh_hint())?;
                get_once(provider, fresh, r).await.map_err(map_retry)?
            }
            Err(e) => return Err(e),
        };
    let field = select_field(&secret, r)?;
    Ok((session, field.expose_secret().to_string()))
}

async fn get_many_once(
    provider: &dyn Provider,
    session: Session,
    refs: &[Ref],
) -> Result<(Session, Vec<SecretString>), cryptile_core::ProviderError> {
    // One cipher fetch per distinct (scheme, locus): `get_secret` returns the
    // whole field bag, so further fields of one item are free.
    let mut distinct: Vec<&Ref> = Vec::new();
    let mut seen: std::collections::HashSet<(&str, &str)> = std::collections::HashSet::new();
    for r in refs {
        if seen.insert((r.scheme.as_str(), r.locus.as_str())) {
            distinct.push(r);
        }
    }
    let mut fetched: std::collections::BTreeMap<(&str, &str), Secret> =
        std::collections::BTreeMap::new();
    for r in distinct {
        let key = (r.scheme.as_str(), r.locus.as_str());
        fetched.insert(key, provider.get_secret(&session, r).await?);
    }
    let mut values = Vec::with_capacity(refs.len());
    for r in refs {
        let secret = fetched
            .get(&(r.scheme.as_str(), r.locus.as_str()))
            .expect("every distinct (scheme, locus) was fetched above");
        values.push(select_field(secret, r)?.clone());
    }
    Ok((session, values))
}

/// `cryptile run`: one field value per reference, in input order. Refresh
/// semantics are `get`'s: proactive rotation inside the margin, ONE
/// whole-batch refresh-and-retry on `AuthExpired`, then the re-login hint.
pub async fn get_many(
    provider: &dyn Provider,
    session: Session,
    refs: &[Ref],
) -> Result<(Session, Vec<SecretString>), cryptile_core::ProviderError> {
    let (session, values) =
        match get_many_once(provider, ensure_fresh(provider, &session).await, refs).await {
            Ok(v) => v,
            Err(cryptile_core::ProviderError::AuthExpired) => {
                let fresh = provider
                    .refresh_session(&session)
                    .await
                    .map_err(|_| refresh_hint())?;
                get_many_once(provider, fresh, refs)
                    .await
                    .map_err(map_retry)?
            }
            Err(e) => return Err(e),
        };
    Ok((session, values))
}

/// `cryptile list [namespace]`: namespace names, or item names in one.
pub async fn list(
    provider: &dyn Provider,
    session: Session,
    namespace: Option<String>,
) -> Result<(Session, Vec<String>), cryptile_core::ProviderError> {
    let Some(ns) = namespace else {
        let (session, names) =
            match list_ns_once(provider, ensure_fresh(provider, &session).await).await {
                Ok(v) => v,
                Err(cryptile_core::ProviderError::AuthExpired) => {
                    let fresh = provider
                        .refresh_session(&session)
                        .await
                        .map_err(|_| refresh_hint())?;
                    list_ns_once(provider, fresh).await.map_err(map_retry)?
                }
                Err(e) => return Err(e),
            };
        return Ok((session, names.into_iter().map(|n| n.name).collect()));
    };

    let (session, metas) =
        match list_items_once(provider, ensure_fresh(provider, &session).await, &ns).await {
            Ok(v) => v,
            Err(cryptile_core::ProviderError::AuthExpired) => {
                let fresh = provider
                    .refresh_session(&session)
                    .await
                    .map_err(|_| refresh_hint())?;
                list_items_once(provider, fresh, &ns)
                    .await
                    .map_err(map_retry)?
            }
            Err(e) => return Err(e),
        };
    Ok((session, metas.into_iter().map(|m| m.name).collect()))
}
