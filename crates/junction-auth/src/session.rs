//! Multi-resource sign-in, the Junction equivalent of `az login`.
//!
//! One interactive grant per tenant is saved once. Each service audience
//! (Graph for Intune and Entra, Azure Resource Manager, Defender XDR, Defender
//! for Endpoint, Log Analytics, ...) is then redeemed from that grant on
//! demand, so no per-service login or context is needed. Access tokens are
//! cached per audience; the refresh credential stays in the OS credential
//! store and rotates when Entra issues a replacement.
use crate::{
    AccessToken, AuthFlow, Secret, TokenRequest,
    refresh::RefreshCredential,
    storage::{CredentialStore, StoredTokens},
};
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;
use zeroize::Zeroizing;

/// Microsoft's public client for the Azure CLI. Pre-authorized for Azure
/// Resource Manager and other Azure resources.
pub const AZURE_CLI_CLIENT_ID: &str = "04b07795-8ddb-461a-bbee-02f9e1bf7b46";
/// Microsoft Graph Command Line Tools. Unlike the Azure CLI client it can
/// request Graph permissions dynamically, which Intune and Defender Graph
/// endpoints need (for example `DeviceManagementManagedDevices.Read.All`).
pub const GRAPH_CLI_CLIENT_ID: &str = "14d82eec-204b-4c2f-b7e8-296a70dab67e";

/// Which saved grant serves an audience. Graph uses its own client by default
/// because the Azure CLI client cannot obtain Intune permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Slot {
    Graph,
    Default,
}
impl Slot {
    pub const ALL: [Slot; 2] = [Slot::Default, Slot::Graph];
    fn label(self) -> &'static str {
        match self {
            Slot::Graph => "graph",
            Slot::Default => "default",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    tenant: String,
    authority: String,
    profile: String,
    slot: Slot,
    client_id: String,
    refresh_token: Zeroizing<String>,
}

/// Secret-free, operator-facing failure: not signed in, or a saved sign-in
/// that Entra refused. Hosts may print it as-is.
#[derive(Debug, Clone, Serialize)]
pub struct SessionError {
    pub error: &'static str,
    pub message: String,
}
impl SessionError {
    pub fn login_required(message: impl Into<String>) -> Self {
        Self {
            error: "session_login_required",
            message: message.into(),
        }
    }
}
impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for SessionError {}

/// Safe description of a saved sign-in.
#[derive(Debug, Clone, Serialize)]
pub struct SlotStatus {
    pub slot: Slot,
    pub client_id: String,
}

/// A session request names a tenant, authority, profile and the target
/// audience; it carries no scopes because each audience uses `.default`.
fn validate(request: &TokenRequest) -> Result<()> {
    request.validate()?;
    if request.flow != AuthFlow::Session || !request.scopes.is_empty() || request.api_key.is_some()
    {
        bail!("session credentials require a session request without scopes");
    }
    Ok(())
}
fn digest(parts: &[&str]) -> Result<String> {
    let bytes = serde_json::to_vec(parts)
        .map_err(|_| anyhow::anyhow!("credential context encoding failed"))?;
    Ok(Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}
fn account(request: &TokenRequest, slot: Slot) -> Result<String> {
    let key = request.key()?;
    digest(&[
        "session-v1",
        &key.tenant,
        &key.authority,
        &key.profile,
        slot.label(),
    ])
}
/// Stable, secret-free identifier for locking every credential of one
/// session (all audiences share the rotating refresh credential).
pub fn lock_id(request: &TokenRequest) -> Result<String> {
    let key = request.key()?;
    digest(&["session-lock-v1", &key.tenant, &key.authority, &key.profile])
}
/// The `.default` scope for an audience. ARM's audience ends in `/`, which
/// correctly yields `https://management.core.windows.net//.default`.
pub fn default_scope(audience: &str) -> String {
    format!("{audience}/.default")
}

pub struct Sessions<S> {
    tokens: StoredTokens<S>,
}
impl<S: CredentialStore> Sessions<S> {
    pub fn new(store: S) -> Self {
        Self {
            tokens: StoredTokens::new(store),
        }
    }
    /// Save the grant from a completed interactive login, and cache the
    /// access token it came with under the session request for its audience.
    pub fn save_login(
        &self,
        slot: Slot,
        session: &TokenRequest,
        token: &AccessToken,
        refresh: &RefreshCredential,
    ) -> Result<()> {
        validate(session)?;
        let origin = refresh.request.key()?;
        let key = session.key()?;
        if !matches!(refresh.request.flow, AuthFlow::Pkce | AuthFlow::DeviceCode)
            || origin.tenant != key.tenant
            || origin.authority != key.authority
            || origin.profile != key.profile
        {
            bail!("sign-in does not match the session context");
        }
        self.write(slot, session, &refresh.client_id, refresh.secret.expose())?;
        self.tokens.save(session, token)
    }
    fn write(
        &self,
        slot: Slot,
        request: &TokenRequest,
        client_id: &str,
        secret: &str,
    ) -> Result<()> {
        if secret.is_empty() || secret.len() > 16 * 1024 {
            bail!("invalid refresh credential size");
        }
        let key = request.key()?;
        let record = Record {
            version: 1,
            tenant: key.tenant,
            authority: key.authority,
            profile: key.profile,
            slot,
            client_id: client_id.to_owned(),
            refresh_token: Zeroizing::new(secret.to_owned()),
        };
        let bytes = Zeroizing::new(
            serde_json::to_vec(&record)
                .map_err(|_| anyhow::anyhow!("credential encoding failed"))?,
        );
        self.tokens.store().write(&account(request, slot)?, &bytes)
    }
    fn read(&self, request: &TokenRequest, slot: Slot) -> Result<Option<Record>> {
        let Some(bytes) = self.tokens.store().read(&account(request, slot)?)? else {
            return Ok(None);
        };
        let record: Record = serde_json::from_slice(&bytes)
            .map_err(|_| anyhow::anyhow!("invalid stored session"))?;
        let key = request.key()?;
        if record.version != 1
            || record.slot != slot
            || record.tenant != key.tenant
            || record.authority != key.authority
            || record.profile != key.profile
            || record.refresh_token.is_empty()
            || record.refresh_token.len() > 16 * 1024
        {
            bail!("stored session context mismatch");
        }
        Ok(Some(record))
    }
    /// Graph falls back to the default grant when only one client signed in.
    fn grant(&self, request: &TokenRequest, slot: Slot) -> Result<Option<Record>> {
        match self.read(request, slot)? {
            Some(record) => Ok(Some(record)),
            None if slot == Slot::Graph => self.read(request, Slot::Default),
            None => Ok(None),
        }
    }
    /// Saved sign-ins for this tenant and profile, without contacting Microsoft.
    pub fn status(&self, request: &TokenRequest) -> Result<Vec<SlotStatus>> {
        let mut slots = Vec::new();
        for slot in Slot::ALL {
            if let Some(record) = self.read(request, slot)? {
                slots.push(SlotStatus {
                    slot,
                    client_id: record.client_id,
                });
            }
        }
        Ok(slots)
    }
    /// The cached access token for this audience, if still valid.
    pub fn cached(&self, request: &TokenRequest) -> Result<Option<AccessToken>> {
        validate(request)?;
        self.tokens.load(request)
    }
    /// Remove every grant and the cached tokens for the given audiences.
    /// Microsoft tokens are not revoked and browser sessions remain.
    pub fn logout(&self, request: &TokenRequest, audiences: &[String]) -> Result<()> {
        for slot in Slot::ALL {
            self.tokens.store().delete(&account(request, slot)?)?;
        }
        for audience in audiences {
            let mut cached = request.clone();
            cached.audience = audience.clone();
            self.tokens.logout(&cached)?;
        }
        Ok(())
    }
    /// Return a token for the request's audience, redeeming the saved grant
    /// when no cached token is valid. Never starts an interactive sign-in.
    /// Callers must hold the session lock ([`lock_id`]).
    pub async fn acquire(&self, request: &TokenRequest, slot: Slot) -> Result<AccessToken> {
        validate(request)?;
        if let Some(token) = self.tokens.load(request)? {
            return Ok(token);
        }
        let endpoint = format!(
            "{}/{}/oauth2/v2.0/token",
            request.authority.trim_end_matches('/'),
            request.tenant
        );
        let client = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|_| anyhow::anyhow!("could not initialize authentication transport"))?;
        self.redeem(request, slot, &client, &endpoint).await
    }
    async fn redeem(
        &self,
        request: &TokenRequest,
        slot: Slot,
        client: &reqwest::Client,
        endpoint: &str,
    ) -> Result<AccessToken> {
        let record = self.grant(request, slot)?.ok_or_else(|| {
            SessionError::login_required(format!(
                "not signed in to tenant {}; run junction login --tenant {}",
                request.tenant, request.tenant
            ))
        })?;
        let scope = format!("{} offline_access", default_scope(&request.audience));
        let mut response = client
            .post(endpoint)
            .form(&[
                ("client_id", record.client_id.as_str()),
                ("grant_type", "refresh_token"),
                ("refresh_token", record.refresh_token.as_str()),
                ("scope", scope.as_str()),
            ])
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("session token request failed"))?;
        let success = response.status().is_success();
        const LIMIT: usize = 1024 * 1024;
        if response
            .content_length()
            .is_some_and(|size| size > LIMIT as u64)
        {
            bail!("session token response too large");
        }
        let mut bytes = Zeroizing::new(Vec::new());
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| anyhow::anyhow!("session token response read failed"))?
        {
            if bytes.len().saturating_add(chunk.len()) > LIMIT {
                bail!("session token response too large");
            }
            bytes.extend_from_slice(&chunk);
        }
        if !success {
            return Err(SessionError {
                error: "session_token_rejected",
                message: rejection(&bytes, &request.audience),
            }
            .into());
        }
        let (token, rotated) = decode(&bytes, request)?;
        if let Some(rotated) = rotated {
            // Store under the slot that actually served the grant.
            self.write(record.slot, request, &record.client_id, rotated.expose())?;
        }
        self.tokens.save(request, &token)?;
        Ok(token)
    }
}
fn decode(bytes: &[u8], request: &TokenRequest) -> Result<(AccessToken, Option<Secret>)> {
    let mut token = crate::client_credentials::decode(bytes, request)?;
    #[derive(Deserialize)]
    struct Response {
        refresh_token: Option<Zeroizing<String>>,
        scope: Option<String>,
    }
    let response: Response = serde_json::from_slice(bytes)
        .map_err(|_| anyhow::anyhow!("invalid session token response"))?;
    token.metadata.scopes = crate::refresh::granted_scopes(response.scope.as_deref());
    let rotated = response
        .refresh_token
        .map(|secret| Secret::new(secret.to_string()))
        .transpose()?;
    Ok((token, rotated))
}
/// A secret-free explanation of a rejected grant. Only Entra's numeric
/// AADSTS codes are echoed; descriptions can contain account details.
fn rejection(bytes: &[u8], audience: &str) -> String {
    #[derive(Deserialize)]
    struct Error {
        error: Option<String>,
        #[serde(default)]
        error_codes: Vec<u64>,
    }
    let parsed: Option<Error> = serde_json::from_slice(bytes).ok();
    let codes: Vec<u64> = parsed
        .as_ref()
        .map(|e| e.error_codes.iter().copied().take(4).collect())
        .unwrap_or_default();
    let code = codes
        .iter()
        .map(|c| format!("AADSTS{c}"))
        .collect::<Vec<_>>()
        .join(", ");
    let kind = parsed.and_then(|e| e.error).unwrap_or_default();
    let hint = if codes
        .iter()
        .any(|c| matches!(c, 65001 | 65002 | 650057 | 500011 | 700016))
    {
        format!(
            "the signed-in client application has no consent for {audience}; sign in with \
             junction login --client-id <app> or request the permissions with --graph-scope"
        )
    } else if kind == "invalid_grant" || kind == "interaction_required" {
        "the saved sign-in expired, was revoked or needs re-authentication (for example MFA or \
         Conditional Access); run junction login again"
            .to_owned()
    } else {
        "run junction login again".to_owned()
    };
    if code.is_empty() {
        format!("session token request rejected: {hint}")
    } else {
        format!("session token request rejected ({code}): {hint}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, collections::BTreeMap};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[derive(Default)]
    struct MemoryStore(RefCell<BTreeMap<String, Zeroizing<Vec<u8>>>>);
    impl CredentialStore for &MemoryStore {
        fn read(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
            Ok(self.0.borrow().get(account).cloned())
        }
        fn write(&self, account: &str, bytes: &[u8]) -> Result<()> {
            self.0
                .borrow_mut()
                .insert(account.into(), Zeroizing::new(bytes.to_vec()));
            Ok(())
        }
        fn delete(&self, account: &str) -> Result<()> {
            self.0.borrow_mut().remove(account);
            Ok(())
        }
    }
    fn session(audience: &str) -> TokenRequest {
        TokenRequest {
            tenant: "tenant-a".into(),
            authority: "https://login.example.com".into(),
            audience: audience.into(),
            scopes: vec![],
            credential_profile: "default".into(),
            flow: AuthFlow::Session,
            api_key: None,
        }
    }
    fn login(audience: &str) -> TokenRequest {
        TokenRequest {
            scopes: vec![default_scope(audience), "offline_access".into()],
            flow: AuthFlow::Pkce,
            ..session(audience)
        }
    }
    fn access(request: &TokenRequest, value: &str) -> AccessToken {
        crate::client_credentials::decode(
            format!(r#"{{"access_token":"{value}","token_type":"Bearer","expires_in":3600}}"#)
                .as_bytes(),
            request,
        )
        .unwrap()
    }
    fn signed_in(store: &MemoryStore, slot: Slot, client: &str, secret: &str) {
        let arm = "https://management.example.com/";
        let refresh = RefreshCredential::new(
            &login(arm),
            client.into(),
            Secret::new(secret.into()).unwrap(),
        )
        .unwrap();
        let sessions = Sessions::new(store);
        sessions
            .save_login(
                slot,
                &session(arm),
                &access(&session(arm), "login-access"),
                &refresh,
            )
            .unwrap();
    }
    async fn server(response: String) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/token", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            loop {
                let mut chunk = [0u8; 4096];
                let n = socket.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                bytes.extend_from_slice(&chunk[..n]);
                if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&bytes[..end]).to_lowercase();
                    let len: usize = headers
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length: "))
                        .unwrap()
                        .parse()
                        .unwrap();
                    if bytes.len() >= end + 4 + len {
                        break;
                    }
                }
            }
            let _ = socket.write_all(response.as_bytes()).await;
            String::from_utf8(bytes).unwrap()
        });
        (endpoint, task)
    }
    fn reply(status: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }
    fn plain_client() -> reqwest::Client {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap()
    }

    #[test]
    fn login_seeds_its_audience_and_status_is_secret_free() {
        let store = MemoryStore::default();
        signed_in(
            &store,
            Slot::Default,
            AZURE_CLI_CLIENT_ID,
            "private-refresh",
        );
        let sessions = Sessions::new(&store);
        let arm = session("https://management.example.com/");
        assert_eq!(
            sessions.cached(&arm).unwrap().unwrap().expose(),
            "login-access"
        );
        assert!(
            sessions
                .cached(&session("https://graph.example.com"))
                .unwrap()
                .is_none()
        );
        let status = sessions.status(&arm).unwrap();
        assert_eq!(status.len(), 1);
        let text = serde_json::to_string(&status).unwrap();
        assert!(text.contains(AZURE_CLI_CLIENT_ID) && !text.contains("private-refresh"));
        // Another tenant or profile sees nothing.
        let mut other = arm.clone();
        other.tenant = "tenant-b".into();
        assert!(sessions.status(&other).unwrap().is_empty());
        other = arm.clone();
        other.credential_profile = "other".into();
        assert!(sessions.status(&other).unwrap().is_empty());
    }

    #[test]
    fn mismatched_logins_and_scoped_requests_are_rejected() {
        let store = MemoryStore::default();
        let sessions = Sessions::new(&store);
        let arm = "https://management.example.com/";
        let refresh = RefreshCredential::new(
            &login(arm),
            "client-a".into(),
            Secret::new("private".into()).unwrap(),
        )
        .unwrap();
        let mut other = session(arm);
        other.tenant = "tenant-b".into();
        assert!(
            sessions
                .save_login(Slot::Default, &other, &access(&other, "x"), &refresh)
                .is_err()
        );
        let mut scoped = session(arm);
        scoped.scopes = vec!["read".into()];
        assert!(sessions.cached(&scoped).is_err());
        assert!(store.0.borrow().is_empty());
    }

    #[tokio::test]
    async fn graph_redeems_its_own_grant_and_rotates_it() {
        let store = MemoryStore::default();
        signed_in(
            &store,
            Slot::Default,
            AZURE_CLI_CLIENT_ID,
            "default-refresh",
        );
        signed_in(&store, Slot::Graph, GRAPH_CLI_CLIENT_ID, "graph-refresh");
        let sessions = Sessions::new(&store);
        let graph = session("https://graph.example.com");
        let (url, task) = server(reply(
            "200 OK",
            r#"{"access_token":"graph-access","token_type":"Bearer","expires_in":3600,"refresh_token":"graph-rotated","scope":"https://graph.example.com/DeviceManagementManagedDevices.Read.All"}"#,
        ))
        .await;
        let token = sessions
            .redeem(&graph, Slot::Graph, &plain_client(), &url)
            .await
            .unwrap();
        let wire = task.await.unwrap();
        assert!(wire.contains(&format!("client_id={GRAPH_CLI_CLIENT_ID}")));
        assert!(wire.contains("refresh_token=graph-refresh"));
        assert!(wire.contains("scope=https%3A%2F%2Fgraph.example.com%2F.default+offline_access"));
        assert_eq!(token.expose(), "graph-access");
        assert_eq!(
            token.metadata().scopes,
            ["https://graph.example.com/DeviceManagementManagedDevices.Read.All"]
        );
        assert_eq!(
            sessions
                .read(&graph, Slot::Graph)
                .unwrap()
                .unwrap()
                .refresh_token
                .as_str(),
            "graph-rotated"
        );
        assert_eq!(
            sessions
                .read(&graph, Slot::Default)
                .unwrap()
                .unwrap()
                .refresh_token
                .as_str(),
            "default-refresh"
        );
        // The redeemed token is cached for its audience only.
        assert_eq!(
            sessions.cached(&graph).unwrap().unwrap().expose(),
            "graph-access"
        );
    }

    #[tokio::test]
    async fn graph_falls_back_to_a_single_client_sign_in() {
        let store = MemoryStore::default();
        signed_in(&store, Slot::Default, "own-app", "only-refresh");
        let sessions = Sessions::new(&store);
        let graph = session("https://graph.example.com");
        let (url, task) = server(reply(
            "200 OK",
            r#"{"access_token":"a","token_type":"Bearer","expires_in":3600,"refresh_token":"rotated"}"#,
        ))
        .await;
        sessions
            .redeem(&graph, Slot::Graph, &plain_client(), &url)
            .await
            .unwrap();
        assert!(task.await.unwrap().contains("client_id=own-app"));
        assert!(sessions.read(&graph, Slot::Graph).unwrap().is_none());
        assert_eq!(
            sessions
                .read(&graph, Slot::Default)
                .unwrap()
                .unwrap()
                .refresh_token
                .as_str(),
            "rotated"
        );
    }

    #[tokio::test]
    async fn rejections_name_codes_without_echoing_the_response() {
        let store = MemoryStore::default();
        signed_in(
            &store,
            Slot::Default,
            AZURE_CLI_CLIENT_ID,
            "private-refresh",
        );
        let sessions = Sessions::new(&store);
        let request = session("https://api.security.example.com");
        let (url, task) = server(reply(
            "400 Bad Request",
            r#"{"error":"invalid_grant","error_description":"sensitive user@contoso detail","error_codes":[65001]}"#,
        ))
        .await;
        let error = sessions
            .redeem(&request, Slot::Default, &plain_client(), &url)
            .await
            .unwrap_err()
            .to_string();
        task.await.unwrap();
        assert!(
            error.contains("AADSTS65001") && error.contains("consent"),
            "{error}"
        );
        assert!(!error.contains("sensitive") && !error.contains("private-refresh"));
        // A failed grant leaves the saved sign-in untouched.
        assert_eq!(
            sessions
                .read(&request, Slot::Default)
                .unwrap()
                .unwrap()
                .refresh_token
                .as_str(),
            "private-refresh"
        );
        let missing = MemoryStore::default();
        let error = Sessions::new(&missing)
            .redeem(&request, Slot::Default, &plain_client(), &url)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("junction login"));
    }

    #[test]
    fn logout_removes_grants_and_listed_audience_caches() {
        let store = MemoryStore::default();
        signed_in(&store, Slot::Default, AZURE_CLI_CLIENT_ID, "a");
        signed_in(&store, Slot::Graph, GRAPH_CLI_CLIENT_ID, "b");
        let sessions = Sessions::new(&store);
        let arm = session("https://management.example.com/");
        sessions
            .logout(&arm, &["https://management.example.com/".into()])
            .unwrap();
        assert!(store.0.borrow().is_empty());
        assert_eq!(lock_id(&arm).unwrap().len(), 64);
        assert_ne!(
            lock_id(&arm).unwrap(),
            account(&arm, Slot::Default).unwrap()
        );
    }
}
