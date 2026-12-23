//! `junction login` / `junction logout`: one sign-in per tenant that serves
//! every Entra-protected service, like `az login`. Afterwards commands run
//! without `--context`; each operation gets a token for its own audience.
use crate::{OutputOptions, credential_lock::CredentialLock};
use anyhow::{Result, bail};
use junction_auth::{
    AuthFlow, TokenRequest,
    session::{self, AZURE_CLI_CLIENT_ID, GRAPH_CLI_CLIENT_ID, Sessions, Slot},
    storage::OsCredentialStore,
};
use junction_core::cloud::MicrosoftCloud;
use serde_json::json;
use std::{path::Path, time::Duration};

const CLOUDS: [MicrosoftCloud; 4] = [
    MicrosoftCloud::Public,
    MicrosoftCloud::UsGovernment,
    MicrosoftCloud::UsGovernmentDod,
    MicrosoftCloud::China,
];

#[derive(clap::Args)]
pub struct LoginArgs {
    /// Tenant ID or verified domain (for example contoso.onmicrosoft.com).
    #[arg(long)]
    tenant: String,
    #[arg(long, value_enum, default_value = "public")]
    cloud: CloudArg,
    /// Sign in with one client application for every service instead of
    /// Microsoft's Azure CLI (Azure, Defender) and Graph Command Line Tools
    /// (Graph, Intune) public clients.
    #[arg(long)]
    client_id: Option<String>,
    /// Graph permission to request (and consent to) at sign-in, for example
    /// DeviceManagementManagedDevices.Read.All. Repeatable. Without it the
    /// sign-in receives the Graph permissions already consented.
    #[arg(long = "graph-scope")]
    graph_scopes: Vec<String>,
    /// Sign in with a device code (for hosts without a browser).
    #[arg(long)]
    use_device_code: bool,
    /// Print the browser sign-in address instead of opening a browser.
    #[arg(long, conflicts_with = "use_device_code")]
    no_browser: bool,
    #[arg(long, default_value = "default")]
    profile: String,
    #[arg(long, default_value_t = 600, value_parser = clap::value_parser!(u64).range(1..=3600))]
    timeout_seconds: u64,
}
#[derive(clap::Args)]
pub struct LogoutArgs {
    /// Defaults to the signed-in session.
    #[arg(long)]
    tenant: Option<String>,
    #[arg(long, value_enum)]
    cloud: Option<CloudArg>,
    #[arg(long)]
    profile: Option<String>,
}
#[derive(Clone, Copy, clap::ValueEnum)]
enum CloudArg {
    Public,
    UsGovernment,
    UsGovernmentDod,
    China,
}
impl From<CloudArg> for MicrosoftCloud {
    fn from(cloud: CloudArg) -> Self {
        match cloud {
            CloudArg::Public => Self::Public,
            CloudArg::UsGovernment => Self::UsGovernment,
            CloudArg::UsGovernmentDod => Self::UsGovernmentDod,
            CloudArg::China => Self::China,
        }
    }
}

/// Graph audiences get the Graph sign-in; every other audience the default one.
pub fn slot(audience: &str) -> Slot {
    let graph = CLOUDS.iter().any(|cloud| {
        cloud
            .endpoints()
            .ok()
            .and_then(|e| e.graph)
            .and_then(|g| g.audience)
            .is_some_and(|g| g == audience)
    });
    if graph { Slot::Graph } else { Slot::Default }
}
/// Every audience any built-in cloud defines, for clearing cached tokens.
fn all_audiences() -> Vec<String> {
    let mut audiences: Vec<String> = CLOUDS
        .iter()
        .filter_map(|cloud| cloud.endpoints().ok())
        .flat_map(|endpoints| endpoints.audiences())
        .collect();
    audiences.sort();
    audiences.dedup();
    audiences
}
fn session_request(tenant: &str, authority: &str, audience: &str, profile: &str) -> TokenRequest {
    TokenRequest {
        tenant: tenant.into(),
        authority: authority.into(),
        audience: audience.into(),
        scopes: vec![],
        credential_profile: profile.into(),
        flow: AuthFlow::Session,
        api_key: None,
    }
}
/// Graph scopes may be given bare (`User.Read`) or fully qualified.
fn graph_scope(graph: &str, scope: &str) -> Result<String> {
    if scope.is_empty() || scope.len() > 256 || scope.chars().any(char::is_whitespace) {
        bail!("invalid Graph scope");
    }
    if scope.contains("://") {
        if !scope.starts_with(&format!("{}/", graph.trim_end_matches('/'))) {
            bail!("--graph-scope must be a Graph permission");
        }
        return Ok(scope.to_owned());
    }
    Ok(format!("{}/{scope}", graph.trim_end_matches('/')))
}

struct Step {
    slot: Slot,
    client_id: String,
    audience: String,
    scopes: Vec<String>,
    label: &'static str,
}
fn plan(
    client_id: Option<&str>,
    arm: &str,
    graph: &str,
    graph_scopes: &[String],
) -> Result<Vec<Step>> {
    let graph_scopes = if graph_scopes.is_empty() {
        vec![session::default_scope(graph)]
    } else {
        graph_scopes
            .iter()
            .map(|scope| graph_scope(graph, scope))
            .collect::<Result<_>>()?
    };
    let arm_scopes = vec![session::default_scope(arm)];
    Ok(match client_id {
        // One client: sign in where consent is requested, then redeem the
        // same grant for every audience.
        Some(client) if !graph_scopes.iter().any(|s| s.ends_with("/.default")) => vec![Step {
            slot: Slot::Default,
            client_id: client.into(),
            audience: graph.into(),
            scopes: graph_scopes,
            label: "all services",
        }],
        Some(client) => vec![Step {
            slot: Slot::Default,
            client_id: client.into(),
            audience: arm.into(),
            scopes: arm_scopes,
            label: "all services",
        }],
        None => vec![
            Step {
                slot: Slot::Default,
                client_id: AZURE_CLI_CLIENT_ID.into(),
                audience: arm.into(),
                scopes: arm_scopes,
                label: "Azure, Defender and Log Analytics",
            },
            Step {
                slot: Slot::Graph,
                client_id: GRAPH_CLI_CLIENT_ID.into(),
                audience: graph.into(),
                scopes: graph_scopes,
                label: "Microsoft Graph (Entra, Intune, M365)",
            },
        ],
    })
}

pub async fn login(args: &LoginArgs, output: &OutputOptions) -> Result<()> {
    if !OsCredentialStore::available() {
        bail!("OS credential storage is unavailable on this platform");
    }
    let cloud = MicrosoftCloud::from(args.cloud);
    let endpoints = cloud.endpoints()?;
    let audience = |target: &Option<junction_core::cloud::ServiceEndpoint>| {
        target
            .as_ref()
            .and_then(|t| t.audience.clone())
            .ok_or_else(|| anyhow::anyhow!("cloud has no Graph or ARM audience"))
    };
    let (arm, graph) = (audience(&endpoints.arm)?, audience(&endpoints.graph)?);
    let base = session_request(&args.tenant, &endpoints.authority, &arm, &args.profile);
    base.validate()?;
    let steps = plan(args.client_id.as_deref(), &arm, &graph, &args.graph_scopes)?;
    let _lock = CredentialLock::acquire_id(&session::lock_id(&base)?)?;
    let sessions = Sessions::new(OsCredentialStore);
    let flow = if args.use_device_code {
        AuthFlow::DeviceCode
    } else {
        AuthFlow::Pkce
    };
    let timeout = Duration::from_secs(args.timeout_seconds);
    let mut signed_in = Vec::new();
    for (index, step) in steps.iter().enumerate() {
        let mut scopes = step.scopes.clone();
        scopes.push("offline_access".into());
        let request = TokenRequest {
            scopes,
            flow,
            ..session_request(
                &args.tenant,
                &endpoints.authority,
                &step.audience,
                &args.profile,
            )
        };
        eprintln!(
            "Signing in for {} ({}/{})",
            step.label,
            index + 1,
            steps.len()
        );
        let (token, refresh) = if args.use_device_code {
            crate::auth_cli::device_login(&request, &step.client_id, timeout).await?
        } else {
            crate::browser_login::login(&request, &step.client_id, timeout, !args.no_browser)
                .await?
        };
        let refresh = refresh.ok_or_else(|| {
            anyhow::anyhow!("Entra returned no refresh credential; the session cannot be saved")
        })?;
        if index == 0 {
            // Replace any earlier session only once a new sign-in succeeded.
            sessions.logout(&base, &all_audiences())?;
        }
        let target = session_request(
            &args.tenant,
            &endpoints.authority,
            &step.audience,
            &args.profile,
        );
        sessions.save_login(step.slot, &target, &token, &refresh)?;
        signed_in.push(json!({
            "services": step.label,
            "client_id": step.client_id,
            "granted_scopes": token.metadata().scopes,
        }));
    }
    let context = crate::session_context_path()
        .ok_or_else(|| anyhow::anyhow!("HOME is unavailable for the session context"))?;
    write_context(
        &context,
        &json!({
            "cloud": cloud,
            "tenant": args.tenant,
            "credential_profile": args.profile,
            "flow": "session",
        }),
    )?;
    output.emit(&json!({
        "status": "authenticated",
        "tenant": args.tenant,
        "cloud": cloud,
        "credential_profile": args.profile,
        "sign_ins": signed_in,
        "context": context,
    }))
}
/// The context holds no credentials, but is kept private like other state.
fn write_context(path: &Path, value: &serde_json::Value) -> Result<()> {
    if let Some(parent) = path.parent() {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(parent)?;
    }
    crate::atomic_write(path, &serde_json::to_vec_pretty(value)?)
}

/// Delete a session's grants and cached tokens under its lock.
pub fn clear(request: &TokenRequest) -> Result<()> {
    if !OsCredentialStore::available() {
        bail!("OS credential storage is unavailable on this platform");
    }
    let _lock = CredentialLock::acquire_id(&session::lock_id(request)?)?;
    Sessions::new(OsCredentialStore).logout(request, &all_audiences())
}

pub fn logout(args: &LogoutArgs, output: &OutputOptions) -> Result<()> {
    let current = crate::session_context()?
        .map(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes))
        .transpose()
        .map_err(|_| anyhow::anyhow!("invalid session context"))?;
    let field = |name: &str| {
        current
            .as_ref()
            .and_then(|c| c[name].as_str())
            .map(str::to_owned)
    };
    let tenant = args
        .tenant
        .clone()
        .or_else(|| field("tenant"))
        .ok_or_else(|| anyhow::anyhow!("not signed in; pass --tenant to remove a saved session"))?;
    let profile = args
        .profile
        .clone()
        .or_else(|| field("credential_profile"))
        .unwrap_or_else(|| "default".into());
    let cloud = match (args.cloud, current.as_ref().map(|c| c["cloud"].clone())) {
        (Some(cloud), _) => MicrosoftCloud::from(cloud),
        (None, Some(value)) if !value.is_null() => {
            serde_json::from_value(value).map_err(|_| anyhow::anyhow!("invalid session context"))?
        }
        _ => MicrosoftCloud::Public,
    };
    let endpoints = cloud.endpoints()?;
    let request = session_request(
        &tenant,
        &endpoints.authority,
        &endpoints.audiences().into_iter().next().unwrap_or_default(),
        &profile,
    );
    clear(&request)?;
    let same = field("tenant").is_some_and(|t| t.eq_ignore_ascii_case(&tenant))
        && field("credential_profile").unwrap_or_else(|| "default".into()) == profile;
    if same && let Some(path) = crate::session_context_path() {
        std::fs::remove_file(path).or_else(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                Ok(())
            } else {
                Err(error)
            }
        })?;
    }
    output.emit(&json!({
        "status": "logged_out",
        "tenant": tenant,
        "credential_profile": profile,
        "note": "Saved credentials were removed. Microsoft tokens are not revoked and browser sessions remain.",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    const ARM: &str = "https://management.core.windows.net/";
    const GRAPH: &str = "https://graph.microsoft.com";

    #[test]
    fn default_plan_signs_in_both_microsoft_clients() {
        let steps = plan(None, ARM, GRAPH, &[]).unwrap();
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].client_id, AZURE_CLI_CLIENT_ID);
        assert_eq!(
            steps[0].scopes,
            ["https://management.core.windows.net//.default"]
        );
        assert_eq!(steps[1].client_id, GRAPH_CLI_CLIENT_ID);
        assert_eq!(steps[1].slot, Slot::Graph);
        assert_eq!(steps[1].scopes, ["https://graph.microsoft.com/.default"]);
    }
    #[test]
    fn graph_scopes_are_qualified_and_own_clients_sign_in_once() {
        let steps = plan(
            Some("own-app"),
            ARM,
            GRAPH,
            &["DeviceManagementManagedDevices.Read.All".into()],
        )
        .unwrap();
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].audience, GRAPH);
        assert_eq!(
            steps[0].scopes,
            ["https://graph.microsoft.com/DeviceManagementManagedDevices.Read.All"]
        );
        let steps = plan(Some("own-app"), ARM, GRAPH, &[]).unwrap();
        assert_eq!((steps.len(), steps[0].audience.as_str()), (1, ARM));
        assert!(plan(None, ARM, GRAPH, &["https://management.azure.com/x".into()]).is_err());
        assert!(plan(None, ARM, GRAPH, &["two words".into()]).is_err());
    }
    #[test]
    fn only_graph_audiences_use_the_graph_sign_in() {
        assert_eq!(slot(GRAPH), Slot::Graph);
        assert_eq!(slot("https://graph.microsoft.us"), Slot::Graph);
        assert_eq!(slot(ARM), Slot::Default);
        assert_eq!(slot("https://api.security.microsoft.com"), Slot::Default);
        let audiences = all_audiences();
        assert!(audiences.iter().any(|a| a == GRAPH) && audiences.iter().any(|a| a == ARM));
    }
}
