pub mod hus_app;
pub mod hus_registry;

pub use hus_app::{HusApp, RegistrationInfo as HusAppRegistrationInfo};
pub type HusAppInfo = hus_app::AppInfo;
pub use hus_registry::{HusRegistry, PendingUpgradeInfo};

use std::sync::Arc;
use tvm_client::ClientContext;

/// The account's current state (BOC, base64), which `run_tvm` executes a
/// getter against. Fetched by `account_id` and `dapp_id`, the only form the
/// Acki Nacki GraphQL API accepts. An account that isn't deployed is an
/// error, never an empty state.
pub(crate) async fn account_boc(
    context: &Arc<ClientContext>,
    dapp_id: &str,
    account_id_0x: &str,
) -> Result<String, String> {
    let account_id = account_id_0x.trim_start_matches("0:");
    let result = tvm_client::net::query(
        Arc::clone(context),
        tvm_client::net::ParamsOfQuery {
            query: "query($a: String!, $d: String!) { blockchain { account(account_id: $a, dapp_id: $d) { info { boc } } } }"
                .to_string(),
            variables: Some(serde_json::json!({ "a": account_id, "d": dapp_id })),
        },
    )
    .await
    .map_err(|e| format!("fetch account {dapp_id}::{account_id}: {e}"))?;
    result.result["data"]["blockchain"]["account"]["info"]["boc"]
        .as_str()
        .filter(|b| !b.is_empty())
        .map(str::to_string)
        .ok_or_else(|| format!("account {dapp_id}::{account_id} is not deployed"))
}
