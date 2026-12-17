use ilpanda_vaultd::{VaultCredential, VaultRequest, VaultResponse, VaultServer};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

#[tokio::test]
async fn test_vault_user_action_token_gating() {
    let tmp = tempfile::tempdir().unwrap();
    let storage_file = tmp.path().join("vault.db");

    let creds = Arc::new(RwLock::new(HashMap::new()));
    let tokens = Arc::new(RwLock::new(HashMap::new()));
    let failed = Arc::new(RwLock::new(0));
    let last_fail = Arc::new(RwLock::new(std::time::Instant::now()));

    let cred = VaultCredential {
        id: "cred-1".to_string(),
        domain: "github.com".to_string(),
        username: "d4ruerk".to_string(),
        password: "SuperSecretTokenPassword".to_string(),
        created_at_utc: 123456789,
    };

    // 1. Attempt to store credential WITHOUT valid user click token -> AccessDenied
    let unauthorized_req = VaultRequest::StoreCredential {
        user_action_token: "fake_or_unauthorized_token".to_string(),
        credential: cred.clone(),
    };
    let req_bytes = serde_json::to_vec(&unauthorized_req).unwrap();
    let resp = VaultServer::handle_client_request(
        &req_bytes,
        creds.clone(),
        tokens.clone(),
        &storage_file,
        failed.clone(),
        last_fail.clone(),
    )
    .await;

    assert!(matches!(resp, VaultResponse::AccessDenied(_)));

    // 2. Generate valid physical user click action token
    let gen_req = VaultRequest::GenerateUserActionToken;
    let gen_bytes = serde_json::to_vec(&gen_req).unwrap();
    let gen_resp = VaultServer::handle_client_request(
        &gen_bytes,
        creds.clone(),
        tokens.clone(),
        &storage_file,
        failed.clone(),
        last_fail.clone(),
    )
    .await;

    let valid_token = match gen_resp {
        VaultResponse::TokenGenerated(t) => t,
        _ => panic!("Expected token generated"),
    };

    // 3. Store credential WITH valid token -> Success
    let authorized_store = VaultRequest::StoreCredential {
        user_action_token: valid_token.clone(),
        credential: cred.clone(),
    };
    let store_bytes = serde_json::to_vec(&authorized_store).unwrap();
    let store_resp = VaultServer::handle_client_request(
        &store_bytes,
        creds.clone(),
        tokens.clone(),
        &storage_file,
        failed.clone(),
        last_fail.clone(),
    )
    .await;
    assert!(matches!(store_resp, VaultResponse::Success));

    // 4. Token is single-use; reusing it must fail
    let reuse_req = VaultRequest::GetCredential {
        user_action_token: valid_token,
        domain: "github.com".to_string(),
    };
    let reuse_bytes = serde_json::to_vec(&reuse_req).unwrap();
    let reuse_resp = VaultServer::handle_client_request(
        &reuse_bytes,
        creds.clone(),
        tokens.clone(),
        &storage_file,
        failed.clone(),
        last_fail.clone(),
    )
    .await;
    assert!(matches!(reuse_resp, VaultResponse::AccessDenied(_)));

    // 5. Generate fresh token to retrieve credential
    let gen_req2 = VaultRequest::GenerateUserActionToken;
    let gen_bytes2 = serde_json::to_vec(&gen_req2).unwrap();
    let gen_resp2 = VaultServer::handle_client_request(
        &gen_bytes2,
        creds.clone(),
        tokens.clone(),
        &storage_file,
        failed.clone(),
        last_fail.clone(),
    )
    .await;
    let valid_token2 = match gen_resp2 {
        VaultResponse::TokenGenerated(t) => t,
        _ => panic!("Expected token generated"),
    };

    let get_req = VaultRequest::GetCredential {
        user_action_token: valid_token2,
        domain: "github.com".to_string(),
    };
    let get_bytes = serde_json::to_vec(&get_req).unwrap();
    let get_resp = VaultServer::handle_client_request(
        &get_bytes,
        creds.clone(),
        tokens.clone(),
        &storage_file,
        failed.clone(),
        last_fail.clone(),
    )
    .await;

    match get_resp {
        VaultResponse::CredentialFound(Some(found)) => {
            assert_eq!(found.username, "d4ruerk");
            assert_eq!(found.password, "SuperSecretTokenPassword");
        }
        _ => panic!("Expected credential found"),
    }
}
