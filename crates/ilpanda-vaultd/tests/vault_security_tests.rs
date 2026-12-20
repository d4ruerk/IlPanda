use ilpanda_vaultd::{VaultCredential, VaultRequest, VaultResponse, VaultServer};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

#[tokio::test]
async fn test_vault_user_action_token_gating() {
    let tmp = tempfile::tempdir().unwrap();
    let storage_file = tmp.path().join("vault.db");
    let auth_secret = "test_auth_secret_32_bytes_minimum_entropy";

    let session_key = Arc::new(RwLock::new(None));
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
    assert!(!format!("{:?}", cred).contains("SuperSecretTokenPassword"));

    // 1. Unauthenticated GenerateUserActionToken -> AccessDenied
    let bad_gen = serde_json::to_vec(&VaultRequest::GenerateUserActionToken {
        auth_secret: "wrong".to_string(),
    })
    .unwrap();
    let resp = VaultServer::handle_client_request(
        &bad_gen,
        auth_secret,
        session_key.clone(),
        creds.clone(),
        tokens.clone(),
        &storage_file,
        failed.clone(),
        last_fail.clone(),
    )
    .await;
    assert!(matches!(resp, VaultResponse::AccessDenied(_)));

    // 2. Unlock vault in RAM with strong passphrase
    let unlock_bytes = serde_json::to_vec(&VaultRequest::Unlock {
        auth_secret: auth_secret.to_string(),
        passphrase: "StrongVaultPassphrase!123".to_string(),
    })
    .unwrap();
    let unlock_resp = VaultServer::handle_client_request(
        &unlock_bytes,
        auth_secret,
        session_key.clone(),
        creds.clone(),
        tokens.clone(),
        &storage_file,
        failed.clone(),
        last_fail.clone(),
    )
    .await;
    assert!(matches!(unlock_resp, VaultResponse::Success));

    // 3. Attempt to store credential WITHOUT valid user click token -> AccessDenied
    let unauthorized_req = VaultRequest::StoreCredential {
        user_action_token: "fake_or_unauthorized_token".to_string(),
        credential: cred.clone(),
    };
    let req_bytes = serde_json::to_vec(&unauthorized_req).unwrap();
    let resp = VaultServer::handle_client_request(
        &req_bytes,
        auth_secret,
        session_key.clone(),
        creds.clone(),
        tokens.clone(),
        &storage_file,
        failed.clone(),
        last_fail.clone(),
    )
    .await;
    assert!(matches!(resp, VaultResponse::AccessDenied(_)));

    // 4. Generate authenticated action token
    let gen_bytes = serde_json::to_vec(&VaultRequest::GenerateUserActionToken {
        auth_secret: auth_secret.to_string(),
    })
    .unwrap();
    let gen_resp = VaultServer::handle_client_request(
        &gen_bytes,
        auth_secret,
        session_key.clone(),
        creds.clone(),
        tokens.clone(),
        &storage_file,
        failed.clone(),
        last_fail.clone(),
    )
    .await;
    let valid_token = match gen_resp {
        VaultResponse::TokenGenerated(t) => t,
        other => panic!("Expected token generated, got {:?}", other),
    };

    // 5. Store credential WITH valid token -> Success (no plaintext .key created)
    let store_bytes = serde_json::to_vec(&VaultRequest::StoreCredential {
        user_action_token: valid_token.clone(),
        credential: cred.clone(),
    })
    .unwrap();
    let store_resp = VaultServer::handle_client_request(
        &store_bytes,
        auth_secret,
        session_key.clone(),
        creds.clone(),
        tokens.clone(),
        &storage_file,
        failed.clone(),
        last_fail.clone(),
    )
    .await;
    assert!(matches!(store_resp, VaultResponse::Success));
    assert!(!storage_file.with_extension("key").exists());

    // 6. Token is single-use; reusing it must fail
    let reuse_bytes = serde_json::to_vec(&VaultRequest::GetCredential {
        user_action_token: valid_token,
        domain: "github.com".to_string(),
        username: None,
    })
    .unwrap();
    let reuse_resp = VaultServer::handle_client_request(
        &reuse_bytes,
        auth_secret,
        session_key.clone(),
        creds.clone(),
        tokens.clone(),
        &storage_file,
        failed.clone(),
        last_fail.clone(),
    )
    .await;
    assert!(matches!(reuse_resp, VaultResponse::AccessDenied(_)));

    // 7. Retrieve credential with fresh token
    let gen_resp2 = VaultServer::handle_client_request(
        &gen_bytes,
        auth_secret,
        session_key.clone(),
        creds.clone(),
        tokens.clone(),
        &storage_file,
        failed.clone(),
        last_fail.clone(),
    )
    .await;
    let valid_token2 = match gen_resp2 {
        VaultResponse::TokenGenerated(t) => t,
        other => panic!("Expected token generated, got {:?}", other),
    };
    let get_bytes = serde_json::to_vec(&VaultRequest::GetCredential {
        user_action_token: valid_token2,
        domain: "github.com".to_string(),
        username: Some("d4ruerk".to_string()),
    })
    .unwrap();
    let get_resp = VaultServer::handle_client_request(
        &get_bytes,
        auth_secret,
        session_key,
        creds,
        tokens,
        &storage_file,
        failed,
        last_fail,
    )
    .await;
    match get_resp {
        VaultResponse::CredentialFound(Some(found)) => {
            assert_eq!(found.username, "d4ruerk");
            assert_eq!(found.password, "SuperSecretTokenPassword");
        }
        other => panic!("Expected credential found, got {:?}", other),
    }
}
