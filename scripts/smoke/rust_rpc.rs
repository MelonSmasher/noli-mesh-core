//! Copied into the exact-pinned Noli checkout only by isolated CI.
use std::{path::PathBuf, process::Command, sync::Arc, time::Duration};
use noli_server::{Config, paths::ServerPaths, runtime::AgentFactory};
use noli_ui_api::SecretStoreKind;
use noli_wire::Limits;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn extracted_core_real_rust_rpc() {
    let root = tempfile::tempdir().unwrap();
    let paths = ServerPaths::new(root.path().join("srv"), root.path().join("data"));
    // No agent is launched or subscription installed. Only the genuine server
    // ingress/authentication/descriptor/server.info path is exercised.
    let factory: AgentFactory = Arc::new(|_| Arc::new(noli_adapter_fake::FakeAgent::new()));
    let running = noli_server::start(Config {
        paths: paths.clone(), secret_store: SecretStoreKind::File,
        limits: Limits::DEFAULT, agent: Some(factory),
    }).await.unwrap();
    let client = noli_mesh::MeshClient::new(noli_server::mesh::control_path(&paths));
    let mut ready = false;
    for _ in 0..100 {
        if let Ok(status) = client.status().await {
            assert!(!status.enabled);
            assert_eq!(status.state, "disabled");
            assert!(client.dial(&status.instance_id).await.is_err());
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "supervised extracted helper did not become ready");
    // The dedicated ingress must reject a missing application identity preface.
    let raw = tokio::net::UnixStream::connect(paths.dir.join("mesh-ingress.sock")).await.unwrap();
    let denied = tokio::time::timeout(Duration::from_secs(5),
        tokio_tungstenite::client_async("ws://noli/ws", raw)).await;
    assert!(matches!(denied, Ok(Err(_))), "unframed ingress was not denied");
    let core = PathBuf::from(std::env::var_os("NOLI_MESH_CORE_CHECKOUT").unwrap());
    let ingress = paths.dir.join("mesh-ingress.sock");
    let output = tokio::task::spawn_blocking(move || Command::new("go")
        .current_dir(core).args(["test", "-race", "./mesh", "-run", "^TestProductionRustIngress$", "-count=1", "-v"])
        .env("NOLI_MESH_SMOKE_INGRESS", ingress).output().unwrap()).await.unwrap();
    // Emit only this known smoke's bounded application messages, not server logs.
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "Go/Rust ingress smoke failed: {stdout}\n{stderr}");
    assert!(stdout.contains("--- PASS: TestProductionRustIngress"));
    assert!(!stdout.contains("--- SKIP:"));
    println!("{stdout}");
    running.shutdown();
    tokio::time::timeout(Duration::from_secs(10), running.wait()).await.unwrap().unwrap();
    assert!(client.status().await.is_err(), "helper outlived the Rust supervisor");
    println!("COMPOSED_RUST_RPC_SMOKE_OK");
}
