//! Standalone Tunnelbana server entry point.

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let config_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "config/proxy.toml".to_string());
    if let Err(error) = tunnelbana::ServerBuilder::new()
        .initialize_tracing()
        .run(&config_path)
        .await
    {
        eprintln!("failed to start tunnelbana with {config_path}: {error}");
        std::process::exit(1);
    }
    Ok(())
}
