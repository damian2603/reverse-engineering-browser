use clap::Parser;
use origin_trace_backend::{App, Options, PublishedEndpoint};
#[tokio::main]
async fn run_main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let options = Options::parse().resolve()?;
    // Before the endpoint is published and the launcher can send its
    // CTRL_BREAK: tokio's Ctrl+C alone would leave that, a closed console
    // and a logoff or shutdown to the default handler, which ends the
    // process instead of draining it. A failure only loses that path, so
    // the backend still starts on Ctrl+C alone.
    if let Err(error) = origin_trace_backend::install_console_shutdown_handler() {
        eprintln!("Console shutdown handler could not be registered: {error}");
    }
    // Beside the start, which does not wait for it.
    std::thread::spawn(origin_trace_backend::remove_abandoned_indexes);
    let listener = tokio::net::TcpListener::bind(options.address()?).await?;
    let address = listener.local_addr()?;
    // Arm the live console bridge before publishing the endpoint. The capture
    // launcher waits for that file, then starts Brave, and the bridge must
    // already be listening.
    let endpoint_file = options.endpoint_file.clone();
    let active_endpoint_file = options.active_endpoint_file.clone();
    let owner = options.owner_pid;
    let app = App::new(options, address.port()).await;
    let endpoint = PublishedEndpoint::new(endpoint_file.as_deref(), address)?;
    // Only the live launcher opts into this alias. Idle/development backends
    // must never replace the active capture endpoint merely by starting.
    let _active_endpoint = PublishedEndpoint::new(active_endpoint_file.as_deref(), address)?;
    println!("Research UI: {}", endpoint.url());
    let shutdown = app.clone();
    let served = axum::serve(listener, app.router())
        .with_graceful_shutdown(async move {
            #[cfg(unix)]
            {
                let mut termination =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                        .expect("SIGTERM handler");
                tokio::select! {_=tokio::signal::ctrl_c()=>(),_=termination.recv()=>(),_=owner_gone(owner)=>()}
            }
            #[cfg(not(unix))]
            {
                let _ = owner;
                // Ctrl+C from tokio, and the break, close, logoff and
                // shutdown events from the console handler, all drain
                // the same way.
                tokio::select! {_=tokio::signal::ctrl_c()=>(),_=origin_trace_backend::console_shutdown_requested()=>()}
            }
            shutdown.stop().await;
        })
        .await;
    // The drain is done. A close, logoff or shutdown handler thread is
    // holding Windows off until it hears this; only then may it return
    // and let the process end.
    origin_trace_backend::console_shutdown_drained();
    served?;
    Ok(())
}

#[cfg(unix)]
async fn owner_gone(owner: Option<i32>) {
    let Some(owner) = owner else {
        return std::future::pending().await;
    };
    while unsafe { libc::getppid() } == owner {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    origin_trace_backend::javascript_worker_entry();
    let served = run_main();
    // The runtime has ended, so no task can open one again.
    origin_trace_backend::close_artifact_indexes();
    served
}

#[cfg(test)]
origin_trace_backend::javascript_worker_test_entry!();
