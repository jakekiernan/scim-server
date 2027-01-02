use clap::{Parser, Subcommand};
use scim_server::auth::generate_token;
use scim_server::config::Config;
use scim_server::db::{self, tokens};
use scim_server::{app, build_state, telemetry};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

#[derive(Parser, Debug)]
#[command(name = "scim-server", about = "SCIM 2.0 service provider")]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run the HTTP server
    Serve,
    /// Apply database migrations
    Migrate,
    /// Manage IdP bearer tokens
    Token {
        #[command(subcommand)]
        command: TokenCommand,
    },
}

#[derive(Subcommand, Debug)]
enum TokenCommand {
    /// Mint a token. The raw value is printed once.
    Create {
        #[arg(long)]
        name: String,
        /// Allow GET requests only
        #[arg(long)]
        read_only: bool,
        /// Stop accepting the token after this many days
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
        expires_in_days: Option<u16>,
    },
    /// List token metadata. Raw tokens are never stored or shown.
    List,
    /// Revoke a token by id
    Revoke {
        #[arg(long)]
        id: Uuid,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    telemetry::init();
    let cli = Cli::parse();
    match cli.command.unwrap_or(Command::Serve) {
        Command::Serve => serve().await,
        Command::Migrate => migrate().await,
        Command::Token { command } => token_cmd(command).await,
    }
}

async fn serve() -> anyhow::Result<()> {
    let config = Config::from_env()?;
    let bind = config.bind_addr;
    let (state, _) = build_state(config).await?;
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(%bind, "listening");
    axum::serve(listener, app(state))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn migrate() -> anyhow::Result<()> {
    let database_url = std::env::var("DATABASE_URL")?;
    let pool = db::connect(&database_url).await?;
    db::migrate(&pool).await?;
    tracing::info!("migrations applied");
    Ok(())
}

async fn token_cmd(command: TokenCommand) -> anyhow::Result<()> {
    let config = Config::from_env()?;
    let pool = db::connect(&config.database_url).await?;
    db::migrate(&pool).await?;
    match command {
        TokenCommand::Create {
            name,
            read_only,
            expires_in_days,
        } => {
            let mut issued = generate_token(name, &config.token_pepper)?;
            issued.read_only = read_only;
            issued.expires_at = expires_in_days
                .map(|days| OffsetDateTime::now_utc() + Duration::days(i64::from(days)));
            tokens::insert(&pool, &issued).await?;
            println!("id: {}", issued.id);
            println!("name: {}", issued.name);
            println!("access: {}", access(issued.read_only));
            if let Some(expires) = issued.expires_at {
                println!("expires: {expires}");
            }
            println!("token: {}", issued.raw);
            println!("Store this token now. It cannot be recovered later.");
        }
        TokenCommand::List => {
            for token in tokens::list(&pool).await? {
                let status = if token.revoked_at.is_some() {
                    "revoked"
                } else if token.is_usable(OffsetDateTime::now_utc()) {
                    "active"
                } else {
                    "expired"
                };
                println!(
                    "{}  {}  prefix={}  {}  {}  created={}",
                    token.id,
                    token.name,
                    token.token_prefix,
                    status,
                    access(token.read_only),
                    token.created_at
                );
            }
        }
        TokenCommand::Revoke { id } => {
            if tokens::revoke(&pool, id).await? {
                println!("revoked {id}");
            } else {
                anyhow::bail!("token not found or already revoked");
            }
        }
    }
    Ok(())
}

fn access(read_only: bool) -> &'static str {
    if read_only {
        "read-only"
    } else {
        "read-write"
    }
}

/// Waits for Ctrl-C, or for the SIGTERM that Docker and Kubernetes send.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
