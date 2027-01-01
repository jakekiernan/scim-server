use clap::{Parser, Subcommand};
use scim_server::auth::generate_token;
use scim_server::config::Config;
use scim_server::db::{self, tokens};
use scim_server::{app, build_state, telemetry};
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
        TokenCommand::Create { name } => {
            let issued = generate_token(name, &config.token_pepper)?;
            tokens::insert(&pool, &issued).await?;
            println!("id: {}", issued.id);
            println!("name: {}", issued.name);
            println!("token: {}", issued.raw);
            println!("Store this token now. It cannot be recovered later.");
        }
        TokenCommand::List => {
            for token in tokens::list(&pool).await? {
                let status = if token.revoked_at.is_some() {
                    "revoked"
                } else {
                    "active"
                };
                println!(
                    "{}  {}  prefix={}  {}  created={}",
                    token.id, token.name, token.token_prefix, status, token.created_at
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

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
