use std::net::IpAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use vex::Config;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Default)]
struct Cli {
    help: bool,
    version: bool,
    generate_token: bool,
    generate_key: bool,
    init: Option<PathBuf>,
    force: bool,
    config: Option<PathBuf>,
    bind: Option<String>,
    port: Option<u16>,
    allow: Option<String>,
    origin: Option<String>,
    token: Option<String>,
    node_key: Option<String>,
    public_ip: Option<IpAddr>,
    ice: Vec<String>,
    trust_proxy: bool,
    no_lan: bool,
    no_host: bool,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match real_main().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

async fn real_main() -> Result<(), String> {
    let cli = parse_args(std::env::args().skip(1))?;

    if cli.help {
        print_help();
        return Ok(());
    }
    if cli.version {
        println!("vex {VERSION}");
        return Ok(());
    }
    if cli.generate_token {
        println!("{}", vex::generate_token());
        return Ok(());
    }
    if cli.generate_key {
        let key = vex::crypto::NodeKey::generate();
        println!("NODE_KEY={}", key.export_secret_b64());
        println!("# publicKey:   {}", key.public_key_b64());
        println!("# fingerprint: {}", key.fingerprint());
        return Ok(());
    }
    if let Some(path) = cli.init {
        if path.exists() && !cli.force {
            return Err(format!(
                "'{}' already exists (pass --force to overwrite)",
                path.display()
            ));
        }
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create directory '{}': {e}", parent.display()))?;
        }
        let generated_key = vex::crypto::NodeKey::generate();
        let content = vex::ENV_TEMPLATE
            .replace(
                "# RELAY_TOKEN=",
                &format!("# RELAY_TOKEN={}", vex::generate_token()),
            )
            .replace(
                "# NODE_KEY=",
                &format!(
                    "# fingerprint: {}\n# NODE_KEY={}",
                    generated_key.fingerprint(),
                    generated_key.export_secret_b64()
                ),
            );
        std::fs::write(&path, content)
            .map_err(|e| format!("cannot write '{}': {e}", path.display()))?;
        println!("Wrote {} (uncomment RELAY_TOKEN / NODE_KEY as needed)", path.display());
        return Ok(());
    }

    let (mut cfg, loaded_from) = Config::load(cli.config.as_deref())?;
    apply_cli(&mut cfg, &cli)?;

    let addr = vex::run(cfg.clone()).await.map_err(|e| {
        let target = cfg
            .unix
            .as_ref()
            .map(|p| format!("unix:{}", p.display()))
            .unwrap_or_else(|| cfg.bind.to_string());
        if e.kind() == std::io::ErrorKind::AddrInUse {
            format!("could not listen on {target}: {e} (try --port <port> or set BIND in .env)")
        } else {
            format!("could not listen on {target}: {e}")
        }
    })?;

    print_banner(&cfg, addr, loaded_from.as_deref());
    std::future::pending::<()>().await;
    Ok(())
}

fn parse_args<I>(args: I) -> Result<Cli, String>
where
    I: IntoIterator<Item = String>,
{
    let mut cli = Cli::default();
    let mut iter = args.into_iter().peekable();

    while let Some(arg) = iter.next() {
        let (flag, inline_val) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with('-') => (k, Some(v.to_string())),
            _ => (arg.as_str(), None),
        };

        let mut take_value = |name: &str| -> Result<String, String> {
            if let Some(v) = inline_val.clone() {
                return Ok(v);
            }
            iter.next()
                .ok_or_else(|| format!("missing value for {name} (run with --help)"))
        };

        match flag {
            "-h" | "--help" => cli.help = true,
            "-V" | "--version" => cli.version = true,
            "--generate-token" => cli.generate_token = true,
            "--generate-key" => cli.generate_key = true,
            "--force" => cli.force = true,
            "--trust-proxy" => cli.trust_proxy = true,
            "--no-lan" => cli.no_lan = true,
            "--no-host" => cli.no_host = true,
            "--init" => {
                let path = if let Some(v) = inline_val {
                    PathBuf::from(v)
                } else if let Some(next) = iter.peek() {
                    if !next.starts_with('-') {
                        PathBuf::from(iter.next().unwrap())
                    } else {
                        PathBuf::from(".env")
                    }
                } else {
                    PathBuf::from(".env")
                };
                cli.init = Some(path);
            }
            "-c" | "--config" => {
                cli.config = Some(PathBuf::from(take_value(flag)?));
            }
            "-b" | "--bind" => {
                cli.bind = Some(take_value(flag)?);
            }
            "-p" | "--port" => {
                let raw = take_value(flag)?;
                let port = raw
                    .parse::<u16>()
                    .map_err(|_| format!("invalid port '{raw}': expected 0..=65535"))?;
                cli.port = Some(port);
            }
            "--allow" => {
                cli.allow = Some(take_value(flag)?);
            }
            "--origin" => {
                cli.origin = Some(take_value(flag)?);
            }
            "--token" => {
                cli.token = Some(take_value(flag)?);
            }
            "--node-key" => {
                cli.node_key = Some(take_value(flag)?);
            }
            "--public-ip" => {
                let raw = take_value(flag)?;
                let ip = raw
                    .parse::<IpAddr>()
                    .map_err(|_| format!("invalid --public-ip '{raw}': expected an IP address"))?;
                cli.public_ip = Some(ip);
            }
            "--ice" => {
                cli.ice.push(take_value(flag)?);
            }
            other => {
                return Err(format!("unknown option '{other}' (run with --help)"));
            }
        }
    }

    Ok(cli)
}

fn apply_cli(cfg: &mut Config, cli: &Cli) -> Result<(), String> {
    if let Some(bind) = &cli.bind {
        let (unix, addr) = vex::parse_bind(bind)?;
        if unix.is_some() {
            cfg.unix = unix;
        } else if let Some(addr) = addr {
            cfg.unix = None;
            cfg.bind = addr;
        }
    }
    if let Some(port) = cli.port {
        cfg.unix = None;
        cfg.bind.set_port(port);
    }
    if let Some(allow) = &cli.allow {
        cfg.allow_hosts = Arc::new(vex::csv(allow));
    }
    if let Some(origin) = &cli.origin {
        let trimmed = origin.trim();
        if !trimmed.is_empty() {
            cfg.allow_origin = trimmed.to_string();
        }
    }
    if let Some(token) = &cli.token {
        cfg.token = if token.is_empty() {
            None
        } else {
            Some(token.clone())
        };
    }
    if let Some(key) = &cli.node_key {
        if !key.trim().is_empty() {
            cfg.node_key = Arc::new(vex::crypto::NodeKey::load(key)?);
        }
    }
    if let Some(ip) = cli.public_ip {
        cfg.public_ip = Some(ip);
    }
    if !cli.ice.is_empty() {
        #[cfg(feature = "webrtc")]
        {
            let mut servers = cfg.rtc_ice_servers.as_ref().clone();
            for entry in &cli.ice {
                servers.extend(vex::parse_ice_servers(entry)?);
            }
            cfg.rtc_ice_servers = Arc::new(servers);
        }
        #[cfg(not(feature = "webrtc"))]
        {
            return Err(
                "--ice requires a build with the 'webrtc' feature enabled".to_string(),
            );
        }
    }
    if cli.trust_proxy {
        cfg.trust_proxy = true;
    }
    if cli.no_lan {
        cfg.lan_enabled = false;
    }
    if cli.no_host {
        cfg.hosting = false;
    }
    Ok(())
}

fn print_banner(cfg: &Config, addr: std::net::SocketAddr, loaded_from: Option<&std::path::Path>) {
    let where_ = cfg
        .unix
        .as_ref()
        .map(|p| format!("unix:{}", p.display()))
        .unwrap_or_else(|| format!("http://{addr}"));
    let allow = if cfg.allow_hosts.is_empty() {
        "any host".to_string()
    } else {
        cfg.allow_hosts.join(", ")
    };

    println!("relay on {where_} (vex {VERSION})");
    if let Some(path) = loaded_from {
        println!("  config:  {}", path.display());
    }
    if cfg.unix.is_none() {
        println!("  ws:      ws://{addr}/socket/");
        #[cfg(feature = "webrtc")]
        println!("  webrtc:  POST http://{addr}/rtc/offer");
        println!("  enc:     POST http://{addr}/encrypted (GET /identity)");
        println!("  health:  GET  http://{addr}/health");
    }
    println!(
        "  pin:     {} ({})",
        cfg.node_key.fingerprint(),
        if cfg.node_key.is_persistent() {
            "persistent"
        } else {
            "ephemeral; set NODE_KEY to pin"
        }
    );
    println!("  allow:   {allow}");
    println!("  origin:  {}", cfg.allow_origin);
    println!(
        "  token:   {}",
        if cfg.token.is_some() {
            "required (?token=... or X-Relay-Key)"
        } else {
            "off"
        }
    );
    if cfg.trust_proxy {
        println!("  proxy:   trusted (TRUST_PROXY=true)");
    }
    println!(
        "  lan:     {}",
        if cfg.lan_enabled {
            format!("enabled (/{})", cfg.lan_prefix)
        } else {
            "disabled".to_string()
        }
    );
    println!(
        "  hosting: {}",
        if cfg.hosting { "enabled" } else { "disabled" }
    );
    if cfg.unix.is_none() && !addr.ip().is_loopback() {
        println!();
        if !cfg.trust_proxy {
            println!("WARNING: bound to a non-loopback address without TRUST_PROXY=true.");
            println!("  - Direct non-loopback ws:// upgrades are rejected; put a TLS reverse proxy");
            println!("    on localhost or set TRUST_PROXY=true behind a cloud TLS proxy.");
        }
        if cfg.allow_hosts.is_empty() && cfg.token.is_none() {
            println!("WARNING: open TCP proxy -- set RELAY_TOKEN and/or WISP_ALLOW before exposing.");
        }
    }
}

fn print_help() {
    println!(
        "\
vex {VERSION} - Minecraft browser relay

USAGE:
  vex [OPTIONS]

SETUP COMMANDS:
  --init [PATH]          Write a starter config file (default: .env)
  --force                Overwrite an existing file when used with --init
  --generate-token       Print a random URL-safe RELAY_TOKEN and exit
  --generate-key         Print a persistent P-256 NODE_KEY and fingerprint and exit

OPTIONS:
  -c, --config <PATH>    Load settings from a .env file (auto-loads ./.env if present)
  -b, --bind <ADDR>      Listen address: host:port, :port, or Unix socket path
  -p, --port <PORT>      Listen port (default: 8080)
      --allow <HOSTS>    Comma-separated allowed target host suffixes (WISP_ALLOW)
      --origin <ORIGINS> Comma-separated allowed browser origins, or * (ALLOW_ORIGIN)
      --token <SECRET>   Require ?token=... or X-Relay-Key header (RELAY_TOKEN)
      --node-key <KEY>   Persistent P-256 node key (base64url, PEM, or file) (NODE_KEY)
      --public-ip <IP>   Public IP for WebRTC candidates and LAN discovery (PUBLIC_IP)
      --ice <URL>        Add a STUN/TURN server URL for WebRTC (repeatable)
      --trust-proxy      Trust a remote/cloud TLS reverse proxy (TRUST_PROXY)
      --no-lan           Disable UDP LAN multicast discovery (LAN_DISABLE)
      --no-host          Disable browser world hosting (HOST_DISABLE)
  -h, --help             Show this help
  -V, --version          Show version

ENVIRONMENT:
  All options can also be set in .env or environment variables (PORT binds 0.0.0.0:$PORT).
  Precedence: CLI flags > environment variables > .env > defaults."
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_flags_and_applies_overrides() {
        let cli = parse_args(
            [
                "--port",
                "9090",
                "--allow=hypixel.net,mc.example.com",
                "--origin",
                "https://play.example.com",
                "--token",
                "secret-token",
                "--public-ip",
                "203.0.113.10",
                "--trust-proxy",
                "--no-lan",
                "--no-host",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();

        let mut cfg = Config::default();
        apply_cli(&mut cfg, &cli).unwrap();
        assert_eq!(
            cfg.bind,
            "127.0.0.1:9090".parse::<std::net::SocketAddr>().unwrap()
        );
        assert_eq!(cfg.allow_hosts.as_slice(), &["hypixel.net", "mc.example.com"]);
        assert_eq!(cfg.allow_origin, "https://play.example.com");
        assert_eq!(cfg.token.as_deref(), Some("secret-token"));
        assert_eq!(cfg.public_ip, Some("203.0.113.10".parse::<IpAddr>().unwrap()));
        assert!(cfg.trust_proxy);
        assert!(!cfg.lan_enabled);
        assert!(!cfg.hosting);
    }

    #[test]
    fn cli_rejects_unknown_flag_and_missing_value() {
        assert!(parse_args(["--wat".to_string()]).is_err());
        assert!(parse_args(["--port".to_string()]).is_err());
        assert!(parse_args(["--port".to_string(), "abc".to_string()]).is_err());
    }

    #[test]
    fn cli_init_defaults_to_dotenv_or_custom_path() {
        let default_init = parse_args(["--init".to_string(), "--force".to_string()]).unwrap();
        assert_eq!(default_init.init, Some(PathBuf::from(".env")));
        assert!(default_init.force);

        let custom_init = parse_args(["--init".to_string(), "relay.env".to_string()]).unwrap();
        assert_eq!(custom_init.init, Some(PathBuf::from("relay.env")));
    }
}
