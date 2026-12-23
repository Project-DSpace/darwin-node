//! Command-line interface definition.

use ant_node::config::{
    BootstrapPeersConfig, BootstrapSource, EvmNetworkConfig, NetworkMode, NodeConfig,
    PaymentConfig, UpgradeChannel,
};
use clap::{Parser, ValueEnum};
use std::net::SocketAddr;
use std::path::PathBuf;

/// Pure quantum-proof network node for the Darwin decentralized network.
#[derive(Parser, Debug)]
#[command(name = "ant-node")]
#[command(author, version, about, long_about = None)]
#[allow(clippy::struct_excessive_bools)] // unrelated CLI toggles, not a state machine
pub struct Cli {
    /// Root directory for node data.
    #[arg(long, env = "ANT_ROOT_DIR")]
    pub root_dir: Option<PathBuf>,

    /// Listening port (0 for auto-select).
    #[arg(long, short, default_value = "0", env = "ANT_PORT")]
    pub port: u16,

    /// Force IPv4-only mode (disable dual-stack).
    /// Use on hosts without working IPv6 to avoid advertising
    /// unreachable addresses to the DHT.
    #[arg(long, env = "ANT_IPV4_ONLY")]
    pub ipv4_only: bool,

    /// Serve as a MASQUE relay for other peers: true or false.
    /// With false, the node refuses relay sessions, on which a peer can
    /// send UDP through this node to any address; it can still use other
    /// peers' relays. Overrides `relay_serving` in a config file. When
    /// neither sets it, the node serves relays, as saorsa-core does.
    #[arg(long, env = "ANT_RELAY_SERVING", value_name = "BOOL")]
    pub relay_serving: Option<bool>,

    /// Disable the browser listener, overriding config and endpoint flags.
    #[arg(long, env = "ANT_DISABLE_WEBRTC_DIRECT")]
    pub disable_webrtc_direct: bool,

    /// Override the default ADR-0015 WebRTC Direct UDP bind address.
    ///
    /// Port zero asks the OS to choose an available UDP port.
    #[arg(long, env = "ANT_WEBRTC_DIRECT_BIND")]
    pub webrtc_direct_bind: Option<SocketAddr>,

    /// Override the UDP port used by the WebRTC Direct listener.
    ///
    /// This takes precedence over the port in `--webrtc-direct-bind`. Port zero
    /// asks the OS to choose an available UDP port.
    #[arg(long, visible_alias = "webrtc-port", env = "ANT_WEBRTC_DIRECT_PORT")]
    pub webrtc_direct_port: Option<u16>,

    /// Literal public UDP address to advertise instead of the bind address.
    ///
    /// Setting it also stops the node asking the local gateway to forward the
    /// WebRTC Direct port.
    #[arg(long, env = "ANT_WEBRTC_DIRECT_ADVERTISED_ADDR")]
    pub webrtc_direct_advertised_addr: Option<SocketAddr>,

    /// Bootstrap peer addresses.
    #[arg(long, short, env = "ANT_BOOTSTRAP")]
    pub bootstrap: Vec<SocketAddr>,

    /// Add the starting peers built into this program: true or false.
    /// They are added after the `--bootstrap` peers, and only on the
    /// production network: network mode production, paid in the production
    /// network's token through its vault. With false, the node dials
    /// exactly the `--bootstrap` peers. Overrides `builtin_bootstrap` in a
    /// config file. When neither sets it, they are added.
    #[arg(long, env = "ANT_BUILTIN_BOOTSTRAP", value_name = "BOOL")]
    pub builtin_bootstrap: Option<bool>,

    /// Release channel for upgrades.
    #[arg(
        long,
        value_enum,
        default_value = "stable",
        env = "ANT_UPGRADE_CHANNEL"
    )]
    pub upgrade_channel: CliUpgradeChannel,

    /// Cache capacity for verified `XorName` values.
    #[arg(long, default_value = "100000", env = "ANT_CACHE_CAPACITY")]
    pub cache_capacity: usize,

    /// EVM wallet address for receiving payments (e.g., "0x...").
    #[arg(long, env = "ANT_REWARDS_ADDRESS")]
    pub rewards_address: Option<String>,

    /// EVM network for payment processing.
    ///
    /// Ignored when `--evm-rpc-url` is set (which selects a custom EVM
    /// network instead — used by the local-Anvil testnet flow).
    #[arg(
        long,
        value_enum,
        default_value = "arbitrum-one",
        env = "ANT_EVM_NETWORK"
    )]
    pub evm_network: CliEvmNetwork,

    /// HTTP RPC URL of a custom EVM (e.g. a local Anvil instance).
    /// When set, --evm-payment-token and --evm-payment-vault must also
    /// be set, and they together override --evm-network.
    #[arg(long, env = "ANT_EVM_RPC_URL")]
    pub evm_rpc_url: Option<String>,

    /// Payment token contract address on the custom EVM.
    /// Required iff --evm-rpc-url is set.
    #[arg(long, env = "ANT_EVM_PAYMENT_TOKEN")]
    pub evm_payment_token: Option<String>,

    /// Payment vault contract address on the custom EVM.
    /// Required iff --evm-rpc-url is set.
    #[arg(long, env = "ANT_EVM_PAYMENT_VAULT")]
    pub evm_payment_vault: Option<String>,

    /// The block the payment vault was deployed in, on the custom EVM.
    /// Listings showing an earlier block paid something else, and are never
    /// taken. Read only with --evm-rpc-url. Without it, a node paid in the
    /// production network's token through its vault takes 81897121, when
    /// that vault was deployed on Robinhood Chain; other networks have none.
    #[arg(long, env = "ANT_EVM_PAYMENT_VAULT_DEPLOYMENT_BLOCK")]
    pub evm_payment_vault_deployment_block: Option<u64>,

    /// The root vault on the custom EVM, which records each wave of root
    /// payments (proof tag 0x03), paying in --evm-payment-token. Read only
    /// with --evm-rpc-url. Without it, a node paid in the production
    /// network's token through its vault takes the production root vault,
    /// 0xf6675722f443132b045857546E57e35360Bb03b9; on other networks every
    /// root proof is refused.
    #[arg(long, env = "ANT_EVM_ROOT_VAULT")]
    pub evm_root_vault: Option<String>,

    /// Metrics port for Prometheus scraping (0 to disable).
    #[arg(long, default_value = "9100", env = "ANT_METRICS_PORT")]
    pub metrics_port: u16,

    /// Enable logging output.
    /// When omitted, the tracing subscriber is not installed and no log
    /// records are emitted, even if the binary was built with the
    /// `logging` feature. The remaining `--log-*` options are ignored
    /// unless this flag is set.
    #[cfg(feature = "logging")]
    #[arg(long, env = "ANT_ENABLE_LOGGING")]
    pub enable_logging: bool,

    /// Log level.
    #[cfg(feature = "logging")]
    #[arg(long, value_enum, default_value = "info", env = "RUST_LOG")]
    pub log_level: CliLogLevel,

    /// Log output format.
    #[cfg(feature = "logging")]
    #[arg(long, value_enum, default_value = "text", env = "ANT_LOG_FORMAT")]
    pub log_format: CliLogFormat,

    /// Directory for log file output.
    /// When set, logs are written to files in this directory instead of stdout,
    /// named for the UTC time each was started (ant-node.YYYY-MM-DDTHH-MM-SS.log).
    /// A new file starts at 50 MiB or each hour, whichever comes first, and the
    /// oldest are deleted to keep the directory's log files to 500 MiB in all.
    /// At the full line (`disk_reserve_mb`) the oldest go first, then only
    /// warnings and errors are written, into room freed that way.
    #[cfg(feature = "logging")]
    #[arg(long, env = "ANT_LOG_DIR")]
    pub log_dir: Option<PathBuf>,

    /// Maximum number of log files to keep, the current one included (only used
    /// with --log-dir). The oldest are deleted beyond it. Without it, only the
    /// 500 MiB limit applies. Files start at 50 MiB or each hour, not daily.
    #[cfg(feature = "logging")]
    #[arg(long, env = "ANT_LOG_MAX_FILES")]
    pub log_max_files: Option<usize>,

    /// Network mode (production, testnet, or development).
    /// Testnet mode uses relaxed IP diversity limits suitable for
    /// single-provider deployments with many nodes per IP.
    #[arg(
        long,
        value_enum,
        default_value = "production",
        env = "ANT_NETWORK_MODE"
    )]
    pub network_mode: CliNetworkMode,

    /// Path to configuration file. The storage-node image passes an
    /// operator's own file to every node in `ANT_CONFIG`.
    #[arg(long, short, env = "ANT_CONFIG")]
    pub config: Option<PathBuf>,

    /// The image marker: the darwin-node commit of the storage-node image this
    /// node runs in, which the image's entrypoint passes to every node. The
    /// node reports it in its user agent; without one it logs a line at start.
    #[arg(long, env = "ANT_IMAGE_VERSION", value_name = "COMMIT")]
    pub image_version: Option<String>,

    /// Exit cleanly on upgrade instead of spawning a new process.
    /// Use when running under a service manager (systemd, launchd, Windows Service)
    /// that will restart the process automatically.
    #[arg(long)]
    pub stop_on_upgrade: bool,
}

/// Upgrade channel CLI enum.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliUpgradeChannel {
    /// Stable releases only.
    Stable,
    /// Beta releases.
    Beta,
}

/// EVM network CLI enum.
#[derive(Debug, Clone, Copy, ValueEnum, Default)]
pub enum CliEvmNetwork {
    /// Arbitrum One mainnet.
    #[default]
    #[value(name = "arbitrum-one")]
    ArbitrumOne,
    /// Arbitrum Sepolia testnet.
    #[value(name = "arbitrum-sepolia")]
    ArbitrumSepolia,
}

/// Log level CLI enum.
#[cfg(feature = "logging")]
#[derive(Debug, Clone, Copy, ValueEnum, Default)]
pub enum CliLogLevel {
    /// Error messages only.
    Error,
    /// Warnings and errors.
    Warn,
    /// Informational messages (default).
    #[default]
    Info,
    /// Debug messages.
    Debug,
    /// Trace messages (verbose).
    Trace,
}

/// Log format CLI enum.
#[cfg(feature = "logging")]
#[derive(Debug, Clone, Copy, ValueEnum, Default)]
pub enum CliLogFormat {
    /// Plain text output (default).
    #[default]
    Text,
    /// Structured JSON output.
    Json,
}

/// Network mode CLI enum.
#[derive(Debug, Clone, Copy, ValueEnum, Default)]
pub enum CliNetworkMode {
    /// Production mode with full anti-Sybil protection.
    #[default]
    Production,
    /// Testnet mode with relaxed diversity requirements.
    /// Allows many nodes per IP/ASN for single-provider deployments.
    Testnet,
    /// Development mode with minimal restrictions.
    /// Only use for local testing.
    Development,
}

impl Cli {
    /// Convert CLI arguments into a `NodeConfig` and the source of bootstrap peers.
    ///
    /// # Bootstrap peer precedence (highest to lowest)
    ///
    /// 1. `--bootstrap` CLI argument (or `ANT_BOOTSTRAP` env var)
    /// 2. `bootstrap` field in a `--config` file
    /// 3. A `bootstrap_peers.toml` at `$ANT_BOOTSTRAP_PEERS_PATH` or beside the binary
    /// 4. Empty list
    ///
    /// The starting peers built into the program are not in the list: the
    /// node adds them as it is built (`ant_node::starting_peers`).
    ///
    /// # Errors
    ///
    /// Returns an error if a config file is specified but cannot be loaded.
    pub fn into_config(self) -> color_eyre::Result<(NodeConfig, BootstrapSource)> {
        // Start with default config or load from file
        let has_config_file = self.config.is_some();
        let mut config = if let Some(ref path) = self.config {
            NodeConfig::from_file(path)?
        } else {
            NodeConfig::default()
        };

        // Track whether CLI provided bootstrap peers.
        let cli_bootstrap_provided = !self.bootstrap.is_empty();

        // Override with CLI arguments
        if let Some(root_dir) = self.root_dir {
            config.root_dir = root_dir;
        }

        config.port = self.port;
        config.ipv4_only = self.ipv4_only;
        if let Some(relay_serving) = self.relay_serving {
            config.relay_serving = relay_serving;
        }
        if let Some(builtin_bootstrap) = self.builtin_bootstrap {
            config.builtin_bootstrap = builtin_bootstrap;
        }
        if let Some(bind) = self.webrtc_direct_bind {
            config.webrtc_direct.enabled = true;
            config.webrtc_direct.bind = bind;
        }
        if let Some(port) = self.webrtc_direct_port {
            config.webrtc_direct.enabled = true;
            config.webrtc_direct.bind.set_port(port);
        }
        if let Some(addr) = self.webrtc_direct_advertised_addr {
            config.webrtc_direct.advertised_addr = Some(addr);
        }
        if self.disable_webrtc_direct {
            config.webrtc_direct.enabled = false;
        }
        #[cfg(feature = "logging")]
        {
            config.log_level = self.log_level.into();
        }
        config.network_mode = self.network_mode.into();
        config.image_version = self.image_version;

        // Apply CLI bootstrap peers if provided; otherwise keep config file value.
        if cli_bootstrap_provided {
            config.bootstrap = self.bootstrap;
        }

        // Upgrade config
        config.upgrade.channel = self.upgrade_channel.into();
        config.upgrade.stop_on_upgrade = self.stop_on_upgrade;

        // Payment config (payment verification is always on)
        // Custom EVM (--evm-rpc-url) overrides the --evm-network preset.
        let evm_network = if let Some(rpc_url) = self.evm_rpc_url {
            let payment_token_address = self.evm_payment_token.ok_or_else(|| {
                color_eyre::eyre::eyre!("--evm-payment-token is required when --evm-rpc-url is set")
            })?;
            let payment_vault_address = self.evm_payment_vault.ok_or_else(|| {
                color_eyre::eyre::eyre!("--evm-payment-vault is required when --evm-rpc-url is set")
            })?;
            EvmNetworkConfig::Custom {
                rpc_url,
                payment_token_address,
                payment_vault_address,
                payment_vault_deployment_block: self.evm_payment_vault_deployment_block,
                root_vault_address: self.evm_root_vault,
            }
        } else {
            self.evm_network.into()
        };

        config.payment = PaymentConfig {
            cache_capacity: self.cache_capacity,
            rewards_address: self.rewards_address,
            evm_network,
            metrics_port: self.metrics_port,
        };

        // Determine bootstrap source and apply auto-discovery if needed.
        let bootstrap_source = if cli_bootstrap_provided {
            BootstrapSource::Cli
        } else if !config.bootstrap.is_empty() && has_config_file {
            BootstrapSource::ConfigFile
        } else if config.bootstrap.is_empty() {
            // No peers from CLI or config file — try auto-discovery.
            if let Some((peers_config, path)) = BootstrapPeersConfig::discover() {
                config.bootstrap = peers_config.peers;
                BootstrapSource::AutoDiscovered(path)
            } else {
                BootstrapSource::None
            }
        } else {
            // Config had peers from default (e.g., testnet preset) but no --config file.
            BootstrapSource::None
        };

        Ok((config, bootstrap_source))
    }
}

impl From<CliUpgradeChannel> for UpgradeChannel {
    fn from(c: CliUpgradeChannel) -> Self {
        match c {
            CliUpgradeChannel::Stable => Self::Stable,
            CliUpgradeChannel::Beta => Self::Beta,
        }
    }
}

impl From<CliEvmNetwork> for EvmNetworkConfig {
    fn from(n: CliEvmNetwork) -> Self {
        match n {
            CliEvmNetwork::ArbitrumOne => Self::ArbitrumOne,
            CliEvmNetwork::ArbitrumSepolia => Self::ArbitrumSepolia,
        }
    }
}

#[cfg(feature = "logging")]
impl From<CliLogLevel> for String {
    fn from(level: CliLogLevel) -> Self {
        match level {
            CliLogLevel::Error => "error".to_string(),
            CliLogLevel::Warn => "warn".to_string(),
            CliLogLevel::Info => "info".to_string(),
            CliLogLevel::Debug => "debug".to_string(),
            CliLogLevel::Trace => "trace".to_string(),
        }
    }
}

impl From<CliNetworkMode> for NetworkMode {
    fn from(mode: CliNetworkMode) -> Self {
        match mode {
            CliNetworkMode::Production => Self::Production,
            CliNetworkMode::Testnet => Self::Testnet,
            CliNetworkMode::Development => Self::Development,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Cli;
    use clap::Parser;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn webrtc_direct_port_overrides_the_default_bind_port() -> Result<(), Box<dyn std::error::Error>>
    {
        let cli = Cli::try_parse_from(["ant-node", "--webrtc-direct-port", "45000"])?;
        let (config, _) = cli.into_config()?;

        assert!(config.webrtc_direct.enabled);
        assert_eq!(config.webrtc_direct.bind.port(), 45_000);
        Ok(())
    }

    #[test]
    fn webrtc_direct_port_overrides_only_the_explicit_bind_port(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let cli = Cli::try_parse_from([
            "ant-node",
            "--webrtc-direct-bind",
            "127.0.0.1:40000",
            "--webrtc-direct-port",
            "45000",
        ])?;
        let (config, _) = cli.into_config()?;

        assert_eq!(
            config.webrtc_direct.bind.ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(config.webrtc_direct.bind.port(), 45_000);
        Ok(())
    }

    #[test]
    fn disable_webrtc_overrides_endpoint_flags() -> Result<(), Box<dyn std::error::Error>> {
        let cli = Cli::try_parse_from([
            "ant-node",
            "--webrtc-direct-port",
            "45000",
            "--disable-webrtc-direct",
        ])?;
        let (config, _) = cli.into_config()?;
        assert!(!config.webrtc_direct.enabled);
        assert_eq!(config.webrtc_direct.bind.port(), 45000);
        Ok(())
    }

    #[test]
    fn advertised_address_does_not_require_bind_override() -> Result<(), Box<dyn std::error::Error>>
    {
        let cli = Cli::try_parse_from([
            "ant-node",
            "--webrtc-direct-advertised-addr",
            "203.0.113.1:45000",
        ])?;
        let (config, _) = cli.into_config()?;
        assert_eq!(
            config.webrtc_direct.advertised_addr,
            Some("203.0.113.1:45000".parse()?)
        );
        assert_eq!(config.webrtc_direct.bind.port(), 0);
        Ok(())
    }

    #[test]
    fn webrtc_port_alias_is_supported() -> Result<(), Box<dyn std::error::Error>> {
        let cli = Cli::try_parse_from(["ant-node", "--webrtc-port", "45000"])?;

        assert_eq!(cli.webrtc_direct_port, Some(45_000));
        Ok(())
    }

    const RELAY_SERVING_ENV: &str = "ANT_RELAY_SERVING";

    fn relay_serving(args: &[&str]) -> Result<bool, Box<dyn std::error::Error>> {
        let cli = Cli::try_parse_from(std::iter::once("ant-node").chain(args.iter().copied()))?;
        let (config, _) = cli.into_config()?;
        Ok(config.relay_serving)
    }

    // The tests that read or set ANT_RELAY_SERVING run serially: the
    // environment is shared by the whole test process.
    #[test]
    #[serial_test::serial]
    fn relay_serving_is_on_by_default() -> Result<(), Box<dyn std::error::Error>> {
        std::env::remove_var(RELAY_SERVING_ENV);
        assert!(relay_serving(&[])?);
        Ok(())
    }

    #[test]
    #[serial_test::serial]
    fn relay_serving_is_set_by_its_variable_or_flag() -> Result<(), Box<dyn std::error::Error>> {
        std::env::remove_var(RELAY_SERVING_ENV);
        assert!(!relay_serving(&["--relay-serving", "false"])?);
        assert!(relay_serving(&["--relay-serving", "true"])?);

        std::env::set_var(RELAY_SERVING_ENV, "false");
        let from_env = relay_serving(&[]);
        let flag_over_env = relay_serving(&["--relay-serving", "true"]);
        std::env::set_var(RELAY_SERVING_ENV, "true");
        let on_from_env = relay_serving(&[]);
        std::env::remove_var(RELAY_SERVING_ENV);

        assert!(
            !from_env?,
            "ANT_RELAY_SERVING=false must turn relay serving off"
        );
        assert!(flag_over_env?, "the flag must override the variable");
        assert!(on_from_env?);
        Ok(())
    }

    #[test]
    #[serial_test::serial]
    fn relay_serving_takes_only_true_or_false() {
        std::env::remove_var(RELAY_SERVING_ENV);
        // clap parses the variable's value as it does the flag's, so an empty
        // ANT_RELAY_SERVING is refused too. Not set here: the other tests in
        // this module parse the environment in parallel and would fail on it.
        for value in ["no", "0", "off", "False", ""] {
            assert!(
                Cli::try_parse_from(["ant-node", "--relay-serving", value]).is_err(),
                "--relay-serving {value:?} must be refused"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn relay_serving_in_a_config_file_holds_unless_overridden(
    ) -> Result<(), Box<dyn std::error::Error>> {
        std::env::remove_var(RELAY_SERVING_ENV);
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "relay_serving = false\n")?;
        let path = path.to_str().ok_or("temp path is not UTF-8")?;

        assert!(!relay_serving(&["--config", path])?);
        assert!(relay_serving(&[
            "--config",
            path,
            "--relay-serving",
            "true"
        ])?);
        Ok(())
    }

    const BUILTIN_BOOTSTRAP_ENV: &str = "ANT_BUILTIN_BOOTSTRAP";

    fn builtin_bootstrap(args: &[&str]) -> Result<bool, Box<dyn std::error::Error>> {
        let cli = Cli::try_parse_from(std::iter::once("ant-node").chain(args.iter().copied()))?;
        let (config, _) = cli.into_config()?;
        Ok(config.builtin_bootstrap)
    }

    /// The built-in starting peers are on by default; a config file, then the
    /// variable, then the flag turn them off or on. Serial, as the tests of
    /// `ANT_RELAY_SERVING` are.
    #[test]
    #[serial_test::serial]
    fn the_built_in_starting_peers_are_set_by_file_variable_and_flag(
    ) -> Result<(), Box<dyn std::error::Error>> {
        std::env::remove_var(BUILTIN_BOOTSTRAP_ENV);
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "builtin_bootstrap = false\n")?;
        let path = path.to_str().ok_or("temp path is not UTF-8")?;

        assert!(builtin_bootstrap(&[])?);
        assert!(!builtin_bootstrap(&["--builtin-bootstrap", "false"])?);
        assert!(!builtin_bootstrap(&["--config", path])?);
        assert!(builtin_bootstrap(&[
            "--config",
            path,
            "--builtin-bootstrap",
            "true"
        ])?);
        assert!(builtin_bootstrap(&["--builtin-bootstrap", "no"]).is_err());

        std::env::set_var(BUILTIN_BOOTSTRAP_ENV, "false");
        let from_env = builtin_bootstrap(&[]);
        let flag_over_env = builtin_bootstrap(&["--builtin-bootstrap", "true"]);
        std::env::remove_var(BUILTIN_BOOTSTRAP_ENV);
        assert!(!from_env?, "ANT_BUILTIN_BOOTSTRAP=false must turn them off");
        assert!(flag_over_env?, "the flag must override the variable");
        Ok(())
    }

    const DARWIN_RPC_URL: &str = "https://rpc.mainnet.chain.robinhood.com";
    const DARWIN_TOKEN: &str = "0x511f76A3De41F000EC11EA4fD212fb3587c6cef3";
    const DARWIN_VAULT: &str = "0xE0f627986c0438De0E314B644f3C8aA21D3f4f6B";
    /// The block that vault was deployed in.
    const DARWIN_VAULT_DEPLOYED: u64 = 81_897_121;

    /// The storage-node image hands every node its payment settings in these
    /// variables (docker/Dockerfile, docker/entrypoint.sh). Read from the
    /// command's definition: the other tests read the environment in parallel,
    /// so this one leaves it alone.
    #[test]
    fn the_payment_settings_are_read_from_the_images_variables() {
        use clap::CommandFactory;

        let command = Cli::command();
        for (id, variable) in [
            ("evm_rpc_url", "ANT_EVM_RPC_URL"),
            ("evm_payment_token", "ANT_EVM_PAYMENT_TOKEN"),
            ("evm_payment_vault", "ANT_EVM_PAYMENT_VAULT"),
            (
                "evm_payment_vault_deployment_block",
                "ANT_EVM_PAYMENT_VAULT_DEPLOYMENT_BLOCK",
            ),
            ("evm_root_vault", "ANT_EVM_ROOT_VAULT"),
        ] {
            let arg = command.get_arguments().find(|arg| arg.get_id() == id);
            assert!(arg.is_some(), "no argument {id}");
            assert_eq!(
                arg.and_then(clap::Arg::get_env),
                Some(std::ffi::OsStr::new(variable)),
                "{id} must be read from {variable}"
            );
        }
    }

    /// The storage-node image passes an operator's node config file to every
    /// node in this variable (docker/entrypoint.sh), so an operator can
    /// lower any `[webrtc_direct]` limit; settings the image passes in their
    /// own variables or flags still take precedence over the file's.
    #[test]
    fn a_config_file_is_read_from_the_images_variable() -> Result<(), Box<dyn std::error::Error>> {
        use clap::CommandFactory;

        let command = Cli::command();
        let arg = command.get_arguments().find(|arg| arg.get_id() == "config");
        assert_eq!(
            arg.and_then(clap::Arg::get_env),
            Some(std::ffi::OsStr::new("ANT_CONFIG"))
        );

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("node.toml");
        std::fs::write(
            &path,
            "[webrtc_direct]\nmax_connections = 16\nmax_connections_per_ip = 2\nbind = \"0.0.0.0:7000\"\n",
        )?;
        let path = path.to_str().ok_or("temp path is not UTF-8")?;
        let cli = Cli::try_parse_from([
            "ant-node",
            "--config",
            path,
            "--webrtc-direct-port",
            "45000",
        ])?;
        let (config, _) = cli.into_config()?;
        assert_eq!(config.webrtc_direct.max_connections, 16);
        assert_eq!(config.webrtc_direct.max_connections_per_ip, Some(2));
        assert_eq!(config.webrtc_direct.bind.port(), 45_000);
        Ok(())
    }

    /// The node manager in the image passes `--evm-network arbitrum-one` to
    /// every node it starts. The three payment settings override it, so the
    /// node checks payments in DARWIN through its vault.
    #[test]
    fn the_payment_settings_override_the_network_the_manager_passes(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let deployed = DARWIN_VAULT_DEPLOYED.to_string();
        let cli = Cli::try_parse_from([
            "ant-node",
            "--evm-network",
            "arbitrum-one",
            "--evm-rpc-url",
            DARWIN_RPC_URL,
            "--evm-payment-token",
            DARWIN_TOKEN,
            "--evm-payment-vault",
            DARWIN_VAULT,
            "--evm-payment-vault-deployment-block",
            &deployed,
        ])?;
        let (config, _) = cli.into_config()?;
        assert_eq!(
            config.payment.evm_network,
            super::EvmNetworkConfig::Custom {
                rpc_url: DARWIN_RPC_URL.to_string(),
                payment_token_address: DARWIN_TOKEN.to_string(),
                payment_vault_address: DARWIN_VAULT.to_string(),
                payment_vault_deployment_block: Some(DARWIN_VAULT_DEPLOYED),
                root_vault_address: None,
            }
        );
        assert_eq!(
            config.payment.evm_network.payment_vault_deployment_block(),
            Some(DARWIN_VAULT_DEPLOYED)
        );
        let network = config.payment.evm_network.into_evm_network();
        assert_eq!(
            network.payment_vault_address().to_string().to_lowercase(),
            DARWIN_VAULT.to_lowercase()
        );
        assert_eq!(
            network.payment_token_address().to_string().to_lowercase(),
            DARWIN_TOKEN.to_lowercase()
        );
        assert_eq!(
            network.rpc_url().as_str().trim_end_matches('/'),
            DARWIN_RPC_URL
        );
        Ok(())
    }

    /// The vault's deployment block goes with the custom network's vault:
    /// a preset network leaves it out, and a custom one without it gives
    /// none. A node on the production network then takes the block built in,
    /// as one whose image doesn't set it does after an upgrade of its binary
    /// alone; on any other network it has none.
    #[test]
    fn the_vaults_deployment_block_goes_with_the_custom_network(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use ant_node::config::VaultDeploymentBlock;

        let deployed = DARWIN_VAULT_DEPLOYED.to_string();
        let preset = Cli::try_parse_from([
            "ant-node",
            "--evm-network",
            "arbitrum-one",
            "--evm-payment-vault-deployment-block",
            &deployed,
        ])?;
        let (config, _) = preset.into_config()?;
        assert_eq!(
            config.payment.evm_network.payment_vault_deployment_block(),
            None
        );
        assert_eq!(
            config.payment.evm_network.vault_deployment_block(),
            VaultDeploymentBlock::Unknown
        );
        let custom = Cli::try_parse_from([
            "ant-node",
            "--evm-rpc-url",
            DARWIN_RPC_URL,
            "--evm-payment-token",
            DARWIN_TOKEN,
            "--evm-payment-vault",
            DARWIN_VAULT,
        ])?;
        let (config, _) = custom.into_config()?;
        assert_eq!(
            config.payment.evm_network.payment_vault_deployment_block(),
            None
        );
        assert_eq!(
            config.payment.evm_network.vault_deployment_block(),
            VaultDeploymentBlock::BuiltIn(DARWIN_VAULT_DEPLOYED)
        );
        // The setting wins, on the production network or another.
        let given = Cli::try_parse_from([
            "ant-node",
            "--evm-rpc-url",
            DARWIN_RPC_URL,
            "--evm-payment-token",
            DARWIN_TOKEN,
            "--evm-payment-vault",
            DARWIN_VAULT,
            "--evm-payment-vault-deployment-block",
            "81000000",
        ])?;
        let (config, _) = given.into_config()?;
        assert_eq!(
            config.payment.evm_network.vault_deployment_block(),
            VaultDeploymentBlock::Given(81_000_000)
        );
        let other = Cli::try_parse_from([
            "ant-node",
            "--evm-rpc-url",
            "http://127.0.0.1:8545",
            "--evm-payment-token",
            DARWIN_TOKEN,
            "--evm-payment-vault",
            "0x5FbDB2315678afecb367f032d93F642f64180aa3",
        ])?;
        let (config, _) = other.into_config()?;
        assert_eq!(
            config.payment.evm_network.vault_deployment_block(),
            VaultDeploymentBlock::Unknown
        );
        Ok(())
    }

    /// The root vault goes with the custom network: a preset network leaves
    /// it out. A custom network gives it with --evm-root-vault; without it,
    /// a node on the production network takes the one built in, and a node
    /// on any other has none.
    #[test]
    fn the_root_vault_goes_with_the_custom_network() -> Result<(), Box<dyn std::error::Error>> {
        use ant_node::config::{RootVaultSetting, PRODUCTION_ROOT_VAULT};

        let anvil_root = "0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0";
        let preset = Cli::try_parse_from([
            "ant-node",
            "--evm-network",
            "arbitrum-one",
            "--evm-root-vault",
            anvil_root,
        ])?;
        let (config, _) = preset.into_config()?;
        assert_eq!(config.payment.evm_network.root_vault_address(), None);
        assert_eq!(
            config.payment.evm_network.root_vault(),
            Ok(RootVaultSetting::None)
        );

        let production = Cli::try_parse_from([
            "ant-node",
            "--evm-rpc-url",
            DARWIN_RPC_URL,
            "--evm-payment-token",
            DARWIN_TOKEN,
            "--evm-payment-vault",
            DARWIN_VAULT,
        ])?;
        let (config, _) = production.into_config()?;
        let RootVaultSetting::BuiltIn(built_in) = config.payment.evm_network.root_vault()? else {
            return Err("the production network takes the built-in root vault".into());
        };
        assert_eq!(
            format!("0x{}", hex::encode(built_in.address)),
            PRODUCTION_ROOT_VAULT.to_lowercase()
        );
        assert_eq!(
            format!("0x{}", hex::encode(built_in.token)),
            DARWIN_TOKEN.to_lowercase()
        );

        let given = Cli::try_parse_from([
            "ant-node",
            "--evm-rpc-url",
            "http://127.0.0.1:8545",
            "--evm-payment-token",
            DARWIN_TOKEN,
            "--evm-payment-vault",
            "0x5FbDB2315678afecb367f032d93F642f64180aa3",
            "--evm-root-vault",
            anvil_root,
        ])?;
        let (config, _) = given.into_config()?;
        assert_eq!(
            config.payment.evm_network.root_vault_address(),
            Some(anvil_root)
        );
        let RootVaultSetting::Given(given) = config.payment.evm_network.root_vault()? else {
            return Err("a custom network takes the root vault its setting gives".into());
        };
        assert_eq!(
            format!("0x{}", hex::encode(given.address)),
            anvil_root.to_lowercase()
        );

        let other = Cli::try_parse_from([
            "ant-node",
            "--evm-rpc-url",
            "http://127.0.0.1:8545",
            "--evm-payment-token",
            DARWIN_TOKEN,
            "--evm-payment-vault",
            "0x5FbDB2315678afecb367f032d93F642f64180aa3",
        ])?;
        let (config, _) = other.into_config()?;
        assert_eq!(
            config.payment.evm_network.root_vault(),
            Ok(RootVaultSetting::None)
        );
        Ok(())
    }

    #[test]
    fn the_help_names_the_darwin_network() {
        use clap::CommandFactory;

        let short = Cli::command().render_help().to_string();
        let long = Cli::command().render_long_help().to_string();
        for help in [short, long] {
            assert!(help.contains("Darwin"), "{help}");
            assert!(!help.contains("Autonomi"), "{help}");
            assert!(!help.contains("ANT token"), "{help}");
        }
    }
}
