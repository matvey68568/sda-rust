//! Tiny hand-rolled argument parser for the `sda` CLI.

use steam_auth::{Error, Result};

#[derive(Debug, Default)]
pub struct Options {
    pub command: Option<String>,
    pub positional: Vec<String>,

    /// `-k, --key <PASSKEY>` – encryption passkey of the local manifest.
    pub key: Option<String>,
    /// `--new-key <PASSKEY>` – new passkey for `encrypt`.
    pub new_key: Option<String>,
    /// `-a, --account <NAME>` – account name (or steamid) to operate on.
    pub account: Option<String>,
    /// `--ma-dir <DIR>` – override the `maFiles` directory.
    pub ma_dir: Option<String>,
    /// `--import-key <PASSKEY>` – passkey of the source install for `import`.
    pub import_key: Option<String>,
    /// `--scheme <1|2>` – 1 = back to email codes, 2 = remove completely.
    pub scheme: Option<i32>,

    // settings
    pub periodic: Option<bool>,
    pub interval: Option<i32>,
    pub check_all: Option<bool>,
    pub auto_trades: Option<bool>,
    pub auto_market: Option<bool>,

    // confirmations
    pub accept: Vec<u64>,
    pub deny: Vec<u64>,
    pub accept_all: bool,
    pub deny_all: bool,

    // flags
    pub json: bool,
    pub watch: bool,
    pub refresh: bool,
    pub no_login: bool,
    pub help: bool,
}

fn parse_bool(flag: &str, value: &str) -> Result<bool> {
    match value.to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "yes" | "y" => Ok(true),
        "off" | "false" | "0" | "no" | "n" => Ok(false),
        other => Err(Error::InvalidInput(format!(
            "invalid value '{other}' for {flag} (expected on/off)"
        ))),
    }
}

impl Options {
    pub fn parse(args: &[String]) -> Result<Self> {
        let mut o = Options::default();
        let mut i = 0;
        let mut only_positional = false;

        while i < args.len() {
            let arg = args[i].as_str();
            if only_positional {
                o.push_positional(arg);
                i += 1;
                continue;
            }
            let mut next_value = |flag: &str| -> Result<String> {
                if i + 1 >= args.len() {
                    return Err(Error::InvalidInput(format!("{flag} requires a value")));
                }
                i += 1;
                Ok(args[i].clone())
            };

            match arg {
                "--" => only_positional = true,
                "-h" | "--help" => o.help = true,
                "-k" | "--key" => o.key = Some(next_value(arg)?),
                "--new-key" => o.new_key = Some(next_value(arg)?),
                "-a" | "--account" => o.account = Some(next_value(arg)?),
                "--ma-dir" => o.ma_dir = Some(next_value(arg)?),
                "--import-key" => o.import_key = Some(next_value(arg)?),
                "--scheme" => {
                    let v = next_value(arg)?;
                    o.scheme = Some(
                        v.parse::<i32>()
                            .map_err(|_| Error::InvalidInput(format!("invalid --scheme '{v}'")))?,
                    );
                }
                "--periodic" => {
                    let v = next_value(arg)?;
                    o.periodic = Some(parse_bool("--periodic", &v)?);
                }
                "--interval" => {
                    let v = next_value(arg)?;
                    o.interval = Some(
                        v.parse::<i32>()
                            .map_err(|_| Error::InvalidInput(format!("invalid --interval '{v}'")))?,
                    );
                }
                "--check-all" => {
                    let v = next_value(arg)?;
                    o.check_all = Some(parse_bool("--check-all", &v)?);
                }
                "--auto-trades" => {
                    let v = next_value(arg)?;
                    o.auto_trades = Some(parse_bool("--auto-trades", &v)?);
                }
                "--auto-market" => {
                    let v = next_value(arg)?;
                    o.auto_market = Some(parse_bool("--auto-market", &v)?);
                }
                "--accept" => {
                    let v = next_value(arg)?;
                    o.accept.push(
                        v.parse::<u64>()
                            .map_err(|_| Error::InvalidInput(format!("invalid --accept id '{v}'")))?,
                    );
                }
                "--deny" => {
                    let v = next_value(arg)?;
                    o.deny.push(
                        v.parse::<u64>()
                            .map_err(|_| Error::InvalidInput(format!("invalid --deny id '{v}'")))?,
                    );
                }
                "--accept-all" => o.accept_all = true,
                "--deny-all" => o.deny_all = true,
                "--json" => o.json = true,
                "--watch" => o.watch = true,
                "--refresh" => o.refresh = true,
                "--no-login" => o.no_login = true,
                _ if arg.starts_with('-') && arg.len() > 1 => {
                    return Err(Error::InvalidInput(format!("unknown option '{arg}'")));
                }
                _ => o.push_positional(arg),
            }
            i += 1;
        }
        Ok(o)
    }

    fn push_positional(&mut self, value: &str) {
        if self.command.is_none() {
            self.command = Some(value.to_string());
        } else {
            self.positional.push(value.to_string());
        }
    }
}
