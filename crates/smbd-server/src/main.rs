mod config;
mod crypto;
mod fs_bridge;
mod server;

use std::env;
use std::fs;
use std::io::{self, Read};
use std::process;

use config::{compute_nt_hash, RuntimeConfig};
use server::{run_server, ServerState};

fn print_usage() {
    eprintln!("Usage:");
    eprintln!("  rust-smbd serve <config.toml>");
    eprintln!("  rust-smbd hash-password [password]   (reads stdin if omitted)");
}

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        process::exit(2);
    }

    match args[1].as_str() {
        "serve" => {
            if args.len() != 3 {
                print_usage();
                process::exit(2);
            }
            let raw = match fs::read_to_string(&args[2]) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("failed to read config '{}': {e}", args[2]);
                    process::exit(1);
                }
            };
            let cfg = match RuntimeConfig::from_toml_str(&raw) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("invalid config: {e}");
                    process::exit(1);
                }
            };
            let state = match ServerState::new(cfg) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("failed to initialize server: {e}");
                    process::exit(1);
                }
            };
            if let Err(e) = run_server(state) {
                eprintln!("server exited with error: {e}");
                process::exit(1);
            }
        }
        "hash-password" => {
            let pw = if args.len() >= 3 {
                args[2].clone()
            } else {
                let mut buf = String::new();
                if let Err(e) = io::stdin().read_to_string(&mut buf) {
                    eprintln!("failed to read stdin: {e}");
                    process::exit(1);
                }
                buf.trim_end_matches(&['\r', '\n'][..]).to_string()
            };
            let hash = compute_nt_hash(&pw);
            println!("{}", hex::encode(hash));
        }
        _ => {
            print_usage();
            process::exit(2);
        }
    }
}
