use std::fs::{self, File};
use std::io::Write;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rust_smbd::config::{compute_nt_hash, RuntimeConfig};
use rust_smbd::server::{serve_listener, ServerState};

fn make_temp_dir(label: &str) -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = PathBuf::from(format!("/tmp/rust-smbd-{label}-{ts}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_smbclient(args: &[&str]) -> Duration {
    let t0 = Instant::now();
    let out = Command::new("smbclient")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("failed to run smbclient");
    let dt = t0.elapsed();
    if !out.status.success() {
        panic!(
            "smbclient failed ({:?}):\nstdout: {}\nstderr: {}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    dt
}

fn count_open_fds() -> usize {
    fs::read_dir("/proc/self/fd").map(|d| d.count()).unwrap_or(0)
}

fn current_rss_kb() -> usize {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(0)
}

#[test]
#[ignore]
fn benchmark_and_stress_vs_stock_smbd() {
    let workdir = make_temp_dir("bench");
    let share_rust = workdir.join("data_rust");
    let share_smbd = workdir.join("data_smbd");
    let client_dir = workdir.join("client");
    let samba_dir = workdir.join("samba");

    for sub in ["incoming", "many"] {
        fs::create_dir_all(share_rust.join(sub)).unwrap();
        fs::create_dir_all(share_smbd.join(sub)).unwrap();
    }
    fs::create_dir_all(&client_dir).unwrap();
    for sub in ["state", "cache", "lock", "private", "log", "ncalrpc"] {
        fs::create_dir_all(samba_dir.join(sub)).unwrap();
    }

    // Create 128 MiB test file (fast deterministic non-zero pattern).
    let size_mb: usize = 128;
    let total_bytes: usize = size_mb * 1024 * 1024;
    let block: Vec<u8> = (0..(1024 * 1024)).map(|i| ((i * 31 + 17) & 0xFF) as u8).collect();
    let big_client = client_dir.join("big128.bin");
    {
        let mut f = File::create(&big_client).unwrap();
        for _ in 0..size_mb {
            f.write_all(&block).unwrap();
        }
    }
    fs::copy(&big_client, share_rust.join("big128.bin")).unwrap();
    fs::copy(&big_client, share_smbd.join("big128.bin")).unwrap();

    // Create 500 small files in `many/`.
    for i in 1..=500 {
        let name = format!("f_{i:04}.txt");
        let body = format!("file-{i:04}-payload\n");
        fs::write(share_rust.join("many").join(&name), &body).unwrap();
        fs::write(share_smbd.join("many").join(&name), &body).unwrap();
    }

    // Start rust-smbd in-process on ephemeral port.
    let nt_hash = hex::encode(compute_nt_hash("benchpass"));
    let toml_cfg = format!(
        r#"
[server]
name = "dantalion"
workgroup = "WORKGROUP"
listen = ["127.0.0.1:0"]
hosts_allow = ["127.0.0.0/8"]
require_encryption = false
max_connections = 64

[[users]]
username = "em"
nt_hash = "{nt_hash}"

[[shares]]
name = "data"
comment = "data"
path = "{}"
read_only = false
guest_mode = "scoped"
guest_read_all = true
guest_read_prefixes = []
guest_write_prefixes = ["incoming"]
"#,
        share_rust.display()
    );
    let cfg = RuntimeConfig::from_toml_str(&toml_cfg).unwrap();
    let state = ServerState::new(cfg).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let rust_port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || serve_listener(listener, state));

    // Pick a free port for stock smbd and start it unprivileged.
    let smbd_port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let user_name = std::env::var("USER").unwrap_or_else(|_| "em".to_string());
    let smb_conf = workdir.join("smb.conf");
    fs::write(
        &smb_conf,
        format!(
            r#"[global]
   workgroup = WORKGROUP
   server string = stock-smbd
   netbios name = stocksmbd
   server role = standalone server
   server min protocol = SMB3_11
   interfaces = 127.0.0.1
   bind interfaces only = yes
   smb ports = {smbd_port}
   map to guest = Bad User
   guest account = {user_name}
   lock directory = {s}/lock
   state directory = {s}/state
   cache directory = {s}/cache
   pid directory = {s}/lock
   private dir = {s}/private
   ncalrpc dir = {s}/ncalrpc
   log file = {s}/log/smbd.log
   logging = file

[data]
   path = {d}
   read only = no
   guest ok = yes
   guest only = yes
"#,
            s = samba_dir.display(),
            d = share_smbd.display(),
        ),
    )
    .unwrap();

    let mut smbd_child = Command::new("smbd")
        .args([
            "-F",
            "--no-process-group",
            "-s",
            smb_conf.to_str().unwrap(),
            "-p",
            &smbd_port.to_string(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok();
    std::thread::sleep(Duration::from_millis(500));

    let smbd_alive = smbd_child
        .as_mut()
        .map(|c| c.try_wait().ok().flatten().is_none())
        .unwrap_or(false);

    let rport_s = rust_port.to_string();
    let sport_s = smbd_port.to_string();
    let print_bw = |label: &str, dt: Duration| {
        let secs = dt.as_secs_f64();
        let mbps = (total_bytes as f64) / (1024.0 * 1024.0) / secs;
        println!("  {label:<42} {secs:6.3} s  ({mbps:7.1} MiB/s)");
    };

    println!("\n================ BENCHMARK RESULTS ({size_mb} MiB / 500 files) ================");
    println!("[1] Sequential READ ({size_mb} MiB):");
    let out_rg = client_dir.join("out_rg.bin");
    let dt = run_smbclient(&[
        "//127.0.0.1/data", "-p", &rport_s, "-m", "SMB3_11", "-N",
        "--option=client min protocol=SMB3_11",
        "-c", &format!("get big128.bin {}", out_rg.display()),
    ]);
    print_bw("rust-smbd (SMB 3.1.1 guest)", dt);

    let out_rs = client_dir.join("out_rs.bin");
    let dt = run_smbclient(&[
        "//127.0.0.1/data", "-p", &rport_s, "-m", "SMB3_11", "-U", "em%benchpass",
        "--option=client min protocol=SMB3_11",
        "-c", &format!("get big128.bin {}", out_rs.display()),
    ]);
    print_bw("rust-smbd (SMB 3.1.1 signed)", dt);

    let out_re = client_dir.join("out_re.bin");
    let dt = run_smbclient(&[
        "//127.0.0.1/data", "-p", &rport_s, "-m", "SMB3_11", "-U", "em%benchpass",
        "--client-protection=encrypt",
        "--option=client min protocol=SMB3_11",
        "-c", &format!("get big128.bin {}", out_re.display()),
    ]);
    print_bw("rust-smbd (SMB 3.1.1 AES-128-GCM)", dt);

    if smbd_alive {
        let out_sg = client_dir.join("out_sg.bin");
        let dt = run_smbclient(&[
            "//127.0.0.1/data", "-p", &sport_s, "-m", "SMB3_11", "-N",
            "--option=client min protocol=SMB3_11",
            "-c", &format!("get big128.bin {}", out_sg.display()),
        ]);
        print_bw("stock smbd (SMB 3.1.1 guest)", dt);
    } else {
        println!("  (stock smbd could not run unprivileged in this sandbox)");
    }

    println!("\n[2] Sequential WRITE ({size_mb} MiB):");
    let dt = run_smbclient(&[
        "//127.0.0.1/data", "-p", &rport_s, "-m", "SMB3_11", "-N",
        "--option=client min protocol=SMB3_11",
        "-c", &format!("cd incoming; put {} w_g.bin; del w_g.bin", big_client.display()),
    ]);
    print_bw("rust-smbd (SMB 3.1.1 guest -> incoming/)", dt);

    let dt = run_smbclient(&[
        "//127.0.0.1/data", "-p", &rport_s, "-m", "SMB3_11", "-U", "em%benchpass",
        "--option=client min protocol=SMB3_11",
        "-c", &format!("put {} w_s.bin; del w_s.bin", big_client.display()),
    ]);
    print_bw("rust-smbd (SMB 3.1.1 signed)", dt);

    let dt = run_smbclient(&[
        "//127.0.0.1/data", "-p", &rport_s, "-m", "SMB3_11", "-U", "em%benchpass",
        "--client-protection=encrypt",
        "--option=client min protocol=SMB3_11",
        "-c", &format!("put {} w_e.bin; del w_e.bin", big_client.display()),
    ]);
    print_bw("rust-smbd (SMB 3.1.1 AES-128-GCM)", dt);

    if smbd_alive {
        let dt = run_smbclient(&[
            "//127.0.0.1/data", "-p", &sport_s, "-m", "SMB3_11", "-N",
            "--option=client min protocol=SMB3_11",
            "-c", &format!("cd incoming; put {} w_g.bin; del w_g.bin", big_client.display()),
        ]);
        print_bw("stock smbd (SMB 3.1.1 guest)", dt);
    }

    println!("\n[3] Metadata: 10x ls of 500-file directory:");
    let dt = run_smbclient(&[
        "//127.0.0.1/data", "-p", &rport_s, "-m", "SMB3_11", "-U", "em%benchpass",
        "--option=client min protocol=SMB3_11",
        "-c", "cd many; ls; ls; ls; ls; ls; ls; ls; ls; ls; ls",
    ]);
    println!("  {:<42} {:6.3} s", "rust-smbd (10x ls 500 files, signed)", dt.as_secs_f64());

    if smbd_alive {
        let dt = run_smbclient(&[
            "//127.0.0.1/data", "-p", &sport_s, "-m", "SMB3_11", "-N",
            "--option=client min protocol=SMB3_11",
            "-c", "cd many; ls; ls; ls; ls; ls; ls; ls; ls; ls; ls",
        ]);
        println!("  {:<42} {:6.3} s", "stock smbd (10x ls 500 files, guest)", dt.as_secs_f64());
    }

    println!("\n[4] Concurrent Stress Test (16 parallel clients, mixed signed/encrypted/guest):");
    let chunk4 = client_dir.join("chunk4.bin");
    {
        let mut f = File::create(&chunk4).unwrap();
        for _ in 0..4 {
            f.write_all(&block).unwrap();
        }
    }
    let fd_before = count_open_fds();
    let rss_before = current_rss_kb();
    let t_stress = Instant::now();

    let mut threads = Vec::new();
    for w in 1..=16usize {
        let rport = rport_s.clone();
        let src = chunk4.clone();
        let dst = client_dir.join(format!("r_{w}.bin"));
        threads.push(std::thread::spawn(move || {
            let cmd = if w % 3 == 2 {
                format!(
                    "cd incoming; put {} g_{w}.bin; get g_{w}.bin {}; del g_{w}.bin",
                    src.display(),
                    dst.display()
                )
            } else {
                format!(
                    "put {} s_{w}.bin; get s_{w}.bin {}; del s_{w}.bin; cd many; ls",
                    src.display(),
                    dst.display()
                )
            };
            let args: Vec<&str> = if w % 3 == 0 {
                vec![
                    "//127.0.0.1/data", "-p", &rport, "-m", "SMB3_11", "-U", "em%benchpass",
                    "--client-protection=encrypt", "--option=client min protocol=SMB3_11",
                    "-c", &cmd,
                ]
            } else if w % 3 == 1 {
                vec![
                    "//127.0.0.1/data", "-p", &rport, "-m", "SMB3_11", "-U", "em%benchpass",
                    "--option=client min protocol=SMB3_11", "-c", &cmd,
                ]
            } else {
                vec![
                    "//127.0.0.1/data", "-p", &rport, "-m", "SMB3_11", "-N",
                    "--option=client min protocol=SMB3_11", "-c", &cmd,
                ]
            };
            run_smbclient(&args);
            assert_eq!(fs::read(&src).unwrap(), fs::read(&dst).unwrap());
        }));
    }
    for t in threads {
        t.join().expect("stress worker panicked");
    }
    std::thread::sleep(Duration::from_millis(200));
    let fd_after = count_open_fds();
    let rss_after = current_rss_kb();
    println!(
        "  16 concurrent workers: 0 failures in {:.3} s | open_fds: {} -> {} | RSS_kB: {} -> {}",
        t_stress.elapsed().as_secs_f64(),
        fd_before,
        fd_after,
        rss_before,
        rss_after
    );
    assert!(fd_after <= fd_before + 2, "possible FD leak: {fd_before} -> {fd_after}");

    if let Some(mut c) = smbd_child {
        let _ = c.kill();
        let _ = c.wait();
    }
    let _ = Command::new("trash")
        .args(["-f", workdir.to_str().unwrap()])
        .status();
    println!("=========================================================================\n");
}
