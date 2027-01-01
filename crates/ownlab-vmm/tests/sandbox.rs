//! What a program in a VMM's sandbox can reach. The program is this test
//! itself, which says what it managed to do.
//!
//! The test runs itself as the daemon (root in a user namespace), which runs
//! it again in the sandbox. Without unprivileged user namespaces it is
//! skipped, unless `OWNLAB_REQUIRE_NETNS_TESTS` is set.

#![allow(unsafe_code)] // `unshare`, to be what the daemon is.

use std::io::{BufRead as _, BufReader};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::symlink;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use ownlab_vmm::sandbox::{Access, Files, spawn};
use rustix::process::{Pid, Signal, test_kill_process};
use rustix::thread::UnshareFlags;

const PROBE: &str = "--probe";
const DAEMON: &str = "--daemon";

/// What the sandboxed program says, in order.
const EXPECTED: [(&str, bool); 15] = [
    ("connect to the daemon", false),
    ("connect over loopback", false),
    ("see another VM's directory", false),
    ("see the host's files", false),
    ("read its disk", true),
    ("write its disk", true),
    ("read its image", true),
    ("write its image", false),
    ("make files in its directory", true),
    ("make files elsewhere", false),
    ("signal others", false),
    ("see processes", false),
    ("be root", false),
    ("mount things", false),
    ("be the first process", true),
];

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some(PROBE) => probe(Path::new(&args[2]), args[3].parse().unwrap()),
        Some(DAEMON) => daemon(Path::new(&args[2])),
        Some("--list") => {}
        _ => return outer(),
    }
    ExitCode::SUCCESS
}

/// In the sandbox.
fn probe(dir: &Path, port: u16) {
    let write = |path: &str| {
        let mut options = std::fs::OpenOptions::new();
        options.append(true).open(dir.join(path)).is_ok()
    };
    let others = (2..100_000).filter_map(Pid::from_raw);
    let could = [
        UnixStream::connect(dir.join("daemon.sock")).is_ok(),
        TcpStream::connect(("127.0.0.1", port)).is_ok(),
        dir.join("vms/b").exists(),
        Path::new("/etc/passwd").exists() || Path::new("/.host").exists(),
        std::fs::read(dir.join("disk")).is_ok(),
        write("disk"),
        std::fs::read(dir.join("image")).is_ok_and(|text| text == b"image"),
        write("image"),
        std::fs::write(dir.join("vms/a/made"), "").is_ok(),
        std::fs::write("/made", "").is_ok() || std::fs::write(dir.join("made"), "").is_ok(),
        others.map(test_kill_process).any(|r| r.is_ok()),
        Path::new("/proc/self").exists(),
        rustix::process::geteuid().is_root(),
        rustix::mount::mount_bind("/dev", "/dev").is_ok(),
        std::process::id() == 1,
    ];
    for ((what, _), could) in EXPECTED.iter().zip(could) {
        println!("{what}: {could}");
    }
    println!("done");
    // Until the daemon is gone.
    std::thread::sleep(Duration::from_secs(60));
}

/// As the daemon: start the probe, twice.
fn daemon(dir: &Path) {
    let (uid, gid) = (
        rustix::process::getuid().as_raw(),
        rustix::process::getgid().as_raw(),
    );
    // SAFETY: there is no other thread yet.
    let unshared = unsafe {
        rustix::thread::unshare_unsafe(
            UnshareFlags::NEWUSER | UnshareFlags::NEWNET | UnshareFlags::NEWNS,
        )
    };
    let mapped = unshared.map_err(Into::into).and_then(|()| {
        std::fs::write("/proc/self/setgroups", "deny")?;
        std::fs::write("/proc/self/uid_map", format!("0 {uid} 1"))?;
        std::fs::write("/proc/self/gid_map", format!("0 {gid} 1"))
    });
    if let Err(e) = mapped {
        println!("no namespaces: {e}");
        return;
    }
    let _socket = UnixListener::bind(dir.join("daemon.sock")).unwrap();
    let loopback = TcpListener::bind("127.0.0.1:0").map(|l| (l.local_addr().unwrap().port(), l));
    let port = loopback.as_ref().map_or(1, |(port, _)| *port);

    let mut files = Files::default();
    files.add(&dir.join("vms/a"), Access::Write);
    files.add(&dir.join("disk"), Access::Write);
    // A link, as the path of an image can be.
    files.add(&dir.join("image"), Access::Read);
    let program = std::env::current_exe().unwrap().canonicalize().unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let mut children = Vec::new();
        for _ in 0..2 {
            let mut cmd = tokio::process::Command::new(&program);
            cmd.arg(PROBE).arg(dir).arg(port.to_string());
            let root = dir.join("vms/a");
            let child = spawn(cmd, &program, &root, &files).await.unwrap();
            println!("pid: {}", child.id().unwrap());
            children.push(child);
            // One after the other, so that what they say isn't mixed.
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        // Until it is killed.
        tokio::time::sleep(Duration::from_secs(60)).await;
    });
}

fn outer() -> ExitCode {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    for vm in ["vms/a", "vms/b"] {
        std::fs::create_dir_all(dir.join(vm)).unwrap();
    }
    for file in ["disk", "the-image"] {
        std::fs::write(dir.join(file), "image").unwrap();
    }
    symlink("the-image", dir.join("image")).unwrap();

    let mut daemon = Command::new(std::env::current_exe().unwrap())
        .arg(DAEMON)
        .arg(&dir)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(daemon.stdout.take().unwrap()).lines();
    let mut pids = Vec::new();
    let mut runs = 0;
    while runs < 2 {
        let Some(line) = lines.next() else {
            panic!("the daemon failed: {}", daemon.wait().unwrap());
        };
        let line = line.unwrap();
        if line.starts_with("no namespaces") {
            assert!(
                std::env::var_os("OWNLAB_REQUIRE_NETNS_TESTS").is_none(),
                "{line}"
            );
            println!("skipped: {line}");
            return ExitCode::SUCCESS;
        }
        if let Some(pid) = line.strip_prefix("pid: ") {
            pids.push(Pid::from_raw(pid.parse().unwrap()).unwrap());
            continue;
        }
        let mut said = vec![line];
        said.extend(
            lines
                .by_ref()
                .map(Result::unwrap)
                .take_while(|l| l != "done" && !l.is_empty()),
        );
        // Its PID may come after the first things it says.
        said.retain(|l| {
            let pid = l.strip_prefix("pid: ").map(|p| p.parse().unwrap());
            pids.extend(pid.and_then(Pid::from_raw));
            pid.is_none()
        });
        let expected: Vec<String> = EXPECTED.iter().map(|(w, c)| format!("{w}: {c}")).collect();
        assert_eq!(said, expected);
        runs += 1;
    }
    assert_eq!(pids.len(), 2);

    // However the daemon dies, they go with it.
    assert!(pids.iter().all(|p| test_kill_process(*p).is_ok()));
    rustix::process::kill_process(Pid::from_child(&daemon), Signal::KILL).unwrap();
    daemon.wait().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while pids.iter().any(|p| test_kill_process(*p).is_ok()) {
        assert!(Instant::now() < deadline, "left running");
        std::thread::sleep(Duration::from_millis(20));
    }
    println!("test sandbox ... ok");
    ExitCode::SUCCESS
}
