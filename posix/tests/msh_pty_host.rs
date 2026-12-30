//! Run the actual job/terminal code on a host PTY. The local dispatch shims
//! below replace only native IPC/builtin presentation, not process/TTY effects.
use std::{
    io::{self, Read, Write},
    os::fd::{AsRawFd, FromRawFd},
    process::{Command, Stdio},
    sync::atomic::AtomicU64,
    time::{Duration, Instant},
};
#[path = "../../../binaries/msh/src/command.rs"]
mod command;
#[path = "../../../binaries/msh/src/job_state.rs"]
mod job_state;
#[path = "../../../binaries/msh/src/pty_shell.rs"]
mod production;
#[path = "../../../binaries/msh/src/syntax.rs"]
mod syntax;
static SHELL_ENDPOINT: AtomicU64 = AtomicU64::new(0);
struct Policy {
    deny_prompts: bool,
    background: bool,
}
fn parse_external_options(args: &[String]) -> io::Result<(Policy, &[String])> {
    Ok((
        Policy {
            deny_prompts: true,
            background: false,
        },
        args,
    ))
}
fn resolve_command_path(path: &str) -> io::Result<String> {
    Ok(path.to_owned())
}
#[path = "../../../binaries/msh/src/redirect.rs"]
mod redirect;
use redirect::{apply_redirects, builtin_output};
fn drain_terminal_feedback() -> io::Result<()> {
    Ok(())
}
fn print_prompt() -> io::Result<()> {
    print!("msh311$ ");
    io::stdout().flush()
}
fn run_parsed(parsed: &syntax::Pipeline, _: Option<()>) -> io::Result<bool> {
    let argv = &parsed.commands[0].argv;
    match argv[0].as_str() {
        "exit" => Ok(false),
        "echo" => {
            println!("{}", argv[1..].join(" "));
            Ok(true)
        }
        _ => Err(io::Error::other("host harness builtin unavailable")),
    }
}
#[test]
fn helper_entry() {
    if std::env::var_os("MOCHIOS_PTY_HOST_311").is_some() {
        // Launcher policy must not make the interactive shell lose children.
        assert_ne!(
            unsafe { libc::signal(libc::SIGCHLD, libc::SIG_IGN) },
            libc::SIG_ERR
        );
        production::run(true).unwrap();
    }
}
struct Child(std::process::Child);
impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn until(master: &mut std::fs::File, expected: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut text = Vec::new();
    while !String::from_utf8_lossy(&text).contains(expected) {
        assert!(
            Instant::now() < deadline,
            "missing {expected:?}; output={:?}",
            String::from_utf8_lossy(&text)
        );
        let mut bytes = [0; 4096];
        match master.read(&mut bytes) {
            Ok(0) => panic!("PTY closed: {:?}", String::from_utf8_lossy(&text)),
            Ok(count) => text.extend_from_slice(&bytes[..count]),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2))
            }
            Err(error) => panic!("PTY read: {error}; {:?}", String::from_utf8_lossy(&text)),
        }
    }
    // Titles are OSC 2 messages, not text. Keep line assertions exact even
    // when the foreground job prints before the shell changes the title.
    let mut visible = String::from_utf8_lossy(&text).into_owned();
    while let Some(start) = visible.find("\x1b]2;") {
        let end = visible[start..].find("\x1b\\").expect("unterminated title");
        assert!(!visible[start..start + end].contains(['\r', '\n']));
        visible.replace_range(start..start + end + 2, "");
    }
    visible
}
#[test]
fn real_pty_children_receive_input_signals_pipeline_and_stop_resume_without_shell_theft() {
    let (mut master, mut slave) = (-1, -1);
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                core::ptr::null_mut(),
                core::ptr::null(),
                core::ptr::null(),
            )
        },
        0
    );
    let mut master = unsafe { std::fs::File::from_raw_fd(master) };
    let slave = unsafe { std::fs::File::from_raw_fd(slave) };
    let mut child = Child(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "helper_entry", "--nocapture"])
            .env("MOCHIOS_PTY_HOST_311", "1")
            .env("TERM", "xterm-256color")
            .env("MSH_PARENT", "inherited")
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave))
            .spawn()
            .unwrap(),
    );
    let flags = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0);
    assert_eq!(
        unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
        0
    );
    until(&mut master, "msh311$ ");
    master
        .write_all(b"/bin/sh -c 'printf \"CHILD_%s\" READY; cat'\n")
        .unwrap();
    until(&mut master, "CHILD_READY");
    master.write_all(b"child-line\n").unwrap();
    let output = until(&mut master, "child-line\r\nchild-line\r\n");
    assert!(!output.contains("msh311$ "));
    master.write_all(&[4]).unwrap();
    until(&mut master, "msh311$ ");
    master
        .write_all(b"/bin/echo pipeline311 | /bin/cat\n")
        .unwrap();
    let output = until(&mut master, "msh311$ ");
    assert!(output.contains("\r\npipeline311\r\n"), "{output}");
    let dir = std::env::temp_dir().join(format!("msh-pty-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let out = dir.join("out");
    let err = dir.join("err");
    std::fs::write(&err, "stale").unwrap();
    writeln!(master, "/bin/sh -c 'echo ok; echo first >&2; exit 7' > '{}' 2>'{}'",
        out.display(), err.display()).unwrap();
    until(&mut master, "msh311$ ");
    master.write_all(b"echo status=$?\n").unwrap();
    assert!(until(&mut master, "msh311$ ").contains("\r\nstatus=7\r\n"));
    writeln!(master, "/bin/sh -c 'echo second >&2' 2>> '{}' | /bin/cat", err.display()).unwrap();
    until(&mut master, "msh311$ ");
    assert_eq!(std::fs::read_to_string(&out).unwrap(), "ok\n");
    assert_eq!(std::fs::read_to_string(&err).unwrap(), "first\nsecond\n");
    writeln!(master, "/bin/sh -c 'echo out; echo err >&2; exit 5' |& /bin/cat > '{}'", out.display()).unwrap();
    until(&mut master, "msh311$ ");
    master.write_all(b"echo stages=${PIPESTATUS[@]}\n").unwrap();
    assert!(until(&mut master, "msh311$ ").contains("\r\nstages=5 0\r\n"));
    assert_eq!(std::fs::read_to_string(&out).unwrap(), "out\nerr\n");
    writeln!(master, "/bin/echo file > '{}' | /bin/cat", out.display()).unwrap();
    until(&mut master, "msh311$ ");
    assert_eq!(std::fs::read_to_string(&out).unwrap(), "file\n");
    std::fs::remove_file(out).unwrap();
    std::fs::remove_file(err).unwrap();
    std::fs::remove_dir(dir).unwrap();

    for (pipeline, expected) in [
        ("/bin/false | /bin/true", "1 0"),
        ("/bin/sh -c 'sleep 0.1; exit 7' | /bin/false | /bin/true", "7 1 0"),
        ("/bin/sh -c 'kill -TERM $$' | /bin/true", "143 0"),
    ] {
        writeln!(master, "{pipeline}").unwrap();
        until(&mut master, "msh311$ ");
        master.write_all(b"echo stages=${PIPESTATUS[@]} last=$?\n").unwrap();
        let output = until(&mut master, "msh311$ ");
        assert!(output.contains(&format!("\r\nstages={expected} last=0\r\n")), "{output}");
    }
    for (command, expected) in [
        ("/bin/false", 1),
        ("/bin/false | /bin/true", 0),
        ("/bin/sh -c 'sleep 0.1' | /bin/sh -c 'exit 42'", 42),
        ("/bin/sh -c 'kill -TERM $$'", 128 + libc::SIGTERM),
        ("echo incomplete |", 2),
    ] {
        writeln!(master, "{command}").unwrap();
        until(&mut master, "msh311$ ");
        master.write_all(b"echo status=$?\n").unwrap();
        let output = until(&mut master, "msh311$ ");
        assert!(output.contains(&format!("\r\nstatus={expected}\r\n")), "{output}");
    }
    master.write_all(b"export MSH_SDK='local tools'\n").unwrap();
    until(&mut master, "msh311$ ");
    master.write_all(b"unset MSH_PARENT\n").unwrap();
    until(&mut master, "msh311$ ");
    master.write_all(b"/bin/sh -c 'echo \"$MSH_SDK:$MSH_PARENT\"' | /bin/cat\n").unwrap();
    let output = until(&mut master, "msh311$ ");
    assert!(output.contains("\r\nlocal tools:\r\n"), "{output}");
    master
        .write_all(b"/bin/sh -c 'kill -STOP $$; echo RESUMED311'\n")
        .unwrap();
    let output = until(&mut master, "msh311$ ");
    assert!(output.contains("Stopped"), "{output}");
    master.write_all(b"fg\n").unwrap();
    let output = until(&mut master, "msh311$ ");
    assert!(output.contains("\r\nRESUMED311\r\n"), "{output}");
    master
        .write_all(b"/bin/sh -c 'printf \"INT_%s\" READY; sleep 30'\n")
        .unwrap();
    until(&mut master, "INT_READY");
    master.write_all(&[3]).unwrap();
    until(&mut master, "msh311$ ");
    master.write_all(b"echo recovered311\n").unwrap();
    let output = until(&mut master, "msh311$ ");
    assert!(output.contains("\r\nrecovered311\r\n"), "{output}");
    master.write_all(b"exit\n").unwrap();
    assert!(child.0.wait().unwrap().success());
}

#[path = "../../../applications/terminal/src/protected.rs"]
mod protected;
