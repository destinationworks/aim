//! One clock covers launch, stdin, the direct child and EOF from inherited pipes.
use std::io::{self, Read, Write};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

pub(crate) struct Captured {
    pub status: ExitStatus,
    // An over-limit stream is discarded in its entirety, never treated as a valid prefix.
    pub bytes: Option<Vec<u8>>,
}

#[derive(Debug)]
pub(crate) enum Failure {
    Unstarted(io::ErrorKind),
    Interrupted,
    Timeout,
    Io,
}

impl From<io::Error> for Failure {
    fn from(_: io::Error) -> Self {
        Self::Io
    }
}

struct Managed {
    child: Child,
    #[cfg(windows)]
    _job: std::os::windows::io::OwnedHandle,
}

impl Drop for Managed {
    fn drop(&mut self) {
        #[cfg(unix)]
        // The group is private to this invocation, including descendants holding pipes.
        unsafe {
            libc::killpg(self.child.id() as libc::pid_t, libc::SIGKILL);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(unix)]
fn spawn(cmd: &mut Command) -> io::Result<Managed> {
    use std::os::unix::process::CommandExt;
    Ok(Managed {
        child: cmd.process_group(0).spawn()?,
    })
}

#[cfg(windows)]
fn spawn(cmd: &mut Command) -> io::Result<Managed> {
    use std::os::windows::{
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    };
    use std::ptr::null;
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        System::{Diagnostics::ToolHelp::*, JobObjects::*, Threading::*},
    };
    // Create suspended so even a very short-lived child cannot spawn outside the job.
    unsafe {
        let handle = CreateJobObjectW(null(), null());
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = OwnedHandle::from_raw_handle(handle);
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if SetInformationJobObject(
            handle,
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            std::mem::size_of_val(&limits) as u32,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let managed = Managed {
            child: cmd.creation_flags(CREATE_SUSPENDED).spawn()?,
            _job: job,
        };
        if AssignProcessToJobObject(handle, managed.child.as_raw_handle()) == 0 {
            return Err(io::Error::last_os_error());
        }
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snap == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let _snapshot = OwnedHandle::from_raw_handle(snap);
        let mut entry: THREADENTRY32 = std::mem::zeroed();
        entry.dwSize = std::mem::size_of_val(&entry) as u32;
        let mut ok = Thread32First(snap, &mut entry);
        while ok != 0 {
            if entry.th32OwnerProcessID == managed.child.id() {
                let thread = OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID);
                if thread.is_null() {
                    return Err(io::Error::last_os_error());
                }
                let _thread = OwnedHandle::from_raw_handle(thread);
                if ResumeThread(thread) == u32::MAX {
                    return Err(io::Error::last_os_error());
                }
                return Ok(managed);
            }
            ok = Thread32Next(snap, &mut entry);
        }
        Err(io::Error::other("missing initial thread"))
    }
}

#[cfg(unix)]
fn nonblocking(pipe: &impl std::os::fd::AsRawFd) -> io::Result<()> {
    let fd = pipe.as_raw_fd();
    // Both ends are different file descriptions. Only change the parent's end.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn read_available(pipe: &mut io::PipeReader, buf: &mut [u8]) -> io::Result<usize> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use std::ptr::null_mut;
        use windows_sys::Win32::{Foundation::ERROR_BROKEN_PIPE, System::Pipes::PeekNamedPipe};
        let mut ready = 0;
        if unsafe {
            PeekNamedPipe(
                pipe.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                &mut ready,
                null_mut(),
            )
        } == 0
        {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) {
                return Ok(0);
            }
            return Err(e);
        }
        if ready == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
    }
    pipe.read(buf)
}

pub(crate) fn capture(cmd: &mut Command, deadline: Instant, limit: usize) -> Option<Vec<u8>> {
    let output = run(cmd, deadline, limit, None, false).ok()?;
    output.status.success().then_some(output.bytes)?
}

pub(crate) fn run(
    cmd: &mut Command,
    deadline: Instant,
    limit: usize,
    input: Option<&str>,
    dispatch: bool,
) -> Result<Captured, Failure> {
    let (mut reader, writer) = io::pipe().map_err(|e| Failure::Unstarted(e.kind()))?;
    cmd.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    if dispatch {
        cmd.stdout(Stdio::null()).stderr(writer);
    } else {
        cmd.stdout(writer).stderr(Stdio::null());
    }
    if super::shutdown_requested() || Instant::now() >= deadline {
        return Err(Failure::Unstarted(io::ErrorKind::Interrupted));
    }
    let result = spawn(cmd);
    // Command retains explicitly supplied handles for reuse. Release our copy now.
    cmd.stdout(Stdio::null()).stderr(Stdio::null());
    let mut managed = result.map_err(|e| Failure::Unstarted(e.kind()))?;
    let mut status = None;
    let mut bytes = Some(Vec::new());
    let mut buf = [0u8; 16384];
    let mut eof = false;
    let mut shutdown_deadline = None;
    #[cfg(unix)]
    let mut stdin = managed.child.stdin.take().zip(input.map(str::as_bytes));
    #[cfg(unix)]
    {
        nonblocking(&reader)?;
        if let Some((writer, _)) = &stdin {
            nonblocking(writer)?;
        }
    }
    #[cfg(windows)]
    let mut stdin = if let Some((mut pipe, payload)) = managed.child.stdin.take().zip(input) {
        // Windows synchronous anonymous pipes have no nonblocking write. Job teardown
        // closes every inherited read handle, including on cancellation.
        let data = payload.to_owned();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new().spawn(move || {
            let _ = tx.send(pipe.write_all(data.as_bytes()));
        })?;
        Some(rx)
    } else {
        None
    };
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(Failure::Timeout);
        }
        if super::shutdown_requested()
            && (!dispatch
                || now
                    >= *shutdown_deadline.get_or_insert_with(|| now + super::SHUTDOWN_DRAIN_GRACE))
        {
            return Err(Failure::Interrupted);
        }
        let mut progress = false;
        #[cfg(unix)]
        if let Some((pipe, pending)) = &mut stdin {
            if !pending.is_empty() {
                match pipe.write(pending) {
                    Ok(0) => return Err(Failure::Io),
                    Ok(n) => {
                        *pending = &pending[n..];
                        progress = true;
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    Err(_) => return Err(Failure::Io),
                }
            }
            if pending.is_empty() {
                stdin = None;
            }
        }
        #[cfg(windows)]
        if let Some(rx) = &stdin {
            match rx.try_recv() {
                Ok(Ok(())) => stdin = None,
                Err(std::sync::mpsc::TryRecvError::Empty) => (),
                _ => return Err(Failure::Io),
            }
        }
        if !eof {
            match read_available(&mut reader, &mut buf) {
                Ok(0) => eof = true,
                Ok(n) => {
                    progress = true;
                    if let Some(data) = &mut bytes {
                        if data.len() + n > limit {
                            bytes = None;
                        } else {
                            data.extend_from_slice(&buf[..n]);
                        }
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return Err(Failure::Io),
            }
        }
        if status.is_none() {
            status = managed.child.try_wait()?;
        }
        if let Some(status) = status {
            if eof && stdin.is_none() {
                return Ok(Captured { status, bytes });
            }
        }
        if !progress {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn helper(mode: &str, dir: &std::path::Path) -> Command {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.env_clear()
            .args([
                "--exact",
                "wake::process::tests::pipe_helper",
                "--nocapture",
            ])
            .env("AIM_PIPE_HELPER", mode)
            .current_dir(dir);
        for key in ["SystemRoot", "WINDIR", "PATH"] {
            if let Some(value) = std::env::var_os(key) {
                cmd.env(key, value);
            }
        }
        cmd
    }

    #[test]
    #[expect(
        clippy::zombie_processes,
        reason = "the fixture must exit before its descendant for the inherited-pipe regression"
    )]
    fn pipe_helper() {
        let Ok(mode) = std::env::var("AIM_PIPE_HELPER") else {
            return;
        };
        if mode == "holder" {
            std::fs::write("holder.pid", std::process::id().to_string()).unwrap();
            std::thread::sleep(Duration::from_secs(10));
            std::fs::write("escaped", b"leaked").unwrap();
        } else if mode == "parent" {
            // Deliberately exit without waiting, leaving a descendant holding stdout.
            let mut holder = helper("holder", std::path::Path::new(".")).spawn().unwrap();
            while !std::path::Path::new("holder.pid").exists() {
                assert!(holder.try_wait().unwrap().is_none());
                std::thread::sleep(Duration::from_millis(5));
            }
            std::fs::write("direct.done", b"exiting").unwrap();
        } else if mode == "large" {
            print!("{}", "x".repeat(100_000));
        }
    }

    #[test]
    fn single_deadline_covers_exited_parent_and_surviving_stdout_holder() {
        let dir = tempfile::tempdir().unwrap();
        let start = Instant::now();
        assert!(matches!(
            run(
                &mut helper("parent", dir.path()),
                start + Duration::from_secs(2),
                65536,
                None,
                false
            ),
            Err(Failure::Timeout)
        ));
        assert!(dir.path().join("direct.done").is_file());
        assert!(start.elapsed() < Duration::from_secs(5));
        let pid = std::fs::read_to_string(dir.path().join("holder.pid"))
            .unwrap()
            .parse()
            .unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        while super::super::dispatch::is_pid_alive(pid) && Instant::now() < until {
            #[cfg(target_os = "linux")]
            if std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .is_ok_and(|s| s.contains(") Z "))
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!super::super::dispatch::is_pid_alive(pid));
    }

    #[test]
    fn oversized_capture_never_returns_a_partial_prefix() {
        let dir = tempfile::tempdir().unwrap();
        for _ in 0..3 {
            let result = run(
                &mut helper("large", dir.path()),
                Instant::now() + Duration::from_secs(5),
                65536,
                None,
                false,
            )
            .unwrap();
            assert!(result.status.success());
            assert!(result.bytes.is_none());
        }
    }
}
