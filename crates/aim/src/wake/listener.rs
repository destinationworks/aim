//! A private descriptor is usable only while its original process owns the listener.
//! No credential is sent to an endpoint to test its identity.
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(target_os = "macos")]
pub(super) fn owned(pid: u32, port: u16, modified: SystemTime, deadline: Instant) -> Option<bool> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of_val(&info) as i32;
    // SAFETY: proc_pidinfo writes at most size bytes into the supplied BSD info.
    if unsafe {
        libc::proc_pidinfo(
            pid.try_into().ok()?,
            libc::PROC_PIDTBSDINFO,
            0,
            (&raw mut info).cast(),
            size,
        )
    } != size
    {
        return None;
    }
    if info.pbi_uid != unsafe { libc::geteuid() }
        || UNIX_EPOCH
            + Duration::from_secs(info.pbi_start_tvsec)
            + Duration::from_micros(info.pbi_start_tvusec)
            > modified
    {
        return Some(false);
    }
    unsafe extern "C" {
        fn aim_loopback_listener(pid: libc::pid_t, fd: libc::c_int, port: u16) -> libc::c_int;
    }
    let mut fds = vec![
        libc::proc_fdinfo {
            proc_fd: -1,
            proc_fdtype: 0
        };
        8192
    ];
    let size = std::mem::size_of_val(fds.as_slice()) as i32;
    // SAFETY: fds owns the entire output buffer. Only complete entries are read.
    let n = unsafe {
        libc::proc_pidinfo(
            pid.try_into().ok()?,
            libc::PROC_PIDLISTFDS,
            0,
            fds.as_mut_ptr().cast(),
            size,
        )
    };
    if n <= 0 || n > size || n % libc::PROC_PIDLISTFD_SIZE != 0 {
        return None;
    }
    for entry in &fds[..(n / libc::PROC_PIDLISTFD_SIZE) as usize] {
        if Instant::now() >= deadline || super::shutdown_requested() {
            return None;
        }
        // SAFETY: scalar inputs only. The SDK checks the descriptor type and state.
        if entry.proc_fdtype == libc::PROX_FDTYPE_SOCKET as u32
            && unsafe { aim_loopback_listener(pid as i32, entry.proc_fd, port) } == 1
        {
            return Some(true);
        }
    }
    Some(false)
}

#[cfg(target_os = "linux")]
pub(super) fn owned(pid: u32, port: u16, modified: SystemTime, deadline: Instant) -> Option<bool> {
    use std::{
        fs,
        io::{BufRead, BufReader},
        os::unix::fs::MetadataExt,
    };
    let base = format!("/proc/{pid}");
    if fs::metadata(&base).ok()?.uid() != unsafe { libc::geteuid() } {
        return Some(false);
    }
    let stat = fs::read_to_string(format!("{base}/stat")).ok()?;
    let ticks = stat
        .rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(19)?
        .parse::<u64>()
        .ok()?;
    let hz = u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) }).ok()?;
    let boot = fs::read_to_string("/proc/stat")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("btime ")?.parse::<u64>().ok())?;
    if UNIX_EPOCH + Duration::from_secs(boot + ticks.checked_div(hz)?) > modified {
        return Some(false);
    }
    let address = format!("0100007F:{port:04X}");
    let rows = BufReader::new(fs::File::open(format!("{base}/net/tcp")).ok()?);
    for row in rows.lines().take(8192) {
        if Instant::now() >= deadline {
            return None;
        }
        let row = row.ok()?;
        let fields: Vec<_> = row.split_whitespace().collect();
        if fields.get(1) != Some(&address.as_str()) || fields.get(3) != Some(&"0A") {
            continue;
        }
        let socket = format!("socket:[{}]", fields.get(9)?);
        for fd in fs::read_dir(format!("{base}/fd"))
            .ok()?
            .take(8192)
            .flatten()
        {
            if Instant::now() >= deadline {
                return None;
            }
            if fs::read_link(fd.path()).is_ok_and(|p| p == std::path::Path::new(&socket)) {
                return Some(true);
            }
        }
    }
    Some(false)
}

#[cfg(windows)]
pub(super) fn owned(pid: u32, port: u16, modified: SystemTime, _deadline: Instant) -> Option<bool> {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{
        Foundation::FILETIME, NetworkManagement::IpHelper::*, System::Threading::*,
    };
    // The OWNER_PID table contains a DWORD count followed by six DWORDs per row.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let _guard = OwnedHandle::from_raw_handle(h);
        let mut created = FILETIME::default();
        if GetProcessTimes(
            h,
            &mut created,
            &mut FILETIME::default(),
            &mut FILETIME::default(),
            &mut FILETIME::default(),
        ) == 0
        {
            return None;
        }
        let ticks = ((created.dwHighDateTime as u64) << 32) | created.dwLowDateTime as u64;
        let unix = ticks.checked_sub(116444736000000000)?;
        if UNIX_EPOCH + Duration::from_nanos(unix.checked_mul(100)?) > modified {
            return Some(false);
        }
        let mut len = 0;
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut len,
            0,
            2,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        );
        if !(4..=4 * 1024 * 1024).contains(&len) {
            return None;
        }
        let mut data = vec![0u32; (len as usize).div_ceil(4)];
        if GetExtendedTcpTable(
            data.as_mut_ptr().cast(),
            &mut len,
            0,
            2,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        ) != 0
        {
            return None;
        }
        let (rows, _) = data[1..].as_chunks::<6>();
        Some(rows.get(..data[0] as usize)?.iter().any(|r| {
            r[1].to_ne_bytes() == [127, 0, 0, 1] && u16::from_be(r[2] as u16) == port && r[5] == pid
        }))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub(super) fn owned(_: u32, _: u16, _: SystemTime, _: Instant) -> Option<bool> {
    None
}
