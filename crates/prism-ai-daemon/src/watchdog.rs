// SPDX-License-Identifier: MIT

use std::io::Read;
use std::time::Duration;
use tokio::sync::watch;

pub fn spawn_stdin_watchdog(shutdown_tx: watch::Sender<Option<bool>>) {
    std::thread::Builder::new()
        .name("prism-ai-stdin-watchdog".to_string())
        .spawn(move || {
            let mut stdin = std::io::stdin();
            let mut buf = [0u8; 64];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) => {
                        let _ = shutdown_tx.send(None);
                        break;
                    }
                    Ok(_) => continue,
                    Err(_) => {
                        let _ = shutdown_tx.send(None);
                        break;
                    }
                }
            }
        })
        .ok();
}

pub fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            return true;
        }
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        err == libc::EPERM
    }
    #[cfg(not(unix))]
    {
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
            use windows_sys::Win32::Foundation::CloseHandle;
            let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if handle.is_null() { return false; }
            let mut code = 0u32;
            let ok = unsafe { GetExitCodeProcess(handle, &mut code) } != 0;
            unsafe { CloseHandle(handle); }
            ok && code == 259
        }
        #[cfg(not(windows))]
        { true }
    }
}

pub fn spawn_parent_pid_watchdog(parent_pid: u32, shutdown_tx: watch::Sender<Option<bool>>) {
    #[cfg(unix)]
    let initial_ppid = unsafe { libc::getppid() as u32 };
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.tick().await; // consume immediate tick
        loop {
            ticker.tick().await;
            let dead = !is_process_alive(parent_pid);
            #[cfg(unix)]
            let reparented = parent_pid == initial_ppid && unsafe { libc::getppid() as u32 } == 1;
            #[cfg(not(unix))]
            let reparented = false;
            if dead || reparented {
                let _ = shutdown_tx.send(None);
                break;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dead_parent_pid_triggers_shutdown_quickly() {
        let (tx, mut rx) = watch::channel::<Option<bool>>(Some(false));
        spawn_parent_pid_watchdog(999_999, tx);
        let res = tokio::time::timeout(Duration::from_secs(3), rx.changed()).await;
        assert!(res.is_ok(), "watchdog must fire within 3s for non-existent PID");
        assert!(rx.borrow().is_none());
    }
}
