use crate::{audit, files, notices, security, support::*, vault};
use std::{
    cell::RefCell,
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
};
#[derive(Default)]
struct State {
    cancel: AtomicBool,
    stage: Mutex<(u16, String)>,
}
thread_local! {static ACTIVE:RefCell<Option<Arc<State>>>=const{RefCell::new(None)};}
pub fn check() -> R {
    if crate::desktop::active() {
        let mut pipe = libc::pollfd {
            fd: libc::STDOUT_FILENO,
            events: 0,
            revents: 0,
        };
        if unsafe { libc::poll(&mut pipe, 1, 0) } > 0
            && pipe.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
        {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "Session fermée"));
        }
    }
    if ACTIVE.with(|a| {
        a.borrow()
            .as_ref()
            .is_some_and(|s| s.cancel.load(Ordering::Relaxed))
    }) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "Opération annulée",
        ));
    }
    Ok(())
}
pub fn progress(done: usize, total: usize, label: &str) -> R {
    check()?;
    if crate::desktop::active() {
        crate::desktop::live(&format!("{done} / {total} · {}", crate::term::safe(label)));
    }
    ACTIVE.with(|a| {
        if let Some(s) = a.borrow().as_ref() {
            *s.stage.lock().unwrap() = (
                (done * 100 / total.max(1)).min(100) as u16,
                label.to_owned(),
            );
        }
    });
    Ok(())
}
pub fn wait_time(remaining: std::time::Duration) -> std::time::Duration {
    ACTIVE.with(|a| {
        if crate::desktop::active() || a.borrow().is_some() {
            remaining.min(std::time::Duration::from_millis(150))
        } else {
            remaining
        }
    })
}
pub struct Job {
    shared: Arc<State>,
    handle: Option<thread::JoinHandle<R<String>>>,
}
impl Job {
    pub fn start(key: &str) -> R<Self> {
        let task: fn() -> R<String> = match key {
            "1" => || {
                notices::track(
                    "Analyse du Mac",
                    security::scan(false).map(|v| security::summary(&v)),
                )
            },
            "3" => || audit::interactive("snapshot", files::snapshot),
            "v" => || audit::interactive("restore-test", vault::restore_test),
            _ => return Err(err("Action indisponible")),
        };
        let shared = Arc::new(State::default());
        let state = shared.clone();
        let handle = thread::Builder::new()
            .name("eclipse-worker".into())
            .spawn(move || {
                ACTIVE.with(|a| a.replace(Some(state)));
                task()
            })?;
        Ok(Self {
            shared,
            handle: Some(handle),
        })
    }
    pub fn cancel(&self) {
        self.shared.cancel.store(true, Ordering::Relaxed);
    }
    pub fn stage(&self) -> (u16, String) {
        let (n, s) = self.shared.stage.lock().unwrap().clone();
        (
            n,
            if self.shared.cancel.load(Ordering::Relaxed) {
                "Annulation demandée".into()
            } else {
                s
            },
        )
    }
    pub fn finished(&self) -> bool {
        self.handle.as_ref().is_none_or(|h| h.is_finished())
    }
    pub fn finish(mut self) -> R<String> {
        self.handle
            .take()
            .unwrap()
            .join()
            .map_err(|_| err("Travail interrompu"))?
    }
}
impl Drop for Job {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            self.cancel();
            let _ = h.join();
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cancellation_is_local() {
        let state = Arc::new(State::default());
        let worker = state.clone();
        state.cancel.store(true, Ordering::Relaxed);
        let result = thread::spawn(move || {
            ACTIVE.with(|a| a.replace(Some(worker)));
            progress(1, 2, "test")
        })
        .join()
        .unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        check().unwrap();
    }
}
