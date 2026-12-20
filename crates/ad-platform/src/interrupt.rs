//! Ctrl+C and the other polite requests to end, so that work in progress can stop
//! where it is safe and release its lock files.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::flag;

/// Whether the user asked the program to end. The default never hears a signal.
#[derive(Clone, Debug, Default)]
pub struct Interrupt {
    asked: Arc<AtomicBool>,
    /// Nothing needs to be finished, so a signal ends the process at once.
    at_once: Arc<AtomicBool>,
}

/// While this exists, a signal only sets the flag.
#[derive(Debug)]
#[must_use]
pub struct Hold(Arc<AtomicBool>);

impl Drop for Hold {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl Interrupt {
    /// Handles Ctrl+C, `SIGTERM` and a closed terminal from now on. Until
    /// [`Interrupt::hold`] they still end the process at once, also while it waits
    /// for an answer. Call this once, early in `main`.
    pub fn listen() -> io::Result<Self> {
        let own = Self::default();
        own.at_once.store(true, Ordering::SeqCst);
        for signal in signals() {
            let status = 128 + signal;
            flag::register_conditional_shutdown(signal, status, Arc::clone(&own.at_once))?;
            flag::register(signal, Arc::clone(&own.asked))?;
        }
        Ok(own)
    }

    /// For work that must not be cut off. It has to watch [`Interrupt::flag`].
    pub fn hold(&self) -> Hold {
        self.at_once.store(false, Ordering::SeqCst);
        Hold(Arc::clone(&self.at_once))
    }

    /// [`Interrupt::hold`] for work that may be cut off if it does not stop by
    /// itself: the second signal ends the process.
    pub fn hold_once(&self) -> io::Result<Hold> {
        let hold = self.hold();
        for signal in signals() {
            flag::register(signal, Arc::clone(&self.at_once))?;
        }
        Ok(hold)
    }

    /// Set by the first signal, and never cleared.
    pub fn flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.asked)
    }

    pub fn asked(&self) -> bool {
        self.asked.load(Ordering::SeqCst)
    }
}

fn signals() -> Vec<i32> {
    #[cfg(unix)]
    // Without a terminal this may run under `nohup`, which asks to ignore it.
    if std::io::IsTerminal::is_terminal(&io::stdout()) {
        return vec![SIGINT, SIGTERM, signal_hook::consts::SIGHUP];
    }
    vec![SIGINT, SIGTERM]
}
