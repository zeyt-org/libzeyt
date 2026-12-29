// SPDX-License-Identifier: Apache-2.0
//! The quality of service (QoS) of a thread on Apple's systems, so that work handed to a thread of its own runs at the
//! class of whoever asked for it: a person's typing at `userInitiated`, a background sync at `background`. Two calls
//! of libSystem (`qos_class_self`, `pthread_set_qos_class_self_np`); the only unsafe code a crate that hands work to
//! threads needs, kept here so that those crates can forbid unsafe code. Elsewhere it does nothing.
#![deny(missing_docs)]

/// The class of a thread, as Apple's `qos_class_t`; [`Qos::NONE`] where there is none (or not on Apple's systems).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Qos(u32);

impl Qos {
    /// No class: a thread made without one, or a system without classes.
    pub const NONE: Qos = Qos(0x00);
    /// `QOS_CLASS_USER_INTERACTIVE`: the main thread, drawing.
    pub const USER_INTERACTIVE: Qos = Qos(0x21);
    /// `QOS_CLASS_USER_INITIATED`: what a person waits for.
    pub const USER_INITIATED: Qos = Qos(0x19);
    /// `QOS_CLASS_DEFAULT`.
    pub const DEFAULT: Qos = Qos(0x15);
    /// `QOS_CLASS_UTILITY`.
    pub const UTILITY: Qos = Qos(0x11);
    /// `QOS_CLASS_BACKGROUND`.
    pub const BACKGROUND: Qos = Qos(0x09);

    /// The class of the calling thread.
    pub fn current() -> Qos {
        imp::current()
    }

    /// Gives the calling thread this class; [`Qos::NONE`] leaves it as it is. Whether it took.
    pub fn set_current(self) -> bool {
        self == Qos::NONE || imp::set_current(self)
    }
}

#[cfg(target_vendor = "apple")]
mod imp {
    use super::Qos;

    unsafe extern "C" {
        fn qos_class_self() -> u32;
        fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32) -> i32;
    }

    pub(super) fn current() -> Qos {
        // SAFETY: no arguments; reads the calling thread's own class.
        Qos(unsafe { qos_class_self() })
    }

    pub(super) fn set_current(qos: Qos) -> bool {
        // SAFETY: sets the calling thread's own class; an unknown class is refused with an error, not undefined.
        unsafe { pthread_set_qos_class_self_np(qos.0, 0) == 0 }
    }
}

#[cfg(not(target_vendor = "apple"))]
mod imp {
    use super::Qos;

    pub(super) fn current() -> Qos {
        Qos::NONE
    }

    pub(super) fn set_current(_: Qos) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_class_goes_from_thread_to_thread() {
        let asked = std::thread::spawn(|| {
            assert!(Qos::BACKGROUND.set_current() || !cfg!(target_vendor = "apple"));
            Qos::current()
        })
        .join()
        .unwrap_or(Qos::NONE);
        let given = std::thread::spawn(move || {
            assert!(asked.set_current());
            Qos::current()
        })
        .join()
        .unwrap_or(Qos::NONE);
        assert_eq!(given, asked);
        if cfg!(target_vendor = "apple") {
            assert_eq!(given, Qos::BACKGROUND);
            let up = std::thread::spawn(|| Qos::USER_INITIATED.set_current() && Qos::current() == Qos::USER_INITIATED);
            assert!(up.join().unwrap_or(false));
        }
        assert!(Qos::NONE.set_current());
    }
}
