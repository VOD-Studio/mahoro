#![allow(unsafe_code)]

use std::collections::HashMap;
use std::ffi::c_void;
use std::io;
use std::ptr;
use std::sync::{LazyLock, Mutex};

use tokio::sync::mpsc::UnboundedSender;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Power::{
    DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, HPOWERNOTIFY, PowerRegisterSuspendResumeNotification,
    PowerUnregisterSuspendResumeNotification,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DEVICE_NOTIFY_CALLBACK, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, PBT_APMSUSPEND,
};

use super::PowerEvent;

struct Subscribers {
    next_id: usize,
    senders: HashMap<usize, UnboundedSender<PowerEvent>>,
}

static SUBSCRIBERS: LazyLock<Mutex<Subscribers>> = LazyLock::new(|| {
    Mutex::new(Subscribers {
        next_id: 1,
        senders: HashMap::new(),
    })
});

pub(super) struct Registration {
    id: usize,
    handle: HPOWERNOTIFY,
    parameters: Option<Box<DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS>>,
}

// SAFETY: The process-wide handle can be unregistered from any thread. The only
// pointer inside the boxed parameters is an opaque ID that is never dereferenced.
unsafe impl Send for Registration {}

impl Registration {
    pub(super) fn new(sender: UnboundedSender<PowerEvent>) -> io::Result<Self> {
        let id = {
            let mut subscribers = SUBSCRIBERS.lock().unwrap();
            let id = subscribers.next_id;
            subscribers.next_id = id
                .checked_add(1)
                .ok_or_else(|| io::Error::other("power notification IDs exhausted"))?;
            subscribers.senders.insert(id, sender);
            id
        };
        let mut parameters = Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
            Callback: Some(deliver),
            Context: ptr::without_provenance_mut(id),
        });
        let mut handle = ptr::null_mut();
        // SAFETY: The parameters and output pointer have the required Win32 layout.
        // The boxed parameters remain alive through unregistration.
        let status = unsafe {
            PowerRegisterSuspendResumeNotification(
                DEVICE_NOTIFY_CALLBACK,
                ptr::from_mut(parameters.as_mut()).cast(),
                &mut handle,
            )
        };
        if status != ERROR_SUCCESS {
            SUBSCRIBERS.lock().unwrap().senders.remove(&id);
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(Self {
            id,
            handle: handle.addr() as HPOWERNOTIFY,
            parameters: Some(parameters),
        })
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        SUBSCRIBERS.lock().unwrap().senders.remove(&self.id);
        // SAFETY: The handle was returned by a successful registration and is owned here.
        if unsafe { PowerUnregisterSuspendResumeNotification(self.handle) } != ERROR_SUCCESS {
            // A failed cancellation may leave Win32 holding the subscription parameters.
            std::mem::forget(self.parameters.take());
        }
    }
}

unsafe extern "system" fn deliver(context: *const c_void, kind: u32, _: *const c_void) -> u32 {
    let event = match kind {
        PBT_APMSUSPEND => PowerEvent::Suspend,
        PBT_APMRESUMESUSPEND => PowerEvent::Resume,
        PBT_APMRESUMEAUTOMATIC => PowerEvent::ResumeAutomatic,
        _ => return ERROR_SUCCESS,
    };
    // Late callbacks see an ID with no subscription. Win32 never receives a Rust reference.
    if let Some(sender) = SUBSCRIBERS.lock().unwrap().senders.get(&context.addr()) {
        let _ = sender.send(event);
    }
    ERROR_SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_delivers_and_unregisters_notifications() {
        use tokio::sync::mpsc::error::TryRecvError;

        // Use the same callback and context passed to Win32 by the public
        // subscription. No machine-wide sleep or wake event is required.
        let mut first = super::super::subscribe().unwrap();
        let mut second = super::super::subscribe().unwrap();
        let parameters = first._registration.parameters.as_deref().unwrap();
        let callback = parameters.Callback.unwrap();
        let context = parameters.Context;
        assert_eq!(context.addr(), first._registration.id);
        assert_ne!(first._registration.id, second._registration.id);
        // SAFETY: Both callbacks treat the context as an opaque numeric ID.
        let notify = |context, kind| unsafe { callback(context, kind, ptr::null()) };
        assert_eq!(notify(context, u32::MAX), ERROR_SUCCESS);
        assert_eq!(first.receiver.try_recv(), Err(TryRecvError::Empty));
        for (kind, name) in [
            (PBT_APMSUSPEND, "SUSPEND"),
            (PBT_APMRESUMESUSPEND, "RESUME"),
            (PBT_APMRESUMEAUTOMATIC, "RESUMEAUTOMATIC"),
        ] {
            assert_eq!(notify(context, kind), ERROR_SUCCESS);
            assert_eq!(first.receiver.try_recv().unwrap().to_string(), name);
            assert_eq!(second.receiver.try_recv(), Err(TryRecvError::Empty));
        }
        drop(first._registration);
        assert_eq!(notify(context, PBT_APMSUSPEND), ERROR_SUCCESS);
        assert_eq!(first.receiver.try_recv(), Err(TryRecvError::Disconnected));
        assert_eq!(second.receiver.try_recv(), Err(TryRecvError::Empty));
        let other = second._registration.parameters.as_deref().unwrap();
        assert_eq!(notify(other.Context, PBT_APMRESUMESUSPEND), ERROR_SUCCESS);
        assert_eq!(second.receiver.try_recv().unwrap(), PowerEvent::Resume);
    }
}
