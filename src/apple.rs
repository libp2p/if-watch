use crate::{IfEvent, IpNet, Ipv4Net, Ipv6Net};
use core_foundation::array::CFArray;
use core_foundation::base::{kCFAllocatorDefault, Boolean, TCFType};
use core_foundation::runloop::{
    kCFRunLoopBeforeWaiting, kCFRunLoopCommonModes, kCFRunLoopEntry, CFRunLoop, CFRunLoopActivity,
    CFRunLoopObserver, CFRunLoopObserverContext, CFRunLoopObserverCreate,
    CFRunLoopObserverInvalidate, CFRunLoopObserverRef, CFRunLoopWakeUp,
};
use core_foundation::string::CFString;
use fnv::FnvHashSet;
use futures::channel::mpsc;
use futures::stream::{FusedStream, Stream};
use if_addrs::IfAddr;
use std::collections::VecDeque;
use std::io::{Error, Result};
use std::os::raw::c_void;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use system_configuration::dynamic_store::{
    SCDynamicStore, SCDynamicStoreBuilder, SCDynamicStoreCallBackContext,
};

#[cfg(feature = "tokio")]
pub mod tokio {
    //! An interface watcher.
    //! **On Apple Platforms there is no difference between `tokio` and `smol` features,**
    //! **this was done to maintain the api compatible with other platforms**.

    /// Watches for interface changes.
    pub type IfWatcher = super::IfWatcher;
}

#[cfg(feature = "smol")]
pub mod smol {
    //! An interface watcher.
    //! **On Apple platforms there is no difference between `tokio` and `smol` features,**
    //! **this was done to maintain the api compatible with other platforms**.

    /// Watches for interface changes.
    pub type IfWatcher = super::IfWatcher;
}

#[derive(Debug, Default)]
struct StopState {
    stopped: AtomicBool,
    run_loop: Mutex<Option<CFRunLoop>>,
}

#[derive(Debug)]
pub struct IfWatcher {
    addrs: FnvHashSet<IpNet>,
    queue: VecDeque<IfEvent>,
    rx: mpsc::Receiver<()>,
    stop: Arc<StopState>,
}

impl IfWatcher {
    pub fn new() -> Result<Self> {
        let (tx, rx) = mpsc::channel(1);
        let stop = Arc::new(StopState::default());
        let bg_stop = Arc::clone(&stop);
        std::thread::spawn(move || background_task(tx, bg_stop));
        let mut watcher = Self {
            addrs: Default::default(),
            queue: Default::default(),
            rx,
            stop,
        };
        watcher.resync()?;
        Ok(watcher)
    }

    fn resync(&mut self) -> Result<()> {
        let addrs = if_addrs::get_if_addrs()?;
        for old_addr in self.addrs.clone() {
            if addrs
                .iter()
                .find(|addr| addr.ip() == old_addr.addr())
                .is_none()
            {
                self.addrs.remove(&old_addr);
                self.queue.push_back(IfEvent::Down(old_addr));
            }
        }
        for new_addr in addrs {
            let ipnet = ifaddr_to_ipnet(new_addr.addr);
            if self.addrs.insert(ipnet) {
                self.queue.push_back(IfEvent::Up(ipnet));
            }
        }
        Ok(())
    }

    /// Iterate over current networks.
    pub fn iter(&self) -> impl Iterator<Item = &IpNet> {
        self.addrs.iter()
    }

    /// Poll for an address change event.
    pub fn poll_if_event(&mut self, cx: &mut Context) -> Poll<Result<IfEvent>> {
        loop {
            if let Some(event) = self.queue.pop_front() {
                return Poll::Ready(Ok(event));
            }
            match Pin::new(&mut self.rx).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(Error::other("Background task stopped")))
                }
                Poll::Ready(_) => {}
            }
            if let Err(error) = self.resync() {
                return Poll::Ready(Err(error));
            }
        }
    }
}

impl Stream for IfWatcher {
    type Item = Result<IfEvent>;
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::into_inner(self).poll_if_event(cx).map(Some)
    }
}

impl Drop for IfWatcher {
    fn drop(&mut self) {
        self.stop.stopped.store(true, Ordering::SeqCst);
        let run_loop = self
            .stop
            .run_loop
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .take();
        if let Some(run_loop) = run_loop {
            run_loop.stop();
            // SAFETY: `run_loop` holds a retained `CFRunLoopRef` valid for this call.
            unsafe {
                CFRunLoopWakeUp(run_loop.as_concrete_TypeRef());
            }
        }
    }
}

impl FusedStream for IfWatcher {
    fn is_terminated(&self) -> bool {
        false
    }
}

fn ifaddr_to_ipnet(addr: IfAddr) -> IpNet {
    match addr {
        IfAddr::V4(ip) => {
            let prefix_len = (!u32::from_be_bytes(ip.netmask.octets())).leading_zeros();
            IpNet::V4(
                Ipv4Net::new(ip.ip, prefix_len as u8).expect("if_addrs returned a valid prefix"),
            )
        }
        IfAddr::V6(ip) => {
            let prefix_len = (!u128::from_be_bytes(ip.netmask.octets())).leading_zeros();
            IpNet::V6(
                Ipv6Net::new(ip.ip, prefix_len as u8).expect("if_addrs returned a valid prefix"),
            )
        }
    }
}

fn callback(_store: SCDynamicStore, _changed_keys: CFArray<CFString>, info: &mut mpsc::Sender<()>) {
    match info.try_send(()) {
        Err(err) if err.is_disconnected() => CFRunLoop::get_current().stop(),
        _ => {}
    }
}

extern "C" fn stop_observer(
    _observer: CFRunLoopObserverRef,
    _activity: CFRunLoopActivity,
    info: *mut c_void,
) {
    // SAFETY: `info` points to `StopState` owned by the `Arc<StopState>` kept
    // alive on `background_task`'s stack until after `CFRunLoop::run_current()`
    // returns and the observer is removed and invalidated.
    let state = unsafe { &*info.cast::<StopState>() };
    if state.stopped.load(Ordering::SeqCst) {
        CFRunLoop::get_current().stop();
    }
}

fn background_task(tx: mpsc::Sender<()>, stop: Arc<StopState>) {
    let Some(store) = SCDynamicStoreBuilder::new("global-network-watcher")
        .callback_context(SCDynamicStoreCallBackContext {
            callout: callback,
            info: tx,
        })
        .build()
    else {
        log::error!("Failed to create SCDynamicStore");
        return;
    };
    store.set_notification_keys(
        &CFArray::<CFString>::from_CFTypes(&[]),
        &CFArray::from_CFTypes(&[CFString::new("State:/Network/Interface/.*/IPv.")]),
    );
    let Some(source) = store.create_run_loop_source() else {
        log::error!("Failed to create run loop source");
        return;
    };
    let run_loop = CFRunLoop::get_current();
    run_loop.add_source(&source, unsafe { kCFRunLoopCommonModes });

    // Observe run loop entry and before-waiting so a `Drop` that races between
    // publishing `run_loop` and entering `CFRunLoop::run_current()` still stops
    // the loop immediately (`CFRunLoopRun` clears any prior stop flag on entry).
    let mut observer_ctx = CFRunLoopObserverContext {
        version: 0,
        info: Arc::as_ptr(&stop).cast_mut().cast(),
        retain: None,
        release: None,
        copyDescription: None,
    };
    let observer = unsafe {
        let raw = CFRunLoopObserverCreate(
            kCFAllocatorDefault,
            kCFRunLoopEntry | kCFRunLoopBeforeWaiting,
            true as Boolean,
            0,
            stop_observer,
            &mut observer_ctx,
        );
        if raw.is_null() {
            run_loop.remove_source(&source, kCFRunLoopCommonModes);
            log::error!("Failed to create run loop observer");
            return;
        }
        CFRunLoopObserver::wrap_under_create_rule(raw)
    };
    run_loop.add_observer(&observer, unsafe { kCFRunLoopCommonModes });

    {
        let mut slot = stop.run_loop.lock().unwrap_or_else(|err| err.into_inner());
        if stop.stopped.load(Ordering::SeqCst) {
            drop(slot);
            run_loop.remove_observer(&observer, unsafe { kCFRunLoopCommonModes });
            unsafe {
                CFRunLoopObserverInvalidate(observer.as_concrete_TypeRef());
            }
            run_loop.remove_source(&source, unsafe { kCFRunLoopCommonModes });
            return;
        }
        *slot = Some(run_loop.clone());
    }

    CFRunLoop::run_current();

    {
        let mut slot = stop.run_loop.lock().unwrap_or_else(|err| err.into_inner());
        *slot = None;
    }
    run_loop.remove_observer(&observer, unsafe { kCFRunLoopCommonModes });
    unsafe {
        CFRunLoopObserverInvalidate(observer.as_concrete_TypeRef());
    }
    run_loop.remove_source(&source, unsafe { kCFRunLoopCommonModes });
}

#[cfg(test)]
mod tests {
    use super::IfWatcher;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    fn wait_for_exit(weak: &std::sync::Weak<super::StopState>) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while weak.strong_count() > 0 {
            assert!(
                Instant::now() < deadline,
                "background_task thread did not exit after IfWatcher was dropped"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn drop_stops_background_thread_immediately_and_after_idle() {
        for _ in 0..20 {
            let watcher = IfWatcher::new().expect("create IfWatcher");
            let weak = Arc::downgrade(&watcher.stop);
            drop(watcher);
            wait_for_exit(&weak);
        }

        let watcher = IfWatcher::new().expect("create IfWatcher");
        let weak = Arc::downgrade(&watcher.stop);
        std::thread::sleep(Duration::from_millis(50));
        drop(watcher);
        wait_for_exit(&weak);
    }
}
