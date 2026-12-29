#![no_std]

pub const SOVEREIGN_TAG: u32 = 0x52454944;
pub const QPUF_MASK: u32     = 0x51505546;

#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq)]
pub enum IpcMode {
    ZeroShmPureUserspace = 1,
    IsolatedBridgeMode   = 2,
}

#[repr(C, align(64))]
pub struct SovereignFrame {
    pub root_tag: u32,
    pub step_idx: u32,
    pub ipc_mode: IpcMode,
    pub _pad: [u8; 3],
    pub lane_state: [u8; 52],
}

pub fn scrub_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0u8); }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
