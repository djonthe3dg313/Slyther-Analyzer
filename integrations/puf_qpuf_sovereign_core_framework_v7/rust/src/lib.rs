#![no_std]

use core::ptr::write_volatile;
use core::sync::atomic::{compiler_fence, Ordering};

pub const REID_MAGIC_TAG: u32 = 0x5245_4944;
pub const QPUF_ASCII_TAG: u32 = 0x5150_5546;
pub const SCAN_COMPLETE_FLAG: u32 = 0x0000_0001;

#[derive(Copy, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum SealingStatus {
    IntactHologram = 0,
    DirectSiliconPassivation = 1,
    HermeticAuSnBraze = 2,
    UnsealedNovelty = 3,
    Breached = 4,
}

#[derive(Copy, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum AnnealingStatus {
    Nominal = 0,
    ImproperPlanchetAnnealError = 1,
    ThermalRekeyTriggered400C = 2,
    QuantumIsingRelaxed = 3,
}

#[derive(Copy, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum CryptoClassification {
    CryptoKeyAndQpufVerified = 0,
    PhysicalPcbGeometryScanned = 1,
    AnnealRekeyStateScanned = 2,
    SealBreachForensicScanned = 3,
    PufDriftScanned = 4,
}

#[repr(C, align(64))]
pub struct QpufNonBlockingEnclave {
    pub scan_flags: u32,
    pub masked_header_tag: u32,
    pub volatile_signing_key: [u32; 8],
}

impl QpufNonBlockingEnclave {
    pub const fn new(masked_header_tag: u32) -> Self {
        Self {
            scan_flags: SCAN_COMPLETE_FLAG,
            masked_header_tag,
            volatile_signing_key: [0u32; 8],
        }
    }

    #[inline(always)]
    pub fn scrub_signing_key(&mut self) {
        let ptr = self.volatile_signing_key.as_mut_ptr();
        for i in 0..8 {
            unsafe {
                write_volatile(ptr.add(i), 0xFFFF_FFFFu32);
                write_volatile(ptr.add(i), 0x0000_0000u32);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }

    #[inline(always)]
    pub fn verify_puf_256_ct(hw_entropy: &[u32; 8], token: &[u32; 8]) -> bool {
        let mut diff: u32 = 0;
        let mut i = 0;
        while i < 8 {
            diff |= hw_entropy[i] ^ token[i];
            i += 1;
        }
        diff == 0
    }

    /// Never blocks physical scanning; classifies crypto state and manages volatile signing key hygiene.
    pub fn classify_after_scan(
        &mut self,
        sealing: SealingStatus,
        annealing: AnnealingStatus,
        has_verified_base58_or_2d: bool,
        hw_entropy: &[u32; 8],
        token: &[u32; 8],
    ) -> CryptoClassification {
        self.scan_flags = SCAN_COMPLETE_FLAG;

        if sealing == SealingStatus::Breached {
            self.scrub_signing_key();
            return CryptoClassification::SealBreachForensicScanned;
        }
        if annealing == AnnealingStatus::ThermalRekeyTriggered400C {
            self.scrub_signing_key();
            return CryptoClassification::AnnealRekeyStateScanned;
        }
        let unmasked = self.masked_header_tag ^ QPUF_ASCII_TAG ^ hw_entropy[0];
        if !Self::verify_puf_256_ct(hw_entropy, token) || unmasked != REID_MAGIC_TAG {
            self.scrub_signing_key();
            return CryptoClassification::PufDriftScanned;
        }
        if !has_verified_base58_or_2d {
            return CryptoClassification::PhysicalPcbGeometryScanned;
        }
        self.volatile_signing_key = *hw_entropy;
        CryptoClassification::CryptoKeyAndQpufVerified
    }
}
