//! 再起動試験専用。実際に転送するフレームと判定の対応を記録する。

use super::{Volume, VmExit, FLUSH, FRAME_SIZE, READ, WRITE};
use crate::serial;
use sha2::{Digest, Sha256};

impl Volume {
    // 初回の通信を再送する。現在の発行番号は保留中の操作との照合用に残す。
    pub(super) fn replay_frame(&self, mut frame: [u8; FRAME_SIZE]) -> [u8; FRAME_SIZE] {
        let (kind, request) = if self.checking_report {
            ("complete", self.channel.confirming())
        } else {
            ("submit", self.channel.checking())
        };
        let Some(request) = request else { return frame };
        if self.observed & request.operation != 0 {
            return frame;
        }

        let epoch = self.decisions.boot_epoch();
        let exchange = u64::from_le_bytes(frame[48..].try_into().unwrap());
        let prior = prior_frame(kind, request.operation);
        if let Some((old, _)) = prior {
            serial::print(format_args!(
                "[mBoot] Data pending exchange={} serial={}\n", exchange, request.serial
            ));
            frame = old;
        }
        let sent = u64::from_le_bytes(frame[48..].try_into().unwrap());
        let serial = u64::from_le_bytes(frame[16..24].try_into().unwrap());
        serial::print(format_args!(
            "[mBoot] Data {} {}:{} operation={} lba={} sectors={} serial={} {:x}\n",
            kind, epoch, sent, request.operation, request.lba, request.sectors,
            serial, Sha256::digest(frame)
        ));
        if option_env!("MBOOT_PRIOR_DATA_DECISION").is_none() {
            serial::print(format_args!("[mBoot] Data bytes {} {} {:02x?}\n", kind, request.operation, frame));
        }
        if let Some((_, saved)) = prior {
            serial::print(format_args!("[mBoot] replaying Data frame {}\n", saved));
        }
        frame
    }

    // 同じ発行番号と成功値を持つ前回の完了報告を、IPM への転送前に再提示する。
    pub(super) fn replay_report(&self, mut exit: VmExit) -> VmExit {
        let Some(request) = self.channel.in_flight() else { return exit };
        if self.observed & request.operation != 0 || exit.arg0 != request.serial
            || exit.arg1 != 1 || exit.arg2 != self.decisions.boot_epoch()
        {
            return exit;
        }

        serial::print(format_args!(
            "[mBoot] Data report {}:{} operation={} lba={} sectors={} success=1\n",
            exit.arg2, request.serial, request.operation, request.lba, request.sectors
        ));
        let Some(saved) = option_env!("MBOOT_PRIOR_DATA_DECISION") else { return exit };
        let Some((identity, operation)) = saved.split_once(":report-") else { return exit };
        if operation.parse::<u32>().ok() != Some(request.operation) {
            return exit;
        }

        let (epoch, serial) = identity.split_once(':').expect("missing Data report");
        exit.arg0 = serial.parse().expect("invalid Data report serial");
        exit.arg2 = epoch.parse().expect("invalid Data report epoch");
        serial::print(format_args!("[mBoot] replaying Data report {}\n", saved));
        exit
    }

    // 読み取りは本文を返す直前、書き込みと同期は機器に渡す直前の承認を検査する。
    pub(super) fn replay_decision(&self, mut exit: VmExit) -> VmExit {
        if exit.arg0 != 1 || !self.decisions.matches(exit.arg1, exit.arg2) {
            return exit;
        }
        let candidate = if self.checking_report {
            self.channel.confirming().filter(|r| r.operation == READ && r.serial == 1)
        } else {
            self.channel.checking().filter(|r| matches!(r.operation, WRITE | FLUSH))
        };
        let Some(request) = candidate else { return exit };
        if self.observed & request.operation != 0 {
            return exit;
        }

        serial::print(format_args!(
            "[mBoot] Data approval {}:{} operation={} lba={} sectors={}\n",
            exit.arg1, exit.arg2, request.operation, request.lba, request.sectors
        ));
        let Some(saved) = option_env!("MBOOT_PRIOR_DATA_DECISION") else { return exit };
        let (identity, operation) = saved.rsplit_once(':').expect("missing Data operation");
        if operation.parse::<u32>().ok() != Some(request.operation) {
            return exit;
        }

        let (epoch, sequence) = identity.split_once(':').expect("missing Data decision");
        exit.arg1 = epoch.parse().expect("invalid Data epoch");
        exit.arg2 = sequence.parse().expect("invalid Data exchange");
        serial::print(format_args!("[mBoot] replaying Data approval {}\n", saved));
        exit
    }
}

fn prior_frame(kind: &str, operation: u32) -> Option<([u8; FRAME_SIZE], &'static str)> {
    let saved = option_env!("MBOOT_PRIOR_DATA_DECISION")?;
    let (_, stage) = saved.rsplit_once(':')?;
    let (target, op) = stage.split_once('-')?;
    if kind != target || operation != op.parse::<u32>().ok()? {
        return None;
    }

    let encoded = option_env!("MBOOT_PRIOR_DATA_FRAME")?;
    let mut frame = [0; FRAME_SIZE];
    for (byte, pair) in frame.iter_mut().zip(encoded.as_bytes().chunks_exact(2)) {
        *byte = u8::from_str_radix(core::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some((frame, saved))
}
