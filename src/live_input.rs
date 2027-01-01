//! Polled legacy console for firmware-declared i8042 systems.
//! No guest-selected ports, commands, DMA or input history.
use core::arch::asm;

fn read(port: u16) -> u8 {
    let b;
    unsafe { asm!("in al, dx", in("dx") port, out("al") b, options(nomem, nostack)) };
    b
}

fn write(port: u16, value: u8) -> Option<()> {
    for _ in 0..100_000 {
        if read(0x64) & 2 == 0 {
            unsafe { asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack)) };
            return Some(());
        }
        core::hint::spin_loop();
    }
    None
}

fn response(aux: bool) -> Option<u8> {
    for _ in 0..100_000 {
        let status = read(0x64);
        if status & 1 != 0 {
            let byte = read(0x60);
            if status & 0xc0 == 0 && (status & 32 != 0) == aux { return Some(byte); }
        }
        core::hint::spin_loop();
    }
    None
}

fn enable() -> Option<()> {
    if read(0x64) == 255 { return None; }
    for _ in 0..32 {
        if read(0x64) & 1 == 0 { break; }
        read(0x60);
    }
    write(0x64, 0x20)?;
    let config = response(false)?;
    write(0x64, 0x60)?;
    write(0x60, (config & !0x33) | 0x40)?;
    write(0x60, 0xf4)?;
    let keyboard = response(false) == Some(0xfa);
    let mut mouse = true;
    for cmd in [0xf6, 0xf4] {
        if write(0x64, 0xd4).and_then(|_| write(0x60, cmd)).and_then(|_| response(true)) != Some(0xfa) {
            mouse = false;
            break;
        }
    }
    (keyboard || mouse).then_some(())
}

#[derive(Default)]
pub struct Controller {
    started: Option<bool>,
    extended: bool,
    bytes: [u8; 3],
    used: usize,
}

impl Controller {
    pub fn poll(&mut self) -> u64 {
        if !*self.started.get_or_insert_with(|| {
            let ready = enable().is_some();
            super::serial::print(format_args!("[mBoot] i8042 polling ready={}\n", ready));
            ready
        }) { return u64::MAX; }
        for _ in 0..16 {
            let status = read(0x64);
            if status & 1 == 0 { break; }
            let byte = read(0x60);
            if status & 0xc0 != 0 {
                self.used = 0;
                self.extended = false;
                return u64::MAX;
            }
            if status & 32 != 0 {
                if self.used == 0 && byte & 8 == 0 { continue; }
                self.bytes[self.used] = byte;
                self.used += 1;
                if self.used != 3 { continue; }
                self.used = 0;
                let [flags, x, y] = self.bytes;
                if flags & 0xc0 != 0 { continue; }
                return 1 | u64::from(flags) << 8 | u64::from(x) << 16 | u64::from(y) << 24;
            }
            if byte == 0xe0 { self.extended = true; continue; }
            let extended = core::mem::take(&mut self.extended);
            return 2 | u64::from(byte) << 8 | u64::from(extended) << 16;
        }
        0
    }
}

