use core::str;

use super::WireError;

const MAX_DEPTH: usize = 32;

type Result<T> = core::result::Result<T, WireError>;

pub(super) struct Decoder<'a> {
    remaining: &'a [u8],
}

impl<'a> Decoder<'a> {
    pub(super) const fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    pub(super) fn remaining_len(&self) -> usize {
        self.remaining.len()
    }

    pub(super) fn finish(self) -> Result<()> {
        if self.remaining.is_empty() {
            Ok(())
        } else {
            Err(WireError::Malformed)
        }
    }

    pub(super) fn null(&mut self) -> bool {
        if let Some(rest) = self.remaining.strip_prefix(&[0xf6]) {
            self.remaining = rest;
            true
        } else {
            false
        }
    }

    pub(super) fn array(&mut self) -> Result<u64> {
        let length = self.argument_of(4)?;
        if length > self.remaining.len() as u64 {
            return Err(WireError::Malformed);
        }
        Ok(length)
    }

    pub(super) fn fixed_array(&mut self, len: u64) -> Result<()> {
        if self.array()? == len {
            Ok(())
        } else {
            Err(WireError::Malformed)
        }
    }

    pub(super) fn uint(&mut self) -> Result<u64> {
        self.argument_of(0)
    }

    pub(super) fn bytes(&mut self) -> Result<&'a [u8]> {
        let len = self.argument_of(2)?;
        self.take_len(len)
    }

    pub(super) fn text(&mut self) -> Result<&'a str> {
        let len = self.argument_of(3)?;
        str::from_utf8(self.take_len(len)?).map_err(|_| WireError::Malformed)
    }

    pub(super) fn value(&mut self) -> Result<&'a [u8]> {
        let start = self.remaining;
        self.skip(1)?;
        Ok(&start[..start.len() - self.remaining.len()])
    }

    fn skip(&mut self, depth: usize) -> Result<()> {
        let initial = self.take(1)?[0];
        let major = initial >> 5;
        let info = initial & 31;
        if major == 7 {
            return match info {
                20..=22 => Ok(()),
                _ => Err(WireError::Malformed),
            };
        }
        let argument = self.argument(info)?;
        match major {
            0 => Ok(()),
            1 if argument <= i64::MAX as u64 => Ok(()),
            2 => self.take_len(argument).map(|_| ()),
            3 => str::from_utf8(self.take_len(argument)?)
                .map(|_| ())
                .map_err(|_| WireError::Malformed),
            4 => {
                if depth == MAX_DEPTH || argument > self.remaining.len() as u64 {
                    return Err(WireError::Malformed);
                }
                for _ in 0..argument {
                    self.skip(depth + 1)?;
                }
                Ok(())
            }
            _ => Err(WireError::Malformed),
        }
    }

    fn argument_of(&mut self, major: u8) -> Result<u64> {
        let initial = self.take(1)?[0];
        if initial >> 5 != major {
            return Err(WireError::Malformed);
        }
        self.argument(initial & 31)
    }

    fn argument(&mut self, info: u8) -> Result<u64> {
        let (size, minimum) = match info {
            0..=23 => return Ok(u64::from(info)),
            24 => (1, 24),
            25 => (2, 1 << 8),
            26 => (4, 1 << 16),
            27 => (8, 1 << 32),
            _ => return Err(WireError::Malformed),
        };
        let value = self
            .take(size)?
            .iter()
            .fold(0, |value, byte| (value << 8) | u64::from(*byte));
        if value < minimum {
            return Err(WireError::Malformed);
        }
        Ok(value)
    }

    fn take_len(&mut self, len: u64) -> Result<&'a [u8]> {
        self.take(usize::try_from(len).map_err(|_| WireError::Malformed)?)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (head, tail) = self
            .remaining
            .split_at_checked(len)
            .ok_or(WireError::Malformed)?;
        self.remaining = tail;
        Ok(head)
    }
}
