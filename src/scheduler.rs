#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum WaitState {
    #[default]
    Running,
    Interrupt,
    EventChannel,
    Mailbox { ports: u64, deliver: bool },
}

/// Select another runnable vCPU on a different physical owner, without changing
/// the primary scheduler's cursor. A collected peer exit must be handled before
/// starting another pair.
pub fn parallel_peer<T: PartialEq>(runnable: &[bool], owners: &[T], index: usize) -> Option<usize> {
    if runnable.len() != owners.len() || runnable.get(index) != Some(&true) {
        return None;
    }
    (1..runnable.len())
        .map(|offset| (index + offset) % runnable.len())
        .find(|&peer| runnable[peer] && owners[peer] != owners[index])
}

impl WaitState {
    /// Queue inspection and parking run on the same serialized exit path as send.
    /// A disconnected port is ready so the receiver can retire the endpoint.
    #[cfg(any(test, feature = "ea-protected"))]
    pub fn wait_for_mailbox(
        &mut self,
        ports: u64,
        deliver: bool,
        mut ready: impl FnMut(u32) -> bool,
    ) -> u64 {
        let mut remaining = ports;
        let mut available = 0;
        while remaining != 0 {
            let port = remaining.trailing_zeros();
            remaining &= remaining - 1;
            if ready(port) {
                available |= 1 << port;
            }
        }
        *self = if available == 0 {
            Self::Mailbox { ports, deliver }
        } else {
            Self::Running
        };
        available
    }

    #[cfg(any(test, feature = "ea-protected"))]
    pub fn wake_for_mailbox(&mut self, ports: u64) -> u64 {
        let Self::Mailbox { ports: watched, .. } = *self else {
            return 0;
        };
        let ready = watched & ports;
        if ready != 0 {
            *self = Self::Running;
        }
        ready
    }

    /// Device IRQs remain queued while an EventWait awaits a port result.
    pub fn wake_for_interrupt(&mut self) -> bool {
        if matches!(self, Self::EventChannel | Self::Mailbox { .. }) {
            return false;
        }
        *self = Self::Running;
        true
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CooperativeScheduler {
    cursor: usize,
    resume: Option<usize>,
    slice_start: u64,
}

impl CooperativeScheduler {
    pub const fn new() -> Self {
        Self {
            cursor: 0,
            resume: None,
            slice_start: 0,
        }
    }

    pub fn resume_after_emulation(&mut self, index: usize) {
        self.resume = Some(index);
    }

    /// Emulation continues the current slice; it never renews its time budget.
    pub fn next_in_slice(&mut self, runnable: &[bool], now: u64, budget: u64) -> Option<usize> {
        if let Some(index) = self.resume.take() {
            if runnable.get(index) == Some(&true) && now.wrapping_sub(self.slice_start) < budget {
                return Some(index);
            }
        }
        self.slice_start = now;
        self.next(runnable)
    }

    pub fn next(&mut self, runnable: &[bool]) -> Option<usize> {
        if runnable.is_empty() {
            return None;
        }
        for offset in 0..runnable.len() {
            let index = (self.cursor + offset) % runnable.len();
            if runnable[index] {
                self.cursor = (index + 1) % runnable.len();
                return Some(index);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_selection_requires_distinct_runnable_owners() {
        assert_eq!(parallel_peer(&[true, true], &[0, 1], 0), Some(1));
        assert_eq!(parallel_peer(&[true, true], &[0, 0], 0), None);
        assert_eq!(parallel_peer(&[true, false], &[0, 1], 0), None);
        assert_eq!(parallel_peer(&[true, true, true], &[0, 0, 1], 0), Some(2));
        assert_eq!(parallel_peer(&[true, true, true], &[0, 1, 2], 2), Some(0));
        assert_eq!(parallel_peer(&[true], &[0], 0), None);
        assert_eq!(parallel_peer(&[], &[] as &[u32], 0), None);
        assert_eq!(parallel_peer(&[true], &[] as &[u32], 0), None);
    }

    #[test]
    fn emulation_preserves_but_does_not_extend_slice() {
        let mut scheduler = CooperativeScheduler::new();
        let runnable = [true, true];
        assert_eq!(scheduler.next_in_slice(&runnable, 100, 10), Some(0));
        scheduler.resume_after_emulation(0);
        assert_eq!(scheduler.next_in_slice(&runnable, 109, 10), Some(0));
        scheduler.resume_after_emulation(0);
        assert_eq!(scheduler.next_in_slice(&runnable, 110, 10), Some(1));
        assert_eq!(scheduler.next_in_slice(&runnable, 111, 10), Some(0));
        scheduler.resume_after_emulation(0);
        assert_eq!(scheduler.next_in_slice(&[false, true], 112, 10), Some(1));
    }

    #[test]
    fn unknown_clock_disables_slice_continuation() {
        let mut scheduler = CooperativeScheduler::new();
        assert_eq!(scheduler.next_in_slice(&[true, true], 0, 0), Some(0));
        scheduler.resume_after_emulation(0);
        assert_eq!(scheduler.next_in_slice(&[true, true], 0, 0), Some(1));
    }

    #[test]
    fn repeated_nonblocking_returns_cannot_starve_peer() {
        let mut scheduler = CooperativeScheduler::new();
        let runnable = [true, true];
        assert_eq!(scheduler.next_in_slice(&runnable, 0, 10), Some(0));
        for now in 1..10 {
            scheduler.resume_after_emulation(0);
            assert_eq!(scheduler.next_in_slice(&runnable, now, 10), Some(0));
        }
        scheduler.resume_after_emulation(0);
        assert_eq!(scheduler.next_in_slice(&runnable, 10, 10), Some(1));
        // An explicit yield does not request slice continuation.
        assert_eq!(scheduler.next_in_slice(&runnable, 11, 10), Some(0));
    }

    #[test]
    fn mailbox_wait_observes_queued_messages_and_disconnected_peers() {
        let mut state = WaitState::Running;
        let ports = (1 << 11) | (1 << 12) | (1 << 15);
        let ready = state.wait_for_mailbox(ports, false, |port| port == 11 || port == 15);
        assert_eq!(ready, (1 << 11) | (1 << 15));
        assert_eq!(state, WaitState::Running);
    }

    #[test]
    fn disconnected_peer_releases_a_parked_receiver() {
        use crate::domain::DomainId;
        use crate::event::EventChannelTable;

        let mut channels = EventChannelTable::new();
        let ipm = DomainId::new(4);
        let peer = DomainId::new(1);
        channels.connect(ipm, 11, peer, 11).unwrap();
        channels.connect(ipm, 12, DomainId::new(3), 12).unwrap();

        let mut state = WaitState::Running;
        let ports = (1 << 11) | (1 << 12);
        assert_eq!(state.wait_for_mailbox(ports, false, |p| channels.peer(ipm, p).is_none()), 0);
        channels.disconnect_domain(peer);
        let closed = state.wait_for_mailbox(ports, false, |p| channels.peer(ipm, p).is_none());
        assert_eq!(closed, 1 << 11);
        assert_eq!(state, WaitState::Running);
    }

    #[test]
    fn mailbox_wait_wakes_once_for_a_watched_port() {
        let mut state = WaitState::Running;
        assert_eq!(state.wait_for_mailbox(1 << 14, true, |_| false), 0);
        assert!(!state.wake_for_interrupt());
        assert_eq!(state.wake_for_mailbox(1 << 15), 0);
        assert_eq!(state, WaitState::Mailbox { ports: 1 << 14, deliver: true });
        assert_eq!(state.wake_for_mailbox(1 << 14), 1 << 14);
        assert_eq!(state.wake_for_mailbox(1 << 14), 0);
        assert_eq!(state, WaitState::Running);
    }

    #[test]
    fn device_irq_does_not_complete_event_wait() {
        let mut state = WaitState::EventChannel;
        assert!(!state.wake_for_interrupt());
        assert_eq!(state, WaitState::EventChannel);
        state = WaitState::Interrupt;
        assert!(state.wake_for_interrupt());
        assert_eq!(state, WaitState::Running);
        assert!(state.wake_for_interrupt());
    }

    #[test]
    fn rotates_over_runnable_vcpus() {
        let mut scheduler = CooperativeScheduler::new();
        let runnable = [true, true, false];
        assert_eq!(scheduler.next(&runnable), Some(0));
        assert_eq!(scheduler.next(&runnable), Some(1));
        assert_eq!(scheduler.next(&runnable), Some(0));
    }

    #[test]
    fn returns_none_when_all_vcpus_are_stopped() {
        let mut scheduler = CooperativeScheduler::new();
        assert_eq!(scheduler.next(&[false, false]), None);
    }
}
