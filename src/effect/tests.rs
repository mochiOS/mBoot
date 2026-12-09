extern crate std;

use core::num::NonZeroU64;
use std::vec;
use std::vec::Vec;

use crate::domain::DomainId;

use super::*;

fn n(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap()
}

fn r(id: u64) -> Reference {
    Reference {
        id: n(id),
        generation: n(1),
    }
}

fn endpoint() -> EndpointIdentity {
    EndpointIdentity {
        ipm: DomainGeneration {
            domain: DomainId::new(4),
            generation: n(9),
        },
        channel: n(11),
    }
}

fn key(step: u64) -> PlanKey {
    PlanKey {
        operation: r(1),
        step,
    }
}

fn scope<const PLANS: usize, const BYTES: usize>() -> ControlScope<PLANS, BYTES> {
    ControlScope::new(
        ScopeBinding {
            endpoint: endpoint(),
            target: r(2),
            control: r(3),
            stop_reservation: r(4),
            issue_epoch: n(5),
        },
        n(1),
    )
}

fn channel() -> ControlEndpoint {
    ControlEndpoint::new(endpoint().ipm, endpoint().channel)
}

fn frame(kind: u16, sequence: u64, payload: &[u8]) -> Vec<u8> {
    let mut data = b"EAP1\x01\0\0\0".to_vec();
    data.extend(kind.to_le_bytes());
    data.extend(0u16.to_le_bytes());
    data.extend((payload.len() as u32).to_le_bytes());
    data.extend(sequence.to_le_bytes());
    data.extend(payload);
    data
}

fn receive<'a>(channel: &mut ControlEndpoint, data: &'a [u8]) -> AuthenticatedRequest<'a> {
    channel
        .receive(endpoint().ipm, endpoint().channel, data)
        .unwrap()
}

fn register(step: u8, value: u8, sequence: u64) -> Vec<u8> {
    let mut payload = vec![0x88, 0x82, 1, 1, step, 5, 0x74];
    payload.extend(b"memory.map_region.v1");
    payload.extend([0x82, 2, 1, 0x81, value, 0x81, 1, 0x82, 4, 1]);
    frame(1, sequence, &payload)
}

fn execute(step: u8, sequence: u64) -> Vec<u8> {
    // Earliest 10, expires 20, clock epoch 7.
    frame(2, sequence, &[0x86, 0x82, 1, 1, step, 5, 10, 20, 7])
}

fn close(sequence: u64) -> Vec<u8> {
    frame(3, sequence, &[0x84, 0x82, 3, 1, 0x82, 2, 1, 5, 0])
}

fn publish(generation: u8, sequence: u64) -> Vec<u8> {
    let mut payload = vec![0x84, generation, 0x82, 8, 1, 0x58, 0x20];
    payload.extend([0x47; 32]);
    payload.push(0xf6);
    frame(7, sequence, &payload)
}

fn valid_clock() -> Option<ClockSample> {
    Some(ClockSample {
        epoch: n(7),
        earliest: 10,
        latest: 17,
    })
}

#[test]
fn requires_the_authenticated_domain_and_channel_incarnation() {
    let mut channel = channel();
    let data = execute(0, 1);
    let old_owner = DomainGeneration {
        generation: n(8),
        ..endpoint().ipm
    };
    assert_eq!(
        channel.receive(old_owner, endpoint().channel, &data),
        Err(WireError::WrongEndpoint)
    );
    assert_eq!(
        channel.receive(endpoint().ipm, n(10), &data),
        Err(WireError::WrongEndpoint)
    );
    let request = receive(&mut channel, &data);
    assert_eq!(request.endpoint(), endpoint());
    assert_eq!(request.sequence(), n(1));
    assert_eq!(
        channel.receive(endpoint().ipm, endpoint().channel, &data),
        Err(WireError::ReplayedSequence)
    );
}

#[test]
fn rejects_wrong_direction_and_noncanonical_or_overlong_fields() {
    let mut channel = channel();
    let bad = [
        frame(5, 1, &[0x80]),
        frame(6, 1, &[0x82, 0, 0xf6]),
        frame(4, 1, &[0x82, 0x82, 0, 1, 0xf6]),
        frame(4, 1, &[0x82, 0x82, 1, 1, 0x18, 1]),
        frame(4, 1, &[0x82, 0x82, 1, 1, 0xf6, 0]),
        frame(4, 1, &[0x9f, 0x82, 1, 1, 0xf6, 0xff]),
        frame(3, 1, &[0x84, 0x82, 3, 1, 0x82, 2, 1, 5, 0xa0]),
    ];
    for frame in bad {
        assert!(channel
            .receive(endpoint().ipm, endpoint().channel, &frame)
            .is_err());
    }
    let mut flags = execute(0, 1);
    flags[10] = 1;
    assert_eq!(
        channel.receive(endpoint().ipm, endpoint().channel, &flags),
        Err(WireError::Malformed)
    );
    let mut overdeep = vec![0x84, 0x82, 3, 1, 0x82, 2, 1, 5];
    overdeep.extend([0x81; 32]);
    overdeep.push(0);
    assert_eq!(
        channel.receive(endpoint().ipm, endpoint().channel, &frame(3, 1, &overdeep)),
        Err(WireError::Malformed)
    );
    receive(&mut channel, &execute(0, 1));
}

#[test]
fn captures_the_exact_plan_and_consumes_the_permit_before_handoff() {
    let mut channel = channel();
    let mut state = scope::<2, 128>();
    let data = register(0, 1, 1);
    let request = receive(&mut channel, &data);
    assert_eq!(
        state.register(&request, |_| true),
        Err(ControlError::Denied)
    );
    state.activate_initialized().unwrap();
    assert_eq!(
        state.register(&request, |plan| plan.contract == "memory.map_region.v1"),
        Ok(PermitState::Reserved)
    );
    assert_eq!(
        state.register(&request, |_| panic!(
            "duplicate plan must not be revalidated"
        )),
        Ok(PermitState::Reserved)
    );

    let conflicting = register(0, 2, 2);
    assert_eq!(
        state.register(&receive(&mut channel, &conflicting), |_| true),
        Err(ControlError::Conflict)
    );
    let data = execute(0, 3);
    let request = receive(&mut channel, &data);
    let mut calls = 0;
    assert_eq!(
        state.execute(&request, valid_clock, Some(1), |sealed| {
            assert_eq!(sealed, &register(0, 1, 1)[24..]);
            calls += 1;
            Handoff::Unknown
        }),
        Ok(PermitState::Unknown)
    );
    assert_eq!(calls, 1);
    assert_eq!(
        state.execute(&request, valid_clock, Some(1), |_| panic!(
            "handoff issued twice"
        )),
        Err(ControlError::Conflict)
    );

    assert_eq!(
        state.record_completion(key(0), n(4), [3; 32]),
        Err(ControlError::Denied)
    );
    state.record_completion(key(0), n(5), [3; 32]).unwrap();
    state.record_completion(key(0), n(5), [3; 32]).unwrap();
    assert_eq!(state.status(key(0)), Some(PermitState::Done));
    assert_eq!(
        state.record_completion(key(0), n(5), [4; 32]),
        Err(ControlError::Conflict)
    );
    assert_eq!(state.phase(), ScopePhase::Blocked);
    assert_eq!(state.status(key(0)), Some(PermitState::Unknown));
}

#[test]
fn refuses_unproven_handoff_timing_without_consuming_the_plan() {
    let mut channel = channel();
    let mut state = scope::<1, 128>();
    state.activate_initialized().unwrap();
    let register = register(0, 1, 1);
    state
        .register(&receive(&mut channel, &register), |_| true)
        .unwrap();
    let execute = execute(0, 2);
    let request = receive(&mut channel, &execute);
    assert_eq!(
        state.execute(&request, valid_clock, None, |_| panic!("unbounded delay")),
        Err(ControlError::ClockUnavailable)
    );
    assert_eq!(
        state.execute(&request, valid_clock, Some(3), |_| panic!(
            "expires at handoff"
        )),
        Err(ControlError::OutsideWindow)
    );
    assert_eq!(
        state.execute(
            &request,
            || Some(ClockSample {
                epoch: n(8),
                earliest: 10,
                latest: 17
            }),
            Some(1),
            |_| panic!("clock epoch replaced")
        ),
        Err(ControlError::ClockUnavailable)
    );
    assert_eq!(state.status(key(0)), Some(PermitState::Reserved));
    assert_eq!(
        state.execute(&request, valid_clock, Some(2), |_| Handoff::NotIssued),
        Ok(PermitState::Cancelled)
    );
}

#[test]
fn closing_the_gate_remains_available_with_no_free_plan_slots() {
    let mut channel = channel();
    let mut state = scope::<1, 128>();
    state.activate_initialized().unwrap();
    let first = register(0, 1, 1);
    state
        .register(&receive(&mut channel, &first), |_| true)
        .unwrap();
    let extra = register(1, 1, 2);
    assert_eq!(
        state.register(&receive(&mut channel, &extra), |_| true),
        Err(ControlError::Limit)
    );

    let stopped = close(3);
    let request = receive(&mut channel, &stopped);
    state.close(&request).unwrap();
    state.close(&request).unwrap();
    assert_eq!(state.phase(), ScopePhase::Blocked);
    assert_eq!(state.status(key(0)), Some(PermitState::Cancelled));
    let at = execute(0, 4);
    assert_eq!(
        state.execute(
            &receive(&mut channel, &at),
            valid_clock,
            Some(1),
            |_| panic!("closed gate")
        ),
        Err(ControlError::Denied)
    );
    let next = publish(1, 5);
    let candidate = FrozenCandidate {
        reference: r(8),
        digest: [0x47; 32],
    };
    assert_eq!(
        state.publish(&receive(&mut channel, &next), candidate, || None, None),
        Err(ControlError::Denied)
    );
}

#[test]
fn publishes_a_measured_candidate_only_at_the_expected_generation() {
    let mut channel = channel();
    let mut state = scope::<1, 128>();
    state.activate_initialized().unwrap();
    let data = publish(1, 1);
    let request = receive(&mut channel, &data);
    let candidate = FrozenCandidate {
        reference: r(8),
        digest: [0x47; 32],
    };
    let bad = FrozenCandidate {
        digest: [0; 32],
        ..candidate
    };
    assert_eq!(
        state.publish(&request, bad, || None, None),
        Err(ControlError::Denied)
    );
    assert_eq!(state.published().generation, n(1));
    assert_eq!(
        state.publish(&request, candidate, || None, None),
        Ok(PublishedState {
            generation: n(2),
            candidate: Some(candidate)
        })
    );
    assert_eq!(
        state.publish(&request, candidate, || None, None),
        Err(ControlError::Conflict)
    );
}

struct DispatchBackend {
    permits: usize,
    handoff_result: Handoff,
}

impl ControlBackend for DispatchBackend {
    fn validate_contract(&mut self, plan: &Plan<'_>) -> bool {
        plan.contract == "memory.map_region.v1"
    }

    fn issue_timing(&mut self) -> Option<TimedBoundary> {
        valid_clock().map(|sample| TimedBoundary {
            sample,
            max_delay: 2,
        })
    }

    fn handoff(&mut self, frozen_plan: &[u8]) -> Handoff {
        assert_eq!(frozen_plan, &register(0, 9, 1)[super::wire::HEADER_LEN..]);
        self.permits += 1;
        self.handoff_result
    }

    fn frozen_candidate(&mut self, reference: Reference) -> Option<FrozenCandidate> {
        (reference == r(8)).then_some(FrozenCandidate {
            reference,
            digest: [0x47; 32],
        })
    }

    fn publication_timing(&mut self) -> Option<TimedBoundary> {
        self.issue_timing()
    }
}

#[test]
fn dispatched_frames_correlate_and_do_not_reissue_uncertain_operations() {
    let mut scope = scope::<1, 64>();
    scope.activate_initialized().unwrap();
    let mut channel = channel();
    let mut backend = DispatchBackend {
        permits: 0,
        handoff_result: Handoff::Unknown,
    };
    let mut dispatch = |input: &[u8], sequence, expected: &[u8]| {
        let request = receive(&mut channel, input);
        let reply = scope.dispatch(request, &mut backend);
        assert_eq!(reply.as_bytes(), frame(6, sequence, expected));
    };
    dispatch(&register(0, 9, 1), 1, &[0x82, 0, 0]);
    dispatch(&execute(0, 2), 2, &[0x82, 5, 0xf6]);
    dispatch(&frame(4, 3, &[0x82, 0x82, 1, 1, 0]), 3, &[0x82, 5, 0xf6]);
    dispatch(&execute(0, 4), 4, &[0x82, 3, 0xf6]);
    dispatch(&close(5), 5, &[0x82, 0, 0xf6]);
    dispatch(&execute(0, 6), 6, &[0x82, 1, 0xf6]);
    assert_eq!(backend.permits, 1);
}

#[test]
fn publication_status_recovers_the_descriptor_across_a_lost_reply() {
    let mut scope = scope::<1, 64>();
    scope.activate_initialized().unwrap();
    let mut channel = channel();
    let mut backend = DispatchBackend {
        permits: 0,
        handoff_result: Handoff::NotIssued,
    };
    let mut dispatch = |input: &[u8], sequence, expected: &[u8]| {
        let request = receive(&mut channel, input);
        assert_eq!(
            scope.dispatch(request, &mut backend).as_bytes(),
            frame(6, sequence, expected)
        );
    };
    dispatch(&publish(1, 1), 1, &[0x82, 0, 0x82, 2, 0x82, 8, 1]);
    dispatch(&publish(1, 2), 2, &[0x82, 3, 0xf6]);
    dispatch(&close(3), 3, &[0x82, 0, 0xf6]);
    dispatch(&publish(2, 4), 4, &[0x82, 1, 0xf6]);
    dispatch(
        &frame(4, 5, &[0x82, 0x82, 3, 1, 0xf6]),
        5,
        &[0x82, 0, 0x83, 2, 2, 0x82, 8, 1],
    );
    dispatch(&frame(4, 6, &[0x82, 0x82, 9, 1, 0xf6]), 6, &[0x82, 1, 0xf6]);
    assert_eq!(backend.permits, 0);
}

#[test]
fn dispatcher_denies_a_request_authenticated_for_another_channel() {
    let mut scope = scope::<1, 64>();
    scope.activate_initialized().unwrap();
    let mut other_channel = ControlEndpoint::new(endpoint().ipm, n(12));
    let data = close(1);
    let request = other_channel.receive(endpoint().ipm, n(12), &data).unwrap();
    let mut backend = DispatchBackend {
        permits: 0,
        handoff_result: Handoff::NotIssued,
    };
    assert_eq!(
        scope.dispatch(request, &mut backend).as_bytes(),
        frame(6, 1, &[0x82, 1, 0xf6])
    );
    assert_eq!(scope.phase(), ScopePhase::Ready);
}
