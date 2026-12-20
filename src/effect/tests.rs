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

fn key(step: u32) -> PlanKey {
    PlanKey {
        operation: r(1),
        step,
    }
}

fn scope<const PLANS: usize, const BYTES: usize>() -> ControlScope<PLANS, BYTES> {
    ControlScope::new(
        ScopeBinding {
            boot_epoch: n(7),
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
    publish_projection(generation, sequence, 9)
}

fn publish_projection(generation: u8, sequence: u64, projection: u8) -> Vec<u8> {
    let mut payload = vec![0x86, generation, 0x82, 8, 1, 0x58, 0x20];
    payload.extend([0x47; 32]);
    payload.extend([0x82, projection, 1, 0x58, 0x20]);
    payload.extend([0x54; 32]);
    payload.push(0xf6);
    frame(7, sequence, &payload)
}

fn measured() -> FrozenCandidate {
    FrozenCandidate {
        expected_generation: n(1),
        reference: r(8),
        digest: [0x47; 32],
        projection: r(9),
        projection_digest: [0x54; 32],
    }
}

fn validate(candidate: FrozenCandidate, plan: &Plan<'_>) -> Option<ValidatedPlan> {
    (candidate == measured() && plan.contract == "memory.map_region.v1").then_some(ValidatedPlan {
        mapping: Some(crate::memory::EffectGuestRange::new(0x33000, 8192).unwrap()),
        deadline: Some(Deadline {
            clock_epoch: n(7),
            not_before: 10,
            expires_at: 20,
        }),
    })
}

fn activate<const PLANS: usize, const BYTES: usize>(
    state: &mut ControlScope<PLANS, BYTES>,
    channel: &mut ControlEndpoint,
) {
    state.activate_initialized().unwrap();
    state
        .publish(&receive(channel, &publish(1, 1)), measured(), || None, None)
        .unwrap();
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
    let data = execute(1, 1);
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
        frame(4, 1, &[0x82, 0x82, 1, 1, 0]),
        frame(4, 1, &[0x82, 0x82, 1, 1, 0x1b, 0, 0, 0, 1, 0, 0, 0, 0]),
        frame(8, 1, &[0x81, 1]),
        frame(9, 1, &[0x81, 0]),
        frame(10, 1, &[0x81, 0x82, 1, 0]),
        frame(2, 1, &[0x86, 0x82, 1, 1, 1, 5, 0xf6, 0xf6, 7]),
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
    let mut legacy = vec![0x84, 1, 0x82, 8, 1, 0x58, 32];
    legacy.extend([0x47; 32]);
    legacy.push(0xf6);
    assert_eq!(
        channel.receive(endpoint().ipm, endpoint().channel, &frame(7, 1, &legacy)),
        Err(WireError::Malformed)
    );

    let mut flags = execute(1, 1);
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
    receive(&mut channel, &execute(1, 1));
}

#[test]
fn captures_the_exact_plan_and_consumes_the_permit_before_handoff() {
    let mut channel = channel();
    let mut state = scope::<2, 128>();
    let before = register(1, 1, 1);
    let request = receive(&mut channel, &before);
    assert_eq!(
        state.register(&request, validate),
        Err(ControlError::Denied)
    );
    state.activate_initialized().unwrap();
    assert_eq!(
        state.register(&request, validate),
        Err(ControlError::Denied)
    );
    state
        .publish(
            &receive(&mut channel, &publish(1, 2)),
            measured(),
            || None,
            None,
        )
        .unwrap();

    let data = register(1, 1, 3);
    let request = receive(&mut channel, &data);
    assert_eq!(
        state.register(&request, validate),
        Ok(PermitState::Reserved)
    );
    assert_eq!(
        state.register(&request, |_, _| panic!(
            "duplicate plan must not be revalidated"
        )),
        Ok(PermitState::Reserved)
    );

    let conflicting = register(1, 2, 4);
    assert_eq!(
        state.register(&receive(&mut channel, &conflicting), validate),
        Err(ControlError::Conflict)
    );
    let data = execute(1, 5);
    let request = receive(&mut channel, &data);
    let mut calls = 0;
    assert_eq!(
        state.execute(&request, valid_clock, Some(1), |sealed| {
            assert_eq!(sealed, &register(1, 1, 1)[24..]);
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
        state.record_completion(key(1), n(4), [3; 32]),
        Err(ControlError::Denied)
    );
    state.record_completion(key(1), n(5), [3; 32]).unwrap();
    state.record_completion(key(1), n(5), [3; 32]).unwrap();
    assert_eq!(state.status(key(1)), Some(PermitState::Done));
    assert_eq!(
        state.record_completion(key(1), n(5), [4; 32]),
        Err(ControlError::Conflict)
    );
    assert_eq!(state.phase(), ScopePhase::Blocked);
    assert_eq!(state.status(key(1)), Some(PermitState::Unknown));
}

#[test]
fn refuses_unproven_handoff_timing_without_consuming_the_plan() {
    let mut channel = channel();
    let mut state = scope::<1, 128>();
    activate(&mut state, &mut channel);
    let register = register(1, 1, 2);
    state
        .register(&receive(&mut channel, &register), validate)
        .unwrap();
    let execute = execute(1, 3);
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
    assert_eq!(state.status(key(1)), Some(PermitState::Reserved));
    assert_eq!(
        state.execute(&request, valid_clock, Some(2), |_| Handoff::NotIssued),
        Ok(PermitState::Cancelled)
    );
}

#[test]
fn closing_the_gate_remains_available_with_no_free_plan_slots() {
    let mut channel = channel();
    let mut state = scope::<1, 128>();
    activate(&mut state, &mut channel);
    let first = register(1, 1, 2);
    state
        .register(&receive(&mut channel, &first), validate)
        .unwrap();
    let extra = register(2, 1, 3);
    assert_eq!(
        state.register(&receive(&mut channel, &extra), validate),
        Err(ControlError::Limit)
    );

    let stopped = close(4);
    let request = receive(&mut channel, &stopped);
    state.close(&request).unwrap();
    state.close(&request).unwrap();
    assert_eq!(state.phase(), ScopePhase::Blocked);
    assert_eq!(state.status(key(1)), Some(PermitState::Cancelled));
    let at = execute(1, 5);
    assert_eq!(
        state.execute(
            &receive(&mut channel, &at),
            valid_clock,
            Some(1),
            |_| panic!("closed gate")
        ),
        Err(ControlError::Denied)
    );
    let next = publish(1, 6);
    let candidate = measured();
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
    let candidate = measured();
    for bad in [
        FrozenCandidate {
            expected_generation: n(2),
            ..candidate
        },
        FrozenCandidate {
            digest: [0; 32],
            ..candidate
        },
        FrozenCandidate {
            projection: r(10),
            ..candidate
        },
        FrozenCandidate {
            projection_digest: [0; 32],
            ..candidate
        },
    ] {
        assert_eq!(
            state.publish(&request, bad, || None, None),
            Err(ControlError::Denied)
        );
    }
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
    fn validate_contract(
        &mut self,
        candidate: FrozenCandidate,
        plan: &Plan<'_>,
    ) -> Option<ValidatedPlan> {
        validate(candidate, plan)
    }

    fn issue_timing(&mut self) -> Option<TimedBoundary> {
        valid_clock().map(|sample| TimedBoundary {
            sample,
            max_delay: 2,
        })
    }

    fn handoff(&mut self, frozen_plan: &[u8]) -> Handoff {
        assert_eq!(frozen_plan, &register(1, 9, 1)[super::wire::HEADER_LEN..]);
        self.permits += 1;
        self.handoff_result
    }

    fn frozen_candidate(&mut self, reference: Reference) -> Option<FrozenCandidate> {
        (reference == r(8)).then_some(measured())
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
    let mut published = vec![0x82, 0, 0x85, 2];
    published.extend_from_slice(&publish(1, 1)[26..100]);
    dispatch(&publish(1, 1), 1, &published);
    dispatch(&register(1, 9, 2), 2, &[0x82, 0, 0]);
    dispatch(&execute(1, 3), 3, &[0x82, 5, 0xf6]);
    dispatch(
        &frame(4, 4, &[0x82, 0x82, 1, 1, 1]),
        4,
        &[0x82, 0, 0x86, 0x82, 1, 1, 1, 5, 3, 0xf5, 0xf6],
    );
    dispatch(&execute(1, 5), 5, &[0x82, 3, 0xf6]);
    dispatch(&close(6), 6, &[0x82, 0, 0xf6]);
    dispatch(&execute(1, 7), 7, &[0x82, 1, 0xf6]);
    assert_eq!(backend.permits, 1);
}

#[test]
fn lost_operation_replies_are_observed_without_repeating_the_handoff() {
    let mut scope = scope::<1, 64>();
    scope.activate_initialized().unwrap();
    let mut channel = channel();
    let mut backend = DispatchBackend {
        permits: 0,
        handoff_result: Handoff::HandedOff,
    };
    let mut dispatch = |data: Vec<u8>| scope.dispatch(receive(&mut channel, &data), &mut backend);
    let status = [0x82, 0x82, 1, 1, 1];

    let _ = dispatch(publish(1, 1));
    let mut descriptor = vec![0x82, 0, 0x88, 7, 2];
    descriptor.extend_from_slice(&publish(1, 1)[26..100]);
    descriptor.extend([0xf4, 0xf4]);
    assert_eq!(
        dispatch(frame(8, 2, &[0x80])).as_bytes(),
        frame(6, 2, &descriptor)
    );

    let _ = dispatch(register(1, 9, 3));
    assert_eq!(
        dispatch(frame(4, 4, &status)).as_bytes(),
        frame(6, 4, &[0x82, 0, 0x86, 0x82, 1, 1, 1, 5, 0, 0xf4, 0xf6])
    );

    let _ = dispatch(execute(1, 5));
    for sequence in [6, 7] {
        assert_eq!(
            dispatch(frame(4, sequence, &status)).as_bytes(),
            frame(6, sequence, &[0x82, 0, 0x86, 0x82, 1, 1, 1, 5, 2, 0xf5, 0xf6])
        );
    }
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
    let mut dispatch = |data: Vec<u8>| scope.dispatch(receive(&mut channel, &data), &mut backend);
    let initial = dispatch(frame(8, 1, &[0x80]));
    assert_eq!(
        initial.as_bytes(),
        frame(
            6,
            1,
            &[0x82, 0, 0x88, 7, 1, 0xf6, 0xf6, 0xf6, 0xf6, 0xf4, 0xf4]
        )
    );

    let _ = dispatch(publish(1, 2));
    let mut descriptor = vec![0x82, 0, 0x88, 7, 2];
    descriptor.extend_from_slice(&publish(1, 2)[26..100]);
    descriptor.extend([0xf4, 0xf4]);
    assert_eq!(
        dispatch(frame(8, 3, &[0x80])).as_bytes(),
        frame(6, 3, &descriptor)
    );
    assert_eq!(
        dispatch(publish(1, 4)).as_bytes(),
        frame(6, 4, &[0x82, 3, 0xf6])
    );

    let status = [0x82, 0x82, 3, 1, 0xf6];
    assert_eq!(
        dispatch(frame(4, 5, &status)).as_bytes(),
        frame(6, 5, &[0x82, 1, 0xf6])
    );
    assert_eq!(dispatch(close(6)).as_bytes(), frame(6, 6, &[0x82, 0, 0xf6]));
    assert_eq!(
        dispatch(frame(4, 7, &status)).as_bytes(),
        frame(6, 7, &[0x82, 0, 0x84, 0x82, 3, 1, 0x82, 2, 1, 5, 0])
    );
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

#[test]
fn snapshots_pin_one_revision_without_blocking_a_stop() {
    let mut scope = scope::<1, 64>();
    let mut channel = channel();
    activate(&mut scope, &mut channel);
    scope
        .register(&receive(&mut channel, &register(1, 9, 2)), validate)
        .unwrap();
    let mut backend = DispatchBackend {
        permits: 0,
        handoff_result: Handoff::NotIssued,
    };
    let mut dispatch = |kind, sequence, payload: &[u8]| {
        scope.dispatch(
            receive(&mut channel, &frame(kind, sequence, payload)),
            &mut backend,
        )
    };

    assert_eq!(
        dispatch(9, 3, &[0x81, 2]).as_bytes(),
        frame(6, 3, &[0x82, 3, 0xf6])
    );
    assert_eq!(
        dispatch(9, 4, &[0x81, 3]).as_bytes(),
        frame(6, 4, &[0x82, 0, 0x82, 3, 0x82, 11, 1])
    );
    assert_eq!(
        dispatch(9, 5, &[0x81, 3]).as_bytes(),
        frame(6, 5, &[0x82, 4, 0xf6])
    );
    assert_eq!(
        dispatch(10, 6, &[0x81, 0x82, 11, 2]).as_bytes(),
        frame(6, 6, &[0x82, 1, 0xf6])
    );

    scope.close(&receive(&mut channel, &close(7))).unwrap();
    assert_eq!(scope.published().generation, n(4));
    assert_eq!(scope.status(key(1)), Some(PermitState::Cancelled));
    let view = scope.view(endpoint(), r(11)).unwrap();
    assert_eq!(view.published().generation, n(3));
    assert_eq!(view.plan(key(1)).unwrap().state, PermitState::Reserved);
    assert!(scope
        .view(
            EndpointIdentity {
                channel: n(12),
                ..endpoint()
            },
            r(11)
        )
        .is_none());

    let release = frame(10, 8, &[0x81, 0x82, 11, 1]);
    assert_eq!(
        scope
            .dispatch(receive(&mut channel, &release), &mut backend)
            .as_bytes(),
        frame(6, 8, &[0x82, 0, 0xf6])
    );
    assert!(scope.view(endpoint(), r(11)).is_none());
}

#[test]
fn view_pins_the_first_version_of_a_permit_across_issue_and_completion() {
    let mut scope = scope::<2, 64>();
    let mut channel = channel();
    activate(&mut scope, &mut channel);
    scope
        .register(&receive(&mut channel, &register(1, 9, 2)), validate)
        .unwrap();
    let slot = scope.acquire(n(3)).unwrap();
    scope
        .register(&receive(&mut channel, &register(2, 9, 3)), validate)
        .unwrap();
    let untimed = frame(2, 4, &[0x86, 0x82, 1, 1, 1, 5, 0xf6, 0xf6, 0xf6]);
    assert_eq!(
        scope.execute(
            &receive(&mut channel, &untimed),
            || None,
            None,
            |_| panic!("deadline removed")
        ),
        Err(ControlError::Denied)
    );
    scope
        .execute(
            &receive(&mut channel, &execute(1, 5)),
            valid_clock,
            Some(1),
            |_| Handoff::HandedOff,
        )
        .unwrap();
    scope.record_completion(key(1), n(5), [3; 32]).unwrap();

    let pinned = scope.view(endpoint(), slot).unwrap();
    assert!(pinned.plan(key(2)).is_none());
    assert_eq!(pinned.plan(key(1)).unwrap().state, PermitState::Reserved);
    assert_eq!(pinned.plan(key(1)).unwrap().completed_evidence, None);
    scope.release(slot).unwrap();

    let next = scope.acquire(n(6)).unwrap();
    assert_ne!(next, slot);
    assert_eq!(scope.release(slot), Err(ControlError::Denied));
    let current = scope.view(endpoint(), next).unwrap();
    assert_eq!(current.plan(key(1)).unwrap().state, PermitState::Done);
    assert_eq!(current.plan(key(1)).unwrap().issue_sequence, Some(n(5)));
    assert_eq!(
        current.plan(key(1)).unwrap().completed_evidence,
        Some([3; 32])
    );
}

#[test]
fn publication_and_stop_at_the_last_revision_never_reopen_the_gate() {
    let binding = scope::<1, 64>().binding;
    let mut candidate = measured();
    candidate.expected_generation = n(u64::MAX - 1);
    let mut payload = vec![0x86, 0x1b];
    payload.extend(candidate.expected_generation.get().to_be_bytes());
    payload.extend_from_slice(&publish(1, 1)[26..]);

    for publish_first in [false, true] {
        let mut state = ControlScope::<1, 64>::new(binding, candidate.expected_generation);
        state.activate_initialized().unwrap();
        let mut channel = channel();

        if publish_first {
            let data = frame(7, 1, &payload);
            state
                .publish(&receive(&mut channel, &data), candidate, || None, None)
                .unwrap();
        }
        state.close(&receive(&mut channel, &close(2))).unwrap();
        assert_eq!(state.published().generation, NonZeroU64::MAX);
        assert_eq!(state.published().candidate, publish_first.then_some(candidate));

        let replay = frame(7, 3, &payload);
        assert_eq!(
            state.publish(&receive(&mut channel, &replay), candidate, || None, None),
            Err(ControlError::Denied)
        );
        state.record_stopped(r(2), n(5)).unwrap();
        assert_eq!(state.stop_phase(), Some(StopPhase::Stopped));
        assert!(state.permanent_closed());
        assert_eq!(state.published().generation, NonZeroU64::MAX);
        assert_eq!(state.activate_initialized(), Err(ControlError::Conflict));
    }
}

#[test]
fn revision_exhaustion_closes_issuance_but_allows_stop_evidence() {
    let binding = scope::<1, 64>().binding;
    let mut scope = ControlScope::<1, 64>::new(binding, NonZeroU64::MAX);
    let mut channel = channel();
    scope.activate_initialized().unwrap();
    assert_eq!(
        scope.record_stopped(r(2), n(5)),
        Err(ControlError::Conflict)
    );
    scope.close(&receive(&mut channel, &close(1))).unwrap();
    assert!(scope.permanent_closed());
    assert_eq!(scope.published().generation, NonZeroU64::MAX);
    assert_eq!(scope.acquire(NonZeroU64::MAX), Err(ControlError::Conflict));
    assert_eq!(scope.record_stopped(r(2), n(6)), Err(ControlError::Denied));
    assert_eq!(scope.stop_phase(), Some(StopPhase::Blocked));
    scope.record_stopped(r(2), n(5)).unwrap();
    assert_eq!(scope.stop_phase(), Some(StopPhase::Stopped));
    assert_eq!(scope.activate_initialized(), Err(ControlError::Conflict));
}

#[test]
fn replacement_closes_old_grants_without_erasing_their_status() {
    let mut channel = channel();
    let mut scope = scope::<2, 64>();
    activate(&mut scope, &mut channel);
    scope
        .register(&receive(&mut channel, &register(1, 9, 2)), validate)
        .unwrap();
    scope
        .register(&receive(&mut channel, &register(2, 9, 3)), validate)
        .unwrap();
    scope
        .execute(
            &receive(&mut channel, &execute(1, 4)),
            valid_clock,
            Some(1),
            |_| Handoff::Unknown,
        )
        .unwrap();

    let next = publish_projection(5, 5, 10);
    let mut replacement = measured();
    replacement.expected_generation = n(5);
    replacement.projection = r(10);
    scope
        .publish(&receive(&mut channel, &next), replacement, || None, None)
        .unwrap();
    assert_eq!(scope.phase(), ScopePhase::Blocked);
    assert_eq!(scope.status(key(1)), Some(PermitState::Unknown));
    assert_eq!(scope.status(key(2)), Some(PermitState::Cancelled));
    assert_eq!(scope.published().generation, n(6));

    // Neither a previously handed-off permit nor an unissued sibling can
    // reach the device under the retired projection.
    for step in [1, 2] {
        let request = execute(step, 5 + u64::from(step));
        let result = scope.execute(
            &receive(&mut channel, &request),
            valid_clock,
            Some(1),
            |_| panic!("retired projection reached handoff"),
        );
        assert!(result.is_err());
    }
    assert_eq!(scope.status(key(1)), Some(PermitState::Unknown));
    assert_eq!(scope.status(key(2)), Some(PermitState::Cancelled));
}

#[test]
fn checks_mapping_projection_and_every_field_of_the_registered_plan() {
    let profile = MappingProfile {
        key: PlanKey {
            operation: r(7),
            step: 1,
        },
        issue_epoch: n(1),
        principal: r(1),
        space: r(3),
        region: r(2),
        resource: ResourceRef {
            id: n(1),
            generation: n(1),
        },
        resource_start: 0,
        offset: 0,
        length: 4096,
        gpa: 0x32000,
        reservation: r(9),
        gates: &[
            (r(11), 0),
            (r(12), 1),
            (r(13), 2),
            (r(14), 2),
            (r(15), 3),
            (r(16), 4),
            (r(17), 5),
            (r(18), 6),
        ],
        authorities: &[(r(8), n(1)), (r(10), n(2))],
    };
    let arguments = [
        0x86, 0x82, 3, 1, 0x82, 2, 1, 0x1a, 0, 3, 0x20, 0, 0, 0x19, 0x10, 0, 1,
    ];
    let envelope = [0x87, 0x82, 1, 1, 0, 0x19, 0x10, 0, 1, 0, 0x82, 1, 1, 0xf6];
    let mut source = arguments.to_vec();
    source.extend([0x83, 0x88]);
    for (gate, class) in profile.gates {
        source.extend([0x83, 0x82, gate.id.get() as u8, 1, 1, *class]);
    }
    source.extend([0x81, 0x8e, 0x82, 7, 1, 1, 1, 0x74]);
    source.extend(b"memory.map_region.v1");
    source.extend([
        0x82, 1, 1, 0x82, 2, 1, 0xf6, 0x82, 0x82, 0x82, 8, 1, 1, 0x82, 0x82, 10, 1, 2, 0x88,
    ]);
    for id in 11..=18 {
        source.extend([0x82, 0x82, id, 1, 1]);
    }
    source.extend([0xf6, 0x58, 32]);
    source.extend(<sha2::Sha256 as sha2::Digest>::digest(arguments));
    source.extend(envelope);
    source.extend([0x82, 9, 1, 0, 0x80]);

    let sealed = profile.seal::<256>(&source).unwrap();
    let wrong_base = MappingProfile {
        gpa: 0x31000,
        ..profile
    };
    assert!(wrong_base.seal_window::<256>(&source).is_err());
    let too_short = MappingProfile {
        length: 4095,
        ..profile
    };
    assert!(too_short.seal_window::<256>(&source).is_err());
    for i in 0..source.len() {
        source[i] ^= 1;
        assert!(profile.seal::<256>(&source).is_err(), "offset {i}");
        source[i] ^= 1;
    }
    source.push(0);
    assert!(profile.seal::<256>(&source).is_err());

    let mut payload = vec![0x88, 0x82, 7, 1, 1, 1, 0x74];
    payload.extend(b"memory.map_region.v1");
    payload.extend([0x82, 2, 1]);
    payload.extend(arguments);
    payload.extend(envelope);
    payload.extend([0x82, 9, 1]);
    let accepts = |bytes: &[u8]| {
        let data = frame(1, 1, bytes);
        let mut endpoint_channel = channel();
        let id = endpoint();
        let Ok(request) = endpoint_channel.receive(id.ipm, id.channel, &data) else {
            return false;
        };
        matches!(request.request(), ControlRequest::Register(plan) if sealed.validate(plan).is_some())
    };
    assert!(accepts(&payload));
    for i in 0..payload.len() {
        payload[i] ^= 1;
        assert!(!accepts(&payload), "offset {i}");
        payload[i] ^= 1;
    }
}

#[test]
fn overlapping_stops_preserve_the_first_cutoff_and_the_pinned_causes() {
    for causes in [[0, 1, 2], [2, 0, 1], [1, 2, 0]] {
        let mut state = scope::<1, 64>();
        let mut channel = channel();
        activate(&mut state, &mut channel);
        state
            .register(&receive(&mut channel, &register(1, 9, 2)), validate)
            .unwrap();
        state
            .execute(
                &receive(&mut channel, &execute(1, 3)),
                valid_clock,
                Some(1),
                |_| Handoff::Unknown,
            )
            .unwrap();
        let issued = state.published().generation;
        let range = crate::memory::EffectGuestRange::new(0x33000, 8192).unwrap();
        let mut pinned = None;
        for (i, cause) in causes.into_iter().enumerate() {
            let mut data = close(i as u64 + 4);
            *data.last_mut().unwrap() = cause;
            let request = receive(&mut channel, &data);
            state.close(&request).unwrap();
            let revision = state.published().generation;
            if i == 0 {
                pinned = Some(state.acquire(revision).unwrap());
            }
            state.close(&request).unwrap();
            assert_eq!(state.published().generation, revision);
            assert_eq!(state.cutoff_sequence(), Some(issued));
            assert_eq!(state.residual_mapping(key(1)), Some(range));
        }
        assert_eq!(state.stop_causes(), 7);
        let view = state.view(endpoint(), pinned.unwrap()).unwrap();
        assert_eq!(view.stop_causes(), 1 << causes[0]);

        let mut unknown = close(7);
        *unknown.last_mut().unwrap() = 0xf6;
        state.close(&receive(&mut channel, &unknown)).unwrap();
        assert_eq!(state.stop_causes(), (1 << 63) | 7);
        assert_eq!(state.record_stopped(r(2), n(6)), Err(ControlError::Denied));
        assert_eq!(state.residual_mapping(key(1)), Some(range));
        state.record_stopped(r(2), n(5)).unwrap();
        assert_eq!(state.residual_mapping(key(1)), None);
        assert_eq!(state.cutoff_sequence(), Some(issued));
    }
}

#[test]
fn residual_mapping_survives_completion_until_stop_evidence() {
    let mut scope = scope::<2, 64>();
    let mut channel = channel();
    activate(&mut scope, &mut channel);
    for step in 1..=2 {
        let data = register(step, 9, u64::from(step) + 1);
        scope
            .register(&receive(&mut channel, &data), validate)
            .unwrap();
    }
    let range = crate::memory::EffectGuestRange::new(0x33000, 8192).unwrap();
    scope
        .execute(
            &receive(&mut channel, &execute(1, 4)),
            valid_clock,
            Some(1),
            |_| Handoff::Unknown,
        )
        .unwrap();
    let issued = scope.published().generation;
    scope.record_completion(key(1), n(5), [3; 32]).unwrap();
    assert_eq!(scope.residual_mapping(key(1)), None);
    scope
        .execute(
            &receive(&mut channel, &execute(2, 5)),
            valid_clock,
            Some(1),
            |_| Handoff::NotIssued,
        )
        .unwrap();
    scope.close(&receive(&mut channel, &close(6))).unwrap();
    assert_eq!(scope.cutoff_sequence(), Some(issued));
    assert_eq!(scope.residual_mapping(key(1)), Some(range));
    assert_eq!(scope.residual_mapping(key(2)), None);
    let pinned = scope.acquire(scope.published().generation).unwrap();
    scope.block();
    assert_eq!(scope.record_stopped(r(2), n(6)), Err(ControlError::Denied));
    assert_eq!(scope.residual_mapping(key(1)), Some(range));
    scope.record_stopped(r(2), n(5)).unwrap();
    assert_eq!(scope.residual_mapping(key(1)), None);
    assert_eq!(scope.cutoff_sequence(), Some(issued));
    let view = scope.view(endpoint(), pinned).unwrap();
    assert_eq!(view.cutoff_sequence(), Some(issued));
    assert_eq!(view.plan(key(1)).unwrap().live_mapping, Some(range));
    assert_eq!(view.plan(key(2)).unwrap().live_mapping, None);
}
