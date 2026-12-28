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
    register_contract(step, value, sequence, "memory.map_region.v1")
}

fn timed_register(step: u8, value: u8, sequence: u64) -> Vec<u8> {
    register_contract(step, value, sequence, "test.mediated.v1")
}

fn register_contract(step: u8, value: u8, sequence: u64, contract: &str) -> Vec<u8> {
    assert!(contract.len() < 24);
    let mut payload = vec![0x88, 0x82, 1, 1, step, 5, 0x60 | contract.len() as u8];
    payload.extend(contract.as_bytes());
    payload.extend([0x82, 2, 1, 0x81, value, 0x81, 1, 0x82, 4, 1]);
    frame(1, sequence, &payload)
}

fn execute(step: u8, sequence: u64) -> Vec<u8> {
    frame(2, sequence, &[0x86, 0x82, 1, 1, step, 5, 0xf6, 0xf6, 0xf6])
}

fn timed_execute(step: u8, sequence: u64) -> Vec<u8> {
    // 開始 10、期限 20、時計世代 7。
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

fn timed_publish(generation: u8, sequence: u64) -> Vec<u8> {
    let data = publish(generation, sequence);
    let mut payload = data[super::wire::HEADER_LEN..data.len() - 1].to_vec();
    payload.extend([0x83, 7, 10, 20]);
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
        deadline: None,
    })
}

fn validate_timed(candidate: FrozenCandidate, plan: &Plan<'_>) -> Option<ValidatedPlan> {
    (candidate == measured() && plan.contract == "test.mediated.v1").then_some(ValidatedPlan {
        mapping: None,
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
fn invalid_payload_does_not_consume_the_control_sequence() {
    let requests = [
        register(1, 1, 1),
        timed_execute(1, 1),
        close(1),
        frame(4, 1, &[0x82, 0x82, 1, 1, 0xf6]),
        publish(1, 1),
        frame(8, 1, &[0x80]),
        frame(9, 1, &[0x81, 3]),
        frame(10, 1, &[0x81, 0x82, 11, 1]),
    ];

    for request in requests {
        let mut link = channel();
        let kind = u16::from_le_bytes([request[8], request[9]]);
        let body = &request[24..];
        let mut long = vec![0x98, body[0] - 0x80];
        long.extend_from_slice(&body[1..]);
        let mut extra = body.to_vec();
        extra.push(0xf6);

        // フレーム長は正しく保ち、配列の表現・長さ・末尾・型だけを変える。
        let excessive = [0x9a, 0xff, 0xff, 0xff, 0xff];
        for payload in [long.as_slice(), &excessive, &extra, &[0xf4]] {
            let data = frame(kind, 1, payload);
            assert_eq!(
                link.receive(endpoint().ipm, endpoint().channel, &data),
                Err(WireError::Malformed),
                "種別 {kind}"
            );
        }

        // 正しい要求だけが同じ番号で一度だけ通る。
        receive(&mut link, &request);
        assert_eq!(
            link.receive(endpoint().ipm, endpoint().channel, &request),
            Err(WireError::ReplayedSequence)
        );
    }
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
    let revision = state.published().generation;
    assert_eq!(
        state.record_completion(key(1), n(5), [4; 32]),
        Err(ControlError::Conflict)
    );
    assert_eq!(state.published().generation, revision);
    assert_eq!(state.phase(), ScopePhase::Blocked);
    assert_eq!(state.status(key(1)), Some(PermitState::Unknown));
}

#[test]
fn issue_clock_alone_cannot_authorize_a_timed_cpu_mapping() {
    let mut channel = channel();
    let mut state = scope::<1, 128>();
    activate(&mut state, &mut channel);
    let before = state.published();
    let data = register(1, 1, 2);
    let request = receive(&mut channel, &data);

    let result = state.register(&request, |candidate, plan| {
        let mut row = validate(candidate, plan)?;
        row.deadline = Some(Deadline { clock_epoch: n(7), not_before: 10, expires_at: 20 });
        Some(row)
    });
    assert_eq!(result, Err(ControlError::Denied));
    assert_eq!(state.published(), before);
    assert_eq!(state.status(key(1)), None);
    assert_eq!(state.phase(), ScopePhase::Ready);

    let data = register(2, 1, 3);
    assert_eq!(state.register(&receive(&mut channel, &data), validate), Ok(PermitState::Reserved));
    let data = timed_execute(2, 4);
    let result = state.execute(&receive(&mut channel, &data), valid_clock, Some(1),
        |_| panic!("登録後に期限を追加した計画を発行した"));
    assert_eq!(result, Err(ControlError::Denied));
    assert_eq!(state.status(key(2)), Some(PermitState::Reserved));
}

#[test]
fn refuses_unproven_handoff_timing_without_consuming_the_plan() {
    let mut channel = channel();
    let mut state = scope::<1, 128>();
    activate(&mut state, &mut channel);
    let register = timed_register(1, 1, 2);
    state
        .register(&receive(&mut channel, &register), validate_timed)
        .unwrap();
    let execute = timed_execute(1, 3);
    let request = receive(&mut channel, &execute);
    assert_eq!(
        state.execute(&request, valid_clock, Some(3), |_| panic!(
            "expires at handoff"
        )),
        Err(ControlError::OutsideWindow)
    );
    assert_eq!(state.status(key(1)), Some(PermitState::Reserved));
    assert_eq!(
        state.execute(&request, valid_clock, Some(2), |_| Handoff::NotIssued),
        Ok(PermitState::Cancelled)
    );
}

#[test]
fn clock_loss_or_expiry_stops_new_issues_but_keeps_the_old_mapping() {
    for (epoch, earliest, latest, delay) in [
        (7, 10, 17, None),
        (8, 10, 17, Some(1)),
        (7, 9, 17, Some(1)),
        (7, 10, 16, Some(1)),
        (7, 19, 18, Some(1)),
        (7, 17, 18, Some(u64::MAX)),
        (7, 19, 20, Some(0)),
    ] {
        let mut channel = channel();
        let mut state = scope::<2, 128>();
        state.activate_initialized().unwrap();
        let timed = timed_publish(1, 1);
        state.publish(&receive(&mut channel, &timed), measured(), valid_clock, Some(1)).unwrap();

        let first = register(1, 1, 2);
        let second = timed_register(2, 1, 3);
        state.register(&receive(&mut channel, &first), validate).unwrap();
        state.register(&receive(&mut channel, &second), validate_timed).unwrap();
        state.execute(&receive(&mut channel, &execute(1, 4)), valid_clock, Some(1),
            |_| Handoff::HandedOff).unwrap();
        let issued = state.published().generation;
        let sample = ClockSample { epoch: n(epoch), earliest, latest };
        let result = state.execute(&receive(&mut channel, &timed_execute(2, 5)), || Some(sample), delay,
            |_| panic!("期限または時計の異常を見落とした"));
        let error = if latest == 20 { ControlError::OutsideWindow } else { ControlError::ClockUnavailable };
        assert_eq!(result, Err(error));
        assert_eq!(state.stop_phase(), Some(StopPhase::Blocked));
        assert_eq!(state.cutoff_sequence(), Some(issued));
        assert_eq!(state.status(key(2)), Some(PermitState::Cancelled));
        assert_eq!(state.record_stopped(r(2), n(5)), Err(ControlError::Conflict));

        let retry = timed_execute(2, 6);
        assert!(state.execute(&receive(&mut channel, &retry), valid_clock, Some(1),
            |_| panic!("旧許可が復活した")).is_err());
        let range = state.residual_mapping(key(1)).unwrap();
        state.record_mapping_revoked(r(2), n(5), key(1), range).unwrap();
        assert_eq!(state.stop_phase(), Some(StopPhase::Stopped));
        assert!(state.prepare_mapping_successor(state.binding).is_err());
    }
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
    samples: usize,
    permits: usize,
    handoff_result: Handoff,
}

impl ControlBackend for DispatchBackend {
    fn validate_contract(
        &mut self,
        candidate: FrozenCandidate,
        plan: &Plan<'_>,
    ) -> Option<ValidatedPlan> {
        validate_timed(candidate, plan)
    }

    fn issue_timing(&mut self) -> Option<TimedBoundary> {
        self.samples += 1;
        valid_clock().map(|sample| TimedBoundary {
            sample,
            max_delay: 2,
        })
    }

    fn handoff(&mut self, frozen_plan: &[u8]) -> Handoff {
        assert_eq!(frozen_plan, &timed_register(1, 9, 1)[super::wire::HEADER_LEN..]);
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
fn publication_expiry_and_clock_loss_keep_the_candidate_private() {
    for (sample, delay, error) in [
        (None, Some(1), ControlError::ClockUnavailable),
        (valid_clock(), None, ControlError::ClockUnavailable),
        (valid_clock(), Some(u64::MAX), ControlError::ClockUnavailable),
        (Some(ClockSample { epoch: n(8), earliest: 10, latest: 12 }), Some(1),
            ControlError::ClockUnavailable),
        (Some(ClockSample { epoch: n(7), earliest: 19, latest: 20 }), Some(0),
            ControlError::OutsideWindow),
    ] {
        let mut scope = scope::<1, 64>();
        scope.activate_initialized().unwrap();
        let mut channel = channel();
        let timed = timed_publish(1, 1);
        let request = receive(&mut channel, &timed);
        assert_eq!(scope.publish(&request, measured(), || sample, delay), Err(error));
        assert_eq!(scope.phase(), ScopePhase::Blocked);
        assert_eq!(scope.published().candidate, None);
        assert!(scope.publish(&request, measured(), valid_clock, Some(1)).is_err());
    }
}

#[test]
fn only_valid_candidates_reach_the_publication_clock() {
    let mut scope = scope::<1, 64>();
    scope.activate_initialized().unwrap();
    let mut channel = channel();
    let mut backend = DispatchBackend {
        samples: 0,
        permits: 0,
        handoff_result: Handoff::Unknown,
    };

    for (generation, sequence) in [(2, 1), (1, 2), (1, 3)] {
        let timed = timed_publish(generation, sequence);
        scope.dispatch(receive(&mut channel, &timed), &mut backend);
        assert_eq!(backend.samples, usize::from(sequence >= 2));
    }
    assert_eq!(scope.published().generation, n(2));
    assert_eq!(scope.published().candidate, Some(measured()));
}

#[test]
fn dispatched_frames_correlate_and_do_not_reissue_uncertain_operations() {
    let mut scope = scope::<1, 64>();
    scope.activate_initialized().unwrap();
    let mut channel = channel();
    let mut backend = DispatchBackend {
        samples: 0,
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
    dispatch(&timed_register(1, 9, 2), 2, &[0x82, 0, 0]);
    dispatch(&timed_execute(1, 3), 3, &[0x82, 5, 0xf6]);
    dispatch(
        &frame(4, 4, &[0x82, 0x82, 1, 1, 1]),
        4,
        &[0x82, 0, 0x86, 0x82, 1, 1, 1, 5, 3, 0xf5, 0xf6],
    );
    dispatch(&timed_execute(1, 5), 5, &[0x82, 3, 0xf6]);
    dispatch(&close(6), 6, &[0x82, 0, 0xf6]);
    dispatch(&timed_execute(1, 7), 7, &[0x82, 1, 0xf6]);
    assert_eq!(backend.samples, 1);
    assert_eq!(backend.permits, 1);
}

#[test]
fn reverse_handoff_uses_each_registered_range_until_revocation() {
    use crate::memory::EffectGuestRange;

    struct Mappings {
        ranges: [EffectGuestRange; 2],
        issued: Vec<EffectGuestRange>,
    }

    impl ControlBackend for Mappings {
        fn validate_contract(&mut self, candidate: FrozenCandidate, plan: &Plan<'_>) -> Option<ValidatedPlan> {
            let mut row = validate(candidate, plan)?;
            row.mapping = Some(*self.ranges.get(plan.key.step.checked_sub(1)? as usize)?);
            Some(row)
        }

        fn issue_timing(&mut self) -> Option<TimedBoundary> {
            Some(TimedBoundary { sample: valid_clock()?, max_delay: 1 })
        }

        fn handoff(&mut self, _: &[u8]) -> Handoff {
            panic!("登録した範囲が失われた")
        }

        fn handoff_mapping(&mut self, plan: &[u8], range: EffectGuestRange) -> Handoff {
            let step = 2 - self.issued.len() as u8;
            assert_eq!(plan, &register(step, 9, 1)[super::wire::HEADER_LEN..]);
            self.issued.push(range);
            Handoff::HandedOff
        }

        fn frozen_candidate(&mut self, _: Reference) -> Option<FrozenCandidate> {
            unreachable!()
        }

        fn publication_timing(&mut self) -> Option<TimedBoundary> {
            unreachable!()
        }
    }

    let mut state = scope::<2, 64>();
    let mut channel = channel();
    activate(&mut state, &mut channel);
    let first = EffectGuestRange::new(0x33000, 8192).unwrap();
    let second = EffectGuestRange::new(0x37000, 4096).unwrap();
    let mut backend = Mappings { ranges: [first, second], issued: Vec::new() };
    for data in [register(1, 9, 2), register(2, 9, 3)] {
        state.dispatch(receive(&mut channel, &data), &mut backend);
    }

    // 登録後に参照元の並びを変え、逆順で実行しても登録時の範囲を使う。
    backend.ranges.swap(0, 1);
    for data in [execute(2, 4), execute(1, 5), execute(2, 6), close(7)] {
        state.dispatch(receive(&mut channel, &data), &mut backend);
    }
    assert_eq!(backend.issued, [second, first]);
    assert_eq!(state.residual_mapping(key(1)), Some(first));
    assert_eq!(state.residual_mapping(key(2)), Some(second));
    let mut drained = Vec::new();
    let count = state.revoke_residual_mappings(r(2), n(5), |plan, range| {
        drained.push((plan, range));
        true
    }).unwrap();
    assert_eq!(count, 2);
    assert_eq!(drained, [(key(1), first), (key(2), second)]);
    assert_eq!(state.stop_phase(), Some(StopPhase::Stopped));
}

#[test]
fn lost_operation_replies_are_observed_without_repeating_the_handoff() {
    let mut scope = scope::<1, 64>();
    scope.activate_initialized().unwrap();
    let mut channel = channel();
    let mut backend = DispatchBackend {
        samples: 0,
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

    let _ = dispatch(timed_register(1, 9, 3));
    assert_eq!(
        dispatch(frame(4, 4, &status)).as_bytes(),
        frame(6, 4, &[0x82, 0, 0x86, 0x82, 1, 1, 1, 5, 0, 0xf4, 0xf6])
    );

    let _ = dispatch(timed_execute(1, 5));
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
        samples: 0,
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
        samples: 0,
        permits: 0,
        handoff_result: Handoff::NotIssued,
    };
    assert_eq!(
        scope.dispatch(request, &mut backend).as_bytes(),
        frame(6, 1, &[0x82, 1, 0xf6])
    );
    assert_eq!(scope.phase(), ScopePhase::Ready);
}

// 旧端点で認証済みの要求を、同じ版・同じ操作番号を持つ現行の処理へ渡す。
// 現行の端点でも同じ内容を処理し、形式不正や前提不足による拒否と区別する。
fn check_replaced_endpoint(previous: EndpointIdentity) {
    let mut state = scope::<1, 64>();
    state.activate_initialized().unwrap();
    let mut old = ControlEndpoint::new(previous.ipm, previous.channel);
    let mut current = channel();
    let mut backend = DispatchBackend {
        samples: 0,
        permits: 0,
        handoff_result: Handoff::HandedOff,
    };

    let requests = [
        publish(1, 1),
        timed_register(1, 9, 2),
        frame(9, 3, &[0x81, 3]),
        frame(10, 4, &[0x81, 0x82, 11, 1]),
        timed_execute(1, 5),
        frame(4, 6, &[0x82, 0x82, 1, 1, 1]),
        frame(8, 7, &[0x80]),
        close(8),
    ];
    for (index, data) in requests.iter().enumerate() {
        let sequence = index as u64 + 1;
        let published = state.published();
        let counters = (backend.samples, backend.permits);
        let stale = old.receive(previous.ipm, previous.channel, data).unwrap();
        let reply = state.dispatch(stale, &mut backend);
        assert_eq!(reply.as_bytes(), frame(6, sequence, &[0x82, 1, 0xf6]));
        assert_eq!(state.published(), published);
        assert_eq!(state.phase(), ScopePhase::Ready);
        assert_eq!((backend.samples, backend.permits), counters);

        let reply = state.dispatch(receive(&mut current, data), &mut backend);
        let payload = &reply.as_bytes()[super::wire::HEADER_LEN..];
        assert_eq!(&payload[..2], &[0x82, 0], "現行端点の要求 {sequence}");
    }
    assert_eq!((backend.samples, backend.permits), (1, 1));
    assert_eq!(state.phase(), ScopePhase::Blocked);
}

#[test]
fn previous_channel_cannot_dispatch_any_control_request() {
    check_replaced_endpoint(EndpointIdentity { channel: n(10), ..endpoint() });
}

#[test]
fn previous_ipm_generation_cannot_dispatch_any_control_request() {
    let mut previous = endpoint();
    previous.ipm.generation = n(8);
    check_replaced_endpoint(previous);
}

#[test]
fn prior_boot_cannot_close_or_release_the_current_view() {
    let mut binding = scope::<1, 64>().binding;
    binding.endpoint.channel = binding.boot_epoch;
    let mut old = ControlScope::<1, 64>::new(binding, n(1));
    old.activate_initialized().unwrap();
    let previous = old.acquire(n(1)).unwrap();
    let mut channel = ControlEndpoint::new(binding.endpoint.ipm, binding.endpoint.channel);
    let data = close(1);
    let request = channel.receive(binding.endpoint.ipm, binding.endpoint.channel, &data).unwrap();

    binding.boot_epoch = n(8);
    binding.endpoint.channel = binding.boot_epoch;
    let mut current = ControlScope::<1, 64>::new(binding, n(1));
    current.activate_initialized().unwrap();
    let view = current.acquire(n(1)).unwrap();
    assert_eq!(previous.generation, view.generation);
    assert_ne!(previous.id, view.id);
    assert_eq!(current.close(&request), Err(ControlError::Denied));
    assert_eq!(current.phase(), ScopePhase::Ready);
    assert!(current.view(binding.endpoint, previous).is_none());
    assert!(current.view(old.binding.endpoint, view).is_none());
    assert_eq!(current.release(previous), Err(ControlError::Denied));
    assert!(current.view(binding.endpoint, view).is_some());
    current.release(view).unwrap();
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
        samples: 0,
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
        .register(&receive(&mut channel, &timed_register(1, 9, 2)), validate_timed)
        .unwrap();
    let slot = scope.acquire(n(3)).unwrap();
    scope
        .register(&receive(&mut channel, &timed_register(2, 9, 3)), validate_timed)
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
            &receive(&mut channel, &timed_execute(1, 5)),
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

fn resume_candidate(state: &ControlScope<1, 64>, sequence: u64) -> (FrozenCandidate, Vec<u8>) {
    let mut candidate = measured();
    candidate.expected_generation = state.published().generation;
    candidate.reference.id = n(1);
    candidate.projection.id = n(2);
    candidate.reference.generation = n(6);
    candidate.projection.generation = n(6);

    let mut bytes = publish(candidate.expected_generation.get() as u8, sequence);
    bytes[super::wire::HEADER_LEN + 3] = 1;
    bytes[super::wire::HEADER_LEN + 40] = 2;
    bytes[super::wire::HEADER_LEN + 4] = 6;
    bytes[super::wire::HEADER_LEN + 41] = 6;
    (candidate, bytes)
}

#[test]
fn successor_is_visible_only_after_verified_publication() {
    let mut state = scope::<1, 64>();
    let mut channel = channel();
    activate(&mut state, &mut channel);
    let mut unavailable = close(2);
    *unavailable.last_mut().unwrap() = 1;
    state.close(&receive(&mut channel, &unavailable)).unwrap();
    state.record_stopped(r(2), n(5)).unwrap();
    let old = state.published();
    let mut retired = None;

    // 失敗した公開は読取り中の状態も停止済みの世代も変更しない。
    let (_, proof) = state.mapping_stop(state.binding).unwrap();
    let view = state.acquire(old.generation).unwrap();
    assert!(state.mapping_stop(state.binding).is_err());
    let (candidate, bytes) = resume_candidate(&state, 3);
    assert!(state.commit_successor(&receive(&mut channel, &bytes), candidate, &mut retired, proof).is_err());
    assert!(retired.is_none());
    assert_eq!(state.published(), old);
    state.release(view).unwrap();

    let (candidate, mut bytes) = resume_candidate(&state, 4);
    bytes[super::wire::HEADER_LEN + 44] ^= 1;
    assert!(state.commit_successor(&receive(&mut channel, &bytes), candidate, &mut retired, proof).is_err());
    assert!(retired.is_none());
    assert_eq!(state.published(), old);
    assert_eq!(state.phase(), ScopePhase::Blocked);
    assert_eq!(state.current_binding().issue_epoch, n(5));

    let (candidate, bytes) = resume_candidate(&state, 5);

    // 再開用の公開経路でも、停止証拠が正しいだけでは旧端点から公開できない。
    let mut previous_ipm = endpoint();
    previous_ipm.ipm.generation = n(8);
    for previous in [previous_ipm, EndpointIdentity { channel: n(10), ..endpoint() }] {
        let mut old_channel = ControlEndpoint::new(previous.ipm, previous.channel);
        let request = old_channel.receive(previous.ipm, previous.channel, &bytes).unwrap();
        assert_eq!(state.commit_successor(&request, candidate, &mut retired, proof), Err(ControlError::Denied));
        assert!(retired.is_none());
        assert_eq!(state.published(), old);
        assert_eq!(state.stop_phase(), Some(StopPhase::Stopped));
    }

    state.commit_successor(&receive(&mut channel, &bytes), candidate, &mut retired, proof).unwrap();
    assert_eq!(state.published().generation, old.generation.checked_add(1).unwrap());
    let previous = retired.as_ref().unwrap();
    assert_eq!(previous.published(), old);
    assert_eq!(previous.stop_phase(), Some(StopPhase::Stopped));
    assert_eq!(state.current_binding().issue_epoch, n(6));
    assert_eq!(state.phase(), ScopePhase::Ready);
    assert_eq!(state.published().candidate, Some(candidate));
    assert_eq!(state.status(key(1)), None);
}

#[test]
fn successor_requires_the_same_boot_revision_and_stopped_candidate() {
    let mut state = scope::<1, 64>();
    let mut channel = channel();
    activate(&mut state, &mut channel);

    let mut unavailable = close(2);
    *unavailable.last_mut().unwrap() = 1;
    state.close(&receive(&mut channel, &unavailable)).unwrap();
    state.record_stopped(r(2), n(5)).unwrap();

    let stopped = state.published();
    let (_, proof) = state.mapping_stop(state.binding).unwrap();
    let mut foreign = proof;
    foreign.binding.boot_epoch = proof.binding.boot_epoch.checked_add(1).unwrap();
    let mut stale = proof;
    stale.revision = proof.revision.checked_add(1).unwrap();
    let mut changed = proof;
    changed.candidate.digest[0] ^= 1;
    let mut other_stop = proof;
    other_stop.digest[0] ^= 1;
    assert_eq!(state.current_stop_digest(), Some(proof.digest()));
    assert_eq!(state.mapping_stop(state.binding).unwrap().1, proof);

    let mut retired = None;
    for (sequence, invalid) in [(3, foreign), (4, stale), (5, changed), (6, other_stop)] {
        let (candidate, bytes) = resume_candidate(&state, sequence);
        let request = receive(&mut channel, &bytes);
        assert!(state.commit_successor(&request, candidate, &mut retired, invalid).is_err());
        assert!(retired.is_none());
        assert_eq!(state.published(), stopped);
        assert_eq!(state.phase(), ScopePhase::Blocked);
    }
}

#[test]
fn revocation_between_seal_and_publication_prevents_resume() {
    let mut state = scope::<1, 64>();
    let mut channel = channel();
    activate(&mut state, &mut channel);
    let mut unavailable = close(2);
    *unavailable.last_mut().unwrap() = 1;
    state.close(&receive(&mut channel, &unavailable)).unwrap();
    state.record_stopped(r(2), n(5)).unwrap();
    let (_, proof) = state.mapping_stop(state.binding).unwrap();
    let (candidate, bytes) = resume_candidate(&state, 4);

    state.close(&receive(&mut channel, &close(3))).unwrap();
    assert_eq!(state.current_stop_digest(), None);
    let stopped = state.published();
    let mut retired = None;
    assert!(state.commit_successor(&receive(&mut channel, &bytes), candidate, &mut retired, proof).is_err());
    assert!(retired.is_none());
    assert_eq!(state.published(), stopped);
    assert_eq!(state.current_binding().issue_epoch, n(5));
    assert_eq!(state.stop_phase(), Some(StopPhase::Stopped));
}

#[test]
fn mapping_recovery_requires_current_stopped_evidence() {
    let mut state = scope::<1, 64>();
    state.activate_initialized().unwrap();
    let binding = state.binding;
    let mut channel = channel();
    let mut unavailable = close(1);
    *unavailable.last_mut().unwrap() = 1;
    state.close(&receive(&mut channel, &unavailable)).unwrap();
    let before = state.published().generation;
    assert_eq!(state.next_mapping_binding(binding, before), Err(ControlError::Denied));

    state.record_stopped(r(2), n(5)).unwrap();
    let revision = state.published().generation;
    assert_eq!(state.next_mapping_binding(binding, before), Err(ControlError::Denied));
    let mut stale = binding;
    stale.target.generation = n(2);
    assert_eq!(state.next_mapping_binding(stale, revision), Err(ControlError::Denied));

    let next = state.next_mapping_binding(binding, revision).unwrap();
    assert_eq!(next.issue_epoch, n(6));
    assert_eq!(next.control.generation, n(2));
    assert_eq!(next.stop_reservation.generation, n(2));
    assert_eq!(next.target, binding.target);
    assert_eq!(state.phase(), ScopePhase::Blocked);
    assert_eq!(state.binding, binding);

    let successor = state.prepare_mapping_successor(binding).unwrap();
    assert_eq!(successor.phase(), ScopePhase::Preparing);
    assert_eq!(successor.binding, next);
    assert_eq!(successor.published().generation, revision);
    assert_eq!(successor.published().candidate, None);
    assert_eq!(state.stop_phase(), Some(StopPhase::Stopped));

    // 失効を追加で観測したら、最新の版でも再開候補にしない。
    state.close(&receive(&mut channel, &close(2))).unwrap();
    assert_eq!(
        state.next_mapping_binding(binding, state.published().generation),
        Err(ControlError::Denied)
    );
}

#[test]
fn issued_mapping_requires_handoff_and_release_before_recovery() {
    for outcome in [Handoff::Unknown, Handoff::HandedOff] {
        let mut old = scope::<1, 64>();
        let mut channel = channel();
        activate(&mut old, &mut channel);
        old.register(&receive(&mut channel, &register(1, 1, 2)), validate).unwrap();
        old.execute(&receive(&mut channel, &execute(1, 3)), valid_clock, Some(1), |_| outcome)
            .unwrap();

        let mut unavailable = close(4);
        *unavailable.last_mut().unwrap() = 1;
        old.close(&receive(&mut channel, &unavailable)).unwrap();
        let cutoff = old.cutoff_sequence().unwrap();
        let range = old.residual_mapping(key(1)).unwrap();
        assert!(old.prepare_mapping_successor(old.binding).is_err());
        let pinned = old.acquire(old.published().generation).unwrap();
        old.record_mapping_revoked(r(2), n(5), key(1), range).unwrap();
        assert!(old.prepare_mapping_successor(old.binding).is_err());
        old.release(pinned).unwrap();

        if matches!(outcome, Handoff::Unknown) {
            assert!(old.prepare_mapping_successor(old.binding).is_err());
            assert!(old.mapping_stop(old.binding).is_err());
            assert_eq!(old.current_stop_digest(), None);
            assert_eq!(old.status(key(1)), Some(PermitState::Unknown));
            continue;
        }

        let (_, proof) = old.mapping_stop(old.binding).unwrap();
        let (candidate, bytes) = resume_candidate(&old, 5);
        let mut retired = None;
        old.commit_successor(&receive(&mut channel, &bytes), candidate, &mut retired, proof).unwrap();
        let mut next = old;
        let old = retired.unwrap();

        assert_eq!(next.execute(&receive(&mut channel, &execute(1, 6)), valid_clock, Some(1),
            |_| panic!("旧発行を再実行した")), Err(ControlError::Denied));
        let old_control = frame(3, 7, &[0x84, 0x82, 3, 1, 0x82, 2, 1, 6, 0]);
        assert_eq!(next.close(&receive(&mut channel, &old_control)), Err(ControlError::Denied));
        assert_eq!(next.phase(), ScopePhase::Ready);
        assert_eq!(old.cutoff_sequence(), Some(cutoff));
        assert_eq!(old.status(key(1)), Some(PermitState::HandedOff));
        assert_eq!(old.residual_mapping(key(1)), None);
    }
}

#[test]
fn late_completion_invalidates_measured_stop_before_publication() {
    let mut state = scope::<1, 64>();
    let mut channel = channel();
    activate(&mut state, &mut channel);
    state.register(&receive(&mut channel, &register(1, 1, 2)), validate).unwrap();
    state.execute(&receive(&mut channel, &execute(1, 3)), valid_clock, Some(1), |_| Handoff::HandedOff)
        .unwrap();

    let mut unavailable = close(4);
    *unavailable.last_mut().unwrap() = 1;
    state.close(&receive(&mut channel, &unavailable)).unwrap();
    let range = state.residual_mapping(key(1)).unwrap();
    state.record_mapping_revoked(r(2), n(5), key(1), range).unwrap();
    let (_, proof) = state.mapping_stop(state.binding).unwrap();
    let (candidate, bytes) = resume_candidate(&state, 5);

    state.record_completion(key(1), n(5), [9; 32]).unwrap();
    assert_eq!(state.current_stop_digest(), None);
    assert!(state.mapping_stop(state.binding).is_err());

    let mut retired = None;
    let request = receive(&mut channel, &bytes);
    assert!(state.commit_successor(&request, candidate, &mut retired, proof).is_err());
    assert!(retired.is_none());
    assert_eq!(state.phase(), ScopePhase::Blocked);
    assert_eq!(state.status(key(1)), Some(PermitState::Done));
}

#[test]
fn resumed_mapping_rejects_old_permits_and_control_ids() {
    let mut old = scope::<1, 64>();
    let mut channel = channel();
    activate(&mut old, &mut channel);
    old.register(&receive(&mut channel, &register(1, 1, 2)), validate).unwrap();

    let mut unavailable = close(3);
    *unavailable.last_mut().unwrap() = 1;
    old.close(&receive(&mut channel, &unavailable)).unwrap();
    old.record_stopped(r(2), n(5)).unwrap();

    let (_, proof) = old.mapping_stop(old.binding).unwrap();
    let (candidate, bytes) = resume_candidate(&old, 4);
    let mut retired = None;
    old.commit_successor(&receive(&mut channel, &bytes), candidate, &mut retired, proof).unwrap();
    let mut next = old;
    let old = retired.unwrap();

    let revision = next.published().generation;

    // 新しい連番で旧世代の要求を送る。転送層の重複排除だけに頼らない。
    assert_eq!(
        next.register(&receive(&mut channel, &register(1, 1, 5)), validate),
        Err(ControlError::Denied)
    );
    assert_eq!(
        next.execute(&receive(&mut channel, &execute(1, 6)), valid_clock, Some(1), |_| {
            panic!("旧世代の計画が発行された")
        }),
        Err(ControlError::Denied)
    );

    let old_control = frame(3, 7, &[0x84, 0x82, 3, 1, 0x82, 2, 1, 6, 0]);
    assert_eq!(next.close(&receive(&mut channel, &old_control)), Err(ControlError::Denied));
    assert_eq!(next.published().generation, revision);
    assert_eq!(next.phase(), ScopePhase::Ready);
    assert_eq!(next.status(key(1)), None);
    assert_eq!(old.status(key(1)), Some(PermitState::Cancelled));
    assert_eq!(old.stop_phase(), Some(StopPhase::Stopped));
}

fn final_publication(version: u64) -> (FrozenCandidate, Vec<u8>) {
    let mut candidate = measured();
    candidate.expected_generation = n(version);
    let mut payload = vec![0x86, 0x1b];
    payload.extend(candidate.expected_generation.get().to_be_bytes());
    payload.extend_from_slice(&publish(1, 1)[26..]);
    (candidate, payload)
}

#[test]
fn only_one_scope_can_reserve_the_last_flush_ticket() {
    use core::sync::atomic::AtomicU64;
    use std::sync::Barrier;

    let tickets = AtomicU64::new(u64::MAX - 1);
    let start = Barrier::new(2);
    let register_last = |control, cpu| {
        let mut state = scope::<1, 64>();
        state.binding.control = r(control);
        let mut channel = channel();
        activate(&mut state, &mut channel);
        let revision = state.published().generation;
        let data = register(1, 9, 2);
        let request = receive(&mut channel, &data);
        start.wait();
        let result = state.register_with_counter(&request, validate, &tickets);
        if result == Err(ControlError::Limit) {
            assert_eq!(state.published().generation, revision);
            assert_eq!(state.status(key(1)), None);
            assert_eq!(state.phase(), ScopePhase::Ready);
            return false;
        }

        assert_eq!(result, Ok(PermitState::Reserved));
        state.execute(&receive(&mut channel, &execute(1, 3)), valid_clock, Some(1), |_| Handoff::HandedOff).unwrap();
        state.block();
        assert_eq!(state.defer_mapping_flush(r(2), n(5), cpu, |_| ()), Ok(1));
        let ticket = state.flush_ticket(cpu).unwrap();
        let range = state.residual_mapping(key(1)).unwrap();
        assert_eq!(state.complete_mapping_flush(cpu, ticket, |item| item == range), Ok(1));
        assert_eq!(state.stop_phase(), Some(StopPhase::Stopped));
        true
    };

    std::thread::scope(|threads| {
        let peer = threads.spawn(|| register_last(3, None));
        let local = register_last(6, Some(2));
        assert_ne!(local, peer.join().unwrap());
    });
}

#[test]
fn exhausted_revision_preserves_the_last_flush_ticket() {
    use core::sync::atomic::{AtomicU64, Ordering};

    let tickets = AtomicU64::new(u64::MAX - 1);
    let (candidate, payload) = final_publication(u64::MAX - 1);
    let mut state = ControlScope::<1, 64>::new(scope::<1, 64>().binding, candidate.expected_generation);
    state.activate_initialized().unwrap();
    let mut channel = channel();
    let data = frame(7, 1, &payload);
    state.publish(&receive(&mut channel, &data), candidate, || None, None).unwrap();

    let data = register(1, 9, 2);
    let request = receive(&mut channel, &data);
    let result = state.register_with_counter(&request, |_, plan| validate(measured(), plan), &tickets);
    assert_eq!(result, Err(ControlError::Limit));
    assert_eq!(state.phase(), ScopePhase::Blocked);
    assert_eq!(state.status(key(1)), None);
    assert_eq!(tickets.load(Ordering::Relaxed), u64::MAX - 1);
}

#[test]
fn publication_and_stop_at_the_last_revision_never_reopen_the_gate() {
    let binding = scope::<1, 64>().binding;
    let (candidate, payload) = final_publication(u64::MAX - 1);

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
fn final_revision_drains_issued_pages_while_the_reader_keeps_its_view() {
    let binding = scope::<2, 64>().binding;
    let (candidate, payload) = final_publication(u64::MAX - 4);

    let mut state = ControlScope::<2, 64>::new(binding, candidate.expected_generation);
    state.activate_initialized().unwrap();
    let mut channel = channel();
    let data = frame(7, 1, &payload);
    state.publish(&receive(&mut channel, &data), candidate, || None, None).unwrap();
    for step in 1..=2 {
        let data = register(step, 9, u64::from(step) + 1);
        let range = crate::memory::EffectGuestRange::new(0x32000 + 4096 * u64::from(step), 4096).unwrap();
        state.register(&receive(&mut channel, &data), |published, plan| {
            assert_eq!(published, candidate);
            assert_eq!(plan.contract, "memory.map_region.v1");
            assert_eq!(plan.key, key(u32::from(step)));
            Some(ValidatedPlan { mapping: Some(range), deadline: None })
        }).unwrap();
    }

    let first = execute(1, 4);
    state.execute(&receive(&mut channel, &first), || None, None, |_| Handoff::Unknown).unwrap();
    let reader = state.acquire(NonZeroU64::MAX).unwrap();
    let second = execute(2, 5);
    let result = state.execute(&receive(&mut channel, &second), || None, None,
        |_| panic!("世代枯渇後の引き渡し"));
    assert_eq!(result, Err(ControlError::Limit));
    assert!(state.permanent_closed());
    assert_eq!(state.cutoff_sequence(), Some(NonZeroU64::MAX));
    assert_eq!(state.status(key(2)), Some(PermitState::Cancelled));

    let range = state.residual_mapping(key(1)).unwrap();
    assert_eq!(state.record_stopped(r(2), n(5)), Err(ControlError::Conflict));
    state.record_mapping_revoked(r(2), n(5), key(1), range).unwrap();
    assert_eq!(state.stop_phase(), Some(StopPhase::Stopped));
    assert_eq!(state.residual_mapping(key(1)), None);

    let old = state.view(endpoint(), reader).unwrap();
    assert_eq!(old.plan(key(1)).unwrap().live_mapping, Some(range));
    assert_eq!(old.plan(key(2)).unwrap().state, PermitState::Reserved);
    state.release(reader).unwrap();
    assert_eq!(state.acquire(NonZeroU64::MAX), Err(ControlError::Conflict));
    assert!(state.prepare_mapping_successor(binding).is_err());
    assert_eq!(state.published().generation, NonZeroU64::MAX);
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

    let pinned = scope.acquire(n(5)).unwrap();
    let range = crate::memory::EffectGuestRange::new(0x33000, 8192).unwrap();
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

    // 遅れて届いた完了通知は、旧世代の割り当てを解除する証拠にはならない。
    scope.record_completion(key(1), n(5), [7; 32]).unwrap();
    assert_eq!(scope.residual_mapping(key(1)), Some(range));
    assert_eq!(scope.record_stopped(r(2), n(5)), Err(ControlError::Conflict));
    scope.record_mapping_revoked(r(2), n(5), key(1), range).unwrap();
    assert_eq!(scope.residual_mapping(key(1)), None);
    assert_eq!(scope.stop_phase(), Some(StopPhase::Stopped));
    assert_eq!(scope.published().candidate, Some(replacement));

    let old = scope.view(endpoint(), pinned).unwrap();
    assert_eq!(old.published().candidate, Some(measured()));
    assert_eq!(old.phase(), ScopePhase::Ready);
    assert_eq!(old.plan(key(1)).unwrap().state, PermitState::Unknown);
    assert_eq!(old.plan(key(1)).unwrap().live_mapping, Some(range));
    assert_eq!(old.plan(key(2)).unwrap().state, PermitState::Reserved);
    scope.release(pinned).unwrap();
    assert!(scope.view(endpoint(), pinned).is_none());
}

fn mapping_row(source: &mut Vec<u8>, operation: u8, epoch: u8, arguments: &[u8], envelope: &[u8]) {
    source.extend([0x8e, 0x82, operation, epoch, 1, epoch, 0x74]);
    source.extend(b"memory.map_region.v1");
    source.extend([
        0x82, 1, 1, 0x82, 2, 1, 0xf6, 0x82, 0x82, 0x82, 8, 1, 1, 0x82, 0x82, 10, 1, 2, 0x88,
    ]);
    for id in 11..=18 {
        source.extend([0x82, 0x82, id, 1, epoch]);
    }
    source.extend([0xf6, 0x58, 32]);
    source.extend(<sha2::Sha256 as sha2::Digest>::digest(arguments));
    source.extend(envelope);
    source.extend([0x82, 9, epoch, 0]);
}

fn window_source(profile: &MappingProfile<'_>, pages: &[u8]) -> Vec<u8> {
    let epoch = profile.issue_epoch.get() as u8;
    let mut source = Vec::new();
    let mut rows = Vec::new();
    if pages.len() > 1 {
        source.push(0x80 + pages.len() as u8);
    }
    for (index, &page) in pages.iter().enumerate() {
        let mut args = vec![0x86, 0x82, 3, 1, 0x82, 2, 1, 0x1a, 0, 3, 0x20 + page * 16, 0];
        let mut envelope = vec![0x87, 0x82, 1, 1];
        let offset = if page == 0 { vec![0] } else { vec![0x19, page * 16, 0] };
        args.extend(&offset);
        envelope.extend(offset);
        args.extend([0x19, 0x10, 0, 1]);
        envelope.extend([0x19, 0x10, 0, 1, 0, 0x82, 1, 1, 0xf6]);
        mapping_row(&mut rows, 7 + index as u8, epoch, &args, &envelope);
        source.extend(args);
    }
    source.extend([0x83, 0x88]);
    for (gate, class) in profile.gates {
        source.extend([0x83, 0x82, gate.id.get() as u8, 1, epoch, *class]);
    }
    source.push(0x80 + pages.len() as u8);
    source.extend(rows);
    source.push(0x80);
    source
}

fn with_mapping_profile(test: impl FnOnce(MappingProfile<'_>)) {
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
    test(profile);
}

fn logical_stop_row() -> Vec<u8> {
    let mut row = b"\x8a\x6bipm.stop.v4".to_vec();
    row.extend([11, 1, 3, 0, 0, 2, 3, 0x87, 21, 1, 20, 1, 3, 5, 1, 0x87, 22, 1, 0x18, 24, 1, 23, 7, 1]);
    row
}

#[test]
fn logical_stop_preserves_the_first_cutoff_and_accumulates_causes() {
    let mut slot = LogicalSlot::new(n(11), endpoint());
    let mut row = logical_stop_row();
    for (i, value) in [(12, b'3'), (20, 0x85), (28, 0x85), (27, 0), (27, 2), (36, 4), (36, 5), (36, 9)] {
        let mut malformed = row.clone();
        malformed[i] = value;
        assert!(slot.record(&malformed).is_err(), "位置 {i}");
    }

    let first = slot.record(&row).unwrap();
    row[25] = 4;
    row[27] = 3;
    row[36] = 3;
    let combined = slot.record(&row).unwrap();
    assert_ne!(first, combined);

    for (i, value) in [(26, 4), (26, 6), (27, 1), (35, 6), (35, 8), (36, 1)] {
        let mut changed = row.clone();
        changed[14] += 1;
        changed[i] = value;
        assert_eq!(slot.record(&changed), Err(WireError::ReplayedSequence), "位置 {i}");
        assert_eq!(slot.record(&row), Ok(combined));
    }

    let mut exhausted = LogicalSlot::new(n(11), endpoint());
    row.splice(35..36, [0x1b, 255, 255, 255, 255, 255, 255, 255, 255]);
    assert!(exhausted.record(&row).is_err());
    *row.last_mut().unwrap() = 5;
    let initial = exhausted.record(&row).unwrap();
    *row.last_mut().unwrap() = 7;
    assert_ne!(exhausted.record(&row).unwrap(), initial);
}

#[test]
fn logical_stop_retains_both_scopes_and_rejects_rollback() {
    let mut row = logical_stop_row();
    let mut slot = None;
    let record = |slot: &mut Option<LogicalStop>, data: &[u8]| LogicalStop::record(slot, n(11), data);
    let first = record(&mut slot, &row).unwrap();
    assert_eq!(record(&mut slot, &row), Ok(first));
    let original = slot;
    for (i, value) in [(13, 10), (14, 0), (15, 4), (16, 1), (17, 1), (18, 3), (19, 7),
                       (21, 22), (22, 2), (23, 24), (25, 2), (29, 21), (32, 25), (34, 22)] {
        let mut changed = row.clone();
        changed[i] = value;
        assert!(record(&mut slot, &changed).is_err(), "位置 {i}");
        assert_eq!(slot, original);
    }
    let before = row.clone();
    row[14] = 2;
    assert_ne!(record(&mut slot, &row).unwrap(), first);
    assert!(record(&mut slot, &before).is_err());

    let stopped = row.clone();
    row[15..18].copy_from_slice(&[4, 7, 1]);
    assert!(record(&mut None, &row).is_err());
    let repaired = record(&mut slot, &row).unwrap();
    assert!(record(&mut slot, &stopped).is_err());
    row[16] = 8;
    assert!(record(&mut slot, &row).is_err());
    row[16] = 7;
    assert_eq!(record(&mut slot, &row), Ok(repaired));

    let mut table = vec![
        0x83, 0x83, 0x83, 0x82, 11, 1, 1, 0,
        0x83, 0x82, 21, 1, 8, 6, 0x83, 0x82, 22, 1, 8, 6, 0x80,
        0x82, 0x85, 0x82, 21, 1, 7, 8, 0x82, 20, 1, 0x58, 32,
    ];
    table.extend(repaired);
    table.extend([0x85, 0x82, 22, 1, 7, 8, 0x82, 0x18, 24, 1, 0x58, 32]);
    table.extend(repaired);
    assert!(original.unwrap().verify_resume(n(1), &table).is_err());
    assert_eq!(slot.unwrap().verify_resume(n(1), &table), Ok(()));
    assert!(slot.unwrap().verify_resume(n(2), &table).is_err());
    assert!(slot.unwrap().verify_resume(n(1), &table[21..]).is_err());
    for index in [0, 1, 4, 5, 6, 7, 10, 12, 13, 16, 18, 19, 20, 24, 26, 27, 29, 33, 67, 69, 70, 77] {
        let mut changed = table.clone();
        changed[index] ^= 1;
        assert!(slot.unwrap().verify_resume(n(1), &changed).is_err());
    }

    row[14] += 1;
    assert_ne!(record(&mut slot, &row).unwrap(), repaired);
    assert!(slot.unwrap().verify_resume(n(1), &table).is_err());
}

#[test]
fn logical_publication_binds_both_gates_and_the_rebuilt_state() {
    let mut slot = LogicalSlot::new(n(11), endpoint());
    let mut lost = LogicalSlot::new(n(11), endpoint());
    let mut stop = logical_stop_row();
    stop[27] = 3;
    stop[36] = 3;
    slot.record(&stop).unwrap();
    lost.record(&stop).unwrap();
    stop[15..18].copy_from_slice(&[4, 7, 1]);
    let digest = slot.record(&stop).unwrap();
    assert_eq!(lost.record(&stop).unwrap(), digest);

    let mut projection = vec![
        0x83, 0x83, 0x83, 0x82, 11, 1, 1, 0,
        0x83, 0x82, 21, 1, 8, 6, 0x83, 0x82, 22, 1, 8, 6, 0x80,
        0x82, 0x85, 0x82, 21, 1, 7, 8, 0x82, 20, 1, 0x58, 32,
    ];
    projection.extend(digest);
    projection.extend([0x85, 0x82, 22, 1, 7, 8, 0x82, 0x18, 24, 1, 0x58, 32]);
    projection.extend(digest);
    let mut state = b"\x89\x6dipm.resume.v2".to_vec();
    state.extend([11, 0x58, 32]);
    state.extend(digest);
    state.extend([5, 8, 0, 0, 0x83, 7, 10, 20, 0x81, 0x87, 0x82, 1, 1, 1, 0, 0x83, 0xf6, 0xf6, 0xf6, 0, 1, 2]);

    for index in [15, 18, 50, 51, 54, 58, 59, 62, 63, 65, 70] {
        let mut changed = state.clone();
        changed[index] ^= 1;
        assert!(slot.seal(n(1), &projection, &changed).is_none(), "位置 {index}");
    }
    let candidate = slot.seal(n(1), &projection, &state).unwrap();
    let mut payload = vec![0x86, 4, 0x82, 0x18, 25, 8, 0x58, 32];
    payload.extend(candidate.digest);
    payload.extend([0x82, 0x18, 26, 8, 0x58, 32]);
    payload.extend(candidate.projection_digest);
    payload.extend([0x83, 7, 10, 20]);
    let limit = Deadline { clock_epoch: n(7), not_before: 10, expires_at: 20 };
    let clock = || Some(TimedBoundary { sample: valid_clock().unwrap(), max_delay: 1 });
    let mut channel = channel();
    let mut changed = payload.clone();
    changed[8] ^= 1;
    let mismatch = frame(7, 1, &changed);
    let invalid = receive(&mut channel, &mismatch);
    assert_eq!(slot.publish(invalid, n(1), |_| Ok(Some(limit)), clock), Err(ControlError::Conflict));

    // 申請と最終認可の両方が期限を外しても、固定時の有効期間を越えられない。
    let mut unlimited = payload[..payload.len() - 4].to_vec();
    unlimited.push(0xf6);
    let message = frame(7, 2, &unlimited);
    let omitted = receive(&mut channel, &message);
    assert_eq!(slot.publish(omitted, n(1), |_| Ok(None), clock), Err(ControlError::Denied));
    let mut extended = payload.clone();
    *extended.last_mut().unwrap() = 21;
    let message = frame(7, 3, &extended);
    let longer = receive(&mut channel, &message);
    let changed = Deadline { expires_at: 21, ..limit };
    assert_eq!(slot.publish(longer, n(1), |_| Ok(Some(changed)), clock), Err(ControlError::Denied));

    let messages: Vec<_> = (4..=10).map(|seq| frame(7, seq, &payload)).collect();
    let mut messages = messages.iter();
    let mut request = || receive(&mut channel, messages.next().unwrap());
    assert_eq!(slot.publish(request(), n(2), |_| Ok(Some(limit)), clock), Err(ControlError::Conflict));
    assert_eq!(slot.publish(request(), n(1), |_| Err(ControlError::Denied), clock), Err(ControlError::Denied));
    assert_eq!(slot.publish(request(), n(1), |_| Ok(None), clock), Err(ControlError::Denied));
    // 同一の停止記録から独立した二つの公開枠を作り、時計喪失と余裕不足を区別する。
    assert_eq!(lost.seal(n(1), &projection, &state), Some(candidate));
    assert_eq!(lost.publish(request(), n(1), |_| Ok(Some(limit)), || None), Err(ControlError::ClockUnavailable));
    let late = || Some(TimedBoundary { sample: valid_clock().unwrap(), max_delay: 3 });
    assert_eq!(slot.publish(request(), n(1), |_| Ok(Some(limit)), late), Err(ControlError::OutsideWindow));
    assert!(slot.published(n(1)).is_none());

    let expected = (state.clone(), projection.clone());
    state.fill(0);
    projection.fill(0);
    let reply = slot.publish_from_ipm(request(), n(1), clock);
    let mut committed = vec![0x82, 0, 0x85, 5];
    committed.extend_from_slice(&payload[2..payload.len() - 4]);
    assert_eq!(reply.as_bytes(), frame(6, 9, &committed));
    let result = PublishedState { generation: n(5), candidate: Some(candidate) };
    assert_eq!(slot.published(n(1)), Some((result, expected.0.as_slice(), expected.1.as_slice())));
    assert!(slot.verify_published(n(2), &expected.1, &expected.0).is_none());
    assert!(slot.verify_published(n(1), &projection, &expected.0).is_none());
    assert!(slot.verify_published(n(1), &expected.1, &state).is_none());
    assert_eq!(slot.verify_published(n(1), &expected.1, &expected.0), Some(candidate));
    assert!(slot.published(n(2)).is_none());
    let denied = slot.publish_reply(request(), n(1), |_| Ok(Some(limit)), clock);
    assert_eq!(denied.as_bytes(), frame(6, 10, &[0x82, 1, 0xf6]));

    assert!(slot.record(&stop).is_err());
    assert!(slot.published(n(1)).is_some());

    // 公開応答を失った側は、再発行せずに両方の参照とダイジェストを確認できる。
    let mut descriptor = vec![0x82, 0, 0x88, 11, 5];
    descriptor.extend_from_slice(&payload[2..payload.len() - 4]);
    descriptor.extend([0xf4, 0xf4]);
    let inspect = |slot: &LogicalSlot, channel: &mut ControlEndpoint, sequence, epoch| {
        let message = frame(8, sequence, &[0x80]);
        slot.status(receive(channel, &message), epoch).unwrap()
    };
    assert_eq!(inspect(&slot, &mut channel, 11, Some(n(1))).as_bytes(), frame(6, 11, &descriptor));
    let closed = descriptor.len() - 2;
    descriptor[closed] = 0xf5;
    assert_eq!(inspect(&slot, &mut channel, 12, None).as_bytes(), frame(6, 12, &descriptor));

    // 別の制御先や旧世代を使う遮断は拒否する。正しい遮断を繰り返しても記述子は残る。
    for (seq, target, epoch, status) in [(13, 22, 8, 1), (14, 21, 7, 1), (15, 21, 8, 0), (16, 21, 8, 0)] {
        let message = frame(3, seq, &[0x84, 0x82, 20, 1, 0x82, target, 1, epoch, 0]);
        let reply = slot.close_reply(receive(&mut channel, &message));
        assert_eq!(reply.as_bytes(), frame(6, seq, &[0x82, status, 0xf6]));
        assert_eq!(slot.published(n(1)).is_some(), status != 0);
    }
    assert_eq!(inspect(&slot, &mut channel, 17, Some(n(1))).as_bytes(), frame(6, 17, &descriptor));

    stop[14..18].copy_from_slice(&[2, 5, 0, 0]);
    // 公開後に権限を発行せず退役しても、元の境界と原因を失ってはならない。
    for (i, value) in [(26, 6), (27, 1), (35, 0), (36, 1)] {
        let mut changed = stop.clone();
        changed[i] = value;
        assert_eq!(slot.record(&changed), Err(WireError::ReplayedSequence));
    }
    stop[25] = 4;
    assert!(slot.record(&stop).is_err());
    stop[24] = 8;
    assert!(slot.record(&stop).is_err());
    stop[33] = 8;

    // 新世代では発行通番と原因だけを初期化できる。
    stop[26..28].copy_from_slice(&[0, 1]);
    stop[35..37].copy_from_slice(&[0, 1]);
    let mut rollback = stop.clone();
    rollback[34] -= 1;
    assert!(slot.record(&rollback).is_err());
    slot.record(&stop).unwrap();
    let mut old = stop.clone();
    old[24] = 1;
    old[33] = 1;
    assert!(slot.record(&old).is_err());
    assert!(slot.published(n(1)).is_none());
    assert!(slot.verify_published(n(1), &expected.1, &expected.0).is_none());
    assert_eq!(inspect(&slot, &mut channel, 18, Some(n(1))).as_bytes(), frame(6, 18, &descriptor));
    stop[15..18].copy_from_slice(&[6, 7, 2]);
    assert!(slot.record(&stop).is_err());
    stop[16] = 8;
    slot.record(&stop).unwrap();
    assert_eq!(inspect(&slot, &mut channel, 19, Some(n(1))).as_bytes(), frame(6, 19, &descriptor));
    assert!(slot.published(n(1)).is_none());

    // 新しい要求番号と正常な標本だけでは、時計を失った公開枠を復帰させない。
    let retry = frame(7, 20, &payload);
    let attempt = receive(&mut channel, &retry);
    assert_eq!(lost.publish(attempt, n(1), |_| Ok(Some(limit)), clock), Err(ControlError::ClockUnavailable));
    assert!(lost.published(n(1)).is_none());
}

#[test]
fn resume_requires_every_registered_stop_in_order() {
    use super::resume::{verify, StoppedGate};

    let read = [0x31; 32];
    let write = [0x72; 32];
    let check_table = |bytes: &[u8], second_gate: Reference, second_digest: &[u8; 32], successor| {
        let registered = [(r(5), r(20), &read), (second_gate, r(24), second_digest)];
        let expected = registered.iter().map(|&(gate, control, digest)| StoppedGate {
            gate,
            control,
            digest,
            epoch: n(7),
            successor,
        });
        verify(cbor::Decoder::new(bytes), expected)
    };
    let check = |bytes: &[u8]| check_table(bytes, r(6), &write, n(8));

    let mut table = vec![0x82, 0x85, 0x82, 5, 1, 7, 8, 0x82, 20, 1, 0x58, 32];
    table.extend(read);
    let second = table.len();
    table.extend([0x85, 0x82, 6, 1, 7, 8, 0x82, 0x18, 24, 1, 0x58, 32]);
    table.extend(write);
    assert_eq!(check(&table), Ok(()));

    // 先頭が正しくても、後続の欠落・別の停止証拠・余分なデータを認めない。
    for end in 0..table.len() {
        assert!(check(&table[..end]).is_err());
    }
    for i in 0..table.len() {
        table[i] ^= 1;
        assert!(check(&table).is_err(), "再開表の変更を受理した位置 {i}");
        table[i] ^= 1;
    }
    let mut duplicate = table[..second].to_vec();
    duplicate.extend(&table[1..second]);
    assert!(check(&duplicate).is_err());
    let mut extra = table.clone();
    extra.push(0x80);
    assert!(check(&extra).is_err());

    // IPM の論理停止記録は照会と変更を一緒に計測する。制御参照は別々に照合する。
    table[second + 12..].copy_from_slice(&read);
    assert!(check(&table).is_err());
    assert!(check_table(&table, r(6), &read, n(8)).is_ok());
    table[second + 2] = 5;
    assert!(check_table(&table, r(5), &read, n(8)).is_err());
    table[second + 2] = 6;
    table[6] = 9;
    table[second + 5] = 9;
    assert!(check_table(&table, r(6), &read, n(9)).is_err());
}

#[test]
fn mapping_retry_binds_only_the_last_range_in_the_next_epoch() {
    with_mapping_profile(|mut profile| {
        profile.length = 3 * 4096;
        let first = profile.seal_next::<768>(&window_source(&profile, &[0]), 3, None).unwrap();
        let old = profile.seal_next(&window_source(&profile, &[0, 1]), 3, Some(&first)).unwrap();
        let evidence = [0x67; 32];
        let (digest, projection_digest) = old.digests();
        let proof = MappingStop {
            binding: ScopeBinding {
                issue_epoch: n(1),
                control: r(9),
                stop_reservation: r(9),
                ..scope::<1, 64>().binding
            },
            revision: n(4),
            candidate: FrozenCandidate { digest, projection_digest, ..measured() },
            digest: evidence,
        };
        profile.key.operation.generation = n(2);
        profile.issue_epoch = n(2);
        profile.reservation.generation = n(2);
        let retry = |page| {
            let mut source = window_source(&profile, &[page]);
            source.pop();
            source.push(0x88);
            for (gate, _) in profile.gates {
                source.extend([0x85, 0x82, gate.id.get() as u8, 1, 1, 2, 0x82, 9, 1, 0x58, 32]);
                source.extend(evidence);
            }
            source
        };
        let seal = |source: &[u8]| profile.seal_retry(source, &old, proof);
        assert!(seal(&retry(0)).is_err());
        assert!(seal(&retry(2)).is_err());
        let ordinary = window_source(&profile, &[1]);
        assert!(seal(&ordinary).is_err());
        let mut source = retry(1);
        assert!(profile.seal_window::<768>(&source).is_err());
        let mut stale = proof;
        stale.digest = [0; 32];
        assert!(profile.seal_retry(&source, &old, stale).is_err());
        stale = proof;
        stale.binding.control = r(8);
        assert!(profile.seal_retry(&source, &old, stale).is_err());
        for i in ordinary.len() - 1..source.len() {
            source[i] ^= 1;
            assert!(seal(&source).is_err(), "再開表の変更を受理した位置 {i}");
            source[i] ^= 1;
        }
        let bound = seal(&source).unwrap();
        assert_eq!(bound.retry_of(), Some(proof));

        // 新しい登録と再開表の内部だけで整合しても、旧ゲートの役割は置換できない。
        let mut gates = profile.gates.to_vec();
        gates[4].1 = 4;
        gates[5].1 = 3;
        let changed = MappingProfile { gates: &gates, ..profile };
        let mut changed_source = window_source(&changed, &[1]);
        changed_source.pop();
        changed_source.extend_from_slice(&source[ordinary.len() - 1..]);
        assert!(changed.seal_retry(&changed_source, &old, proof).is_err());
    });
}

#[test]
fn mapping_window_only_appends_disjoint_rows_within_the_boot_limit() {
    with_mapping_profile(|mut profile| {
        profile.length = 3 * 4096;
        let source = |pages: &[u8]| window_source(&profile, pages);
        let single = profile.seal_window::<768>(&source(&[1])).unwrap();
        assert!(profile.seal_next(&source(&[1, 0]), 3, Some(&single)).is_err());
        let first = profile.seal_next::<768>(&source(&[1]), 3, None).unwrap();
        let wider = MappingProfile { length: 4 * 4096, ..profile };
        assert!(wider.seal_next(&source(&[1, 3]), 3, Some(&first)).is_err());
        assert!(profile.seal_window::<768>(&source(&[1, 0])).is_err());
        assert!(profile.seal_next(&source(&[1, 0]), 1, Some(&first)).is_err());
        assert!(profile.seal_next(&source(&[1, 0]), 4, Some(&first)).is_err());
        for pages in [&[1, 1][..], &[0, 1], &[1, 3], &[1, 0, 2]] {
            assert!(profile.seal_next(&source(pages), 3, Some(&first)).is_err());
        }

        let second = profile.seal_next(&source(&[1, 0]), 3, Some(&first)).unwrap();
        let mut all = source(&[1, 0, 2]);
        let third = profile.seal_next(&all, 3, Some(&second)).unwrap();
        assert_ne!(second.digests(), third.digests());
        assert!(profile.seal_next(&all, 3, Some(&third)).is_err());
        for i in 0..all.len() {
            all[i] ^= 1;
            assert!(profile.seal_next(&all, 3, Some(&second)).is_err(), "offset {i}");
            all[i] ^= 1;
        }
    });
}

#[test]
fn checks_mapping_projection_and_every_field_of_the_registered_plan() {
    with_mapping_profile(check_single_mapping);
}

fn check_single_mapping(profile: MappingProfile<'_>) {
    let arguments = [
        0x86, 0x82, 3, 1, 0x82, 2, 1, 0x1a, 0, 3, 0x20, 0, 0, 0x19, 0x10, 0, 1,
    ];
    let envelope = [0x87, 0x82, 1, 1, 0, 0x19, 0x10, 0, 1, 0, 0x82, 1, 1, 0xf6];
    let mut source = window_source(&profile, &[0]);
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
    for causes in [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
        // 失効・結果不明・期限到来の各順列に、故障を全位置で挿入する。
        for position in 0..=causes.len() {
            let mut order = causes.to_vec();
            order.insert(position, 0xf6);
            check_stop_order(&order);
        }
    }
}

fn check_stop_order(causes: &[u8]) {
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
    let bit = |cause: u8| 1u64 << if cause == 0xf6 { 63 } else { cause };
    let mut expected = 0;
    for (i, &cause) in causes.iter().enumerate() {
        expected |= bit(cause);
        let mut data = close(i as u64 + 4);
        *data.last_mut().unwrap() = cause;
        let request = receive(&mut channel, &data);
        state.close(&request).unwrap();
        let revision = state.published().generation;
        if i == 0 {
            pinned = Some(state.acquire(revision).unwrap());
        }
        state.close(&request).unwrap();
        assert_eq!(state.stop_causes(), expected);
        assert_eq!(state.stop_phase(), Some(StopPhase::Blocked));
        assert_eq!(state.record_stopped(r(2), n(5)), Err(ControlError::Conflict));
        assert_eq!(state.published().generation, revision);
        assert_eq!(state.cutoff_sequence(), Some(issued));
        assert_eq!(state.residual_mapping(key(1)), Some(range));
    }
    let view = state.view(endpoint(), pinned.unwrap()).unwrap();
    assert_eq!(view.stop_causes(), bit(causes[0]));

    let revision = state.published().generation;
    state.block();
    assert_eq!(state.published().generation, revision);
    assert_eq!(state.stop_causes(), (1 << 63) | 7);
    assert_eq!(state.record_stopped(r(2), n(6)), Err(ControlError::Denied));
    assert_eq!(state.residual_mapping(key(1)), Some(range));
    state.record_mapping_revoked(r(2), n(5), key(1), range).unwrap();
    assert_eq!(state.residual_mapping(key(1)), None);
    assert_eq!(state.cutoff_sequence(), Some(issued));
}

#[test]
fn expiry_at_capacity_preserves_each_issued_range_and_later_causes() {
    use crate::memory::EffectGuestRange;

    let mut state = scope::<3, 64>();
    let mut channel = channel();
    activate(&mut state, &mut channel);
    let ranges = [
        EffectGuestRange::new(0x33000, 8192).unwrap(),
        EffectGuestRange::new(0x37000, 4096).unwrap(),
    ];
    for (index, &range) in ranges.iter().enumerate() {
        let data = register(index as u8 + 1, 9, index as u64 + 2);
        state.register(&receive(&mut channel, &data), |candidate, plan| {
            let mut row = validate(candidate, plan)?;
            row.mapping = Some(range);
            Some(row)
        }).unwrap();
    }
    let last = timed_register(3, 9, 4);
    state.register(&receive(&mut channel, &last), validate_timed).unwrap();

    for (step, result) in [(1, Handoff::Unknown), (2, Handoff::HandedOff)] {
        let data = execute(step, u64::from(step) + 4);
        state.execute(&receive(&mut channel, &data), valid_clock, Some(1), |_| result).unwrap();
    }

    let issued = state.published().generation;
    let pinned = state.acquire(issued).unwrap();
    let extra = register(4, 9, 7);
    assert_eq!(state.register(&receive(&mut channel, &extra), |_, _| panic!("予約枠不足")),
        Err(ControlError::Limit));
    assert_eq!(state.published().generation, issued);

    let expired = || Some(ClockSample { epoch: n(7), earliest: 18, latest: 20 });
    assert_eq!(state.execute(&receive(&mut channel, &timed_execute(3, 8)), expired, Some(0),
        |_| panic!("期限後の引き渡し")), Err(ControlError::OutsideWindow));
    assert_eq!(state.stop_causes(), 1 << 2);
    assert_eq!(state.permit_status(key(3)), Some((PermitState::Cancelled, false)));
    assert_eq!(state.residual_mapping(key(3)), None);

    state.close(&receive(&mut channel, &close(9))).unwrap();
    state.record_mapping_revoked(r(2), n(5), key(2), ranges[1]).unwrap();
    state.block();
    assert_eq!(state.stop_causes(), (1 << 63) | (1 << 2) | 1);
    assert_eq!(state.cutoff_sequence(), Some(issued));
    assert_eq!(state.residual_mapping(key(2)), None);
    assert_eq!(state.residual_mapping(key(1)), Some(ranges[0]));
    assert_eq!(state.record_stopped(r(2), n(5)), Err(ControlError::Conflict));
    state.record_mapping_revoked(r(2), n(5), key(1), ranges[0]).unwrap();
    assert_eq!(state.stop_phase(), Some(StopPhase::Stopped));
    let view = state.view(endpoint(), pinned).unwrap();
    assert_eq!(view.stop_causes(), 0);
    assert_eq!(view.plan(key(3)).unwrap().state, PermitState::Reserved);
    assert_eq!(view.plan(key(2)).unwrap().live_mapping, Some(ranges[1]));
}

#[test]
fn close_during_preparation_cancels_only_the_unspent_plan() {
    let mut state = scope::<2, 128>();
    let mut channel = channel();
    activate(&mut state, &mut channel);
    for step in 1..=2 {
        let data = register(step, 9, u64::from(step) + 1);
        state.register(&receive(&mut channel, &data), validate).unwrap();
    }

    state.execute(&receive(&mut channel, &execute(1, 4)), valid_clock, Some(1),
        |_| Handoff::HandedOff).unwrap();
    let issued = state.published().generation;
    let data = execute(2, 5);
    let request = receive(&mut channel, &data);
    let mut prepared = state.prepare_issue(&request, || {
        valid_clock().map(|sample| TimedBoundary { sample, max_delay: 1 })
    }).unwrap();

    let current = prepared.during_preparation();
    assert_eq!(current.permit_status(key(2)), Some((PermitState::Issuing, false)));
    assert_eq!(current.record_completion(key(2), n(5), [7; 32]), Err(ControlError::Conflict));
    current.close(&receive(&mut channel, &close(6))).unwrap();
    assert_eq!(current.permit_status(key(2)), Some((PermitState::Cancelled, false)));
    assert_eq!(prepared.handoff(|_, _| panic!("遮断後に引き渡した")), Err(ControlError::Denied));

    assert_eq!(state.cutoff_sequence(), Some(issued));
    assert_eq!(state.residual_mapping(key(2)), None);
    let range = state.residual_mapping(key(1)).unwrap();
    assert_eq!(range, crate::memory::EffectGuestRange::new(0x33000, 8192).unwrap());
    assert_eq!(state.record_stopped(r(2), n(5)), Err(ControlError::Conflict));
    state.record_mapping_revoked(r(2), n(5), key(1), range).unwrap();
    assert_eq!(state.stop_phase(), Some(StopPhase::Stopped));
}

#[test]
fn dropping_preparation_cannot_spend_or_reissue() {
    let mut state = scope::<1, 128>();
    let mut channel = channel();
    activate(&mut state, &mut channel);
    state.register(&receive(&mut channel, &register(1, 9, 2)), validate).unwrap();
    let data = execute(1, 3);
    let request = receive(&mut channel, &data);
    let prepared = state.prepare_issue(&request, || {
        valid_clock().map(|sample| TimedBoundary { sample, max_delay: 1 })
    }).unwrap();
    drop(prepared);
    assert_eq!(state.permit_status(key(1)), Some((PermitState::Cancelled, false)));
    assert_eq!(state.execute(&request, valid_clock, Some(1), |_| panic!("取消済み")),
        Err(ControlError::Conflict));
    state.block();
    assert_eq!(state.cutoff_sequence(), None);
    state.record_stopped(r(2), n(5)).unwrap();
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
    assert!(scope.live_mappings().next().is_none());
    let range = crate::memory::EffectGuestRange::new(0x33000, 8192).unwrap();
    scope
        .execute(
            &receive(&mut channel, &execute(1, 4)),
            valid_clock,
            Some(1),
            |_| Handoff::Unknown,
        )
        .unwrap();
    assert!(scope.live_mappings().eq([range]));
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
    assert!(scope.live_mappings().eq([range]));
    scope.close(&receive(&mut channel, &close(6))).unwrap();
    assert_eq!(scope.cutoff_sequence(), Some(issued));
    assert_eq!(scope.residual_mapping(key(1)), Some(range));
    assert_eq!(scope.residual_mapping(key(2)), None);
    let pinned = scope.acquire(scope.published().generation).unwrap();
    scope.block();
    assert_eq!(scope.record_stopped(r(2), n(6)), Err(ControlError::Denied));
    assert_eq!(scope.residual_mapping(key(1)), Some(range));
    scope.record_mapping_revoked(r(2), n(5), key(1), range).unwrap();
    assert_eq!(scope.residual_mapping(key(1)), None);
    assert_eq!(scope.cutoff_sequence(), Some(issued));
    assert!(scope.live_mappings().next().is_none());
    let view = scope.view(endpoint(), pinned).unwrap();
    assert_eq!(view.cutoff_sequence(), Some(issued));
    assert_eq!(view.plan(key(1)).unwrap().live_mapping, Some(range));
    assert_eq!(view.plan(key(2)).unwrap().live_mapping, None);
}

fn pending_on_cpu(control: u64, cpu: Option<u32>) -> ControlScope<1, 64> {
    let mut state = scope::<1, 64>();
    state.binding.control = r(control);
    let mut channel = channel();
    activate(&mut state, &mut channel);
    state.register(&receive(&mut channel, &register(1, 9, 2)), validate).unwrap();
    state.execute(&receive(&mut channel, &execute(1, 3)), valid_clock, Some(1), |_| Handoff::HandedOff).unwrap();
    state.block();
    assert_eq!(state.defer_mapping_flush(r(2), n(5), cpu, |_| ()), Ok(1));
    state
}

fn race_flushes(
    control: u64,
    cpu: Option<u32>,
    send: std::sync::mpsc::SyncSender<FlushTicket>,
    receive: std::sync::mpsc::Receiver<FlushTicket>,
) -> Vec<FlushTicket> {
    let mut tickets = Vec::new();
    for _ in 0..64 {
        let mut state = pending_on_cpu(control, cpu);
        let range = state.residual_mapping(key(1)).unwrap();
        let first = state.flush_ticket(cpu).unwrap();
        send.send(first).unwrap();
        let other = receive.recv().unwrap();
        assert_eq!(state.complete_mapping_flush(cpu, other, |_| unreachable!()), Err(ControlError::Denied));

        // 両者で復元をやり直す。旧通知と相手の新しい通知はどちらも受け付けない。
        assert_eq!(state.complete_mapping_flush(cpu, first, |_| false), Ok(0));
        let retry = state.flush_ticket(cpu).unwrap();
        send.send(retry).unwrap();
        let other = receive.recv().unwrap();
        assert_eq!(state.complete_mapping_flush(cpu, first, |_| unreachable!()), Err(ControlError::Denied));
        assert_eq!(state.complete_mapping_flush(cpu, other, |_| unreachable!()), Err(ControlError::Denied));
        assert_eq!(state.residual_mapping(key(1)), Some(range));
        assert_eq!(state.stop_phase(), Some(StopPhase::Blocked));

        assert_eq!(state.complete_mapping_flush(cpu, retry, |item| item == range), Ok(1));
        assert_eq!(state.stop_phase(), Some(StopPhase::Stopped));
        assert_eq!(state.residual_mapping(key(1)), None);
        tickets.extend([first, retry]);
    }
    tickets
}

#[test]
fn concurrent_flush_retries_keep_independent_evidence() {
    use std::sync::mpsc::sync_channel;

    let (left, from_left) = sync_channel(1);
    let (right, from_right) = sync_channel(1);
    let peer = std::thread::spawn(move || race_flushes(3, None, left, from_right));
    let mut tickets = race_flushes(6, Some(2), right, from_left);
    tickets.extend(peer.join().unwrap());
    for (i, ticket) in tickets.iter().enumerate() {
        assert!(!tickets[..i].contains(ticket));
    }
}

#[test]
fn same_cpu_and_epoch_require_distinct_flush_tickets() {
    assert_eq!(core::mem::size_of::<Option<FlushTicket>>(), 8);
    for cpu in [None, Some(2)] {
        let mut left = pending_on_cpu(3, cpu);
        let mut right = pending_on_cpu(6, cpu);
        let a = left.flush_ticket(cpu).unwrap();
        let b = right.flush_ticket(cpu).unwrap();
        assert_ne!(a, b);
        assert_eq!(left.complete_mapping_flush(cpu, b, |_| unreachable!()), Err(ControlError::Denied));
        assert_eq!(right.complete_mapping_flush(cpu, a, |_| unreachable!()), Err(ControlError::Denied));

        let range = left.residual_mapping(key(1)).unwrap();
        assert_eq!(left.complete_mapping_flush(cpu, a, |item| item == range), Ok(1));
        assert_eq!(left.stop_phase(), Some(StopPhase::Stopped));
        assert_eq!(right.stop_phase(), Some(StopPhase::Blocked));
        assert_eq!(right.residual_mapping(key(1)), Some(range));
        assert_eq!(right.complete_mapping_flush(cpu, b, |item| item == range), Ok(1));
        assert_eq!(right.stop_phase(), Some(StopPhase::Stopped));
    }
}

#[test]
fn deferred_flush_requires_the_owning_cpu_epoch_and_restored_leaves() {
    use crate::memory::EffectGuestRange;

    let mut state = scope::<2, 64>();
    let mut channel = channel();
    activate(&mut state, &mut channel);
    let range = EffectGuestRange::new(0x33000, 8192).unwrap();
    state.register(&receive(&mut channel, &register(1, 9, 2)), |candidate, plan| {
        let mut row = validate(candidate, plan)?;
        row.mapping = Some(range);
        Some(row)
    }).unwrap();
    state.execute(&receive(&mut channel, &execute(1, 3)), valid_clock, Some(1), |_| Handoff::HandedOff).unwrap();
    let mut unavailable = close(4);
    *unavailable.last_mut().unwrap() = 1;
    state.close(&receive(&mut channel, &unavailable)).unwrap();

    let key = key(1);
    assert_eq!(state.defer_mapping_flush(r(2), n(5), None, |item| assert_eq!(item, range)), Ok(1));
    assert_eq!(state.stop_phase(), Some(StopPhase::Blocked));
    assert!(state.mapping_stop(state.binding).is_err());
    assert_eq!(state.flush_ticket(Some(0)), None);
    let first = state.flush_ticket(None).unwrap();
    assert_eq!(state.complete_mapping_flush(Some(0), first, |_| unreachable!()), Err(ControlError::Denied));
    state.binding.issue_epoch = n(6);
    assert_eq!(state.complete_mapping_flush(None, first, |_| unreachable!()), Err(ControlError::Denied));
    state.binding.issue_epoch = n(5);
    assert_eq!(state.record_mapping_revoked(r(2), n(5), key, range), Err(ControlError::Conflict));
    assert_eq!(state.revoke_residual_mappings(r(2), n(5), |_, _| true), Err(ControlError::Conflict));
    assert_eq!(state.complete_mapping_flush(None, first, |_| false), Ok(0));
    assert_eq!(state.residual_mapping(key), Some(range));
    assert_eq!(state.stop_phase(), Some(StopPhase::Blocked));
    assert!(state.mapping_stop(state.binding).is_err());

    let retry = state.flush_ticket(None).unwrap();
    assert_ne!(first, retry);
    assert_eq!(state.complete_mapping_flush(None, first, |_| unreachable!()), Err(ControlError::Denied));
    assert_eq!(state.complete_mapping_flush(None, retry, |item| item == range), Ok(1));
    assert!(state.mapping_stop(state.binding).is_ok());
    assert_eq!(state.stop_phase(), Some(StopPhase::Stopped));
    assert_eq!(state.residual_mapping(key), None);
    assert_eq!(state.complete_mapping_flush(None, retry, |_| true), Err(ControlError::Denied));
}

#[test]
fn drain_retries_only_unconfirmed_mappings_at_the_original_cutoff() {
    use crate::memory::EffectGuestRange;

    let mut state = scope::<4, 64>();
    let mut channel = channel();
    activate(&mut state, &mut channel);
    let ranges = [0x33000, 0x35000, 0x37000, 0x39000]
        .map(|start| EffectGuestRange::new(start, 4096).unwrap());

    for (index, &range) in ranges.iter().enumerate() {
        let data = register(index as u8 + 1, 9, index as u64 + 2);
        state.register(&receive(&mut channel, &data), |candidate, plan| {
            let mut row = validate(candidate, plan)?;
            row.mapping = Some(range);
            Some(row)
        }).unwrap();
    }
    for (step, outcome) in [(1, Handoff::HandedOff), (2, Handoff::Unknown), (3, Handoff::HandedOff)] {
        let data = execute(step, u64::from(step) + 5);
        state.execute(&receive(&mut channel, &data), valid_clock, Some(1), |_| outcome).unwrap();
    }
    let cutoff = state.published().generation;
    assert_eq!(state.revoke_residual_mappings(r(2), n(5), |_, _| unreachable!()), Err(ControlError::Conflict));
    state.close(&receive(&mut channel, &close(9))).unwrap();
    assert_eq!(state.revoke_residual_mappings(r(2), n(6), |_, _| unreachable!()), Err(ControlError::Denied));
    assert_eq!(state.revoke_residual_mappings(r(3), n(5), |_, _| unreachable!()), Err(ControlError::Denied));

    let revision = state.published().generation;
    let pinned = state.acquire(revision).unwrap();
    let mut calls = Vec::new();
    let count = state.revoke_residual_mappings(r(2), n(5), |plan, range| {
        calls.push((plan, range));
        plan != key(2)
    }).unwrap();
    assert_eq!(count, 2);
    assert_eq!(calls, [(key(1), ranges[0]), (key(2), ranges[1]), (key(3), ranges[2])]);
    assert_eq!(state.published().generation.get(), revision.get() + 1);
    assert_eq!(state.stop_phase(), Some(StopPhase::Blocked));
    assert_eq!(state.residual_mapping(key(2)), Some(ranges[1]));
    assert_eq!(state.record_stopped(r(2), n(5)), Err(ControlError::Conflict));
    assert_eq!(state.status(key(4)), Some(PermitState::Cancelled));

    state.block();
    state.record_completion(key(2), n(5), [7; 32]).unwrap();
    let partial = state.published().generation;
    assert_eq!(state.revoke_residual_mappings(r(2), n(5), |_, _| false), Ok(0));
    assert_eq!(state.published().generation, partial);
    calls.clear();
    let count = state.revoke_residual_mappings(r(2), n(5), |plan, range| {
        calls.push((plan, range));
        true
    }).unwrap();
    assert_eq!(count, 1);
    assert_eq!(calls, [(key(2), ranges[1])]);
    assert_eq!(state.stop_phase(), Some(StopPhase::Stopped));
    assert_eq!(state.cutoff_sequence(), Some(cutoff));
    assert_eq!(state.revoke_residual_mappings(r(2), n(5), |_, _| unreachable!()), Ok(0));

    let view = state.view(endpoint(), pinned).unwrap();
    for (index, range) in ranges[..3].iter().enumerate() {
        let plan = key(index as u32 + 1);
        assert_eq!(view.plan(plan).unwrap().live_mapping, Some(*range));
        assert_eq!(state.residual_mapping(plan), None);
    }
}

#[test]
fn draining_mappings_does_not_confirm_an_unrelated_handoff() {
    let mut state = scope::<2, 64>();
    let mut channel = channel();
    activate(&mut state, &mut channel);

    for step in [1, 2] {
        let data = register(step, 9, u64::from(step) + 1);
        state.register(&receive(&mut channel, &data), |candidate, plan| {
            let mut row = validate(candidate, plan)?;
            if step == 2 {
                row.mapping = None;
            }
            Some(row)
        }).unwrap();
    }
    for step in [1, 2] {
        let data = execute(step, u64::from(step) + 3);
        state.execute(&receive(&mut channel, &data), valid_clock, Some(1), |_| Handoff::Unknown).unwrap();
    }

    state.block();
    let range = state.residual_mapping(key(1)).unwrap();
    let count = state.revoke_residual_mappings(r(2), n(5), |plan, observed| {
        assert_eq!((plan, observed), (key(1), range));
        true
    }).unwrap();
    assert_eq!(count, 1);
    assert_eq!(state.residual_mapping(key(1)), None);
    assert_eq!(state.stop_phase(), Some(StopPhase::Blocked));
    assert_eq!(state.revoke_residual_mappings(r(2), n(5), |_, _| unreachable!()), Ok(0));
    assert_eq!(state.stop_phase(), Some(StopPhase::Blocked));

    state.record_stopped(r(2), n(5)).unwrap();
    assert_eq!(state.stop_phase(), Some(StopPhase::Stopped));
}

#[test]
fn mapping_flush_finishes_before_unrelated_stop_evidence() {
    use crate::memory::EffectGuestRange;

    let mut state = scope::<3, 64>();
    let mut channel = channel();
    activate(&mut state, &mut channel);
    let ranges = [0x33000, 0x35000].map(|start| EffectGuestRange::new(start, 4096).unwrap());

    // 先頭二件だけがページを共有する。三件目は別の停止証拠を必要とする。
    for step in 1..=3 {
        let data = register(step, 9, u64::from(step) + 1);
        state.register(&receive(&mut channel, &data), |candidate, plan| {
            let mut row = validate(candidate, plan)?;
            row.mapping = ranges.get(usize::from(step - 1)).copied();
            Some(row)
        }).unwrap();
    }
    for step in 1..=3 {
        let data = execute(step, u64::from(step) + 4);
        state.execute(&receive(&mut channel, &data), valid_clock, Some(1), |_| Handoff::Unknown).unwrap();
    }

    let cutoff = state.published().generation;
    state.close(&receive(&mut channel, &close(8))).unwrap();
    let cpu = Some(2);
    let mut restored = Vec::new();
    assert_eq!(state.defer_mapping_flush(r(2), n(5), cpu, |range| restored.push(range)), Ok(2));
    assert_eq!(restored, ranges);

    // 期限到来と故障が重なっても、確認済みの一件目は再び対象に含めない。
    let mut expired = close(9);
    *expired.last_mut().unwrap() = 2;
    state.close(&receive(&mut channel, &expired)).unwrap();
    let first = state.flush_ticket(cpu).unwrap();
    assert_eq!(state.complete_mapping_flush(cpu, first, |range| range == ranges[0]), Ok(1));
    let retry = state.flush_ticket(cpu).unwrap();
    assert_ne!(first, retry);
    assert_eq!(state.complete_mapping_flush(cpu, first, |_| unreachable!()), Err(ControlError::Denied));
    assert_eq!(state.residual_mapping(key(1)), None);
    assert_eq!(state.residual_mapping(key(2)), Some(ranges[1]));
    assert_eq!(state.record_stopped(r(2), n(5)), Err(ControlError::Conflict));

    state.block();
    assert_eq!(state.complete_mapping_flush(cpu, retry, |range| {
        assert_eq!(range, ranges[1]);
        true
    }), Ok(1));
    assert!(!state.flush_pending());
    assert_eq!(state.complete_mapping_flush(cpu, retry, |_| unreachable!()), Err(ControlError::Denied));
    assert_eq!(state.stop_phase(), Some(StopPhase::Blocked));
    assert_eq!(state.cutoff_sequence(), Some(cutoff));
    assert_eq!(state.stop_causes(), (1 << 63) | (1 << 2) | 1);

    state.record_stopped(r(2), n(5)).unwrap();
    assert_eq!(state.stop_phase(), Some(StopPhase::Stopped));
    assert!(!state.flush_pending());
}

fn published_pair(second: u64) -> (ControlScope<2, 64>, ControlEndpoint) {
    let mut state = scope::<2, 64>();
    let mut channel = channel();
    activate(&mut state, &mut channel);
    for (step, start) in [(1, 0x33000), (2, second)] {
        let data = register(step, 9, u64::from(step) + 1);
        state.register(&receive(&mut channel, &data), |candidate, plan| {
            let mut row = validate(candidate, plan)?;
            row.mapping = Some(crate::memory::EffectGuestRange::new(start, 4096).unwrap());
            Some(row)
        }).unwrap();
    }
    for step in 1..=2 {
        let data = execute(step, u64::from(step) + 3);
        state.execute(&receive(&mut channel, &data), valid_clock, Some(1), |_| Handoff::HandedOff).unwrap();
    }
    (state, channel)
}

#[test]
fn individual_release_preserves_sibling_and_old_view() {
    let (mut state, mut channel) = published_pair(0x34000);
    let binding = state.current_binding();
    let ranges: Vec<_> = state.live_mappings().collect();
    let pinned = state.acquire(state.published().generation).unwrap();
    let stale = ScopeBinding { boot_epoch: n(8), ..binding };
    assert_eq!(state.release_mapping(stale, key(1), ranges[0], |_| unreachable!()), Err(ControlError::Denied));
    assert_eq!(state.release_mapping(binding, key(1), ranges[1], |_| unreachable!()), Err(ControlError::Denied));

    state.release_mapping(binding, key(1), ranges[0], |range| range == ranges[0]).unwrap();
    let revision = state.published().generation;
    state.release_mapping(binding, key(1), ranges[0], |_| unreachable!()).unwrap();
    assert_eq!(state.published().generation, revision);
    assert_eq!(state.stop_phase(), None);
    assert!(state.live_mappings().eq([ranges[1]]));
    let view = state.view(endpoint(), pinned).unwrap();
    assert_eq!(view.plan(key(1)).unwrap().live_mapping, Some(ranges[0]));
    state.release(pinned).unwrap();

    let replay = execute(1, 6);
    assert_eq!(state.execute(&receive(&mut channel, &replay), valid_clock, Some(1), |_| unreachable!()),
               Err(ControlError::Conflict));
    state.close(&receive(&mut channel, &close(7))).unwrap();
    assert_eq!(state.residual_mapping(key(1)), None);
    assert_eq!(state.residual_mapping(key(2)), Some(ranges[1]));
    assert_eq!(state.revoke_residual_mappings(r(2), n(5), |plan, range| {
        plan == key(2) && range == ranges[1]
    }), Ok(1));
    assert_eq!(state.stop_phase(), Some(StopPhase::Stopped));
}

#[test]
fn incomplete_individual_release_keeps_all_stop_obligations() {
    for second in [0x33000, 0x34000] {
        let (mut state, _) = published_pair(second);
        let range = state.live_mappings().next().unwrap();
        let mut attempted = false;
        let result = state.release_mapping(state.current_binding(), key(1), range, |_| {
            attempted = true;
            false
        });
        assert_eq!(result, Err(ControlError::Conflict));
        assert_eq!(attempted, second != range.start());
        assert_eq!(state.stop_phase(), Some(StopPhase::Blocked));
        assert_eq!(state.live_mappings().count(), 2);
        assert_eq!(state.record_stopped(r(2), n(5)), Err(ControlError::Conflict));
    }
}

#[test]
fn each_issued_mapping_requires_its_own_revocation() {
    use crate::memory::EffectGuestRange;

    let mut scope = scope::<2, 64>();
    let mut channel = channel();
    activate(&mut scope, &mut channel);

    let first = EffectGuestRange::new(0x33000, 8192).unwrap();
    let second = EffectGuestRange::new(0x37000, 4096).unwrap();
    for (step, range) in [(1, first), (2, second)] {
        let data = register(step, 9, u64::from(step) + 1);
        scope
            .register(&receive(&mut channel, &data), |candidate, plan| {
                let mut row = validate(candidate, plan)?;
                row.mapping = Some(range);
                Some(row)
            })
            .unwrap();
    }
    for (step, outcome) in [(1, Handoff::HandedOff), (2, Handoff::Unknown)] {
        let data = execute(step, u64::from(step) + 3);
        scope
            .execute(&receive(&mut channel, &data), valid_clock, Some(1), |_| outcome)
            .unwrap();
    }

    assert_eq!(
        scope.record_mapping_revoked(r(2), n(5), key(1), first),
        Err(ControlError::Conflict)
    );
    scope.block();
    let revision = scope.published().generation;
    let pinned = scope.acquire(revision).unwrap();
    for (target, epoch, range) in [(3, 5, first), (2, 6, first), (2, 5, second)] {
        assert_eq!(
            scope.record_mapping_revoked(r(target), n(epoch), key(1), range),
            Err(ControlError::Denied)
        );
    }
    assert_eq!(scope.published().generation, revision);

    scope.record_mapping_revoked(r(2), n(5), key(1), first).unwrap();
    let partial = scope.published().generation;
    scope.record_mapping_revoked(r(2), n(5), key(1), first).unwrap();
    assert_eq!(scope.record_stopped(r(2), n(5)), Err(ControlError::Conflict));
    assert_eq!(scope.published().generation, partial);
    assert_eq!(scope.stop_phase(), Some(StopPhase::Blocked));
    assert_eq!(scope.residual_mapping(key(1)), None);
    assert_eq!(scope.residual_mapping(key(2)), Some(second));

    let view = scope.view(endpoint(), pinned).unwrap();
    assert_eq!(view.plan(key(1)).unwrap().live_mapping, Some(first));
    scope.release(pinned).unwrap();

    let pinned = scope.acquire(partial).unwrap();
    scope.record_mapping_revoked(r(2), n(5), key(2), second).unwrap();
    assert_eq!(scope.stop_phase(), Some(StopPhase::Stopped));
    assert_eq!(scope.residual_mapping(key(2)), None);
    let view = scope.view(endpoint(), pinned).unwrap();
    assert_eq!(view.plan(key(1)).unwrap().live_mapping, None);
    assert_eq!(view.plan(key(2)).unwrap().live_mapping, Some(second));
}
