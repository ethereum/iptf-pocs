//! Enrolment (SPEC 4.5): a committee party keeps seeds only for a checked customer under the
//! member's signature, never overwrites what it keeps, signs one `D` per `ak`, and releases
//! and checks day keys only for the enrolment the registry holds. Needs `forge` and `anvil`.
use host::{
    Error,
    chain::Verifier,
    prove::Mode,
    roles::{
        Committee,
        DayKeyBook,
    },
    scenario::Scenario,
};

/// Runs `test` on a thread with a 64 MiB stack; a scenario overflows the 2 MiB of a test
/// thread.
fn on_large_stack(test: impl FnOnce() + Send + 'static) {
    let thread = std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(test)
        .expect("test thread");
    if let Err(panic) = thread.join() {
        std::panic::resume_unwind(panic);
    }
}

#[test]
fn committee_enrols_only_what_the_member_signed() {
    on_large_stack(|| {
        let mut s = Scenario::deploy(Mode::Native, Verifier::Mock).expect("deployment");
        let env = s.env.clone();
        let (ak, d_root) = (s.alice.ak, s.alice.d_root(&env));

        // Seeds without Alice's signature, of another entity, or with party 2's own label.
        let mut unsigned = s.alice.seeds(&env, 2);
        unsigned.add_sig = [0; 64];
        assert!(matches!(
            s.committee[1].receive_seeds(&env, &unsigned),
            Err(Error::BadSeedsSignature)
        ));
        let mut other_entity = s.alice.seeds(&env, 2);
        other_entity.entity = s.bob.entity;
        assert!(matches!(
            s.committee[1].receive_seeds(&env, &other_entity),
            Err(Error::NotACustomer)
        ));
        let mut own_label = s.alice.seeds(&env, 2);
        own_label.seeds = s.alice.seeds_for(1);
        assert!(matches!(
            s.committee[1].receive_seeds(&env, &own_label),
            Err(Error::SeedLabels)
        ));
        assert!(matches!(
            s.committee[1].sign_enrolment(&env, &ak, &d_root),
            Err(Error::EnrolmentNotChecked)
        ));
        assert!(matches!(
            s.committee[0].sign(&env, &s.alice.enrolment(&env)),
            Err(Error::NotAnEnrolment)
        ));

        // A party that saw Alice's signature replays it to party 2 with junk seeds, before
        // her own seeds arrive: party 2 keeps the first seeds, refuses hers and cannot sign,
        // so the race blocks the enrolment. (A second instance of party 2, so Alice still
        // enrols below.)
        let mut junk = s.alice.seeds(&env, 2);
        junk.seeds = [(1, [7; 32]), (3, [8; 32])];
        let mut raced = Committee::new(&env, 2).expect("party 2");
        raced.customers = s.committee[1].customers.clone();
        let junk_lists = raced.receive_seeds(&env, &junk).expect("first seeds");
        let again = raced
            .receive_seeds(&env, &junk)
            .expect("the same seeds again");
        assert!(
            again
                .iter()
                .zip(&junk_lists)
                .all(|(a, b)| a.points == b.points)
        );
        assert!(matches!(
            raced.receive_seeds(&env, &s.alice.seeds(&env, 2)),
            Err(Error::OtherSeedsHeld)
        ));
        assert!(matches!(
            raced.sign_enrolment(&env, &ak, &d_root),
            Err(Error::EnrolmentNotChecked)
        ));
        s.register_assets_and_members().expect("assets and members");

        // Lists its signer cannot hold, or under another party's name, are dropped.
        let mut not_holder = junk_lists[0].clone();
        not_holder.y = not_holder.signer_party;
        let mut renamed = junk_lists[0].clone();
        renamed.signer_party = 3;
        for list in [&not_holder, &renamed] {
            assert!(matches!(
                s.committee[0].receive_list(&env, list),
                Err(Error::PointListsRejected(_))
            ));
        }
        // One `D` per `ak`.
        assert!(matches!(
            s.committee[0].sign_enrolment(&env, &ak, &[9; 32]),
            Err(Error::EnrolmentSignedForOtherRoot)
        ));
        assert!(s.committee[0].sign_enrolment(&env, &ak, &d_root).is_ok());

        // A receiver accepts only the list that roots to the registry's `D`.
        let real = s.committee[1]
            .day_keys(&env)
            .expect("day keys")
            .into_iter()
            .find(|k| k.ak == ak)
            .expect("Alice's day keys");
        let mut book = DayKeyBook::default();
        let mut wrong = real.clone();
        wrong.dpks = vec![real.dpks[0]; real.dpks.len()];
        book.receive(wrong);
        s.alice.follower.sync().expect("sync");
        book.settle(&env, s.alice.follower.state());
        assert!(book.accepted.is_empty());
        book.receive(real.clone());
        book.settle(&env, s.alice.follower.state());
        assert_eq!(book.accepted.get(&ak), Some(&real.dpks));

        // The regulator's day key from party 2's share checks against `dpk(d)`.
        s.disclose().expect("disclosure");

        // The same grant again gets the same approval; once the regulator ends it, nothing of
        // it is released and its number is used up.
        let env = &s.env;
        let [regulator, approver, third] = &mut s.committee[..] else {
            unreachable!("the committee has three parties");
        };
        let grant = approver.grants[0].grant;
        let request = approver.grants[0].regulator_sig;
        let first = approver.grants[0].approval_sig;
        assert_eq!(
            approver.approve_grant(env, grant, &request).expect("again"),
            first
        );
        let (ended, end_sig) = regulator.end_grant(env, grant.n).expect("end");
        approver.receive_end(env, ended, &end_sig).expect("end");
        third.receive_end(env, ended, &end_sig).expect("end");
        assert!(matches!(
            approver.release(env, grant.n, grant.first),
            Err(Error::GrantEnded(_))
        ));
        assert!(matches!(
            regulator.day_keys_of(env, grant.n, grant.first, &[]),
            Err(Error::GrantEnded(_))
        ));
        assert!(matches!(
            third.approve_grant(env, grant, &request),
            Err(Error::GrantNumberUsed(_))
        ));
    });
}
