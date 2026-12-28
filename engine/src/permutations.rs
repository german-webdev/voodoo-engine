use crate::{queue::State, *};
use std::collections::HashSet;

/// Replay actor transitions without OS timing. Exactly one previously submitted
/// write can complete. All other stale delivery attempts must be inert.
#[test]
fn api04_permutations_0_through_999() {
    for seed in 0..1000u64 {
        let mut state = State::new(vec![]).unwrap();
        let mut writes = HashSet::new();
        let secrets = HashSet::new();
        let add = Envelope::new(Command::Add(TaskSpec::file(1, [0; 32]))).unwrap();
        let id = state.apply(&add, &writes, &secrets).unwrap()[0];
        let first = state.get(id).unwrap().view.epoch;
        writes.insert(id);
        let mut order = [0, 1, 2, 3, 4, 5, 6, 7];
        let mut rng = seed;
        for i in (1..order.len()).rev() {
            rng = rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            order.swap(i, ((rng >> 32) as usize) % (i + 1));
        }
        let mut removed = false;
        let mut completed = 0;
        for op in order {
            if op == 4 || op == 7 {
                if writes.remove(&id) {
                    let t = state.edit(id).unwrap();
                    assert_eq!(t.view.epoch, first, "seed {seed}");
                    completed += 1;
                    if t.finish_stop() {
                        state.tasks.clear();
                    }
                    state.schedule().unwrap();
                }
            } else {
                let c = match op {
                    0 => Command::Pause(id),
                    1 => Command::Resume(id),
                    2 => Command::Cancel(id),
                    3 => Command::RemoveRecord(id),
                    5 => Command::PauseAll,
                    _ => Command::ResumeAll,
                };
                let mut next = state.clone();
                if next
                    .apply(&Envelope::new(c).unwrap(), &writes, &secrets)
                    .is_ok()
                {
                    state = next;
                }
            }
            if removed {
                assert!(state.tasks.is_empty(), "seed {seed}: {order:?}");
            }
            removed = state.tasks.is_empty();
            if !writes.is_empty() {
                let t = state.get(id).unwrap();
                assert!(t.busy(), "seed {seed}: {order:?}");
                assert_eq!(t.view.epoch, first, "seed {seed}: {order:?}");
            }
            assert!(state.active() <= 1, "seed {seed}");
        }
        assert!(removed && completed == 1, "seed {seed}: {order:?}");
    }
}
