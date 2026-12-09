use super::*;
use options::Transfer;

#[test]
fn matches_go_cumulative_weight_boundaries() {
    let step = Step {
        next: vec![
            Transfer {
                weight: 2,
                location: 5,
            },
            Transfer {
                weight: 3,
                location: 7,
            },
            Transfer {
                weight: 2,
                location: 9,
            },
        ],
        ..Step::default()
    };
    let indices: Vec<_> = (0..7)
        .map(|selected| step.select_index(11, selected))
        .collect();
    assert_eq!(indices, [5, 7, 7, 9, 9, 9, 12]);

    let invalid = Step {
        next: vec![Transfer {
            weight: 0,
            location: 0,
        }],
        ..Step::default()
    };
    assert_eq!(
        invalid.next_index(0).unwrap_err().to_string(),
        "tlsmirror: invalid next-step weight total 0"
    );
}
