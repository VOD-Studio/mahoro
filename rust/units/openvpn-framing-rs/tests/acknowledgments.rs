use openvpn_framing_rs::acknowledgments::Acknowledgments;

#[test]
fn pending_ack_subset_and_recent_order_match_pinned_go() {
    let mut acks = Acknowledgments::default();
    let mut last_mode = "";
    let mut count = 0;
    for row in include_str!("go-ack.tsv").lines() {
        let fields: Vec<_> = row.split('\t').collect();
        let [mode, action, queued, pending, sent] = fields.as_slice() else {
            panic!("invalid Go fixture row: {row}");
        };
        if *mode != last_mode {
            acks = Acknowledgments::default();
            last_mode = mode;
        }
        for id in ids(queued) {
            acks.queue(id);
        }
        let actual = match *action {
            "control" => Some(acks.take_for_control()),
            "ack" => acks.take_for_ack(*mode == "protected"),
            "reset" => {
                acks.reset();
                None
            }
            _ => panic!("unknown action: {action}"),
        };
        let expected = if *sent == "-" { None } else { Some(ids(sent)) };
        assert_eq!(actual, expected, "{row}");
        assert_eq!(acks.pending(), pending.parse::<usize>().unwrap(), "{row}");
        count += 1;
    }
    assert_eq!(count, 24);
}

fn ids(value: &str) -> Vec<u32> {
    if value == "[]" {
        return Vec::new();
    }
    value.split(',').map(|id| id.parse().unwrap()).collect()
}
