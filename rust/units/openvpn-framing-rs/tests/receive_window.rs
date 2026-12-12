use openvpn_framing_rs::acknowledgments::Acknowledgments;
use openvpn_framing_rs::receive_window::ReceiveWindow;

#[test]
fn delivery_and_acknowledgments_match_the_pinned_go_channel() {
    let mut receive = ReceiveWindow::new(0);
    let mut acks = Acknowledgments::default();
    let mut count = 0;
    for row in include_str!("go-receive.tsv").lines() {
        let fields: Vec<_> = row.split('\t').collect();
        let [step, messages, delivered, sent] = fields.as_slice() else {
            panic!("invalid Go fixture row: {row}");
        };
        if *step == "new-epoch" {
            receive = ReceiveWindow::new(0);
            acks.reset();
        }
        let mut actual = Vec::new();
        for id in ids(messages) {
            if receive.admit(id, [id as u8, 0x5a]) {
                acks.queue(id);
            }
            while let Some((id, payload)) = receive.pop_ready() {
                assert_eq!(payload, [id as u8, 0x5a], "{step}");
                actual.push(id);
            }
        }
        assert_eq!(actual, ids(delivered), "{step} delivery");
        assert_eq!(
            acks.take_for_ack(false).unwrap_or_default(),
            ids(sent),
            "{step} ACK"
        );
        count += 1;
    }
    assert_eq!(count, 7);
}

#[test]
fn receive_window_preserves_contiguous_delivery_across_wrap() {
    let first = u32::MAX - 1;
    let mut receive: ReceiveWindow<&[u8]> = ReceiveWindow::new(first);
    assert!(receive.admit(0, b"wrapped"));
    assert!(receive.admit(first.wrapping_add(11), b"held"));
    assert!(!receive.admit(first.wrapping_add(12), b"later"));
    assert!(receive.pop_ready().is_none());
    assert!(receive.admit(first, b"first"));
    assert_eq!(receive.pop_ready(), Some((first, b"first".as_slice())));
    assert!(receive.pop_ready().is_none());
    assert!(receive.admit(u32::MAX, b"end"));
    assert_eq!(receive.pop_ready(), Some((u32::MAX, b"end".as_slice())));
    assert_eq!(receive.pop_ready(), Some((0, b"wrapped".as_slice())));
    assert!(receive.admit(first, b"retry"));
    assert!(receive.pop_ready().is_none());
}

fn ids(value: &str) -> Vec<u32> {
    if value == "[]" {
        return Vec::new();
    }
    value.split(',').map(|id| id.parse().unwrap()).collect()
}
