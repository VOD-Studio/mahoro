use openvpn_framing_rs::transmit::Transmit;
use openvpn_framing_rs::{ControlOpcode, ControlPacket};

#[test]
fn retransmits_only_unacknowledged_messages_with_current_acks() {
    let local = [1, 2, 3, 4, 5, 6, 7, 8];
    let remote = [8, 7, 6, 5, 4, 3, 2, 1];
    let mut transmit = Transmit::new(local, remote);
    let mut count = 0;
    for row in include_str!("go-transmit.tsv").lines() {
        let fields: Vec<_> = row.split('\t').collect();
        let [action, queued, messages, acknowledgments, sent] = fields.as_slice() else {
            panic!("invalid Go fixture row: {row}");
        };
        if *queued != "[]" {
            for id in queued.split(',') {
                transmit.queue_acknowledgment(id.parse().unwrap());
            }
        }
        let output = match *action {
            "retry" => transmit.retransmit(),
            "send" => {
                let payload = vec![0xaa, transmit.pending_messages() as u8];
                vec![transmit.send(ControlOpcode::Control, payload).unwrap()]
            }
            "ack-0" | "ack-1" => {
                let id = action[4..].parse().unwrap();
                transmit.acknowledge(&ControlPacket {
                    opcode: ControlOpcode::Ack,
                    key_id: 0,
                    local_session: remote,
                    ack_ids: vec![id],
                    ack_remote_session: local,
                    message_id: 0,
                    payload: &[],
                });
                Vec::new()
            }
            "epoch-reset" => {
                transmit.begin_epoch(1);
                vec![transmit.send(ControlOpcode::SoftReset, Vec::new()).unwrap()]
            }
            _ => panic!("unknown action: {action}"),
        };
        let mut encoded = output
            .iter()
            .map(|packet| {
                let mut bytes = Vec::new();
                packet.append(&mut bytes).unwrap();
                hex::encode(bytes)
            })
            .collect::<Vec<_>>();
        encoded.sort_unstable();
        let actual = if encoded.is_empty() {
            "[]".to_owned()
        } else {
            encoded.join(",")
        };
        assert_eq!(actual, *sent, "{row}");
        assert_eq!(
            transmit.pending_messages(),
            messages.parse::<usize>().unwrap(),
            "{row}"
        );
        assert_eq!(
            transmit.pending_acknowledgments(),
            acknowledgments.parse::<usize>().unwrap(),
            "{row}"
        );
        count += 1;
    }
    assert_eq!(count, 9);
}
