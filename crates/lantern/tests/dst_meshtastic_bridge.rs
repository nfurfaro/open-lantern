//! WP-3.2 Deterministic Simulation Tests for `lantern-meshtastic` and heterogeneous multi-radio
//! bridging (`D10` / `D12`):
//! 1. Boot-log ASCII garbage + chunked `0x94 0xC3` stream recovery, automatic secondary
//!    `ch1 = "lantern"` (`AdminMessage.set_channel`) provisioning, `NodeInfo` handle caching,
//!    `D9` monotonic `HELP` protection, and `<= 172B` `send_raw_sync` enforcement.
//! 2. 3-Hub heterogeneous topology (`Hub A [MeshCore]` <-> `Hub B [MeshCore + Meshtastic]` <->
//!    `Hub C [Meshtastic]`) under 30% packet drop and out-of-order delivery proving `P1`
//!    convergence of Roll Call, `239B` `OpenPostV2` 2-half posts, `Official Notice` bulletins,
//!    and 1-tap `HubBeaconV1` / `HubLinkGrantV1` linking.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lantern::hub_access::{CloseRights, HubTheme, Viewer};
use lantern::ops_hub::{
    HubConfig, HubServerState, HubStatusView, MeshCoreBridgeMode, MeshSerialIo, PageCtx, RadioLink,
    render_matches_html,
};
use lantern::ops_runtime::OpsRuntime;
use lantern::radio_transport::{
    MeshCoreTransport, MeshtasticSerialIo, MeshtasticTransport, RADIO_SYNC_MTU, RadioBridgeParams,
    RadioBridgeSession, RadioError, RadioTransport,
};
use lantern_crypto::MaskKeypair;
use lantern_meshcore::meshcore::{
    CMD_APP_START, CMD_SEND_RAW_DATA, CMD_SET_CHANNEL, MeshCoreEvent,
};
use lantern_meshtastic::{
    AdminMessage, BROADCAST_NODE_NUM, ChannelRole, ChannelSettings, FromRadio, FromRadioPayload,
    LANTERN_MESHTASTIC_CHANNEL_IDX, LANTERN_MESHTASTIC_PSK, MeshPacket, MeshtasticChannel,
    MeshtasticUser, NodeInfo, PORTNUM_ADMIN_APP, ToRadio, encode_serial_frame,
};
use lantern_ops::{
    GeoPoint, OpsAtom, OpsConfig, OpsState, PeerId, PostKind, QCode, Urgency, WelfareStatus,
};
use rand::Rng;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

const TEST_EPOCH: u32 = 20_550;

// =============================================================================
// Simulated Deterministic Serial Pipes (MeshCore & Meshtastic)
// =============================================================================

#[derive(Default)]
struct SimSerialPipe {
    rx_bytes: VecDeque<u8>,
    tx_bytes: Vec<u8>,
    max_chunk: usize,
    healthy: bool,
}

impl SimSerialPipe {
    fn new(max_chunk: usize) -> Self {
        Self {
            rx_bytes: VecDeque::new(),
            tx_bytes: Vec::new(),
            max_chunk: max_chunk.max(1),
            healthy: true,
        }
    }

    fn push_rx(&mut self, bytes: &[u8]) {
        self.rx_bytes.extend(bytes);
    }

    fn take_tx(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.tx_bytes)
    }

    fn read_chunk_inner(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.healthy {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "unplugged"));
        }
        if self.rx_bytes.is_empty() {
            return Ok(0);
        }
        let n = buf.len().min(self.max_chunk).min(self.rx_bytes.len());
        for slot in &mut buf[..n] {
            *slot = self.rx_bytes.pop_front().unwrap();
        }
        Ok(n)
    }

    fn write_all_inner(&mut self, data: &[u8]) -> io::Result<()> {
        if !self.healthy {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "unplugged"));
        }
        self.tx_bytes.extend_from_slice(data);
        Ok(())
    }
}

impl MeshSerialIo for SimSerialPipe {
    fn read_chunk(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_chunk_inner(buf)
    }

    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.write_all_inner(data)
    }

    fn is_healthy(&self) -> bool {
        self.healthy
    }
}

impl MeshtasticSerialIo for SimSerialPipe {
    fn read_chunk(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_chunk_inner(buf)
    }

    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.write_all_inner(data)
    }

    fn is_healthy(&self) -> bool {
        self.healthy
    }
}

/// Extract all Host -> Radio `CMD_SEND_RAW_DATA` payloads written on a MeshCore serial wire.
fn parse_meshcore_tx_raw_payloads(tx_bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 3 <= tx_bytes.len() {
        if tx_bytes[pos] != 0x3C {
            pos += 1;
            continue;
        }
        let len = u16::from_le_bytes([tx_bytes[pos + 1], tx_bytes[pos + 2]]) as usize;
        if pos + 3 + len > tx_bytes.len() {
            break;
        }
        let body = &tx_bytes[pos + 3..pos + 3 + len];
        pos += 3 + len;
        if body.is_empty() {
            continue;
        }
        match body[0] {
            CMD_SEND_RAW_DATA => {
                if body.len() >= 2 {
                    let path_len = body[1] as usize;
                    if 2 + path_len <= body.len() {
                        out.push(body[2 + path_len..].to_vec());
                    }
                }
            }
            CMD_APP_START | CMD_SET_CHANNEL => {}
            _ => {}
        }
    }
    out
}

/// Encode a Radio -> Host MeshCore `PUSH_CODE_RAW_DATA` (`0x84`) serial frame.
fn encode_meshcore_rx_raw_push(payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + payload.len());
    body.push(lantern_meshcore::meshcore::PUSH_CODE_RAW_DATA);
    body.push(12); // snr
    body.push(0xB0); // rssi
    body.push(0xFF); // reserved byte per MeshCore PUSH_CODE_RAW_DATA wire layout
    body.extend_from_slice(payload);
    let mut frame = Vec::with_capacity(3 + body.len());
    frame.push(0x3E);
    frame.extend_from_slice(&(body.len() as u16).to_le_bytes());
    frame.extend_from_slice(&body);
    frame
}

/// Extract all Host -> Radio `ToRadio` frames written on a Meshtastic `0x94 0xC3` serial wire.
fn parse_meshtastic_tx_frames(tx_bytes: &[u8]) -> Vec<ToRadio> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= tx_bytes.len() {
        if tx_bytes[pos] != 0x94 || tx_bytes[pos + 1] != 0xC3 {
            pos += 1;
            continue;
        }
        let len = u16::from_be_bytes([tx_bytes[pos + 2], tx_bytes[pos + 3]]) as usize;
        if pos + 4 + len > tx_bytes.len() {
            break;
        }
        if let Ok(tr) = ToRadio::from_protobuf_bytes(&tx_bytes[pos + 4..pos + 4 + len]) {
            out.push(tr);
        }
        pos += 4 + len;
    }
    out
}

fn make_isolated_hub(
    channel_name: &str,
    hall_name: &str,
    kp: MaskKeypair,
    channel_id: [u8; 16],
    ferry_secret: [u8; 32],
    rng: &mut ChaCha20Rng,
) -> Arc<Mutex<HubServerState>> {
    let self_id = PeerId(*kp.public_key().as_bytes());
    let mut set = BTreeSet::new();
    set.insert(self_id);
    let cfg = OpsConfig::production(self_id, channel_id, set.clone(), set.clone(), set);
    let state = OpsState::new(cfg, TEST_EPOCH);
    let rt = OpsRuntime::from_parts(hex::encode(channel_id), channel_name.to_string(), kp, state);
    let mut petnames = BTreeMap::new();
    petnames.insert(self_id, hall_name.to_string());
    let mut hub_cfg = HubConfig::new("127.0.0.1:0".into(), None, rng);
    hub_cfg.desk_pin = None;
    let mut state = HubServerState::new(rt, petnames, hub_cfg, TEST_EPOCH, None);
    state.set_ferry_secret(ferry_secret);
    Arc::new(Mutex::new(state))
}

#[test]
fn wp3_2_meshtastic_boot_noise_chunked_serial_admin_channel_provisioning_and_d9_help_guard() {
    let mut rng = ChaCha20Rng::from_seed([0x31; 32]);
    let kp = MaskKeypair::generate(&mut rng);
    let hub = make_isolated_hub(
        "pine-ridge",
        "Pine Ridge",
        kp,
        [0xA1; 16],
        [0xF1; 32],
        &mut rng,
    );
    let slot_id = hub
        .lock()
        .unwrap()
        .register_radio_transport(RadioLink::Starting);

    // Chunked serial pipe delivering 9 bytes per read_chunk call!
    let pipe = SimSerialPipe::new(9);
    let mut transport = MeshtasticTransport::connect_and_init(
        pipe,
        LANTERN_MESHTASTIC_CHANNEL_IDX,
        MeshCoreBridgeMode::Bridge,
        true,
    )
    .expect("connect_and_init");

    // 1. Verify WantConfigId was transmitted immediately on connect.
    let init_tx = parse_meshtastic_tx_frames(&transport.serial_mut().take_tx());
    assert!(
        init_tx
            .iter()
            .any(|f| matches!(f, ToRadio::WantConfigId(_))),
        "must send WantConfigId on startup: {init_tx:?}"
    );

    // 2. Enforce <= 172B raw sync MTU guard.
    let err = transport
        .send_raw_sync(&[0x21u8; RADIO_SYNC_MTU + 1])
        .unwrap_err();
    assert!(matches!(
        err,
        RadioError::FrameTooLarge { len: 173, max: 172 }
    ));

    // 3. Inject boot ASCII garbage + truncated magic + MyInfo + NodeInfo + ch0 Primary + ConfigComplete.
    let mut stream = b"BOOT | ESP32-S3 Heltec V3 Meshtastic 2.6.0\r\n\x94\x00garbage\n".to_vec();
    let handshake_frames = [
        FromRadio {
            id: 1,
            payload: FromRadioPayload::MyInfo {
                my_node_num: 0x0001_0001,
            },
        },
        FromRadio {
            id: 2,
            payload: FromRadioPayload::NodeInfo(NodeInfo {
                num: 0xA1B2_C3D4,
                user: Some(MeshtasticUser {
                    id: "!a1b2c3d4".into(),
                    long_name: "Maria Chen".into(),
                    short_name: "MCH".into(),
                }),
            }),
        },
        FromRadio {
            id: 3,
            payload: FromRadioPayload::Channel(MeshtasticChannel {
                index: 0,
                settings: ChannelSettings {
                    psk: vec![1],
                    name: String::new(),
                },
                role: ChannelRole::Primary,
            }),
        },
        FromRadio {
            id: 4,
            payload: FromRadioPayload::ConfigCompleteId(0x4C4E_5452),
        },
    ];
    for f in &handshake_frames {
        stream.extend_from_slice(&f.to_serial_frame().unwrap());
        stream.extend_from_slice(b"INFO | radio idle\r\n");
    }
    transport.serial_mut().push_rx(&stream);

    // Poll until all 9-byte chunks are consumed.
    for _ in 0..64 {
        let _ = transport.poll_inbound().unwrap();
    }
    assert_eq!(transport.my_node_num(), Some(0x0001_0001));
    assert_eq!(transport.cached_handle(0xA1B2_C3D4), Some("Maria Chen"));
    assert!(
        transport.provisioned_channel(),
        "missing secondary 'lantern' channel must trigger AdminMessage.set_channel"
    );

    // Verify exact AdminMessage.set_channel packet written to serial.
    let admin_tx = parse_meshtastic_tx_frames(&transport.serial_mut().take_tx());
    let admin_pkt = admin_tx
        .iter()
        .find_map(|f| match f {
            ToRadio::Packet(p) => Some(p),
            _ => None,
        })
        .expect("AdminMessage.set_channel packet");
    assert_eq!(admin_pkt.from, 0x0001_0001);
    assert_eq!(admin_pkt.to, 0x0001_0001);
    let data = admin_pkt.decoded.as_ref().unwrap();
    assert_eq!(data.portnum, PORTNUM_ADMIN_APP);
    let AdminMessage::SetChannel(ch) = AdminMessage::from_protobuf_bytes(&data.payload).unwrap()
    else {
        panic!("expected AdminMessage.set_channel");
    };
    assert_eq!(ch.index, 1);
    assert_eq!(ch.role, ChannelRole::Secondary);
    assert_eq!(ch.settings.name, "lantern");
    assert_eq!(
        ch.settings.psk.as_slice(),
        LANTERN_MESHTASTIC_PSK.as_slice()
    );

    // 4. Receive Maria Chen's HELP on ch1, then a spoofed SAFE claiming to be the same NodeNum.
    let mut help_pkt = MeshPacket::native_text(BROADCAST_NODE_NUM, 1, 10, 3, "HELP insulin needed");
    help_pkt.from = 0xA1B2_C3D4;
    let mut spoof_safe = MeshPacket::native_text(BROADCAST_NODE_NUM, 1, 11, 3, "SAFE all clear");
    spoof_safe.from = 0xA1B2_C3D4;

    let mut rx2 = Vec::new();
    rx2.extend_from_slice(
        &FromRadio {
            id: 5,
            payload: FromRadioPayload::Packet(help_pkt),
        }
        .to_serial_frame()
        .unwrap(),
    );
    rx2.extend_from_slice(
        &FromRadio {
            id: 6,
            payload: FromRadioPayload::Packet(spoof_safe),
        }
        .to_serial_frame()
        .unwrap(),
    );
    transport.serial_mut().push_rx(&rx2);

    let now = Instant::now();
    for _ in 0..64 {
        let events = transport.poll_inbound().unwrap();
        let mut guard = hub.lock().unwrap();
        for ev in events {
            guard.ingest_radio_inbound(slot_id, ev, true, now).unwrap();
        }
    }

    let view = hub.lock().unwrap().runtime.project_view();
    assert!(
        view.roll_call_sorted
            .iter()
            .any(|r| r.handle == "Maria Chen" && r.status == WelfareStatus::Help),
        "D9 monotonic HELP guard must preserve Maria Chen's HELP row against unauth SAFE spoof: {:?}",
        view.roll_call_sorted
    );
}

#[test]
fn wp3_2_three_hub_heterogeneous_meshcore_meshtastic_bridge_30pct_drop_and_one_tap_link() {
    let mut rng = ChaCha20Rng::from_seed([0x32; 32]);
    let kp_a = MaskKeypair::generate(&mut rng);
    let kp_b = MaskKeypair::generate(&mut rng);
    let kp_c = MaskKeypair::generate(&mut rng);
    let id_a = PeerId(*kp_a.public_key().as_bytes());
    let id_b = PeerId(*kp_b.public_key().as_bytes());
    let id_c = PeerId(*kp_c.public_key().as_bytes());

    // Start with three independent, unlinked shelters (zero pre-shared keys!).
    let hub_a = make_isolated_hub(
        "pine-ridge",
        "Pine Ridge",
        kp_a,
        [0x11; 16],
        [0xA1; 32],
        &mut rng,
    );
    let hub_b = make_isolated_hub(
        "oak-school",
        "Oak School",
        kp_b,
        [0x22; 16],
        [0xB2; 32],
        &mut rng,
    );
    let hub_c = make_isolated_hub(
        "river-hall",
        "River Hall",
        kp_c,
        [0x33; 16],
        [0xC3; 32],
        &mut rng,
    );

    let t0 = Instant::now();

    // Register radio slots:
    // Hub A: MeshCore (slot 0)
    // Hub B: MeshCore (slot 0) + Meshtastic (slot 1) -> Dual-Radio Bridge!
    // Hub C: Meshtastic (slot 0)
    let a_mc_slot = hub_a
        .lock()
        .unwrap()
        .register_radio_transport(RadioLink::Starting);
    let b_mc_slot = hub_b
        .lock()
        .unwrap()
        .register_radio_transport(RadioLink::Starting);
    let b_mt_slot = hub_b
        .lock()
        .unwrap()
        .register_radio_transport(RadioLink::Starting);
    let c_mt_slot = hub_c
        .lock()
        .unwrap()
        .register_radio_transport(RadioLink::Starting);
    assert_eq!((a_mc_slot, b_mc_slot, b_mt_slot, c_mt_slot), (0, 0, 1, 0));

    let mut tr_a_mc = MeshCoreTransport::connect_and_init(
        SimSerialPipe::new(37),
        1,
        0,
        MeshCoreBridgeMode::Bridge,
    )
    .unwrap();
    let mut tr_b_mc = MeshCoreTransport::connect_and_init(
        SimSerialPipe::new(41),
        1,
        0,
        MeshCoreBridgeMode::Bridge,
    )
    .unwrap();
    let mut tr_b_mt = MeshtasticTransport::connect_and_init(
        SimSerialPipe::new(43),
        1,
        MeshCoreBridgeMode::Bridge,
        true,
    )
    .unwrap();
    let mut tr_c_mt = MeshtasticTransport::connect_and_init(
        SimSerialPipe::new(29),
        1,
        MeshCoreBridgeMode::Bridge,
        true,
    )
    .unwrap();

    // Complete initial Meshtastic NodeDB handshake for B and C (including handheld user Sam Patel).
    for (tr, my_num) in [
        (&mut tr_b_mt, 0x0000_00B1u32),
        (&mut tr_c_mt, 0x0000_00C1u32),
    ] {
        let mut hs = b"BOOT | Meshtastic OK\r\n".to_vec();
        for f in [
            FromRadio {
                id: 1,
                payload: FromRadioPayload::MyInfo {
                    my_node_num: my_num,
                },
            },
            FromRadio {
                id: 2,
                payload: FromRadioPayload::NodeInfo(NodeInfo {
                    num: 0xDEAD_BEEF,
                    user: Some(MeshtasticUser {
                        id: "!deadbeef".into(),
                        long_name: "Sam Patel".into(),
                        short_name: "SMP".into(),
                    }),
                }),
            },
            FromRadio {
                id: 3,
                payload: FromRadioPayload::Channel(MeshtasticChannel::lantern_secondary(1)),
            },
            FromRadio {
                id: 4,
                payload: FromRadioPayload::ConfigCompleteId(0x4C4E_5452),
            },
        ] {
            hs.extend_from_slice(&f.to_serial_frame().unwrap());
        }
        tr.serial_mut().push_rx(&hs);
        let _ = tr.serial_mut().take_tx();
    }
    let _ = tr_a_mc.serial_mut().take_tx();
    let _ = tr_b_mc.serial_mut().take_tx();

    let mut sess_a_mc = RadioBridgeSession::new(
        RadioBridgeParams::meshcore_default(
            a_mc_slot,
            id_a,
            MeshCoreBridgeMode::Bridge,
            "Lantern".into(),
            0,
            20,
        ),
        10,
        t0,
    );
    let mut sess_b_mc = RadioBridgeSession::new(
        RadioBridgeParams::meshcore_default(
            b_mc_slot,
            id_b,
            MeshCoreBridgeMode::Bridge,
            "Lantern".into(),
            0,
            20,
        ),
        20,
        t0,
    );
    let mut sess_b_mt = RadioBridgeSession::new(
        RadioBridgeParams::meshtastic_default(
            b_mt_slot,
            id_b,
            MeshCoreBridgeMode::Bridge,
            "Lantern".into(),
            0,
            20,
        ),
        30,
        t0,
    );
    let mut sess_c_mt = RadioBridgeSession::new(
        RadioBridgeParams::meshtastic_default(
            c_mt_slot,
            id_c,
            MeshCoreBridgeMode::Bridge,
            "Lantern".into(),
            0,
            20,
        ),
        40,
        t0,
    );

    // Helper: run one round of polling all 4 transports and delivering air frames across:
    //   MeshCore air (A <-> B) and Meshtastic air (B <-> C)
    // with configurable packet drop probability and out-of-order shuffling!
    let mut mc_from_a: Vec<Vec<u8>> = Vec::new();
    let mut mc_from_b: Vec<Vec<u8>> = Vec::new();
    let mut mt_from_b: Vec<(u32, MeshPacket)> = Vec::new();
    let mut mt_from_c: Vec<(u32, MeshPacket)> = Vec::new();
    let mut mt_rx_seq: u32 = 100;

    let mut step_network =
        |now: Instant, drop_pct: u8, extra_rx_c: Option<&[u8]>, rng: &mut ChaCha20Rng| {
            if let Some(bytes) = extra_rx_c {
                tr_c_mt.serial_mut().push_rx(bytes);
            }
            // Poll all 4 sessions (multiple small reads to drain chunked pipes cleanly).
            for _ in 0..6 {
                let _ = sess_a_mc.poll_once(&mut tr_a_mc, &hub_a, |_| {}, now);
                let _ = sess_b_mc.poll_once(&mut tr_b_mc, &hub_b, |_| {}, now);
                let _ = sess_b_mt.poll_once(&mut tr_b_mt, &hub_b, |_| {}, now);
                let _ = sess_c_mt.poll_once(&mut tr_c_mt, &hub_c, |_| {}, now);
            }

            // Collect transmitted MeshCore raw payloads A -> B and B -> A.
            mc_from_a.extend(parse_meshcore_tx_raw_payloads(
                &tr_a_mc.serial_mut().take_tx(),
            ));
            mc_from_b.extend(parse_meshcore_tx_raw_payloads(
                &tr_b_mc.serial_mut().take_tx(),
            ));

            // Collect transmitted Meshtastic MeshPackets B -> C and C -> B.
            for tr in parse_meshtastic_tx_frames(&tr_b_mt.serial_mut().take_tx()) {
                if let ToRadio::Packet(mut p) = tr {
                    p.from = 0x0000_00B1;
                    mt_from_b.push((0x0000_00B1, p));
                }
            }
            for tr in parse_meshtastic_tx_frames(&tr_c_mt.serial_mut().take_tx()) {
                if let ToRadio::Packet(mut p) = tr {
                    p.from = 0x0000_00C1;
                    mt_from_c.push((0x0000_00C1, p));
                }
            }

            // Deliver MeshCore frames with drop_pct% drop and out-of-order reversal/shuffling!
            let mut deliver_mc =
                |queue: &mut Vec<Vec<u8>>, dst: &mut MeshCoreTransport<SimSerialPipe>| {
                    if queue.len() > 1 {
                        queue.reverse();
                    }
                    for payload in queue.drain(..) {
                        if rng.gen_range(0..100) < drop_pct {
                            continue;
                        }
                        dst.serial_mut()
                            .push_rx(&encode_meshcore_rx_raw_push(&payload));
                    }
                };
            deliver_mc(&mut mc_from_a, &mut tr_b_mc);
            deliver_mc(&mut mc_from_b, &mut tr_a_mc);

            // Deliver Meshtastic frames with drop_pct% drop, out-of-order shuffling, and random boot noise!
            let mut deliver_mt =
                |queue: &mut Vec<(u32, MeshPacket)>,
                 dst: &mut MeshtasticTransport<SimSerialPipe>| {
                    if queue.len() > 1 {
                        queue.reverse();
                    }
                    for (_from, pkt) in queue.drain(..) {
                        if rng.gen_range(0..100) < drop_pct {
                            continue;
                        }
                        mt_rx_seq = mt_rx_seq.wrapping_add(1);
                        let fr = FromRadio {
                            id: mt_rx_seq,
                            payload: FromRadioPayload::Packet(pkt),
                        };
                        if rng.gen_bool(0.25) {
                            dst.serial_mut().push_rx(b"DEBUG | lora rx ok\r\n");
                        }
                        dst.serial_mut()
                            .push_rx(&encode_serial_frame(&fr.to_protobuf_bytes()).unwrap());
                    }
                };
            deliver_mt(&mut mt_from_b, &mut tr_c_mt);
            deliver_mt(&mut mt_from_c, &mut tr_b_mt);
        };

    // -------------------------------------------------------------------------
    // Phase 1: 1-Tap HubBeaconV1 Discovery & Mutual Linking across MeshCore + Meshtastic!
    // -------------------------------------------------------------------------
    let mut now = t0;
    hub_a.lock().unwrap().queue_hub_beacon();
    hub_b.lock().unwrap().queue_hub_beacon();
    hub_c.lock().unwrap().queue_hub_beacon();
    for _ in 0..6 {
        now += Duration::from_secs(2);
        step_network(now, 0, None, &mut rng);
    }

    // Hub B discovered BOTH Hub A (via MeshCore) and Hub C (via Meshtastic)!
    // AND because Hub B relayed verified HubBeacons across radios, Hub A also discovered Hub C!
    assert!(hub_b.lock().unwrap().discovered_hubs.contains_key(&id_a));
    assert!(hub_b.lock().unwrap().discovered_hubs.contains_key(&id_c));
    assert!(hub_a.lock().unwrap().discovered_hubs.contains_key(&id_b));
    assert!(hub_c.lock().unwrap().discovered_hubs.contains_key(&id_b));
    assert!(
        hub_a.lock().unwrap().discovered_hubs.contains_key(&id_c),
        "dual-radio Hub B must forward verified HubBeaconV1 from Meshtastic Hub C to MeshCore Hub A"
    );

    // First link Hub A <-> Hub B (mutual 1-tap approval over MeshCore).
    hub_a
        .lock()
        .unwrap()
        .approve_discovered_hub_link(id_b, now)
        .unwrap();
    hub_b
        .lock()
        .unwrap()
        .approve_discovered_hub_link(id_a, now)
        .unwrap();
    for _ in 0..8 {
        now += Duration::from_secs(2);
        step_network(now, 0, None, &mut rng);
    }
    let ch_ab = hub_a.lock().unwrap().runtime.state.config.channel_id;
    assert_eq!(
        hub_b.lock().unwrap().runtime.state.config.channel_id,
        ch_ab,
        "Hub A and Hub B must converge on the same winning channel_id"
    );

    // Re-beacon so Hub C sees Hub B's updated channel state, then mutual 1-tap link Hub B <-> Hub C
    // AND Hub A <-> Hub C so all 3 Hubs share the exact same channel_id and authorize all 3 keys!
    hub_a.lock().unwrap().queue_hub_beacon();
    hub_b.lock().unwrap().queue_hub_beacon();
    hub_c.lock().unwrap().queue_hub_beacon();
    for _ in 0..6 {
        now += Duration::from_secs(2);
        step_network(now, 0, None, &mut rng);
    }
    hub_b
        .lock()
        .unwrap()
        .approve_discovered_hub_link(id_c, now)
        .unwrap();
    hub_c
        .lock()
        .unwrap()
        .approve_discovered_hub_link(id_b, now)
        .unwrap();
    hub_a
        .lock()
        .unwrap()
        .approve_discovered_hub_link(id_c, now)
        .unwrap();
    hub_c
        .lock()
        .unwrap()
        .approve_discovered_hub_link(id_a, now)
        .unwrap();
    for _ in 0..10 {
        now += Duration::from_secs(2);
        step_network(now, 0, None, &mut rng);
    }

    let final_ch = hub_a.lock().unwrap().runtime.state.config.channel_id;
    assert_eq!(
        hub_b.lock().unwrap().runtime.state.config.channel_id,
        final_ch
    );
    assert_eq!(
        hub_c.lock().unwrap().runtime.state.config.channel_id,
        final_ch
    );

    // Authorize all three Hub keys as members + hub_relays + coordinators (as peer-linking does).
    for hub in [&hub_a, &hub_b, &hub_c] {
        let mut g = hub.lock().unwrap();
        for peer in [id_a, id_b, id_c] {
            g.runtime.state.config.members.insert(peer);
            g.runtime.state.config.hub_relays.insert(peer);
            g.runtime.state.config.coordinators.insert(peer);
        }
    }

    // -------------------------------------------------------------------------
    // Phase 2: Publish Roll Call + 239B OpenPostV2 (2-half!) + Official Notice + Stock Radios
    //          across MeshCore, Dual-Radio Bridge, and Meshtastic under 30% packet drop!
    // -------------------------------------------------------------------------

    // 1. Hub A (MeshCore): Wi-Fi Roll Call HELP + max-size 239B OpenPostV2 (requires 0x22 halves!).
    {
        let mut g = hub_a.lock().unwrap();
        let (tx1, _) = g
            .runtime
            .publish_local_atoms(
                TEST_EPOCH,
                &[OpsAtom::GuestCheckIn {
                    slot: 0,
                    status: WelfareStatus::Help,
                    handle: "Elena Park".into(),
                    note: "Needs EpiPen at gym".into(),
                }],
                |_| Ok(()),
            )
            .unwrap();
        g.enqueue_eager_tx(tx1);

        let slot_inc = g.runtime.state.committed.local_inc;
        let slot_seq = (g.runtime.state.committed.local_seq + 1) as u32;
        let max_post = OpsAtom::OpenPostV2 {
            slot: 0,
            slot_inc,
            slot_seq,
            post_kind: PostKind::Need,
            q_code: QCode::Med,
            urgency: Urgency::Emergency,
            confirmed: true,
            geo: GeoPoint::new(49_51234, -117_29456),
            place: "Pine Ridge Arena N!!".into(), // 20B
            contact: "Elena, gym door 2!".into(), // 18B
            body: "Need pediatric inhaler and backup oxygen cylinder for 2 families".into(), // 64B
        };
        let (tx2, _) = g
            .runtime
            .publish_local_atoms(TEST_EPOCH, &[max_post], |_| Ok(()))
            .unwrap();
        let encoded_len = tx2.encode().unwrap().len();
        assert!(
            encoded_len > RADIO_SYNC_MTU && encoded_len <= 240,
            "expected oversized 2-half OpenPostV2 tx (173..=240B), got {encoded_len}B"
        );
        g.enqueue_eager_tx(tx2);
    }

    // 2. Hub B (Dual-Radio Bridge): Official Notice bulletin!
    {
        let mut g = hub_b.lock().unwrap();
        let (tx, _) = g
            .runtime
            .publish_local_atoms(
                TEST_EPOCH,
                &[OpsAtom::SetBulletin {
                    lamport: 1,
                    body: "Water tanker arriving at Oak School 14:00".into(),
                }],
                |_| Ok(()),
            )
            .unwrap();
        g.enqueue_eager_tx(tx);
    }

    // 3. Hub C (Meshtastic): Stock Meshtastic handheld text check-in from Sam Patel (0xDEAD_BEEF)
    //    AND a 239B OpenPostV2 Offer!
    let sam_handheld_rx = {
        let mut hand_pkt =
            MeshPacket::native_text(BROADCAST_NODE_NUM, 1, 777, 3, "HELP water pump failed");
        hand_pkt.from = 0xDEAD_BEEF;
        let fr = FromRadio {
            id: 9001,
            payload: FromRadioPayload::Packet(hand_pkt),
        };
        let bytes = fr.to_serial_frame().unwrap();

        let mut g = hub_c.lock().unwrap();
        let slot_inc = g.runtime.state.committed.local_inc;
        let slot_seq = (g.runtime.state.committed.local_seq + 1) as u32;
        let max_offer = OpsAtom::OpenPostV2 {
            slot: 1,
            slot_inc,
            slot_seq,
            post_kind: PostKind::Offer,
            q_code: QCode::Med,
            urgency: Urgency::Urgent,
            confirmed: false,
            geo: GeoPoint::new(49_52000, -117_28000),
            place: "River Hall East Wing".into(), // 20B
            contact: "Dr. Patel, desk 4!".into(), // 18B
            body: "Spare nebulizer, pediatric inhalers and sterile bandages ready!!".into(), // 64B
        };
        let (tx, _) = g
            .runtime
            .publish_local_atoms(TEST_EPOCH, &[max_offer], |_| Ok(()))
            .unwrap();
        assert!(tx.encode().unwrap().len() > RADIO_SYNC_MTU);
        g.enqueue_eager_tx(tx);
        bytes
    };

    // Also inject a stock MeshCore handheld channel message on Hub A's MeshCore air!
    {
        let ev = MeshCoreEvent::ChannelMsgRecv {
            channel_idx: 1,
            path_len: 1,
            txt_type: 0,
            timestamp: 1,
            text: "Liam: SAFE at North Bridge".into(),
        };
        let mut g = hub_a.lock().unwrap();
        let _ = lantern::ops_hub::ingest_meshcore_event(&mut g, &ev, Some(1), now).unwrap();
    }

    // Drive deterministic anti-entropy + Trickle + eager cross-radio bridging under 30% packet drop
    // and out-of-order delivery until all 3 Hubs converge!
    for tick in 0..80 {
        now += Duration::from_secs(5);
        let rx_c = if tick == 0 {
            Some(sam_handheld_rx.as_slice())
        } else {
            None
        };
        step_network(now, 30, rx_c, &mut rng);
    }

    // Verify P1 convergence across Hub A [MeshCore], Hub B [Dual], and Hub C [Meshtastic]!
    let view_a = hub_a.lock().unwrap().runtime.project_view();
    let view_b = hub_b.lock().unwrap().runtime.project_view();
    let view_c = hub_c.lock().unwrap().runtime.project_view();

    assert_eq!(
        view_a.roll_call_view, view_b.roll_call_view,
        "Hub A (MeshCore) and Hub B (Dual) Roll Call must converge"
    );
    assert_eq!(
        view_b.roll_call_view, view_c.roll_call_view,
        "Hub B (Dual) and Hub C (Meshtastic) Roll Call must converge"
    );
    assert_eq!(
        view_a.board_view, view_b.board_view,
        "Hub A (MeshCore) and Hub B (Dual) Board (incl. 239B 2-half OpenPostV2) must converge"
    );
    assert_eq!(
        view_b.board_view, view_c.board_view,
        "Hub B (Dual) and Hub C (Meshtastic) Board (incl. 239B 2-half OpenPostV2) must converge"
    );
    assert_eq!(view_a.bulletin, view_b.bulletin);
    assert_eq!(view_b.bulletin, view_c.bulletin);

    // Verify every single cross-ecosystem record arrived intact at the far end!
    assert!(
        view_c
            .roll_call_sorted
            .iter()
            .any(|r| r.handle == "Elena Park" && r.status == WelfareStatus::Help),
        "MeshCore Hub A guest Elena Park must reach Meshtastic Hub C"
    );
    assert!(
        view_c
            .roll_call_sorted
            .iter()
            .any(|r| r.handle == "Liam" && r.status == WelfareStatus::Safe),
        "Stock MeshCore handheld user Liam must reach Meshtastic Hub C"
    );
    assert!(
        view_a
            .roll_call_sorted
            .iter()
            .any(|r| r.handle == "Sam Patel" && r.status == WelfareStatus::Help),
        "Stock Meshtastic handheld user Sam Patel must reach MeshCore Hub A"
    );
    assert!(
        view_c
            .board_sorted
            .iter()
            .any(|p| p.contact == "Elena, gym door 2!" && p.place == "Pine Ridge Arena N!!"),
        "239B 2-half OpenPostV2 Need from Hub A must reach Hub C intact"
    );
    assert!(
        view_a
            .board_sorted
            .iter()
            .any(|p| p.contact == "Dr. Patel, desk 4!" && p.place == "River Hall East Wing"),
        "239B 2-half OpenPostV2 Offer from Hub C must reach Hub A intact"
    );
    assert_eq!(
        view_a.bulletin.as_ref().map(|b| b.body.as_str()),
        Some("Water tanker arriving at Oak School 14:00")
    );
    assert_eq!(
        view_c.bulletin.as_ref().map(|b| b.body.as_str()),
        Some("Water tanker arriving at Oak School 14:00")
    );

    // Sanity check /matches renders the cross-radio Need + Offer pair on Hub A!
    let matches_html = {
        let g = hub_a.lock().unwrap();
        let ctx = PageCtx {
            channel_name: &g.runtime.channel_name,
            petnames: &g.petnames,
            csrf_nonce: "tok",
            status: HubStatusView {
                radio: RadioLink::Up,
                last_heard_secs: Some(1),
                people_today: view_a.roll_call_sorted.len(),
            },
            rights: CloseRights {
                viewer: Viewer::Guest { browser: None },
                hub_id: id_a,
                hub_is_coordinator: true,
                owners: &g.post_owners,
            },
            desk_enabled: false,
            theme: HubTheme::default(),
            telemetry: None,
            outbox_queued: 0,
            now_epoch_secs: 0,
            has_map_tiles: false,
            coordinator_name: None,
            remote_peers: &[],
            discovered_hubs: &[],
            unsaved_blocks: &[],
            unsaved_burns: &[],
            catching_up: false,
            board_addr: None,
        };
        render_matches_html(&ctx, &view_a)
    };
    assert!(
        matches_html.contains("Elena, gym door 2!") && matches_html.contains("Dr. Patel, desk 4!"),
        "cross-radio Need + Offer match must appear on /matches: {matches_html}"
    );
}

#[test]
fn wp3_2_meshtastic_auto_nodeinfo_request_and_live_tile_handle_upgrade() {
    use lantern_meshtastic::{MeshtasticData, PORTNUM_NODEINFO_APP, meshtastic::encode_user};

    let mut rng = ChaCha20Rng::from_seed([0x33; 32]);
    let kp = MaskKeypair::generate(&mut rng);
    let hub = make_isolated_hub("lantern", "Bunker", kp, [0xB1; 16], [0xF2; 32], &mut rng);
    let slot_id = hub
        .lock()
        .unwrap()
        .register_radio_transport(RadioLink::Starting);

    let pipe = SimSerialPipe::new(256);
    let mut transport = MeshtasticTransport::connect_and_init(
        pipe,
        LANTERN_MESHTASTIC_CHANNEL_IDX,
        MeshCoreBridgeMode::Bridge,
        true,
    )
    .unwrap();
    let _ = transport.serial_mut().take_tx();

    // Handshake with empty NodeDB (just like a freshly factory-erased T-Echo!).
    let mut hs = Vec::new();
    for f in [
        FromRadio {
            id: 1,
            payload: FromRadioPayload::MyInfo {
                my_node_num: 0xCE2E_8D03,
            },
        },
        FromRadio {
            id: 2,
            payload: FromRadioPayload::NodeInfo(NodeInfo {
                num: 0xCE2E_8D03,
                user: Some(MeshtasticUser {
                    id: "!ce2e8d03".into(),
                    long_name: "Bunker Lantern".into(),
                    short_name: "BNKR".into(),
                }),
            }),
        },
        FromRadio {
            id: 3,
            payload: FromRadioPayload::Channel(MeshtasticChannel::lantern_secondary(1)),
        },
        FromRadio {
            id: 4,
            payload: FromRadioPayload::ConfigCompleteId(0x4C4E_5452),
        },
    ] {
        hs.extend_from_slice(&f.to_serial_frame().unwrap());
    }
    transport.serial_mut().push_rx(&hs);
    let now = Instant::now();
    for ev in transport.poll_inbound().unwrap() {
        hub.lock()
            .unwrap()
            .ingest_radio_inbound(slot_id, ev, true, now)
            .unwrap();
    }
    let _ = transport.serial_mut().take_tx();

    // 1. Unknown handheld 0x1234_9DF7 sends "SAFE all is well" + neighbor proxy "FOR Mom: HELP insulin".
    let sender_num = 0x1234_9DF7u32;
    let mut p1 = MeshPacket::native_text(BROADCAST_NODE_NUM, 1, 20, 3, "SAFE all is well");
    p1.from = sender_num;
    let mut p2 = MeshPacket::native_text(BROADCAST_NODE_NUM, 1, 21, 3, "FOR Mom: HELP insulin");
    p2.from = sender_num;
    let mut rx_msgs = Vec::new();
    rx_msgs.extend_from_slice(
        &FromRadio {
            id: 5,
            payload: FromRadioPayload::Packet(p1),
        }
        .to_serial_frame()
        .unwrap(),
    );
    rx_msgs.extend_from_slice(
        &FromRadio {
            id: 6,
            payload: FromRadioPayload::Packet(p2),
        }
        .to_serial_frame()
        .unwrap(),
    );
    transport.serial_mut().push_rx(&rx_msgs);
    for ev in transport.poll_inbound().unwrap() {
        hub.lock()
            .unwrap()
            .ingest_radio_inbound(slot_id, ev, true, now)
            .unwrap();
    }

    // Initially shows mt-9df7 and Mom.
    let v1 = hub.lock().unwrap().runtime.project_view();
    assert!(
        v1.roll_call_sorted.iter().any(|r| r.handle == "mt-9df7"
            && r.status == WelfareStatus::Safe
            && r.note == "all is well"),
        "expected placeholder mt-9df7 initially: {:?}",
        v1.roll_call_sorted
    );
    assert!(
        v1.roll_call_sorted
            .iter()
            .any(|r| r.handle == "Mom" && r.status == WelfareStatus::Help && r.note == "insulin"),
        "expected neighbor proxy Mom: {:?}",
        v1.roll_call_sorted
    );

    // Verify EXACTLY ONE unicast PORTNUM_NODEINFO_APP (want_response = true) request was sent to 0x1234_9DF7!
    let tx_frames = parse_meshtastic_tx_frames(&transport.serial_mut().take_tx());
    let nodeinfo_reqs: Vec<&MeshPacket> = tx_frames
        .iter()
        .filter_map(|f| match f {
            ToRadio::Packet(p)
                if p.to == sender_num
                    && p.decoded
                        .as_ref()
                        .is_some_and(|d| d.portnum == PORTNUM_NODEINFO_APP && d.want_response) =>
            {
                Some(p)
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        nodeinfo_reqs.len(),
        1,
        "must send exactly 1 rate-limited NodeInfo request to unknown sender: {tx_frames:?}"
    );

    // 2. Remote handheld replies with PORTNUM_NODEINFO_APP carrying "Nick F."!
    let reply_user = MeshtasticUser {
        id: "!12349df7".into(),
        long_name: "Nick F.".into(),
        short_name: "NF".into(),
    };
    let ni_pkt = MeshPacket {
        from: sender_num,
        to: 0xCE2E_8D03,
        channel: 1,
        decoded: Some(MeshtasticData {
            portnum: PORTNUM_NODEINFO_APP,
            payload: encode_user(&reply_user),
            want_response: false,
            dest: 0,
            source: 0,
            request_id: 0,
        }),
        encrypted: None,
        id: 22,
        rx_time: 0,
        hop_limit: 3,
        want_ack: false,
    };
    transport.serial_mut().push_rx(
        &FromRadio {
            id: 7,
            payload: FromRadioPayload::Packet(ni_pkt),
        }
        .to_serial_frame()
        .unwrap(),
    );
    for ev in transport.poll_inbound().unwrap() {
        hub.lock()
            .unwrap()
            .ingest_radio_inbound(slot_id, ev, true, now)
            .unwrap();
    }

    // Tile MUST upgrade in place from mt-9df7 -> "Nick F." while keeping Mom untouched!
    let v2 = hub.lock().unwrap().runtime.project_view();
    assert_eq!(v2.roll_call_sorted.len(), 2);
    assert!(
        !v2.roll_call_sorted.iter().any(|r| r.handle == "mt-9df7"),
        "placeholder mt-9df7 should be upgraded in place: {:?}",
        v2.roll_call_sorted
    );
    assert!(
        v2.roll_call_sorted.iter().any(|r| r.handle == "Nick F."
            && r.status == WelfareStatus::Safe
            && r.note == "all is well"),
        "upgraded row must preserve status and note: {:?}",
        v2.roll_call_sorted
    );
    assert!(
        v2.roll_call_sorted
            .iter()
            .any(|r| r.handle == "Mom" && r.status == WelfareStatus::Help && r.note == "insulin"),
        "neighbor proxy Mom must NOT be overwritten by sender NodeInfo: {:?}",
        v2.roll_call_sorted
    );

    // 3. Subsequent update from same handheld reuses Nick F.'s exact slot (no duplicate tile!).
    let mut p3 = MeshPacket::native_text(BROADCAST_NODE_NUM, 1, 23, 3, "SAFE heading to gym");
    p3.from = sender_num;
    transport.serial_mut().push_rx(
        &FromRadio {
            id: 8,
            payload: FromRadioPayload::Packet(p3),
        }
        .to_serial_frame()
        .unwrap(),
    );
    for ev in transport.poll_inbound().unwrap() {
        hub.lock()
            .unwrap()
            .ingest_radio_inbound(slot_id, ev, true, now)
            .unwrap();
    }
    let v3 = hub.lock().unwrap().runtime.project_view();
    assert_eq!(v3.roll_call_sorted.len(), 2, "must reuse exact same slot");
    assert!(
        v3.roll_call_sorted
            .iter()
            .any(|r| r.handle == "Nick F." && r.note == "heading to gym")
    );
}

#[test]
fn meshcore_dm_only_contact_name_resolution_startup_advert_and_private_receipt() {
    use lantern_meshcore::meshcore::{
        CMD_APP_START, CMD_GET_CONTACTS, CMD_SEND_CHANNEL_TXT_MSG, CMD_SEND_SELF_ADVERT,
        CMD_SEND_TXT_MSG, CMD_SET_CHANNEL, CMD_SYNC_NEXT_MESSAGE, FRAME_HOST_TO_RADIO,
        FRAME_RADIO_TO_HOST, PUSH_CODE_NEW_ADVERT, RESP_CODE_CHANNEL_MSG_RECV_V3,
        RESP_CODE_CONTACT_MSG_RECV_V3, encode_serial_frame,
    };

    fn parse_mc_tx_payloads(bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut i = 0;
        while i + 3 <= bytes.len() {
            if bytes[i] != FRAME_HOST_TO_RADIO {
                i += 1;
                continue;
            }
            let len = u16::from_le_bytes([bytes[i + 1], bytes[i + 2]]) as usize;
            if i + 3 + len > bytes.len() {
                break;
            }
            out.push(bytes[i + 3..i + 3 + len].to_vec());
            i += 3 + len;
        }
        out
    }

    let mut rng = ChaCha20Rng::seed_from_u64(0xD0_0001);
    let kp = MaskKeypair::generate(&mut rng);
    let hub = make_isolated_hub(
        "lantern",
        "Pine Ridge",
        kp,
        [0x88u8; 16],
        [0x99u8; 32],
        &mut rng,
    );
    let self_id = hub.lock().unwrap().runtime.state.config.self_id;
    let slot_id = hub
        .lock()
        .unwrap()
        .register_radio_transport(RadioLink::Starting);
    let now = Instant::now();

    let mut transport = MeshCoreTransport::connect_and_init(
        SimSerialPipe::new(256),
        1,
        0,
        MeshCoreBridgeMode::DmOnly,
    )
    .unwrap();
    let mut session = RadioBridgeSession::new(
        RadioBridgeParams::meshcore_default(
            slot_id,
            self_id,
            MeshCoreBridgeMode::DmOnly,
            "Lantern".into(),
            0,
            60,
        ),
        1,
        now,
    );

    // Startup in DmOnly MUST send AppStart, GetContacts, flood SendSelfAdvert, SyncNextMessage,
    // and MUST NOT provision #lantern channel!
    let init_cmds = parse_mc_tx_payloads(&transport.serial_mut().take_tx());
    assert!(init_cmds.iter().any(|p| p.first() == Some(&CMD_APP_START)));
    assert!(
        init_cmds
            .iter()
            .any(|p| p.first() == Some(&CMD_GET_CONTACTS))
    );
    assert!(
        init_cmds
            .iter()
            .any(|p| p.as_slice() == [CMD_SEND_SELF_ADVERT, 1])
    );
    assert!(
        init_cmds
            .iter()
            .any(|p| p.first() == Some(&CMD_SYNC_NEXT_MESSAGE))
    );
    assert!(
        !init_cmds
            .iter()
            .any(|p| p.first() == Some(&CMD_SET_CHANNEL))
    );

    // 1. Broadcast #lantern channel message MUST be ignored in DmOnly mode!
    let mut ch_msg = vec![RESP_CODE_CHANNEL_MSG_RECV_V3, 20, 0, 0, 1, 1, 0];
    ch_msg.extend_from_slice(&100u32.to_le_bytes());
    ch_msg.extend_from_slice(b"BroadcastUser: HELP flood chatter");
    transport
        .serial_mut()
        .push_rx(&encode_serial_frame(FRAME_RADIO_TO_HOST, &ch_msg).unwrap());
    session.poll_once(&mut transport, &hub, |_| {}, now);
    assert!(
        hub.lock()
            .unwrap()
            .runtime
            .project_view()
            .roll_call_sorted
            .is_empty(),
        "DmOnly must ignore broadcast channel messages"
    );
    let _ = transport.serial_mut().take_tx();

    // 2. Private v3 DM arrives before contact table is loaded -> creates mc-a1b2c3 + sends
    //    private CMD_SEND_TXT_MSG receipt (NEVER channel broadcast!).
    let sender_prefix: [u8; 6] = [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6];
    let mut dm1 = vec![RESP_CODE_CONTACT_MSG_RECV_V3, 24, 0, 0];
    dm1.extend_from_slice(&sender_prefix);
    dm1.push(1); // path_len
    dm1.push(0); // txt_type
    dm1.extend_from_slice(&200u32.to_le_bytes());
    dm1.extend_from_slice(b"HELP twisted ankle at creek");
    transport
        .serial_mut()
        .push_rx(&encode_serial_frame(FRAME_RADIO_TO_HOST, &dm1).unwrap());
    session.poll_once(&mut transport, &hub, |_| {}, now);

    let v1 = hub.lock().unwrap().runtime.project_view();
    assert_eq!(v1.roll_call_sorted.len(), 1);
    assert_eq!(v1.roll_call_sorted[0].handle, "mc-a1b2c3");
    assert_eq!(v1.roll_call_sorted[0].status, WelfareStatus::Help);

    let tx_after_dm1 = parse_mc_tx_payloads(&transport.serial_mut().take_tx());
    assert!(
        !tx_after_dm1
            .iter()
            .any(|p| p.first() == Some(&CMD_SEND_CHANNEL_TXT_MSG)),
        "private DM receipt must NEVER broadcast to a group channel"
    );
    let dm_acks: Vec<&Vec<u8>> = tx_after_dm1
        .iter()
        .filter(|p| p.first() == Some(&CMD_SEND_TXT_MSG))
        .collect();
    assert_eq!(dm_acks.len(), 1, "expected 1 private DM confirmation");
    assert_eq!(&dm_acks[0][7..13], &sender_prefix);
    assert!(
        String::from_utf8_lossy(&dm_acks[0][13..]).contains("OK: logged on Pine Ridge"),
        "unexpected DM ack body: {:?}",
        String::from_utf8_lossy(&dm_acks[0][13..])
    );

    // 3. PUSH_CODE_NEW_ADVERT resolves a1b2c3d4e5f6 -> "Ranger-1": existing tile upgrades live!
    let mut new_adv = vec![PUSH_CODE_NEW_ADVERT];
    new_adv.extend_from_slice(&sender_prefix);
    new_adv.extend_from_slice(&[0u8; 26]);
    new_adv.push(1);
    new_adv.extend_from_slice(&[0u8; 66]);
    let mut name_buf = [0u8; 32];
    name_buf[..8].copy_from_slice(b"Ranger-1");
    new_adv.extend_from_slice(&name_buf);
    transport
        .serial_mut()
        .push_rx(&encode_serial_frame(FRAME_RADIO_TO_HOST, &new_adv).unwrap());
    session.poll_once(&mut transport, &hub, |_| {}, now);

    let v2 = hub.lock().unwrap().runtime.project_view();
    assert_eq!(v2.roll_call_sorted.len(), 1);
    assert_eq!(v2.roll_call_sorted[0].handle, "Ranger-1");
    assert_eq!(v2.roll_call_sorted[0].status, WelfareStatus::Help);
    assert_eq!(v2.roll_call_sorted[0].note, "twisted ankle at creek");

    // 4. Subsequent DM from same sender downgrades HELP -> SAFE (full DM auth D9) in same slot!
    let mut dm2 = vec![RESP_CODE_CONTACT_MSG_RECV_V3, 24, 0, 0];
    dm2.extend_from_slice(&sender_prefix);
    dm2.push(1);
    dm2.push(0);
    dm2.extend_from_slice(&260u32.to_le_bytes());
    dm2.extend_from_slice(b"SAFE splint on heading back");
    transport
        .serial_mut()
        .push_rx(&encode_serial_frame(FRAME_RADIO_TO_HOST, &dm2).unwrap());
    session.poll_once(&mut transport, &hub, |_| {}, now);

    let v3 = hub.lock().unwrap().runtime.project_view();
    assert_eq!(v3.roll_call_sorted.len(), 1);
    assert_eq!(v3.roll_call_sorted[0].handle, "Ranger-1");
    assert_eq!(v3.roll_call_sorted[0].status, WelfareStatus::Safe);
    assert_eq!(v3.roll_call_sorted[0].note, "splint on heading back");

    // 5. Radio text urgency promotion (`URGENT` / `EMERGENCY` -> Urgency badge) & `EVAC` display!
    for (idx, body) in [
        (300u32, "NEED MED urgent"),
        (301u32, "EMERGENCY NEED SAR trapped on roof"),
        (302u32, "NEED H2O standard test"),
        (303u32, "EVAC heading south on Hwy 95"),
    ] {
        let mut dm = vec![RESP_CODE_CONTACT_MSG_RECV_V3, 24, 0, 0];
        dm.extend_from_slice(&sender_prefix);
        dm.push(1);
        dm.push(0);
        dm.extend_from_slice(&idx.to_le_bytes());
        dm.extend_from_slice(body.as_bytes());
        transport
            .serial_mut()
            .push_rx(&encode_serial_frame(FRAME_RADIO_TO_HOST, &dm).unwrap());
        session.poll_once(&mut transport, &hub, |_| {}, now);
    }

    let v4 = hub.lock().unwrap().runtime.project_view();
    assert_eq!(v4.board_sorted.len(), 3);
    // Board sorts Emergency -> Urgent -> Standard!
    assert_eq!(v4.board_sorted[0].urgency, lantern_ops::Urgency::Emergency);
    assert!(!v4.board_sorted[0].confirmed);
    assert!(v4.board_sorted[0].body.contains("trapped on roof"));
    assert_eq!(v4.board_sorted[1].urgency, lantern_ops::Urgency::Urgent);
    assert!(!v4.board_sorted[1].confirmed);
    assert!(v4.board_sorted[1].body.contains("urgent"));
    assert_eq!(v4.board_sorted[2].urgency, lantern_ops::Urgency::Standard);
    assert!(v4.board_sorted[2].body.contains("standard test"));

    // Roll Call shows WelfareStatus::Away (radio EVAC/AWAY) as "Left area", never AWAY.
    assert_eq!(v4.roll_call_sorted[0].status, WelfareStatus::Away);
    let hub_guard = hub.lock().unwrap();
    let ctx = lantern::ops_hub::PageCtx {
        channel_name: "lantern",
        petnames: &hub_guard.petnames,
        csrf_nonce: "nonce",
        status: lantern::ops_hub::HubStatusView {
            radio: RadioLink::Up,
            last_heard_secs: Some(0),
            people_today: 1,
        },
        rights: lantern::hub_access::CloseRights {
            viewer: lantern::hub_access::Viewer::Guest { browser: None },
            hub_id: self_id,
            hub_is_coordinator: true,
            owners: &hub_guard.post_owners,
        },
        desk_enabled: true,
        theme: lantern::hub_access::HubTheme::default(),
        telemetry: None,
        outbox_queued: 0,
        now_epoch_secs: 0,
        has_map_tiles: false,
        coordinator_name: None,
        remote_peers: &[],
        discovered_hubs: &[],
        unsaved_blocks: &[],
        unsaved_burns: &[],
        catching_up: false,
        board_addr: None,
    };
    let home_html = lantern::ops_hub::render_hub_index_html(&ctx, &v4);
    assert!(
        home_html.contains("<span class=tag>Left area</span>"),
        "home Roll Call shows a radio EVAC check-in as Left area"
    );
    assert!(
        !home_html.contains(">AWAY<"),
        "home Roll Call badge must not display AWAY"
    );
}

// =============================================================================
// DM discovery: a stock Meshtastic user checks in with no channel set up
// =============================================================================

const MT_SELF: u32 = 0x0A0B_0C0D;

/// Config stream of a radio whose own `User` carries `long_name` / `short_name`.
fn mt_handshake(long_name: &str, short_name: &str) -> Vec<u8> {
    let mut hs = Vec::new();
    for f in [
        FromRadio {
            id: 1,
            payload: FromRadioPayload::MyInfo {
                my_node_num: MT_SELF,
            },
        },
        FromRadio {
            id: 2,
            payload: FromRadioPayload::NodeInfo(NodeInfo {
                num: MT_SELF,
                user: Some(MeshtasticUser {
                    id: "!0a0b0c0d".into(),
                    long_name: long_name.into(),
                    short_name: short_name.into(),
                }),
            }),
        },
        FromRadio {
            id: 3,
            payload: FromRadioPayload::Channel(MeshtasticChannel::lantern_secondary(1)),
        },
        FromRadio {
            id: 4,
            payload: FromRadioPayload::ConfigCompleteId(0x4C4E_5452),
        },
    ] {
        hs.extend_from_slice(&f.to_serial_frame().unwrap());
    }
    hs
}

fn set_owner_packets(tx: &[u8]) -> Vec<(MeshPacket, MeshtasticUser)> {
    parse_meshtastic_tx_frames(tx)
        .into_iter()
        .filter_map(|f| match f {
            ToRadio::Packet(p) => {
                let d = p.decoded.as_ref()?;
                if d.portnum != PORTNUM_ADMIN_APP {
                    return None;
                }
                match AdminMessage::from_protobuf_bytes(&d.payload).ok()? {
                    AdminMessage::SetOwner(u) => Some((p, u)),
                    AdminMessage::SetChannel(_) => None,
                }
            }
            _ => None,
        })
        .collect()
}

fn feed_packets(
    transport: &mut MeshtasticTransport<SimSerialPipe>,
    hub: &Arc<Mutex<HubServerState>>,
    slot_id: usize,
    pkts: Vec<MeshPacket>,
) {
    let mut rx = Vec::new();
    for (i, p) in pkts.into_iter().enumerate() {
        rx.extend_from_slice(
            &FromRadio {
                id: 100 + i as u32,
                payload: FromRadioPayload::Packet(p),
            }
            .to_serial_frame()
            .unwrap(),
        );
    }
    transport.serial_mut().push_rx(&rx);
    let now = Instant::now();
    for ev in transport.poll_inbound().unwrap() {
        hub.lock()
            .unwrap()
            .ingest_radio_inbound(slot_id, ev, true, now)
            .unwrap();
    }
}

#[test]
fn meshtastic_radio_is_renamed_and_a_stranger_dm_on_the_default_channel_checks_in() {
    use lantern::radio_transport::{LANTERN_RADIO_SHORT_NAME, lantern_radio_long_name};

    for mode in [MeshCoreBridgeMode::Bridge, MeshCoreBridgeMode::DmOnly] {
        let mut rng = ChaCha20Rng::from_seed([0x44; 32]);
        let kp = MaskKeypair::generate(&mut rng);
        let hub = make_isolated_hub(
            "pine-ridge",
            "Pine Ridge",
            kp,
            [0xC1; 16],
            [0xF3; 32],
            &mut rng,
        );
        let slot_id = hub
            .lock()
            .unwrap()
            .register_radio_transport(RadioLink::Starting);

        let mut transport =
            MeshtasticTransport::connect_and_init(SimSerialPipe::new(256), 1, mode, false)
                .unwrap()
                .with_owner_name(lantern_radio_long_name("Pine Ridge"))
                .unwrap();
        let _ = transport.serial_mut().take_tx();

        // A radio fresh out of the box: default name.
        transport
            .serial_mut()
            .push_rx(&mt_handshake("Meshtastic 0c0d", "0c0d"));
        let _ = transport.poll_inbound().unwrap();

        assert!(transport.owner_name_sent(), "{mode:?}");
        let renames = set_owner_packets(&transport.serial_mut().take_tx());
        assert_eq!(renames.len(), 1, "{mode:?}: exactly one rename");
        let (pkt, user) = &renames[0];
        assert_eq!((pkt.from, pkt.to), (MT_SELF, MT_SELF));
        assert_eq!(user.long_name, "Lantern Pine Ridge");
        assert_eq!(user.short_name, LANTERN_RADIO_SHORT_NAME);
        assert!(user.id.is_empty(), "the node ID must not be rewritten");

        // A stranger on stock settings: a public LongFast message is ignored...
        let stranger = 0x5555_1234u32;
        let mut public = MeshPacket::native_text(BROADCAST_NODE_NUM, 0, 30, 3, "SAFE fine");
        public.from = stranger;
        feed_packets(&mut transport, &hub, slot_id, vec![public]);
        assert!(
            hub.lock()
                .unwrap()
                .runtime
                .project_view()
                .roll_call_sorted
                .is_empty(),
            "{mode:?}: public primary-channel chatter must not check anyone in"
        );

        // ...but a DM to the Lantern radio on that same default channel checks them in.
        let mut dm = MeshPacket::native_text(MT_SELF, 0, 31, 3, "SAFE at home");
        dm.from = stranger;
        feed_packets(&mut transport, &hub, slot_id, vec![dm]);
        let view = hub.lock().unwrap().runtime.project_view();
        assert!(
            view.roll_call_sorted
                .iter()
                .any(|r| r.status == WelfareStatus::Safe && r.note == "at home"),
            "{mode:?}: DM on channel 0 must check in: {:?}",
            view.roll_call_sorted
        );
    }
}

#[test]
fn meshtastic_rename_is_skipped_when_already_named_or_not_asked_and_bad_names_are_refused() {
    use lantern::radio_transport::{LANTERN_RADIO_SHORT_NAME, lantern_radio_long_name};

    // Already carries the Lantern name: no flash write.
    let mut named = MeshtasticTransport::connect_and_init(
        SimSerialPipe::new(256),
        1,
        MeshCoreBridgeMode::Bridge,
        false,
    )
    .unwrap()
    .with_owner_name(lantern_radio_long_name("Pine Ridge"))
    .unwrap();
    named.serial_mut().push_rx(&mt_handshake(
        "Lantern Pine Ridge",
        LANTERN_RADIO_SHORT_NAME,
    ));
    let _ = named.poll_inbound().unwrap();
    assert!(!named.owner_name_sent());
    assert!(set_owner_packets(&named.serial_mut().take_tx()).is_empty());

    // Same long name but a different short name: renamed.
    let mut short_differs = MeshtasticTransport::connect_and_init(
        SimSerialPipe::new(256),
        1,
        MeshCoreBridgeMode::Bridge,
        false,
    )
    .unwrap()
    .with_owner_name(lantern_radio_long_name("Pine Ridge"))
    .unwrap();
    short_differs
        .serial_mut()
        .push_rx(&mt_handshake("Lantern Pine Ridge", "PR"));
    let _ = short_differs.poll_inbound().unwrap();
    assert_eq!(
        set_owner_packets(&short_differs.serial_mut().take_tx()).len(),
        1
    );

    // No name asked for: the radio's own name is left alone.
    let mut untouched = MeshtasticTransport::connect_and_init(
        SimSerialPipe::new(256),
        1,
        MeshCoreBridgeMode::Bridge,
        false,
    )
    .unwrap();
    untouched
        .serial_mut()
        .push_rx(&mt_handshake("Meshtastic 0c0d", "0c0d"));
    let _ = untouched.poll_inbound().unwrap();
    assert!(!untouched.owner_name_sent());
    assert!(set_owner_packets(&untouched.serial_mut().take_tx()).is_empty());

    for bad in [String::new(), "x".repeat(40)] {
        let t = MeshtasticTransport::connect_and_init(
            SimSerialPipe::new(256),
            1,
            MeshCoreBridgeMode::Bridge,
            false,
        )
        .unwrap();
        assert!(t.with_owner_name(bad.clone()).is_err(), "{bad:?}");
    }
}

/// Every Meshtastic text broadcast on the primary channel the session wrote.
fn primary_channel_texts(tx: &[u8]) -> Vec<String> {
    parse_meshtastic_tx_frames(tx)
        .into_iter()
        .filter_map(|f| match f {
            ToRadio::Packet(p) if p.to == BROADCAST_NODE_NUM && p.channel == 0 => {
                p.try_extract_text().map(str::to_string)
            }
            _ => None,
        })
        .collect()
}

#[test]
fn meshtastic_dm_beacon_goes_out_two_minutes_after_connect_then_hourly_and_never_in_sync_only() {
    use lantern::radio_transport::DEFAULT_MESHTASTIC_BEACON_SECS;

    for (mode, expect_beacons) in [
        (MeshCoreBridgeMode::Bridge, true),
        (MeshCoreBridgeMode::DmOnly, true),
        (MeshCoreBridgeMode::SyncOnly, false),
    ] {
        let mut rng = ChaCha20Rng::from_seed([0x55; 32]);
        let kp = MaskKeypair::generate(&mut rng);
        let self_id = PeerId(*kp.public_key().as_bytes());
        let hub = make_isolated_hub(
            "pine-ridge",
            "Pine Ridge",
            kp,
            [0xC2; 16],
            [0xF4; 32],
            &mut rng,
        );
        let slot_id = hub
            .lock()
            .unwrap()
            .register_radio_transport(RadioLink::Starting);
        let mut transport =
            MeshtasticTransport::connect_and_init(SimSerialPipe::new(256), 1, mode, false).unwrap();
        let _ = transport.serial_mut().take_tx();

        let t0 = Instant::now();
        let mut session = RadioBridgeSession::new(
            RadioBridgeParams::meshtastic_default(
                slot_id,
                self_id,
                mode,
                "Oak School".into(),
                DEFAULT_MESHTASTIC_BEACON_SECS,
                120,
            ),
            1,
            t0,
        );
        let mut beacons_at = Vec::new();
        let mut texts = Vec::new();
        // Poll every 5 s for a little over two hours.
        for step in 0..=1_500u64 {
            let at = Duration::from_secs(step * 5);
            session.poll_once(&mut transport, &hub, |_| {}, t0 + at);
            let sent = primary_channel_texts(&transport.serial_mut().take_tx());
            if !sent.is_empty() {
                beacons_at.push(at.as_secs());
            }
            texts.extend(sent);
        }

        if !expect_beacons {
            assert!(texts.is_empty(), "{mode:?} must not beacon: {texts:?}");
            continue;
        }
        assert_eq!(beacons_at, vec![120, 3_720, 7_320], "{mode:?}");
        let text = &texts[0];
        assert!(text.starts_with("Lantern Hub Pine Ridge:"), "{text}");
        assert!(text.contains("send this node a direct message"), "{text}");
        assert!(text.ends_with("Wi-Fi: Oak School"), "{text}");
        assert!(
            !text.contains("HELP,") && !text.contains("NEED |"),
            "no counts on the open channel: {text}"
        );
    }
}

#[test]
fn meshtastic_dm_beacon_fits_one_message_and_its_commands_parse() {
    use lantern::ops_hub::{
        MESHTASTIC_TEXT_MAX_BYTES, format_meshtastic_dm_beacon, parse_stock_radio_ops_text,
    };

    let mut rng = ChaCha20Rng::from_seed([0x66; 32]);
    let kp = MaskKeypair::generate(&mut rng);
    // Widest possible hall name (multi-byte characters) and a 32-byte Wi-Fi name.
    let hall = "🏮".repeat(40);
    let hub = make_isolated_hub("pine-ridge", &hall, kp, [0xC3; 16], [0xF5; 32], &mut rng);
    let text = format_meshtastic_dm_beacon(&hub.lock().unwrap(), &"W".repeat(32));
    assert!(
        text.len() <= MESHTASTIC_TEXT_MAX_BYTES,
        "{} bytes",
        text.len()
    );

    let plain = make_isolated_hub(
        "pine-ridge",
        "Pine Ridge",
        MaskKeypair::generate(&mut rng),
        [0xC4; 16],
        [0xF6; 32],
        &mut rng,
    );
    let no_wifi = format_meshtastic_dm_beacon(&plain.lock().unwrap(), "  ");
    assert!(!no_wifi.contains("Wi-Fi"), "{no_wifi}");

    // The commands the beacon advertises are the ones the hub accepts.
    for cmd in ["SAFE", "HELP trapped on the roof", "NEED water"] {
        assert!(
            parse_stock_radio_ops_text(cmd).is_some(),
            "{cmd} must parse"
        );
    }
}
