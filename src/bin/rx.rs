use clap::{Command, arg, value_parser};
use core::time;
use local_ip_address::local_ip;
use rand::rngs::ThreadRng;
use std::{
    ffi::OsStr,
    fs,
    net::{IpAddr, Ipv4Addr, UdpSocket},
    path::PathBuf,
    str::FromStr,
};

use gobackn::{
    EOF_MARKER, EOT_MARKER, FILTER_LEVEL, FRAME_OVERHEAD_LEN, RX_PORT, SOF_MARKER, SOT_MARKER,
    SOT_PAYLOAD_LEN, TX_PARAMETERS_PAYLOAD_LEN, TX_PORT,
    packets::{
        Packet,
        acknowledgement::ack::{ACK, ACK_BYTES_LENGTH},
        frame::Frame,
    },
    parse_len_prefixed_payload,
};
#[derive(PartialEq, Debug)]
enum WaitingFor {
    StartOfTransmission,
    TransmissionParameters,
    StartOfFile,
    Frame,
    Checksum,
    Filename,
    EndOfTransmission,
}

fn send_corrupted_ack(
    socket: &UdpSocket,
    is_socket_connected: bool,
    sequence_number_of_expected_package: u8,
    bep: f64,
    rng: &mut ThreadRng,
) {
    log::info!("Sending ACK {}", sequence_number_of_expected_package);
    let socket_ip_addr = match local_ip().expect("Failed to get local IP") {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(_) => unimplemented!(),
    };

    let original_ack = ACK::new(sequence_number_of_expected_package, socket_ip_addr);
    let mutated_ack = original_ack.simulate_errors_with_probability(bep, rng);

    if is_socket_connected {
        socket.send(mutated_ack.to_bytes()).unwrap();
    } else {
        socket
            .send_to(mutated_ack.to_bytes(), format!("255.255.255.255:{TX_PORT}"))
            .unwrap();
    }
}

fn increment_sequence_number(sequence_number: &mut u8, window_size: u8) {
    *sequence_number = (*sequence_number + 1) % (window_size + 1);

    assert!(*sequence_number <= window_size);
}

fn main() {
    env_logger::builder()
        .filter_level(FILTER_LEVEL)
        .format_target(true)
        .init();

    let matches = Command::new("rx")
        .args([arg!(--bep <VALUE>)
            .default_value("0.0")
            .value_parser(value_parser!(f64))])
        .get_matches();
    let bep = *matches
        .get_one::<f64>("bep")
        .expect("Bit error probability is required");
    let mut waiting_for: WaitingFor = WaitingFor::StartOfTransmission;

    let mut rng = rand::rng();
    let socket = UdpSocket::bind(format!("0.0.0.0:{RX_PORT}")).unwrap();

    log::info!("Binding on socket {:?}", socket);

    socket
        .set_broadcast(true)
        .expect("set_broadcast call failed");

    let mut received_data: Vec<u8> = Vec::new();

    let mut buf_for_sot_frame = [0u8; SOT_PAYLOAD_LEN + FRAME_OVERHEAD_LEN];
    let mut buf_for_tx_parameters_frame = [0u8; TX_PARAMETERS_PAYLOAD_LEN + FRAME_OVERHEAD_LEN];
    let mut buf_for_sof_frame = [0u8; SOF_MARKER.len() + FRAME_OVERHEAD_LEN];
    let mut buf_for_file_frames = [0u8; u16::MAX as usize + FRAME_OVERHEAD_LEN];

    let mut received_checksum: u32 = 0;
    let mut received_filename = OsStr::new("received").to_owned();
    let mut n_received_packets: usize = 0;
    let mut expected_sequence_number: u8 = 0;

    let mut frame_size: Option<u16> = None;
    let mut window_size: Option<u8> = None;
    let mut tx_ip_addr: Option<Ipv4Addr> = None;

    let mut is_socket_connected = false;

    if 1.0 / bep <= (ACK_BYTES_LENGTH * 32) as f64 {
        log::error!(
            "1/BEP ({}) is <= {}, probably every ACK will be invalid",
            1.0 / bep,
            ACK_BYTES_LENGTH * 32
        );
    }

    // First 3 packets, to estabilish connection
    while waiting_for != WaitingFor::Frame {
        loop {
            match waiting_for {
                WaitingFor::StartOfTransmission => {
                    log::trace!("Waiting for SOT marker");
                }
                WaitingFor::TransmissionParameters => {
                    log::trace!("Waiting for TX parameters frame");
                }
                WaitingFor::StartOfFile => {
                    log::trace!("Waiting for SOF marker");
                }
                _ => panic!(),
            }

            match waiting_for {
                WaitingFor::StartOfTransmission => {
                    if socket.recv(&mut buf_for_sot_frame).is_ok() {
                        let received_sot_frame = Frame::from_bytes(&buf_for_sot_frame);
                        let (received_sequence_number, received_payload, _) =
                            received_sot_frame.get_sequence_number_and_payload_and_checksum();

                        if received_sot_frame.is_valid()
                            && (&received_payload[0..SOT_MARKER.len()]) == SOT_MARKER
                        {
                            if received_sequence_number == expected_sequence_number {
                                log::info!("-- Received SOT marker --");
                                waiting_for = WaitingFor::TransmissionParameters;
                                tx_ip_addr = Some(Ipv4Addr::from_bits(u32::from_be_bytes(
                                    received_payload
                                        [received_payload.len() - 4..received_payload.len()]
                                        .try_into()
                                        .expect("Got last 4 bytes from slicing"),
                                )));

                                // Cannot use increment method still because RX doesn't know window size yet
                                expected_sequence_number += 1;
                                n_received_packets += 1;

                                assert_eq!(expected_sequence_number, 1);
                                send_corrupted_ack(
                                    &socket,
                                    is_socket_connected,
                                    expected_sequence_number,
                                    bep,
                                    &mut rng,
                                );
                            } else {
                                log::warn!(
                                    "Received frame {} expected frame {}, sending ACK for correct sequence number",
                                    received_sequence_number,
                                    expected_sequence_number
                                );
                                send_corrupted_ack(
                                    &socket,
                                    is_socket_connected,
                                    expected_sequence_number,
                                    bep,
                                    &mut rng,
                                );
                            }
                        } else {
                            log::warn!(
                                "Received a frame but it's not SOT marker or it is invalid, doing nothing..."
                            );
                        }
                        break;
                    }
                }
                WaitingFor::TransmissionParameters => {
                    if socket.recv(&mut buf_for_tx_parameters_frame).is_ok() {
                        log::info!("-- Received TX parameters frame --");

                        let received_tx_parameters_frame =
                            Frame::from_bytes(&buf_for_tx_parameters_frame);
                        let (received_sequence_number, received_payload, _) =
                            received_tx_parameters_frame
                                .get_sequence_number_and_payload_and_checksum();
                        if received_tx_parameters_frame.is_valid() {
                            if received_sequence_number == expected_sequence_number {
                                frame_size = Some(
                                    u16::from_be_bytes(
                                        received_payload[0..2]
                                            .try_into()
                                            .expect("Got the first 2 bytes from slicing"), // Get first 2 bytes
                                    ) + 2,
                                );
                                window_size = Some(
                                    *received_payload
                                        .last()
                                        .expect("Received payload should not be empty"),
                                );
                                waiting_for = WaitingFor::StartOfFile;
                                increment_sequence_number(
                                    &mut expected_sequence_number,
                                    window_size.expect("Got window size from TX parameters packet"),
                                );
                                n_received_packets += 1;
                                send_corrupted_ack(
                                    &socket,
                                    is_socket_connected,
                                    expected_sequence_number,
                                    bep,
                                    &mut rng,
                                );
                            } else {
                                log::warn!(
                                    "Received frame {} expected frame {}, sending ACK for correct sequence number",
                                    received_sequence_number,
                                    expected_sequence_number
                                );
                                send_corrupted_ack(
                                    &socket,
                                    is_socket_connected,
                                    expected_sequence_number,
                                    bep,
                                    &mut rng,
                                );
                            }
                        } else {
                            log::warn!("TX parameters frame is invalid, doing nothing...");
                        }
                        break;
                    }
                }
                WaitingFor::StartOfFile => {
                    if socket.recv(&mut buf_for_sof_frame).is_ok() {
                        let received_sof_frame = Frame::from_bytes(&buf_for_sof_frame);
                        let (received_sequence_number, received_payload, _) =
                            received_sof_frame.get_sequence_number_and_payload_and_checksum();
                        if received_sof_frame.is_valid() && received_payload == SOF_MARKER {
                            if received_sequence_number == expected_sequence_number {
                                log::info!("-- Received SOF marker --");
                                waiting_for = WaitingFor::Frame;
                                increment_sequence_number(
                                    &mut expected_sequence_number,
                                    window_size.expect("Got window size from TX parameters packet"),
                                );
                                n_received_packets += 1;
                                send_corrupted_ack(
                                    &socket,
                                    is_socket_connected,
                                    expected_sequence_number,
                                    bep,
                                    &mut rng,
                                );
                            } else {
                                log::warn!(
                                    "Received frame {} expected frame {}, sending ACK for correct sequence number",
                                    received_sequence_number,
                                    expected_sequence_number
                                );
                                send_corrupted_ack(
                                    &socket,
                                    is_socket_connected,
                                    expected_sequence_number,
                                    bep,
                                    &mut rng,
                                );
                            }
                        } else {
                            log::warn!(
                                "Received a frame but it's not SOF marker or it is invalid, doing nothing..."
                            );
                        }
                        break;
                    }
                }

                _ => panic!(),
            }
        }
    }

    assert!(frame_size.is_some());
    assert!(window_size.is_some());
    log::info!("Frame size is {}", frame_size.expect("Asserted is Some"));

    log::info!("Window size is {}", window_size.expect("Asserted is Some"));

    log::debug!("Next frames are file frames");
    'waitfortx: loop {
        loop {
            match waiting_for {
                WaitingFor::Frame => log::trace!("Waiting for frame"),
                WaitingFor::Checksum => log::trace!("Waiting for checksum"),
                WaitingFor::Filename => log::trace!("Waiting for filename"),
                WaitingFor::EndOfTransmission => log::trace!("Waiting for EOT marker"),
                _ => panic!("Invalid waiting state: {:?}", waiting_for),
            }

            match socket.recv(&mut buf_for_file_frames) {
                Ok(_) => break,
                Err(_) => {
                    // If we've already received EOT and are just waiting to confirm TX silence, exit.
                    if waiting_for == WaitingFor::EndOfTransmission {
                        log::info!("No more frames after EOT, closing RX socket");
                        break 'waitfortx;
                    }
                    // For other states just continue waiting.
                    continue;
                }
            }
        }

        if !is_socket_connected && expected_sequence_number == 0 {
            let mut tx_ip_string: String = tx_ip_addr.unwrap().to_string();
            tx_ip_string.push(':');
            tx_ip_string.push_str(TX_PORT);
            log::info!("Connecting to TX IP: {}", tx_ip_string);
            is_socket_connected = true;
            socket
                .connect(tx_ip_string)
                .expect("Failed to connect to TX");
        }

        log::info!("Received frame {}", n_received_packets + 1);
        let frame_size = frame_size.expect("Asserted before");
        let window_size = window_size.expect("Asserted before");
        let frame = Frame::from_bytes(&buf_for_file_frames[..frame_size as usize]);

        if frame.is_valid() {
            log::trace!("Received frame is valid by checksum, checking sequence number...");

            let (received_sequence_number, prefixed_payload, _) =
                frame.get_sequence_number_and_payload_and_checksum();

            log::debug!(
                "Received frame has sequence number {}",
                received_sequence_number
            );
            if expected_sequence_number == received_sequence_number {
                // Received correctly sequenced frame
                let parsed_payload = parse_len_prefixed_payload(&prefixed_payload);

                match waiting_for {
                    WaitingFor::Frame => {
                        if parsed_payload != EOF_MARKER && parsed_payload != EOT_MARKER {
                            received_data.extend_from_slice(parsed_payload);
                        }
                    }
                    WaitingFor::Checksum => {
                        log::info!("-- Received Checksum frame, waiting for filename frame --");
                        received_checksum =
                            u32::from_be_bytes(*parsed_payload.first_chunk::<4>().unwrap());

                        waiting_for = WaitingFor::Filename
                    }
                    WaitingFor::Filename => {
                        log::info!("-- Received Filename frame, waiting for EOT marker --");
                        received_filename = unsafe {
                            OsStr::from_encoded_bytes_unchecked(parsed_payload).to_owned()
                        };
                        waiting_for = WaitingFor::EndOfTransmission;
                    }

                    WaitingFor::EndOfTransmission => {
                        if parsed_payload == EOT_MARKER {
                            log::info!("-- Received EOT marker --");
                            // After EOT, set a short timeout; subsequent timeout will terminate in the outer loop.
                            socket
                                .set_read_timeout(Some(time::Duration::from_secs(2)))
                                .unwrap();
                            // Do not block here; outer loop will handle timeout and exit.
                        }
                    }
                    _ => todo!(),
                }

                match parsed_payload {
                    EOF_MARKER => {
                        log::info!("-- Received EOF marker, waiting for checksum frame --");
                        waiting_for = WaitingFor::Checksum;
                    }
                    _ => (),
                }
                n_received_packets += 1;

                increment_sequence_number(&mut expected_sequence_number, window_size);

                send_corrupted_ack(
                    &socket,
                    is_socket_connected,
                    expected_sequence_number,
                    bep,
                    &mut rng,
                );
            } else {
                // Received duplicate frame

                log::warn!(
                    "Received frame {} expected frame {}, sending ACK for correct sequence number",
                    received_sequence_number,
                    expected_sequence_number
                );

                send_corrupted_ack(
                    &socket,
                    is_socket_connected,
                    expected_sequence_number,
                    bep,
                    &mut rng,
                );

                let parsed_payload = parse_len_prefixed_payload(&prefixed_payload);
                if parsed_payload == EOT_MARKER {
                    // Duplicate EOT: keep timeout; exit will occur when no more frames arrive.
                    socket
                        .set_read_timeout(Some(time::Duration::from_secs(2)))
                        .unwrap();
                }
            }
        } else {
            log::warn!(
                "Received frame ({} bytes) is NOT valid! - Sending repeat ACK {} and waiting...",
                frame.content.len(),
                expected_sequence_number
            );
            send_corrupted_ack(
                &socket,
                is_socket_connected,
                expected_sequence_number,
                bep,
                &mut rng,
            );
            continue;
        }
    }

    let computed_checksum = crc32fast::hash(&received_data);

    log::info!("Received {} bytes of data", received_data.len());

    // log::info!("{:x?}", received_data);
    if received_checksum != computed_checksum {
        log::error!(
            "!! The received checksum is different from the computed one, received data is corrupted !!"
        )
    }

    log::info!(
        "-- Computed checksum: {computed_checksum} Received checksum: {received_checksum} --"
    );
    const RECEIVED_DIRECTORY_PATH: &'static str = "received/";
    fs::create_dir_all(RECEIVED_DIRECTORY_PATH).expect("Failed to create directory");
    let mut output_file_path = PathBuf::from_str(RECEIVED_DIRECTORY_PATH).unwrap();

    output_file_path.push(received_filename);
    log::info!("Writing to output file: {:?}", output_file_path);
    fs::write(output_file_path, received_data).expect("Failed to write to file");
}
