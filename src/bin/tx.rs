use gobackn::{
    EOF_MARKER, EOT_MARKER, FILTER_LEVEL, FRAME_OVERHEAD_LEN, RX_PORT, SOF_MARKER, SOT_MARKER,
    SOT_PAYLOAD_LEN, TX_PARAMETERS_PAYLOAD_LEN, TX_PORT, build_len_prefixed_payload, checksum,
    packets::{
        Packet,
        acknowledgement::{
            self,
            ack::{ACK, ACK_BYTES_LENGTH},
        },
        frame::Frame,
    },
    parse_len_prefixed_payload,
};
use local_ip_address::local_ip;
use rfd::FileDialog;
use std::{
    cmp::{max, min},
    collections::VecDeque,
    ffi::OsStr,
    fs,
    io::IsTerminal,
    net::{IpAddr, UdpSocket},
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

use clap::{Command, arg, value_parser}; // Clap v4
use std::net::Ipv4Addr;

const EMPTY_RECEIVED_BYTES: [u8; ACK_BYTES_LENGTH] = [0u8; ACK_BYTES_LENGTH];

const MAX_WINDOW_SIZE: u8 = u8::MAX - 1;
struct FileToTransfer {
    path: PathBuf,
    content: Vec<u8>,
}
impl FileToTransfer {
    fn new(file_path: PathBuf) -> std::io::Result<Self> {
        std::io::Result::Ok(Self {
            content: fs::read(&file_path)?,
            path: file_path,
        })
    }

    fn filename_with_extension(&self) -> &OsStr {
        self.path.file_name().unwrap()
    }
    fn ask_for_input_file_and_return_it() -> std::io::Result<FileToTransfer> {
        let input_file_path = FileDialog::new()
            .set_directory("~/Downloads")
            .pick_file()
            .expect("Did not pick any file!");

        FileToTransfer::new(input_file_path)
    }
}

#[derive(Clone, Copy, Debug)]
struct Window {
    size: u8,
    start: usize,
    end: usize,

    possible_sequence_numbers: u8,
}
pub fn distance_between(a: u8, b: u8, window_size: u8) -> u8 {
    // Number of distinct sequence numbers is window_size + 1
    let m = window_size as u16 + 1;
    (((b as u16 + m) - a as u16) % m + 1) as u8
}
impl Window {
    pub fn new(size: u8) -> Self {
        assert!(size <= MAX_WINDOW_SIZE, "Specified window size is too big!"); // Avoid overflow
        Self {
            size,
            start: 0,
            end: size as usize - 1,
            possible_sequence_numbers: size + 1,
        }
    }

    pub fn slide_forward_by(&mut self, step: usize) {
        self.start = self.start + step;
        self.end = self.end + step;

        assert_eq!(
            distance_between(
                self.sequence_number_start(),
                self.sequence_number_end(),
                self.size,
            ),
            self.size
        )
    }

    pub fn absolute_bounds(&self) -> (usize, usize) {
        return (self.start, self.end);
    }

    pub fn absolute_start(&self) -> usize {
        return self.start;
    }
    pub fn absolute_end(&self) -> usize {
        return self.end;
    }
    pub fn sequence_number_bounds(&self) -> (u8, u8) {
        (self.sequence_number_start(), self.sequence_number_end())
    }
    pub fn sequence_number_start(&self) -> u8 {
        (self.start % self.possible_sequence_numbers as usize) as u8
    }
    pub fn sequence_number_end(&self) -> u8 {
        (self.end % self.possible_sequence_numbers as usize) as u8
    }

    pub fn expected_ack_sequence_number(&self) -> u8 {
        ((self.start + 1) % self.possible_sequence_numbers as usize) as u8
    }
}
fn add_frame_to_frames_to_be_transmitted(
    payload: &[u8],
    window_size: u8,
    frames_to_be_transmitted: &mut VecDeque<Frame>,
    frame_count: &mut usize,
) -> Frame {
    let frame = Frame::new((*frame_count % ((window_size + 1) as usize)) as u8, payload);
    frames_to_be_transmitted.push_back(frame.clone());

    *frame_count += 1;
    frame
}

fn prepare_message(
    file_to_transfer: &FileToTransfer,
    data_length: u16,
    tx_ip_addr: Ipv4Addr,
    window_size: u8,
) -> VecDeque<Frame> {
    let mut frame_count: usize = 0;
    let frame_size = 1 + data_length + 4; // 4 bytes checksum and 1 byte for counting
    assert!(
        data_length % 8 == 0,
        "Please use a multiple of 8 for data length"
    );
    let data_to_transfer = &file_to_transfer.content;
    let total_data_length_in_bytes = data_to_transfer.len();

    let n_full_data_frames =
        f64::floor(total_data_length_in_bytes as f64 / data_length as f64) as usize;

    // Either 0 or 1 small frame at the end
    let small_payload_length = total_data_length_in_bytes % (data_length as usize);
    let n_small_data_frames: usize;
    match small_payload_length {
        0 => n_small_data_frames = 0,
        _ => n_small_data_frames = 1,
    }

    // Separate into bytes to be sent with full frames and the last bytes to be sent with small frames
    let (full_data_bytes, small_data_bytes) =
        data_to_transfer.split_at(n_full_data_frames * (data_length as usize));

    assert_eq!(
        full_data_bytes.len() + small_data_bytes.len(),
        total_data_length_in_bytes
    );

    let mut frames_to_be_transmitted: VecDeque<Frame> =
        VecDeque::with_capacity(n_full_data_frames + n_small_data_frames + 10); // Plus 10 for EOT, Checksum and Extension frames etc

    let mut sot_payload: Vec<u8> = Vec::with_capacity(SOT_PAYLOAD_LEN);
    sot_payload.extend_from_slice(SOT_MARKER);
    sot_payload.extend_from_slice(&tx_ip_addr.to_bits().to_be_bytes());

    assert_eq!(sot_payload.len(), SOT_PAYLOAD_LEN);
    add_frame_to_frames_to_be_transmitted(
        &sot_payload,
        window_size,
        &mut frames_to_be_transmitted,
        &mut frame_count,
    );
    let mut tx_parameters_payload = Vec::with_capacity(TX_PARAMETERS_PAYLOAD_LEN);
    tx_parameters_payload.extend_from_slice(&frame_size.to_be_bytes());
    tx_parameters_payload.push(window_size);

    assert_eq!(tx_parameters_payload.len(), TX_PARAMETERS_PAYLOAD_LEN);

    add_frame_to_frames_to_be_transmitted(
        &tx_parameters_payload,
        window_size,
        &mut frames_to_be_transmitted,
        &mut frame_count,
    );

    add_frame_to_frames_to_be_transmitted(
        &SOF_MARKER,
        window_size,
        &mut frames_to_be_transmitted,
        &mut frame_count,
    );

    for full_payload in full_data_bytes.chunks(data_length as usize) {
        add_frame_to_frames_to_be_transmitted(
            &build_len_prefixed_payload(full_payload, data_length),
            window_size,
            &mut frames_to_be_transmitted,
            &mut frame_count,
        );
    }

    // This for loop should only run once
    for small_payload in small_data_bytes.chunks(small_payload_length) {
        add_frame_to_frames_to_be_transmitted(
            &build_len_prefixed_payload(small_payload, data_length),
            window_size,
            &mut frames_to_be_transmitted,
            &mut frame_count,
        );
    }

    add_frame_to_frames_to_be_transmitted(
        &build_len_prefixed_payload(EOF_MARKER, data_length),
        window_size,
        &mut frames_to_be_transmitted,
        &mut frame_count,
    );

    let checksum = checksum(data_to_transfer);

    add_frame_to_frames_to_be_transmitted(
        &build_len_prefixed_payload(&checksum.to_be_bytes(), data_length),
        window_size,
        &mut frames_to_be_transmitted,
        &mut frame_count,
    );

    let filename_with_extension = file_to_transfer.filename_with_extension();
    let filename_with_extension_bytes = filename_with_extension.as_encoded_bytes();
    add_frame_to_frames_to_be_transmitted(
        &build_len_prefixed_payload(filename_with_extension_bytes, data_length),
        window_size,
        &mut frames_to_be_transmitted,
        &mut frame_count,
    );
    add_frame_to_frames_to_be_transmitted(
        &build_len_prefixed_payload(EOT_MARKER, data_length),
        window_size,
        &mut frames_to_be_transmitted,
        &mut frame_count,
    );

    for (i, frame) in frames_to_be_transmitted.iter().enumerate() {
        assert_eq!(
            (i % (window_size + 1) as usize) as u8,
            frame.get_sequence_number_and_payload_and_checksum().0
        )
    }

    frames_to_be_transmitted
}

fn main() {
    env_logger::builder()
        .filter_level(FILTER_LEVEL)
        .format_target(true)
        .init();

    let matches = Command::new("tx")
        .args([
            arg!(--data_size <VALUE>)
                .default_value("1400")
                .value_parser(value_parser!(u16)),
            arg!(--timeout_ms <VALUE>)
                .default_value("1000")
                .value_parser(value_parser!(usize)),
            arg!(--bep <VALUE>)
                .default_value("0.0")
                .value_parser(value_parser!(f64)),
            arg!(--window_size <VALUE>)
                .default_value("8")
                .value_parser(value_parser!(u8)),
        ])
        .get_matches();

    let data_size = *matches
        .get_one::<u16>("data_size")
        .expect("Data size is required");

    let timeout_ms = *matches
        .get_one::<usize>("timeout_ms")
        .expect("Timeout duration is required");

    let bep = *matches
        .get_one::<f64>("bep")
        .expect("Bit error probability is required");

    let mut window_size = *matches
        .get_one::<u8>("window_size")
        .expect("Window size is required");
    let mut rng = rand::rng();
    let socket = UdpSocket::bind(format!("0.0.0.0:{TX_PORT}")).unwrap();

    // Enable sending to broadcast
    socket
        .set_broadcast(true)
        .expect("set_broadcast call failed");

    log::info!("Binding on socket {:?}", socket);
    socket
        .set_read_timeout(Some(Duration::from_micros(
            (timeout_ms * 1000 / (2 * window_size as usize)) as u64,
        )))
        .unwrap();

    // Ask for input file
    let file_to_transfer =
        FileToTransfer::ask_for_input_file_and_return_it().expect("Unable to read input file");

    log::info!("File size is {} bytes", file_to_transfer.content.len());
    let socket_ip_addr = match local_ip().expect("Failed to get local IP") {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(_) => unimplemented!(),
    };
    let mut frames_to_send: VecDeque<Frame> =
        prepare_message(&file_to_transfer, data_size, socket_ip_addr, window_size);

    let n_frames = frames_to_send.len();

    let mut acknowledged_frames: usize = 0;
    // If specified window size is greater than the number of frames, reduce window size to the number of frames transmitted
    window_size = min(window_size as usize, n_frames) as u8;
    let mut sequence_number_with_tx_time: (u8, Instant) = (0, Instant::now());
    let mut window = Window::new(window_size);

    // let mut frames_in_window = Vec::with_capacity(window_size as usize);
    let mut frames_sent_without_ack: u8 = 0;

    let mut rx_ip_addr: Option<Ipv4Addr> = None;
    let mut is_socket_connected = false;

    if 1.0 / bep <= (data_size as usize + FRAME_OVERHEAD_LEN * 32) as f64 {
        log::error!(
            "1/BEP ({}) is <= {}, probably every frame will be invalid",
            1.0 / bep,
            data_size as usize + FRAME_OVERHEAD_LEN * 32
        );
    }

    log::info!("Window size N is {} frames", window_size);
    // Continue until all frames (including EOT) are acknowledged and popped.
    while !frames_to_send.is_empty() {
        let mut ack_buf = EMPTY_RECEIVED_BYTES; // 1 for ACK code, 1 for sequence byte, 4 for IP addr, 4 for crc32
        if is_socket_connected == false
            && window.sequence_number_start() == 0
            && window.absolute_start() > 0
        {
            let mut rx_ip_string = rx_ip_addr.unwrap().to_string();
            rx_ip_string.push(':');
            rx_ip_string.push_str(RX_PORT);
            log::info!("Connecting to RX IP: {}", rx_ip_string);
            socket.connect(rx_ip_string).unwrap();
            is_socket_connected = true;
        }
        if frames_sent_without_ack == 0 {
            log::info!("Starting TX for frames {:?}", window.absolute_bounds());
        }
        // Send next unsent frame if window has capacity.
        if frames_sent_without_ack < window_size
            && (frames_sent_without_ack as usize) < frames_to_send.len()
        {
            // frames_sent_without_ack goes from 0..window_size
            let frame_to_send = frames_to_send
                .get(frames_sent_without_ack as usize)
                .unwrap()
                .simulate_errors_with_probability(bep, &mut rng);
            log::debug!(
                "Sending frame {} ({}/{}) with {} bytes, current window is {:?}",
                frame_to_send
                    .get_sequence_number_and_payload_and_checksum()
                    .0,
                window.absolute_start() + 1 + frames_sent_without_ack as usize,
                n_frames,
                frame_to_send.content.len(),
                window.absolute_bounds()
            );
            if is_socket_connected {
                socket.send(&frame_to_send.content).unwrap();
            } else {
                socket
                    .send_to(&frame_to_send.content, format!("255.255.255.255:{RX_PORT}"))
                    .unwrap();
            }

            // Only start timer for oldest not acked frame
            if (window.absolute_start() + frames_sent_without_ack as usize) == acknowledged_frames {
                log::debug!(
                    "Starting timer for frame {}",
                    frame_to_send
                        .get_sequence_number_and_payload_and_checksum()
                        .0
                );
                sequence_number_with_tx_time = (
                    frame_to_send
                        .get_sequence_number_and_payload_and_checksum()
                        .0,
                    Instant::now(),
                )
            }
            frames_sent_without_ack += 1;
        }
        log::trace!(
            "Listening for ACK {}",
            window.expected_ack_sequence_number()
        );
        // Check if ACK is present
        match socket.recv(&mut ack_buf) {
            Ok(_) => {
                // Received an ACK, check if it is the expected one
                log::trace!("Received ACK, starting inspection");
                let received_ack = ACK::from_bytes(&ack_buf);
                if received_ack.is_valid() {
                    rx_ip_addr = Some(received_ack.rx_ip_addr());

                    log::trace!("Received ACK checksum is valid, check sequence");
                    if received_ack.sequence_number() == window.expected_ack_sequence_number() {
                        log::debug!("Received expected ACK, sliding window forward");
                        window.slide_forward_by(1);
                        frames_sent_without_ack = frames_sent_without_ack.saturating_sub(1);
                        acknowledged_frames += 1;

                        frames_to_send.pop_front();

                        /*
                        if !frames_to_send.is_empty() {
                            sequence_number_with_tx_time = (
                                frames_to_send[0]
                                    .get_sequence_number_and_payload_and_checksum()
                                    .0,
                                Instant::now(),
                            );
                        }
                        */
                    } else {
                        // Go back N
                        frames_sent_without_ack = 0;
                    }
                } else {
                    log::warn!("Received ACK with invalid checksum");

                    frames_sent_without_ack = 0;
                }
            }
            Err(_) => {
                // Check timeout for oldest time
                let elapsed = sequence_number_with_tx_time.1.elapsed();
                if elapsed > Duration::from_millis(timeout_ms as u64) {
                    log::warn!(
                        "Timeout ({:?}) for seq {}, retransmitting window {:?}",
                        elapsed,
                        sequence_number_with_tx_time.0,
                        window.absolute_bounds()
                    );

                    frames_sent_without_ack = 0;
                }
            }
        }
    }

    // dbg!(&frames_to_send);
    assert_eq!(frames_to_send.len(), 0);

    // dbg!(frames_to_send);
    // log::info!("{:x?}", file_to_transfer.content);
    log::info!(
        "Transmitted checksum: {}",
        crc32fast::hash(&file_to_transfer.content)
    );
    log::info!("Finished transmission, closing TX socket");
}
