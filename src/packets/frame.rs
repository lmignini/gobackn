use std::{
    f64,
    fmt::{self, Display},
};

use crate::{checksum, packets::Packet, simulate_error_in_byte_with_probability};

#[derive(Debug, PartialEq, Clone)]
pub struct Frame {
    pub content: Vec<u8>,
}

impl Frame {
    // Max window size is 255, should be a reasonable window;

    // Frame structure (u8 vector)
    // [n, START_PAYLOAD, ..., END_PAYLOAD, CS, CS, CS, CS]
    pub fn new(frame_number: u8, payload_data: &[u8]) -> Self {
        let mut complete_payload: Vec<u8> =
            Vec::with_capacity(1 + payload_data.len() + size_of::<u32>());

        // Start every frame with its number
        complete_payload.push(frame_number);

        // Push payload into frame
        for &byte in payload_data {
            complete_payload.push(byte);
        }

        // Calculate and push checksum into frame
        let checksum_in_bytes = checksum(payload_data).to_be_bytes();
        for checksum_byte in checksum_in_bytes {
            complete_payload.push(checksum_byte);
        }

        Self {
            content: complete_payload,
        }
    }

    pub fn from_bytes(frame: &[u8]) -> Self {
        Self {
            content: frame.to_vec(),
        }
    }
    pub fn get_sequence_number_and_payload_and_checksum(&self) -> (u8, Vec<u8>, u32) {
        let frame_number = *self.content.first().expect("Frame should not be empty");
        let (payload, checksum) = self
            .content
            .split_first()
            .expect("Frame should have at least length 2")
            .1
            .split_last_chunk::<4>()
            .unwrap_or((&[], &[0, 0, 0, 0]));

        let checksum: u32 =
            u32::from_be_bytes([checksum[0], checksum[1], checksum[2], checksum[3]]);

        (frame_number, payload.to_vec(), checksum)
    }
}

impl Packet for Frame {
    fn simulate_errors_with_probability(
        &self,
        bit_error_probability: f64,
        rng: &mut rand::rngs::ThreadRng,
    ) -> Self {
        let mut cloned_content = self.content.clone();
        for byte in &mut cloned_content {
            simulate_error_in_byte_with_probability(byte, bit_error_probability, rng);
        }
        Self {
            content: cloned_content,
        }
    }
    fn is_valid(&self) -> bool {
        let (_received_frame_number, received_payload, received_checksum) =
            self.get_sequence_number_and_payload_and_checksum();

        let computed_checksum = checksum(&received_payload);
        let is_valid = received_checksum == computed_checksum;
        return is_valid;
    }
}

impl Display for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut res = String::with_capacity(self.content.len() * 9);
        for byte in &self.content {
            res.push_str(&format!("{:08b}", byte));
        }
        write!(f, "{}", res)
    }
}
/*
impl Display for ByteWithParity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Show 8 data bits, then the parity bit
        write!(f, "{:08b}{}", self.byte(), self.parity_bit())
    }
}
    */
