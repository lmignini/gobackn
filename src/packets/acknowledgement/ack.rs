use std::net::Ipv4Addr;

use crate::{
    checksum,
    packets::{ACK_VALUE, Packet},
    simulate_error_in_byte_with_probability,
};

pub const ACK_BYTES_LENGTH: usize = 1 + 1 + 4 + 4; // 1 byte for ACK + 1 byte for sequence number + 4 bytes for RX IP + 4 bytes for checksum 
#[derive(Debug, PartialEq, Clone)]
pub struct ACK {
    content: Vec<u8>,
}

impl ACK {
    pub fn new(sequence_number: u8, rx_ip_addr: Ipv4Addr) -> Self {
        let mut vec = vec![ACK_VALUE, sequence_number];
        vec.extend_from_slice(&rx_ip_addr.to_bits().to_be_bytes());
        let checksum = checksum(&vec);

        vec.extend_from_slice(&checksum.to_be_bytes());

        assert_eq!(vec.len(), ACK_BYTES_LENGTH);
        Self { content: vec }
    }

    // Note: This can build an invalid ACK
    pub fn from_bytes(bytes: &[u8]) -> Self {
        assert!(bytes.len() == ACK_BYTES_LENGTH);
        Self {
            content: bytes.to_vec(),
        }
    }

    pub fn to_bytes(&self) -> &[u8] {
        &self.content
    }

    pub fn sequence_number(&self) -> u8 {
        *self
            .content
            .get(1)
            .expect("Second byte of ACK is sequence_number")
    }

    pub fn rx_ip_addr(&self) -> Ipv4Addr {
        let ip_bytes = &self.content[2..6];

        Ipv4Addr::from_bits(u32::from_be_bytes(
            ip_bytes.try_into().expect("Slice is 4 bytes"),
        ))
    }
}

impl Packet for ACK {
    fn simulate_errors_with_probability(
        &self,
        bit_error_probability: f64,
        rng: &mut rand::rngs::ThreadRng,
    ) -> Self {
        let mut cloned_ack = self.clone();
        for byte in &mut cloned_ack.content {
            simulate_error_in_byte_with_probability(byte, bit_error_probability, rng);
        }
        cloned_ack
    }
    fn is_valid(&self) -> bool {
        let computed_checksum = checksum(
            self.content
                .first_chunk::<6>()
                .expect("First 6 bytes are ACK_VALUE and sequence number"),
        );

        let received_checksum = u32::from_be_bytes(
            *self
                .content
                .last_chunk::<4>()
                .expect("Last 4 bytes are CRC32"),
        );

        computed_checksum == received_checksum
    }
}
