//! Public-only, clear WTP/WSP CA enrollment endpoint for the isolated lab.
use std::io;
use std::net::{SocketAddr, UdpSocket};

use super::wsp;

pub(super) struct Responder {
    socket: UdpSocket,
    ca: Vec<u8>,
}

impl Responder {
    pub fn new(socket: UdpSocket, ca: Vec<u8>) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        Ok(Self { socket, ca })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn poll(&mut self) -> io::Result<()> {
        let mut buffer = [0; 4096];
        // Bound work per turn so enrollment cannot starve WTLS timers/controls.
        for _ in 0..32 {
            let (size, remote) = match self.socket.recv_from(&mut buffer) {
                Ok(datagram) => datagram,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            if let Some(reply) = wsp::enrollment_reply(&buffer[..size], &self.ca) {
                self.socket.send_to(&reply, remote)?;
            }
        }
        Ok(())
    }
}
