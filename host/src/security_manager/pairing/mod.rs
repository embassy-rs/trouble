use bt_hci::param::ConnHandle;
use embassy_time::Instant;

use self::util::PairingMethod;
use crate::connection::{ConnectionEvent, SecurityLevel};
use crate::security_manager::types::{BondingFlag, Command, PairingFeatures};
use crate::security_manager::TxPacket;
use crate::{Address, BondInformation, Error, IoCapabilities, LongTermKey, PacketPool};

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct PairingData {
    local_address: Address,
    peer_address: Address,
    local_features: PairingFeatures,
    peer_features: PairingFeatures,
    pairing_method: PairingMethod,
    timeout_at: Instant,
    bond_information: Option<BondInformation>,
    /// The stored bond the link was encrypted with, when encryption resumed a bond instead of
    /// pairing. Set only once encryption has succeeded.
    resumed_bond: Option<BondInformation>,
}

impl PairingData {
    fn new(
        local_address: Address,
        peer_address: Address,
        local_io: IoCapabilities,
        timeout: embassy_time::Duration,
    ) -> PairingData {
        PairingData {
            local_address,
            peer_address,
            local_features: PairingFeatures {
                io_capabilities: local_io,
                ..Default::default()
            },
            peer_features: PairingFeatures::default(),
            pairing_method: PairingMethod::JustWorks,
            timeout_at: Instant::now() + timeout,
            bond_information: None,
            resumed_bond: None,
        }
    }

    fn want_bonding(&self) -> bool {
        matches!(self.local_features.security_properties.bond(), BondingFlag::Bonding)
            && matches!(self.peer_features.security_properties.bond(), BondingFlag::Bonding)
    }
}

#[cfg(feature = "central")]
pub mod central;
#[cfg(all(feature = "legacy-pairing", feature = "central"))]
pub mod legacy_central;
#[cfg(feature = "legacy-pairing")]
pub mod legacy_peripheral;
pub mod peripheral;
mod util;

pub(super) enum Input<'a> {
    Command(Command, &'a [u8]),
    Event(Event),
}

pub trait PairingOps<P: PacketPool> {
    fn try_send_packet(&mut self, packet: TxPacket<P>) -> Result<(), Error>;
    fn find_bond(&self) -> Option<BondInformation>;
    fn try_enable_bonded_encryption(&mut self) -> Result<Option<BondInformation>, Error>;
    fn try_enable_encryption(
        &mut self,
        ltk: &LongTermKey,
        security_level: SecurityLevel,
        is_bonded: bool,
        #[cfg(feature = "legacy-pairing")] ediv: u16,
        #[cfg(feature = "legacy-pairing")] rand: [u8; 8],
        #[cfg(feature = "legacy-pairing")] encryption_key_len: u8,
    ) -> Result<BondInformation, Error>;
    fn try_update_bond_information(&mut self, bond: &BondInformation) -> Result<(), Error>;
    fn connection_handle(&mut self) -> ConnHandle;
    fn try_send_connection_event(&mut self, event: ConnectionEvent) -> Result<(), Error>;
    fn bonding_flag(&self) -> BondingFlag;
    /// Whether OOB data is available for this connection.
    fn oob_available(&self) -> bool;
    /// Get the configured passkey, if any.
    /// When Some, this passkey should be used for PassKey Entry pairing instead of generating a random one.
    fn passkey(&self) -> Option<u32>;
    /// The persistent LESC secret key.
    fn secret_key(&self) -> &crate::security_manager::crypto::SecretKey;
    /// The persistent LESC public key.
    fn public_key(&self) -> &crate::security_manager::crypto::PublicKey;
    /// The local Identity Resolving Key, if privacy is enabled.
    /// If there is no local IRK, all zeros are returned.
    fn local_irk(&self) -> [u8; 16];
    /// The local identity address (public or static random), used for Identity Address Information.
    /// This is distinct from the address used for pairing calculations, which may be an RPA.
    fn local_identity_address(&self) -> Result<Address, Error>;
}

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
enum State {
    #[cfg(feature = "central")]
    Central(central::Pairing),
    Peripheral(peripheral::Pairing),
    #[cfg(all(feature = "legacy-pairing", feature = "central"))]
    LegacyCentral(legacy_central::Pairing),
    #[cfg(feature = "legacy-pairing")]
    LegacyPeripheral(legacy_peripheral::Pairing),
}

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Pairing {
    pairing_data: PairingData,
    state: State,
}

impl Pairing {
    pub(crate) fn is_central(&self) -> bool {
        match &self.state {
            #[cfg(feature = "central")]
            State::Central(_) => true,
            #[cfg(all(feature = "legacy-pairing", feature = "central"))]
            State::LegacyCentral(_) => true,
            _ => false,
        }
    }

    #[cfg(all(feature = "legacy-pairing", feature = "central"))]
    pub(crate) fn is_lesc_central(&self) -> bool {
        matches!(&self.state, State::Central(_))
    }

    #[cfg(feature = "legacy-pairing")]
    pub(crate) fn is_lesc_peripheral(&self) -> bool {
        matches!(&self.state, State::Peripheral(_))
    }

    pub(crate) fn result(&self) -> Option<Result<(), Error>> {
        match &self.state {
            #[cfg(feature = "central")]
            State::Central(c) => c.result(),
            State::Peripheral(p) => p.result(),
            #[cfg(all(feature = "legacy-pairing", feature = "central"))]
            State::LegacyCentral(c) => c.result(),
            #[cfg(feature = "legacy-pairing")]
            State::LegacyPeripheral(p) => p.result(),
        }
    }

    pub(crate) fn handle_l2cap_command<P: PacketPool, OPS: PairingOps<P>>(
        &mut self,
        command: Command,
        payload: &[u8],
        ops: &mut OPS,
    ) -> Result<(), Error> {
        self.handle_input(Input::Command(command, payload), ops)
    }

    pub(crate) fn handle_event<P: PacketPool, OPS: PairingOps<P>>(
        &mut self,
        event: Event,
        ops: &mut OPS,
    ) -> Result<(), Error> {
        self.handle_input(Input::Event(event), ops)
    }

    fn handle_input<P: PacketPool, OPS: PairingOps<P>>(
        &mut self,
        input: Input<'_>,
        ops: &mut OPS,
    ) -> Result<(), Error> {
        match &mut self.state {
            #[cfg(feature = "central")]
            State::Central(central) => central.handle_input(input, &mut self.pairing_data, ops),
            State::Peripheral(peripheral) => peripheral.handle_input(input, &mut self.pairing_data, ops),
            #[cfg(all(feature = "legacy-pairing", feature = "central"))]
            State::LegacyCentral(central) => central.handle_input(input, &mut self.pairing_data, ops),
            #[cfg(feature = "legacy-pairing")]
            State::LegacyPeripheral(peripheral) => peripheral.handle_input(input, &mut self.pairing_data, ops),
        }
    }

    pub(crate) fn security_level(&self) -> SecurityLevel {
        let is_encrypted = match &self.state {
            #[cfg(feature = "central")]
            State::Central(c) => c.is_encrypted(),
            State::Peripheral(p) => p.is_encrypted(),
            #[cfg(all(feature = "legacy-pairing", feature = "central"))]
            State::LegacyCentral(c) => c.is_encrypted(),
            #[cfg(feature = "legacy-pairing")]
            State::LegacyPeripheral(p) => p.is_encrypted(),
        };
        if is_encrypted {
            self.pairing_data
                .bond_information
                .as_ref()
                .map(|x| x.security_level)
                .unwrap_or(SecurityLevel::NoEncryption)
        } else {
            SecurityLevel::NoEncryption
        }
    }

    pub(crate) fn bond_information(&self) -> Option<&BondInformation> {
        self.pairing_data.bond_information.as_ref()
    }

    /// The stored bond the link was encrypted with, when encryption resumed a bond instead of
    /// pairing. `PairingComplete` does not carry it, so the `Encrypted` event takes it from here.
    pub(crate) fn resumed_bond(&self) -> Option<&BondInformation> {
        self.pairing_data.resumed_bond.as_ref()
    }

    #[cfg(feature = "central")]
    pub(crate) fn new_central(local_address: Address, peer_address: Address, local_io: IoCapabilities) -> Pairing {
        Pairing {
            pairing_data: PairingData::new(
                local_address,
                peer_address,
                local_io,
                crate::security_manager::constants::TIMEOUT_DISABLE,
            ),
            state: State::Central(central::Pairing::new_idle()),
        }
    }

    #[cfg(feature = "central")]
    pub(crate) fn initiate_central<P: PacketPool, OPS: PairingOps<P>>(
        local_address: Address,
        peer_address: Address,
        ops: &mut OPS,
        local_io: IoCapabilities,
        user_initiated: bool,
    ) -> Result<Self, Error> {
        let mut pairing_data = PairingData::new(
            local_address,
            peer_address,
            local_io,
            crate::security_manager::constants::TIMEOUT_DISABLE,
        );
        let state = central::Pairing::initiate(&mut pairing_data, ops, user_initiated)?;
        pairing_data.timeout_at = Instant::now() + crate::security_manager::constants::TIMEOUT;
        Ok(Pairing {
            pairing_data,
            state: State::Central(state),
        })
    }

    pub(crate) fn new_peripheral(local_address: Address, peer_address: Address, local_io: IoCapabilities) -> Pairing {
        Pairing {
            pairing_data: PairingData::new(
                local_address,
                peer_address,
                local_io,
                crate::security_manager::constants::TIMEOUT,
            ),
            state: State::Peripheral(peripheral::Pairing::new()),
        }
    }

    #[cfg(feature = "legacy-pairing")]
    pub(crate) fn new_legacy_peripheral(
        local_address: Address,
        peer_address: Address,
        local_io: IoCapabilities,
    ) -> Pairing {
        Pairing {
            pairing_data: PairingData::new(
                local_address,
                peer_address,
                local_io,
                crate::security_manager::constants::TIMEOUT,
            ),
            state: State::LegacyPeripheral(legacy_peripheral::Pairing::new()),
        }
    }

    pub(crate) fn initiate_peripheral<P: PacketPool, OPS: PairingOps<P>>(
        local_address: Address,
        peer_address: Address,
        ops: &mut OPS,
        local_io: IoCapabilities,
        user_initiated: bool,
    ) -> Result<Self, Error> {
        let pairing_data = PairingData::new(
            local_address,
            peer_address,
            local_io,
            crate::security_manager::constants::TIMEOUT,
        );
        let state = peripheral::Pairing::initiate(&pairing_data, ops, user_initiated)?;
        Ok(Pairing {
            pairing_data,
            state: State::Peripheral(state),
        })
    }

    /// Switch from a LESC Central to a Legacy Central when the peer doesn't support SC.
    #[cfg(all(feature = "legacy-pairing", feature = "central"))]
    pub(crate) fn switch_to_legacy_central(self) -> Result<Pairing, Error> {
        use crate::codec::Encode;

        let Pairing { pairing_data, state } = self;
        match state {
            State::Central(_) => {
                let mut preq = [0u8; 7];
                preq[0] = u8::from(Command::PairingRequest);
                pairing_data.local_features.encode(&mut preq[1..]).unwrap();
                Ok(Pairing {
                    pairing_data,
                    state: State::LegacyCentral(legacy_central::Pairing::from_lesc_switch(preq)),
                })
            }
            _ => Err(Error::InvalidState),
        }
    }

    /// Switch from a LESC Peripheral to a Legacy Peripheral when the peer doesn't support SC.
    #[cfg(feature = "legacy-pairing")]
    pub(crate) fn switch_to_legacy_peripheral(self) -> Result<Pairing, Error> {
        let Pairing { pairing_data, state } = self;
        match state {
            State::Peripheral(_) => Ok(Pairing {
                pairing_data,
                state: State::LegacyPeripheral(legacy_peripheral::Pairing::new()),
            }),
            _ => Err(Error::InvalidState),
        }
    }

    pub(crate) fn is_waiting_bonded_encryption(&self) -> bool {
        match &self.state {
            #[cfg(feature = "central")]
            State::Central(c) => c.is_waiting_bonded_encryption(),
            _ => false,
        }
    }

    pub(crate) fn peer_address(&self) -> Address {
        self.pairing_data.peer_address
    }

    pub(crate) fn timeout_at(&self) -> Instant {
        if self.result().is_some() {
            Instant::now() + crate::security_manager::constants::TIMEOUT_DISABLE
        } else {
            self.pairing_data.timeout_at
        }
    }

    pub(crate) fn reset_timeout(&mut self) {
        self.pairing_data.timeout_at = Instant::now() + crate::security_manager::constants::TIMEOUT;
    }

    pub(crate) fn mark_timeout(&mut self) {
        match &mut self.state {
            #[cfg(feature = "central")]
            State::Central(c) => c.mark_timeout(),
            State::Peripheral(p) => p.mark_timeout(),
            #[cfg(all(feature = "legacy-pairing", feature = "central"))]
            State::LegacyCentral(c) => c.mark_timeout(),
            #[cfg(feature = "legacy-pairing")]
            State::LegacyPeripheral(p) => p.mark_timeout(),
        }
    }
}

/// OOB data for BLE pairing, exchanged via an out-of-band channel.
///
/// For LESC: `random` is the random nonce r, `confirm` is c = f4(PKx, PKx, r, 0).
/// For legacy: `random` is the TK value, `confirm` is unused (set to zero).
#[derive(Clone, Copy, Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct OobData {
    /// Random nonce (LESC) or TK value (legacy).
    pub random: [u8; 16],
    /// Confirm value (LESC only, zero for legacy).
    pub confirm: [u8; 16],
}

pub enum Event {
    LinkEncryptedResult(bool),
    PassKeyConfirm,
    PassKeyCancel,
    PassKeyInput(u32),
    OobDataReceived { local: OobData, peer: OobData },
}

#[cfg(all(test, feature = "central"))]
mod tests {

    use super::*;
    use crate::{Identity, Packet};

    #[derive(Debug)]
    pub(crate) struct TestPacket(pub(crate) heapless::Vec<u8, 128>);

    impl AsRef<[u8]> for TestPacket {
        fn as_ref(&self) -> &[u8] {
            self.0.as_slice()
        }
    }

    impl AsMut<[u8]> for TestPacket {
        fn as_mut(&mut self) -> &mut [u8] {
            self.0.as_mut_slice()
        }
    }

    impl Packet for TestPacket {}

    #[derive(Debug)]
    pub(crate) struct HeaplessPool;

    impl PacketPool for HeaplessPool {
        type Packet = TestPacket;
        const MTU: usize = 128;

        fn allocate() -> Option<Self::Packet> {
            let mut ret = TestPacket(heapless::Vec::new());
            ret.0.resize(Self::MTU, 0).unwrap();
            Some(ret)
        }

        fn capacity() -> usize {
            isize::MAX as usize
        }
    }

    pub(crate) struct TestOps<const N: usize> {
        pub(crate) sent_packets: heapless::Vec<TxPacket<HeaplessPool>, N>,
        pub(crate) encryptions: heapless::Vec<LongTermKey, 10>,
        pub(crate) connection_events: heapless::Vec<ConnectionEvent, 10>,
        pub(crate) bond_information: Option<BondInformation>,
        pub(crate) bond_rejected: bool,
        pub(crate) bondable: bool,
        pub(crate) oob_available: bool,
        pub(crate) passkey: Option<u32>,
        pub(crate) secret_key: crate::security_manager::crypto::SecretKey,
        pub(crate) public_key: crate::security_manager::crypto::PublicKey,
    }

    impl<const N: usize> TestOps<N> {
        pub(crate) fn new(seed: u64) -> Self {
            let secret_key = crate::security_manager::crypto::SecretKey::new();
            let public_key = secret_key.public_key();
            Self {
                sent_packets: heapless::Vec::new(),
                encryptions: heapless::Vec::new(),
                connection_events: heapless::Vec::new(),
                bond_information: None,
                bond_rejected: false,
                bondable: false,
                oob_available: false,
                passkey: None,
                secret_key,
                public_key,
            }
        }
    }

    impl<const N: usize> PairingOps<HeaplessPool> for TestOps<N> {
        fn try_send_packet(&mut self, packet: TxPacket<HeaplessPool>) -> Result<(), Error> {
            self.sent_packets.push(packet).map_err(|_| Error::OutOfMemory)
        }

        fn try_enable_encryption(
            &mut self,
            ltk: &LongTermKey,
            security_level: SecurityLevel,
            is_bonded: bool,
            #[cfg(feature = "legacy-pairing")] ediv: u16,
            #[cfg(feature = "legacy-pairing")] rand: [u8; 8],
            #[cfg(feature = "legacy-pairing")] encryption_key_len: u8,
        ) -> Result<BondInformation, Error> {
            self.encryptions.push(ltk.clone()).unwrap();
            Ok(BondInformation {
                security_level,
                identity: Identity::default(),
                ltk: ltk.clone(),
                is_bonded,
                #[cfg(feature = "legacy-pairing")]
                ediv,
                #[cfg(feature = "legacy-pairing")]
                rand,
                #[cfg(feature = "legacy-pairing")]
                encryption_key_len,
            })
        }

        fn find_bond(&self) -> Option<BondInformation> {
            self.bond_information.clone()
        }

        fn try_enable_bonded_encryption(&mut self) -> Result<Option<BondInformation>, Error> {
            if self.bond_rejected {
                return Ok(None);
            }
            if let Some(bond) = &self.bond_information {
                self.encryptions.push(bond.ltk.clone()).unwrap();
                Ok(Some(bond.clone()))
            } else {
                Ok(None)
            }
        }

        fn try_update_bond_information(&mut self, bond: &BondInformation) -> Result<(), Error> {
            Ok(())
        }

        fn connection_handle(&mut self) -> ConnHandle {
            ConnHandle::new(2)
        }

        fn try_send_connection_event(&mut self, event: ConnectionEvent) -> Result<(), Error> {
            self.connection_events.push(event).unwrap();
            Ok(())
        }

        fn bonding_flag(&self) -> BondingFlag {
            if self.bondable {
                BondingFlag::Bonding
            } else {
                BondingFlag::NoBonding
            }
        }

        fn oob_available(&self) -> bool {
            self.oob_available
        }

        fn passkey(&self) -> Option<u32> {
            self.passkey
        }

        fn secret_key(&self) -> &crate::security_manager::crypto::SecretKey {
            &self.secret_key
        }

        fn public_key(&self) -> &crate::security_manager::crypto::PublicKey {
            &self.public_key
        }

        fn local_irk(&self) -> [u8; 16] {
            [0; 16]
        }

        fn local_identity_address(&self) -> Result<Address, Error> {
            Ok(Address::random([0xff, 0x8f, 0x08, 0x05, 0xe4, 0xff]))
        }
    }

    #[test]
    fn just_works() {
        let peripheral = Address::random([0xff, 1, 2, 3, 4, 5]);
        let central = Address::random([0xff, 2, 2, 3, 4, 5]);

        let mut peripheral_ops = TestOps::<10>::new(0xDEAD);
        let mut central_ops = TestOps::<10>::new(0xBEEF);

        let mut peripheral_pairing = Pairing::new_peripheral(peripheral, central, IoCapabilities::NoInputNoOutput);
        let mut central_pairing = Pairing::initiate_central(
            central,
            peripheral,
            &mut central_ops,
            IoCapabilities::NoInputNoOutput,
            true,
        )
        .unwrap();

        let mut num_central_data_sent = 0;
        let mut num_peripheral_data_sent = 0;
        transmit_packets(
            &mut peripheral_ops,
            &mut central_ops,
            &mut peripheral_pairing,
            &mut central_pairing,
            &mut num_central_data_sent,
            &mut num_peripheral_data_sent,
        );

        assert_eq!(central_ops.encryptions[0], peripheral_ops.encryptions[0]);
        central_pairing
            .handle_event(Event::LinkEncryptedResult(true), &mut central_ops)
            .unwrap();
        peripheral_pairing
            .handle_event(Event::LinkEncryptedResult(true), &mut peripheral_ops)
            .unwrap();

        assert!(matches!(
            central_ops.connection_events[0],
            ConnectionEvent::PairingComplete {
                security_level: SecurityLevel::Encrypted,
                bond: None
            }
        ));
        assert!(matches!(
            peripheral_ops.connection_events[0],
            ConnectionEvent::PairingComplete {
                security_level: SecurityLevel::Encrypted,
                bond: None
            }
        ));
        assert_eq!(central_pairing.security_level(), SecurityLevel::Encrypted);
        assert_eq!(peripheral_pairing.security_level(), SecurityLevel::Encrypted);
    }

    #[test]
    fn numeric_compare() {
        let peripheral = Address::random([0xff, 1, 2, 3, 4, 5]);
        let central = Address::random([0xff, 2, 2, 3, 4, 5]);

        let mut peripheral_ops = TestOps::<10>::new(0xDEAD);
        let mut central_ops = TestOps::<10>::new(0xBEEF);

        let mut peripheral_pairing = Pairing::new_peripheral(peripheral, central, IoCapabilities::DisplayYesNo);
        let mut central_pairing = Pairing::initiate_central(
            central,
            peripheral,
            &mut central_ops,
            IoCapabilities::DisplayYesNo,
            true,
        )
        .unwrap();

        let mut num_central_data_sent = 0;
        let mut num_peripheral_data_sent = 0;
        transmit_packets(
            &mut peripheral_ops,
            &mut central_ops,
            &mut peripheral_pairing,
            &mut central_pairing,
            &mut num_central_data_sent,
            &mut num_peripheral_data_sent,
        );

        let (central_numeric, peripheral_numeric) = {
            let central = match &central_ops.connection_events[0] {
                ConnectionEvent::PassKeyConfirm(n) => n,
                _ => panic!("Unexpected connection event"),
            };

            let peripheral = match &peripheral_ops.connection_events[0] {
                ConnectionEvent::PassKeyConfirm(n) => n,
                _ => panic!("Unexpected connection event"),
            };

            (*central, *peripheral)
        };

        assert_eq!(central_numeric, peripheral_numeric);
        central_pairing
            .handle_event(Event::PassKeyConfirm, &mut central_ops)
            .unwrap();
        peripheral_pairing
            .handle_event(Event::PassKeyConfirm, &mut peripheral_ops)
            .unwrap();

        transmit_packets(
            &mut peripheral_ops,
            &mut central_ops,
            &mut peripheral_pairing,
            &mut central_pairing,
            &mut num_central_data_sent,
            &mut num_peripheral_data_sent,
        );

        assert_eq!(central_ops.encryptions[0], peripheral_ops.encryptions[0]);
        central_pairing
            .handle_event(Event::LinkEncryptedResult(true), &mut central_ops)
            .unwrap();
        peripheral_pairing
            .handle_event(Event::LinkEncryptedResult(true), &mut peripheral_ops)
            .unwrap();

        assert!(matches!(
            central_ops.connection_events[1],
            ConnectionEvent::PairingComplete {
                security_level: SecurityLevel::EncryptedAuthenticated,
                bond: None
            }
        ));
        assert!(matches!(
            peripheral_ops.connection_events[1],
            ConnectionEvent::PairingComplete {
                security_level: SecurityLevel::EncryptedAuthenticated,
                bond: None
            }
        ));
        assert_eq!(central_pairing.security_level(), SecurityLevel::EncryptedAuthenticated);
        assert_eq!(
            peripheral_pairing.security_level(),
            SecurityLevel::EncryptedAuthenticated
        );
    }

    #[test]
    fn pass_key_entry_keyboard_only() {
        let peripheral = Address::random([0xff, 1, 2, 3, 4, 5]);
        let central = Address::random([0xff, 2, 2, 3, 4, 5]);

        let mut peripheral_ops = TestOps::<80>::new(0xDEAD);
        let mut central_ops = TestOps::<80>::new(0xBEEF);

        let mut peripheral_pairing = Pairing::new_peripheral(peripheral, central, IoCapabilities::KeyboardOnly);
        let mut central_pairing = Pairing::initiate_central(
            central,
            peripheral,
            &mut central_ops,
            IoCapabilities::KeyboardOnly,
            true,
        )
        .unwrap();

        let mut num_central_data_sent = 0;
        let mut num_peripheral_data_sent = 0;
        transmit_packets(
            &mut peripheral_ops,
            &mut central_ops,
            &mut peripheral_pairing,
            &mut central_pairing,
            &mut num_central_data_sent,
            &mut num_peripheral_data_sent,
        );

        assert!(matches!(
            central_ops.connection_events[0],
            ConnectionEvent::PassKeyInput
        ));
        assert!(matches!(
            peripheral_ops.connection_events[0],
            ConnectionEvent::PassKeyInput
        ));

        central_pairing
            .handle_event(Event::PassKeyInput(123456), &mut central_ops)
            .unwrap();
        peripheral_pairing
            .handle_event(Event::PassKeyInput(123456), &mut peripheral_ops)
            .unwrap();

        transmit_packets(
            &mut peripheral_ops,
            &mut central_ops,
            &mut peripheral_pairing,
            &mut central_pairing,
            &mut num_central_data_sent,
            &mut num_peripheral_data_sent,
        );

        assert_eq!(central_ops.encryptions[0], peripheral_ops.encryptions[0]);
        central_pairing
            .handle_event(Event::LinkEncryptedResult(true), &mut central_ops)
            .unwrap();
        peripheral_pairing
            .handle_event(Event::LinkEncryptedResult(true), &mut peripheral_ops)
            .unwrap();

        assert!(matches!(
            central_ops.connection_events[1],
            ConnectionEvent::PairingComplete {
                security_level: SecurityLevel::EncryptedAuthenticated,
                bond: None
            }
        ));
        assert!(matches!(
            peripheral_ops.connection_events[1],
            ConnectionEvent::PairingComplete {
                security_level: SecurityLevel::EncryptedAuthenticated,
                bond: None
            }
        ));
        assert_eq!(central_pairing.security_level(), SecurityLevel::EncryptedAuthenticated);
        assert_eq!(
            peripheral_pairing.security_level(),
            SecurityLevel::EncryptedAuthenticated
        );
    }

    #[test]
    fn pass_key_entry_peripheral_display() {
        let peripheral = Address::random([0xff, 1, 2, 3, 4, 5]);
        let central = Address::random([0xff, 2, 2, 3, 4, 5]);

        let mut peripheral_ops = TestOps::<80>::new(0xDEAD);
        let mut central_ops = TestOps::<80>::new(0xBEEF);

        let mut peripheral_pairing = Pairing::new_peripheral(peripheral, central, IoCapabilities::DisplayOnly);
        let mut central_pairing = Pairing::initiate_central(
            central,
            peripheral,
            &mut central_ops,
            IoCapabilities::KeyboardOnly,
            true,
        )
        .unwrap();

        let mut num_central_data_sent = 0;
        let mut num_peripheral_data_sent = 0;
        transmit_packets(
            &mut peripheral_ops,
            &mut central_ops,
            &mut peripheral_pairing,
            &mut central_pairing,
            &mut num_central_data_sent,
            &mut num_peripheral_data_sent,
        );

        let pass_key = match &peripheral_ops.connection_events[0] {
            ConnectionEvent::PassKeyDisplay(pk) => *pk,
            _ => panic!("Unexpected connection event"),
        };

        assert!(matches!(
            central_ops.connection_events[0],
            ConnectionEvent::PassKeyInput
        ));

        central_pairing
            .handle_event(Event::PassKeyInput(pass_key.value()), &mut central_ops)
            .unwrap();

        transmit_packets(
            &mut peripheral_ops,
            &mut central_ops,
            &mut peripheral_pairing,
            &mut central_pairing,
            &mut num_central_data_sent,
            &mut num_peripheral_data_sent,
        );

        assert_eq!(central_ops.encryptions[0], peripheral_ops.encryptions[0]);
        central_pairing
            .handle_event(Event::LinkEncryptedResult(true), &mut central_ops)
            .unwrap();
        peripheral_pairing
            .handle_event(Event::LinkEncryptedResult(true), &mut peripheral_ops)
            .unwrap();

        assert!(matches!(
            central_ops.connection_events[1],
            ConnectionEvent::PairingComplete {
                security_level: SecurityLevel::EncryptedAuthenticated,
                bond: None
            }
        ));
        assert!(matches!(
            peripheral_ops.connection_events[1],
            ConnectionEvent::PairingComplete {
                security_level: SecurityLevel::EncryptedAuthenticated,
                bond: None
            }
        ));
        assert_eq!(central_pairing.security_level(), SecurityLevel::EncryptedAuthenticated);
        assert_eq!(
            peripheral_pairing.security_level(),
            SecurityLevel::EncryptedAuthenticated
        );
    }

    #[test]
    fn pass_key_entry_central_display() {
        let peripheral = Address::random([0xff, 1, 2, 3, 4, 5]);
        let central = Address::random([0xff, 2, 2, 3, 4, 5]);

        let mut peripheral_ops = TestOps::<80>::new(0xDEAD);
        let mut central_ops = TestOps::<80>::new(0xBEEF);

        let mut peripheral_pairing = Pairing::new_peripheral(peripheral, central, IoCapabilities::KeyboardOnly);
        let mut central_pairing =
            Pairing::initiate_central(central, peripheral, &mut central_ops, IoCapabilities::DisplayOnly, true)
                .unwrap();

        let mut num_central_data_sent = 0;
        let mut num_peripheral_data_sent = 0;
        transmit_packets(
            &mut peripheral_ops,
            &mut central_ops,
            &mut peripheral_pairing,
            &mut central_pairing,
            &mut num_central_data_sent,
            &mut num_peripheral_data_sent,
        );

        let pass_key = match &central_ops.connection_events[0] {
            ConnectionEvent::PassKeyDisplay(pk) => *pk,
            _ => panic!("Unexpected connection event"),
        };

        assert!(matches!(
            peripheral_ops.connection_events[0],
            ConnectionEvent::PassKeyInput
        ));

        peripheral_pairing
            .handle_event(Event::PassKeyInput(pass_key.value()), &mut peripheral_ops)
            .unwrap();

        transmit_packets(
            &mut peripheral_ops,
            &mut central_ops,
            &mut peripheral_pairing,
            &mut central_pairing,
            &mut num_central_data_sent,
            &mut num_peripheral_data_sent,
        );

        assert_eq!(central_ops.encryptions[0], peripheral_ops.encryptions[0]);
        central_pairing
            .handle_event(Event::LinkEncryptedResult(true), &mut central_ops)
            .unwrap();
        peripheral_pairing
            .handle_event(Event::LinkEncryptedResult(true), &mut peripheral_ops)
            .unwrap();

        assert!(matches!(
            central_ops.connection_events[1],
            ConnectionEvent::PairingComplete {
                security_level: SecurityLevel::EncryptedAuthenticated,
                bond: None
            }
        ));
        assert!(matches!(
            peripheral_ops.connection_events[1],
            ConnectionEvent::PairingComplete {
                security_level: SecurityLevel::EncryptedAuthenticated,
                bond: None
            }
        ));
        assert_eq!(central_pairing.security_level(), SecurityLevel::EncryptedAuthenticated);
        assert_eq!(
            peripheral_pairing.security_level(),
            SecurityLevel::EncryptedAuthenticated
        );
    }

    #[test]
    fn bondable_just_works() {
        let peripheral = Address::random([0xff, 1, 2, 3, 4, 5]);
        let central = Address::random([0xff, 2, 2, 3, 4, 5]);

        let mut peripheral_ops = TestOps::<80>::new(0xDEAD);
        let mut central_ops = TestOps::<80>::new(0xBEEF);
        peripheral_ops.bondable = true;
        central_ops.bondable = true;

        let mut peripheral_pairing = Pairing::new_peripheral(peripheral, central, IoCapabilities::NoInputNoOutput);
        let mut central_pairing = Pairing::initiate_central(
            central,
            peripheral,
            &mut central_ops,
            IoCapabilities::NoInputNoOutput,
            true,
        )
        .unwrap();

        let mut num_central_data_sent = 0;
        let mut num_peripheral_data_sent = 0;
        transmit_packets(
            &mut peripheral_ops,
            &mut central_ops,
            &mut peripheral_pairing,
            &mut central_pairing,
            &mut num_central_data_sent,
            &mut num_peripheral_data_sent,
        );

        assert_eq!(central_ops.encryptions[0], peripheral_ops.encryptions[0]);
        central_pairing
            .handle_event(Event::LinkEncryptedResult(true), &mut central_ops)
            .unwrap();
        peripheral_pairing
            .handle_event(Event::LinkEncryptedResult(true), &mut peripheral_ops)
            .unwrap();

        // Exchange identity keys after encryption
        transmit_packets(
            &mut peripheral_ops,
            &mut central_ops,
            &mut peripheral_pairing,
            &mut central_pairing,
            &mut num_central_data_sent,
            &mut num_peripheral_data_sent,
        );

        assert!(matches!(
            central_ops.connection_events[0],
            ConnectionEvent::PairingComplete {
                security_level: SecurityLevel::Encrypted,
                bond: Some(BondInformation {
                    is_bonded: true,
                    security_level: SecurityLevel::Encrypted,
                    ..
                })
            }
        ));
        assert!(matches!(
            peripheral_ops.connection_events[0],
            ConnectionEvent::PairingComplete {
                security_level: SecurityLevel::Encrypted,
                bond: Some(BondInformation {
                    is_bonded: true,
                    security_level: SecurityLevel::Encrypted,
                    ..
                })
            }
        ));
        assert_eq!(central_pairing.security_level(), SecurityLevel::Encrypted);
        assert_eq!(peripheral_pairing.security_level(), SecurityLevel::Encrypted);
        // A new pairing did not resume a stored bond.
        assert!(central_pairing.resumed_bond().is_none());
        assert!(peripheral_pairing.resumed_bond().is_none());
    }

    #[test]
    fn bonded_central_initiates() {
        let peripheral = Address::random([0xff, 1, 2, 3, 4, 5]);
        let central = Address::random([0xff, 2, 2, 3, 4, 5]);

        let mut peripheral_ops = TestOps::<80>::new(0xDEAD);
        let mut central_ops = TestOps::<80>::new(0xBEEF);
        central_ops.bond_information = Some(BondInformation {
            security_level: SecurityLevel::EncryptedAuthenticated,
            is_bonded: true,
            ltk: LongTermKey(1),
            identity: peripheral.into(),
            #[cfg(feature = "legacy-pairing")]
            ediv: 0,
            #[cfg(feature = "legacy-pairing")]
            rand: [0; 8],
            #[cfg(feature = "legacy-pairing")]
            encryption_key_len: 16,
        });

        peripheral_ops.bond_information = Some(BondInformation {
            security_level: SecurityLevel::EncryptedAuthenticated,
            is_bonded: true,
            ltk: LongTermKey(1),
            identity: central.into(),
            #[cfg(feature = "legacy-pairing")]
            ediv: 0,
            #[cfg(feature = "legacy-pairing")]
            rand: [0; 8],
            #[cfg(feature = "legacy-pairing")]
            encryption_key_len: 16,
        });

        let mut peripheral_pairing = Pairing::new_peripheral(peripheral, central, IoCapabilities::NoInputNoOutput);
        let mut central_pairing = Pairing::initiate_central(
            central,
            peripheral,
            &mut central_ops,
            IoCapabilities::NoInputNoOutput,
            true,
        )
        .unwrap();
        assert_eq!(central_ops.sent_packets.len(), 0);
        assert_eq!(peripheral_ops.sent_packets.len(), 0);
        assert_eq!(central_ops.encryptions.len(), 1);
        assert_eq!(central_ops.encryptions[0], LongTermKey(1));

        central_pairing
            .handle_event(Event::LinkEncryptedResult(true), &mut central_ops)
            .unwrap();
        peripheral_pairing
            .handle_event(Event::LinkEncryptedResult(true), &mut peripheral_ops)
            .unwrap();

        assert!(matches!(
            central_ops.connection_events[0],
            ConnectionEvent::PairingComplete {
                security_level: SecurityLevel::EncryptedAuthenticated,
                bond: None
            }
        ));
        assert!(matches!(
            peripheral_ops.connection_events[0],
            ConnectionEvent::PairingComplete {
                security_level: SecurityLevel::EncryptedAuthenticated,
                bond: None
            }
        ));
        assert_eq!(central_ops.connection_events.len(), 1);
        assert_eq!(peripheral_ops.connection_events.len(), 1);
        assert_eq!(central_pairing.security_level(), SecurityLevel::EncryptedAuthenticated);
        assert_eq!(
            peripheral_pairing.security_level(),
            SecurityLevel::EncryptedAuthenticated
        );
        // Both sides report the stored bond the link was encrypted with.
        assert_eq!(central_pairing.resumed_bond().map(|b| b.ltk), Some(LongTermKey(1)));
        assert_eq!(peripheral_pairing.resumed_bond().map(|b| b.ltk), Some(LongTermKey(1)));
    }

    #[test]
    fn bonded_peripheral_initiates() {
        let peripheral = Address::random([0xff, 1, 2, 3, 4, 5]);
        let central = Address::random([0xff, 2, 2, 3, 4, 5]);

        let mut peripheral_ops = TestOps::<80>::new(0xDEAD);
        let mut central_ops = TestOps::<80>::new(0xBEEF);
        central_ops.bond_information = Some(BondInformation {
            security_level: SecurityLevel::EncryptedAuthenticated,
            is_bonded: true,
            ltk: LongTermKey(1),
            identity: peripheral.into(),
            #[cfg(feature = "legacy-pairing")]
            ediv: 0,
            #[cfg(feature = "legacy-pairing")]
            rand: [0; 8],
            #[cfg(feature = "legacy-pairing")]
            encryption_key_len: 16,
        });

        peripheral_ops.bond_information = Some(BondInformation {
            security_level: SecurityLevel::EncryptedAuthenticated,
            is_bonded: true,
            ltk: LongTermKey(1),
            identity: central.into(),
            #[cfg(feature = "legacy-pairing")]
            ediv: 0,
            #[cfg(feature = "legacy-pairing")]
            rand: [0; 8],
            #[cfg(feature = "legacy-pairing")]
            encryption_key_len: 16,
        });

        let mut peripheral_pairing = Pairing::initiate_peripheral(
            peripheral,
            central,
            &mut peripheral_ops,
            IoCapabilities::NoInputNoOutput,
            false,
        )
        .unwrap();
        let mut central_pairing = Pairing::new_central(central, peripheral, IoCapabilities::NoInputNoOutput);

        let mut num_central_data_sent = 0;
        let mut num_peripheral_data_sent = 0;
        transmit_packets(
            &mut peripheral_ops,
            &mut central_ops,
            &mut peripheral_pairing,
            &mut central_pairing,
            &mut num_central_data_sent,
            &mut num_peripheral_data_sent,
        );

        assert_eq!(central_ops.sent_packets.len(), 0);
        assert_eq!(peripheral_ops.sent_packets.len(), 1);
        assert_eq!(central_ops.encryptions.len(), 1);
        assert_eq!(central_ops.encryptions[0], LongTermKey(1));

        central_pairing
            .handle_event(Event::LinkEncryptedResult(true), &mut central_ops)
            .unwrap();
        peripheral_pairing
            .handle_event(Event::LinkEncryptedResult(true), &mut peripheral_ops)
            .unwrap();

        assert!(matches!(
            central_ops.connection_events[0],
            ConnectionEvent::PairingComplete {
                security_level: SecurityLevel::EncryptedAuthenticated,
                bond: None
            }
        ));
        assert!(matches!(
            peripheral_ops.connection_events[0],
            ConnectionEvent::PairingComplete {
                security_level: SecurityLevel::EncryptedAuthenticated,
                bond: None
            }
        ));
        assert_eq!(central_ops.connection_events.len(), 1);
        assert_eq!(peripheral_ops.connection_events.len(), 1);
        assert_eq!(central_pairing.security_level(), SecurityLevel::EncryptedAuthenticated);
        assert_eq!(
            peripheral_pairing.security_level(),
            SecurityLevel::EncryptedAuthenticated
        );
    }

    fn transmit_packets<const N: usize>(
        peripheral_ops: &mut TestOps<N>,
        central_ops: &mut TestOps<N>,
        peripheral_pairing: &mut Pairing,
        central_pairing: &mut Pairing,
        num_central_data_sent: &mut usize,
        num_peripheral_data_sent: &mut usize,
    ) {
        let mut loop_count = 0;
        loop {
            let saved_num_central_data_sent = *num_central_data_sent;
            let saved_num_peripheral_data_sent = *num_peripheral_data_sent;

            while *num_central_data_sent < central_ops.sent_packets.len() {
                peripheral_pairing
                    .handle_l2cap_command(
                        central_ops.sent_packets[*num_central_data_sent].command,
                        central_ops.sent_packets[*num_central_data_sent].payload(),
                        peripheral_ops,
                    )
                    .unwrap();
                *num_central_data_sent += 1;
            }

            while *num_peripheral_data_sent < peripheral_ops.sent_packets.len() {
                central_pairing
                    .handle_l2cap_command(
                        peripheral_ops.sent_packets[*num_peripheral_data_sent].command,
                        peripheral_ops.sent_packets[*num_peripheral_data_sent].payload(),
                        central_ops,
                    )
                    .unwrap();
                *num_peripheral_data_sent += 1;
            }

            if saved_num_central_data_sent == *num_central_data_sent
                && saved_num_peripheral_data_sent == *num_peripheral_data_sent
            {
                break;
            }

            loop_count += 1;
            if loop_count > 10000 {
                panic!("Too many loops");
            }
        }
    }

    fn test_bond(identity: Address) -> BondInformation {
        BondInformation {
            security_level: SecurityLevel::Encrypted,
            is_bonded: true,
            ltk: LongTermKey(1),
            identity: identity.into(),
            #[cfg(feature = "legacy-pairing")]
            ediv: 0,
            #[cfg(feature = "legacy-pairing")]
            rand: [0; 8],
            #[cfg(feature = "legacy-pairing")]
            encryption_key_len: 16,
        }
    }

    #[test]
    fn failed_bonded_encryption_reports_no_resumed_bond() {
        let peripheral = Address::random([0xff, 1, 2, 3, 4, 5]);
        let central = Address::random([0xff, 2, 2, 3, 4, 5]);

        let mut central_ops = TestOps::<80>::new(0xBEEF);
        central_ops.bond_information = Some(test_bond(peripheral));
        let mut central_pairing = Pairing::initiate_central(
            central,
            peripheral,
            &mut central_ops,
            IoCapabilities::NoInputNoOutput,
            true,
        )
        .unwrap();

        // The peer lost the bond: the central falls back to a new pairing.
        central_pairing
            .handle_event(Event::LinkEncryptedResult(false), &mut central_ops)
            .unwrap();
        assert_eq!(central_ops.sent_packets[0].command, Command::PairingRequest);
        assert!(central_pairing.resumed_bond().is_none());
    }

    #[test]
    fn peripheral_reports_resumed_bond_after_rejected_attempt() {
        let peripheral = Address::random([0xff, 1, 2, 3, 4, 5]);
        let central = Address::random([0xff, 2, 2, 3, 4, 5]);

        let mut peripheral_ops = TestOps::<80>::new(0xDEAD);
        peripheral_ops.bond_information = Some(test_bond(central));
        let mut peripheral_pairing = Pairing::initiate_peripheral(
            peripheral,
            central,
            &mut peripheral_ops,
            IoCapabilities::NoInputNoOutput,
            false,
        )
        .unwrap();

        // An earlier encryption attempt on this link failed, then the central encrypted with the
        // stored LTK.
        peripheral_ops.bond_rejected = true;
        peripheral_pairing
            .handle_event(Event::LinkEncryptedResult(true), &mut peripheral_ops)
            .unwrap();
        assert_eq!(peripheral_pairing.resumed_bond().map(|b| b.ltk), Some(LongTermKey(1)));
    }

    #[test]
    fn rejected_bond_security_request_does_not_start_pairing() {
        let peripheral = Address::random([0xff, 1, 2, 3, 4, 5]);
        let central = Address::random([0xff, 2, 2, 3, 4, 5]);

        let mut peripheral_ops = TestOps::<80>::new(0xDEAD);
        let mut central_ops = TestOps::<80>::new(0xBEEF);
        // The central still has a stored bond, but encryption with it already failed
        // on this connection, so bonded encryption is not available
        central_ops.bond_information = Some(BondInformation {
            security_level: SecurityLevel::Encrypted,
            is_bonded: true,
            ltk: LongTermKey(1),
            identity: peripheral.into(),
            #[cfg(feature = "legacy-pairing")]
            ediv: 0,
            #[cfg(feature = "legacy-pairing")]
            rand: [0; 8],
            #[cfg(feature = "legacy-pairing")]
            encryption_key_len: 16,
        });
        central_ops.bond_rejected = true;

        let _peripheral_pairing = Pairing::initiate_peripheral(
            peripheral,
            central,
            &mut peripheral_ops,
            IoCapabilities::NoInputNoOutput,
            false,
        )
        .unwrap();
        let mut central_pairing = Pairing::new_central(central, peripheral, IoCapabilities::NoInputNoOutput);

        assert_eq!(peripheral_ops.sent_packets[0].command, Command::SecurityRequest);
        let res = central_pairing.handle_l2cap_command(
            peripheral_ops.sent_packets[0].command,
            peripheral_ops.sent_packets[0].payload(),
            &mut central_ops,
        );

        // Rejected with Pairing Not Supported (Vol 3, Part H, 2.4.6) and the app is told. No panic
        // and no second encryption attempt with the rejected key
        let expected = Error::Security(crate::security_manager::Reason::PairingNotSupported);
        assert_eq!(res, Err(expected.clone()));
        assert!(central_ops.sent_packets.is_empty());
        assert!(central_ops.encryptions.is_empty());
        assert!(matches!(
            central_ops.connection_events.as_slice(),
            [ConnectionEvent::PairingFailed(e)] if *e == expected
        ));
    }

    #[test]
    fn oob_lesc_bilateral() {
        use crate::security_manager::crypto::Nonce;

        let peripheral_addr = Address::random([0xff, 1, 2, 3, 4, 5]);
        let central_addr = Address::random([0xff, 2, 2, 3, 4, 5]);

        let mut peripheral_ops = TestOps::<10>::new(0xDEAD);
        let mut central_ops = TestOps::<10>::new(0xBEEF);
        peripheral_ops.oob_available = true;
        central_ops.oob_available = true;

        // Generate OOB data for each side from their persistent keypair
        let central_oob = {
            let r = Nonce::new();
            let c = r.f4(central_ops.public_key.x(), central_ops.public_key.x(), 0);
            OobData {
                random: r.0.to_le_bytes(),
                confirm: c.0.to_le_bytes(),
            }
        };
        let peripheral_oob = {
            let r = Nonce::new();
            let c = r.f4(peripheral_ops.public_key.x(), peripheral_ops.public_key.x(), 0);
            OobData {
                random: r.0.to_le_bytes(),
                confirm: c.0.to_le_bytes(),
            }
        };

        let mut peripheral_pairing =
            Pairing::new_peripheral(peripheral_addr, central_addr, IoCapabilities::NoInputNoOutput);
        let mut central_pairing = Pairing::initiate_central(
            central_addr,
            peripheral_addr,
            &mut central_ops,
            IoCapabilities::NoInputNoOutput,
            true,
        )
        .unwrap();

        let mut num_central_data_sent = 0;
        let mut num_peripheral_data_sent = 0;

        // Exchange packets until both sides pause for OOB data
        transmit_packets(
            &mut peripheral_ops,
            &mut central_ops,
            &mut peripheral_pairing,
            &mut central_pairing,
            &mut num_central_data_sent,
            &mut num_peripheral_data_sent,
        );

        // Both sides should have sent OobRequest
        assert!(peripheral_ops
            .connection_events
            .iter()
            .any(|e| matches!(e, ConnectionEvent::OobRequest)));
        assert!(central_ops
            .connection_events
            .iter()
            .any(|e| matches!(e, ConnectionEvent::OobRequest)));

        // Provide OOB data to both sides
        // Central gets: local=central_oob, peer=peripheral_oob
        central_pairing
            .handle_event(
                Event::OobDataReceived {
                    local: central_oob.clone(),
                    peer: peripheral_oob.clone(),
                },
                &mut central_ops,
            )
            .unwrap();
        // Peripheral gets: local=peripheral_oob, peer=central_oob
        peripheral_pairing
            .handle_event(
                Event::OobDataReceived {
                    local: peripheral_oob,
                    peer: central_oob,
                },
                &mut peripheral_ops,
            )
            .unwrap();

        // Continue packet exchange
        transmit_packets(
            &mut peripheral_ops,
            &mut central_ops,
            &mut peripheral_pairing,
            &mut central_pairing,
            &mut num_central_data_sent,
            &mut num_peripheral_data_sent,
        );

        // Both sides should agree on the LTK
        assert_eq!(central_ops.encryptions[0], peripheral_ops.encryptions[0]);

        // Simulate encryption success
        central_pairing
            .handle_event(Event::LinkEncryptedResult(true), &mut central_ops)
            .unwrap();
        peripheral_pairing
            .handle_event(Event::LinkEncryptedResult(true), &mut peripheral_ops)
            .unwrap();

        // OOB is authenticated
        assert!(central_ops.connection_events.iter().any(|e| matches!(
            e,
            ConnectionEvent::PairingComplete {
                security_level: SecurityLevel::EncryptedAuthenticated,
                ..
            }
        )));
        assert!(peripheral_ops.connection_events.iter().any(|e| matches!(
            e,
            ConnectionEvent::PairingComplete {
                security_level: SecurityLevel::EncryptedAuthenticated,
                ..
            }
        )));
    }

    /// OOB pairing where only the central has OOB data (central OOB=1, peripheral OOB=0).
    /// Per spec 2.3.5.6.3, the peripheral skips the confirm check for the central's OOB
    /// and sets ra=0 since it didn't receive the central's OOB data.
    #[test]
    fn oob_lesc_central_only() {
        use crate::security_manager::crypto::Nonce;

        let peripheral_addr = Address::random([0xff, 1, 2, 3, 4, 5]);
        let central_addr = Address::random([0xff, 2, 2, 3, 4, 5]);

        let mut peripheral_ops = TestOps::<10>::new(0xDEAD);
        let mut central_ops = TestOps::<10>::new(0xBEEF);
        // Only central has OOB
        peripheral_ops.oob_available = false;
        central_ops.oob_available = true;

        // Generate OOB data for central (the side that has it)
        let central_oob = {
            let r = Nonce::new();
            let c = r.f4(central_ops.public_key.x(), central_ops.public_key.x(), 0);
            OobData {
                random: r.0.to_le_bytes(),
                confirm: c.0.to_le_bytes(),
            }
        };
        // Peripheral generates local OOB but has no peer OOB data
        let peripheral_oob = {
            let r = Nonce::new();
            let c = r.f4(peripheral_ops.public_key.x(), peripheral_ops.public_key.x(), 0);
            OobData {
                random: r.0.to_le_bytes(),
                confirm: c.0.to_le_bytes(),
            }
        };
        let no_oob = OobData {
            random: [0; 16],
            confirm: [0; 16],
        };

        let mut peripheral_pairing =
            Pairing::new_peripheral(peripheral_addr, central_addr, IoCapabilities::NoInputNoOutput);
        let mut central_pairing = Pairing::initiate_central(
            central_addr,
            peripheral_addr,
            &mut central_ops,
            IoCapabilities::NoInputNoOutput,
            true,
        )
        .unwrap();

        let mut num_central_data_sent = 0;
        let mut num_peripheral_data_sent = 0;

        transmit_packets(
            &mut peripheral_ops,
            &mut central_ops,
            &mut peripheral_pairing,
            &mut central_pairing,
            &mut num_central_data_sent,
            &mut num_peripheral_data_sent,
        );

        // Central has peripheral's OOB data (received out of band)
        central_pairing
            .handle_event(
                Event::OobDataReceived {
                    local: central_oob,
                    peer: peripheral_oob,
                },
                &mut central_ops,
            )
            .unwrap();
        // Peripheral has no peer OOB data — zeros for peer
        peripheral_pairing
            .handle_event(
                Event::OobDataReceived {
                    local: peripheral_oob,
                    peer: no_oob,
                },
                &mut peripheral_ops,
            )
            .unwrap();

        transmit_packets(
            &mut peripheral_ops,
            &mut central_ops,
            &mut peripheral_pairing,
            &mut central_pairing,
            &mut num_central_data_sent,
            &mut num_peripheral_data_sent,
        );

        assert_eq!(central_ops.encryptions[0], peripheral_ops.encryptions[0]);

        central_pairing
            .handle_event(Event::LinkEncryptedResult(true), &mut central_ops)
            .unwrap();
        peripheral_pairing
            .handle_event(Event::LinkEncryptedResult(true), &mut peripheral_ops)
            .unwrap();

        assert!(central_ops.connection_events.iter().any(|e| matches!(
            e,
            ConnectionEvent::PairingComplete {
                security_level: SecurityLevel::EncryptedAuthenticated,
                ..
            }
        )));
        assert!(peripheral_ops.connection_events.iter().any(|e| matches!(
            e,
            ConnectionEvent::PairingComplete {
                security_level: SecurityLevel::EncryptedAuthenticated,
                ..
            }
        )));
    }

    /// OOB pairing where only the peripheral has OOB data (central OOB=0, peripheral OOB=1).
    #[test]
    fn oob_lesc_peripheral_only() {
        use crate::security_manager::crypto::Nonce;

        let peripheral_addr = Address::random([0xff, 1, 2, 3, 4, 5]);
        let central_addr = Address::random([0xff, 2, 2, 3, 4, 5]);

        let mut peripheral_ops = TestOps::<10>::new(0xDEAD);
        let mut central_ops = TestOps::<10>::new(0xBEEF);
        // Only peripheral has OOB
        peripheral_ops.oob_available = true;
        central_ops.oob_available = false;

        // Peripheral generates local OOB data
        let peripheral_oob = {
            let r = Nonce::new();
            let c = r.f4(peripheral_ops.public_key.x(), peripheral_ops.public_key.x(), 0);
            OobData {
                random: r.0.to_le_bytes(),
                confirm: c.0.to_le_bytes(),
            }
        };
        // Central generates local OOB but has no peer OOB data
        let central_oob = {
            let r = Nonce::new();
            let c = r.f4(central_ops.public_key.x(), central_ops.public_key.x(), 0);
            OobData {
                random: r.0.to_le_bytes(),
                confirm: c.0.to_le_bytes(),
            }
        };
        let no_oob = OobData {
            random: [0; 16],
            confirm: [0; 16],
        };

        let mut peripheral_pairing =
            Pairing::new_peripheral(peripheral_addr, central_addr, IoCapabilities::NoInputNoOutput);
        let mut central_pairing = Pairing::initiate_central(
            central_addr,
            peripheral_addr,
            &mut central_ops,
            IoCapabilities::NoInputNoOutput,
            true,
        )
        .unwrap();

        let mut num_central_data_sent = 0;
        let mut num_peripheral_data_sent = 0;

        transmit_packets(
            &mut peripheral_ops,
            &mut central_ops,
            &mut peripheral_pairing,
            &mut central_pairing,
            &mut num_central_data_sent,
            &mut num_peripheral_data_sent,
        );

        // Central has no peer OOB data — zeros for peer
        central_pairing
            .handle_event(
                Event::OobDataReceived {
                    local: central_oob,
                    peer: no_oob,
                },
                &mut central_ops,
            )
            .unwrap();
        // Peripheral has central's OOB data (received out of band)
        peripheral_pairing
            .handle_event(
                Event::OobDataReceived {
                    local: peripheral_oob,
                    peer: central_oob,
                },
                &mut peripheral_ops,
            )
            .unwrap();

        transmit_packets(
            &mut peripheral_ops,
            &mut central_ops,
            &mut peripheral_pairing,
            &mut central_pairing,
            &mut num_central_data_sent,
            &mut num_peripheral_data_sent,
        );

        assert_eq!(central_ops.encryptions[0], peripheral_ops.encryptions[0]);

        central_pairing
            .handle_event(Event::LinkEncryptedResult(true), &mut central_ops)
            .unwrap();
        peripheral_pairing
            .handle_event(Event::LinkEncryptedResult(true), &mut peripheral_ops)
            .unwrap();

        assert!(central_ops.connection_events.iter().any(|e| matches!(
            e,
            ConnectionEvent::PairingComplete {
                security_level: SecurityLevel::EncryptedAuthenticated,
                ..
            }
        )));
        assert!(peripheral_ops.connection_events.iter().any(|e| matches!(
            e,
            ConnectionEvent::PairingComplete {
                security_level: SecurityLevel::EncryptedAuthenticated,
                ..
            }
        )));
    }

    #[test]
    fn oob_lesc_confirm_mismatch() {
        use crate::security_manager::crypto::Nonce;

        let peripheral_addr = Address::random([0xff, 1, 2, 3, 4, 5]);
        let central_addr = Address::random([0xff, 2, 2, 3, 4, 5]);

        let mut peripheral_ops = TestOps::<10>::new(0xDEAD);
        let mut central_ops = TestOps::<10>::new(0xBEEF);
        peripheral_ops.oob_available = true;
        central_ops.oob_available = true;

        // Generate valid central OOB
        let central_oob = {
            let r = Nonce::new();
            let c = r.f4(central_ops.public_key.x(), central_ops.public_key.x(), 0);
            OobData {
                random: r.0.to_le_bytes(),
                confirm: c.0.to_le_bytes(),
            }
        };

        // Generate peripheral OOB with WRONG confirm
        let peripheral_oob = OobData {
            random: [1; 16],
            confirm: [2; 16], // Wrong confirm
        };

        let mut peripheral_pairing =
            Pairing::new_peripheral(peripheral_addr, central_addr, IoCapabilities::NoInputNoOutput);
        let mut central_pairing = Pairing::initiate_central(
            central_addr,
            peripheral_addr,
            &mut central_ops,
            IoCapabilities::NoInputNoOutput,
            true,
        )
        .unwrap();

        let mut num_central_data_sent = 0;
        let mut num_peripheral_data_sent = 0;

        transmit_packets(
            &mut peripheral_ops,
            &mut central_ops,
            &mut peripheral_pairing,
            &mut central_pairing,
            &mut num_central_data_sent,
            &mut num_peripheral_data_sent,
        );

        // Central tries to verify the bad peripheral OOB — should fail
        let result = central_pairing.handle_event(
            Event::OobDataReceived {
                local: central_oob,
                peer: peripheral_oob,
            },
            &mut central_ops,
        );

        assert!(matches!(
            result,
            Err(Error::Security(crate::security_manager::Reason::ConfirmValueFailed))
        ));
    }
}
