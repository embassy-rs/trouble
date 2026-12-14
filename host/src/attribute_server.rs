use core::marker::PhantomData;

use embassy_sync::blocking_mutex::raw::RawMutex;

use self::client_att_table::ClientAttTables;
pub use self::client_att_table::{ClientAttTable, ClientAttTableBuilder, ClientAttTableView};
use crate::att::{self, AttClient, AttCmd, AttErrorCode, AttReq};
use crate::attribute::{Attribute, AttributeData, AttributeTable, CCCD};
use crate::connection::Connection;
use crate::cursor::WriteCursor;
#[cfg(feature = "gatt")]
use crate::types::gatt_traits::AsGatt;
use crate::types::uuid::Uuid;
use crate::{codec, Error, Identity, PacketPool};

mod client_att_table;

#[derive(Default)]
struct Client {
    identity: ClientIdentity,
    is_connected: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(crate) struct ClientIdentity {
    identity: Identity,
    #[cfg(feature = "per-connection-address")]
    local_address: Option<bt_hci::param::BdAddr>,
}

impl ClientIdentity {
    fn from_connection<P: PacketPool>(conn: &Connection<'_, P>) -> Self {
        Self {
            identity: conn.peer_identity(),
            #[cfg(feature = "per-connection-address")]
            local_address: conn.local_address(),
        }
    }

    fn matches(&self, other: &Self) -> bool {
        #[cfg(feature = "per-connection-address")]
        if self.local_address != other.local_address {
            return false;
        }
        !self.is_empty() && self.identity.match_identity(&other.identity)
    }

    fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

/// A GATT server capable of processing the GATT protocol using the provided table of attributes.
pub struct AttributeServer<'values, M: RawMutex, P: PacketPool, const ATT_MAX: usize, const CONN_MAX: usize> {
    att_table: AttributeTable<'values, M, ATT_MAX>,
    client_att_tables: ClientAttTables<M, CONN_MAX>,
    _p: PhantomData<P>,
}

pub(crate) mod sealed {
    use super::*;

    pub trait DynamicAttributeServer<P: PacketPool> {
        fn connect(&self, connection: &Connection<'_, P>) -> Result<(), Error>;
        fn disconnect(&self, connection: &Connection<'_, P>);
        fn process(
            &self,
            connection: &Connection<'_, P>,
            packet: &AttClient,
            rx: &mut [u8],
        ) -> Result<Option<usize>, Error>;
        fn should_notify(&self, connection: &Connection<'_, P>, cccd_handle: u16) -> bool;
        fn should_indicate(&self, connection: &Connection<'_, P>, cccd_handle: u16) -> bool;
        fn set(&self, connection: &Connection<'_, P>, att_handle: u16, input: &[u8]) -> Result<(), Error>;
        fn get(&self, connection: &Connection<'_, P>, att_handle: u16, buf: &mut [u8]) -> Result<usize, Error>;
        fn update_identity(&self, identity: Identity) -> Result<(), Error>;

        fn can_read(&self, connection: &Connection<'_, P>, handle: u16) -> Result<(), AttErrorCode>;
        fn can_write(&self, connection: &Connection<'_, P>, handle: u16) -> Result<(), AttErrorCode>;
    }
}

/// Type erased attribute server
pub trait DynamicAttributeServer<P: PacketPool>: sealed::DynamicAttributeServer<P> {}

impl<M: RawMutex, P: PacketPool, const ATT_MAX: usize, const CONN_MAX: usize> DynamicAttributeServer<P>
    for AttributeServer<'_, M, P, ATT_MAX, CONN_MAX>
{
}
impl<M: RawMutex, P: PacketPool, const ATT_MAX: usize, const CONN_MAX: usize> sealed::DynamicAttributeServer<P>
    for AttributeServer<'_, M, P, ATT_MAX, CONN_MAX>
{
    fn connect(&self, connection: &Connection<'_, P>) -> Result<(), Error> {
        AttributeServer::connect(self, connection)
    }

    fn disconnect(&self, connection: &Connection<'_, P>) {
        #[cfg(feature = "security")]
        let bonded = connection.is_bonded_peer();
        #[cfg(not(feature = "security"))]
        let bonded = false;

        self.client_att_tables
            .disconnect(&ClientIdentity::from_connection(connection), bonded);
    }

    fn process(
        &self,
        connection: &Connection<'_, P>,
        packet: &AttClient,
        rx: &mut [u8],
    ) -> Result<Option<usize>, Error> {
        let res = AttributeServer::process(self, connection, packet, rx)?;
        Ok(res)
    }

    fn should_notify(&self, connection: &Connection<'_, P>, cccd_handle: u16) -> bool {
        AttributeServer::should_notify(self, connection, cccd_handle)
    }
    fn should_indicate(&self, connection: &Connection<'_, P>, cccd_handle: u16) -> bool {
        AttributeServer::should_indicate(self, connection, cccd_handle)
    }

    fn get(&self, connection: &Connection<'_, P>, att_handle: u16, buf: &mut [u8]) -> Result<usize, Error> {
        self.att_table
            .with_attribute(att_handle, |att| {
                if matches!(att.data, AttributeData::ClientSpecific { .. }) {
                    self.client_att_tables
                        .read(&ClientIdentity::from_connection(connection), att_handle, 0, buf)
                } else {
                    att.read(0, buf)
                }
                .map_err(Into::into)
            })
            .unwrap_or(Err(Error::NotFound))
    }

    fn set(&self, connection: &Connection<'_, P>, att_handle: u16, input: &[u8]) -> Result<(), Error> {
        self.att_table
            .with_attribute_mut(att_handle, |att| {
                if !att.data.is_variable_len() && att.data.capacity() != input.len() {
                    Err(Error::UnexpectedDataLength {
                        expected: att.data.capacity(),
                        actual: input.len(),
                    })
                } else if matches!(att.data, AttributeData::ClientSpecific { .. }) {
                    self.client_att_tables
                        .write(&ClientIdentity::from_connection(connection), att_handle, 0, input)
                        .map_err(Into::into)
                } else {
                    att.write(0, input).map_err(Into::into)
                }
            })
            .unwrap_or(Err(Error::NotFound))
    }

    fn update_identity(&self, identity: Identity) -> Result<(), Error> {
        self.client_att_tables.update_identity(identity)
    }

    fn can_read(&self, connection: &Connection<'_, P>, handle: u16) -> Result<(), AttErrorCode> {
        self.att_table
            .with_attribute(handle, |att| self.can_read(connection, att))
            .unwrap_or(Err(AttErrorCode::INVALID_HANDLE))
    }

    fn can_write(&self, connection: &Connection<'_, P>, handle: u16) -> Result<(), AttErrorCode> {
        self.att_table
            .with_attribute(handle, |att| self.can_write(connection, att))
            .unwrap_or(Err(AttErrorCode::INVALID_HANDLE))
    }
}

impl<'values, M: RawMutex, P: PacketPool, const ATT_MAX: usize, const CONN_MAX: usize>
    AttributeServer<'values, M, P, ATT_MAX, CONN_MAX>
{
    /// Create a new instance of the AttributeServer
    pub fn new(att_table: AttributeTable<'values, M, ATT_MAX>) -> AttributeServer<'values, M, P, ATT_MAX, CONN_MAX> {
        let cccd_tables = ClientAttTables::new(&att_table);
        AttributeServer {
            att_table,
            client_att_tables: cccd_tables,
            _p: PhantomData,
        }
    }

    /// Create the server directly in `place`, filling the attribute table where it will live.
    ///
    /// The table is created empty in its final location, `build` adds the services
    /// (GAP included), then the client attribute tables are derived from it, as in
    /// [`Self::new`].
    ///
    /// With [`Self::new`], the table is built on the stack and then moved, often
    /// several times once inlined. On small devices this matters: on an nRF52805
    /// (24 KiB of RAM), a server with 54 attributes built through
    /// `Server::new_with_config` needed a 7.9 KiB stack frame, while the static
    /// data left less than 3 KiB of stack. Built with this function into a
    /// `static`, the frame drops to about 400 bytes.
    pub fn init_in_place<'p, F>(place: &'p mut core::mem::MaybeUninit<Self>, build: F) -> &'p mut Self
    where
        F: FnOnce(&mut AttributeTable<'values, M, ATT_MAX>),
    {
        let p = place.as_mut_ptr();
        // SAFETY: `p` points to valid, aligned, uninitialised memory, and
        // `MaybeUninit<T>` has the same layout as `T`. Each field is written exactly
        // once below, before `assume_init_mut`.
        unsafe {
            let table = &mut *core::ptr::addr_of_mut!((*p).att_table).cast::<core::mem::MaybeUninit<_>>();
            let table = AttributeTable::init_in_place(table);
            build(table);
            core::ptr::addr_of_mut!((*p).client_att_tables).write(ClientAttTables::new(table));
            core::ptr::addr_of_mut!((*p)._p).write(PhantomData);
            place.assume_init_mut()
        }
    }

    /// Read an attribute value with permission checks for the given connection.
    pub fn read(
        &self,
        connection: &Connection<'_, P>,
        handle: u16,
        offset: usize,
        data: &mut [u8],
    ) -> Result<usize, AttErrorCode> {
        self.att_table
            .with_attribute(handle, |att| {
                self.read_attribute_data(connection, handle, offset, att, data)
            })
            .unwrap_or(Err(AttErrorCode::ATTRIBUTE_NOT_FOUND))
    }

    pub(crate) fn connect(&self, connection: &Connection<'_, P>) -> Result<(), Error> {
        self.client_att_tables
            .connect(&ClientIdentity::from_connection(connection))
    }

    pub(crate) fn should_notify(&self, connection: &Connection<'_, P>, cccd_handle: u16) -> bool {
        self.client_att_tables
            .with_value(&ClientIdentity::from_connection(connection), cccd_handle, |value| {
                if let Ok(value) = value.try_into() {
                    CCCD(u16::from_le_bytes(value)).should_notify()
                } else {
                    false
                }
            })
            .unwrap_or(false)
    }

    pub(crate) fn should_indicate(&self, connection: &Connection<'_, P>, cccd_handle: u16) -> bool {
        self.client_att_tables
            .with_value(&ClientIdentity::from_connection(connection), cccd_handle, |value| {
                if let Ok(value) = value.try_into() {
                    CCCD(u16::from_le_bytes(value)).should_indicate()
                } else {
                    false
                }
            })
            .unwrap_or(false)
    }

    fn can_read(&self, connection: &Connection<'_, P>, att: &Attribute<'_>) -> Result<(), AttErrorCode> {
        match connection.security_level() {
            Ok(level) => att.permissions().can_read(
                level,
                #[cfg(feature = "legacy-pairing")]
                connection.encryption_key_len().unwrap_or(0),
            ),
            Err(_) => Err(AttErrorCode::INVALID_HANDLE),
        }
    }

    fn can_write(&self, connection: &Connection<'_, P>, att: &Attribute<'_>) -> Result<(), AttErrorCode> {
        match connection.security_level() {
            Ok(level) => att.permissions().can_write(
                level,
                #[cfg(feature = "legacy-pairing")]
                connection.encryption_key_len().unwrap_or(0),
            ),
            Err(_) => Err(AttErrorCode::INVALID_HANDLE),
        }
    }

    fn read_attribute_data(
        &self,
        connection: &Connection<'_, P>,
        handle: u16,
        offset: usize,
        att: &Attribute<'values>,
        data: &mut [u8],
    ) -> Result<usize, AttErrorCode> {
        self.can_read(connection, att)?;
        if matches!(att.data, AttributeData::ClientSpecific { .. }) {
            return self
                .client_att_tables
                .read(&ClientIdentity::from_connection(connection), handle, offset, data);
        }
        att.read(offset, data)
    }

    fn write_attribute_data(
        &self,
        connection: &Connection<'_, P>,
        handle: u16,
        offset: usize,
        att: &mut Attribute<'values>,
        data: &[u8],
    ) -> Result<(), AttErrorCode> {
        self.can_write(connection, att)?;
        if matches!(att.data, AttributeData::ClientSpecific { .. }) {
            return self
                .client_att_tables
                .write(&ClientIdentity::from_connection(connection), handle, offset, data);
        }
        att.write(offset, data)
    }

    fn handle_read_by_type_req(
        &self,
        connection: &Connection<'_, P>,
        buf: &mut [u8],
        start: u16,
        end: u16,
        attribute_type: &Uuid,
    ) -> Result<usize, codec::Error> {
        let mut handle = start;
        let mut data = WriteCursor::new(buf);

        if start > end || start == 0 {
            return Self::error_response(data, att::ATT_READ_BY_TYPE_REQ, start, AttErrorCode::INVALID_HANDLE);
        }

        let (mut header, mut body) = data.split(2)?;
        let err = self.att_table.iterate_from(start, |it| {
            let mut ret = Err(AttErrorCode::ATTRIBUTE_NOT_FOUND);
            for (att_handle, att) in it {
                // trace!("[read_by_type] Check attribute {:?} {}", att.uuid, att.handle);
                if &att.uuid == attribute_type && att_handle <= end {
                    body.write(att_handle)?;
                    handle = att_handle;

                    let new_ret = self.read_attribute_data(connection, att_handle, 0, att, body.write_buf());
                    match (new_ret, ret) {
                        (Ok(first_length), Err(_)) => {
                            // First successful read, store this length, all subsequent ones must match it.
                            // debug!("[read_by_type] found first entry {:x?}, handle {}", att.uuid, handle);
                            ret = new_ret;
                            body.commit(first_length)?;
                        }
                        (Ok(new_length), Ok(old_length)) => {
                            // Any matching attribute after the first, verify the lengths are identical, if not break.
                            if new_length == old_length {
                                // debug!("[read_by_type] found equal length {}, handle {}", new_length, handle);
                                body.commit(new_length)?;
                            } else {
                                // We encountered a different length,  unwind the handle.
                                // debug!("[read_by_type] different length: {}, old: {}", new_length, old_length);
                                body.truncate(body.len() - 2);
                                // And then break to ensure we respond with the previously found entries.
                                break;
                            }
                        }
                        (Err(error_code), Ok(_old_length)) => {
                            // New read failed, but we had a previous value, return what we had thus far, truncate to
                            // remove the previously written handle.
                            body.truncate(body.len() - 2);
                            // We do silently drop the error here.
                            // debug!("[read_by_group] new error: {:?}, returning result thus far", error_code);
                            break;
                        }
                        (Err(_), Err(_)) => {
                            // Error on the first possible read, return this error.
                            ret = new_ret;
                            break;
                        }
                    }
                    // If we get here, we always have had a successful read, and we can check that we still have space
                    // left in the buffer to write the next entry if it exists.
                    if let Ok(expected_length) = ret {
                        if body.available() < expected_length + 2 {
                            break;
                        }
                    }
                }
            }
            ret
        });

        match err {
            Ok(len) => {
                header.write(att::ATT_READ_BY_TYPE_RSP)?;
                header.write(2 + len as u8)?;
                Ok(header.len() + body.len())
            }
            Err(e) => Ok(Self::error_response(data, att::ATT_READ_BY_TYPE_REQ, handle, e)?),
        }
    }

    fn handle_read_by_group_type_req(
        &self,
        connection: &Connection<'_, P>,
        buf: &mut [u8],
        start: u16,
        end: u16,
        group_type: &Uuid,
    ) -> Result<usize, codec::Error> {
        let mut handle = start;
        let mut data = WriteCursor::new(buf);

        if start > end || start == 0 {
            return Self::error_response(data, att::ATT_READ_BY_TYPE_REQ, start, AttErrorCode::INVALID_HANDLE);
        }

        let (mut header, mut body) = data.split(2)?;
        // Multiple entries can be returned in the response as long as they are of equal length.
        let err = self.att_table.iterate_from(start, |mut it| {
            // ret either holds the length of the attribute, or the error code encountered.
            let mut ret: Result<usize, AttErrorCode> = Err(AttErrorCode::ATTRIBUTE_NOT_FOUND);
            while let Some((att_handle, att)) = it.next() {
                // trace!("[read_by_group] Check attribute {:x?} {}", att.uuid, att.handle);
                if &att.uuid == group_type && att_handle <= end {
                    // debug!("[read_by_group] found! {:x?} handle: {}", att.uuid, att.handle);
                    handle = att_handle;
                    let last_handle_in_group = it.service_group_end();

                    body.write(att_handle)?;
                    body.write(last_handle_in_group)?;
                    let new_ret = self.read_attribute_data(connection, att_handle, 0, att, body.write_buf());
                    match (new_ret, ret) {
                        (Ok(first_length), Err(_)) => {
                            // First successful read, store this length, all subsequent ones must match it.
                            // debug!("[read_by_group] found first entry {:x?}, handle {}", att.uuid, handle);
                            ret = new_ret;
                            body.commit(first_length)?;
                        }
                        (Ok(new_length), Ok(old_length)) => {
                            // Any matching attribute after the first, verify the lengths are identical, if not break.
                            if new_length == old_length {
                                // debug!("[read_by_group] found equal length {}, handle {}", new_length, handle);
                                body.commit(new_length)?;
                            } else {
                                // We encountered a different length,  unwind the handle and last_handle written.
                                // debug!("[read_by_group] different length: {}, old: {}", new_length, old_length);
                                body.truncate(body.len() - 4);
                                // And then break to ensure we respond with the previously found entries.
                                break;
                            }
                        }
                        (Err(error_code), Ok(_old_length)) => {
                            // New read failed, but we had a previous value, return what we had thus far, truncate to
                            // remove the previously written handle and last handle.
                            body.truncate(body.len() - 4);
                            // We do silently drop the error here.
                            // debug!("[read_by_group] new error: {:?}, returning result thus far", error_code);
                            break;
                        }
                        (Err(_), Err(_)) => {
                            // Error on the first possible read, return this error.
                            ret = new_ret;
                            break;
                        }
                    }
                    // If we get here, we always have had a successful read, and we can check that we still have space
                    // left in the buffer to write the next entry if it exists.
                    if let Ok(expected_length) = ret {
                        if body.available() < expected_length + 4 {
                            break;
                        }
                    }
                }
            }
            ret
        });

        match err {
            Ok(len) => {
                header.write(att::ATT_READ_BY_GROUP_TYPE_RSP)?;
                header.write(4 + len as u8)?;
                Ok(header.len() + body.len())
            }
            Err(e) => Ok(Self::error_response(data, att::ATT_READ_BY_GROUP_TYPE_REQ, handle, e)?),
        }
    }

    fn handle_read_req(
        &self,
        connection: &Connection<'_, P>,
        buf: &mut [u8],
        handle: u16,
    ) -> Result<usize, codec::Error> {
        let mut data = WriteCursor::new(buf);

        data.write(att::ATT_READ_RSP)?;

        let err = self
            .att_table
            .with_attribute(handle, |att| {
                let len = self.read_attribute_data(connection, handle, 0, att, data.write_buf())?;
                data.commit(len)?;
                Ok(len)
            })
            .unwrap_or(Err(AttErrorCode::ATTRIBUTE_NOT_FOUND));

        match err {
            Ok(_) => Ok(data.len()),
            Err(e) => Ok(Self::error_response(data, att::ATT_READ_REQ, handle, e)?),
        }
    }

    fn handle_write_cmd(
        &self,
        connection: &Connection<'_, P>,
        buf: &mut [u8],
        handle: u16,
        data: &[u8],
    ) -> Result<usize, codec::Error> {
        self.att_table.with_attribute_mut(handle, |att| {
            // Write commands can't respond with an error.
            let _ = self.write_attribute_data(connection, handle, 0, att, data);
        });
        Ok(0)
    }

    fn handle_write_req(
        &self,
        connection: &Connection<'_, P>,
        buf: &mut [u8],
        handle: u16,
        data: &[u8],
    ) -> Result<usize, codec::Error> {
        let err = self
            .att_table
            .with_attribute_mut(handle, |att| {
                self.write_attribute_data(connection, handle, 0, att, data)
            })
            .unwrap_or(Err(AttErrorCode::ATTRIBUTE_NOT_FOUND));

        let mut w = WriteCursor::new(buf);
        match err {
            Ok(()) => {
                w.write(att::ATT_WRITE_RSP)?;
                Ok(w.len())
            }
            Err(e) => Ok(Self::error_response(w, att::ATT_WRITE_REQ, handle, e)?),
        }
    }

    fn handle_find_type_value(
        &self,
        connection: &Connection<'_, P>,
        buf: &mut [u8],
        start: u16,
        end: u16,
        attr_type: u16,
        attr_value: &[u8],
    ) -> Result<usize, codec::Error> {
        let mut w = WriteCursor::new(buf);
        let attr_type = Uuid::new_short(attr_type);

        if start > end || start == 0 {
            return Self::error_response(w, att::ATT_READ_BY_TYPE_REQ, start, AttErrorCode::INVALID_HANDLE);
        }

        w.write(att::ATT_FIND_BY_TYPE_VALUE_RSP)?;
        self.att_table.iterate_from(start, |mut it| {
            while let Some((handle, att)) = it.next() {
                // Only attributes that the link may read are compared.
                if handle <= end && att.uuid == attr_type && self.can_read(connection, att).is_ok() {
                    let value = att.data.value();
                    if value == Some(attr_value) {
                        if w.available() < 4 {
                            break;
                        }
                        w.write(handle)?;
                        w.write(it.service_group_end())?;
                    }
                }
            }
            Ok::<(), codec::Error>(())
        })?;
        if w.len() > 1 {
            Ok(w.len())
        } else {
            Ok(Self::error_response(
                w,
                att::ATT_FIND_BY_TYPE_VALUE_REQ,
                start,
                AttErrorCode::ATTRIBUTE_NOT_FOUND,
            )?)
        }
    }

    fn handle_find_information(&self, buf: &mut [u8], start: u16, end: u16) -> Result<usize, codec::Error> {
        let mut w = WriteCursor::new(buf);

        if start > end || start == 0 {
            return Self::error_response(w, att::ATT_READ_BY_TYPE_REQ, start, AttErrorCode::INVALID_HANDLE);
        }

        let (mut header, mut body) = w.split(2)?;

        header.write(att::ATT_FIND_INFORMATION_RSP)?;
        let mut t = 0;

        self.att_table.iterate_from(start, |it| {
            for (handle, att) in it {
                if handle <= end {
                    // FIND_INFORMATION_RSP "Format" byte (Core spec, Vol 3 Part F, 3.4.3.2):
                    // 0x01 = handle(s) + 16-bit UUID(s), 0x02 = handle(s) + 128-bit UUID(s).
                    // `get_att_type()` returns the real format code (32-bit reports 0x02 and is
                    // widened to 128-bit by `att_bytes()`), so the header byte, this same-type
                    // batching check, and the body written below all agree.
                    let format = att.uuid.get_att_type();
                    if t == 0 {
                        t = format;
                    } else if t != format {
                        break;
                    }
                    let (uuid, len) = att.uuid.att_bytes();
                    let uuid = &uuid[..len];
                    if body.available() < 2 + uuid.len() {
                        break;
                    }
                    body.write(handle)?;
                    body.append(uuid)?;
                }
            }
            Ok::<(), codec::Error>(())
        })?;
        header.write(t)?;

        if body.len() > 2 {
            Ok(header.len() + body.len())
        } else {
            Ok(Self::error_response(
                w,
                att::ATT_FIND_INFORMATION_REQ,
                start,
                AttErrorCode::ATTRIBUTE_NOT_FOUND,
            )?)
        }
    }

    fn error_response(
        mut w: WriteCursor<'_>,
        opcode: u8,
        handle: u16,
        code: AttErrorCode,
    ) -> Result<usize, codec::Error> {
        w.reset();
        w.write(att::ATT_ERROR_RSP)?;
        w.write(opcode)?;
        w.write(handle)?;
        w.write(code)?;
        Ok(w.len())
    }

    #[cfg(feature = "att-queued-writes")]
    fn handle_prepare_write(
        &self,
        connection: &Connection<'_, P>,
        buf: &mut [u8],
        handle: u16,
        offset: u16,
        value: &[u8],
    ) -> Result<usize, codec::Error> {
        let mut w = WriteCursor::new(buf);

        let err = connection.prepare_write(handle, offset, value);
        match err {
            Ok(()) => {
                w.write(att::ATT_PREPARE_WRITE_RSP)?;
                w.write(handle)?;
                w.write(offset)?;
                w.append(value)?;
                Ok(w.len())
            }
            Err(e) => Ok(Self::error_response(w, att::ATT_PREPARE_WRITE_REQ, handle, e)?),
        }
    }

    #[cfg(not(feature = "att-queued-writes"))]
    fn handle_prepare_write(
        &self,
        _connection: &Connection<'_, P>,
        buf: &mut [u8],
        handle: u16,
        _offset: u16,
        _value: &[u8],
    ) -> Result<usize, codec::Error> {
        let w = WriteCursor::new(buf);
        Self::error_response(w, att::ATT_PREPARE_WRITE_REQ, 0, AttErrorCode::REQUEST_NOT_SUPPORTED)
    }

    #[cfg(feature = "att-queued-writes")]
    fn handle_execute_write(
        &self,
        connection: &Connection<'_, P>,
        buf: &mut [u8],
        flags: u8,
    ) -> Result<usize, codec::Error> {
        let mut w = WriteCursor::new(buf);
        if flags == 0x01 {
            let err = connection.with_prepare_write(|pw| {
                if pw.handle == 0 {
                    return Ok(());
                }
                let data = &pw.buf[..pw.len as usize];
                self.att_table
                    .with_attribute_mut(pw.handle, |att| {
                        self.write_attribute_data(connection, pw.handle, pw.offset as usize, att, data)
                    })
                    .unwrap_or(Err(AttErrorCode::ATTRIBUTE_NOT_FOUND))
            });
            connection.clear_prepare_write();
            match err {
                Ok(()) => {
                    w.write(att::ATT_EXECUTE_WRITE_RSP)?;
                    Ok(w.len())
                }
                Err(e) => Ok(Self::error_response(w, att::ATT_EXECUTE_WRITE_REQ, 0, e)?),
            }
        } else {
            connection.clear_prepare_write();
            w.write(att::ATT_EXECUTE_WRITE_RSP)?;
            Ok(w.len())
        }
    }

    #[cfg(not(feature = "att-queued-writes"))]
    fn handle_execute_write(
        &self,
        _connection: &Connection<'_, P>,
        buf: &mut [u8],
        _flags: u8,
    ) -> Result<usize, codec::Error> {
        let w = WriteCursor::new(buf);
        Self::error_response(w, att::ATT_EXECUTE_WRITE_REQ, 0, AttErrorCode::REQUEST_NOT_SUPPORTED)
    }

    fn handle_read_blob(
        &self,
        connection: &Connection<'_, P>,
        buf: &mut [u8],
        handle: u16,
        offset: u16,
    ) -> Result<usize, codec::Error> {
        let mut w = WriteCursor::new(buf);
        w.write(att::ATT_READ_BLOB_RSP)?;

        let err = self
            .att_table
            .with_attribute(handle, |att| {
                let n = self.read_attribute_data(connection, handle, offset as usize, att, w.write_buf())?;
                w.commit(n)?;
                Ok(n)
            })
            .unwrap_or(Err(AttErrorCode::ATTRIBUTE_NOT_FOUND));

        match err {
            Ok(_) => Ok(w.len()),
            Err(e) => Ok(Self::error_response(w, att::ATT_READ_BLOB_REQ, handle, e)?),
        }
    }

    fn handle_read_multiple(&self, buf: &mut [u8]) -> Result<usize, codec::Error> {
        // Read Multiple Variable is not supported.
        let w = WriteCursor::new(buf);
        Self::error_response(w, att::ATT_READ_MULTIPLE_REQ, 0, AttErrorCode::REQUEST_NOT_SUPPORTED)
    }

    /// Process an event and produce a response if necessary
    pub fn process(
        &self,
        connection: &Connection<'_, P>,
        packet: &AttClient,
        rx: &mut [u8],
    ) -> Result<Option<usize>, codec::Error> {
        let len = match packet {
            AttClient::Request(AttReq::ReadByType {
                start,
                end,
                attribute_type,
            }) => self.handle_read_by_type_req(connection, rx, *start, *end, attribute_type)?,

            AttClient::Request(AttReq::ReadByGroupType { start, end, group_type }) => {
                self.handle_read_by_group_type_req(connection, rx, *start, *end, group_type)?
            }
            AttClient::Request(AttReq::FindInformation {
                start_handle,
                end_handle,
            }) => self.handle_find_information(rx, *start_handle, *end_handle)?,

            AttClient::Request(AttReq::Read { handle }) => self.handle_read_req(connection, rx, *handle)?,

            AttClient::Command(AttCmd::Write { handle, data }) => {
                self.handle_write_cmd(connection, rx, *handle, data)?;
                0
            }

            AttClient::Request(AttReq::Write { handle, data }) => {
                self.handle_write_req(connection, rx, *handle, data)?
            }

            AttClient::Request(AttReq::ExchangeMtu { mtu }) => 0, // Done outside,

            AttClient::Request(AttReq::FindByTypeValue {
                start_handle,
                end_handle,
                att_type,
                att_value,
            }) => self.handle_find_type_value(connection, rx, *start_handle, *end_handle, *att_type, att_value)?,

            AttClient::Request(AttReq::PrepareWrite { handle, offset, value }) => {
                self.handle_prepare_write(connection, rx, *handle, *offset, value)?
            }

            AttClient::Request(AttReq::ExecuteWrite { flags }) => self.handle_execute_write(connection, rx, *flags)?,

            AttClient::Request(AttReq::ReadBlob { handle, offset }) => {
                self.handle_read_blob(connection, rx, *handle, *offset)?
            }

            AttClient::Request(AttReq::ReadMultiple { .. }) => self.handle_read_multiple(rx)?,

            AttClient::Confirmation(_) => 0,
        };
        if len > 0 {
            Ok(Some(len))
        } else {
            Ok(None)
        }
    }

    /// Get a reference to the attribute table
    pub fn table(&self) -> &AttributeTable<'values, M, ATT_MAX> {
        &self.att_table
    }

    /// Write a value to the attribute table and send notifications/indications
    /// to all connected peers that have subscribed via the CCCD.
    ///
    /// If the attribute at `value_handle + 1` is a CCCD (UUID 0x2902), each
    /// connection is checked for notification/indication subscriptions and
    /// sent the appropriate PDU.
    #[cfg(feature = "gatt")]
    pub async fn write_and_notify<C: crate::Controller, T: AsGatt + ?Sized>(
        &self,
        stack: &crate::Stack<'_, C, P>,
        value_handle: u16,
        data: &T,
    ) -> Result<(), Error> {
        self.att_table.write(value_handle, 0, data.as_gatt())?;

        // Check if the next handle is a CCCD
        let cccd_handle = value_handle + 1;
        if self.att_table.uuid(cccd_handle)
            != Some(bt_hci::uuid::descriptors::CLIENT_CHARACTERISTIC_CONFIGURATION.into())
        {
            return Ok(());
        }

        self.notify(stack, value_handle, data).await
    }

    /// Send notifications/indications to all connected peers that have subscribed
    /// via the CCCD without updating the value stored in the attribute table.
    ///
    /// If the attribute at `value_handle + 1` is not a CCCD (UUID 0x2902), an error
    /// is returned. Each connection is checked for notification/indication
    /// subscriptions and sent the appropriate PDU.
    #[cfg(feature = "gatt")]
    pub async fn notify<C: crate::Controller, T: AsGatt + ?Sized>(
        &self,
        stack: &crate::Stack<'_, C, P>,
        value_handle: u16,
        data: &T,
    ) -> Result<(), Error> {
        // Check if the next handle is a CCCD
        let cccd_handle = value_handle + 1;
        if self.att_table.uuid(cccd_handle)
            != Some(bt_hci::uuid::descriptors::CLIENT_CHARACTERISTIC_CONFIGURATION.into())
        {
            return Err(Error::InvalidValue);
        }

        let data = data.as_gatt();
        for conn in stack.connections() {
            if self.should_indicate(&conn, cccd_handle) {
                let uns = att::AttUns::Indicate {
                    handle: value_handle,
                    data,
                };
                if let Ok(pdu) = crate::gatt::assemble(&conn, att::AttServer::Unsolicited(uns)) {
                    conn.send(pdu).await;
                }
            } else if self.should_notify(&conn, cccd_handle) {
                let uns = att::AttUns::Notify {
                    handle: value_handle,
                    data,
                };
                if let Ok(pdu) = crate::gatt::assemble(&conn, att::AttServer::Unsolicited(uns)) {
                    conn.send(pdu).await;
                }
            }
        }
        Ok(())
    }

    /// Get the client-specific attribute table for a connection
    pub fn get_client_att_table(&self, connection: &Connection<'_, P>) -> Option<ClientAttTable> {
        self.client_att_tables
            .get_client_att_table(&ClientIdentity::from_connection(connection))
    }

    /// Set the client-specific attribute table for a connection
    pub fn set_client_att_table(&self, connection: &Connection<'_, P>, table: &ClientAttTableView<'_>) {
        self.client_att_tables
            .set_client_att_table(&ClientIdentity::from_connection(connection), table);
    }
}

#[cfg(test)]
mod tests {

    use core::task::Poll;

    use bt_hci::param::{AddrKind, BdAddr, ConnHandle, LeConnRole};
    use bt_hci::uuid::declarations::{PRIMARY_SERVICE, SECONDARY_SERVICE};
    use embassy_sync::blocking_mutex::raw::NoopRawMutex;

    use super::*;
    use crate::connection_manager::tests::{setup, ADDR_1};
    use crate::prelude::*;
    use crate::Address;

    fn add_test_services(table: &mut AttributeTable<'_, NoopRawMutex, 16>) {
        let mut svc = table.add_service(Service {
            uuid: Uuid::new_short(0x180D),
        });
        let _ = svc
            .add_characteristic_small(Uuid::new_short(0x2A37), [CharacteristicProp::Notify], [0u8; 2])
            .build();
        let _ = svc
            .add_characteristic_small(Uuid::new_short(0x2A38), [CharacteristicProp::Read], [1u8])
            .build();
    }

    // A server built in place holds the same attributes as one built with `new`.
    #[test]
    fn init_in_place_matches_new() {
        let mut table: AttributeTable<'_, NoopRawMutex, 16> = AttributeTable::new();
        add_test_services(&mut table);
        let by_value = AttributeServer::<_, DefaultPacketPool, 16, 1>::new(table);

        let mut place = core::mem::MaybeUninit::<AttributeServer<'_, NoopRawMutex, DefaultPacketPool, 16, 1>>::uninit();
        let in_place = AttributeServer::init_in_place(&mut place, add_test_services);

        let uuids = |s: &AttributeServer<'_, NoopRawMutex, DefaultPacketPool, 16, 1>| {
            (1..=s.table().len() as u16)
                .map(|h| s.table().uuid(h))
                .collect::<heapless::Vec<_, 16>>()
        };
        let expected = uuids(&by_value);
        assert_eq!(expected.len(), 6);
        assert_eq!(expected, uuids(in_place));
    }

    // Find By Type Value does not compare a value that the link cannot read.
    #[test]
    fn find_type_value_obeys_read_permission() {
        const SECRET: &[u8] = b"secret";
        const PUBLIC: &[u8] = b"public";
        let mut table: AttributeTable<'_, NoopRawMutex, 16> = AttributeTable::new();
        {
            let mut svc = table.add_service(Service {
                uuid: Uuid::new_short(0x1800),
            });
            let _ = svc
                .add_characteristic_small(Uuid::new_short(0x2A00), [CharacteristicProp::Read], *b"secret")
                .read_permission(PermissionLevel::EncryptionRequired)
                .build();
            let _ = svc
                .add_characteristic_small(Uuid::new_short(0x2A01), [CharacteristicProp::Read], *b"public")
                .build();
        }
        let server = AttributeServer::<_, DefaultPacketPool, 16, 1>::new(table);

        let mgr = setup();
        assert!(mgr.poll_accept(LeConnRole::Peripheral, &[], None).is_pending());
        unwrap!(mgr.connect(
            ConnHandle::new(0),
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_1)),
            LeConnRole::Peripheral,
            ConnParams::new(),
        ));
        let Poll::Ready(conn) = mgr.poll_accept(LeConnRole::Peripheral, &[], None) else {
            panic!("expected connection to be accepted");
        };

        let mut buf = [0u8; 32];
        // The link has no encryption: a guess of the protected value is not found.
        let len = server
            .handle_find_type_value(&conn, &mut buf, 1, u16::MAX, 0x2A00, SECRET)
            .unwrap();
        // Error response: opcode, request opcode, handle 1, "Attribute Not Found".
        assert_eq!(
            &buf[..len],
            &[att::ATT_ERROR_RSP, att::ATT_FIND_BY_TYPE_VALUE_REQ, 1, 0, 0x0A]
        );
        // A public value is still found.
        let len = server
            .handle_find_type_value(&conn, &mut buf, 1, u16::MAX, 0x2A01, PUBLIC)
            .unwrap();
        assert_eq!(buf[0], att::ATT_FIND_BY_TYPE_VALUE_RSP);
        assert_eq!(len, 5);
        // Primary service discovery by UUID still works. The last service ends
        // at 0xFFFF.
        let len = server
            .handle_find_type_value(&conn, &mut buf, 1, u16::MAX, 0x2800, &0x1800u16.to_le_bytes())
            .unwrap();
        assert_eq!(buf[0], att::ATT_FIND_BY_TYPE_VALUE_RSP);
        assert_eq!(&buf[1..len], &[1, 0, 0xFF, 0xFF]);
    }

    #[test]
    fn read_multiple_variable_is_not_supported() {
        let mut table: AttributeTable<'_, NoopRawMutex, 4> = AttributeTable::new();
        table.add_service(Service {
            uuid: Uuid::new_short(0x1800),
        });
        let server = AttributeServer::<_, DefaultPacketPool, 4, 1>::new(table);
        let mut buf = [0u8; 16];
        let len = server.handle_read_multiple(&mut buf).unwrap();
        // The handle in error is 0x0000 and the code is "Request Not Supported".
        assert_eq!(
            &buf[..len],
            &[att::ATT_ERROR_RSP, att::ATT_READ_MULTIPLE_REQ, 0, 0, 0x06]
        );
    }

    #[test]
    fn test_attribute_server_last_handle_of_group() {
        // This test comes from a situation where a service had exactly 16 handles, this resulted in the
        // last_handle_in_group field of the ReadByGroupType response was 16 aligned (96 to be exact), in this situation
        // the next request will start at 96 + 1, which was one handle beyond the start of the next service.
        //
        // Snippet from the original failure mode:
        // WARN  trouble_host::attribute_server] Looking for group: Uuid16([0, 28]) between 75 and 65535
        // DEBUG trouble_host::attribute_server] [read_by_group] found! Uuid16([0, 28]) 80
        // DEBUG trouble_host::attribute_server] last_handle_in_group: 96
        // DEBUG trouble_host::attribute_server] read_attribute_data: Ok(16)
        // TRACE trouble_host::host] [host] granted send packets = 1, len = 30
        // TRACE trouble_host::host] [host] sent acl packet len = 26
        // TRACE trouble_host::host] [host] inbound l2cap header channel = 4, fragment len = 7, total = 7
        // INFO  main_ble::ble_bas_peripheral] [gatt-attclient]: ReadByGroupType { start: 97, end: 65535, group_type: Uuid16([0, 40]) }
        // INFO  main_ble::ble_bas_peripheral] [gatt] other event
        // WARN  trouble_host::attribute_server] Looking for group: Uuid16([0, 28]) between 97 and 65535
        // WARN  trouble_host::attribute_server] [read_by_group] Dit not find attribute Uuid16([0, 28]) between 97  65535

        // The request:
        // INFO  main_ble::ble_bas_peripheral] [gatt-attclient]: ReadByGroupType { start: 97, end: 65535, group_type: Uuid16([0, 40]) }
        // In trace, the "group_type: Uuid16([0, 40]) }" is decimal, so this becomes group type 0x2800, which is the
        // primary service group.
        let primary_service_group_type = Uuid::new_short(0x2800);

        let _ = env_logger::try_init();
        const MAX_ATTRIBUTES: usize = 1024;
        const CONNECTIONS_MAX: usize = 3;
        const L2CAP_CHANNELS_MAX: usize = 5;
        type FacadeDummyType = [u8; 0];

        // Instead of only checking the failure mode, we fuzz the length of the interior service to cross over several
        // multiples of 16.
        for interior_handle_count in 0..=64u8 {
            debug!("Testing with interior handle count of {}", interior_handle_count);

            // Create a new table.
            let mut table: AttributeTable<'_, NoopRawMutex, { MAX_ATTRIBUTES }> = AttributeTable::new();

            // Add a first service, contents don't really matter, but the issue doesn't manifest without this.
            {
                let svc = table.add_service(Service {
                    uuid: Uuid::new_long([10; 16]),
                });
            }

            // Add an interior service that has a varying length.
            {
                let mut svc = table.add_service(Service {
                    uuid: Uuid::new_long([0; 16]),
                });

                for c in 0..interior_handle_count {
                    let _service_instance = svc
                        .add_characteristic_ro::<[u8; 2], _>(Uuid::new_long([c; 16]), &[0, 0])
                        .build();
                }
            }
            // Now add the service at the end, contents don't really matter.
            {
                table.add_service(Service {
                    uuid: Uuid::new_long([8; 16]),
                });
            }

            // Print the table for debugging.
            table.iterate(|it| {
                for (handle, att) in it {
                    let uuid = &att.uuid;
                    if *uuid == PRIMARY_SERVICE.into() || *uuid == SECONDARY_SERVICE.into() {
                        trace!("service 0x{:0>4x?}, 0x{:0>2x?}", handle, uuid,);
                    } else {
                        trace!("  0x{:0>4x?}, 0x{:0>2x?}", handle, uuid,);
                    }
                }
            });

            // Create a server.
            let server = AttributeServer::<_, DefaultPacketPool, MAX_ATTRIBUTES, CONNECTIONS_MAX>::new(table);

            // Create the connection manager.
            let mgr = setup();

            // Try to connect.
            assert!(mgr.poll_accept(LeConnRole::Peripheral, &[], None).is_pending());
            unwrap!(mgr.connect(
                ConnHandle::new(0),
                Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_1)),
                LeConnRole::Peripheral,
                ConnParams::new(),
            ));

            if let Poll::Ready(conn_handle) = mgr.poll_accept(LeConnRole::Peripheral, &[], None) {
                // We now have a connection, we can send the mocked requests to our attribute server.
                let mut buffer = [0u8; 64];

                let mut start = 1;
                let end = u16::MAX;
                // There are always three services that we should be able to discover.
                for _ in 0..3 {
                    let length = server
                        .handle_read_by_group_type_req(
                            &conn_handle,
                            &mut buffer,
                            start,
                            end,
                            &primary_service_group_type,
                        )
                        .unwrap();
                    let response = &buffer[0..length];
                    trace!("  0x{:0>2x?}", response);
                    // It should be a successful response, because the service should be found, this will assert if
                    // we failed to retrieve the third service.
                    assert_eq!(response[0], att::ATT_READ_BY_GROUP_TYPE_RSP);
                    // The last handle of this group is at byte 4 & 5, so retrieve that and update the start for the
                    // next cycle. We only check the first response here, and ignore any others that may be in the
                    // response.
                    let last_handle = u16::from_le_bytes([response[4], response[5]]);
                    start = last_handle.saturating_add(1);
                }
            } else {
                panic!("expected connection to be accepted");
            };
        }
    }

    #[test]
    fn find_information_reports_128bit_format_and_widens_32bit() {
        // Regression: FIND_INFORMATION_RSP must report Format 0x02 (Core spec Vol 3 Part F,
        // 3.4.3.2) and a full 16-byte UUID body for both 128-bit and 32-bit characteristic
        // UUIDs. Before the fix the format byte was the uuid-kind tag (0x03 for 128-bit, which
        // is reserved), and a 32-bit UUID emitted a 4-byte body under a 0x02 header — both
        // malformed. A 32-bit UUID has no ATT format of its own, so it is widened against the
        // Bluetooth base UUID.
        let _ = env_logger::try_init();
        const MAX_ATTRIBUTES: usize = 64;
        const CONNECTIONS_MAX: usize = 3;

        let uuid128 = [
            0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45, 0x23, 0x01, 0x34, 0x12, 0x78, 0x56, 0xF0, 0xDE, 0xBC, 0x9A,
        ];
        let uuid32 = Uuid::Uuid32([0x11, 0x22, 0x33, 0x44]);

        let mut table: AttributeTable<'_, NoopRawMutex, { MAX_ATTRIBUTES }> = AttributeTable::new();
        let (h128, h32) = {
            let mut svc = table.add_service(Service {
                uuid: Uuid::new_long([0; 16]),
            });
            let c128 = svc
                .add_characteristic_ro::<[u8; 2], _>(Uuid::new_long(uuid128), &[0, 0])
                .build();
            let c32 = svc.add_characteristic_ro::<[u8; 2], _>(uuid32, &[0, 0]).build();
            (c128.handle, c32.handle)
        };

        let server = AttributeServer::<_, DefaultPacketPool, MAX_ATTRIBUTES, CONNECTIONS_MAX>::new(table);
        let mut buf = [0u8; 64];

        // 128-bit characteristic value: Format 0x02, the 16-byte UUID echoed back verbatim.
        let len = server.handle_find_information(&mut buf, h128, h128).unwrap();
        let rsp = &buf[..len];
        assert_eq!(rsp[0], att::ATT_FIND_INFORMATION_RSP);
        assert_eq!(
            rsp[1], 0x02,
            "128-bit UUID must report Format 0x02, not the 0x03 kind tag"
        );
        assert_eq!(len, 2 + 2 + 16, "one 18-byte entry: 2-byte handle + 16-byte UUID");
        assert_eq!(u16::from_le_bytes([rsp[2], rsp[3]]), h128);
        assert_eq!(&rsp[4..20], &uuid128);

        // 32-bit characteristic value: Format 0x02, widened to the 128-bit base UUID.
        let len = server.handle_find_information(&mut buf, h32, h32).unwrap();
        let rsp = &buf[..len];
        assert_eq!(rsp[0], att::ATT_FIND_INFORMATION_RSP);
        assert_eq!(
            rsp[1], 0x02,
            "32-bit UUID has no ATT format of its own; must report 0x02"
        );
        assert_eq!(len, 2 + 2 + 16, "32-bit UUID must be widened to a 16-byte body");
        assert_eq!(u16::from_le_bytes([rsp[2], rsp[3]]), h32);
        let expected = bt_hci::uuid::BluetoothUuid128::base()
            .set_initial_group(0x4433_2211)
            .to_le_bytes();
        assert_eq!(&rsp[4..20], &expected);
    }

    #[test]
    fn characteristic_subscription_predicates_read_their_own_cccd_bit() {
        let mut table: AttributeTable<'_, NoopRawMutex, 8> = AttributeTable::new();
        let characteristic = {
            let mut svc = table.add_service(Service {
                uuid: Uuid::new_short(0x1800),
            });
            svc.add_characteristic_small(
                Uuid::new_short(0x2A00),
                [CharacteristicProp::Notify, CharacteristicProp::Indicate],
                [0u8; 2],
            )
            .build()
        };
        let cccd_handle = characteristic.cccd_handle.expect("notify/indicate adds a CCCD");
        let server = AttributeServer::<_, DefaultPacketPool, 8, 1>::new(table);

        let mgr = setup();
        assert!(mgr.poll_accept(LeConnRole::Peripheral, &[], None).is_pending());
        unwrap!(mgr.connect(
            ConnHandle::new(0),
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_1)),
            LeConnRole::Peripheral,
            ConnParams::new(),
        ));
        let Poll::Ready(conn) = mgr.poll_accept(LeConnRole::Peripheral, &[], None) else {
            panic!("expected connection to be accepted");
        };
        let conn = unwrap!(GattConnection::try_new(conn, &server));

        for (cccd, notify, indicate) in [
            ([0x00, 0x00], false, false),
            ([0x01, 0x00], true, false),
            ([0x02, 0x00], false, true),
            ([0x03, 0x00], true, true),
        ] {
            unwrap!(sealed::DynamicAttributeServer::set(
                &server,
                conn.raw(),
                cccd_handle,
                &cccd
            ));
            assert_eq!(characteristic.should_notify(&conn), notify, "CCCD {cccd:02x?}");
            assert_eq!(characteristic.should_indicate(&conn), indicate, "CCCD {cccd:02x?}");
        }
    }
}
