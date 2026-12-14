//! Windows Filtering Platform policy for the lifetime of a strict auto-route TUN.
//! Every sublayer and filter belongs to one dynamic engine session.

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::ptr;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::Com::CoCreateGuid;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;
use windows_sys::core::GUID;

pub(crate) struct StrictRoutes(usize);

impl Drop for StrictRoutes {
    #[expect(unsafe_code, reason = "release the dynamic WFP session")]
    fn drop(&mut self) {
        // SAFETY: this is the unique handle returned by FwpmEngineOpen0.
        // Closing it removes all filters, including a partial installation.
        unsafe { FwpmEngineClose0(self.handle()) };
    }
}

impl StrictRoutes {
    fn handle(&self) -> HANDLE {
        ptr::with_exposed_provenance_mut(self.0)
    }

    #[expect(
        unsafe_code,
        reason = "create a dynamic WFP session and a per-device sublayer"
    )]
    pub(super) fn install(
        index: u32,
        ipv4: bool,
        ipv6: bool,
        hijack_dns: bool,
    ) -> io::Result<Self> {
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        let mut handle = ptr::null_mut();
        // SAFETY: local engine with default credentials, zeroed optional fields
        // and a writable output handle. No pointer outlives the call.
        check("FwpmEngineOpen0", unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_DEFAULT as u32,
                ptr::null(),
                &session,
                &mut handle,
            )
        })?;
        let owned = Self(handle.expose_provenance());
        let mut key = GUID::default();
        // SAFETY: key points to writable GUID storage.
        check("CoCreateGuid", unsafe { CoCreateGuid(&mut key) } as u32)?;
        let mut name = wide("Meta");
        let mut description = wide("auto-route rules");
        let layer = FWPM_SUBLAYER0 {
            subLayerKey: key,
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: description.as_mut_ptr(),
            },
            weight: u16::MAX,
            ..Default::default()
        };
        // SAFETY: layer and its UTF-16 buffers stay live while WFP copies them.
        check("FwpmSubLayerAdd0", unsafe {
            FwpmSubLayerAdd0(handle, &layer, ptr::null_mut())
        })?;
        let app = Application::current()?;
        let mut id = 0;
        filters(key, app.0, index, ipv4, ipv6, hijack_dns, |filter| {
            // SAFETY: filters calls us synchronously with a fully initialized
            // filter whose condition, blob and string storage is still live.
            check("FwpmFilterAdd0", unsafe {
                FwpmFilterAdd0(handle, filter, ptr::null_mut(), &mut id)
            })
        })?;
        Ok(owned)
    }
}

struct Application(*mut FWP_BYTE_BLOB);

impl Application {
    #[expect(unsafe_code, reason = "query WFP's identifier for the running daemon")]
    fn current() -> io::Result<Self> {
        let mut path: Vec<u16> = std::env::current_exe()?.as_os_str().encode_wide().collect();
        path.push(0);
        let mut id = ptr::null_mut();
        // SAFETY: the executable path is terminated and id is writable.
        check("FwpmGetAppIdFromFileName0", unsafe {
            FwpmGetAppIdFromFileName0(path.as_ptr(), &mut id)
        })?;
        Ok(Self(id))
    }
}

impl Drop for Application {
    #[expect(unsafe_code, reason = "WFP owns the application identifier allocation")]
    fn drop(&mut self) {
        // SAFETY: this is the original pointer returned by the WFP allocator.
        unsafe { FwpmFreeMemory0(ptr::from_mut(&mut self.0).cast()) };
    }
}

fn check(call: &str, code: u32) -> io::Result<()> {
    if code == 0 {
        return Ok(());
    }
    let error = io::Error::from_raw_os_error(code as i32);
    Err(io::Error::new(error.kind(), format!("{call}: {error}")))
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

fn condition(
    key: GUID,
    kind: FWP_DATA_TYPE,
    value: FWP_CONDITION_VALUE0_0,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: key,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: kind,
            Anonymous: value,
        },
    }
}

fn port(key: GUID, value: u16) -> FWPM_FILTER_CONDITION0 {
    condition(key, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: value })
}

fn filters(
    sublayer: GUID,
    application: *mut FWP_BYTE_BLOB,
    index: u32,
    ipv4: bool,
    ipv6: bool,
    hijack_dns: bool,
    mut add: impl FnMut(&FWPM_FILTER0) -> io::Result<()>,
) -> io::Result<()> {
    let mut name = wide("Meta");
    let mut emit = |layer: GUID,
                    description: &str,
                    weight: u8,
                    action: FWP_ACTION_TYPE,
                    flags: FWPM_FILTER_FLAGS,
                    conditions: &mut [FWPM_FILTER_CONDITION0]| {
        let mut description = wide(description);
        add(&FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: description.as_mut_ptr(),
            },
            layerKey: layer,
            subLayerKey: sublayer,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: weight },
            },
            action: FWPM_ACTION0 {
                r#type: action,
                ..Default::default()
            },
            flags,
            numFilterConditions: conditions.len() as u32,
            filterCondition: if conditions.is_empty() {
                ptr::null_mut()
            } else {
                conditions.as_mut_ptr()
            },
            ..Default::default()
        })
    };
    let v4 = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    let v6 = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
    let mut process = [condition(
        FWPM_CONDITION_ALE_APP_ID,
        FWP_BYTE_BLOB_TYPE,
        FWP_CONDITION_VALUE0_0 {
            byteBlob: application,
        },
    )];
    for (layer, label) in [(v4, "protect ipv4"), (v6, "protect ipv6")] {
        emit(
            layer,
            label,
            13,
            FWP_ACTION_PERMIT,
            FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
            &mut process,
        )?;
    }
    if !ipv6 {
        let mut routers = FWP_BYTE_ARRAY16 {
            byteArray16: [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        };
        for (label, kind) in [
            ("allow ipv6 router solicitation", 133),
            ("allow ipv6 neighbor solicitation", 135),
            ("allow ipv6 neighbor advertisement", 136),
        ] {
            // At ALE_AUTH_CONNECT the port fields are ICMP type and code.
            let mut ndp = [
                condition(
                    FWPM_CONDITION_IP_PROTOCOL,
                    FWP_UINT8,
                    FWP_CONDITION_VALUE0_0 { uint8: 58 },
                ),
                port(FWPM_CONDITION_IP_LOCAL_PORT, kind),
                port(FWPM_CONDITION_IP_REMOTE_PORT, 0),
                condition(
                    FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    FWP_BYTE_ARRAY16_TYPE,
                    FWP_CONDITION_VALUE0_0 {
                        byteArray16: &mut routers,
                    },
                ),
            ];
            let count = if kind == 133 { 4 } else { 3 };
            emit(v6, label, 13, FWP_ACTION_PERMIT, 0, &mut ndp[..count])?;
        }
        emit(v6, "block ipv6", 12, FWP_ACTION_BLOCK, 0, &mut [])?;
    }
    let mut tunnel = [condition(
        FWPM_CONDITION_INTERFACE_INDEX,
        FWP_UINT32,
        FWP_CONDITION_VALUE0_0 { uint32: index },
    )];
    for (enabled, layer, label) in [(ipv4, v4, "allow ipv4"), (ipv6, v6, "allow ipv6")] {
        if enabled {
            emit(layer, label, 11, FWP_ACTION_PERMIT, 0, &mut tunnel)?;
        }
    }
    if hijack_dns {
        let mut dns = [port(FWPM_CONDITION_IP_REMOTE_PORT, 53)];
        for (layer, label) in [(v4, "block ipv4 dns"), (v6, "block ipv6 dns")] {
            emit(layer, label, 10, FWP_ACTION_BLOCK, 0, &mut dns)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[expect(
        unsafe_code,
        reason = "read the tagged fields and live condition arrays without calling WFP"
    )]
    fn windows_strict_filters_protect_the_daemon_and_honor_family_and_dns_settings() {
        for (ipv4, ipv6, hijack, expected) in [
            (true, true, true, vec![13, 13, 11, 11, 10, 10]),
            (true, false, true, vec![13, 13, 13, 13, 13, 12, 11, 10, 10]),
            (false, true, false, vec![13, 13, 11]),
        ] {
            let mut weights = Vec::new();
            let mut app = FWP_BYTE_BLOB::default();
            filters(
                GUID::default(),
                &mut app,
                37,
                ipv4,
                ipv6,
                hijack,
                |filter| {
                    assert_eq!(filter.weight.r#type, FWP_UINT8);
                    // SAFETY: every weight uses FWP_UINT8.
                    let weight = unsafe { filter.weight.Anonymous.uint8 };
                    weights.push(weight);
                    let permit = matches!(weight, 11 | 13);
                    assert_eq!(
                        filter.action.r#type,
                        if permit {
                            FWP_ACTION_PERMIT
                        } else {
                            FWP_ACTION_BLOCK
                        }
                    );
                    if weight == 12 {
                        assert!(filter.filterCondition.is_null());
                        assert!(!ipv6);
                        return Ok(());
                    }
                    // SAFETY: filters retains this array for the duration of the visitor.
                    let conditions = unsafe {
                        std::slice::from_raw_parts(
                            filter.filterCondition,
                            filter.numFilterConditions as usize,
                        )
                    };
                    let first = &conditions[0].conditionValue;
                    match weight {
                        13 if conditions.len() == 1 => {
                            assert_eq!(first.r#type, FWP_BYTE_BLOB_TYPE);
                            assert_eq!(filter.flags, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT);
                        }
                        13 => {
                            assert!(!ipv6);
                            assert_eq!(conditions[1].conditionValue.r#type, FWP_UINT16);
                            // SAFETY: the second ICMP condition carries its type as UINT16.
                            let kind = unsafe { conditions[1].conditionValue.Anonymous.uint16 };
                            assert!(matches!(kind, 133 | 135 | 136));
                            assert_eq!(conditions.len(), if kind == 133 { 4 } else { 3 });
                        }
                        11 => {
                            assert_eq!(first.r#type, FWP_UINT32);
                            // SAFETY: the interface index is tagged UINT32.
                            assert_eq!(unsafe { first.Anonymous.uint32 }, 37);
                        }
                        10 => {
                            assert!(hijack);
                            assert_eq!(first.r#type, FWP_UINT16);
                            // SAFETY: the remote port is tagged UINT16.
                            assert_eq!(unsafe { first.Anonymous.uint16 }, 53);
                        }
                        _ => panic!("unexpected weight"),
                    }
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(weights, expected);
        }
    }
}
