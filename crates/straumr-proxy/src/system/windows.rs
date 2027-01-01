//! WinHTTP reads the Internet Options of the user.
#![allow(unsafe_code)]
use super::{
    Origin, SystemSettings,
    wininet::{self, InternetOptions},
};
use crate::error::{LookupError as Error, LookupResult as Result};
use crate::secret::SecretText;
use crate::windows_text::{self, Unpaired};
use std::ptr;
use windows_sys::Win32::{Foundation::GetLastError, Networking::WinHttp::*};

/// As `windows_text::take`, with what an unpaired surrogate is to the settings.
///
/// # Safety
/// As for that.
unsafe fn take(p: *mut u16) -> Result<Option<SecretText>> {
    // SAFETY: as the caller promises.
    unsafe { windows_text::take(p) }.map_err(|Unpaired| {
        Error::InvalidSystemSettings(crate::routing::SystemProblem {
            origin: Origin::Windows,
            field: crate::routing::SettingField::Source,
            cause: crate::routing::SettingCause::Encoding,
            index: None,
        })
    })
}

pub(super) fn read() -> Result<Option<SystemSettings>> {
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    let mut config = WINHTTP_CURRENT_USER_IE_PROXY_CONFIG {
        fAutoDetect: 0,
        lpszAutoConfigUrl: ptr::null_mut(),
        lpszProxy: ptr::null_mut(),
        lpszProxyBypass: ptr::null_mut(),
    };
    // SAFETY: `config` is valid for writes during the call.
    if unsafe { WinHttpGetIEProxyConfigForCurrentUser(&mut config) } == 0 {
        // SAFETY: reads the error the call above left on this thread.
        return match unsafe { GetLastError() } {
            // The current account may lack settings. Service accounts that
            // do have them go through the same query as any other account.
            ERROR_FILE_NOT_FOUND => Ok(None),
            code => Err(Error::WinHttpSettings(
                crate::error::NativeSettingsFailure::Store(code.into()),
            )),
        };
    }
    // SAFETY: success hands over three strings, each possibly null.
    let (pac_url, proxy, bypass) = unsafe {
        (
            take(config.lpszAutoConfigUrl),
            take(config.lpszProxy),
            take(config.lpszProxyBypass),
        )
    };
    Ok(Some(wininet::settings(&InternetOptions {
        auto_detect: config.fAutoDetect != 0,
        pac_url: pac_url?,
        proxy: proxy?,
        bypass: bypass?,
    })))
}
