//! The settings in System Configuration, copied out of Core Foundation.
#![allow(unsafe_code)]
use super::{Settings, Value};
use crate::error::{LookupError as Error, LookupResult as Result, NativeSettingsFailure};
use crate::system::core_foundation::{CFNumberGetValue, NoCopy, SINT64, string, text};
use std::{ffi::c_void, ptr};
use straumr_base::cf::*;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFDictionaryGetKeysAndValues(
        dictionary: *const CFDictionary,
        keys: *mut Ref,
        values: *mut Ref,
    );
}
#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    /// The callback and its context are not used here.
    fn SCDynamicStoreCreate(
        allocator: *const CFAllocator,
        name: *const CFString,
        callback: *const c_void,
        context: *mut c_void,
    ) -> *const SCDynamicStore;
    fn SCDynamicStoreCopyProxies(store: *const SCDynamicStore) -> *const CFDictionary;
    fn SCError() -> i32;
}

straumr_base::cf_objects! {
    SCDynamicStore;
}

/// What a failed copy is to the settings. For a script it is an `Outcome` of its own.
fn unread(NoCopy: NoCopy) -> Error {
    Error::MacOsSettings(NativeSettingsFailure::CoreFoundationCopy)
}

/// A value of the settings.
///
/// # Safety
/// `value` is a live Core Foundation object.
unsafe fn value(value: Ref) -> std::result::Result<Value, NoCopy> {
    // SAFETY: the object is live, and used as what its type says it is. The
    // items of an array live as long as it.
    unsafe {
        if let Some(number) = typed(value) {
            let mut n = 0i64;
            if CFNumberGetValue(number, SINT64, ptr::from_mut(&mut n).cast()) != 0 {
                return Ok(Value::Number(n));
            }
        } else if typed::<CFString>(value).is_some() {
            if let Some(text) = text(value)? {
                return Ok(Value::Text(text));
            }
        } else if let Some(list) = typed::<CFArray<CFType>>(value) {
            let items = (0..count(list)).map(|i| item(list, i));
            let items: std::result::Result<_, _> = items.map(|item| text(item)).collect();
            return items.map(Value::List);
        }
    }
    Ok(Value::Other)
}

/// The top level of a dictionary with settings. An error if a key cannot be
/// read, since nobody knows what it would have said.
///
/// # Safety
/// The keys and the values of `dictionary` are Core Foundation objects.
unsafe fn decode(dictionary: &Retained<CFDictionary>) -> Result<Settings> {
    let unreadable = || Error::MacOsSettings(NativeSettingsFailure::Unreadable);
    // SAFETY: the dictionary is live.
    let count = unsafe { CFDictionaryGetCount(dictionary.get()) };
    let count = usize::try_from(count).map_err(|_| unreadable())?;
    let (mut keys, mut values) = (vec![ptr::null(); count], vec![ptr::null(); count]);
    // SAFETY: both have room for every entry. What is put there lives as long as
    // the dictionary, which nobody else has and which outlives this function.
    unsafe {
        CFDictionaryGetKeysAndValues(dictionary.get(), keys.as_mut_ptr(), values.as_mut_ptr());
        keys.into_iter()
            .zip(values)
            .map(|(key, entry)| {
                let key = text(key).map_err(unread)?.ok_or_else(unreadable)?;
                Ok((key.to_string(), value(entry).map_err(unread)?))
            })
            .collect()
    }
}

/// The settings as they are now, empty if there are none. This asks another
/// process and can take as long as that does.
pub(in crate::system) fn settings() -> Result<Settings> {
    let name = string("straumr-proxy").map_err(unread)?;
    // A session of its own. The one that a null store stands for is made once
    // in a process, and if that failed, every read after it finds no settings and
    // no error.
    // SAFETY: the name is live, and neither a callback nor its context is needed.
    // The result is owned.
    let store = unsafe {
        let store = SCDynamicStoreCreate(ptr::null(), name.get(), ptr::null(), ptr::null_mut());
        Retained::adopt(store)
    };
    // SAFETY: this reads a number that is kept for this thread.
    let status = || unsafe { SCError() };
    let store =
        store.ok_or_else(|| Error::MacOsSettings(NativeSettingsFailure::Store(status().into())))?;
    // SAFETY: the store is live, and the result is owned.
    let proxies = unsafe { Retained::adopt(SCDynamicStoreCopyProxies(store.get())) };
    // Before any other call, which could leave a status of its own.
    let status = status();
    let settings = match proxies {
        // SAFETY: this is the dictionary that was just copied.
        Some(proxies) => unsafe { decode(&proxies) }?,
        None => Settings::default(),
    };
    settings.unless_failed(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::{
        core_foundation::{tests::property_list, url},
        macos::{discovered, tests as macos},
    };

    /// From the dictionary to the route, as when a VPN brings the script.
    #[test]
    fn a_script_in_the_settings_is_asked() {
        let script = macos::SCRIPT;
        assert!(!script.contains(['<', '&']), "it goes into XML as it is");
        let dictionary = property_list(&format!(
            "<key>HTTPEnable</key><integer>1</integer>\
             <key>HTTPProxy</key><string>manual.example</string>\
             <key>ProxyAutoConfigEnable</key><integer>1</integer>\
             <key>ProxyAutoConfigJavaScript</key><string>{script}</string>\
             <key>ExceptionsList</key><array><string>*.local</string></array>\
             <key>__SCOPED__</key><dict><key>en0</key><dict/></dict>"
        ))
        .unwrap();
        // SAFETY: a property list has nothing but Core Foundation objects.
        let settings = unsafe { decode(&dictionary) }.unwrap();
        macos::only_the_script_answers(&settings);
    }

    /// The settings of this machine, if it has any.
    #[test]
    fn discovery_names_a_script() {
        let script = discovered(&settings().unwrap()).unwrap();
        assert!(url(&script).unwrap().is_some());
    }
}
