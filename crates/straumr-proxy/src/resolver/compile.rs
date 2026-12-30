//! Compilation of manual proxy inputs.
use super::*;
pub(super) fn parse_proxy_setting(value: &str) -> Result<ProxySlot<crate::VariableProblem>> {
    if value.trim().is_empty() {
        Ok(ProxySlot::Unset)
    } else {
        Proxy::parse(value).map(ProxySlot::from)
    }
}

pub(super) fn environment(vars: &EnvironmentSnapshot) -> Table {
    let get = |name: &str| vars.proxy(name);
    let mut table = Table::new(crate::bypass::Context::Standalone);
    for &slot in RouteSlot::ALL {
        let Some(variable) = slot.variable() else {
            continue;
        };
        if let Some((key, value)) = get(variable) {
            let proxy = std::str::from_utf8(value)
                .map_err(|_| crate::SettingCause::Encoding)
                .and_then(|value| parse_proxy_setting(value).map_err(Into::into))
                .unwrap_or_else(|cause| {
                    let name = key.to_str().expect("matched ASCII key");
                    let variable =
                        ProxyVariable::matched(slot, name).expect("matched environment variable");
                    ProxySlot::Invalid(crate::VariableProblem {
                        variable,
                        slot,
                        cause,
                    })
                });
            table.proxies.set(slot, proxy);
        }
    }
    if let Some((_, bytes)) = get("NO_PROXY") {
        table.bypass = Bypass::bytes(bytes, Dialect::NoProxy);
    }
    table
}
