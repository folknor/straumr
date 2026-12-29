//! Compilation of manual proxy inputs.
use super::*;
pub(super) fn parse_proxy_setting(value: &str) -> Result<ProxySlot> {
    if value.trim().is_empty() {
        Ok(ProxySlot::default())
    } else {
        Proxy::parse(value).map(ProxySlot::from)
    }
}

pub(super) fn environment(vars: &EnvironmentSnapshot) -> Table {
    let get = |name: &str| vars.proxy(name);
    let mut table = Table::default();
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
                    ProxySlot::Invalid(crate::SlotFailure::Variable(crate::VariableProblem {
                        variable,
                        slot,
                        cause,
                    }))
                });
            table.proxies.set(slot, proxy);
        }
    }
    let list = get("NO_PROXY").map(|(_, v)| String::from_utf8_lossy(v));
    table.bypass = Bypass::parse(&list.unwrap_or_default(), Dialect::NoProxy);
    table
}
