use crate::scanner::{PortState, ScanSnapshot};
use std::fmt::Write;

#[must_use]
pub fn normal(snapshot: &ScanSnapshot) -> String {
    normal_with_reasons(snapshot, false)
}

/// Produces the normal report, optionally including conservative TCP-connect
/// outcome labels for each port state.
#[must_use]
pub fn normal_with_reasons(snapshot: &ScanSnapshot, include_reasons: bool) -> String {
    let address = snapshot
        .resolved_address
        .map_or_else(|| "unresolved".into(), |item| item.ip().to_string());
    let mut output = if include_reasons {
        format!(
            "Noxmap scan report for {} ({address})\nPORT      STATE       SERVICE      REASON                 EVIDENCE\n",
            snapshot.target
        )
    } else {
        format!(
            "Noxmap scan report for {} ({address})\nPORT      STATE       SERVICE      EVIDENCE\n",
            snapshot.target
        )
    };
    for port in &snapshot.ports {
        let service = port
            .service
            .as_ref()
            .map_or("unknown", |service| service.name.as_str());
        let evidence = port
            .service
            .as_ref()
            .map_or("", |service| service.evidence.as_str());
        if include_reasons {
            let _ = writeln!(
                output,
                "{}/tcp {:<11} {:<12} {:<22} {}",
                port.port,
                state_name(&port.state),
                service,
                state_reason(&port.state),
                evidence
            );
        } else {
            let _ = writeln!(
                output,
                "{}/tcp {:<11} {:<12} {}",
                port.port,
                state_name(&port.state),
                service,
                evidence
            );
        }
    }
    output
}

#[must_use]
pub fn xml(snapshot: &ScanSnapshot) -> String {
    xml_many(std::slice::from_ref(snapshot))
}

#[must_use]
pub fn xml_many(snapshots: &[ScanSnapshot]) -> String {
    let hosts = snapshots
        .iter()
        .map(xml_host)
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<noxmaprun schema=\"1\">\n{hosts}\n</noxmaprun>\n"
    )
}

fn xml_host(snapshot: &ScanSnapshot) -> String {
    let address = snapshot
        .resolved_address
        .map_or_else(String::new, |item| item.ip().to_string());
    let ports = snapshot.ports.iter().map(|port| format!("      <port protocol=\"tcp\" number=\"{}\"><state value=\"{}\"/><service name=\"{}\" product=\"{}\" version=\"{}\" evidence=\"{}\"/></port>", port.port, state_name(&port.state), port.service.as_ref().map_or("unknown", |service| service.name.as_str()), port.service.as_ref().and_then(|service| service.product.as_deref()).map_or_else(String::new, escape), port.service.as_ref().and_then(|service| service.version.as_deref()).map_or_else(String::new, escape), port.service.as_ref().map_or_else(String::new, |service| escape(&service.evidence)))).collect::<Vec<_>>().join("\n");
    format!(
        "  <host target=\"{}\" address=\"{}\">\n    <ports>\n{ports}\n    </ports>\n  </host>",
        escape(&snapshot.target),
        escape(&address)
    )
}

/// Produces a stable JSON representation of one Noxmap scan snapshot.
///
/// The serializer is implemented locally to keep the core dependency-light;
/// strings are escaped according to the JSON string grammar.
#[must_use]
pub fn json(snapshot: &ScanSnapshot) -> String {
    let address = snapshot.resolved_address.map_or_else(
        || "null".to_string(),
        |item| json_string(&item.ip().to_string()),
    );
    let ports = snapshot
        .ports
        .iter()
        .map(|port| {
            let latency = port
                .latency_ms
                .map_or_else(|| "null".to_string(), |value| value.to_string());
            let service = port.service.as_ref().map_or_else(
                || "null".to_string(),
                |service| {
                    format!(
                        "{{\"name\":{},\"evidence\":{},\"product\":{},\"version\":{}}}",
                        json_string(&service.name),
                        json_string(&service.evidence),
                        optional_json_string(service.product.as_deref()),
                        optional_json_string(service.version.as_deref())
                    )
                },
            );
            format!(
                "{{\"port\":{},\"protocol\":\"tcp\",\"state\":{},\"latency_ms\":{latency},\"service\":{service}}}",
                port.port,
                json_string(state_name(&port.state)),
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"schema\":1,\"target\":{},\"address\":{address},\"scanned_at_unix_ms\":{},\"ports\":[{ports}]}}",
        json_string(&snapshot.target),
        snapshot.scanned_at_unix_ms,
    )
}

/// Produces a compact, line-oriented inventory record suitable for grep/awk
/// style tooling. This is Noxmap's own stable text format, not a byte-for-byte
/// reproduction of another scanner's report dialect.
#[must_use]
pub fn grepable(snapshot: &ScanSnapshot) -> String {
    let address = snapshot
        .resolved_address
        .map_or_else(|| "unresolved".into(), |item| item.ip().to_string());
    let ports = snapshot
        .ports
        .iter()
        .map(|port| {
            let service = port
                .service
                .as_ref()
                .map_or("unknown", |service| service.name.as_str());
            format!(
                "{}/{}/tcp//{}",
                port.port,
                state_name(&port.state),
                service.replace(['/', ','], "_")
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    format!("Host: {} ({address})\tPorts: {ports}\n", snapshot.target)
}

/// Renders an explicit target review without opening network connections.
#[must_use]
pub fn target_list_normal(targets: &[String]) -> String {
    let mut output = String::from("Noxmap target list (no network connections)\n");
    for target in targets {
        let _ = writeln!(output, "Host: {target}");
    }
    output
}

/// Renders target review entries in Noxmap's compact line-oriented format.
#[must_use]
pub fn target_list_grepable(targets: &[String]) -> String {
    let mut output = String::new();
    for target in targets {
        let _ = writeln!(output, "Host: {target}\tStatus: listed");
    }
    output
}

/// Renders a stable JSON target-review document without resolving or scanning.
#[must_use]
pub fn target_list_json(targets: &[String]) -> String {
    let targets = targets
        .iter()
        .map(|target| json_string(target))
        .collect::<Vec<_>>()
        .join(",");
    format!("{{\"schema\":1,\"mode\":\"list\",\"targets\":[{targets}]}}\n")
}

/// Renders a Noxmap XML target-review document without resolving or scanning.
#[must_use]
pub fn target_list_xml(targets: &[String]) -> String {
    let targets = targets
        .iter()
        .map(|target| format!("  <target value=\"{}\"/>", escape(target)))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<noxmaprun schema=\"1\" mode=\"list\">\n{targets}\n</noxmaprun>\n"
    )
}

#[must_use]
pub fn state_name(state: &PortState) -> &'static str {
    match state {
        PortState::Open => "open",
        PortState::Closed => "closed",
        PortState::Filtered => "filtered",
        PortState::Unreachable => "unreachable",
        PortState::Unresolved => "unresolved",
    }
}

/// Names the conservative local TCP-connect outcome behind a state.
#[must_use]
pub fn state_reason(state: &PortState) -> &'static str {
    match state {
        PortState::Open => "connection-established",
        PortState::Closed => "connection-refused",
        PortState::Filtered => "connection-timeout",
        PortState::Unreachable => "network-or-host-unreachable",
        PortState::Unresolved => "connection-error",
    }
}
fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn json_string(value: &str) -> String {
    let mut output = String::with_capacity(value.len() + 2);
    output.push('"');
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            character if character.is_control() => {
                let _ = write!(output, "\\u{:04x}", u32::from(character));
            }
            character => output.push(character),
        }
    }
    output.push('"');
    output
}

fn optional_json_string(value: Option<&str>) -> String {
    value.map_or_else(|| "null".into(), json_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn escapes_xml_attributes() {
        assert_eq!(escape("a<&>\""), "a&lt;&amp;&gt;&quot;");
    }
    #[test]
    fn grepable_report_has_one_port_record_per_result() {
        let snapshot = ScanSnapshot {
            target: "loopback".into(),
            resolved_address: None,
            scanned_at_unix_ms: 0,
            ports: vec![crate::scanner::PortResult {
                port: 80,
                state: PortState::Open,
                latency_ms: None,
                service: None,
            }],
        };
        assert_eq!(
            grepable(&snapshot),
            "Host: loopback (unresolved)\tPorts: 80/open/tcp//unknown\n"
        );
    }
    #[test]
    fn json_escapes_string_fields_and_includes_service_evidence() {
        let snapshot = ScanSnapshot {
            target: "host\"name".into(),
            resolved_address: None,
            scanned_at_unix_ms: 12,
            ports: vec![crate::scanner::PortResult {
                port: 80,
                state: PortState::Open,
                latency_ms: Some(3),
                service: Some(crate::service::ServiceIdentity {
                    name: "http".into(),
                    evidence: "HTTP/1.1\r\n".into(),
                    product: None,
                    version: None,
                }),
            }],
        };
        assert_eq!(
            json(&snapshot),
            "{\"schema\":1,\"target\":\"host\\\"name\",\"address\":null,\"scanned_at_unix_ms\":12,\"ports\":[{\"port\":80,\"protocol\":\"tcp\",\"state\":\"open\",\"latency_ms\":3,\"service\":{\"name\":\"http\",\"evidence\":\"HTTP/1.1\\r\\n\",\"product\":null,\"version\":null}}]}"
        );
    }

    #[test]
    fn xml_many_uses_one_root_for_multiple_hosts() {
        let snapshot = ScanSnapshot {
            target: "loopback".into(),
            resolved_address: None,
            scanned_at_unix_ms: 0,
            ports: vec![],
        };
        let document = xml_many(&[snapshot.clone(), snapshot]);
        assert_eq!(document.matches("<noxmaprun").count(), 1);
        assert_eq!(document.matches("<host ").count(), 2);
    }

    #[test]
    fn target_list_reports_do_not_reuse_scan_records() {
        let targets = vec!["127.0.0.1".into(), "host\"name".into()];
        assert!(target_list_normal(&targets).contains("no network connections"));
        assert_eq!(
            target_list_json(&targets),
            "{\"schema\":1,\"mode\":\"list\",\"targets\":[\"127.0.0.1\",\"host\\\"name\"]}\n"
        );
        assert!(target_list_xml(&targets).contains("host&quot;name"));
    }

    #[test]
    fn normal_reason_view_explains_connect_outcomes() {
        let snapshot = ScanSnapshot {
            target: "loopback".into(),
            resolved_address: None,
            scanned_at_unix_ms: 0,
            ports: vec![crate::scanner::PortResult {
                port: 22,
                state: PortState::Closed,
                latency_ms: None,
                service: None,
            }],
        };
        assert!(normal_with_reasons(&snapshot, true).contains("connection-refused"));
        assert!(!normal(&snapshot).contains("connection-refused"));
    }
}

