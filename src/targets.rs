use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Expands one IPv4 or IPv6 CIDR target into individual host addresses.
///
/// Noxmap deliberately bounds expansion so a mistyped prefix cannot trigger an
/// uncontrolled scan. Callers may raise the limit only with explicit policy.
///
/// # Errors
///
/// Returns an error for invalid CIDR syntax or a range larger than `max_hosts`.
pub fn expand_cidr(input: &str, max_hosts: usize) -> Result<Vec<String>, String> {
    let Some((address, prefix)) = input.split_once('/') else {
        return Ok(vec![input.to_string()]);
    };
    let prefix = prefix
        .parse::<u8>()
        .map_err(|_| "CIDR prefix must be a number")?;
    match address.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => expand_ipv4(address, prefix, max_hosts),
        Ok(IpAddr::V6(address)) => expand_ipv6(address, prefix, max_hosts),
        Err(_) => Err("CIDR targets must use an IPv4 or IPv6 address".into()),
    }
}

fn expand_ipv4(address: Ipv4Addr, prefix: u8, max_hosts: usize) -> Result<Vec<String>, String> {
    if prefix > 32 {
        return Err("IPv4 CIDR prefix must be between 0 and 32".into());
    }
    let size = bounded_cidr_size(32, prefix, max_hosts)?;
    let host_bits = 32 - prefix;
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << host_bits
    };
    let base = u32::from(address) & mask;
    (0..size)
        .map(|offset| {
            let offset = u32::try_from(offset)
                .map_err(|_| "IPv4 CIDR expansion exceeds address capacity")?;
            Ok(Ipv4Addr::from(base + offset).to_string())
        })
        .collect()
}

fn expand_ipv6(address: Ipv6Addr, prefix: u8, max_hosts: usize) -> Result<Vec<String>, String> {
    if prefix > 128 {
        return Err("IPv6 CIDR prefix must be between 0 and 128".into());
    }
    let size = bounded_cidr_size(128, prefix, max_hosts)?;
    let host_bits = 128 - prefix;
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << host_bits
    };
    let base = u128::from(address) & mask;
    (0..size)
        .map(|offset| Ok(Ipv6Addr::from(base + offset as u128).to_string()))
        .collect()
}

fn bounded_cidr_size(bits: u8, prefix: u8, max_hosts: usize) -> Result<usize, String> {
    let host_bits = bits - prefix;
    if host_bits >= 128 {
        return Err(format!(
            "CIDR expansion exceeds the Noxmap limit of {max_hosts} targets"
        ));
    }
    let size = 1_u128 << host_bits;
    if size > max_hosts as u128 {
        return Err(format!(
            "CIDR expands to {size} hosts, exceeding the Noxmap limit of {max_hosts}"
        ));
    }
    usize::try_from(size).map_err(|_| "CIDR expansion exceeds platform capacity".into())
}

/// Expands several hostname, address, or CIDR specifications within one cap.
///
/// A single limit is enforced across every specification so several modest
/// ranges cannot accidentally bypass the inventory safety boundary.
///
/// # Errors
///
/// Returns an error when no specification is supplied or their combined
/// expansion exceeds `max_hosts`.
pub fn expand_target_specs(
    specifications: &[String],
    max_hosts: usize,
) -> Result<Vec<String>, String> {
    let mut targets = Vec::new();
    for specification in specifications {
        let remaining = max_hosts
            .checked_sub(targets.len())
            .ok_or_else(|| format!("target list exceeds the Noxmap limit of {max_hosts}"))?;
        if remaining == 0 {
            return Err(format!(
                "target list exceeds the Noxmap limit of {max_hosts}"
            ));
        }
        targets.extend(expand_cidr(specification, remaining)?);
    }
    if targets.is_empty() {
        return Err("no target specifications were supplied".into());
    }
    Ok(targets)
}

/// Reads a newline-delimited inventory. Empty lines and `#` comments are ignored.
///
/// # Errors
///
/// Returns an error if the file cannot be read or its combined expansions exceed the limit.
pub fn targets_from_file(path: &std::path::Path, max_hosts: usize) -> Result<Vec<String>, String> {
    let source = std::fs::read_to_string(path)
        .map_err(|error| format!("could not read target list: {error}"))?;
    let specifications = source
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    expand_target_specs(&specifications, max_hosts).map_err(|error| {
        if error == "no target specifications were supplied" {
            "target list contains no usable targets".into()
        } else {
            error
        }
    })
}

/// Reads newline-delimited exclusion expressions. Expressions may be an exact
/// hostname/IP address or an IPv4/IPv6 CIDR. Empty lines and comments are ignored.
///
/// # Errors
///
/// Returns an error if the exclusion file cannot be read.
pub fn exclusions_from_file(path: &std::path::Path) -> Result<Vec<String>, String> {
    let source = std::fs::read_to_string(path)
        .map_err(|error| format!("could not read exclusion list: {error}"))?;
    Ok(source
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect())
}

/// Removes targets matched by exact hostname/IP expressions or IPv4/IPv6 CIDRs.
///
/// # Errors
///
/// Returns an error for malformed CIDR exclusion expressions or if all targets
/// are excluded. The latter prevents a command from appearing to succeed while
/// performing no inventory work.
pub fn apply_exclusions(
    targets: Vec<String>,
    exclusions: &[String],
) -> Result<Vec<String>, String> {
    let expressions = exclusions
        .iter()
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>();
    for expression in &expressions {
        validate_exclusion(expression)?;
    }
    let kept = targets
        .into_iter()
        .filter(|target| {
            !expressions
                .iter()
                .any(|expression| matches(target, expression))
        })
        .collect::<Vec<_>>();
    if kept.is_empty() {
        return Err("every supplied target was excluded".into());
    }
    Ok(kept)
}

fn validate_exclusion(expression: &str) -> Result<(), String> {
    let Some((address, prefix)) = expression.split_once('/') else {
        return Ok(());
    };
    let address = address
        .parse::<IpAddr>()
        .map_err(|_| format!("CIDR exclusions must use an IPv4 or IPv6 address: {expression}"))?;
    let prefix = prefix
        .parse::<u8>()
        .map_err(|_| format!("invalid exclusion prefix: {expression}"))?;
    let max_prefix = match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max_prefix {
        return Err(format!(
            "exclusion prefix must be between 0 and {max_prefix}: {expression}"
        ));
    }
    Ok(())
}

fn matches(target: &str, expression: &str) -> bool {
    let Some((address, prefix)) = expression.split_once('/') else {
        return target.eq_ignore_ascii_case(expression);
    };
    let Ok(target) = target.parse::<IpAddr>() else {
        return false;
    };
    let Ok(base) = address.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    match (target, base) {
        (IpAddr::V4(target), IpAddr::V4(base)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(target) & mask) == (u32::from(base) & mask)
        }
        (IpAddr::V6(target), IpAddr::V6(base)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(target) & mask) == (u128::from(base) & mask)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_small_ipv4_cidr() {
        assert_eq!(
            expand_cidr("192.0.2.0/30", 4).unwrap(),
            vec!["192.0.2.0", "192.0.2.1", "192.0.2.2", "192.0.2.3"]
        );
    }

    #[test]
    fn expands_small_ipv6_cidr() {
        assert_eq!(
            expand_cidr("fd00::2/126", 4).unwrap(),
            vec!["fd00::", "fd00::1", "fd00::2", "fd00::3"]
        );
    }

    #[test]
    fn bounds_large_cidrs_in_both_address_families() {
        assert!(expand_cidr("192.0.2.0/24", 8).is_err());
        assert!(expand_cidr("fd00::/64", 8).is_err());
    }

    #[test]
    fn expands_multiple_specs_under_one_limit() {
        let targets = expand_target_specs(
            &[
                "192.0.2.0/31".into(),
                "fd00::/127".into(),
                "router.local".into(),
            ],
            5,
        )
        .unwrap();
        assert_eq!(
            targets,
            vec![
                "192.0.2.0",
                "192.0.2.1",
                "fd00::",
                "fd00::1",
                "router.local"
            ]
        );
        assert!(expand_target_specs(&["192.0.2.0/31".into(), "fd00::/127".into()], 3).is_err());
    }

    #[test]
    fn applies_exact_and_dual_stack_cidr_exclusions() {
        let kept = apply_exclusions(
            vec![
                "192.0.2.5".into(),
                "192.0.3.5".into(),
                "fd00::5".into(),
                "router.local".into(),
            ],
            &["192.0.2.0/24,fd00::/64,router.local".into()],
        )
        .unwrap();
        assert_eq!(kept, vec!["192.0.3.5"]);
    }
}

