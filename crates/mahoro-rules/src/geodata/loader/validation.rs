use prost::Message;
use prost::encoding::{
    DecodeContext, WireType, check_wire_type, decode_key, decode_varint, skip_field,
};

use super::{GeoIp, GeoSite, GeodataError};
use crate::geodata::router::DomainType;
use crate::strmatcher::{MatcherType, StrMatcher};

/// 校验整个 GeoIP 候选库，包括当前规则没有引用的列表。
pub fn validate_geoip(bytes: &[u8]) -> Result<(), GeodataError> {
    validate_entries::<GeoIp>(bytes, validate_cidr)
}

/// 校验整个 GeoSite 候选库，使用与两种域名匹配器相同的正则引擎。
pub fn validate_geosite(bytes: &[u8]) -> Result<(), GeodataError> {
    validate_entries::<GeoSite>(bytes, validate_domain)
}

// 两种库都以字段 1 存列表，列表以字段 1 存名称、字段 2 存规则。
// 按层截取借用切片，避免为单个大列表或大量空记录分配容器。
fn validate_entries<E: Message + Default>(
    mut bytes: &[u8],
    validate: fn(&[u8]) -> Result<(), GeodataError>,
) -> Result<(), GeodataError> {
    if bytes.is_empty() {
        return Err(GeodataError::InvalidFile("empty geodata file"));
    }
    while !bytes.is_empty() {
        // 流式加载器只识别首字段的单字节 0x0a，名称重复又会导致两种加载器选中不同列表。
        let mut entry = first_field(&mut bytes)?;
        if text(first_field(&mut entry)?)?.trim().is_empty() {
            return Err(GeodataError::EmptyCode);
        }
        let mut has_rule = false;
        while !entry.is_empty() {
            let (tag, wire) = decode_key(&mut entry)?;
            match tag {
                1 => return Err(GeodataError::InvalidFile("duplicate geodata code")),
                2 => {
                    validate(delimited(&mut entry, wire)?)?;
                    has_rule = true;
                }
                // 由实际的列表类型检查其余字段（例如 GeoIP 的 reverse_match）。
                _ => E::default().merge_field(tag, wire, &mut entry, DecodeContext::default())?,
            }
        }
        if !has_rule {
            return Err(GeodataError::InvalidFile("empty geodata entry"));
        }
    }
    Ok(())
}

fn first_field<'a>(bytes: &mut &'a [u8]) -> Result<&'a [u8], GeodataError> {
    *bytes = bytes
        .strip_prefix(&[0x0a])
        .ok_or(GeodataError::InvalidFile("invalid geodata header"))?;
    delimited(bytes, WireType::LengthDelimited)
}

fn delimited<'a>(bytes: &mut &'a [u8], wire: WireType) -> Result<&'a [u8], GeodataError> {
    check_wire_type(WireType::LengthDelimited, wire)?;
    let len = prost::decode_length_delimiter(&mut *bytes)?;
    bytes
        .split_off(..len)
        .ok_or(GeodataError::InvalidFile("truncated geodata field"))
}

fn text(bytes: &[u8]) -> Result<&str, GeodataError> {
    str::from_utf8(bytes).map_err(|_| GeodataError::InvalidFile("invalid geodata UTF-8"))
}

// 先检查原始整数，避免过大的前缀或枚举值在 protobuf 窄化后变成合法值。
fn integer(bytes: &mut &[u8], wire: WireType) -> Result<u64, GeodataError> {
    check_wire_type(WireType::Varint, wire)?;
    Ok(decode_varint(bytes)?)
}

fn validate_cidr(mut bytes: &[u8]) -> Result<(), GeodataError> {
    let mut len = 0;
    let mut prefix = 0;
    while !bytes.is_empty() {
        let (tag, wire) = decode_key(&mut bytes)?;
        match tag {
            1 => len = delimited(&mut bytes, wire)?.len(),
            2 => prefix = integer(&mut bytes, wire)?,
            _ => skip_field(wire, tag, &mut bytes, DecodeContext::default())?,
        }
    }
    if !matches!(len, 4 | 16) || prefix > (len * 8) as u64 {
        return Err(GeodataError::InvalidFile("invalid GeoIP CIDR"));
    }
    Ok(())
}

fn validate_domain(mut bytes: &[u8]) -> Result<(), GeodataError> {
    let mut kind = 0;
    let mut value = "";
    while !bytes.is_empty() {
        let (tag, wire) = decode_key(&mut bytes)?;
        match tag {
            1 => kind = integer(&mut bytes, wire)?,
            2 => value = text(delimited(&mut bytes, wire)?)?,
            3 => validate_attribute(delimited(&mut bytes, wire)?)?,
            _ => skip_field(wire, tag, &mut bytes, DecodeContext::default())?,
        }
    }
    if value.trim().is_empty() {
        return Err(GeodataError::InvalidFile("empty GeoSite domain"));
    }
    let kind = i32::try_from(kind)
        .ok()
        .and_then(|n| DomainType::try_from(n).ok())
        .ok_or(GeodataError::InvalidFile("invalid GeoSite domain type"))?;
    if kind == DomainType::Regex {
        // 正则引擎的编译产物有大小限制，但解析表达式本身也需要临时内存。
        if value.len() > 64 * 1024 {
            return Err(GeodataError::InvalidFile("GeoSite regex too large"));
        }
        StrMatcher::new(MatcherType::Regex, value)
            .map_err(|_| GeodataError::InvalidFile("invalid GeoSite regex"))?;
    }
    Ok(())
}

fn validate_attribute(mut bytes: &[u8]) -> Result<(), GeodataError> {
    while !bytes.is_empty() {
        let (tag, wire) = decode_key(&mut bytes)?;
        match tag {
            1 => {
                text(delimited(&mut bytes, wire)?)?;
            }
            2 | 3 => {
                integer(&mut bytes, wire)?;
            }
            _ => skip_field(wire, tag, &mut bytes, DecodeContext::default())?,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{validate_geoip, validate_geosite};
    use crate::geodata::loader::{
        LoaderKind, SiteMatcherKind, build_geoip_matcher_from_bytes,
        build_geosite_matcher_from_bytes,
    };
    use crate::geodata::router::{
        Cidr, Domain, DomainAttribute, DomainType, GeoIp, GeoIpList, GeoSite, GeoSiteList,
        TypedValue,
    };
    use prost::Message;

    fn geoip() -> GeoIpList {
        GeoIpList {
            entry: vec![
                GeoIp {
                    country_code: "US".into(),
                    cidr: vec![Cidr {
                        ip: vec![192, 0, 2, 1],
                        prefix: 32,
                    }],
                    reverse_match: true,
                },
                GeoIp {
                    country_code: "TEST".into(),
                    cidr: vec![Cidr {
                        ip: std::net::Ipv6Addr::LOCALHOST.octets().to_vec(),
                        prefix: 128,
                    }],
                    reverse_match: false,
                },
            ],
        }
    }

    fn geosite() -> GeoSiteList {
        GeoSiteList {
            entry: vec![
                GeoSite {
                    country_code: "US".into(),
                    domain: vec![Domain {
                        value: "example".into(),
                        ..Domain::default()
                    }],
                },
                GeoSite {
                    country_code: "TEST".into(),
                    domain: vec![Domain {
                        r#type: DomainType::Regex as i32,
                        value: r"^cdn\d+\.example$".into(),
                        attribute: vec![DomainAttribute {
                            key: "cdn".into(),
                            typed_value: Some(TypedValue::BoolValue(true)),
                        }],
                    }],
                },
            ],
        }
    }

    #[test]
    fn validates_non_cn_lists_for_both_loaders_and_rejects_swapped_formats() {
        let ips = geoip().encode_to_vec();
        let sites = geosite().encode_to_vec();
        validate_geoip(&ips).unwrap();
        validate_geosite(&sites).unwrap();
        assert!(validate_geoip(&sites).is_err());
        assert!(validate_geosite(&ips).is_err());
        for loader in [LoaderKind::Standard, LoaderKind::MemConservative] {
            let ip = build_geoip_matcher_from_bytes(&ips, "test", loader).unwrap();
            assert!(ip.match_ip("::1".parse().unwrap()));
            for kind in [SiteMatcherKind::Succinct, SiteMatcherKind::Mph] {
                let site =
                    build_geosite_matcher_from_bytes(&sites, "test@cdn", loader, kind).unwrap();
                assert!(site.apply_domain("cdn7.example"));
            }
        }
    }

    #[test]
    fn rejects_invalid_cidrs_after_valid_records() {
        for (len, prefix) in [(0, 0), (5, 1), (4, 33), (16, 129), (4, u32::MAX)] {
            let mut list = geoip();
            list.entry[1].cidr.push(Cidr {
                ip: vec![0; len],
                prefix,
            });
            assert!(validate_geoip(&list.encode_to_vec()).is_err());
        }
        let mut list = geoip();
        list.entry[1].cidr.clear();
        assert!(validate_geoip(&list.encode_to_vec()).is_err());
        let mut list = geoip();
        list.entry[1].country_code = " \t".into();
        assert!(validate_geoip(&list.encode_to_vec()).is_err());
    }

    #[test]
    fn rejects_invalid_domains_after_valid_records() {
        for (kind, value) in [
            (DomainType::Plain as i32, ""),
            (DomainType::Full as i32, " \t"),
            (DomainType::Regex as i32, "["),
            (99, "example.org"),
        ] {
            let mut list = geosite();
            list.entry[1].domain.push(Domain {
                r#type: kind,
                value: value.into(),
                attribute: vec![],
            });
            assert!(validate_geosite(&list.encode_to_vec()).is_err());
        }
        let mut list = geosite();
        list.entry[1].domain.clear();
        assert!(validate_geosite(&list.encode_to_vec()).is_err());
        let mut list = geosite();
        list.entry[1].country_code.clear();
        assert!(validate_geosite(&list.encode_to_vec()).is_err());
    }

    #[test]
    fn rejects_empty_truncated_and_corrupt_wire_data() {
        for (validate, mut bytes) in [
            (validate_geoip as fn(&[u8]) -> _, geoip().encode_to_vec()),
            (validate_geosite, geosite().encode_to_vec()),
        ] {
            assert!(validate(&[]).is_err());
            assert!(validate(&bytes[..bytes.len() - 1]).is_err());
            bytes.extend_from_slice(&[0x0a, 0xff, 0xff, 0xff, 0xff, 0x0f]);
            assert!(validate(&bytes).is_err());
        }
        // 2^32 不能截断成合法的 /0 或 Plain。
        let ip = b"\x0a\x11\x0a\x01X\x12\x0c\x0a\x04abcd\x10\x80\x80\x80\x80\x10";
        let site = b"\x0a\x0e\x0a\x01X\x12\x09\x12\x01x\x08\x80\x80\x80\x80\x10";
        assert!(validate_geoip(ip).is_err());
        assert!(validate_geosite(site).is_err());
        let mut site = geosite().encode_to_vec();
        *site.last_mut().unwrap() = 0x80;
        assert!(validate_geosite(&site).is_err());
    }
}
