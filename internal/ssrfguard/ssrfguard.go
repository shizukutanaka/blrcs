// Package ssrfguard provides the shared non-public-IP policy used by outbound
// fetchers that resolve attacker-influenced URLs.
package ssrfguard

import "net"

// IsBlockedIP reports whether ip is a non-public address that outbound fetches
// must never reach. The blocked ranges are:
//   - loopback: 127.0.0.0/8 (RFC 1122) and ::1/128 (RFC 4291)
//   - private use: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 (RFC 1918) and
//     fc00::/7 (RFC 4193)
//   - link-local unicast: 169.254.0.0/16 (RFC 3927, including the
//     169.254.169.254 cloud-metadata endpoint) and fe80::/10 (RFC 4291)
//   - link-local multicast: 224.0.0.0/24 (RFC 5771) and ff02::/16 (RFC 4291)
//   - unspecified: 0.0.0.0/32 and ::/128 (RFC 6890 / RFC 4291)
//   - multicast: 224.0.0.0/4 (RFC 5771) and ff00::/8 (RFC 4291)
//   - carrier-grade NAT / shared address space: 100.64.0.0/10 (RFC 6598)
//   - benchmarking: 198.18.0.0/15 (RFC 2544)
//   - IANA special-purpose: 192.0.0.0/24 (RFC 6890)
//   - documentation: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
//     (RFC 5737) and 2001:db8::/32 (RFC 3849)
//   - reserved IPv4 space: 240.0.0.0/4, including 255.255.255.255
//     (RFC 6890)
//   - IPv6 special-purpose ranges that are not globally reachable:
//     2001:2::/48 benchmarking (RFC 5180), 3fff::/20 documentation
//     (RFC 9637), 100::/64 discard-only (RFC 6666), 100:0:0:1::/64 dummy
//     prefix (RFC 9780), and 5f00::/16 SRv6 SIDs (RFC 9602)
//   - IPv4 addresses embedded in NAT64 well-known 64:ff9b::/96 (RFC 6052),
//     NAT64 local-use 64:ff9b:1::/48 (RFC 8215), or 6to4 2002::/16
//     (RFC 3056) addresses, recursively evaluated against this policy
//   - IPv4 addresses embedded in ISATAP 0000:5efe:xxxx:xxxx interface
//     identifiers (RFC 5214), recursively evaluated against this policy
func IsBlockedIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip.IsMulticast() {
		return true // IPv4 224.0.0.0/4 and IPv6 ff00::/8 multicast (RFC 5771 / RFC 4291)
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && ip4[1]&0xc0 == 64 {
			return true // 100.64.0.0/10 (RFC 6598)
		}
		if ip4[0] == 198 && ip4[1]&0xfe == 18 {
			return true // 198.18.0.0/15 benchmarking (RFC 2544)
		}
		if ip4[0] == 192 && ip4[1] == 0 && ip4[2] == 0 {
			return true // 192.0.0.0/24 IANA special-purpose (RFC 6890)
		}
		if ip4[0] == 192 && ip4[1] == 0 && ip4[2] == 2 ||
			ip4[0] == 198 && ip4[1] == 51 && ip4[2] == 100 ||
			ip4[0] == 203 && ip4[1] == 0 && ip4[2] == 113 {
			return true // RFC 5737 documentation / TEST-NET ranges
		}
		if ip4[0]&0xf0 == 240 {
			return true // 240.0.0.0/4 reserved, including 255.255.255.255
		}
		return false
	}
	if ip16 := ip.To16(); ip16 != nil {
		if ip16[0] == 0x20 && ip16[1] == 0x01 && ip16[2] == 0x0d && ip16[3] == 0xb8 {
			return true // 2001:db8::/32 documentation (RFC 3849)
		}
		if ip16[0] == 0x20 && ip16[1] == 0x01 && ip16[2] == 0x00 && ip16[3] == 0x02 &&
			ip16[4] == 0x00 && ip16[5] == 0x00 {
			return true // 2001:2::/48 benchmarking (RFC 5180)
		}
		if ip16[0] == 0x3f && ip16[1] == 0xff && ip16[2]&0xf0 == 0 {
			return true // 3fff::/20 documentation (RFC 9637)
		}
		if ip16[0] == 0x01 && ip16[1] == 0x00 && ip16[2] == 0x00 && ip16[3] == 0x00 &&
			ip16[4] == 0x00 && ip16[5] == 0x00 && ip16[6] == 0x00 &&
			(ip16[7] == 0x00 || ip16[7] == 0x01) {
			return true // 100::/64 discard-only and 100:0:0:1::/64 dummy prefix (RFC 6666 / RFC 9780)
		}
		if ip16[0] == 0x5f && ip16[1] == 0x00 {
			return true // 5f00::/16 SRv6 SIDs (RFC 9602)
		}
		if ip16[0] == 0x00 && ip16[1] == 0x64 && ip16[2] == 0xff && ip16[3] == 0x9b {
			if ip16[4] == 0x00 && ip16[5] == 0x01 ||
				ip16[4] == 0x00 && ip16[5] == 0x00 && ip16[6] == 0x00 && ip16[7] == 0x00 &&
					ip16[8] == 0x00 && ip16[9] == 0x00 && ip16[10] == 0x00 && ip16[11] == 0x00 {
				return IsBlockedIP(net.IP(ip16[12:16]))
			}
		}
		if ip16[0] == 0x20 && ip16[1] == 0x02 {
			return IsBlockedIP(net.IP(ip16[2:6]))
		}
		if ip16[8] == 0x00 && ip16[9] == 0x00 && ip16[10] == 0x5e && ip16[11] == 0xfe {
			return IsBlockedIP(net.IP(ip16[12:16]))
		}
	}
	return false
}
