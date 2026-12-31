/**
 * Network Utilities, Contiguous Mask Validation & Cisco/Huawei/Juniper Wildcard/CIDR Calculator
 */

/**
 * Validates an IPv4 address string (e.g., '192.168.1.1').
 * Rejects leading zeros, out-of-range octets, whitespace/CRLF injection, and non-strings.
 */
export function isValidIp(ip) {
  if (typeof ip !== 'string') return false;
  if (/[\r\n\t]/.test(ip)) return false;
  const trimmed = ip.trim();
  if (!trimmed) return false;
  const parts = trimmed.split('.');
  if (parts.length !== 4) return false;
  return parts.every(p => {
    if (!/^\d{1,3}$/.test(p)) return false;
    const num = Number(p);
    return num >= 0 && num <= 255 && (p === '0' || !p.startsWith('0'));
  });
}

/**
 * Converts a valid IPv4 string to 32-bit unsigned integer (returns null if invalid).
 */
export function ipToInt(ip) {
  if (!isValidIp(ip)) return null;
  const parts = ip.trim().split('.').map(p => Number(p));
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

/**
 * Converts 32-bit unsigned integer to dotted IPv4 string.
 */
export function intToIp(intVal) {
  const u = (intVal >>> 0);
  return [
    (u >>> 24) & 255,
    (u >>> 16) & 255,
    (u >>> 8) & 255,
    u & 255
  ].join('.');
}

/**
 * Returns true if 32-bit unsigned integer is a contiguous subnet mask (leading 1s, trailing 0s).
 */
export function isValidSubnetMaskInt(maskInt) {
  if (typeof maskInt !== 'number' || !Number.isInteger(maskInt) || maskInt < 0 || maskInt > 0xFFFFFFFF) {
    return false;
  }
  const inv = (~maskInt) >>> 0;
  return (((inv + 1) & inv) >>> 0) === 0;
}

/**
 * Returns true if 32-bit unsigned integer is a contiguous wildcard mask (leading 0s, trailing 1s).
 */
export function isValidWildcardMaskInt(wildInt) {
  if (typeof wildInt !== 'number' || !Number.isInteger(wildInt) || wildInt < 0 || wildInt > 0xFFFFFFFF) {
    return false;
  }
  return (((wildInt + 1) & wildInt) >>> 0) === 0;
}

/**
 * Converts CIDR prefix length (0-32) to 32-bit unsigned Subnet Mask integer.
 */
export function cidrToSubnetInt(cidr) {
  if (cidr === null || cidr === undefined || typeof cidr === 'boolean' || typeof cidr === 'object') {
    return null;
  }
  const str = String(cidr).trim().replace(/^\//, '');
  if (!/^\d+$/.test(str)) return null;
  const prefix = Number(str);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
  if (prefix === 0) return 0;
  return ((0xFFFFFFFF << (32 - prefix)) >>> 0);
}

/**
 * Validates whether input is a valid CIDR prefix (0-32, with optional '/')
 * OR a valid contiguous dotted-decimal Subnet Mask ('0.0.0.0'..'255.255.255.255').
 * Rejects inverted Cisco wildcard masks like '0.0.0.255'.
 */
export function isValidSubnetMask(input) {
  if (input === null || input === undefined || typeof input === 'boolean' || typeof input === 'object') {
    return false;
  }
  const str = String(input).trim().replace(/^\//, '');
  if (!str) return false;

  if (/^\d+$/.test(str)) {
    const prefix = Number(str);
    return Number.isInteger(prefix) && prefix >= 0 && prefix <= 32;
  }

  if (isValidIp(str)) {
    const maskInt = ipToInt(str);
    return maskInt !== null && isValidSubnetMaskInt(maskInt);
  }

  return false;
}

/**
 * Converts a valid Subnet Mask string or CIDR prefix (including numeric 0) to a Wildcard Mask string.
 * Rejects non-contiguous dotted masks (such as Cisco wildcards like '0.0.0.255').
 * Examples:
 *  - '255.255.255.0' or '24' or '/24' -> '0.0.0.255'
 *  - '255.255.240.0' or '20' -> '0.0.15.255'
 *  - '255.255.255.255' or '32' -> '0.0.0.0'
 *  - '0.0.0.0' or '0' or 0 -> '255.255.255.255'
 */
export function maskToWildcard(input) {
  if (input === null || input === undefined || typeof input === 'boolean' || typeof input === 'object') {
    return '';
  }
  const str = String(input).trim().replace(/^\//, '');
  if (!str) return '';

  // Case 1: Pure CIDR number (0 - 32)
  if (/^\d+$/.test(str)) {
    const maskInt = cidrToSubnetInt(str);
    if (maskInt !== null) {
      const wildcardInt = (~maskInt) >>> 0;
      return intToIp(wildcardInt);
    }
    return '';
  }

  // Case 2: Valid contiguous dotted decimal Subnet Mask
  if (isValidIp(str)) {
    const maskInt = ipToInt(str);
    if (maskInt !== null && isValidSubnetMaskInt(maskInt)) {
      const wildcardInt = (~maskInt) >>> 0;
      return intToIp(wildcardInt);
    }
  }

  return '';
}

/**
 * Calculates canonical network address given an IPv4 address and subnet mask/CIDR (including 0).
 */
export function calculateNetworkAddress(ip, maskOrCidr) {
  if (!isValidIp(ip)) return null;
  if (maskOrCidr === null || maskOrCidr === undefined || typeof maskOrCidr === 'boolean' || typeof maskOrCidr === 'object') {
    return null;
  }

  const str = String(maskOrCidr).trim().replace(/^\//, '');
  if (!str) return null;

  let maskInt = null;
  if (/^\d+$/.test(str)) {
    maskInt = cidrToSubnetInt(str);
  } else if (isValidIp(str)) {
    const candidate = ipToInt(str);
    if (candidate !== null && isValidSubnetMaskInt(candidate)) {
      maskInt = candidate;
    }
  }

  if (maskInt === null) return null;
  const ipInt = ipToInt(ip);
  const netInt = (ipInt & maskInt) >>> 0;
  return intToIp(netInt);
}

/**
 * Converts a contiguous Cisco/Huawei Wildcard Mask ('0.0.0.0'..'255.255.255.255') to CIDR prefix (32..0).
 * Returns null for invalid IPs or non-contiguous wildcards (e.g. '0.0.0.254', '0.0.255.0').
 */
export function wildcardMaskToCidr(wildcard) {
  if (!isValidIp(wildcard)) return null;
  const wildInt = ipToInt(wildcard);
  if (wildInt === null || !isValidWildcardMaskInt(wildInt)) return null;
  if (wildInt === 0xFFFFFFFF) return 0;
  if (wildInt === 0) return 32;

  const maskInt = (~wildInt) >>> 0;
  let count = 0;
  for (let i = 31; i >= 0; i--) {
    if ((maskInt & (1 << i)) !== 0) {
      count++;
    } else {
      break;
    }
  }
  return count;
}

/**
 * Converts a contiguous dotted Subnet Mask ('0.0.0.0'..'255.255.255.255') to CIDR prefix (0..32).
 * Returns null for invalid IPs or non-contiguous masks (e.g. '0.0.0.255').
 */
export function subnetMaskToCidr(mask) {
  if (!isValidIp(mask)) return null;
  const maskInt = ipToInt(mask);
  if (maskInt === null || !isValidSubnetMaskInt(maskInt)) return null;
  if (maskInt === 0) return 0;
  if (maskInt === 0xFFFFFFFF) return 32;

  let count = 0;
  for (let i = 31; i >= 0; i--) {
    if ((maskInt & (1 << i)) !== 0) {
      count++;
    } else {
      break;
    }
  }
  return count;
}

/**
 * Backward-compatible alias for wildcardMaskToCidr().
 * Correctly returns 0 for '255.255.255.255', 32 for '0.0.0.0', and null for non-contiguous masks.
 */
export function wildcardToCidr(wildcard) {
  return wildcardMaskToCidr(wildcard);
}
