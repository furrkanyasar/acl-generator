/**
 * Main Vendor Dispatcher Exporter (Null-Safe & Case-Insensitive)
 */

import { VENDORS } from './types.js';
import { generateCiscoACL } from './generators/cisco.js';
import { generateJuniperACL } from './generators/juniper.js';
import { generateHuaweiACL } from './generators/huawei.js';

export function generateACLScript(config = {}, rules = []) {
  const safeConfig = config && typeof config === 'object' ? config : {};
  const safeRules = Array.isArray(rules) ? rules : [];
  const vendor = String(safeConfig.vendor || VENDORS.CISCO).trim().toLowerCase();

  switch (vendor) {
    case VENDORS.JUNIPER:
      return generateJuniperACL(safeConfig, safeRules);
    case VENDORS.HUAWEI:
      return generateHuaweiACL(safeConfig, safeRules);
    case VENDORS.CISCO:
    default:
      return generateCiscoACL(safeConfig, safeRules);
  }
}
