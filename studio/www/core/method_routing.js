// method_routing.js - pure Roku OS version/method routing shared by Studio
// core/UI/tests. No I/O and no target-specific offsets here.
//
// 16.1+ : ParseJSON UAF is patched; Studio auto-selects the generic dev-portal
//          DCL method (portal probe/uid33 on any dev-mode TV; automated
//          GhostLock root only for a validated target such as 3930br-16.1.4.1227).
// pre-16.1 : both ParseJSON UAF and dev-portal DCL are offered; the user chooses.
// unknown : both offered; detect the TV to route automatically.

export function parseRokuOsVersion(value) {
  const m = /^v?(\d+)\.(\d+)(?:\.(\d+))?/.exec(String(value ?? '').trim());
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3] || 0)];
}

export function versionAtLeast(parts, minMajor, minMinor) {
  if (!parts) return false;
  if (parts[0] !== minMajor) return parts[0] > minMajor;
  return parts[1] >= minMinor;
}

export function deviceOsVersion(meta) {
  if (!meta || typeof meta !== 'object') return '';
  return String(meta.softwareVersion || meta.osVersion || meta.os || meta.uiSoftwareVersion || '').trim();
}

export function isRoku161OrNewer(meta) {
  const parts = parseRokuOsVersion(deviceOsVersion(meta));
  return versionAtLeast(parts, 16, 1);
}

export function rokuVersionFamily(meta) {
  const parts = parseRokuOsVersion(deviceOsVersion(meta));
  if (!parts) return 'unknown';
  return versionAtLeast(parts, 16, 1) ? '16.1+' : 'pre-16.1';
}

/**
 * Evaluate available root methods for a device (pure).
 * portalRootValidated is true only when the strict target gate matched a
 * validated GhostLock helper/target (currently 3930br-16.1.4.1227).
 */
export function evaluateMethodRouting(meta, {
  portalRootValidated = false,
  portalRootTargetId = null,
  portalRootReason = '',
} = {}) {
  const osVersion = deviceOsVersion(meta);
  const family = rokuVersionFamily(meta);
  const is161Plus = family === '16.1+';
  const validated = !!(portalRootValidated && portalRootTargetId);
  return {
    osVersion,
    family,
    is161Plus,
    parsejsonPatched: is161Plus,
    parsejsonAvailable: !is161Plus,
    portalAvailable: true,
    portalGenericAllowed: true,
    portalRootValidated: validated,
    portalRootTargetId: validated ? portalRootTargetId : null,
    portalRootBlockedReason: validated ? '' : (portalRootReason || (is161Plus ? 'unvalidated_target' : 'requires_validated_target')),
    autoMethod: is161Plus ? 'portal' : 'choice',
    availableMethods: is161Plus ? ['portal'] : ['parsejson', 'portal'],
    noteKey: is161Plus ? 'methodRoute161' : (family === 'pre-16.1' ? 'methodRoutePre161' : 'methodRouteUnknown'),
  };
}
