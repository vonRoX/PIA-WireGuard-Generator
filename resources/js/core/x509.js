/**
 * The host names in a certificate.
 *
 * Read here rather than asked of Windows, which will name only one of them and
 * chooses badly: for a UniFi console it answers `[::1]`, the console's name for
 * itself. Its full list is no better, being text in the user's own language.
 *
 * This decides nothing about trust. It picks a name for curl to verify, and curl
 * then checks the certificate, that name included, by itself.
 */

/** OID 2.5.29.17, subjectAltName, as it is encoded. */
const SUBJECT_ALT_NAME = '55,1d,11';

const TAG_EXTENSIONS = 0xa3;
const TAG_DNS_NAME = 0x82;

/**
 * @param {Uint8Array} der a certificate
 * @returns {string[]} its DNS names in order, or none when it cannot be read
 */
export function dnsNames(der) {
  try {
    const [certificate] = elements(der);
    const [toBeSigned] = elements(certificate.content);
    const wrapper = elements(toBeSigned.content).find(({ tag }) => tag === TAG_EXTENSIONS);
    if (!wrapper) return [];

    const [extensions] = elements(wrapper.content);
    for (const extension of elements(extensions.content)) {
      // An identifier, then sometimes a "critical" flag, then the value.
      const parts = elements(extension.content);
      if (hex(parts[0].content) !== SUBJECT_ALT_NAME) continue;

      const [names] = elements(parts[parts.length - 1].content);
      return elements(names.content)
        .filter(({ tag }) => tag === TAG_DNS_NAME)
        .map(({ content }) => String.fromCharCode(...content));
    }
    return [];
  } catch {
    return [];
  }
}

/**
 * Split DER into the elements it is a sequence of.
 *
 * @param {Uint8Array} bytes
 * @returns {Array<{tag: number, content: Uint8Array}>}
 */
function elements(bytes) {
  const found = [];
  let at = 0;
  while (at < bytes.length) {
    const tag = bytes[at];
    let length = bytes[at + 1];
    at += 2;
    if (length > 0x80) {
      const size = length - 0x80;
      if (size > 3) throw new RangeError('length out of range');
      length = bytes.subarray(at, at + size).reduce((total, byte) => total * 256 + byte, 0);
      at += size;
    }
    if (!(at + length <= bytes.length)) throw new RangeError('truncated');
    found.push({ tag, content: bytes.subarray(at, at + length) });
    at += length;
  }
  return found;
}

function hex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16)).join(',');
}
