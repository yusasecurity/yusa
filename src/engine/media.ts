export const MEDIA_TEXT_RUN = 4096;

/**
 * Binary media decoded as UTF-8 is random bytes, which trip the look-alike and invisible-char rules.
 * A file counts as media only if its magic bytes say so AND a NUL byte appears early, so a text file
 * that merely starts with "GIF89a" or "%PDF" is still scanned.
 */
export function isMedia(buf: Uint8Array): boolean {
  const at = (o: number, s: string) => {
    for (let i = 0; i < s.length; i++) if (buf[o + i] !== s.charCodeAt(i)) return false;
    return true;
  };
  const magic = at(0, "\x89PNG") || (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) || at(0, "GIF8") ||
    (at(0, "RIFF") && at(8, "WEBP")) || at(4, "ftyp") || at(0, "\x1aE\xdf\xa3") || at(0, "ID3") || at(0, "OggS") ||
    at(0, "wOFF") || at(0, "wOF2") || at(0, "%PDF") || at(0, "PK\x03\x04") || (buf[0] === 0x1f && buf[1] === 0x8b);
  if (!magic) return false;
  const nul = buf.indexOf(0);
  return nul !== -1 && nul < MEDIA_TEXT_RUN;
}
