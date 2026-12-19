import defaultLogo from "./logo.png";

const pngSignature = [137, 80, 78, 71, 13, 10, 26, 10];
const ihdr = [73, 72, 68, 82];

function customPng(encoded: string | undefined): Uint8Array<ArrayBuffer> | undefined {
  if (!encoded || encoded.length > 5_000 || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) return;
  let bytes: Uint8Array<ArrayBuffer>;
  try {
    bytes = Uint8Array.from(atob(encoded), (char) => char.charCodeAt(0));
  } catch {
    return;
  }
  if (bytes.byteLength < 33 || !pngSignature.every((byte, index) => bytes[index] === byte) ||
      !ihdr.every((byte, index) => bytes[12 + index] === byte)) return;
  const header = new DataView(bytes.buffer);
  const width = header.getUint32(16);
  const height = header.getUint32(20);
  if (header.getUint32(8) !== 13 || !width || !height || width > 1_024 || height > 1_024) return;
  return bytes;
}

export function logoResponse(encoded: string | undefined, head: boolean): Response {
  const image = customPng(encoded) ?? defaultLogo;
  return new Response(head ? null : image, {
    headers: {
      "Content-Type": "image/png",
      "Content-Length": String(image.byteLength),
      "Cache-Control": "public, max-age=300",
      "X-Content-Type-Options": "nosniff",
    },
  });
}
