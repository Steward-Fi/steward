import { concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";
export const EMPTY = new Uint8Array(0);
export const MAX_BYTES = 1048576;
export function bounded(data: Uint8Array, min: number, max = min) {
  if (!(data instanceof Uint8Array) || data.length < min || data.length > max)
    throw new Error("Invalid byte length");
  return data;
}
/** Each field is prefixed by its unsigned big-endian byte length. */
export function frame(label: string, ...fields: Uint8Array[]) {
  return concatBytes(
    ...[utf8ToBytes(label), ...fields].flatMap((field) => {
      const n = new Uint8Array(4);
      new DataView(n.buffer).setUint32(0, field.length);
      return [n, field];
    }),
  );
}
