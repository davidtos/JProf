#!/usr/bin/env python3
"""Decode and sanity-check a JVMTI jitbin produced by libjprof_agent.so.

This is a Phase 1 diagnostic: it parses the wire format byte-by-byte (never
casting native structs) and prints record counts plus the frame order of the
widest PCStackInfo entries, so the `[inlined]` ordering can be verified against
a live HotSpot.
"""

import struct
import sys

METHOD_DEF = 1
METHOD_LOAD = 2
METHOD_UNLOAD = 3
METHOD_ENTER = 4


def main(path: str) -> int:
    data = open(path, "rb").read()
    if len(data) < 8 or data[:4] != b"JPRF":
        print(f"{path}: bad magic", file=sys.stderr)
        return 1
    version = struct.unpack_from("<I", data, 4)[0]
    methods = {}
    loads = []
    unloads = []
    enters = []
    off = 8
    while off < len(data):
        if off + 8 > len(data):
            print(f"truncated envelope at {off}", file=sys.stderr)
            return 1
        rec_type = data[off]
        payload_len = struct.unpack_from("<I", data, off + 4)[0]
        off += 8
        payload = data[off : off + payload_len]
        if len(payload) != payload_len:
            print(f"truncated payload at {off}", file=sys.stderr)
            return 1
        off += payload_len

        if rec_type == METHOD_DEF:
            method_id, clen, nlen, slen, flen, lcount = struct.unpack_from(
                "<QHHHHI", payload, 0
            )
            o = 20
            class_name = payload[o : o + clen].decode("utf-8", "replace")
            o += clen
            name = payload[o : o + nlen].decode("utf-8", "replace")
            o += nlen
            signature = payload[o : o + slen].decode("utf-8", "replace")
            o += slen
            source = payload[o : o + flen].decode("utf-8", "replace")
            o += flen
            lines = [
                struct.unpack_from("<ii", payload, o + i * 8) for i in range(lcount)
            ]
            methods[method_id] = (class_name, name, signature, source, lines)
        elif rec_type == METHOD_LOAD:
            ts, code_addr, code_size, root_id, pc_count = struct.unpack_from(
                "<QQIQI", payload, 0
            )
            o = 32
            pcs = []
            for _ in range(pc_count):
                pc, frame_count = struct.unpack_from("<QH", payload, o)
                o += 10
                frames = []
                for _ in range(frame_count):
                    method_id, bci = struct.unpack_from("<Qi", payload, o)
                    o += 12
                    frames.append((method_id, bci))
                pcs.append((pc, frames))
            if o != len(payload):
                print(
                    f"METHOD_LOAD length mismatch: consumed {o} of {len(payload)}",
                    file=sys.stderr,
                )
                return 1
            loads.append((ts, code_addr, code_size, root_id, pcs))
        elif rec_type == METHOD_UNLOAD:
            if len(payload) != 24:
                print(f"METHOD_UNLOAD bad length {len(payload)}", file=sys.stderr)
                return 1
            unloads.append(struct.unpack("<QQQ", payload))
        elif rec_type == METHOD_ENTER:
            ts, tid, frame_count = struct.unpack_from("<QII", payload, 0)
            o = 16
            frames = []
            for _ in range(frame_count):
                method_id, bci = struct.unpack_from("<Qi", payload, o)
                o += 12
                frames.append((method_id, bci))
            if o != len(payload):
                print(
                    f"METHOD_ENTER length mismatch: consumed {o} of {len(payload)}",
                    file=sys.stderr,
                )
                return 1
            enters.append((ts, tid, frames))
        else:
            print(f"unknown record type {rec_type}", file=sys.stderr)
            return 1

    print(f"file: {path}")
    print(f"version: {version}")
    print(f"records: METHOD_DEF={len(methods)} METHOD_LOAD={len(loads)} "
          f"METHOD_UNLOAD={len(unloads)} METHOD_ENTER={len(enters)}")
    widths = [len(frames) for _, _, _, _, pcs in loads for _, frames in pcs]
    print(f"pc entries: {len(widths)} max_frames={max(widths) if widths else 0}")
    if methods:
        unlined = [v for v in methods.values() if not v[4]]
        print(f"methods with line tables: {len(methods) - len(unlined)}/{len(methods)}")

    def name(method_id):
        info = methods.get(method_id)
        if not info:
            return f"<missing-def {method_id:#x}>"
        cls, meth, sig, src, lines = info
        return f"{cls}.{meth}{sig}"

    widest = sorted(
        ((frames, pc) for _, _, _, _, pcs in loads for pc, frames in pcs),
        key=lambda item: len(item[0]),
        reverse=True,
    )[:3]
    for frames, pc in widest:
        print(f"\npc={pc:#x} frames={len(frames)} (wire order innermost -> root):")
        for method_id, bci in frames:
            print(f"  {name(method_id)} bci={bci}")
            info = methods.get(method_id)
            if info and bci >= 0:
                line = None
                for start_bci, line_number in info[4]:
                    if start_bci <= bci:
                        line = line_number
                    else:
                        break
                print(f"    -> line {line} of {info[3] or '<no source file>'}")

    if enters:
        print("\nfirst 3 METHOD_ENTER captures (wire order top -> root):")
        for ts, tid, frames in enters[:3]:
            print(f"  ts={ts} tid={tid} frames={len(frames)}")
            for method_id, bci in frames:
                print(f"    {name(method_id)} bci={bci}")

    print("\nfirst 10 loaded methods:")
    for ts, code_addr, code_size, root_id, _ in loads[:10]:
        print(f"  ts={ts} code=[{code_addr:#x},{code_addr + code_size:#x}) {name(root_id)}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} /tmp/jprof-<pid>.jitbin", file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
